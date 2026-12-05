"""Known-answer and functional cryptographic test execution.

Known-answer tests only run against imported, provenance-bearing vectors. The
runner never fabricates an expected value. Functional tests exercise real
provider operations and are clearly labelled as self-consistency checks, not as
NIST certification or proof of cryptographic security.
"""

from __future__ import annotations

import hmac
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TypeVar

from ..config import ForgeConfig
from ..errors import ForgeError, OperationTimeout, UnsupportedCapability
from ..logging import get_logger
from ..models import (
    FunctionalReport,
    KatReport,
    Operation,
    TestCaseResult,
    TestStatus,
    TestSummary,
    VectorProvenance,
)
from ..providers.base import Provider, canonical_algorithm, canonical_parameter_set
from ..util.platform import platform_info, tool_metadata, utc_now_iso
from ..util.process import ProcessWorker, supports_process_isolation
from ..util.timing import run_with_timeout
from .vectors import KatCase, KatVectorFile

log = get_logger("lab.runner")

T = TypeVar("T")


def _status_from_error(exc: BaseException) -> TestStatus:
    if isinstance(exc, UnsupportedCapability):
        return TestStatus.UNSUPPORTED
    if isinstance(exc, OperationTimeout):
        return TestStatus.ERROR
    return TestStatus.ERROR


def _summary(results: list[TestCaseResult]) -> TestSummary:
    summary = TestSummary(total=len(results), duration_ms=sum(item.duration_ms for item in results))
    for result in results:
        if result.status is TestStatus.PASSED:
            summary.passed += 1
        elif result.status is TestStatus.FAILED:
            summary.failed += 1
        elif result.status is TestStatus.SKIPPED:
            summary.skipped += 1
        elif result.status is TestStatus.UNSUPPORTED:
            summary.unsupported += 1
        else:
            summary.errors += 1
    return summary


@dataclass(frozen=True, slots=True)
class _CaseOutcome:
    status: TestStatus
    message: str
    details: dict[str, object]


class _KatBackend:
    """Execute vector operations locally or in an isolated worker process.

    With a worker, every untrusted operation is bounded by an enforceable
    process timeout: the worker is killed and restarted on timeout or crash.
    Without one, operations use a worker-thread timeout that cannot forcibly
    terminate a stuck native call.
    """

    def __init__(self, provider: Provider, worker: ProcessWorker | None) -> None:
        self._provider = provider
        self._worker = worker

    @property
    def provider(self) -> Provider:
        return self._provider

    @property
    def process_isolated(self) -> bool:
        return self._worker is not None

    def _local(self, function: Callable[[], T], timeout_seconds: float, description: str) -> T:
        return run_with_timeout(function, timeout_seconds=timeout_seconds, description=description)

    def keygen_from_seed(
        self,
        family: str,
        parameter_set: str,
        seed: bytes,
        timeout_seconds: float,
        description: str,
    ) -> bytes:
        if self._worker is not None:
            result = self._worker.call(
                "keygen_from_seed",
                {"algorithm": family, "parameter_set": parameter_set, "seed": seed},
                timeout_seconds=timeout_seconds,
                description=description,
            )
            return bytes(result["public_key"])
        pair = self._local(
            lambda: self._provider.keygen_from_seed(family, parameter_set, seed),
            timeout_seconds,
            description,
        )
        return pair.public_key

    def verify(
        self,
        family: str,
        parameter_set: str,
        public_key: bytes,
        message: bytes,
        signature: bytes,
        *,
        context: bytes | None,
        timeout_seconds: float,
        description: str,
    ) -> bool:
        if self._worker is not None:
            return bool(
                self._worker.call(
                    "verify",
                    {
                        "algorithm": family,
                        "parameter_set": parameter_set,
                        "public_key": public_key,
                        "message": message,
                        "signature": signature,
                        "context": context,
                    },
                    timeout_seconds=timeout_seconds,
                    description=description,
                )
            )
        return self._local(
            lambda: self._provider.verify(
                family, parameter_set, public_key, message, signature, context=context
            ),
            timeout_seconds,
            description,
        )

    def decapsulate(
        self,
        family: str,
        parameter_set: str,
        private_key: bytes,
        ciphertext: bytes,
        timeout_seconds: float,
        description: str,
    ) -> bytes:
        if self._worker is not None:
            return bytes(
                self._worker.call(
                    "decapsulate",
                    {
                        "algorithm": family,
                        "parameter_set": parameter_set,
                        "private_key": private_key,
                        "ciphertext": ciphertext,
                    },
                    timeout_seconds=timeout_seconds,
                    description=description,
                )
            )
        return self._local(
            lambda: self._provider.decapsulate(family, parameter_set, private_key, ciphertext),
            timeout_seconds,
            description,
        )


def _create_kat_worker(
    provider: Provider, config: ForgeConfig | None
) -> tuple[ProcessWorker | None, str | None]:
    """Start a persistent worker for KAT vectors, or explain the fallback."""
    if config is None:
        return None, None
    if not config.lab.process_isolation:
        return None, (
            "Known-answer vector operations ran in-process because lab.process_isolation is "
            "disabled; a worker-thread timeout cannot forcibly terminate a stuck native call."
        )
    if not supports_process_isolation(provider.name):
        return None, (
            f"Known-answer process isolation is unavailable for provider {provider.name!r}; "
            "vector operations ran in-process with a worker-thread timeout that cannot "
            "forcibly terminate a stuck native call."
        )
    options = {
        "openssl_path": config.providers.openssl_path,
        "liboqs_path": config.providers.liboqs_path,
        "timeout_seconds": config.providers.probe_timeout_seconds,
    }
    worker: ProcessWorker | None = None
    try:
        worker = ProcessWorker(provider.name, options)
        worker.call(
            "ping",
            {},
            timeout_seconds=config.providers.probe_timeout_seconds,
            description="KAT worker ping",
        )
    except Exception as exc:
        if worker is not None:
            worker.close()
        return None, (
            f"Known-answer process isolation could not start "
            f"({type(exc).__name__}: {exc}); vector operations ran in-process with a "
            "worker-thread timeout that cannot forcibly terminate a stuck native call."
        )
    return worker, None


def _run_kat_case(backend: _KatBackend, case: KatCase, timeout_seconds: float) -> _CaseOutcome:
    provider = backend.provider
    parameter_set = case.parameter_set
    operation = case.operation

    def execute() -> _CaseOutcome:
        if operation == "keygen":
            family = canonical_algorithm(parameter_set)
            if provider.get_capability(family, parameter_set) is None:
                return _CaseOutcome(
                    TestStatus.UNSUPPORTED, "provider does not support parameter set", {}
                )
            if not provider.supports(family, parameter_set, Operation.KEYGEN):
                return _CaseOutcome(
                    TestStatus.UNSUPPORTED, "provider does not support key generation", {}
                )
            seed = case.decode("seed")
            expected = case.decode("public_key")
            assert seed is not None
            assert expected is not None
            try:
                actual_public = backend.keygen_from_seed(
                    family,
                    parameter_set,
                    seed,
                    timeout_seconds,
                    f"KAT {case.id} key generation",
                )
            except UnsupportedCapability as exc:
                return _CaseOutcome(TestStatus.UNSUPPORTED, str(exc), {})
            if hmac.compare_digest(actual_public, expected):
                return _CaseOutcome(
                    TestStatus.PASSED,
                    "derived public key matches expected value",
                    {"public_key_bytes": len(actual_public)},
                )
            return _CaseOutcome(
                TestStatus.FAILED,
                "derived public key does not match expected value",
                {"expected_bytes": len(expected), "actual_bytes": len(actual_public)},
            )

        if operation == "verify":
            family = canonical_algorithm(parameter_set)
            if not provider.supports(family, parameter_set, Operation.VERIFY):
                return _CaseOutcome(
                    TestStatus.UNSUPPORTED, "provider does not support verification", {}
                )
            public_key = case.decode("public_key")
            message = case.decode("message")
            signature = case.decode("signature")
            context = case.decode("context")
            assert public_key is not None
            assert message is not None
            assert signature is not None
            valid = backend.verify(
                family,
                parameter_set,
                public_key,
                message,
                signature,
                context=context,
                timeout_seconds=timeout_seconds,
                description=f"KAT {case.id} verification",
            )
            expected_valid = bool(case.expected_valid)
            if valid == expected_valid:
                return _CaseOutcome(
                    TestStatus.PASSED,
                    f"verification returned expected result ({valid})",
                    {"expected_valid": expected_valid, "actual_valid": valid},
                )
            return _CaseOutcome(
                TestStatus.FAILED,
                f"verification returned {valid}, expected {expected_valid}",
                {"expected_valid": expected_valid, "actual_valid": valid},
            )

        if operation == "decapsulate":
            family = canonical_algorithm(parameter_set)
            if not provider.supports(family, parameter_set, Operation.DECAPSULATE):
                return _CaseOutcome(
                    TestStatus.UNSUPPORTED, "provider does not support decapsulation", {}
                )
            private_key = case.decode("private_key")
            ciphertext = case.decode("ciphertext")
            expected = case.decode("shared_secret")
            assert private_key is not None
            assert ciphertext is not None
            assert expected is not None
            try:
                actual = backend.decapsulate(
                    family,
                    parameter_set,
                    private_key,
                    ciphertext,
                    timeout_seconds,
                    f"KAT {case.id} decapsulation",
                )
            except (UnsupportedCapability, ValueError) as exc:
                return _CaseOutcome(
                    TestStatus.UNSUPPORTED,
                    f"provider cannot import this decapsulation key format: {exc}",
                    {},
                )
            if hmac.compare_digest(actual, expected):
                return _CaseOutcome(
                    TestStatus.PASSED,
                    "decapsulated shared secret matches expected value",
                    {"shared_secret_bytes": len(actual)},
                )
            return _CaseOutcome(
                TestStatus.FAILED,
                "decapsulated shared secret does not match expected value",
                {"expected_bytes": len(expected), "actual_bytes": len(actual)},
            )

        if operation == "encapsulate":
            return _CaseOutcome(
                TestStatus.SKIPPED,
                "deterministic encapsulation is not exposed by this provider interface",
                {},
            )
        if operation == "sign":
            return _CaseOutcome(
                TestStatus.SKIPPED,
                "deterministic signing is not exposed by this provider interface",
                {},
            )
        return _CaseOutcome(TestStatus.UNSUPPORTED, f"unsupported KAT operation {operation}", {})  # type: ignore[unreachable]

    start = time.perf_counter_ns()
    try:
        outcome = execute()
    except ForgeError as exc:
        outcome = _CaseOutcome(_status_from_error(exc), str(exc), {})
    except Exception as exc:
        log.debug("KAT case %s raised %s", case.id, type(exc).__name__)
        outcome = _CaseOutcome(TestStatus.ERROR, f"{type(exc).__name__}: {exc}", {})
    elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
    return _CaseOutcome(
        outcome.status, outcome.message, outcome.details | {"elapsed_ms": elapsed_ms}
    )


def run_kat(
    provider: Provider,
    algorithm: str,
    parameter_sets: list[str] | None,
    vectors: list[KatVectorFile],
    *,
    timeout_seconds: float = 30.0,
    config: ForgeConfig | None = None,
) -> KatReport:
    """Run known-answer tests from provenance-bearing vector files.

    When ``config`` enables ``lab.process_isolation`` and the provider can be
    reconstructed in a worker, untrusted vector operations run in a persistent
    child process. A timeout or crash kills the worker tree and the next case
    starts a fresh worker. Otherwise the report records the thread-timeout
    limitation.
    """
    family = canonical_algorithm(algorithm)
    selected = (
        {canonical_parameter_set(value) for value in parameter_sets} if parameter_sets else None
    )
    relevant = [vector for vector in vectors if vector.algorithm == family]
    if not relevant:
        raise UnsupportedCapability(
            f"no known-answer vectors are available for {family}; import official vectors first"
        )
    worker, isolation_note = _create_kat_worker(provider, config)
    backend = _KatBackend(provider, worker)
    results: list[TestCaseResult] = []
    provenance: list[VectorProvenance] = []
    try:
        for vector in relevant:
            provenance.append(vector.provenance)
            for case in vector.cases:
                if selected is not None and case.parameter_set not in selected:
                    continue
                outcome = _run_kat_case(backend, case, timeout_seconds)
                results.append(
                    TestCaseResult(
                        id=case.id,
                        name=f"{case.operation} {case.parameter_set}",
                        algorithm=family,
                        parameter_set=case.parameter_set,
                        operation=Operation(case.operation),
                        status=outcome.status,
                        message=outcome.message,
                        duration_ms=(
                            float(elapsed)
                            if isinstance(
                                elapsed := outcome.details.get("elapsed_ms", 0.0), (int, float)
                            )
                            else 0.0
                        ),
                        details={
                            key: value
                            for key, value in outcome.details.items()
                            if key != "elapsed_ms"
                        },
                    )
                )
    finally:
        if worker is not None:
            worker.close()
    if not results:
        raise UnsupportedCapability(
            f"no known-answer vectors matched the requested parameter sets for {family}"
        )
    limitations = kat_limitations(process_isolated=backend.process_isolated)
    if isolation_note is not None:
        limitations.append(isolation_note)
    return KatReport(
        tool=tool_metadata(),
        timestamp=utc_now_iso(),
        platform=platform_info().to_dict(),
        provider=provider.name,
        algorithm=family,
        parameter_sets=sorted({case.parameter_set for vector in relevant for case in vector.cases}),
        provenance=provenance,
        results=results,
        summary=_summary(results),
        limitations=limitations,
    )


def kat_limitations(*, process_isolated: bool = False) -> list[str]:
    limitations = [
        "Passing local known-answer tests does not constitute NIST certification or FIPS validation.",
        "Vector sets are curated subsets of official ACVP files; see provenance for source and hashes.",
        "Deterministic encapsulation and signing are not exposed by the provider interface and are skipped.",
        "A skipped test is not a pass; review the skip reason in each test case.",
    ]
    if process_isolated:
        limitations.append(
            "Untrusted vector operations run in a separate worker process; a timeout or crash "
            "kills the worker process tree and the next case starts a fresh worker."
        )
    else:
        limitations.append(
            "Vector operations ran in-process with a worker-thread timeout; a stuck native call "
            "cannot be forcibly terminated and may leave the process contaminated."
        )
    return limitations


def run_functional_tests(
    provider: Provider,
    algorithm: str,
    parameter_sets: list[str] | None,
    config: ForgeConfig,
    *,
    timeout_seconds: float = 30.0,
) -> FunctionalReport:
    """Run self-consistency and negative-input tests against a provider."""
    family = canonical_algorithm(algorithm)
    requested = (
        [canonical_parameter_set(value) for value in parameter_sets]
        if parameter_sets
        else [cap.parameter_set for cap in provider.capabilities() if cap.algorithm == family]
    )
    results: list[TestCaseResult] = []
    for parameter_set in requested:
        if provider.get_capability(family, parameter_set) is None:
            results.append(
                TestCaseResult(
                    id=f"functional-{parameter_set}-capability",
                    name=f"capability {parameter_set}",
                    algorithm=family,
                    parameter_set=parameter_set,
                    status=TestStatus.UNSUPPORTED,
                    message="provider does not advertise this parameter set",
                )
            )
            continue
        if family == "ML-KEM":
            results.extend(
                _functional_kem(provider, family, parameter_set, config, timeout_seconds)
            )
        elif family in {"ML-DSA", "SLH-DSA"}:
            results.extend(
                _functional_signature(provider, family, parameter_set, config, timeout_seconds)
            )
    return FunctionalReport(
        tool=tool_metadata(),
        timestamp=utc_now_iso(),
        platform=platform_info().to_dict(),
        provider=provider.name,
        algorithm=family,
        parameter_sets=requested,
        results=results,
        summary=_summary(results),
        limitations=functional_limitations(),
    )


def _run_case(
    case_id: str,
    name: str,
    family: str,
    parameter_set: str,
    operation: Operation,
    function: object,
    timeout_seconds: float,
) -> TestCaseResult:
    start = time.perf_counter_ns()
    status = TestStatus.PASSED
    message = "ok"
    details: dict[str, object] = {}
    try:
        outcome: object = run_with_timeout(
            function,  # type: ignore[arg-type]
            timeout_seconds=timeout_seconds,
            description=name,
        )
        if isinstance(outcome, tuple):
            status, message, details = outcome
        elif outcome is False:
            status, message = TestStatus.FAILED, "check returned false"
        else:
            message = str(outcome) if outcome else "ok"
    except ForgeError as exc:
        status = _status_from_error(exc)
        message = str(exc)
    except Exception as exc:
        status = TestStatus.ERROR
        message = f"{type(exc).__name__}: {exc}"
    elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
    return TestCaseResult(
        id=case_id,
        name=name,
        algorithm=family,
        parameter_set=parameter_set,
        operation=operation,
        status=status,
        message=message,
        duration_ms=elapsed_ms,
        details=details,
    )


def _functional_kem(
    provider: Provider,
    family: str,
    parameter_set: str,
    config: ForgeConfig,
    timeout_seconds: float,
) -> list[TestCaseResult]:
    results: list[TestCaseResult] = []
    pair = provider.keygen(family, parameter_set)
    capability = provider.get_capability(family, parameter_set)
    results.append(
        _run_case(
            f"kem-{parameter_set}-keygen",
            "key generation and size check",
            family,
            parameter_set,
            Operation.KEYGEN,
            lambda: (
                (
                    TestStatus.PASSED,
                    "key pair generated",
                    {"public_key_bytes": len(pair.public_key)},
                )
                if capability is None
                or capability.public_key_bytes is None
                or len(pair.public_key) == capability.public_key_bytes
                else (
                    TestStatus.FAILED,
                    f"expected public key of {capability.public_key_bytes} bytes, got {len(pair.public_key)}",
                    {},
                )
            ),
            timeout_seconds,
        )
    )
    shared, ciphertext = provider.encapsulate(family, parameter_set, pair.public_key)
    results.append(
        _run_case(
            f"kem-{parameter_set}-encapsulate",
            "encapsulation size check",
            family,
            parameter_set,
            Operation.ENCAPSULATE,
            lambda: (
                (
                    TestStatus.PASSED,
                    "ciphertext and shared secret produced",
                    {"ciphertext_bytes": len(ciphertext), "shared_secret_bytes": len(shared)},
                )
                if capability is None
                or capability.ciphertext_bytes is None
                or len(ciphertext) == capability.ciphertext_bytes
                else (
                    TestStatus.FAILED,
                    f"expected ciphertext of {capability.ciphertext_bytes} bytes, got {len(ciphertext)}",
                    {},
                )
            ),
            timeout_seconds,
        )
    )
    assert pair.private_key is not None
    private_key = pair.private_key

    def decapsulate_roundtrip() -> tuple[TestStatus, str, dict[str, object]]:
        recovered = provider.decapsulate(family, parameter_set, private_key, ciphertext)
        if hmac.compare_digest(shared, recovered):
            return (
                TestStatus.PASSED,
                "shared secrets match",
                {"shared_secret_bytes": len(recovered)},
            )
        return TestStatus.FAILED, "shared secrets differ", {}

    results.append(
        _run_case(
            f"kem-{parameter_set}-decapsulate",
            "encapsulation/decapsulation round-trip",
            family,
            parameter_set,
            Operation.DECAPSULATE,
            decapsulate_roundtrip,
            timeout_seconds,
        )
    )

    def tampered_ciphertext() -> tuple[TestStatus, str, dict[str, object]]:
        tampered = bytearray(ciphertext)
        tampered[0] ^= 0x01
        try:
            recovered = provider.decapsulate(family, parameter_set, private_key, bytes(tampered))
        except (ValueError, UnsupportedCapability) as exc:
            return TestStatus.PASSED, f"tampered ciphertext rejected: {type(exc).__name__}", {}
        if hmac.compare_digest(shared, recovered):
            return TestStatus.FAILED, "tampered ciphertext produced the original shared secret", {}
        return TestStatus.PASSED, "tampered ciphertext produced a different shared secret", {}

    results.append(
        _run_case(
            f"kem-{parameter_set}-tampered-ciphertext",
            "tampered ciphertext must not reproduce the original secret",
            family,
            parameter_set,
            Operation.DECAPSULATE,
            tampered_ciphertext,
            timeout_seconds,
        )
    )

    def truncated_ciphertext() -> tuple[TestStatus, str, dict[str, object]]:
        try:
            recovered = provider.decapsulate(family, parameter_set, private_key, ciphertext[:-1])
        except (ValueError, UnsupportedCapability) as exc:
            return TestStatus.PASSED, f"truncated ciphertext rejected: {type(exc).__name__}", {}
        if hmac.compare_digest(shared, recovered):
            return TestStatus.FAILED, "truncated ciphertext produced the original shared secret", {}
        return TestStatus.PASSED, "truncated ciphertext produced a different shared secret", {}

    results.append(
        _run_case(
            f"kem-{parameter_set}-truncated-ciphertext",
            "truncated ciphertext handling",
            family,
            parameter_set,
            Operation.DECAPSULATE,
            truncated_ciphertext,
            timeout_seconds,
        )
    )

    def invalid_public_key() -> tuple[TestStatus, str, dict[str, object]]:
        valid, reason = provider.validate_public_key(family, parameter_set, b"\x00" * 8)
        if valid:
            return TestStatus.FAILED, "short public key was accepted", {}
        return TestStatus.PASSED, f"short public key rejected: {reason}", {}

    results.append(
        _run_case(
            f"kem-{parameter_set}-invalid-public-key",
            "invalid public key rejection",
            family,
            parameter_set,
            Operation.KEYGEN,
            invalid_public_key,
            timeout_seconds,
        )
    )

    def seed_roundtrip() -> tuple[TestStatus, str, dict[str, object]]:
        seed = private_key
        derived = provider.keygen_from_seed(family, parameter_set, seed)
        if hmac.compare_digest(derived.public_key, pair.public_key):
            return TestStatus.PASSED, "deterministic key derivation reproduces public key", {}
        return TestStatus.FAILED, "deterministic key derivation produced a different public key", {}

    if capability is not None and capability.seed_bytes is not None:
        results.append(
            _run_case(
                f"kem-{parameter_set}-seed-roundtrip",
                "seed-based key derivation round-trip",
                family,
                parameter_set,
                Operation.KEYGEN,
                seed_roundtrip,
                timeout_seconds,
            )
        )
    return results


def _functional_signature(
    provider: Provider,
    family: str,
    parameter_set: str,
    config: ForgeConfig,
    timeout_seconds: float,
) -> list[TestCaseResult]:
    del config
    results: list[TestCaseResult] = []
    pair = provider.keygen(family, parameter_set)
    assert pair.private_key is not None
    signing_key = pair.private_key
    capability = provider.get_capability(family, parameter_set)
    message = b"pqc-forge functional test message"
    signature = provider.sign(family, parameter_set, signing_key, message)
    results.append(
        _run_case(
            f"sig-{parameter_set}-keygen",
            "key generation and size check",
            family,
            parameter_set,
            Operation.KEYGEN,
            lambda: (
                (
                    TestStatus.PASSED,
                    "key pair generated",
                    {"public_key_bytes": len(pair.public_key)},
                )
                if capability is None
                or capability.public_key_bytes is None
                or len(pair.public_key) == capability.public_key_bytes
                else (
                    TestStatus.FAILED,
                    f"expected public key of {capability.public_key_bytes} bytes, got {len(pair.public_key)}",
                    {},
                )
            ),
            timeout_seconds,
        )
    )
    results.append(
        _run_case(
            f"sig-{parameter_set}-sign",
            "signature generation and size check",
            family,
            parameter_set,
            Operation.SIGN,
            lambda: (
                (TestStatus.PASSED, "signature produced", {"signature_bytes": len(signature)})
                if capability is None
                or capability.signature_bytes is None
                or len(signature) == capability.signature_bytes
                else (
                    TestStatus.FAILED,
                    f"expected signature of {capability.signature_bytes} bytes, got {len(signature)}",
                    {},
                )
            ),
            timeout_seconds,
        )
    )

    def verify_valid() -> tuple[TestStatus, str, dict[str, object]]:
        if provider.verify(family, parameter_set, pair.public_key, message, signature):
            return TestStatus.PASSED, "valid signature accepted", {}
        return TestStatus.FAILED, "valid signature rejected", {}

    results.append(
        _run_case(
            f"sig-{parameter_set}-verify",
            "valid signature verification",
            family,
            parameter_set,
            Operation.VERIFY,
            verify_valid,
            timeout_seconds,
        )
    )

    def tampered_message() -> tuple[TestStatus, str, dict[str, object]]:
        if provider.verify(family, parameter_set, pair.public_key, message + b"!", signature):
            return TestStatus.FAILED, "signature verified for a modified message", {}
        return TestStatus.PASSED, "modified message rejected", {}

    results.append(
        _run_case(
            f"sig-{parameter_set}-tampered-message",
            "modified message rejection",
            family,
            parameter_set,
            Operation.VERIFY,
            tampered_message,
            timeout_seconds,
        )
    )

    def tampered_signature() -> tuple[TestStatus, str, dict[str, object]]:
        tampered = bytearray(signature)
        tampered[len(tampered) // 2] ^= 0x01
        if provider.verify(family, parameter_set, pair.public_key, message, bytes(tampered)):
            return TestStatus.FAILED, "modified signature accepted", {}
        return TestStatus.PASSED, "modified signature rejected", {}

    results.append(
        _run_case(
            f"sig-{parameter_set}-tampered-signature",
            "modified signature rejection",
            family,
            parameter_set,
            Operation.VERIFY,
            tampered_signature,
            timeout_seconds,
        )
    )

    def wrong_key() -> tuple[TestStatus, str, dict[str, object]]:
        other = provider.keygen(family, parameter_set)
        if provider.verify(family, parameter_set, other.public_key, message, signature):
            return TestStatus.FAILED, "signature verified under an unrelated public key", {}
        return TestStatus.PASSED, "unrelated public key rejected", {}

    results.append(
        _run_case(
            f"sig-{parameter_set}-wrong-key",
            "verification with an unrelated key",
            family,
            parameter_set,
            Operation.VERIFY,
            wrong_key,
            timeout_seconds,
        )
    )

    if provider.supports_context(family, parameter_set):
        context = b"pqc-forge-context"

        def context_positive() -> tuple[TestStatus, str, dict[str, object]]:
            contextual = provider.sign(family, parameter_set, signing_key, message, context=context)
            if provider.verify(
                family, parameter_set, pair.public_key, message, contextual, context=context
            ):
                return (
                    TestStatus.PASSED,
                    "context-bound signature accepted with matching context",
                    {},
                )
            return TestStatus.FAILED, "context-bound signature rejected with matching context", {}

        def context_negative() -> tuple[TestStatus, str, dict[str, object]]:
            contextual = provider.sign(family, parameter_set, signing_key, message, context=context)
            if provider.verify(
                family, parameter_set, pair.public_key, message, contextual, context=b"other"
            ):
                return (
                    TestStatus.FAILED,
                    "context-bound signature accepted with a different context",
                    {},
                )
            return TestStatus.PASSED, "mismatched context rejected", {}

        results.append(
            _run_case(
                f"sig-{parameter_set}-context-positive",
                "context string binding",
                family,
                parameter_set,
                Operation.VERIFY,
                context_positive,
                timeout_seconds,
            )
        )
        results.append(
            _run_case(
                f"sig-{parameter_set}-context-negative",
                "context string mismatch rejection",
                family,
                parameter_set,
                Operation.VERIFY,
                context_negative,
                timeout_seconds,
            )
        )

    def empty_message() -> tuple[TestStatus, str, dict[str, object]]:
        empty_signature = provider.sign(family, parameter_set, signing_key, b"")
        if provider.verify(family, parameter_set, pair.public_key, b"", empty_signature):
            return TestStatus.PASSED, "empty message signed and verified", {}
        return TestStatus.FAILED, "empty message signature rejected", {}

    results.append(
        _run_case(
            f"sig-{parameter_set}-empty-message",
            "empty message handling",
            family,
            parameter_set,
            Operation.VERIFY,
            empty_message,
            timeout_seconds,
        )
    )

    def invalid_public_key() -> tuple[TestStatus, str, dict[str, object]]:
        valid, reason = provider.validate_public_key(family, parameter_set, b"\x00" * 8)
        if valid:
            return TestStatus.FAILED, "short public key was accepted", {}
        return TestStatus.PASSED, f"short public key rejected: {reason}", {}

    results.append(
        _run_case(
            f"sig-{parameter_set}-invalid-public-key",
            "invalid public key rejection",
            family,
            parameter_set,
            Operation.KEYGEN,
            invalid_public_key,
            timeout_seconds,
        )
    )
    return results


def functional_limitations() -> list[str]:
    return [
        "Functional tests are self-consistency checks, not known-answer tests or certification.",
        "A provider that fails a functional test is reported as failing; results are never fabricated.",
        "Tests exercise the local provider build and do not establish side-channel resistance.",
        "Passing these tests does not prove that a deployment is configured correctly.",
        "Functional tests use a worker-thread timeout; a stuck native call cannot be forcibly "
        "terminated and may leave the process contaminated.",
    ]
