"""Controlled adversarial testing and deterministic in-process fuzzing.

These tests exercise malformed inputs against a selected local provider. They
do not attack external systems, and a rejection is not evidence that the
underlying mathematical construction is broken.
"""

from __future__ import annotations

import hashlib
import json
import random
import time
from dataclasses import dataclass

from ..config import ForgeConfig
from ..errors import ForgeError, OperationTimeout, UnsupportedCapability, WorkerCrashed
from ..logging import get_logger
from ..models import AdversarialCase, FuzzReport
from ..providers.base import KeyPair, Provider, canonical_algorithm, canonical_parameter_set
from ..util.platform import platform_info, tool_metadata, utc_now_iso
from ..util.process import ProcessWorker, supports_process_isolation
from ..util.timing import run_with_timeout

log = get_logger("adversarial.harness")


@dataclass(frozen=True, slots=True)
class _Outcome:
    outcome: str
    accepted: bool
    message: str


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _execute(
    function: object, timeout_seconds: float, description: str
) -> tuple[_Outcome, float, object]:
    start = time.perf_counter_ns()
    try:
        result: object = run_with_timeout(
            function,  # type: ignore[arg-type]
            timeout_seconds=timeout_seconds,
            description=description,
        )
    except OperationTimeout as exc:
        elapsed = (time.perf_counter_ns() - start) / 1_000_000
        return _Outcome("timeout", False, str(exc)), elapsed, None
    except (ValueError, UnsupportedCapability) as exc:
        elapsed = (time.perf_counter_ns() - start) / 1_000_000
        return _Outcome("rejected", False, f"{type(exc).__name__}: {exc}"), elapsed, None
    except ForgeError as exc:
        elapsed = (time.perf_counter_ns() - start) / 1_000_000
        return _Outcome("error", False, str(exc)), elapsed, None
    except Exception as exc:
        elapsed = (time.perf_counter_ns() - start) / 1_000_000
        return _Outcome("error", False, f"{type(exc).__name__}: {exc}"), elapsed, None
    elapsed = (time.perf_counter_ns() - start) / 1_000_000
    if isinstance(result, tuple) and len(result) == 2 and isinstance(result[0], bool):
        return (
            _Outcome("accepted" if result[0] else "rejected", result[0], str(result[1])),
            elapsed,
            result,
        )
    if isinstance(result, bool):
        return (
            _Outcome("accepted" if result else "rejected", result, "verification result"),
            elapsed,
            result,
        )
    return _Outcome("accepted", True, "operation completed"), elapsed, result


def _execute_worker(
    worker: ProcessWorker,
    operation: str,
    payload: dict[str, object],
    timeout_seconds: float,
    description: str,
) -> tuple[_Outcome, float, object]:
    start = time.perf_counter_ns()
    try:
        result: object = worker.call(
            operation,
            payload,
            timeout_seconds=timeout_seconds,
            description=description,
        )
    except OperationTimeout as exc:
        elapsed = (time.perf_counter_ns() - start) / 1_000_000
        return _Outcome("timeout", False, str(exc)), elapsed, None
    except WorkerCrashed as exc:
        elapsed = (time.perf_counter_ns() - start) / 1_000_000
        return _Outcome("crash", False, str(exc)), elapsed, None
    except (ValueError, UnsupportedCapability) as exc:
        elapsed = (time.perf_counter_ns() - start) / 1_000_000
        return _Outcome("rejected", False, f"{type(exc).__name__}: {exc}"), elapsed, None
    except ForgeError as exc:
        elapsed = (time.perf_counter_ns() - start) / 1_000_000
        return _Outcome("error", False, str(exc)), elapsed, None
    except Exception as exc:
        elapsed = (time.perf_counter_ns() - start) / 1_000_000
        return _Outcome("error", False, f"{type(exc).__name__}: {exc}"), elapsed, None
    elapsed = (time.perf_counter_ns() - start) / 1_000_000
    if isinstance(result, tuple) and len(result) == 2 and isinstance(result[0], bool):
        return (
            _Outcome("accepted" if result[0] else "rejected", result[0], str(result[1])),
            elapsed,
            result,
        )
    if isinstance(result, bool):
        return (
            _Outcome("accepted" if result else "rejected", result, "verification result"),
            elapsed,
            result,
        )
    return _Outcome("accepted", True, "operation completed"), elapsed, result


class _IsolatedRunner:
    """Route untrusted provider operations through a worker when available."""

    def __init__(self, provider: Provider, worker: ProcessWorker | None) -> None:
        self._provider = provider
        self._worker = worker

    @property
    def process_isolated(self) -> bool:
        return self._worker is not None

    def _invoke(
        self,
        operation: str,
        payload: dict[str, object],
        fallback: object,
        timeout_seconds: float,
        description: str,
    ) -> tuple[_Outcome, float, object]:
        if self._worker is not None:
            return _execute_worker(self._worker, operation, payload, timeout_seconds, description)
        return _execute(fallback, timeout_seconds, description)

    def decapsulate(
        self,
        family: str,
        parameter_set: str,
        private_key: bytes,
        ciphertext: bytes,
        timeout_seconds: float,
        description: str,
    ) -> tuple[_Outcome, float, object]:
        payload: dict[str, object] = {
            "algorithm": family,
            "parameter_set": parameter_set,
            "private_key": private_key,
            "ciphertext": ciphertext,
        }
        return self._invoke(
            "decapsulate",
            payload,
            lambda: self._provider.decapsulate(family, parameter_set, private_key, ciphertext),
            timeout_seconds,
            description,
        )

    def encapsulate(
        self,
        family: str,
        parameter_set: str,
        public_key: bytes,
        timeout_seconds: float,
        description: str,
    ) -> tuple[_Outcome, float, object]:
        payload: dict[str, object] = {
            "algorithm": family,
            "parameter_set": parameter_set,
            "public_key": public_key,
        }
        return self._invoke(
            "encapsulate",
            payload,
            lambda: self._provider.encapsulate(family, parameter_set, public_key),
            timeout_seconds,
            description,
        )

    def verify(
        self,
        family: str,
        parameter_set: str,
        public_key: bytes,
        message: bytes,
        signature: bytes,
        timeout_seconds: float,
        description: str,
        *,
        context: bytes | None = None,
    ) -> tuple[_Outcome, float, object]:
        payload: dict[str, object] = {
            "algorithm": family,
            "parameter_set": parameter_set,
            "public_key": public_key,
            "message": message,
            "signature": signature,
            "context": context,
        }
        return self._invoke(
            "verify",
            payload,
            lambda: self._provider.verify(
                family, parameter_set, public_key, message, signature, context=context
            ),
            timeout_seconds,
            description,
        )

    def sign(
        self,
        family: str,
        parameter_set: str,
        private_key: bytes,
        message: bytes,
        timeout_seconds: float,
        description: str,
        *,
        context: bytes | None = None,
    ) -> tuple[_Outcome, float, object]:
        payload: dict[str, object] = {
            "algorithm": family,
            "parameter_set": parameter_set,
            "private_key": private_key,
            "message": message,
            "context": context,
        }
        return self._invoke(
            "sign",
            payload,
            lambda: self._provider.sign(
                family, parameter_set, private_key, message, context=context
            ),
            timeout_seconds,
            description,
        )

    def validate_public_key(
        self,
        family: str,
        parameter_set: str,
        public_key: bytes,
        timeout_seconds: float,
        description: str,
    ) -> tuple[_Outcome, float, bool, str]:
        payload: dict[str, object] = {
            "algorithm": family,
            "parameter_set": parameter_set,
            "public_key": public_key,
        }
        outcome, elapsed, result = self._invoke(
            "validate_public_key",
            payload,
            lambda: self._provider.validate_public_key(family, parameter_set, public_key),
            timeout_seconds,
            description,
        )
        if self._worker is not None and isinstance(result, dict):
            return (
                outcome,
                elapsed,
                bool(result.get("valid", False)),
                str(result.get("reason", "")),
            )
        if isinstance(result, tuple) and len(result) == 2:
            return outcome, elapsed, bool(result[0]), str(result[1])
        return outcome, elapsed, False, outcome.message


def _create_worker(
    provider: Provider, config: ForgeConfig
) -> tuple[ProcessWorker | None, str | None]:
    if not config.adversarial.process_isolation:
        return None, "process isolation is disabled by configuration"
    if not supports_process_isolation(provider.name):
        return None, f"provider {provider.name!r} cannot be reconstructed in a worker"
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
            description="worker ping",
        )
    except Exception as exc:
        if worker is not None:
            worker.close()
        return None, f"process isolation unavailable: {type(exc).__name__}: {exc}"
    return worker, None


def _case(
    case_id: str,
    name: str,
    family: str,
    parameter_set: str,
    operation: str,
    input_class: str,
    outcome: _Outcome,
    elapsed_ms: float,
    artifact: bytes | None,
) -> AdversarialCase:
    return AdversarialCase(
        id=case_id,
        name=name,
        algorithm=family,
        parameter_set=parameter_set,
        operation=operation,
        input_class=input_class,
        outcome=outcome.outcome,
        accepted=outcome.accepted,
        message=outcome.message[:500],
        duration_ms=elapsed_ms,
        artifact_sha256=_sha256(artifact) if artifact is not None else None,
    )


def _kem_negative_cases(
    provider: Provider,
    runner: _IsolatedRunner,
    family: str,
    parameter_set: str,
    config: ForgeConfig,
) -> tuple[list[AdversarialCase], list[str], KeyPair, bytes, bytes]:
    pair = provider.keygen(family, parameter_set)
    assert pair.private_key is not None
    valid_secret, valid_ciphertext = provider.encapsulate(family, parameter_set, pair.public_key)
    timeout = config.adversarial.timeout_seconds
    cases: list[AdversarialCase] = []
    findings: list[str] = []

    variants: list[tuple[str, bytes]] = [
        ("empty", b""),
        ("one-byte", b"\x00"),
        ("truncated-half", valid_ciphertext[: len(valid_ciphertext) // 2]),
        ("truncated-last-byte", valid_ciphertext[:-1]),
        ("all-zero", b"\x00" * len(valid_ciphertext)),
        ("all-ff", b"\xff" * len(valid_ciphertext)),
        ("random-32", random.Random(config.adversarial.seed).randbytes(32)),
        ("oversized", valid_ciphertext + b"\x00"),
    ]
    for position in (0, len(valid_ciphertext) // 2, len(valid_ciphertext) - 1):
        mutated = bytearray(valid_ciphertext)
        mutated[position] ^= 0x80
        variants.append((f"bit-flip-{position}", bytes(mutated)))

    for name, data in variants:
        outcome, elapsed, secret = runner.decapsulate(
            family,
            parameter_set,
            pair.private_key,
            data,
            timeout,
            f"decapsulate {name}",
        )
        if outcome.outcome == "accepted":
            if isinstance(secret, bytes) and secret == valid_secret:
                findings.append(
                    f"malformed ciphertext ({name}) reproduced the original shared secret"
                )
                outcome = _Outcome("accepted", True, "malformed ciphertext reproduced the secret")
            elif isinstance(secret, bytes):
                outcome = _Outcome("implicit-rejection", True, "different secret returned")
            else:
                outcome = _Outcome("error", False, "provider returned no shared secret")
        cases.append(
            _case(
                f"kem-negative-{name}",
                f"malformed ciphertext: {name}",
                family,
                parameter_set,
                "decapsulate",
                name,
                outcome,
                elapsed,
                data,
            )
        )

    public_key_variants: list[tuple[str, bytes]] = [
        ("empty", b""),
        ("truncated", pair.public_key[: max(1, len(pair.public_key) // 2)]),
        ("all-zero", b"\x00" * len(pair.public_key)),
        ("all-ff", b"\xff" * len(pair.public_key)),
        ("oversized", pair.public_key + b"\x00"),
    ]
    for name, data in public_key_variants:
        outcome, elapsed, valid, reason = runner.validate_public_key(
            family, parameter_set, data, timeout, f"public key {name}"
        )
        if outcome.outcome in {"timeout", "crash", "error"}:
            pass
        elif valid:
            encapsulate_outcome, encapsulate_elapsed, _ = runner.encapsulate(
                family, parameter_set, data, timeout, f"public key {name} encapsulate"
            )
            elapsed += encapsulate_elapsed
            if encapsulate_outcome.outcome == "accepted":
                outcome = _Outcome("accepted", True, "malformed public key accepted")
            else:
                outcome = encapsulate_outcome
        else:
            outcome = _Outcome("rejected", False, reason)
        if outcome.accepted and name in {"empty", "truncated", "oversized"}:
            findings.append(f"malformed public key ({name}) was accepted")
        elif outcome.accepted:
            outcome = _Outcome(
                "accepted",
                True,
                "same-length byte pattern accepted; provider does not perform full key validation",
            )
        cases.append(
            _case(
                f"kem-public-key-{name}",
                f"malformed public key: {name}",
                family,
                parameter_set,
                "encapsulate",
                name,
                outcome,
                elapsed,
                data,
            )
        )
    return cases, findings, pair, valid_secret, valid_ciphertext


def _signature_negative_cases(
    provider: Provider,
    runner: _IsolatedRunner,
    family: str,
    parameter_set: str,
    config: ForgeConfig,
) -> tuple[list[AdversarialCase], list[str], KeyPair, bytes, bytes]:
    pair = provider.keygen(family, parameter_set)
    assert pair.private_key is not None
    message = b"pqc-forge adversarial test message"
    valid_signature = provider.sign(family, parameter_set, pair.private_key, message)
    timeout = config.adversarial.timeout_seconds
    cases: list[AdversarialCase] = []
    findings: list[str] = []

    variants: list[tuple[str, bytes]] = [
        ("empty", b""),
        ("one-byte", b"\x00"),
        ("truncated-half", valid_signature[: len(valid_signature) // 2]),
        ("truncated-last-byte", valid_signature[:-1]),
        ("all-zero", b"\x00" * len(valid_signature)),
        ("all-ff", b"\xff" * len(valid_signature)),
        ("random", random.Random(config.adversarial.seed).randbytes(len(valid_signature))),
        ("oversized", valid_signature + b"\x00"),
    ]
    for position in (0, len(valid_signature) // 2, len(valid_signature) - 1):
        mutated = bytearray(valid_signature)
        mutated[position] ^= 0x80
        variants.append((f"bit-flip-{position}", bytes(mutated)))

    for name, signature in variants:
        outcome, elapsed, _ = runner.verify(
            family,
            parameter_set,
            pair.public_key,
            message,
            signature,
            timeout,
            f"verify signature {name}",
        )
        if outcome.accepted:
            findings.append(f"malformed signature ({name}) was accepted")
        cases.append(
            _case(
                f"sig-negative-{name}",
                f"malformed signature: {name}",
                family,
                parameter_set,
                "verify",
                name,
                outcome,
                elapsed,
                signature,
            )
        )

    message_variants: list[tuple[str, bytes]] = [
        ("empty", b""),
        ("modified", message + b"!"),
        ("large", b"A" * 1_000_000),
    ]
    for name, altered in message_variants:
        outcome, elapsed, _ = runner.verify(
            family,
            parameter_set,
            pair.public_key,
            altered,
            valid_signature,
            timeout,
            f"verify message {name}",
        )
        if outcome.accepted:
            findings.append(f"signature verified for unexpected message ({name})")
        cases.append(
            _case(
                f"sig-message-{name}",
                f"message variation: {name}",
                family,
                parameter_set,
                "verify",
                name,
                outcome,
                elapsed,
                altered,
            )
        )

    other = provider.keygen(family, parameter_set)
    outcome, elapsed, _ = runner.verify(
        family,
        parameter_set,
        other.public_key,
        message,
        valid_signature,
        timeout,
        "verify with unrelated key",
    )
    if outcome.accepted:
        findings.append("valid signature verified under an unrelated public key")
    cases.append(
        _case(
            "sig-wrong-key",
            "verification with an unrelated public key",
            family,
            parameter_set,
            "verify",
            "wrong-key",
            outcome,
            elapsed,
            None,
        )
    )

    if provider.supports_context(family, parameter_set):
        context = b"c" * 255
        contextual = provider.sign(
            family, parameter_set, pair.private_key, message, context=context
        )
        outcome, elapsed, _ = runner.verify(
            family,
            parameter_set,
            pair.public_key,
            message,
            contextual,
            timeout,
            "verify maximum context",
            context=context,
        )
        if not outcome.accepted:
            findings.append("valid signature with a 255-byte context was rejected")
        cases.append(
            _case(
                "sig-context-max",
                "maximum-length context string",
                family,
                parameter_set,
                "verify",
                "context-255",
                outcome,
                elapsed,
                None,
            )
        )
        outcome, elapsed, _ = runner.sign(
            family,
            parameter_set,
            pair.private_key,
            message,
            timeout,
            "sign oversized context",
            context=b"c" * 256,
        )
        if outcome.accepted:
            findings.append("provider accepted an oversized context string")
        cases.append(
            _case(
                "sig-context-oversized",
                "oversized context string",
                family,
                parameter_set,
                "sign",
                "context-256",
                outcome,
                elapsed,
                None,
            )
        )
    return cases, findings, pair, message, valid_signature


def run_adversarial_suite(
    provider: Provider,
    algorithm: str,
    parameter_set: str,
    config: ForgeConfig,
) -> FuzzReport:
    """Run a deterministic set of malformed-input tests."""
    family = canonical_algorithm(algorithm)
    parameter = canonical_parameter_set(parameter_set)
    if provider.get_capability(family, parameter) is None:
        raise UnsupportedCapability(
            f"provider {provider.name!r} does not support {family} {parameter}"
        )
    worker, isolation_note = _create_worker(provider, config)
    runner = _IsolatedRunner(provider, worker)
    try:
        if family == "ML-KEM":
            cases, findings, _pair, _secret, _ciphertext = _kem_negative_cases(
                provider, runner, family, parameter, config
            )
        elif family in {"ML-DSA", "SLH-DSA"}:
            cases, findings, _pair, _message, _signature = _signature_negative_cases(
                provider, runner, family, parameter, config
            )
        else:
            raise UnsupportedCapability(f"adversarial testing does not support {family}")
    finally:
        if worker is not None:
            worker.close()

    timeouts = sum(1 for case in cases if case.outcome == "timeout")
    crashes = sum(1 for case in cases if case.outcome == "crash")
    errors = sum(1 for case in cases if case.outcome == "error")
    limitations = adversarial_limitations(process_isolated=runner.process_isolated)
    if isolation_note is not None:
        limitations.append(isolation_note)
    if errors:
        limitations.append(f"{errors} provider errors occurred")
    if crashes:
        limitations.append(f"{crashes} worker crashes occurred; the worker was restarted")
    return FuzzReport(
        tool=tool_metadata(),
        timestamp=utc_now_iso(),
        platform=platform_info().to_dict(),
        provider=provider.name,
        algorithm=family,
        parameter_set=parameter,
        engine="deterministic-negative-tests",
        seed=config.adversarial.seed,
        iterations=len(cases),
        configuration=config.adversarial.model_dump(mode="json"),
        cases=cases,
        crashes=crashes,
        timeouts=timeouts,
        findings=findings,
        limitations=limitations,
    )


def run_fuzz(
    provider: Provider,
    algorithm: str,
    parameter_set: str,
    *,
    operation: str,
    config: ForgeConfig,
    iterations: int | None = None,
    seed: int | None = None,
    engine: str = "builtin",
) -> FuzzReport:
    """Run a deterministic mutational fuzz campaign against a local provider."""
    if engine == "atheris":
        raise UnsupportedCapability(
            "Atheris is not available in this environment; use --engine builtin or install "
            "the optional 'fuzz' extra on Linux"
        )
    if engine not in {"builtin", "auto"}:
        raise UnsupportedCapability(f"unknown fuzz engine: {engine}")
    family = canonical_algorithm(algorithm)
    parameter = canonical_parameter_set(parameter_set)
    if provider.get_capability(family, parameter) is None:
        raise UnsupportedCapability(
            f"provider {provider.name!r} does not support {family} {parameter}"
        )
    iterations = iterations or config.adversarial.max_iterations
    seed = config.adversarial.seed if seed is None else seed
    rng = random.Random(seed)
    timeout = config.adversarial.timeout_seconds
    capability = provider.get_capability(family, parameter)
    assert capability is not None
    seed_length = capability.seed_bytes or 32
    deterministic_seed = _deterministic_bytes(seed, f"keygen-{family}-{parameter}", seed_length)
    try:
        pair = provider.keygen_from_seed(family, parameter, deterministic_seed)
    except UnsupportedCapability:
        pair = provider.keygen(family, parameter)
    assert pair.private_key is not None
    private_key = pair.private_key

    worker, isolation_note = _create_worker(provider, config)
    runner = _IsolatedRunner(provider, worker)
    try:
        if family == "ML-KEM" and operation == "decapsulate":
            valid_secret, valid_ciphertext = provider.encapsulate(
                family, parameter, pair.public_key
            )

            def execute(data: bytes, description: str) -> tuple[_Outcome, float]:
                outcome, elapsed, secret = runner.decapsulate(
                    family, parameter, private_key, data, timeout, description
                )
                if outcome.outcome == "accepted":
                    if isinstance(secret, bytes) and secret == valid_secret:
                        outcome = _Outcome("accepted", True, "original secret reproduced")
                    elif isinstance(secret, bytes):
                        outcome = _Outcome("implicit-rejection", True, "different secret returned")
                    else:
                        outcome = _Outcome("error", False, "provider returned no shared secret")
                return outcome, elapsed

            seeds = [
                b"",
                b"\x00" * len(valid_ciphertext),
                _deterministic_bytes(seed, "kem-base", len(valid_ciphertext)),
            ]
            artifact_kind = "ciphertext"
        elif family in {"ML-DSA", "SLH-DSA"} and operation == "verify":
            message = b"pqc-forge fuzz message"
            valid_signature = provider.sign(family, parameter, pair.private_key, message)

            def execute(data: bytes, description: str) -> tuple[_Outcome, float]:
                outcome, elapsed, valid = runner.verify(
                    family, parameter, pair.public_key, message, data, timeout, description
                )
                if outcome.outcome == "accepted":
                    accepted = bool(valid)
                    outcome = _Outcome(
                        "accepted" if accepted else "rejected", accepted, "verification result"
                    )
                return outcome, elapsed

            seeds = [
                b"",
                b"\x00" * len(valid_signature),
                _deterministic_bytes(seed, "signature-base", len(valid_signature)),
            ]
            artifact_kind = "signature"
        else:
            raise UnsupportedCapability(
                f"fuzz target {operation!r} is not supported for {family}; "
                "use decapsulate for ML-KEM or verify for signatures"
            )

        cases: list[AdversarialCase] = []
        findings: list[str] = []
        timeouts = 0
        crashes = 0
        errors = 0
        artifact_dir = config.adversarial.corpus_dir / "artifacts" / f"{family}-{parameter}-{seed}"
        for index in range(iterations):
            base = seeds[index % len(seeds)]
            data = _mutate(base, rng, config.adversarial.max_input_size_bytes)
            outcome, elapsed = execute(data, f"fuzz {operation} iteration {index}")
            if outcome.outcome == "timeout":
                timeouts += 1
            elif outcome.outcome == "crash":
                crashes += 1
            elif outcome.outcome == "error":
                errors += 1
            if outcome.outcome in {"timeout", "crash", "error"}:
                artifact_dir.mkdir(parents=True, exist_ok=True)
                artifact = artifact_dir / f"{index:06d}-{_sha256(data)[:16]}.json"
                artifact.write_text(
                    json.dumps(
                        {
                            "algorithm": family,
                            "parameter_set": parameter,
                            "operation": operation,
                            "iteration": index,
                            "seed": seed,
                            "input_class": artifact_kind,
                            "input_hex": data.hex(),
                            "input_sha256": _sha256(data),
                            "outcome": outcome.outcome,
                            "message": outcome.message,
                        },
                        indent=2,
                        sort_keys=True,
                    )
                    + "\n",
                    encoding="utf-8",
                )
                findings.append(f"{outcome.outcome} at iteration {index} ({artifact.name})")
            cases.append(
                AdversarialCase(
                    id=f"fuzz-{index}",
                    name=f"mutation {index}",
                    algorithm=family,
                    parameter_set=parameter,
                    operation=operation,
                    input_class=artifact_kind,
                    outcome=outcome.outcome,
                    accepted=outcome.accepted,
                    message=outcome.message[:300],
                    duration_ms=elapsed,
                    artifact_sha256=_sha256(data),
                )
            )
            if outcome.outcome == "accepted" and outcome.message == "original secret reproduced":
                findings.append(
                    f"malformed ciphertext reproduced the original secret at iteration {index}"
                )
    finally:
        if worker is not None:
            worker.close()

    limitations = adversarial_limitations(process_isolated=runner.process_isolated)
    if isolation_note is not None:
        limitations.append(isolation_note)
    if errors:
        limitations.append(f"{errors} unexpected provider errors occurred")
    if crashes:
        limitations.append(f"{crashes} worker crashes occurred; the worker was restarted")
    return FuzzReport(
        tool=tool_metadata(),
        timestamp=utc_now_iso(),
        platform=platform_info().to_dict(),
        provider=provider.name,
        algorithm=family,
        parameter_set=parameter,
        engine="builtin-mutational",
        seed=seed,
        iterations=iterations,
        configuration=config.adversarial.model_dump(mode="json"),
        cases=cases,
        crashes=crashes,
        timeouts=timeouts,
        findings=findings,
        limitations=limitations,
    )


def _deterministic_bytes(seed: int, label: str, length: int) -> bytes:
    """Derive stable bytes for reproducible fuzz seeds and key generation."""
    output = bytearray()
    counter = 0
    while len(output) < length:
        output.extend(hashlib.sha256(f"{seed}:{label}:{counter}".encode()).digest())
        counter += 1
    return bytes(output[:length])


def _mutate(base: bytes, rng: random.Random, max_size: int) -> bytes:
    """Apply one or more deterministic structural mutations."""
    data = bytearray(base)
    strategy = rng.randrange(6)
    if strategy == 0 and data:
        for _ in range(rng.randint(1, 8)):
            position = rng.randrange(len(data))
            data[position] ^= 1 << rng.randrange(8)
    elif strategy == 1 and data:
        del data[rng.randrange(len(data)) :]
    elif strategy == 2:
        extra = rng.randbytes(rng.randint(1, min(256, max_size)))
        data.extend(extra)
    elif strategy == 3 and data:
        start = rng.randrange(len(data))
        length = rng.randint(1, max(1, len(data) - start))
        data[start : start + length] = rng.randbytes(length)
    elif strategy == 4 and data:
        start = rng.randrange(len(data))
        length = rng.randint(1, max(1, len(data) - start))
        data[start : start + length] = b"\x00" * length
    else:
        data = bytearray(rng.randbytes(rng.randint(0, min(512, max_size))))
    return bytes(data[:max_size])


def adversarial_limitations(*, process_isolated: bool = True) -> list[str]:
    limitations = [
        "Malformed-input testing does not break or disprove the underlying cryptographic construction.",
        "In-process testing cannot detect all native memory-safety faults; native providers should also be fuzzed externally.",
        "A rejection is expected behavior for most malformed inputs and is not itself a security finding.",
        "Tests target only the explicitly selected local provider and parameter set.",
    ]
    if process_isolated:
        limitations.append(
            "Untrusted provider operations run in a separate worker process; a timeout or "
            "crash kills the worker process tree and the next operation starts a fresh worker."
        )
    else:
        limitations.append(
            "Timeout handling uses a worker thread; a stuck native operation may not be forcibly "
            "terminated and the process may remain contaminated."
        )
    return limitations
