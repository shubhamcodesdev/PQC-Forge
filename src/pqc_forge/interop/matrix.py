"""Cross-provider interoperability laboratory.

Shared secrets are compared in memory and never written to reports. A cell is
only marked passed when the consumer actually processes the producer's output
and the result matches. Unsupported combinations are reported separately from
interoperability failures.
"""

from __future__ import annotations

import hmac
import time
from itertools import product

from ..config import ForgeConfig
from ..errors import ForgeError, OperationTimeout, UnsupportedCapability
from ..logging import get_logger
from ..models import (
    InteropCell,
    InteropReport,
    InteropSummary,
    Operation,
    ProviderIndependence,
    TestStatus,
)
from ..providers.base import Provider, canonical_algorithm, canonical_parameter_set
from ..providers.registry import ProviderRegistry
from ..util.platform import platform_info, tool_metadata, utc_now_iso
from ..util.timing import run_with_timeout

log = get_logger("interop.matrix")

_OPENSSL_BACKED_PROVIDERS = frozenset({"cryptography", "openssl"})


def classify_provider_independence(
    producer: str, consumer: str
) -> tuple[ProviderIndependence, str]:
    """Classify whether a provider pair exercises independent implementations.

    ``cryptography`` uses OpenSSL through its bindings, and the OpenSSL CLI
    provider also relies on ``cryptography`` for some key-container conversion
    fallbacks. A ``cryptography`` <-> ``openssl`` cell therefore shares an
    implementation lineage and must not be described as independent.
    """
    if producer == consumer:
        return (
            ProviderIndependence.SELF,
            "the same provider produced and consumed the artifact; this is a round-trip check",
        )
    pair = {producer, consumer}
    if pair == _OPENSSL_BACKED_PROVIDERS:
        return (
            ProviderIndependence.SHARED_BACKEND,
            "both providers use OpenSSL libcrypto; the OpenSSL CLI provider also shares "
            "cryptography key-conversion fallbacks, so agreement is not independent validation",
        )
    if "liboqs" in pair and pair & _OPENSSL_BACKED_PROVIDERS:
        return (
            ProviderIndependence.INDEPENDENT,
            "liboqs supplies a separate PQC implementation from the OpenSSL-backed provider; "
            "shared utility or hash dependencies may still exist",
        )
    return (
        ProviderIndependence.UNKNOWN,
        "the implementation relationship between these providers is not established",
    )


def _cell(
    algorithm: str,
    parameter_set: str,
    operation: str,
    producer: str,
    consumer: str,
    status: TestStatus,
    detail: str,
    duration_ms: float,
    independence: ProviderIndependence = ProviderIndependence.UNKNOWN,
    independence_detail: str = "",
) -> InteropCell:
    return InteropCell(
        algorithm=algorithm,
        parameter_set=parameter_set,
        operation=operation,
        producer=producer,
        consumer=consumer,
        status=status,
        detail=detail,
        duration_ms=duration_ms,
        independence=independence,
        independence_detail=independence_detail,
    )


def _run_pair(
    producer: Provider,
    consumer: Provider,
    family: str,
    parameter_set: str,
    *,
    timeout_seconds: float,
) -> InteropCell:
    operation = "kem" if family == "ML-KEM" else "signature"
    start = time.perf_counter_ns()

    def execute() -> tuple[TestStatus, str]:
        keypair = producer.keygen(family, parameter_set)
        if keypair.encoding != "raw":
            return (
                TestStatus.UNSUPPORTED,
                f"producer key encoding {keypair.encoding!r} is not portable to the consumer",
            )
        if family == "ML-KEM":
            if keypair.private_key is None:
                return TestStatus.ERROR, "producer returned no private key"
            shared_producer, ciphertext = consumer.encapsulate(
                family, parameter_set, keypair.public_key
            )
            shared_consumer = producer.decapsulate(
                family, parameter_set, keypair.private_key, ciphertext
            )
            if hmac.compare_digest(shared_producer, shared_consumer):
                return TestStatus.PASSED, "shared secrets match in memory"
            return TestStatus.FAILED, "shared secrets differ"
        if keypair.private_key is None:
            return TestStatus.ERROR, "producer returned no private key"
        message = b"pqc-forge interoperability message"
        signature = producer.sign(family, parameter_set, keypair.private_key, message)
        if consumer.verify(family, parameter_set, keypair.public_key, message, signature):
            return TestStatus.PASSED, "signature verified by consumer"
        return TestStatus.FAILED, "signature rejected by consumer"

    try:
        status, detail = run_with_timeout(
            execute,
            timeout_seconds=timeout_seconds,
            description=f"interop {producer.name}->{consumer.name} {parameter_set}",
        )
    except OperationTimeout as exc:
        status, detail = TestStatus.ERROR, str(exc)
    except UnsupportedCapability as exc:
        status, detail = TestStatus.UNSUPPORTED, str(exc)
    except ForgeError as exc:
        status, detail = TestStatus.ERROR, str(exc)
    except Exception as exc:
        log.debug("interop pair failed: %s", type(exc).__name__)
        status, detail = TestStatus.ERROR, f"{type(exc).__name__}: {exc}"
    duration_ms = (time.perf_counter_ns() - start) / 1_000_000
    independence, independence_detail = classify_provider_independence(producer.name, consumer.name)
    return _cell(
        family,
        parameter_set,
        operation,
        producer.name,
        consumer.name,
        status,
        detail,
        duration_ms,
        independence,
        independence_detail,
    )


def run_interop(
    registry: ProviderRegistry,
    config: ForgeConfig,
    *,
    algorithms: list[str] | None = None,
    parameter_sets: list[str] | None = None,
) -> InteropReport:
    """Run a provider compatibility matrix for KEMs and signatures."""
    families = (
        [canonical_algorithm(value) for value in algorithms]
        if algorithms
        else [canonical_algorithm(value) for value in config.interop.algorithms]
    )
    available = registry.available()
    requested_parameters = (
        [canonical_parameter_set(value) for value in parameter_sets] if parameter_sets else None
    )
    cells: list[InteropCell] = []
    for family in families:
        if family == "ML-KEM":
            operation = Operation.ENCAPSULATE
            operations = (Operation.KEYGEN, Operation.ENCAPSULATE, Operation.DECAPSULATE)
        elif family in {"ML-DSA", "SLH-DSA"}:
            operation = Operation.SIGN
            operations = (Operation.KEYGEN, Operation.SIGN, Operation.VERIFY)
        else:
            continue
        parameters = requested_parameters or sorted(
            {
                capability.parameter_set
                for provider in available
                for capability in provider.capabilities()
                if capability.algorithm == family
            }
        )
        for parameter_set in parameters:
            producers = [
                provider
                for provider in available
                if provider.supports(family, parameter_set, operations[0])
            ]
            consumers = [
                provider
                for provider in available
                if provider.supports(family, parameter_set, operation)
            ]
            if not producers or not consumers:
                cells.append(
                    _cell(
                        family,
                        parameter_set,
                        "kem" if family == "ML-KEM" else "signature",
                        "none",
                        "none",
                        TestStatus.UNSUPPORTED,
                        "no provider advertises the required operations",
                        0.0,
                    )
                )
                continue
            pairs = list(product(producers, consumers))
            if not config.interop.include_self_interop:
                pairs = [(a, b) for a, b in pairs if a.name != b.name]
            for producer, consumer in pairs:
                cells.append(
                    _run_pair(
                        producer,
                        consumer,
                        family,
                        parameter_set,
                        timeout_seconds=config.interop.timeout_seconds,
                    )
                )
    summary = InteropSummary(total=len(cells))
    for cell in cells:
        if cell.status is TestStatus.PASSED:
            summary.passed += 1
            if cell.independence is ProviderIndependence.INDEPENDENT:
                summary.independent_passed += 1
            elif cell.independence is ProviderIndependence.SHARED_BACKEND:
                summary.shared_backend_passed += 1
            elif cell.independence is ProviderIndependence.SELF:
                summary.self_passed += 1
        elif cell.status is TestStatus.FAILED:
            summary.failed += 1
        elif cell.status is TestStatus.SKIPPED:
            summary.skipped += 1
        elif cell.status is TestStatus.UNSUPPORTED:
            summary.unsupported += 1
        else:
            summary.errors += 1

    if summary.independent_passed:
        claim = ProviderIndependence.INDEPENDENT.value
        statement = (
            "At least one passing cell used providers with separate PQC implementations. "
            "Agreement is evidence, not proof of correctness."
        )
    elif summary.shared_backend_passed:
        claim = ProviderIndependence.SHARED_BACKEND.value
        statement = (
            "Passing cross-provider cells share the OpenSSL libcrypto backend (and the OpenSSL "
            "CLI provider also shares cryptography key-conversion fallbacks). These results are "
            "not independent implementation validation."
        )
    elif summary.self_passed:
        claim = ProviderIndependence.SELF.value
        statement = (
            "Only self-interoperability passed. This is a round-trip consistency check, not "
            "independent validation."
        )
    else:
        claim = "none"
        statement = "No passing interoperability cells were observed."

    independence = {
        "claim": claim,
        "statement": statement,
        "independent_passed": summary.independent_passed,
        "shared_backend_passed": summary.shared_backend_passed,
        "self_passed": summary.self_passed,
        "shared_components": (
            ["OpenSSL libcrypto", "cryptography key-conversion fallbacks"]
            if summary.shared_backend_passed
            else []
        ),
    }
    limitations = [
        "Self-interoperability is a round-trip consistency check, not independent validation.",
        "Cross-provider cells require a portable key encoding; unsupported encodings are reported separately.",
        "Shared secrets are compared in memory only and are never persisted.",
        "Passing interoperability does not establish side-channel resistance or FIPS validation.",
        "Interoperability cells use a worker-thread timeout; a stuck native call cannot be forcibly "
        "terminated and may leave the process contaminated.",
        statement,
    ]
    if len(available) < 2:
        limitations.append(
            "Fewer than two providers are available; no independent cross-provider interoperability was observed."
        )
    return InteropReport(
        tool=tool_metadata(),
        timestamp=utc_now_iso(),
        platform=platform_info().to_dict(),
        providers=[provider.name for provider in available],
        cells=cells,
        summary=summary,
        independence=independence,
        limitations=limitations,
    )
