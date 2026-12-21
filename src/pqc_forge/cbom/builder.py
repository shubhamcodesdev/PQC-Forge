"""CycloneDX 1.6 CBOM builder from PQC-Forge reports.

Converts inventory, TLS, and migration reports into standardized CycloneDX 1.6
CBOM documents without fabricating missing cryptographic parameters.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from typing import Any

from .. import TOOL_NAME, __version__
from ..models import (
    CertificateInfo,
    FindingContext,
    MigrationReport,
    QuantumRisk,
    ScanFinding,
    ScanReport,
    TlsReport,
)
from ..util.platform import utc_now_iso
from .models import (
    CbomDocument,
    CdxAlgorithmProperties,
    CdxCertificateProperties,
    CdxCipherSuite,
    CdxComponent,
    CdxCryptoProperties,
    CdxDependency,
    CdxEvidence,
    CdxMetadata,
    CdxOccurrence,
    CdxProperty,
    CdxProtocolProperties,
    CdxRelatedCryptoMaterialProperties,
    CdxTools,
    CryptoFunction,
    CryptoMode,
    CryptoPrimitive,
)

_CBOM_NAMESPACE = uuid.UUID("c1b0a8f2-4c2f-4d8e-9b5a-7f1e3c4d5a6b")


@dataclass(frozen=True, slots=True)
class _KnownAlgorithmSpec:
    primitive: CryptoPrimitive
    oid: str | None = None
    parameter_set: str | None = None
    mode: CryptoMode | None = None
    crypto_functions: tuple[CryptoFunction, ...] | None = None
    classical_bits: int | None = None
    nist_pqc_level: int | None = None


# Strictly factual mappings for standardized/well-known primitives.
# Unknown or parameterized-without-size algorithms are NOT guessed.
_KNOWN_ALGORITHMS: dict[str, _KnownAlgorithmSpec] = {
    "ml-kem-512": _KnownAlgorithmSpec(
        primitive="kem",
        oid="2.16.840.1.101.3.4.4.1",
        parameter_set="512",
        crypto_functions=("keygen", "encapsulate", "decapsulate"),
        classical_bits=128,
        nist_pqc_level=1,
    ),
    "ml-kem-768": _KnownAlgorithmSpec(
        primitive="kem",
        oid="2.16.840.1.101.3.4.4.2",
        parameter_set="768",
        crypto_functions=("keygen", "encapsulate", "decapsulate"),
        classical_bits=192,
        nist_pqc_level=3,
    ),
    "ml-kem-1024": _KnownAlgorithmSpec(
        primitive="kem",
        oid="2.16.840.1.101.3.4.4.3",
        parameter_set="1024",
        crypto_functions=("keygen", "encapsulate", "decapsulate"),
        classical_bits=256,
        nist_pqc_level=5,
    ),
    "ml-kem": _KnownAlgorithmSpec(
        primitive="kem",
        crypto_functions=("keygen", "encapsulate", "decapsulate"),
    ),
    "ml-dsa-44": _KnownAlgorithmSpec(
        primitive="signature",
        oid="2.16.840.1.101.3.4.3.17",
        parameter_set="44",
        crypto_functions=("keygen", "sign", "verify"),
        classical_bits=128,
        nist_pqc_level=2,
    ),
    "ml-dsa-65": _KnownAlgorithmSpec(
        primitive="signature",
        oid="2.16.840.1.101.3.4.3.18",
        parameter_set="65",
        crypto_functions=("keygen", "sign", "verify"),
        classical_bits=192,
        nist_pqc_level=3,
    ),
    "ml-dsa-87": _KnownAlgorithmSpec(
        primitive="signature",
        oid="2.16.840.1.101.3.4.3.19",
        parameter_set="87",
        crypto_functions=("keygen", "sign", "verify"),
        classical_bits=256,
        nist_pqc_level=5,
    ),
    "ml-dsa": _KnownAlgorithmSpec(
        primitive="signature",
        crypto_functions=("keygen", "sign", "verify"),
    ),
    "slh-dsa": _KnownAlgorithmSpec(
        primitive="signature",
        crypto_functions=("keygen", "sign", "verify"),
    ),
    "rsa": _KnownAlgorithmSpec(
        primitive="pke",
        oid="1.2.840.113549.1.1.1",
        nist_pqc_level=0,
    ),
    "ecdsa": _KnownAlgorithmSpec(
        primitive="signature",
        oid="1.2.840.10045.2.1",
        crypto_functions=("keygen", "sign", "verify"),
        nist_pqc_level=0,
    ),
    "ecdh": _KnownAlgorithmSpec(
        primitive="key-agree",
        nist_pqc_level=0,
    ),
    "x25519": _KnownAlgorithmSpec(
        primitive="key-agree",
        oid="1.3.101.110",
        parameter_set="25519",
        classical_bits=128,
        nist_pqc_level=0,
    ),
    "x448": _KnownAlgorithmSpec(
        primitive="key-agree",
        oid="1.3.101.111",
        parameter_set="448",
        classical_bits=224,
        nist_pqc_level=0,
    ),
    "ed25519": _KnownAlgorithmSpec(
        primitive="signature",
        oid="1.3.101.112",
        parameter_set="25519",
        crypto_functions=("keygen", "sign", "verify"),
        classical_bits=128,
        nist_pqc_level=0,
    ),
    "ed448": _KnownAlgorithmSpec(
        primitive="signature",
        oid="1.3.101.113",
        parameter_set="448",
        crypto_functions=("keygen", "sign", "verify"),
        classical_bits=224,
        nist_pqc_level=0,
    ),
    "dsa": _KnownAlgorithmSpec(
        primitive="signature",
        oid="1.2.840.10040.4.1",
        nist_pqc_level=0,
    ),
    "dh": _KnownAlgorithmSpec(
        primitive="key-agree",
        nist_pqc_level=0,
    ),
    "aes": _KnownAlgorithmSpec(
        primitive="block-cipher",
    ),
    "aes-256-gcm": _KnownAlgorithmSpec(
        primitive="ae",
        oid="2.16.840.1.101.3.4.1.46",
        parameter_set="256",
        mode="gcm",
        crypto_functions=("encrypt", "decrypt"),
        classical_bits=256,
        nist_pqc_level=1,
    ),
    "sha-256": _KnownAlgorithmSpec(
        primitive="hash",
        oid="2.16.840.1.101.3.4.2.1",
        parameter_set="256",
        crypto_functions=("digest",),
        classical_bits=128,
        nist_pqc_level=1,
    ),
    "sha-384": _KnownAlgorithmSpec(
        primitive="hash",
        oid="2.16.840.1.101.3.4.2.2",
        parameter_set="384",
        crypto_functions=("digest",),
        classical_bits=192,
        nist_pqc_level=1,
    ),
    # Classical TLS curves / key-exchange groups
    "prime256v1": _KnownAlgorithmSpec(
        primitive="key-agree",
        oid="1.2.840.10045.3.1.7",
        parameter_set="256",
        classical_bits=128,
        nist_pqc_level=0,
    ),
    "secp256r1": _KnownAlgorithmSpec(
        primitive="key-agree",
        oid="1.2.840.10045.3.1.7",
        parameter_set="256",
        classical_bits=128,
        nist_pqc_level=0,
    ),
    "p-256": _KnownAlgorithmSpec(
        primitive="key-agree",
        oid="1.2.840.10045.3.1.7",
        parameter_set="256",
        classical_bits=128,
        nist_pqc_level=0,
    ),
    "secp384r1": _KnownAlgorithmSpec(
        primitive="key-agree",
        oid="1.3.132.0.34",
        parameter_set="384",
        classical_bits=192,
        nist_pqc_level=0,
    ),
    "p-384": _KnownAlgorithmSpec(
        primitive="key-agree",
        oid="1.3.132.0.34",
        parameter_set="384",
        classical_bits=192,
        nist_pqc_level=0,
    ),
    "secp521r1": _KnownAlgorithmSpec(
        primitive="key-agree",
        oid="1.3.132.0.35",
        parameter_set="521",
        classical_bits=256,
        nist_pqc_level=0,
    ),
    "p-521": _KnownAlgorithmSpec(
        primitive="key-agree",
        oid="1.3.132.0.35",
        parameter_set="521",
        classical_bits=256,
        nist_pqc_level=0,
    ),
    # TLS ML-KEM group spellings (without hyphens)
    "mlkem512": _KnownAlgorithmSpec(
        primitive="kem",
        oid="2.16.840.1.101.3.4.4.1",
        parameter_set="512",
        crypto_functions=("keygen", "encapsulate", "decapsulate"),
        classical_bits=128,
        nist_pqc_level=1,
    ),
    "mlkem768": _KnownAlgorithmSpec(
        primitive="kem",
        oid="2.16.840.1.101.3.4.4.2",
        parameter_set="768",
        crypto_functions=("keygen", "encapsulate", "decapsulate"),
        classical_bits=192,
        nist_pqc_level=3,
    ),
    "mlkem1024": _KnownAlgorithmSpec(
        primitive="kem",
        oid="2.16.840.1.101.3.4.4.3",
        parameter_set="1024",
        crypto_functions=("keygen", "encapsulate", "decapsulate"),
        classical_bits=256,
        nist_pqc_level=5,
    ),
    # Hybrid TLS key-exchange groups
    "x25519mlkem768": _KnownAlgorithmSpec(
        primitive="combiner",
        parameter_set="X25519MLKEM768",
        nist_pqc_level=3,
    ),
    "secp256r1mlkem768": _KnownAlgorithmSpec(
        primitive="combiner",
        parameter_set="SecP256r1MLKEM768",
        nist_pqc_level=3,
    ),
    "secp384r1mlkem1024": _KnownAlgorithmSpec(
        primitive="combiner",
        parameter_set="SecP384r1MLKEM1024",
        nist_pqc_level=5,
    ),
    "x25519kyber768draft00": _KnownAlgorithmSpec(
        primitive="combiner",
        parameter_set="X25519Kyber768Draft00",
    ),
}

_FAMILY_PRIMITIVE_FALLBACK: dict[str, CryptoPrimitive] = {
    "ml-kem": "kem",
    "ml-dsa": "signature",
    "slh-dsa": "signature",
    "rsa": "pke",
    "dsa": "signature",
    "ecdsa": "signature",
    "ecdh": "key-agree",
    "x25519": "key-agree",
    "x448": "key-agree",
    "dh": "key-agree",
    "ed25519": "signature",
    "ed448": "signature",
    "symmetric": "block-cipher",
    "hash": "hash",
    "unknown": "unknown",
}


def _slug(value: str) -> str:
    cleaned = re.sub(r"[^a-z0-9._-]+", "-", value.strip().lower()).strip("-")
    return cleaned or "unknown"


def _spec_for(algorithm: str, family: str) -> _KnownAlgorithmSpec:
    key = algorithm.strip().lower()
    if key in _KNOWN_ALGORITHMS:
        return _KNOWN_ALGORITHMS[key]
    if family in _KNOWN_ALGORITHMS:
        return _KNOWN_ALGORITHMS[family]
    return _KnownAlgorithmSpec(
        primitive=_FAMILY_PRIMITIVE_FALLBACK.get(family, "unknown"),
        nist_pqc_level=0 if family in {"rsa", "dsa", "ecdsa", "ecdh", "dh"} else None,
    )


def _merge_occurrence(
    occurrences: list[CdxOccurrence],
    seen: set[tuple[str, int | None, int | None]],
    occurrence: CdxOccurrence,
) -> None:
    key = (occurrence.location, occurrence.line, occurrence.offset)
    if key not in seen:
        seen.add(key)
        occurrences.append(occurrence)


def _finding_to_occurrence(finding: ScanFinding) -> CdxOccurrence:
    line_num = finding.line if finding.line >= 1 else None
    file_offset = finding.metadata.get("file_offset")
    if finding.metadata.get("detection_method") in {"elf", "pe", "macho"}:
        offset = int(file_offset) if isinstance(file_offset, int) and file_offset >= 0 else None
    else:
        offset = max(0, finding.column - 1) if line_num is not None else None
    return CdxOccurrence(
        location=finding.file,
        line=line_num,
        offset=offset,
        additional_context=f"rule={finding.rule_id}; evidence={finding.evidence}",
    )


def _add_inventory_components(
    scan_report: ScanReport,
    components_by_ref: dict[str, CdxComponent],
    occurrences_by_ref: dict[str, list[CdxOccurrence]],
    seen_occ_by_ref: dict[str, set[tuple[str, int | None, int | None]]],
    target_depends_on: set[str],
    incomplete_notes: list[str],
) -> None:
    for finding in scan_report.findings:
        if finding.suppressed:
            continue

        if finding.context is FindingContext.DEPENDENCY_MANIFEST:
            dep_ref = f"dep:{_slug(finding.file)}:{_slug(finding.algorithm)}"
            if dep_ref not in components_by_ref:
                components_by_ref[dep_ref] = CdxComponent(
                    type="library",
                    bom_ref=dep_ref,
                    name=f"{finding.algorithm} dependency reference",
                    description=f"Cryptographic dependency referenced in {finding.file}",
                    properties=[
                        CdxProperty(name="pqc-forge:context", value=finding.context.value),
                        CdxProperty(
                            name="pqc-forge:quantum_risk", value=finding.quantum_risk.value
                        ),
                        CdxProperty(name="pqc-forge:confidence", value=f"{finding.confidence:.2f}"),
                    ],
                )
                occurrences_by_ref[dep_ref] = []
                seen_occ_by_ref[dep_ref] = set()
            _merge_occurrence(
                occurrences_by_ref[dep_ref],
                seen_occ_by_ref[dep_ref],
                _finding_to_occurrence(finding),
            )
            target_depends_on.add(dep_ref)
            continue

        if finding.family.value == "tls" or "tls" in finding.algorithm.lower():
            proto_ref = f"crypto:proto:{_slug(finding.algorithm)}"
            if proto_ref not in components_by_ref:
                version: str | None = None
                if "1.3" in finding.algorithm or "1.3" in finding.evidence:
                    version = "1.3"
                elif "1.2" in finding.algorithm or "1.2" in finding.evidence:
                    version = "1.2"
                components_by_ref[proto_ref] = CdxComponent(
                    type="cryptographic-asset",
                    bom_ref=proto_ref,
                    name=finding.algorithm,
                    crypto_properties=CdxCryptoProperties(
                        asset_type="protocol",
                        protocol_properties=CdxProtocolProperties(type="tls", version=version),
                    ),
                    properties=[
                        CdxProperty(name="pqc-forge:rule_id", value=finding.rule_id),
                        CdxProperty(
                            name="pqc-forge:quantum_risk", value=finding.quantum_risk.value
                        ),
                        CdxProperty(name="pqc-forge:confidence", value=f"{finding.confidence:.2f}"),
                    ],
                )
                occurrences_by_ref[proto_ref] = []
                seen_occ_by_ref[proto_ref] = set()
            _merge_occurrence(
                occurrences_by_ref[proto_ref],
                seen_occ_by_ref[proto_ref],
                _finding_to_occurrence(finding),
            )
            target_depends_on.add(proto_ref)
            continue

        if finding.rule_id in {"classical.rsa.ssh", "classical.dsa.ssh"} or (
            "PRIVATE KEY" in finding.evidence
        ):
            mat_ref = f"crypto:mat:{_slug(finding.algorithm)}:{_slug(finding.rule_id)}"
            if mat_ref not in components_by_ref:
                mat_type = "private-key" if "PRIVATE KEY" in finding.evidence else "key"
                components_by_ref[mat_ref] = CdxComponent(
                    type="cryptographic-asset",
                    bom_ref=mat_ref,
                    name=f"{finding.algorithm} key material",
                    crypto_properties=CdxCryptoProperties(
                        asset_type="related-crypto-material",
                        related_crypto_material_properties=CdxRelatedCryptoMaterialProperties(
                            type=mat_type,
                        ),
                    ),
                    properties=[
                        CdxProperty(name="pqc-forge:rule_id", value=finding.rule_id),
                        CdxProperty(
                            name="pqc-forge:quantum_risk", value=finding.quantum_risk.value
                        ),
                    ],
                )
                occurrences_by_ref[mat_ref] = []
                seen_occ_by_ref[mat_ref] = set()
            _merge_occurrence(
                occurrences_by_ref[mat_ref],
                seen_occ_by_ref[mat_ref],
                _finding_to_occurrence(finding),
            )
            target_depends_on.add(mat_ref)
            continue

        alg_ref = f"crypto:alg:{_slug(finding.algorithm)}"
        if alg_ref not in components_by_ref:
            spec = _spec_for(finding.algorithm, finding.family.value)
            if spec.primitive == "unknown" or finding.quantum_risk is QuantumRisk.UNKNOWN:
                incomplete_notes.append(
                    f"{finding.algorithm} ({finding.file}:{finding.line}): incomplete or unrecognized algorithm metadata"
                )
            alg_props = CdxAlgorithmProperties(
                primitive=spec.primitive,
                parameter_set_identifier=spec.parameter_set,
                mode=spec.mode,
                crypto_functions=list(spec.crypto_functions) if spec.crypto_functions else None,
                classical_security_level=spec.classical_bits,
                nist_quantum_security_level=spec.nist_pqc_level,
            )
            components_by_ref[alg_ref] = CdxComponent(
                type="cryptographic-asset",
                bom_ref=alg_ref,
                name=finding.algorithm,
                crypto_properties=CdxCryptoProperties(
                    asset_type="algorithm",
                    oid=spec.oid,
                    algorithm_properties=alg_props,
                ),
                properties=[
                    CdxProperty(name="pqc-forge:family", value=finding.family.value),
                    CdxProperty(name="pqc-forge:quantum_risk", value=finding.quantum_risk.value),
                    CdxProperty(name="pqc-forge:confidence", value=f"{finding.confidence:.2f}"),
                ],
            )
            occurrences_by_ref[alg_ref] = []
            seen_occ_by_ref[alg_ref] = set()
        _merge_occurrence(
            occurrences_by_ref[alg_ref],
            seen_occ_by_ref[alg_ref],
            _finding_to_occurrence(finding),
        )
        target_depends_on.add(alg_ref)


def _add_cert_component(
    cert: CertificateInfo,
    endpoint: str,
    components_by_ref: dict[str, CdxComponent],
    dependencies_map: dict[str, set[str]],
    target_depends_on: set[str],
) -> str:
    cert_ref = f"crypto:cert:{cert.sha256_fingerprint[:16]}"
    sig_alg_ref = f"crypto:alg:{_slug(cert.signature_algorithm)}"
    if sig_alg_ref not in components_by_ref:
        spec = _spec_for(cert.signature_algorithm, "unknown")
        components_by_ref[sig_alg_ref] = CdxComponent(
            type="cryptographic-asset",
            bom_ref=sig_alg_ref,
            name=cert.signature_algorithm,
            crypto_properties=CdxCryptoProperties(
                asset_type="algorithm",
                oid=spec.oid,
                algorithm_properties=CdxAlgorithmProperties(
                    primitive=spec.primitive,
                    parameter_set_identifier=spec.parameter_set,
                    nist_quantum_security_level=spec.nist_pqc_level,
                ),
            ),
        )

    pub_alg_ref = f"crypto:alg:{_slug(cert.public_key_algorithm)}"
    if pub_alg_ref not in components_by_ref:
        spec = _spec_for(cert.public_key_algorithm, cert.public_key_algorithm.lower())
        components_by_ref[pub_alg_ref] = CdxComponent(
            type="cryptographic-asset",
            bom_ref=pub_alg_ref,
            name=cert.public_key_algorithm,
            crypto_properties=CdxCryptoProperties(
                asset_type="algorithm",
                oid=spec.oid,
                algorithm_properties=CdxAlgorithmProperties(
                    primitive=spec.primitive,
                    parameter_set_identifier=spec.parameter_set,
                    nist_quantum_security_level=spec.nist_pqc_level,
                ),
            ),
        )

    pub_key_ref = f"crypto:mat:pubkey:{cert.sha256_fingerprint[:16]}"
    if pub_key_ref not in components_by_ref:
        components_by_ref[pub_key_ref] = CdxComponent(
            type="cryptographic-asset",
            bom_ref=pub_key_ref,
            name=f"{cert.public_key_algorithm} public key ({cert.subject})",
            crypto_properties=CdxCryptoProperties(
                asset_type="related-crypto-material",
                related_crypto_material_properties=CdxRelatedCryptoMaterialProperties(
                    type="public-key",
                    size=cert.public_key_bits,
                    algorithm_ref=pub_alg_ref,
                ),
            ),
        )
    dependencies_map.setdefault(pub_key_ref, set()).add(pub_alg_ref)

    if cert_ref not in components_by_ref:
        components_by_ref[cert_ref] = CdxComponent(
            type="cryptographic-asset",
            bom_ref=cert_ref,
            name=cert.subject or f"Certificate {cert.sha256_fingerprint[:12]}",
            crypto_properties=CdxCryptoProperties(
                asset_type="certificate",
                certificate_properties=CdxCertificateProperties(
                    subject_name=cert.subject,
                    issuer_name=cert.issuer,
                    not_valid_before=cert.not_before,
                    not_valid_after=cert.not_after,
                    signature_algorithm_ref=sig_alg_ref,
                    subject_public_key_ref=pub_key_ref,
                    certificate_format="X.509",
                    certificate_extension="crt",
                ),
            ),
            evidence=CdxEvidence(occurrences=[CdxOccurrence(location=endpoint)]),
            properties=[
                CdxProperty(name="pqc-forge:sha256_fingerprint", value=cert.sha256_fingerprint),
                CdxProperty(name="pqc-forge:serial_hex", value=cert.serial_hex),
            ],
        )
    dependencies_map.setdefault(cert_ref, set()).update({sig_alg_ref, pub_key_ref})
    target_depends_on.add(cert_ref)
    return cert_ref


def _add_tls_components(
    tls_report: TlsReport,
    components_by_ref: dict[str, CdxComponent],
    dependencies_map: dict[str, set[str]],
    target_depends_on: set[str],
    incomplete_notes: list[str],
) -> None:
    endpoint = f"{tls_report.target}:{tls_report.port}"
    if not tls_report.connected:
        incomplete_notes.append(
            f"TLS endpoint {endpoint} did not connect; protocol details unavailable"
        )
        return

    proto_ref = f"crypto:proto:tls:{_slug(tls_report.target)}:{tls_report.port}"
    cipher_suites: list[CdxCipherSuite] | None = None
    proto_deps: set[str] = set()

    if tls_report.key_exchange_group:
        kex_ref = f"crypto:alg:{_slug(tls_report.key_exchange_group)}"
        if kex_ref not in components_by_ref:
            spec = _spec_for(tls_report.key_exchange_group, "unknown")
            if spec.primitive == "unknown":
                incomplete_notes.append(
                    f"TLS key exchange group {tls_report.key_exchange_group!r} could not be classified; primitive reported as unknown"
                )
            components_by_ref[kex_ref] = CdxComponent(
                type="cryptographic-asset",
                bom_ref=kex_ref,
                name=tls_report.key_exchange_group,
                crypto_properties=CdxCryptoProperties(
                    asset_type="algorithm",
                    oid=spec.oid,
                    algorithm_properties=CdxAlgorithmProperties(
                        primitive=spec.primitive,
                        parameter_set_identifier=spec.parameter_set,
                        classical_security_level=spec.classical_bits,
                        nist_quantum_security_level=spec.nist_pqc_level,
                    ),
                ),
            )
        proto_deps.add(kex_ref)

    if tls_report.cipher_suite:
        cipher_suites = [
            CdxCipherSuite(
                name=tls_report.cipher_suite,
                algorithms=sorted(proto_deps) if proto_deps else None,
            )
        ]

    version_text = tls_report.tls_version
    if version_text and version_text.upper().startswith("TLSV"):
        version_text = version_text[4:]

    tls_props = [
        CdxProperty(name="pqc-forge:endpoint", value=endpoint),
    ]
    if tls_report.hybrid_negotiated is not None:
        tls_props.append(
            CdxProperty(
                name="pqc-forge:hybrid_negotiated", value=str(tls_report.hybrid_negotiated).lower()
            )
        )
    if tls_report.pqc_negotiated is not None:
        tls_props.append(
            CdxProperty(
                name="pqc-forge:pqc_negotiated", value=str(tls_report.pqc_negotiated).lower()
            )
        )

    components_by_ref[proto_ref] = CdxComponent(
        type="cryptographic-asset",
        bom_ref=proto_ref,
        name=f"TLS endpoint {endpoint}",
        crypto_properties=CdxCryptoProperties(
            asset_type="protocol",
            protocol_properties=CdxProtocolProperties(
                type="tls",
                version=version_text,
                cipher_suites=cipher_suites,
            ),
        ),
        evidence=CdxEvidence(occurrences=[CdxOccurrence(location=endpoint)]),
        properties=tls_props,
    )
    target_depends_on.add(proto_ref)
    if proto_deps:
        dependencies_map.setdefault(proto_ref, set()).update(proto_deps)

    certs = list(tls_report.certificate_chain)
    if tls_report.certificate and not any(
        c.sha256_fingerprint == tls_report.certificate.sha256_fingerprint for c in certs
    ):
        certs.insert(0, tls_report.certificate)
    for cert in certs:
        cert_ref = _add_cert_component(
            cert,
            endpoint,
            components_by_ref,
            dependencies_map,
            target_depends_on,
        )
        dependencies_map.setdefault(proto_ref, set()).add(cert_ref)


def _add_migration_components(
    migration_report: MigrationReport,
    components_by_ref: dict[str, CdxComponent],
    target_depends_on: set[str],
    incomplete_notes: list[str],
) -> None:
    """Synthesize CBOM assets from MigrationReport summaries and HNDL assessments."""
    seen_algorithms: set[str] = set()
    added_any = False

    for assessment in migration_report.hndl_assessments:
        alg_name = assessment.algorithm
        seen_algorithms.add(alg_name.lower())
        is_tls = "tls" in alg_name.lower()
        ref = f"crypto:proto:{_slug(alg_name)}" if is_tls else f"crypto:alg:{_slug(alg_name)}"
        if ref not in components_by_ref:
            props = [
                CdxProperty(name="pqc-forge:source", value="migration-report"),
                CdxProperty(
                    name="pqc-forge:quantum_risk",
                    value=assessment.quantum_vulnerability.value,
                ),
                CdxProperty(name="pqc-forge:hndl_exposure", value=assessment.hndl_exposure.value),
                CdxProperty(name="pqc-forge:confidence", value=assessment.confidence.value),
            ]
            if assessment.evidence_refs:
                props.append(
                    CdxProperty(
                        name="pqc-forge:evidence_refs",
                        value=", ".join(assessment.evidence_refs[:10]),
                    )
                )
            if is_tls:
                version: str | None = None
                if "1.3" in alg_name:
                    version = "1.3"
                elif "1.2" in alg_name:
                    version = "1.2"
                components_by_ref[ref] = CdxComponent(
                    type="cryptographic-asset",
                    bom_ref=ref,
                    name=alg_name,
                    crypto_properties=CdxCryptoProperties(
                        asset_type="protocol",
                        protocol_properties=CdxProtocolProperties(type="tls", version=version),
                    ),
                    properties=props,
                )
            else:
                spec = _spec_for(alg_name, "unknown")
                components_by_ref[ref] = CdxComponent(
                    type="cryptographic-asset",
                    bom_ref=ref,
                    name=alg_name,
                    crypto_properties=CdxCryptoProperties(
                        asset_type="algorithm",
                        oid=spec.oid,
                        algorithm_properties=CdxAlgorithmProperties(
                            primitive=spec.primitive,
                            parameter_set_identifier=spec.parameter_set,
                            crypto_functions=(
                                list(spec.crypto_functions) if spec.crypto_functions else None
                            ),
                            classical_security_level=spec.classical_bits,
                            nist_quantum_security_level=spec.nist_pqc_level,
                        ),
                    ),
                    properties=props,
                )
        target_depends_on.add(ref)
        added_any = True

    for alg_name, count in sorted(migration_report.inventory_summary.by_algorithm.items()):
        if alg_name.lower() in seen_algorithms:
            continue
        is_tls = "tls" in alg_name.lower()
        ref = f"crypto:proto:{_slug(alg_name)}" if is_tls else f"crypto:alg:{_slug(alg_name)}"
        if ref not in components_by_ref:
            props = [
                CdxProperty(name="pqc-forge:source", value="migration-report"),
                CdxProperty(name="pqc-forge:observation_count", value=str(count)),
            ]
            if is_tls:
                version = "1.3" if "1.3" in alg_name else ("1.2" if "1.2" in alg_name else None)
                components_by_ref[ref] = CdxComponent(
                    type="cryptographic-asset",
                    bom_ref=ref,
                    name=alg_name,
                    crypto_properties=CdxCryptoProperties(
                        asset_type="protocol",
                        protocol_properties=CdxProtocolProperties(type="tls", version=version),
                    ),
                    properties=props,
                )
            else:
                spec = _spec_for(alg_name, "unknown")
                components_by_ref[ref] = CdxComponent(
                    type="cryptographic-asset",
                    bom_ref=ref,
                    name=alg_name,
                    crypto_properties=CdxCryptoProperties(
                        asset_type="algorithm",
                        oid=spec.oid,
                        algorithm_properties=CdxAlgorithmProperties(
                            primitive=spec.primitive,
                            parameter_set_identifier=spec.parameter_set,
                            crypto_functions=(
                                list(spec.crypto_functions) if spec.crypto_functions else None
                            ),
                            classical_security_level=spec.classical_bits,
                            nist_quantum_security_level=spec.nist_pqc_level,
                        ),
                    ),
                    properties=props,
                )
        target_depends_on.add(ref)
        added_any = True

    if added_any:
        incomplete_notes.append(
            "CBOM generated from MigrationReport lacks file/line discovery evidence because MigrationReport does not retain raw ScanFindings."
        )
    else:
        incomplete_notes.append(
            "MigrationReport contains no cryptographic asset details (no hndl_assessments or inventory_summary.by_algorithm); CBOM has no cryptographic-asset components."
        )


def build_cbom(
    *,
    scan_report: ScanReport | None = None,
    tls_report: TlsReport | None = None,
    migration_report: MigrationReport | None = None,
    deterministic: bool = True,
) -> CbomDocument:
    """Build a CycloneDX 1.6 CBOM document from one or more PQC-Forge reports."""
    if scan_report is None and tls_report is None and migration_report is None:
        raise ValueError("at least one report must be provided to build a CBOM")

    components_by_ref: dict[str, CdxComponent] = {}
    occurrences_by_ref: dict[str, list[CdxOccurrence]] = {}
    seen_occ_by_ref: dict[str, set[tuple[str, int | None, int | None]]] = {}
    dependencies_map: dict[str, set[str]] = {}
    target_depends_on: set[str] = set()
    incomplete_notes: list[str] = []

    target_name = "unknown-target"
    timestamp = utc_now_iso()

    if scan_report is not None:
        target_name = scan_report.target
        timestamp = scan_report.timestamp
        _add_inventory_components(
            scan_report,
            components_by_ref,
            occurrences_by_ref,
            seen_occ_by_ref,
            target_depends_on,
            incomplete_notes,
        )
        incomplete_notes.extend(scan_report.limitations)

    if tls_report is not None:
        if target_name == "unknown-target":
            target_name = f"{tls_report.target}:{tls_report.port}"
            timestamp = tls_report.timestamp
        _add_tls_components(
            tls_report,
            components_by_ref,
            dependencies_map,
            target_depends_on,
            incomplete_notes,
        )
        incomplete_notes.extend(tls_report.limitations)

    if migration_report is not None:
        if target_name == "unknown-target":
            target_name = migration_report.target
            timestamp = migration_report.timestamp
        if scan_report is None:
            _add_migration_components(
                migration_report,
                components_by_ref,
                target_depends_on,
                incomplete_notes,
            )
        incomplete_notes.extend(migration_report.limitations)

    # Attach sorted occurrences to each component.
    for ref, occs in occurrences_by_ref.items():
        if occs:
            sorted_occs = sorted(occs, key=lambda o: (o.location, o.line or 0, o.offset or 0))
            components_by_ref[ref].evidence = CdxEvidence(occurrences=sorted_occs)

    target_ref = f"app:{_slug(target_name)}"
    target_component = CdxComponent(
        type="application",
        bom_ref=target_ref,
        name=target_name,
    )

    sorted_components = [components_by_ref[key] for key in sorted(components_by_ref)]

    if target_depends_on:
        dependencies_map[target_ref] = target_depends_on
    sorted_deps = [
        CdxDependency(ref=ref, depends_on=sorted(dependencies_map[ref]))
        for ref in sorted(dependencies_map)
    ]

    meta_props: list[CdxProperty] = [
        CdxProperty(name="pqc-forge:deterministic", value=str(deterministic).lower()),
    ]
    if migration_report is not None:
        readiness_level = str(migration_report.readiness.get("level", "unknown"))
        meta_props.append(CdxProperty(name="pqc-forge:readiness_level", value=readiness_level))
        if migration_report.hndl_summary:
            meta_props.append(
                CdxProperty(
                    name="pqc-forge:hndl_max_exposure",
                    value=str(migration_report.hndl_summary.get("highest_exposure", "unknown")),
                )
            )
    for idx, note in enumerate(sorted(set(incomplete_notes))):
        meta_props.append(CdxProperty(name=f"pqc-forge:limitation:{idx}", value=note))

    if deterministic:
        digest_input = json.dumps(
            {
                "target": target_name,
                "components": [
                    c.model_dump(by_alias=True, exclude_none=True) for c in sorted_components
                ],
                "dependencies": [
                    d.model_dump(by_alias=True, exclude_none=True) for d in sorted_deps
                ],
            },
            sort_keys=True,
        )
        serial_uuid = uuid.uuid5(
            _CBOM_NAMESPACE, hashlib.sha256(digest_input.encode("utf-8")).hexdigest()
        )
    else:
        serial_uuid = uuid.uuid4()
        timestamp = utc_now_iso()

    return CbomDocument(
        serial_number=f"urn:uuid:{serial_uuid}",
        version=1,
        metadata=CdxMetadata(
            timestamp=timestamp,
            tools=CdxTools(
                components=[
                    CdxComponent(
                        type="application",
                        bom_ref="tool:pqc-forge",
                        name=TOOL_NAME,
                        version=__version__,
                    )
                ]
            ),
            component=target_component,
            properties=meta_props,
        ),
        components=sorted_components,
        dependencies=sorted_deps,
    )


def render_cbom_json(document: CbomDocument, *, pretty: bool = True) -> str:
    """Serialize a CBOM document to JSON."""
    payload = document.to_cdx_dict()
    if pretty:
        return json.dumps(payload, indent=2, sort_keys=True) + "\n"
    return json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n"


def cbom_from_report_dict(
    data: dict[str, Any],
    *,
    deterministic: bool = True,
) -> CbomDocument:
    """Build a CBOM from a parsed PQC-Forge JSON report dictionary."""
    report_type = data.get("report_type")
    if report_type == "inventory":
        return build_cbom(scan_report=ScanReport.model_validate(data), deterministic=deterministic)
    if report_type == "tls":
        return build_cbom(tls_report=TlsReport.model_validate(data), deterministic=deterministic)
    if report_type == "migration":
        return build_cbom(
            migration_report=MigrationReport.model_validate(data),
            deterministic=deterministic,
        )
    raise ValueError(f"report_type {report_type!r} cannot be converted to CBOM")
