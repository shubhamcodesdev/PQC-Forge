"""CycloneDX 1.6 CBOM schema and semantic validator."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from ..errors import ReportError
from .models import CYCLONEDX_BOM_FORMAT, CYCLONEDX_SPEC_VERSION, CbomDocument

_URN_UUID_RE = re.compile(
    r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_OID_RE = re.compile(r"^[0-2](?:\.(?:0|[1-9][0-9]*))*$")
_BOM_LINK_RE = re.compile(
    r"^urn:cdx:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/[1-9][0-9]*#.+$",
    re.IGNORECASE,
)


def _is_valid_ref(ref: str, seen_refs: set[str]) -> bool:
    if not ref:
        return False
    if ref in seen_refs:
        return True
    return bool(_BOM_LINK_RE.match(ref))


@dataclass(frozen=True, slots=True)
class CbomValidationResult:
    """Structured outcome of validating a CycloneDX 1.6 CBOM document."""

    valid: bool
    spec_version: str | None
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    component_count: int = 0
    cryptographic_asset_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "spec_version": self.spec_version,
            "errors": self.errors,
            "warnings": self.warnings,
            "component_count": self.component_count,
            "cryptographic_asset_count": self.cryptographic_asset_count,
        }


def validate_cbom(data: Any) -> CbomValidationResult:
    """Validate a parsed JSON object against CycloneDX 1.6 CBOM rules."""
    if not isinstance(data, dict):
        return CbomValidationResult(
            valid=False,
            spec_version=None,
            errors=["CBOM document must be a JSON object"],
        )

    errors: list[str] = []
    warnings: list[str] = []

    bom_format = data.get("bomFormat")
    spec_version = data.get("specVersion")
    if bom_format != CYCLONEDX_BOM_FORMAT:
        errors.append(f"bomFormat must be {CYCLONEDX_BOM_FORMAT!r}, got {bom_format!r}")
    if spec_version != CYCLONEDX_SPEC_VERSION:
        errors.append(f"specVersion must be {CYCLONEDX_SPEC_VERSION!r}, got {spec_version!r}")

    serial_number = data.get("serialNumber")
    if not isinstance(serial_number, str) or not _URN_UUID_RE.match(serial_number):
        errors.append("serialNumber must be a valid 'urn:uuid:<uuid>' string")

    try:
        doc = CbomDocument.model_validate(data)
    except ValidationError as exc:
        for issue in exc.errors():
            loc = ".".join(str(part) for part in issue["loc"])
            errors.append(f"{loc}: {issue['msg']}")
        return CbomValidationResult(
            valid=False,
            spec_version=str(spec_version) if spec_version is not None else None,
            errors=errors,
            warnings=warnings,
        )

    seen_refs: set[str] = set()
    if doc.metadata.component is not None:
        seen_refs.add(doc.metadata.component.bom_ref)

    crypto_count = 0
    for idx, comp in enumerate(doc.components):
        if comp.bom_ref in seen_refs:
            errors.append(f"components[{idx}]: duplicate bom-ref {comp.bom_ref!r}")
        seen_refs.add(comp.bom_ref)

        if comp.type == "cryptographic-asset":
            crypto_count += 1
            if comp.crypto_properties is None:
                errors.append(
                    f"components[{idx}] ({comp.bom_ref}): cryptographic-asset requires cryptoProperties"
                )
                continue
            cp = comp.crypto_properties
            if cp.oid is not None and not _OID_RE.match(cp.oid):
                errors.append(f"components[{idx}] ({comp.bom_ref}): invalid OID {cp.oid!r}")

            if cp.asset_type == "algorithm" and cp.algorithm_properties is None:
                errors.append(
                    f"components[{idx}] ({comp.bom_ref}): assetType 'algorithm' requires algorithmProperties"
                )
            elif cp.asset_type == "certificate" and cp.certificate_properties is None:
                errors.append(
                    f"components[{idx}] ({comp.bom_ref}): assetType 'certificate' requires certificateProperties"
                )
            elif cp.asset_type == "protocol" and cp.protocol_properties is None:
                errors.append(
                    f"components[{idx}] ({comp.bom_ref}): assetType 'protocol' requires protocolProperties"
                )
            elif (
                cp.asset_type == "related-crypto-material"
                and cp.related_crypto_material_properties is None
            ):
                errors.append(
                    f"components[{idx}] ({comp.bom_ref}): assetType 'related-crypto-material' requires relatedCryptoMaterialProperties"
                )
        elif comp.crypto_properties is not None:
            warnings.append(
                f"components[{idx}] ({comp.bom_ref}): cryptoProperties set on non-cryptographic component"
            )

    for idx, comp in enumerate(doc.components):
        if comp.type != "cryptographic-asset" or comp.crypto_properties is None:
            continue
        cp = comp.crypto_properties
        if cp.asset_type == "certificate" and cp.certificate_properties is not None:
            cert_props = cp.certificate_properties
            if cert_props.signature_algorithm_ref is not None and not _is_valid_ref(
                cert_props.signature_algorithm_ref, seen_refs
            ):
                errors.append(
                    f"components[{idx}] ({comp.bom_ref}): signatureAlgorithmRef references unknown bom-ref {cert_props.signature_algorithm_ref!r}"
                )
            if cert_props.subject_public_key_ref is not None and not _is_valid_ref(
                cert_props.subject_public_key_ref, seen_refs
            ):
                errors.append(
                    f"components[{idx}] ({comp.bom_ref}): subjectPublicKeyRef references unknown bom-ref {cert_props.subject_public_key_ref!r}"
                )
        elif (
            cp.asset_type == "related-crypto-material"
            and cp.related_crypto_material_properties is not None
        ):
            mat_props = cp.related_crypto_material_properties
            if mat_props.algorithm_ref is not None and not _is_valid_ref(
                mat_props.algorithm_ref, seen_refs
            ):
                errors.append(
                    f"components[{idx}] ({comp.bom_ref}): algorithmRef references unknown bom-ref {mat_props.algorithm_ref!r}"
                )
        elif cp.asset_type == "protocol" and cp.protocol_properties is not None:
            proto_props = cp.protocol_properties
            if proto_props.cipher_suites is not None:
                for cs_idx, suite in enumerate(proto_props.cipher_suites):
                    if suite.algorithms:
                        for alg_ref in suite.algorithms:
                            if not _is_valid_ref(alg_ref, seen_refs):
                                errors.append(
                                    f"components[{idx}] ({comp.bom_ref}): cipherSuites[{cs_idx}].algorithms references unknown bom-ref {alg_ref!r}"
                                )

    for idx, dep in enumerate(doc.dependencies):
        if dep.ref not in seen_refs:
            errors.append(f"dependencies[{idx}]: unknown ref {dep.ref!r}")
        for target_ref in dep.depends_on:
            if not _is_valid_ref(target_ref, seen_refs):
                errors.append(
                    f"dependencies[{idx}]: dependsOn references unknown bom-ref {target_ref!r}"
                )

    return CbomValidationResult(
        valid=len(errors) == 0,
        spec_version=doc.spec_version,
        errors=errors,
        warnings=warnings,
        component_count=len(doc.components),
        cryptographic_asset_count=crypto_count,
    )


def validate_cbom_or_raise(data: Any) -> CbomValidationResult:
    """Validate a CBOM document and raise :class:`ReportError` if invalid."""
    result = validate_cbom(data)
    if not result.valid:
        raise ReportError(
            "invalid CycloneDX 1.6 CBOM: " + "; ".join(result.errors[:5]),
            details={"errors": result.errors, "warnings": result.warnings},
        )
    return result
