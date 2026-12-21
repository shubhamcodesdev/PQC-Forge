"""CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) data models.

Follows the official CycloneDX 1.6 JSON specification
(``http://cyclonedx.org/schema/bom-1.6.schema.json``) for
``cryptographic-asset`` components and ``cryptoProperties``.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

CYCLONEDX_BOM_FORMAT: Literal["CycloneDX"] = "CycloneDX"
CYCLONEDX_SPEC_VERSION: Literal["1.6"] = "1.6"
CYCLONEDX_JSON_SCHEMA = "http://cyclonedx.org/schema/bom-1.6.schema.json"

CryptoAssetType = Literal[
    "algorithm",
    "certificate",
    "protocol",
    "related-crypto-material",
]

CryptoPrimitive = Literal[
    "drbg",
    "mac",
    "block-cipher",
    "stream-cipher",
    "signature",
    "hash",
    "pke",
    "xof",
    "kdf",
    "key-agree",
    "kem",
    "ae",
    "combiner",
    "other",
    "unknown",
]

CryptoMode = Literal[
    "cbc",
    "ecb",
    "ccm",
    "gcm",
    "cfb",
    "ofb",
    "ctr",
    "other",
    "unknown",
]

CryptoPadding = Literal[
    "pkcs5",
    "pkcs7",
    "pkcs1v15",
    "oaep",
    "raw",
    "other",
    "unknown",
]

CryptoFunction = Literal[
    "generate",
    "keygen",
    "encrypt",
    "decrypt",
    "digest",
    "tag",
    "keyderive",
    "sign",
    "verify",
    "encapsulate",
    "decapsulate",
    "other",
    "unknown",
]

RelatedCryptoMaterialType = Literal[
    "private-key",
    "public-key",
    "secret-key",
    "key",
    "ciphertext",
    "signature",
    "digest",
    "initialization-vector",
    "nonce",
    "seed",
    "salt",
    "shared-secret",
    "tag",
    "additional-data",
    "password",
    "credential",
    "token",
    "other",
    "unknown",
]


class _CdxModel(BaseModel):
    """Base model for CycloneDX 1.6 structures."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True, validate_assignment=True)


class CdxProperty(_CdxModel):
    name: str
    value: str


class CdxOccurrence(_CdxModel):
    location: str
    line: int | None = Field(default=None, ge=1)
    offset: int | None = Field(default=None, ge=0)
    additional_context: str | None = Field(default=None, alias="additionalContext")


class CdxEvidence(_CdxModel):
    occurrences: list[CdxOccurrence] = Field(default_factory=list)


class CdxAlgorithmProperties(_CdxModel):
    primitive: CryptoPrimitive | None = None
    parameter_set_identifier: str | None = Field(default=None, alias="parameterSetIdentifier")
    curve: str | None = None
    execution_environment: str | None = Field(default=None, alias="executionEnvironment")
    implementation_platform: str | None = Field(default=None, alias="implementationPlatform")
    certification_level: list[str] | None = Field(default=None, alias="certificationLevel")
    mode: CryptoMode | None = None
    padding: CryptoPadding | None = None
    crypto_functions: list[CryptoFunction] | None = Field(default=None, alias="cryptoFunctions")
    classical_security_level: int | None = Field(default=None, ge=0, alias="classicalSecurityLevel")
    nist_quantum_security_level: int | None = Field(
        default=None, ge=0, le=6, alias="nistQuantumSecurityLevel"
    )


class CdxCertificateProperties(_CdxModel):
    subject_name: str | None = Field(default=None, alias="subjectName")
    issuer_name: str | None = Field(default=None, alias="issuerName")
    not_valid_before: str | None = Field(default=None, alias="notValidBefore")
    not_valid_after: str | None = Field(default=None, alias="notValidAfter")
    signature_algorithm_ref: str | None = Field(default=None, alias="signatureAlgorithmRef")
    subject_public_key_ref: str | None = Field(default=None, alias="subjectPublicKeyRef")
    certificate_format: str | None = Field(default=None, alias="certificateFormat")
    certificate_extension: str | None = Field(default=None, alias="certificateExtension")


class CdxCipherSuite(_CdxModel):
    name: str
    algorithms: list[str] | None = None
    identifiers: list[str] | None = None


class CdxProtocolProperties(_CdxModel):
    type: str
    version: str | None = None
    cipher_suites: list[CdxCipherSuite] | None = Field(default=None, alias="cipherSuites")


class CdxRelatedCryptoMaterialProperties(_CdxModel):
    type: RelatedCryptoMaterialType
    id: str | None = None
    state: str | None = None
    algorithm_ref: str | None = Field(default=None, alias="algorithmRef")
    size: int | None = Field(default=None, ge=0)
    format: str | None = None


class CdxCryptoProperties(_CdxModel):
    asset_type: CryptoAssetType = Field(alias="assetType")
    oid: str | None = None
    algorithm_properties: CdxAlgorithmProperties | None = Field(
        default=None, alias="algorithmProperties"
    )
    certificate_properties: CdxCertificateProperties | None = Field(
        default=None, alias="certificateProperties"
    )
    protocol_properties: CdxProtocolProperties | None = Field(
        default=None, alias="protocolProperties"
    )
    related_crypto_material_properties: CdxRelatedCryptoMaterialProperties | None = Field(
        default=None, alias="relatedCryptoMaterialProperties"
    )


class CdxComponent(_CdxModel):
    type: Literal[
        "application",
        "framework",
        "library",
        "container",
        "platform",
        "operating-system",
        "device",
        "device-driver",
        "firmware",
        "file",
        "machine-learning-model",
        "data",
        "cryptographic-asset",
    ]
    bom_ref: str = Field(alias="bom-ref")
    name: str
    version: str | None = None
    description: str | None = None
    crypto_properties: CdxCryptoProperties | None = Field(default=None, alias="cryptoProperties")
    evidence: CdxEvidence | None = None
    properties: list[CdxProperty] | None = None


class CdxTools(_CdxModel):
    components: list[CdxComponent] = Field(default_factory=list)


class CdxMetadata(_CdxModel):
    timestamp: str
    tools: CdxTools | None = None
    component: CdxComponent | None = None
    properties: list[CdxProperty] | None = None


class CdxDependency(_CdxModel):
    ref: str
    depends_on: list[str] = Field(default_factory=list, alias="dependsOn")


class CbomDocument(_CdxModel):
    """Top-level CycloneDX 1.6 CBOM document."""

    schema_url: str = Field(default=CYCLONEDX_JSON_SCHEMA, alias="$schema")
    bom_format: Literal["CycloneDX"] = Field(default=CYCLONEDX_BOM_FORMAT, alias="bomFormat")
    spec_version: Literal["1.6"] = Field(default=CYCLONEDX_SPEC_VERSION, alias="specVersion")
    serial_number: str = Field(alias="serialNumber")
    version: int = Field(default=1, ge=1)
    metadata: CdxMetadata
    components: list[CdxComponent] = Field(default_factory=list)
    dependencies: list[CdxDependency] = Field(default_factory=list)

    def to_cdx_dict(self) -> dict[str, Any]:
        """Serialize to a CycloneDX-compliant JSON dictionary."""
        return self.model_dump(by_alias=True, exclude_none=True)
