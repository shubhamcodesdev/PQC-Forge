"""Conservative PE cryptographic API and DLL registry."""

from __future__ import annotations

import re

from ...models import AlgorithmClass, AlgorithmFamily, QuantumRisk
from ..elf.registry import match_elf_symbol
from .models import PeSymbolSpec

_COMPILED_PE_SPECS: list[tuple[re.Pattern[str], PeSymbolSpec]] = []


def _pe(
    pattern: str,
    algorithm: str,
    family: AlgorithmFamily,
    algorithm_class: AlgorithmClass,
    risk: QuantumRisk,
    operation: str,
    *,
    library_hint: str | None = None,
    primitive: str | None = None,
    confidence: float = 0.80,
    rule_id: str,
    uncertainty: str | None = None,
) -> None:
    spec = PeSymbolSpec(
        pattern=pattern,
        algorithm=algorithm,
        family=family,
        algorithm_class=algorithm_class,
        quantum_risk=risk,
        operation=operation,
        library_hint=library_hint,
        primitive=primitive,
        confidence=confidence,
        rule_id=rule_id,
        uncertainty=uncertainty,
    )
    _COMPILED_PE_SPECS.append((re.compile(pattern), spec))


# -- Windows CNG / BCrypt -----------------------------------------------------
_pe(
    r"^BCrypt(?:OpenAlgorithmProvider|Encrypt|Decrypt|CreateHash|HashData|FinishHash|GenerateKeyPair|GenerateSymmetricKey|SignHash|VerifySignature|SecretAgreement|DeriveKey|KeyDerivation)$",
    "Windows CNG (BCrypt)",
    AlgorithmFamily.UNKNOWN,
    AlgorithmClass.UNKNOWN,
    QuantumRisk.UNKNOWN,
    "crypto-api",
    library_hint="bcrypt.dll",
    primitive="unknown",
    confidence=0.75,
    rule_id="pe.windows.bcrypt",
    uncertainty="generic BCrypt API import does not establish which algorithm provider is opened",
)
_pe(
    r"^BCryptGenRandom$",
    "Windows CNG RNG (BCryptGenRandom)",
    AlgorithmFamily.UNKNOWN,
    AlgorithmClass.UNKNOWN,
    QuantumRisk.NOT_QUANTUM_VULNERABLE,
    "rng",
    library_hint="bcrypt.dll",
    primitive="drbg",
    confidence=0.80,
    rule_id="pe.windows.bcrypt_rng",
    uncertainty="CSPRNG API presence does not establish key-exchange or signature algorithms",
)

# -- Windows CNG Key Storage / NCrypt -----------------------------------------
_pe(
    r"^NCrypt(?:OpenStorageProvider|CreatePersistedKey|OpenKey|FinalizeKey|SignHash|VerifySignature|Encrypt|Decrypt|SecretAgreement|DeriveKey)$",
    "Windows CNG (NCrypt)",
    AlgorithmFamily.UNKNOWN,
    AlgorithmClass.UNKNOWN,
    QuantumRisk.UNKNOWN,
    "key-storage-api",
    library_hint="ncrypt.dll",
    primitive="unknown",
    confidence=0.75,
    rule_id="pe.windows.ncrypt",
    uncertainty="generic NCrypt API import does not establish which key algorithm is used",
)

# -- Windows CryptoAPI (CAPI) -------------------------------------------------
_pe(
    r"^Crypt(?:AcquireContext|GenKey|DeriveKey|Encrypt|Decrypt|CreateHash|HashData|SignHash|VerifySignature|ImportKey|ExportKey|GenRandom)[AW]?$",
    "Windows CryptoAPI",
    AlgorithmFamily.UNKNOWN,
    AlgorithmClass.UNKNOWN,
    QuantumRisk.UNKNOWN,
    "crypto-api",
    library_hint="advapi32.dll",
    primitive="unknown",
    confidence=0.75,
    rule_id="pe.windows.cryptoapi",
    uncertainty="legacy CryptoAPI import does not establish the specific ALG_ID used at runtime",
)

# -- Windows Certificate & Schannel TLS APIs ----------------------------------
_pe(
    r"^(?:CertOpen(?:System)?Store|CertGetCertificateChain|CertVerifyCertificateChainPolicy|PFXImportCertStore|CryptImportPublicKeyInfo(?:Ex2)?|AcquireCredentialsHandle[AW]?|InitializeSecurityContext[AW]?|AcceptSecurityContext)$",
    "TLS / X.509 (Windows)",
    AlgorithmFamily.TLS,
    AlgorithmClass.TLS_CONFIGURATION,
    QuantumRisk.UNKNOWN,
    "tls-cert-api",
    library_hint="Windows Schannel/Crypt32",
    primitive="protocol",
    confidence=0.75,
    rule_id="pe.windows.tls_cert",
    uncertainty="Windows TLS/certificate API import does not establish negotiated cipher suites or key exchange",
)


def match_pe_symbol(name: str) -> PeSymbolSpec | None:
    """Match a PE import/export symbol conservatively."""
    for regex, spec in _COMPILED_PE_SPECS:
        if regex.search(name):
            return spec

    elf_spec = match_elf_symbol(name)
    if elf_spec is not None:
        return PeSymbolSpec(
            pattern=elf_spec.pattern,
            algorithm=elf_spec.algorithm,
            family=elf_spec.family,
            algorithm_class=elf_spec.algorithm_class,
            quantum_risk=elf_spec.quantum_risk,
            operation=elf_spec.operation,
            library_hint=elf_spec.library_hint,
            primitive=elf_spec.primitive,
            confidence=elf_spec.confidence,
            rule_id=elf_spec.rule_id.replace("elf.", "pe.", 1),
            uncertainty=elf_spec.uncertainty,
        )
    return None


def resolve_pe_library(
    library_hint: str | None,
    dll_name: str | None,
    imported_dlls: list[str],
    symbol_names: set[str],
) -> tuple[str | None, str | None]:
    """Resolve the most defensible library/DLL identity for a PE symbol."""
    if library_hint not in {"OpenSSL-compatible", "OpenSSL-compatible-TLS"}:
        return library_hint or dll_name, None

    all_dlls = [d.lower() for d in imported_dlls]
    if dll_name:
        all_dlls.append(dll_name.lower())

    has_boring = any("boringssl" in d for d in all_dlls) or any(
        s.startswith("BORINGSSL_") for s in symbol_names
    )
    has_openssl = any(
        "libcrypto" in d or "libssl" in d or "libeay" in d or "ssleay" in d for d in all_dlls
    )

    if has_boring and has_openssl:
        return (
            "OpenSSL-compatible (conflicting DLLs)",
            "conflicting OpenSSL and BoringSSL DLL indicators; library identity is uncertain",
        )
    if has_boring:
        return "BoringSSL", None
    if has_openssl:
        return (
            "OpenSSL/libssl" if library_hint == "OpenSSL-compatible-TLS" else "OpenSSL/libcrypto",
            None,
        )
    return (
        dll_name or "OpenSSL-compatible (unconfirmed)",
        "library identity not confirmed by imported crypto DLLs",
    )


def classify_pe_dll(dll_name: str) -> tuple[str, AlgorithmFamily, AlgorithmClass, str] | None:
    """Classify dedicated cryptographic/TLS DLL imports (excludes general OS DLLs)."""
    lower = dll_name.lower()
    if lower in {"bcrypt.dll", "bcryptprimitives.dll"}:
        return (
            "Windows CNG (bcrypt.dll)",
            AlgorithmFamily.UNKNOWN,
            AlgorithmClass.UNKNOWN,
            dll_name,
        )
    if lower == "ncrypt.dll":
        return (
            "Windows CNG Key Storage (ncrypt.dll)",
            AlgorithmFamily.UNKNOWN,
            AlgorithmClass.UNKNOWN,
            dll_name,
        )
    if lower == "crypt32.dll":
        return (
            "TLS / X.509 (crypt32.dll)",
            AlgorithmFamily.TLS,
            AlgorithmClass.TLS_CONFIGURATION,
            dll_name,
        )
    if lower == "schannel.dll":
        return (
            "TLS (schannel.dll)",
            AlgorithmFamily.TLS,
            AlgorithmClass.TLS_CONFIGURATION,
            dll_name,
        )
    if "libcrypto" in lower or "libeay" in lower:
        return (
            "OpenSSL (libcrypto)",
            AlgorithmFamily.UNKNOWN,
            AlgorithmClass.UNKNOWN,
            "OpenSSL/libcrypto",
        )
    if "libssl" in lower or "ssleay" in lower:
        return (
            "TLS (libssl)",
            AlgorithmFamily.TLS,
            AlgorithmClass.TLS_CONFIGURATION,
            "OpenSSL/libssl",
        )
    if "boringssl" in lower:
        return ("BoringSSL", AlgorithmFamily.UNKNOWN, AlgorithmClass.UNKNOWN, "BoringSSL")
    if "wolfssl" in lower:
        return ("TLS (wolfSSL)", AlgorithmFamily.TLS, AlgorithmClass.TLS_CONFIGURATION, "wolfSSL")
    if "liboqs" in lower or lower.startswith("oqs"):
        return ("liboqs", AlgorithmFamily.UNKNOWN, AlgorithmClass.UNKNOWN, "liboqs")
    return None
