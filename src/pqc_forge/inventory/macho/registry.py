"""Conservative Mach-O cryptographic API and dylib registry."""

from __future__ import annotations

import re

from ...models import AlgorithmClass, AlgorithmFamily, QuantumRisk
from ..elf.registry import match_elf_symbol
from .models import MachoSymbolSpec

_COMPILED_MACHO_SPECS: list[tuple[re.Pattern[str], MachoSymbolSpec]] = []


def _macho(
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
    spec = MachoSymbolSpec(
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
    _COMPILED_MACHO_SPECS.append((re.compile(pattern), spec))


# -- Apple CommonCrypto -------------------------------------------------------
_macho(
    r"^(?:CCCrypt(?:orCreate(?:WithMode)?|orUpdate|orFinal)?|CCHmac(?:Init|Update|Final)?|CCKeyDerivationPBKDF)$",
    "Apple CommonCrypto",
    AlgorithmFamily.UNKNOWN,
    AlgorithmClass.UNKNOWN,
    QuantumRisk.UNKNOWN,
    "crypto-api",
    library_hint="Apple CommonCrypto",
    primitive="unknown",
    confidence=0.75,
    rule_id="macho.apple.commoncrypto",
    uncertainty="generic CommonCrypto API does not establish which CCAlgorithm or key size is used",
)
_macho(
    r"^CC_SHA256(?:_Init|_Update|_Final)?$",
    "SHA-256",
    AlgorithmFamily.HASH,
    AlgorithmClass.HASH,
    QuantumRisk.WEAKENED_GROVER,
    "digest",
    library_hint="Apple CommonCrypto",
    primitive="hash",
    confidence=0.85,
    rule_id="macho.apple.cc_sha256",
)
_macho(
    r"^CC_SHA512(?:_Init|_Update|_Final)?$",
    "SHA-512",
    AlgorithmFamily.HASH,
    AlgorithmClass.HASH,
    QuantumRisk.WEAKENED_GROVER,
    "digest",
    library_hint="Apple CommonCrypto",
    primitive="hash",
    confidence=0.85,
    rule_id="macho.apple.cc_sha512",
)
_macho(
    r"^CC_SHA1(?:_Init|_Update|_Final)?$",
    "SHA-1",
    AlgorithmFamily.HASH,
    AlgorithmClass.HASH,
    QuantumRisk.WEAKENED_GROVER,
    "digest",
    library_hint="Apple CommonCrypto",
    primitive="hash",
    confidence=0.85,
    rule_id="macho.apple.cc_sha1",
)
_macho(
    r"^CC_MD5(?:_Init|_Update|_Final)?$",
    "MD5",
    AlgorithmFamily.HASH,
    AlgorithmClass.HASH,
    QuantumRisk.WEAKENED_GROVER,
    "digest",
    library_hint="Apple CommonCrypto",
    primitive="hash",
    confidence=0.85,
    rule_id="macho.apple.cc_md5",
)
_macho(
    r"^(?:CCRandomGenerateBytes|SecRandomCopyBytes)$",
    "Apple CSPRNG",
    AlgorithmFamily.UNKNOWN,
    AlgorithmClass.UNKNOWN,
    QuantumRisk.NOT_QUANTUM_VULNERABLE,
    "rng",
    library_hint="Apple Security/CommonCrypto",
    primitive="drbg",
    confidence=0.80,
    rule_id="macho.apple.csprng",
    uncertainty="CSPRNG API presence does not establish key-exchange or signature algorithms",
)

# -- Apple Security.framework (SecKey / TLS / Cert) ---------------------------
_macho(
    r"^SecKey(?:CreateRandomKey|CreateSignature|VerifySignature|CreateEncryptedData|CreateDecryptedData|CopyPublicKey)$",
    "Apple Security.framework (SecKey)",
    AlgorithmFamily.UNKNOWN,
    AlgorithmClass.UNKNOWN,
    QuantumRisk.UNKNOWN,
    "asymmetric-api",
    library_hint="Security.framework",
    primitive="unknown",
    confidence=0.75,
    rule_id="macho.apple.seckey",
    uncertainty="SecKey API does not establish which kSecAttrKeyType is selected at runtime",
)
_macho(
    r"^(?:SecCertificateCreateWithData|SecTrustEvaluate(?:WithError)?|SSLCreateContext|SSLHandshake|SSLSetSessionOption|nw_tls_create_options)$",
    "TLS / X.509 (Apple)",
    AlgorithmFamily.TLS,
    AlgorithmClass.TLS_CONFIGURATION,
    QuantumRisk.UNKNOWN,
    "tls-cert-api",
    library_hint="Security.framework",
    primitive="protocol",
    confidence=0.75,
    rule_id="macho.apple.tls_cert",
    uncertainty="Apple TLS/certificate API does not establish negotiated cipher suites or key exchange",
)

# -- Apple CryptoKit (Swift mangled native symbols) ---------------------------
_macho(
    r"^\$s9CryptoKit.*(?:P256|P384|P521)",
    "ECDSA",
    AlgorithmFamily.ECDSA,
    AlgorithmClass.SIGNATURE,
    QuantumRisk.VULNERABLE_SHOR,
    "signature",
    library_hint="Apple CryptoKit",
    primitive="signature",
    confidence=0.80,
    rule_id="macho.apple.cryptokit_nist_ec",
)
_macho(
    r"^\$s9CryptoKit.*Curve25519",
    "X25519",
    AlgorithmFamily.X25519,
    AlgorithmClass.KEY_EXCHANGE,
    QuantumRisk.VULNERABLE_SHOR,
    "key-exchange",
    library_hint="Apple CryptoKit",
    primitive="key-agree",
    confidence=0.80,
    rule_id="macho.apple.cryptokit_curve25519",
)
_macho(
    r"^\$s9CryptoKit",
    "Apple CryptoKit",
    AlgorithmFamily.UNKNOWN,
    AlgorithmClass.UNKNOWN,
    QuantumRisk.UNKNOWN,
    "crypto-api",
    library_hint="Apple CryptoKit",
    primitive="unknown",
    confidence=0.70,
    rule_id="macho.apple.cryptokit_generic",
    uncertainty="generic CryptoKit symbol does not establish a specific algorithm",
)


def _strip_macho_prefix(name: str) -> str:
    # Mach-O C symbols carry a single leading underscore (e.g. _EVP_aes_256_gcm).
    if name.startswith("_") and not name.startswith("__") and not name.startswith("_$"):
        return name[1:]
    if name.startswith("_$s"):
        return name[1:]
    return name


def match_macho_symbol(name: str) -> MachoSymbolSpec | None:
    """Match a Mach-O symbol conservatively."""
    normalized = _strip_macho_prefix(name)
    for regex, spec in _COMPILED_MACHO_SPECS:
        if regex.search(normalized):
            return spec

    elf_spec = match_elf_symbol(normalized)
    if elf_spec is not None:
        return MachoSymbolSpec(
            pattern=elf_spec.pattern,
            algorithm=elf_spec.algorithm,
            family=elf_spec.family,
            algorithm_class=elf_spec.algorithm_class,
            quantum_risk=elf_spec.quantum_risk,
            operation=elf_spec.operation,
            library_hint=elf_spec.library_hint,
            primitive=elf_spec.primitive,
            confidence=elf_spec.confidence,
            rule_id=elf_spec.rule_id.replace("elf.", "macho.", 1),
            uncertainty=elf_spec.uncertainty,
        )
    return None


def resolve_macho_library(
    library_hint: str | None,
    dylib_paths: list[str],
    symbol_names: set[str],
) -> tuple[str | None, str | None]:
    """Resolve the most defensible library identity from dylib loads and symbols."""
    if library_hint not in {"OpenSSL-compatible", "OpenSSL-compatible-TLS"}:
        return library_hint, None

    lower_dylibs = [p.lower() for p in dylib_paths]
    has_boring = any("boringssl" in p for p in lower_dylibs) or any(
        _strip_macho_prefix(s).startswith("BORINGSSL_") for s in symbol_names
    )
    has_libressl = any(
        "libtls" in p or "/usr/lib/libcrypto." in p or "/usr/lib/libssl." in p for p in lower_dylibs
    )
    has_openssl = any(
        ("libcrypto" in p or "libssl" in p)
        and "/usr/lib/libcrypto." not in p
        and "/usr/lib/libssl." not in p
        for p in lower_dylibs
    )

    matches = [
        name
        for flag, name in (
            (has_boring, "BoringSSL"),
            (has_libressl, "LibreSSL"),
            (has_openssl, "OpenSSL"),
        )
        if flag
    ]
    if len(matches) > 1:
        return (
            f"OpenSSL-compatible (conflicting dylibs: {', '.join(matches)})",
            "conflicting OpenSSL/LibreSSL/BoringSSL dylib indicators; library identity is uncertain",
        )
    if len(matches) == 1:
        chosen = matches[0]
        if chosen == "OpenSSL":
            return (
                "OpenSSL/libssl"
                if library_hint == "OpenSSL-compatible-TLS"
                else "OpenSSL/libcrypto"
            ), None
        return chosen, None
    return (
        "OpenSSL-compatible (unconfirmed)",
        "library identity not confirmed by LC_LOAD_DYLIB (may be OpenSSL, LibreSSL, BoringSSL, or static)",
    )


def classify_macho_dylib(
    dylib_path: str,
) -> tuple[str, AlgorithmFamily, AlgorithmClass, str] | None:
    """Classify dedicated cryptographic/TLS Mach-O dylib or framework dependencies."""
    lower = dylib_path.lower()
    if "security.framework" in lower:
        return (
            "Apple Security.framework",
            AlgorithmFamily.UNKNOWN,
            AlgorithmClass.UNKNOWN,
            "Security.framework",
        )
    if "libcommoncrypto" in lower:
        return (
            "Apple CommonCrypto",
            AlgorithmFamily.UNKNOWN,
            AlgorithmClass.UNKNOWN,
            "CommonCrypto",
        )
    if "boringssl" in lower:
        return ("BoringSSL", AlgorithmFamily.UNKNOWN, AlgorithmClass.UNKNOWN, "BoringSSL")
    if "wolfssl" in lower:
        return ("TLS (wolfSSL)", AlgorithmFamily.TLS, AlgorithmClass.TLS_CONFIGURATION, "wolfSSL")
    if "liboqs" in lower:
        return ("liboqs", AlgorithmFamily.UNKNOWN, AlgorithmClass.UNKNOWN, "liboqs")
    if "libtls" in lower or "/usr/lib/libcrypto." in lower or "/usr/lib/libssl." in lower:
        return (
            "LibreSSL",
            AlgorithmFamily.TLS if "ssl" in lower or "tls" in lower else AlgorithmFamily.UNKNOWN,
            AlgorithmClass.TLS_CONFIGURATION
            if "ssl" in lower or "tls" in lower
            else AlgorithmClass.UNKNOWN,
            "LibreSSL",
        )
    if "libcrypto" in lower:
        return (
            "OpenSSL (libcrypto)",
            AlgorithmFamily.UNKNOWN,
            AlgorithmClass.UNKNOWN,
            "OpenSSL/libcrypto",
        )
    if "libssl" in lower:
        return (
            "TLS (libssl)",
            AlgorithmFamily.TLS,
            AlgorithmClass.TLS_CONFIGURATION,
            "OpenSSL/libssl",
        )
    return None
