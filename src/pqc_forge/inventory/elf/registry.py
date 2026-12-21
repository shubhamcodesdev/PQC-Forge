"""Conservative ELF cryptographic symbol and shared-library registry."""

from __future__ import annotations

import re

from ...models import AlgorithmClass, AlgorithmFamily, QuantumRisk
from .models import ElfSymbolSpec

_COMPILED_SYMBOL_SPECS: list[tuple[re.Pattern[str], ElfSymbolSpec]] = []


def _sym(
    pattern: str,
    algorithm: str,
    family: AlgorithmFamily,
    algorithm_class: AlgorithmClass,
    risk: QuantumRisk,
    operation: str,
    *,
    library_hint: str | None = None,
    primitive: str | None = None,
    confidence: float = 0.85,
    rule_id: str,
    uncertainty: str | None = None,
) -> None:
    spec = ElfSymbolSpec(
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
    _COMPILED_SYMBOL_SPECS.append((re.compile(pattern), spec))


# -- Post-Quantum (liboqs / OpenSSL 3.5+) ------------------------------------
_sym(
    r"^OQS_KEM_ml_kem_(512|768|1024)(?:_|$)",
    "ML-KEM",
    AlgorithmFamily.ML_KEM,
    AlgorithmClass.KEM,
    QuantumRisk.PQC,
    "kem",
    library_hint="liboqs",
    primitive="kem",
    rule_id="elf.liboqs.ml_kem",
)
_sym(
    r"^OQS_SIG_ml_dsa_(44|65|87)(?:_|$)",
    "ML-DSA",
    AlgorithmFamily.ML_DSA,
    AlgorithmClass.SIGNATURE,
    QuantumRisk.PQC,
    "signature",
    library_hint="liboqs",
    primitive="signature",
    rule_id="elf.liboqs.ml_dsa",
)

# -- Classical Asymmetric (OpenSSL / BoringSSL / wolfSSL) ---------------------
_sym(
    r"^(?:RSA_(?:generate_key|new|public_encrypt|private_decrypt|sign|verify)|EVP_PKEY_CTX_set_rsa_)",
    "RSA",
    AlgorithmFamily.RSA,
    AlgorithmClass.PUBLIC_KEY_ENCRYPTION,
    QuantumRisk.VULNERABLE_SHOR,
    "asymmetric",
    library_hint="OpenSSL-compatible",
    primitive="pke",
    rule_id="elf.openssl.rsa",
)
_sym(
    r"^wc_Rsa",
    "RSA",
    AlgorithmFamily.RSA,
    AlgorithmClass.PUBLIC_KEY_ENCRYPTION,
    QuantumRisk.VULNERABLE_SHOR,
    "asymmetric",
    library_hint="wolfSSL",
    primitive="pke",
    rule_id="elf.wolfssl.rsa",
)
_sym(
    r"^(?:ECDSA_(?:sign|verify|do_sign|do_verify)|EC_KEY_(?:new|generate_key))",
    "ECDSA",
    AlgorithmFamily.ECDSA,
    AlgorithmClass.SIGNATURE,
    QuantumRisk.VULNERABLE_SHOR,
    "signature",
    library_hint="OpenSSL-compatible",
    primitive="signature",
    rule_id="elf.openssl.ecdsa",
)
_sym(
    r"^wc_ecc_",
    "ECDSA",
    AlgorithmFamily.ECDSA,
    AlgorithmClass.SIGNATURE,
    QuantumRisk.VULNERABLE_SHOR,
    "signature",
    library_hint="wolfSSL",
    primitive="signature",
    rule_id="elf.wolfssl.ecc",
)
_sym(
    r"^ECDH_compute_key$",
    "ECDH",
    AlgorithmFamily.ECDH,
    AlgorithmClass.KEY_EXCHANGE,
    QuantumRisk.VULNERABLE_SHOR,
    "key-exchange",
    library_hint="OpenSSL-compatible",
    primitive="key-agree",
    rule_id="elf.openssl.ecdh",
)
_sym(
    r"^DSA_(?:generate_key|sign|verify|do_sign)",
    "DSA",
    AlgorithmFamily.DSA,
    AlgorithmClass.SIGNATURE,
    QuantumRisk.VULNERABLE_SHOR,
    "signature",
    library_hint="OpenSSL-compatible",
    primitive="signature",
    rule_id="elf.openssl.dsa",
)
_sym(
    r"^DH_(?:generate_key|compute_key|new)",
    "DH",
    AlgorithmFamily.DH,
    AlgorithmClass.KEY_EXCHANGE,
    QuantumRisk.VULNERABLE_SHOR,
    "key-exchange",
    library_hint="OpenSSL-compatible",
    primitive="key-agree",
    rule_id="elf.openssl.dh",
)

# -- Symmetric & Hash (OpenSSL / wolfSSL) -------------------------------------
_sym(
    r"^(?:EVP_aes_|AES_(?:encrypt|decrypt|set_encrypt_key|set_decrypt_key))",
    "AES",
    AlgorithmFamily.SYMMETRIC,
    AlgorithmClass.SYMMETRIC,
    QuantumRisk.WEAKENED_GROVER,
    "symmetric",
    library_hint="OpenSSL-compatible",
    primitive="block-cipher",
    rule_id="elf.openssl.aes",
)
_sym(
    r"^wc_Aes",
    "AES",
    AlgorithmFamily.SYMMETRIC,
    AlgorithmClass.SYMMETRIC,
    QuantumRisk.WEAKENED_GROVER,
    "symmetric",
    library_hint="wolfSSL",
    primitive="block-cipher",
    rule_id="elf.wolfssl.aes",
)
_sym(
    r"^EVP_chacha20(?:_poly1305)?$",
    "ChaCha20-Poly1305",
    AlgorithmFamily.SYMMETRIC,
    AlgorithmClass.SYMMETRIC,
    QuantumRisk.WEAKENED_GROVER,
    "aead",
    library_hint="OpenSSL-compatible",
    primitive="ae",
    rule_id="elf.openssl.chacha20",
)
_sym(
    r"^(?:EVP_sha256|SHA256_(?:Init|Update|Final))$",
    "SHA-256",
    AlgorithmFamily.HASH,
    AlgorithmClass.HASH,
    QuantumRisk.WEAKENED_GROVER,
    "digest",
    library_hint="OpenSSL-compatible",
    primitive="hash",
    rule_id="elf.openssl.sha256",
)
_sym(
    r"^wc_(?:Sha256|InitSha256)",
    "SHA-256",
    AlgorithmFamily.HASH,
    AlgorithmClass.HASH,
    QuantumRisk.WEAKENED_GROVER,
    "digest",
    library_hint="wolfSSL",
    primitive="hash",
    rule_id="elf.wolfssl.sha256",
)
_sym(
    r"^(?:EVP_sha512|SHA512_(?:Init|Update|Final))$",
    "SHA-512",
    AlgorithmFamily.HASH,
    AlgorithmClass.HASH,
    QuantumRisk.WEAKENED_GROVER,
    "digest",
    library_hint="OpenSSL-compatible",
    primitive="hash",
    rule_id="elf.openssl.sha512",
)
_sym(
    r"^(?:EVP_md5|MD5_(?:Init|Update|Final))$",
    "MD5",
    AlgorithmFamily.HASH,
    AlgorithmClass.HASH,
    QuantumRisk.WEAKENED_GROVER,
    "digest",
    library_hint="OpenSSL-compatible",
    primitive="hash",
    rule_id="elf.openssl.md5",
)

# -- TLS APIs -----------------------------------------------------------------
_sym(
    r"^(?:SSL_CTX_new|SSL_new|SSL_connect|SSL_accept|TLS_method|TLS_client_method|TLS_server_method)$",
    "TLS",
    AlgorithmFamily.TLS,
    AlgorithmClass.TLS_CONFIGURATION,
    QuantumRisk.UNKNOWN,
    "tls-api",
    library_hint="OpenSSL-compatible-TLS",
    primitive="protocol",
    confidence=0.80,
    rule_id="elf.openssl.tls",
    uncertainty="TLS API symbol does not establish negotiated cipher suite or key-exchange group",
)
_sym(
    r"^wolfSSL_(?:CTX_new|new|connect|accept)$",
    "TLS",
    AlgorithmFamily.TLS,
    AlgorithmClass.TLS_CONFIGURATION,
    QuantumRisk.UNKNOWN,
    "tls-api",
    library_hint="wolfSSL",
    primitive="protocol",
    confidence=0.80,
    rule_id="elf.wolfssl.tls",
    uncertainty="TLS API symbol does not establish negotiated cipher suite or key-exchange group",
)

# -- Generic Crypto APIs (NEVER infer a specific algorithm) -------------------
_sym(
    r"^(?:EVP_DigestInit(?:_ex)?|EVP_CIPHER_CTX_new|EVP_EncryptInit(?:_ex)?|EVP_PKEY_keygen(?:_init)?|EVP_PKEY_CTX_new|HMAC_CTX_new)$",
    "OpenSSL EVP (generic)",
    AlgorithmFamily.UNKNOWN,
    AlgorithmClass.UNKNOWN,
    QuantumRisk.UNKNOWN,
    "generic-crypto-api",
    library_hint="OpenSSL-compatible",
    primitive="unknown",
    confidence=0.65,
    rule_id="elf.openssl.generic_evp",
    uncertainty="generic cryptographic API symbol does not establish a specific algorithm or quantum vulnerability",
)
_sym(
    r"^BORINGSSL_bcm_",
    "BoringSSL Crypto Module (generic)",
    AlgorithmFamily.UNKNOWN,
    AlgorithmClass.UNKNOWN,
    QuantumRisk.UNKNOWN,
    "generic-crypto-api",
    library_hint="BoringSSL",
    primitive="unknown",
    confidence=0.70,
    rule_id="elf.boringssl.generic",
    uncertainty="BoringSSL module symbol does not establish which algorithm is invoked",
)


def match_elf_symbol(name: str) -> ElfSymbolSpec | None:
    """Return the conservative ElfSymbolSpec for a symbol name, or None."""
    # Strip ELF symbol versioning suffix (e.g. ``EVP_sha256@OPENSSL_3.0.0``).
    base_name = name.split("@", 1)[0]
    for regex, spec in _COMPILED_SYMBOL_SPECS:
        if regex.search(base_name):
            return spec
    return None


def resolve_elf_library(
    library_hint: str | None,
    needed_libraries: list[str],
    symbol_names: set[str],
) -> tuple[str | None, str | None]:
    """Resolve the most defensible library identity from ``DT_NEEDED`` and symbols.

    Returns ``(library_name, additional_uncertainty)``. Never assumes OpenSSL
    solely from an OpenSSL-compatible ABI symbol when BoringSSL indicators or
    conflicting dependencies are present.
    """
    if library_hint not in {"OpenSSL-compatible", "OpenSSL-compatible-TLS"}:
        return library_hint, None

    has_boring_needed = any("boringssl" in lib.lower() for lib in needed_libraries)
    has_openssl_needed = any(
        "libcrypto" in lib.lower() or "libssl" in lib.lower() for lib in needed_libraries
    )
    has_boring_sym = any(name.split("@", 1)[0].startswith("BORINGSSL_") for name in symbol_names)

    if has_boring_needed and has_openssl_needed:
        return (
            "OpenSSL-compatible (conflicting DT_NEEDED)",
            "conflicting OpenSSL and BoringSSL DT_NEEDED indicators; library identity is uncertain",
        )
    if has_boring_needed or (has_boring_sym and not has_openssl_needed):
        return "BoringSSL", None
    if has_openssl_needed:
        return (
            "OpenSSL/libssl" if library_hint == "OpenSSL-compatible-TLS" else "OpenSSL/libcrypto",
            None,
        )
    return (
        "OpenSSL-compatible (unconfirmed)",
        "library identity not confirmed by DT_NEEDED (may be OpenSSL, BoringSSL, LibreSSL, or static)",
    )


def classify_needed_library(soname: str) -> tuple[str, AlgorithmFamily, AlgorithmClass, str] | None:
    """Classify a ``DT_NEEDED`` shared library dependency conservatively."""
    lower = soname.lower()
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
    if "libboringssl" in lower or "boringssl" in lower:
        return (
            "BoringSSL",
            AlgorithmFamily.UNKNOWN,
            AlgorithmClass.UNKNOWN,
            "BoringSSL",
        )
    if "libwolfssl" in lower or "wolfssl" in lower:
        return (
            "TLS (wolfSSL)",
            AlgorithmFamily.TLS,
            AlgorithmClass.TLS_CONFIGURATION,
            "wolfSSL",
        )
    if "liboqs" in lower:
        return (
            "liboqs",
            AlgorithmFamily.UNKNOWN,
            AlgorithmClass.UNKNOWN,
            "liboqs",
        )
    return None
