"""Conservative registry of Python cryptographic APIs.

Only well-established cryptographic library entry points are registered.
Unknown or dynamic algorithm arguments never fabricate a known algorithm.
"""

from __future__ import annotations

import ast
from collections.abc import Callable, Mapping

from ...models import AlgorithmClass, AlgorithmFamily, QuantumRisk
from .models import ApiSpec


def _spec(
    symbol: str,
    library: str,
    algorithm: str,
    family: AlgorithmFamily,
    algorithm_class: AlgorithmClass,
    risk: QuantumRisk,
    operation: str,
    *,
    primitive: str | None = None,
    confidence: float = 0.95,
    rule_id: str | None = None,
    is_hybrid: bool = False,
) -> ApiSpec:
    return ApiSpec(
        symbol=symbol,
        library=library,
        algorithm=algorithm,
        family=family,
        algorithm_class=algorithm_class,
        quantum_risk=risk,
        operation=operation,
        primitive=primitive,
        confidence=confidence,
        rule_id=rule_id or f"ast.{library}.{symbol.lower().replace('.', '_')}",
        is_hybrid=is_hybrid,
    )


# Exact qualified API symbols -> ApiSpec
STATIC_API_SPECS: dict[str, ApiSpec] = {}


def _register(*specs: ApiSpec) -> None:
    for item in specs:
        STATIC_API_SPECS[item.symbol] = item


# -- hashlib ------------------------------------------------------------------
_HASHLIB_ALGS: dict[str, tuple[str, QuantumRisk]] = {
    "md5": ("MD5", QuantumRisk.WEAKENED_GROVER),
    "sha1": ("SHA-1", QuantumRisk.WEAKENED_GROVER),
    "sha224": ("SHA-224", QuantumRisk.WEAKENED_GROVER),
    "sha256": ("SHA-256", QuantumRisk.WEAKENED_GROVER),
    "sha384": ("SHA-384", QuantumRisk.WEAKENED_GROVER),
    "sha512": ("SHA-512", QuantumRisk.WEAKENED_GROVER),
    "sha3_224": ("SHA3-224", QuantumRisk.WEAKENED_GROVER),
    "sha3_256": ("SHA3-256", QuantumRisk.WEAKENED_GROVER),
    "sha3_384": ("SHA3-384", QuantumRisk.WEAKENED_GROVER),
    "sha3_512": ("SHA3-512", QuantumRisk.WEAKENED_GROVER),
    "blake2b": ("BLAKE2b", QuantumRisk.WEAKENED_GROVER),
    "blake2s": ("BLAKE2s", QuantumRisk.WEAKENED_GROVER),
    "shake_128": ("SHAKE128", QuantumRisk.WEAKENED_GROVER),
    "shake_256": ("SHAKE256", QuantumRisk.WEAKENED_GROVER),
}

for _fn_name, (_alg_name, _risk) in _HASHLIB_ALGS.items():
    _register(
        _spec(
            f"hashlib.{_fn_name}",
            "hashlib",
            _alg_name,
            AlgorithmFamily.HASH,
            AlgorithmClass.HASH,
            _risk,
            "digest",
            primitive="hash",
            rule_id=f"ast.hashlib.{_fn_name}",
        )
    )

_register(
    _spec(
        "hashlib.scrypt",
        "hashlib",
        "scrypt",
        AlgorithmFamily.SYMMETRIC,
        AlgorithmClass.SYMMETRIC,
        QuantumRisk.WEAKENED_GROVER,
        "keyderive",
        primitive="kdf",
        rule_id="ast.hashlib.scrypt",
    )
)

# -- ssl ----------------------------------------------------------------------
for _ssl_fn, _op in (
    ("ssl.create_default_context", "tls-context"),
    ("ssl.SSLContext", "tls-context"),
    ("ssl._create_unverified_context", "tls-context"),
    ("ssl.wrap_socket", "tls-wrap"),
):
    _register(
        _spec(
            _ssl_fn,
            "ssl",
            "TLS",
            AlgorithmFamily.TLS,
            AlgorithmClass.TLS_CONFIGURATION,
            QuantumRisk.UNKNOWN,
            _op,
            primitive="protocol",
            confidence=0.90,
            rule_id=f"ast.{_ssl_fn.lower()}",
        )
    )

# -- cryptography (asymmetric classical & PQC) --------------------------------
_register(
    _spec(
        "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key",
        "cryptography",
        "RSA",
        AlgorithmFamily.RSA,
        AlgorithmClass.PUBLIC_KEY_ENCRYPTION,
        QuantumRisk.VULNERABLE_SHOR,
        "keygen",
        primitive="pke",
        rule_id="ast.cryptography.rsa.keygen",
    ),
    _spec(
        "cryptography.hazmat.primitives.asymmetric.dsa.generate_private_key",
        "cryptography",
        "DSA",
        AlgorithmFamily.DSA,
        AlgorithmClass.SIGNATURE,
        QuantumRisk.VULNERABLE_SHOR,
        "keygen",
        primitive="signature",
        rule_id="ast.cryptography.dsa.keygen",
    ),
    _spec(
        "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key",
        "cryptography",
        "ECDSA",
        AlgorithmFamily.ECDSA,
        AlgorithmClass.SIGNATURE,
        QuantumRisk.VULNERABLE_SHOR,
        "keygen",
        primitive="signature",
        rule_id="ast.cryptography.ec.keygen",
    ),
    _spec(
        "cryptography.hazmat.primitives.asymmetric.dh.generate_parameters",
        "cryptography",
        "DH",
        AlgorithmFamily.DH,
        AlgorithmClass.KEY_EXCHANGE,
        QuantumRisk.VULNERABLE_SHOR,
        "keygen",
        primitive="key-agree",
        rule_id="ast.cryptography.dh.keygen",
    ),
    _spec(
        "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.generate",
        "cryptography",
        "Ed25519",
        AlgorithmFamily.ED25519,
        AlgorithmClass.SIGNATURE,
        QuantumRisk.VULNERABLE_SHOR,
        "keygen",
        primitive="signature",
        rule_id="ast.cryptography.ed25519.keygen",
    ),
    _spec(
        "cryptography.hazmat.primitives.asymmetric.ed448.Ed448PrivateKey.generate",
        "cryptography",
        "Ed448",
        AlgorithmFamily.ED448,
        AlgorithmClass.SIGNATURE,
        QuantumRisk.VULNERABLE_SHOR,
        "keygen",
        primitive="signature",
        rule_id="ast.cryptography.ed448.keygen",
    ),
    _spec(
        "cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey.generate",
        "cryptography",
        "X25519",
        AlgorithmFamily.X25519,
        AlgorithmClass.KEY_EXCHANGE,
        QuantumRisk.VULNERABLE_SHOR,
        "keygen",
        primitive="key-agree",
        rule_id="ast.cryptography.x25519.keygen",
    ),
    _spec(
        "cryptography.hazmat.primitives.asymmetric.x448.X448PrivateKey.generate",
        "cryptography",
        "X448",
        AlgorithmFamily.X448,
        AlgorithmClass.KEY_EXCHANGE,
        QuantumRisk.VULNERABLE_SHOR,
        "keygen",
        primitive="key-agree",
        rule_id="ast.cryptography.x448.keygen",
    ),
)

for _bits in ("512", "768", "1024"):
    _register(
        _spec(
            f"cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM{_bits}PrivateKey.generate",
            "cryptography",
            f"ML-KEM-{_bits}",
            AlgorithmFamily.ML_KEM,
            AlgorithmClass.KEM,
            QuantumRisk.PQC,
            "keygen",
            primitive="kem",
            rule_id=f"ast.cryptography.mlkem{_bits}.keygen",
        ),
        _spec(
            f"cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM{_bits}PrivateKey.from_seed_bytes",
            "cryptography",
            f"ML-KEM-{_bits}",
            AlgorithmFamily.ML_KEM,
            AlgorithmClass.KEM,
            QuantumRisk.PQC,
            "keyimport",
            primitive="kem",
            rule_id=f"ast.cryptography.mlkem{_bits}.import",
        ),
        _spec(
            f"cryptography.hazmat.primitives.asymmetric.mlkem.MLKEM{_bits}PublicKey.from_public_bytes",
            "cryptography",
            f"ML-KEM-{_bits}",
            AlgorithmFamily.ML_KEM,
            AlgorithmClass.KEM,
            QuantumRisk.PQC,
            "keyimport",
            primitive="kem",
            rule_id=f"ast.cryptography.mlkem{_bits}.public_import",
        ),
    )

for _level in ("44", "65", "87"):
    _register(
        _spec(
            f"cryptography.hazmat.primitives.asymmetric.mldsa.MLDSA{_level}PrivateKey.generate",
            "cryptography",
            f"ML-DSA-{_level}",
            AlgorithmFamily.ML_DSA,
            AlgorithmClass.SIGNATURE,
            QuantumRisk.PQC,
            "keygen",
            primitive="signature",
            rule_id=f"ast.cryptography.mldsa{_level}.keygen",
        ),
        _spec(
            f"cryptography.hazmat.primitives.asymmetric.mldsa.MLDSA{_level}PrivateKey.from_seed_bytes",
            "cryptography",
            f"ML-DSA-{_level}",
            AlgorithmFamily.ML_DSA,
            AlgorithmClass.SIGNATURE,
            QuantumRisk.PQC,
            "keyimport",
            primitive="signature",
            rule_id=f"ast.cryptography.mldsa{_level}.import",
        ),
        _spec(
            f"cryptography.hazmat.primitives.asymmetric.mldsa.MLDSA{_level}PublicKey.from_public_bytes",
            "cryptography",
            f"ML-DSA-{_level}",
            AlgorithmFamily.ML_DSA,
            AlgorithmClass.SIGNATURE,
            QuantumRisk.PQC,
            "keyimport",
            primitive="signature",
            rule_id=f"ast.cryptography.mldsa{_level}.public_import",
        ),
    )

for _hash_cls, _hash_label in (
    ("MD5", "MD5"),
    ("SHA1", "SHA-1"),
    ("SHA224", "SHA-224"),
    ("SHA256", "SHA-256"),
    ("SHA384", "SHA-384"),
    ("SHA512", "SHA-512"),
    ("SHA3_224", "SHA3-224"),
    ("SHA3_256", "SHA3-256"),
    ("SHA3_384", "SHA3-384"),
    ("SHA3_512", "SHA3-512"),
    ("BLAKE2b", "BLAKE2b"),
    ("BLAKE2s", "BLAKE2s"),
):
    _register(
        _spec(
            f"cryptography.hazmat.primitives.hashes.{_hash_cls}",
            "cryptography",
            _hash_label,
            AlgorithmFamily.HASH,
            AlgorithmClass.HASH,
            QuantumRisk.WEAKENED_GROVER,
            "digest",
            primitive="hash",
            rule_id=f"ast.cryptography.hash.{_hash_cls.lower()}",
        )
    )

# -- cryptography symmetric & hashes ------------------------------------------
_register(
    _spec(
        "cryptography.fernet.Fernet",
        "cryptography",
        "AES-128-CBC+HMAC-SHA256",
        AlgorithmFamily.SYMMETRIC,
        AlgorithmClass.SYMMETRIC,
        QuantumRisk.WEAKENED_GROVER,
        "encrypt",
        primitive="ae",
        rule_id="ast.cryptography.fernet",
    ),
    _spec(
        "cryptography.fernet.Fernet.generate_key",
        "cryptography",
        "AES-128-CBC+HMAC-SHA256",
        AlgorithmFamily.SYMMETRIC,
        AlgorithmClass.SYMMETRIC,
        QuantumRisk.WEAKENED_GROVER,
        "keygen",
        primitive="ae",
        rule_id="ast.cryptography.fernet.keygen",
    ),
)

for _cipher_cls, _alg_label in (
    ("AES", "AES"),
    ("AES128", "AES-128"),
    ("AES256", "AES-256"),
    ("ChaCha20", "ChaCha20"),
    ("TripleDES", "3DES"),
    ("Blowfish", "Blowfish"),
    ("ARC4", "RC4"),
):
    _register(
        _spec(
            f"cryptography.hazmat.primitives.ciphers.algorithms.{_cipher_cls}",
            "cryptography",
            _alg_label,
            AlgorithmFamily.SYMMETRIC,
            AlgorithmClass.SYMMETRIC,
            QuantumRisk.WEAKENED_GROVER,
            "cipher-init",
            primitive="block-cipher"
            if _cipher_cls not in {"ChaCha20", "ARC4"}
            else "stream-cipher",
            rule_id=f"ast.cryptography.cipher.{_cipher_cls.lower()}",
        )
    )

for _aead_cls, _alg_label in (
    ("AESGCM", "AES-GCM"),
    ("AESCCM", "AES-CCM"),
    ("ChaCha20Poly1305", "ChaCha20-Poly1305"),
):
    _register(
        _spec(
            f"cryptography.hazmat.primitives.ciphers.aead.{_aead_cls}",
            "cryptography",
            _alg_label,
            AlgorithmFamily.SYMMETRIC,
            AlgorithmClass.SYMMETRIC,
            QuantumRisk.WEAKENED_GROVER,
            "aead-init",
            primitive="ae",
            rule_id=f"ast.cryptography.aead.{_aead_cls.lower()}",
        )
    )

# -- PyCryptodome (Crypto.* and Cryptodome.*) ---------------------------------
for _pkg in ("Crypto", "Cryptodome"):
    _register(
        _spec(
            f"{_pkg}.Cipher.AES.new",
            "pycryptodome",
            "AES",
            AlgorithmFamily.SYMMETRIC,
            AlgorithmClass.SYMMETRIC,
            QuantumRisk.WEAKENED_GROVER,
            "encrypt",
            primitive="block-cipher",
            rule_id="ast.pycryptodome.aes",
        ),
        _spec(
            f"{_pkg}.Cipher.DES3.new",
            "pycryptodome",
            "3DES",
            AlgorithmFamily.SYMMETRIC,
            AlgorithmClass.SYMMETRIC,
            QuantumRisk.WEAKENED_GROVER,
            "encrypt",
            primitive="block-cipher",
            rule_id="ast.pycryptodome.des3",
        ),
        _spec(
            f"{_pkg}.Cipher.ChaCha20.new",
            "pycryptodome",
            "ChaCha20",
            AlgorithmFamily.SYMMETRIC,
            AlgorithmClass.SYMMETRIC,
            QuantumRisk.WEAKENED_GROVER,
            "encrypt",
            primitive="stream-cipher",
            rule_id="ast.pycryptodome.chacha20",
        ),
        _spec(
            f"{_pkg}.PublicKey.RSA.generate",
            "pycryptodome",
            "RSA",
            AlgorithmFamily.RSA,
            AlgorithmClass.PUBLIC_KEY_ENCRYPTION,
            QuantumRisk.VULNERABLE_SHOR,
            "keygen",
            primitive="pke",
            rule_id="ast.pycryptodome.rsa.keygen",
        ),
        _spec(
            f"{_pkg}.PublicKey.RSA.import_key",
            "pycryptodome",
            "RSA",
            AlgorithmFamily.RSA,
            AlgorithmClass.PUBLIC_KEY_ENCRYPTION,
            QuantumRisk.VULNERABLE_SHOR,
            "keyimport",
            primitive="pke",
            rule_id="ast.pycryptodome.rsa.import",
        ),
        _spec(
            f"{_pkg}.PublicKey.DSA.generate",
            "pycryptodome",
            "DSA",
            AlgorithmFamily.DSA,
            AlgorithmClass.SIGNATURE,
            QuantumRisk.VULNERABLE_SHOR,
            "keygen",
            primitive="signature",
            rule_id="ast.pycryptodome.dsa.keygen",
        ),
        _spec(
            f"{_pkg}.PublicKey.ECC.generate",
            "pycryptodome",
            "ECDSA",
            AlgorithmFamily.ECDSA,
            AlgorithmClass.SIGNATURE,
            QuantumRisk.VULNERABLE_SHOR,
            "keygen",
            primitive="signature",
            rule_id="ast.pycryptodome.ecc.keygen",
        ),
        _spec(
            f"{_pkg}.Hash.SHA256.new",
            "pycryptodome",
            "SHA-256",
            AlgorithmFamily.HASH,
            AlgorithmClass.HASH,
            QuantumRisk.WEAKENED_GROVER,
            "digest",
            primitive="hash",
            rule_id="ast.pycryptodome.sha256",
        ),
        _spec(
            f"{_pkg}.Hash.SHA512.new",
            "pycryptodome",
            "SHA-512",
            AlgorithmFamily.HASH,
            AlgorithmClass.HASH,
            QuantumRisk.WEAKENED_GROVER,
            "digest",
            primitive="hash",
            rule_id="ast.pycryptodome.sha512",
        ),
        _spec(
            f"{_pkg}.Hash.MD5.new",
            "pycryptodome",
            "MD5",
            AlgorithmFamily.HASH,
            AlgorithmClass.HASH,
            QuantumRisk.WEAKENED_GROVER,
            "digest",
            primitive="hash",
            rule_id="ast.pycryptodome.md5",
        ),
    )

# -- PyNaCl (nacl.*) ----------------------------------------------------------
_register(
    _spec(
        "nacl.signing.SigningKey.generate",
        "pynacl",
        "Ed25519",
        AlgorithmFamily.ED25519,
        AlgorithmClass.SIGNATURE,
        QuantumRisk.VULNERABLE_SHOR,
        "keygen",
        primitive="signature",
        rule_id="ast.pynacl.signing.keygen",
    ),
    _spec(
        "nacl.public.PrivateKey.generate",
        "pynacl",
        "X25519",
        AlgorithmFamily.X25519,
        AlgorithmClass.KEY_EXCHANGE,
        QuantumRisk.VULNERABLE_SHOR,
        "keygen",
        primitive="key-agree",
        rule_id="ast.pynacl.x25519.keygen",
    ),
    _spec(
        "nacl.public.Box",
        "pynacl",
        "X25519+XSalsa20-Poly1305",
        AlgorithmFamily.X25519,
        AlgorithmClass.KEY_EXCHANGE,
        QuantumRisk.VULNERABLE_SHOR,
        "encrypt",
        primitive="key-agree",
        rule_id="ast.pynacl.public_box",
    ),
    _spec(
        "nacl.public.SealedBox",
        "pynacl",
        "X25519+XSalsa20-Poly1305",
        AlgorithmFamily.X25519,
        AlgorithmClass.PUBLIC_KEY_ENCRYPTION,
        QuantumRisk.VULNERABLE_SHOR,
        "encrypt",
        primitive="pke",
        rule_id="ast.pynacl.sealed_box",
    ),
    _spec(
        "nacl.secret.SecretBox",
        "pynacl",
        "XSalsa20-Poly1305",
        AlgorithmFamily.SYMMETRIC,
        AlgorithmClass.SYMMETRIC,
        QuantumRisk.WEAKENED_GROVER,
        "encrypt",
        primitive="ae",
        rule_id="ast.pynacl.secret_box",
    ),
    _spec(
        "nacl.hash.sha256",
        "pynacl",
        "SHA-256",
        AlgorithmFamily.HASH,
        AlgorithmClass.HASH,
        QuantumRisk.WEAKENED_GROVER,
        "digest",
        primitive="hash",
        rule_id="ast.pynacl.sha256",
    ),
    _spec(
        "nacl.hash.sha512",
        "pynacl",
        "SHA-512",
        AlgorithmFamily.HASH,
        AlgorithmClass.HASH,
        QuantumRisk.WEAKENED_GROVER,
        "digest",
        primitive="hash",
        rule_id="ast.pynacl.sha512",
    ),
    _spec(
        "nacl.hash.blake2b",
        "pynacl",
        "BLAKE2b",
        AlgorithmFamily.HASH,
        AlgorithmClass.HASH,
        QuantumRisk.WEAKENED_GROVER,
        "digest",
        primitive="hash",
        rule_id="ast.pynacl.blake2b",
    ),
)


# --------------------------------------------------------------------------- #
# Dynamic-argument APIs (hashlib.new, hashlib.pbkdf2_hmac, hmac.new, hmac.digest)
# --------------------------------------------------------------------------- #


def _normalize_hash_name(raw: object) -> tuple[str, QuantumRisk] | None:
    if not isinstance(raw, str):
        return None
    key = raw.strip().lower().replace("-", "_")
    if key in _HASHLIB_ALGS:
        return _HASHLIB_ALGS[key]
    compact = key.replace("_", "")
    for known, info in _HASHLIB_ALGS.items():
        if known.replace("_", "") == compact:
            return info
    return None


def _extract_arg(
    call: ast.Call,
    pos_index: int,
    kw_name: str,
    resolve_const: Callable[[ast.AST], object | None],
) -> object | None:
    if len(call.args) > pos_index:
        return resolve_const(call.args[pos_index])
    for kw in call.keywords:
        if kw.arg == kw_name:
            return resolve_const(kw.value)
    return None


def resolve_dynamic_call(
    symbol: str,
    call: ast.Call,
    resolve_const: Callable[[ast.AST], object | None],
    resolve_sym: Callable[[ast.AST], str | None],
) -> tuple[ApiSpec, str | None] | None:
    """Resolve calls whose algorithm is passed as an argument."""
    if symbol == "hashlib.new":
        raw_name = _extract_arg(call, 0, "name", resolve_const)
        matched = _normalize_hash_name(raw_name)
        if matched is not None:
            alg_name, risk = matched
            return (
                _spec(
                    symbol,
                    "hashlib",
                    alg_name,
                    AlgorithmFamily.HASH,
                    AlgorithmClass.HASH,
                    risk,
                    "digest",
                    primitive="hash",
                    rule_id=f"ast.hashlib.new.{alg_name.lower().replace('-', '_')}",
                ),
                None,
            )
        return (
            _spec(
                symbol,
                "hashlib",
                "Hash (unresolved)",
                AlgorithmFamily.HASH,
                AlgorithmClass.HASH,
                QuantumRisk.UNKNOWN,
                "digest",
                primitive="hash",
                confidence=0.45,
                rule_id="ast.hashlib.new.unresolved",
            ),
            "algorithm argument to hashlib.new() is non-constant or unrecognized",
        )

    if symbol == "hashlib.pbkdf2_hmac":
        raw_name = _extract_arg(call, 0, "hash_name", resolve_const)
        matched = _normalize_hash_name(raw_name)
        if matched is not None:
            alg_name, risk = matched
            return (
                _spec(
                    symbol,
                    "hashlib",
                    f"PBKDF2-HMAC-{alg_name}",
                    AlgorithmFamily.HASH,
                    AlgorithmClass.HASH,
                    risk,
                    "keyderive",
                    primitive="kdf",
                    rule_id=f"ast.hashlib.pbkdf2_hmac.{alg_name.lower().replace('-', '_')}",
                ),
                None,
            )
        return (
            _spec(
                symbol,
                "hashlib",
                "PBKDF2-HMAC (unresolved)",
                AlgorithmFamily.HASH,
                AlgorithmClass.HASH,
                QuantumRisk.UNKNOWN,
                "keyderive",
                primitive="kdf",
                confidence=0.45,
                rule_id="ast.hashlib.pbkdf2_hmac.unresolved",
            ),
            "hash_name argument to hashlib.pbkdf2_hmac() is non-constant or unrecognized",
        )

    if symbol in {"hmac.new", "hmac.digest"}:
        raw_name = _extract_arg(call, 2, "digestmod", resolve_const)
        matched = _normalize_hash_name(raw_name)
        if matched is None and len(call.args) > 2:
            arg_sym = resolve_sym(call.args[2])
            if arg_sym and arg_sym.startswith("hashlib."):
                matched = _normalize_hash_name(arg_sym.split(".", 1)[1])
        if matched is not None:
            alg_name, risk = matched
            return (
                _spec(
                    symbol,
                    "hmac",
                    f"HMAC-{alg_name}",
                    AlgorithmFamily.HASH,
                    AlgorithmClass.HASH,
                    risk,
                    "mac",
                    primitive="mac",
                    rule_id=f"ast.hmac.{alg_name.lower().replace('-', '_')}",
                ),
                None,
            )
        return (
            _spec(
                symbol,
                "hmac",
                "HMAC (unresolved)",
                AlgorithmFamily.HASH,
                AlgorithmClass.HASH,
                QuantumRisk.UNKNOWN,
                "mac",
                primitive="mac",
                confidence=0.45,
                rule_id="ast.hmac.unresolved",
            ),
            f"digestmod argument to {symbol}() is non-constant or unrecognized",
        )

    return None


DYNAMIC_API_SYMBOLS: Mapping[str, bool] = {
    "hashlib.new": True,
    "hashlib.pbkdf2_hmac": True,
    "hmac.new": True,
    "hmac.digest": True,
}
