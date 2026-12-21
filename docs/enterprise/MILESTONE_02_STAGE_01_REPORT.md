# Milestone 02, Stage 1 Report — Reliable Python AST Discovery

**Date:** 2026-12-21
**Scope:** Conservative Python AST cryptographic discovery (`src/pqc_forge/inventory/ast_python/`), scanner integration, deduplication, and regression tests.
**Final Verdict:** **PASS**

---

## 1. Architecture Implemented

- `src/pqc_forge/inventory/ast_python/models.py`: Typed structures (`ApiSpec`, `AstDetection`, `AstDiagnostic`, `AstScanResult`).
- `src/pqc_forge/inventory/ast_python/registry.py`: Conservative static and dynamic-argument API registry (`cryptography`, `hashlib`, `hmac`, `ssl`, PyCryptodome, PyNaCl).
- `src/pqc_forge/inventory/ast_python/resolver.py`: Scope-aware `CryptoAstVisitor` handling imports, aliases, chained assignments, literal constant propagation, function/class scopes, and shadowing (`Assign`, `For`, `With`, `ExceptHandler`, `Delete`, parameters).
- `src/pqc_forge/inventory/ast_python/analyzer.py`: Safe `ast.parse()` wrapper capturing syntax and recursion errors as diagnostics.
- `src/pqc_forge/inventory/scanner.py` & `src/pqc_forge/config.py`: Integrated Python AST discovery (configurable via `scan.python_ast`, default `True`) with line-level AST/regex deduplication preserving `also_matched_rules`.

---

## 2. Supported APIs and Detection Patterns

- **`cryptography`:** `rsa`, `dsa`, `ec`, `dh`, `ed25519`, `ed448`, `x25519`, `x448`, `mlkem` (`MLKEM512/768/1024` PrivateKey & PublicKey), `mldsa` (`MLDSA44/65/87` PrivateKey & PublicKey), `ciphers.algorithms.*`, `ciphers.aead.*`, `fernet.Fernet`, `hashes.*`.
- **`hashlib` / `hmac`:** Direct hash constructors, `hashlib.new`, `hashlib.pbkdf2_hmac`, `hashlib.scrypt`, `hmac.new`, `hmac.digest`.
- **`ssl`:** `create_default_context`, `SSLContext`, `_create_unverified_context`.
- **PyCryptodome (`Crypto` / `Cryptodome`):** `Cipher.{AES,DES3,ChaCha20}`, `PublicKey.{RSA,DSA,ECC}`, `Hash.{SHA256,SHA512,MD5}`.
- **PyNaCl (`nacl`):** `signing.SigningKey.generate`, `public.{PrivateKey.generate,Box,SealedBox}`, `secret.SecretBox`, `hash.{sha256,sha512,blake2b}`.

---

## 3. Test Matrix and Actual Results

18 dedicated tests in `tests/unit/test_ast_python.py` covering:
- Positive: direct/aliased imports, chained assignment aliases, nested attributes, keyword/positional args, constant propagation, branches/functions/classes, PyNaCl & PyCryptodome, `cryptography.hazmat.primitives.hashes` + PQC public key import, Unicode source.
- Negative (zero false positives): comments/docstrings/strings, import-only, unrelated objects/variable names, shadowed imports (`Assign`, function params, `For`, `With`), dynamic `importlib`/`getattr` calls.
- Uncertainty & Diagnostics: non-constant `hashlib.new(alg_name)` -> `QuantumRisk.UNKNOWN` + `uncertainty`; `SyntaxError` -> `AstDiagnostic` without aborting scan.
- Integration: `scan_project` deduplication, CBOM uniqueness, determinism, and `scan.python_ast=False` backward compatibility.

---

## 4. False-Positive & False-Negative Cases Investigated

- **Shadowing via `for`/`with`/`except`:** Adversarial review identified that `for hashlib in ...` or `with ctx() as hashes:` would not clear outer module bindings. Fixed in `resolver.py` (`visit_For`, `visit_AsyncFor`, `visit_With`, `visit_AsyncWith`, `visit_ExceptHandler`) and covered by `test_loop_and_with_shadowing_and_cryptography_hashes`.
- **Missing `cryptography.hazmat.primitives.hashes.*` & PQC `PublicKey.from_public_bytes`:** Added to `registry.py` and covered by `test_cryptography_hashes_and_pqc_public_import`.

---

## 5. Backward Compatibility & CBOM Integration

- All existing inventory, migration, and CBOM tests pass without modification.
- `scan.python_ast = False` restores regex-only scanning.
- `ScanReport` schema (`1.0`) is unchanged; AST metadata lives in `ScanFinding.metadata`.
- CBOM builder (`test_scan_project_ast_integration_dedup_and_cbom`) produces deduplicated `cryptographic-asset` components.

---

## 6. Known Limitations & Unresolved Defects

- No inter-procedural data-flow or return-value tracking (e.g., `cipher_obj.encrypt(...)`).
- Dynamic `getattr`/`importlib` calls are not resolved statically (intentional to avoid false positives).
- Non-Python languages remain regex-only in Stage 1.
- No unresolved in-scope correctness defects remain. (Note: PQC-Forge is not yet a complete banking-production enterprise platform.)

---

## 7. Exact Commands Executed & Exit Codes

| Command | Exit Code | Observed Result |
| --- | --- | --- |
| `PYTHONPATH=src pytest -q` | `0` | **238 passed, 6 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` |
| `python -m ruff check src tests tools benchmarks` | `0` | **All checks passed** |
| `python -m ruff format --check src tests tools benchmarks` | `0` | **93 files already formatted** |
| `python -m mypy src/pqc_forge` | `0` | **Success: no issues found in 60 source files** |
| `python -m build` | `0` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |
