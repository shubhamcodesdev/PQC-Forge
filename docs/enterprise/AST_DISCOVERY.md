# Python AST Cryptographic Discovery

PQC-Forge includes a conservative, non-executing Python AST discovery engine (`src/pqc_forge/inventory/ast_python/`) integrated into `scan_project()`.

## Architecture

1. **Safe Parsing (`analyzer.py`):** Uses Python's `ast.parse()` without `eval`, `exec`, or dynamic imports. Captures `SyntaxError`, `RecursionError`, and `ValueError` as non-fatal `AstDiagnostic` entries recorded in `ScanReport.errors`.
2. **Scope-Aware Resolution (`resolver.py`):** Tracks module/function/class scopes, `import` / `from ... import ... [as ...]` bindings, chained assignment aliases, and literal constant propagation (`str | int | bytes | bool`). Shadows/clears bindings on parameter shadowing, reassignment, `for`/`with`/`except` target binding, and `del`.
3. **Conservative API Registry (`registry.py`):** Matches confirmed cryptographic API calls across:
   - `cryptography` (asymmetric classical & ML-KEM/ML-DSA, symmetric ciphers/AEAD, Fernet, hashes)
   - `hashlib` (`md5`, `sha*`, `sha3_*`, `blake2*`, `shake_*`, `new`, `pbkdf2_hmac`, `scrypt`)
   - `hmac` (`new`, `digest`)
   - `ssl` (`create_default_context`, `SSLContext`, `_create_unverified_context`)
   - PyCryptodome (`Crypto.*` / `Cryptodome.*`)
   - PyNaCl (`nacl.*`)

## Strict Epistemic Rules

- Importing a library without calling a cryptographic API produces **no finding**.
- Comments, docstrings, string literals, variable names, and unrelated methods with identical names produce **no finding**.
- Non-constant algorithm arguments (e.g., `hashlib.new(var)`) emit an explicit `UNKNOWN` quantum-risk finding with `confidence=0.45` and `metadata.uncertainty` rather than guessing.

## Integration & Configuration

- Enabled by default (`scan.python_ast = true` in `ScanConfig`). Set `scan.python_ast = false` to restore regex-only scanning.
- When both AST and regex match the same `(file, line, family/algorithm)`, the AST finding is kept and the regex rule ID is preserved in `metadata.also_matched_rules` to prevent duplicate CBOM assets.

## Limitations

- Intra-procedural and lexical-scope constant propagation only; no inter-procedural data-flow, return-value type inference, or dynamic `getattr`/`importlib` resolution.
- Method calls on returned instances (e.g., `cipher_obj.encrypt(...)`) are not tracked beyond the constructor/factory call.
- Non-Python languages continue to use regex-based discovery in this stage.
