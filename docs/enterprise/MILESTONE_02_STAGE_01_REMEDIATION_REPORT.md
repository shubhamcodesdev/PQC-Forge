# Milestone 02, Stage 1 Remediation Report — Python AST Reliability

**Date:** 2026-12-21
**Source Audit:** `docs/enterprise/MILESTONE_02_STAGE_01_INDEPENDENT_AUDIT.md`
**Updated Stage 1 Verdict:** **PASS**

---

## 1. Root Causes & Implemented Changes

| ID | Root Cause | Implementation Change |
| --- | --- | --- |
| **AST-01** | Sequential `if`/`else` traversal overwrote bindings in the same scope and leaked unreachable `if False:` reassignments. | Separated scope management into `ScopeStack` (`src/pqc_forge/inventory/ast_python/scope.py`) with `snapshot()`, `restore()`, and `merge_branches()`. `visit_If()` in `resolver.py` prunes literal `True`/`False` branches and conservatively joins general `if`/`else` branches, invalidating conflicting bindings to `None`. Loops and `try`/`except` blocks also merge conservatively. |
| **AST-02** | `visit_Lambda`, comprehension visitors, and `visit_NamedExpr` were absent, so parameters/targets failed to shadow outer imports. | Implemented `visit_Lambda`, `visit_ListComp`, `visit_SetComp`, `visit_DictComp`, `visit_GeneratorExp`, and `visit_NamedExpr` in `resolver.py` (with `"comprehension"` scope frames and `allow_comprehension=False` for walrus targets). |
| **AST-03** | `visit_ClassDef` pushed a class frame onto `self._scopes` that enclosed nested methods, violating Python LEGB rules. | `ScopeStack._visible_frames()` skips enclosing `"class"` frames when resolving names from nested methods/functions/comprehensions. |
| **AST-04** | `scanner.py` omitted `det.column` from `ast_key` and `_finding_id`, collapsing multiple calls on one line. | Included `det.column` in `ast_key` and `_finding_id` in `src/pqc_forge/inventory/scanner.py`. |
| **AST-05** | `ssl.wrap_socket` was missing from `STATIC_API_SPECS`. | Registered `ssl.wrap_socket` (`algorithm="TLS"`, `operation="tls-wrap"`, `quantum_risk=QuantumRisk.UNKNOWN`) in `src/pqc_forge/inventory/ast_python/registry.py`. |
| **AST-06** | `global` and `nonlocal` declarations were not modeled. | Added `globals_declared` / `nonlocals_declared` tracking in `ScopeStack` and `visit_Global` / `visit_Nonlocal` in `resolver.py` so outer bindings are conservatively invalidated when mutated. Also retained `visit_With` / `visit_AsyncWith` target clearing. |

---

## 2. Before / After Adversarial Corpus Results

| Adversarial Case | Before Remediation | After Remediation |
| --- | --- | --- |
| `if False: hashlib = object(); hashlib.sha256(b'x')` | `(no detections)` (false negative) | `L5:C1 SHA-256 (digest)` |
| `if cond(): ALG='sha256' else: ALG='md5'; hashlib.new(ALG)` | `MD5` with `uncertainty=None` (misclassified) | `Hash (unresolved)` (`QuantumRisk.UNKNOWN`, `uncertainty` set) |
| `lambda hashlib: hashlib.sha256(b'x')` | `SHA-256` (false positive) | `(no detections)` |
| `[hashlib.sha256(b'x') for hashlib in [object()]]` | `SHA-256` (false positive) | `(no detections)` |
| `if (hashlib := object()): hashlib.sha256(b'x')` | `SHA-256` (false positive) | `(no detections)` |
| `def f(): global hashlib; hashlib = object(); hashlib.sha256(b'x')` | `SHA-256` (false positive) | `(no detections)` |
| `class C: hashlib = object(); def m(self): return hashlib.sha256(b'x')` | `(no detections)` (false negative) | `L6:C16 SHA-256 (digest)` |
| `a, b = hashlib.sha256(b'1'), hashlib.sha256(b'2')` (in `scan_project`) | 1 finding | 2 distinct findings (`C8` and `C30`) |
| `ssl.wrap_socket(sock)` | `(no detections)` | `TLS (tls-wrap)` (`QuantumRisk.UNKNOWN`) |

---

## 3. Tests Added

Added 8 regression and interaction tests in `tests/unit/test_ast_python.py`:
- `test_ast01_branch_aware_constant_propagation`
- `test_ast02_lambda_comprehension_and_walrus_shadowing`
- `test_ast02_comprehension_does_not_corrupt_outer_scope`
- `test_ast03_class_attribute_does_not_shadow_module_import_in_method`
- `test_ast04_same_line_multiple_calls_preserved`
- `test_ast05_ssl_wrap_socket_detected`
- `test_ast06_global_and_nonlocal_reassignment`
- `test_interaction_conditional_then_lambda`

---

## 4. Verification Commands & Exit Codes

Executed on Windows 11 (Python 3.13.0) after all edits:

| Command | Exit Code | Observed Result |
| --- | --- | --- |
| `PYTHONPATH=src pytest -q` | `0` | **246 passed, 6 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` |
| `python -m ruff check src tests tools benchmarks` | `0` | **All checks passed** |
| `python -m ruff format --check src tests tools benchmarks` | `0` | **94 files already formatted** |
| `python -m mypy src/pqc_forge` | `0` | **Success: no issues found in 61 source files** |
| `python -m build` | `0` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |

---

## 5. Remaining Limitations

- Intra-procedural lexical-scope analysis only; no inter-procedural data-flow, return-value type inference, or method-call tracking on returned instances (e.g., `cipher = Cipher(...); cipher.encryptor()`).
- Dynamic `getattr`/`importlib` calls are intentionally not resolved statically.
- Non-Python languages remain regex-only in Stage 1.
