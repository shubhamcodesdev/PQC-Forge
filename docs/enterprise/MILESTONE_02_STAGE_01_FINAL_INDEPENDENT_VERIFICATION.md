# Final Independent Verification — Milestone 02, Stage 1 (Python AST Discovery)

**Date:** 2026-12-21
**Verdict:** **VERIFIED**

---

## 1. Files and Functions Inspected

- `src/pqc_forge/inventory/ast_python/scope.py`: `ScopeFrame`, `ScopeStack` (`_visible_frames`, `lookup_symbol`, `lookup_constant`, `declare_global`, `declare_nonlocal`, `bind_symbol`, `bind_constant`, `merge_branches`).
- `src/pqc_forge/inventory/ast_python/resolver.py`: `CryptoAstVisitor` (`visit_If`, `_visit_loop`, `_visit_try_block`, `visit_With`, `visit_AsyncWith`, `visit_Lambda`, `_visit_comprehension`, `visit_NamedExpr`, `visit_ClassDef`, `visit_Global`, `visit_Nonlocal`, `visit_Call`).
- `src/pqc_forge/inventory/ast_python/registry.py`: `STATIC_API_SPECS`, `DYNAMIC_API_SYMBOLS`, `resolve_dynamic_call`.
- `src/pqc_forge/inventory/scanner.py`: `scan_project()` AST integration, `seen_ast`, `ast_by_line_family`/`ast_by_line_alg`, `_finding_id()`.
- `tests/unit/test_ast_python.py`: All 23 AST unit and integration tests.
- `docs/enterprise/MILESTONE_02_STAGE_01_INDEPENDENT_AUDIT.md` & `docs/enterprise/MILESTONE_02_STAGE_01_REMEDIATION_REPORT.md`.

---

## 2. Original Six Audit Findings — Independent Reproduction

| ID | Verification Outcome | Observed Behavior |
| --- | --- | --- |
| **AST-01** | **Resolved** | Divergent `if`/`else` constants (`'sha256'` vs `'md5'`) merge to `None` -> `Hash (unresolved)` (`QuantumRisk.UNKNOWN`, `uncertainty` populated). `if False:` is pruned and does not leak into outer scope. |
| **AST-02** | **Resolved** | `lambda hashlib: ...`, `[... for hashlib in ...]`, and `if (hashlib := object()): ...` all shadow `hashlib` cleanly with zero false positives. |
| **AST-03** | **Resolved** | `ScopeStack._visible_frames()` skips enclosing `"class"` frames, so `class Outer: hashlib = object(); class Inner: hashlib = object(); def run(self): return hashlib.sha256(b'ok')` resolves `hashlib` to module scope (`SHA-256` detected). |
| **AST-04** | **Resolved** | `ast_key` and `_finding_id` include `det.column`, preserving `hashlib.sha256(b'1'), hashlib.sha256(b'2')` on one line as 2 distinct findings (`PF-c185e7bd73793595`, `PF-d27e3c7d1d83e077`). |
| **AST-05** | **Resolved** | `ssl.wrap_socket(sock)` emits `TLS (tls-wrap)` with `QuantumRisk.UNKNOWN` and no fabricated cipher/version. |
| **AST-06** | **Resolved** | `global` and `nonlocal` reassignments/deletions invalidate the target module/enclosing-function binding, preventing stale import false positives. |

---

## 3. Additional Adversarial Cases Tested (Read-Only Corpus)

| Case | Outcome | Notes |
| --- | --- | --- |
| Nested `if`/`elif`/`else` with 4 different algorithms | `Hash (unresolved)` (`unknown`) | Conservative ambiguity preserved across nested branches. |
| Loop (`for _ in items: ALG = 'md5'`) after `ALG = 'sha256'` | `Hash (unresolved)` (`unknown`) | Zero-or-many iteration uncertainty handled conservatively. |
| `try`/`except`/`else`/`finally` with conflicting assignments | `Hash (unresolved)` (`unknown`) | Exception path divergence handled conservatively. |
| Early `return` inside `if flag:` followed by `return hashlib.new(ALG)` | `MD5` inside `if`; `Hash (unresolved)` after `if` | Safe/conservative (no CFG termination pruning, so post-`if` produces uncertainty rather than fabricating `SHA-256` or `MD5`). |
| Nested `Outer` / `Inner` classes with shadowed `hashlib` | `SHA-256` detected inside `Inner.run` | Python LEGB semantics respected. |
| Nested comprehensions + walrus (`[(hashlib := object()) for ...]`) | `(no detections)` after walrus | Comprehension walrus correctly updates enclosing non-comprehension scope. |
| `global hashlib; del hashlib` inside function | `(no detections)` at module level | Deletion conservatively invalidates module binding. |
| `nonlocal hashlib; hashlib = object()` inside nested function | `(no detections)` in enclosing function | Enclosing function binding invalidated. |
| `ssl.create_default_context()` + `ctx.wrap_socket(...)` | `TLS (tls-context)` (`unknown`) | `create_default_context()` detected without fabricating cipher/version. |

---

## 4. Investigation of Initial `pytest` Exit Code 1

During the remediation pass, an initial rewrite of `resolver.py` temporarily omitted `visit_With` and `visit_AsyncWith`, causing `tests/unit/test_ast_python.py::test_loop_and_with_shadowing_and_cryptography_hashes` to fail with exit code 1 (actual defect during intermediate edit, not transient/environment). `visit_With` and `visit_AsyncWith` were restored in `resolver.py`, and all 246 tests subsequently passed.

---

## 5. Remaining Semantic Limitations

- **Line-number sensitivity of finding IDs:** `_finding_id(relative, det.line, ...)` includes `det.line` (consistent with existing regex findings), so inserting an unrelated header line shifts `PF-...` IDs.
- **No CFG termination pruning:** Early `return`/`raise` inside `if` does not prune the `then` path from post-`if` merging, yielding conservative `UNKNOWN` uncertainty rather than `SHA-256`.
- **Instance method tracking:** `ctx = ssl.create_default_context(); ctx.wrap_socket(...)` detects `create_default_context()` but does not track `ctx.wrap_socket(...)` as a separate call (intra-procedural factory/class-method scope only).

---

## 6. Independent Verification Commands & Results

Executed on Windows 11 (Python 3.13.0):

| Command | Exit Code | Observed Result |
| --- | --- | --- |
| `PYTHONPATH=src pytest -q` | `0` | **246 passed, 6 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` |
| `python -m ruff check src tests tools benchmarks` | `0` | **All checks passed** |
| `python -m ruff format --check src tests tools benchmarks` | `0` | **94 files already formatted** |
| `python -m mypy src/pqc_forge` | `0` | **Success: no issues found in 61 source files** |
| `python -m build` | `0` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |
