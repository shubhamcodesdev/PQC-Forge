# Independent Security and Correctness Audit — Python AST Discovery (Milestone 02, Stage 1)

**Date:** 2026-12-21
**Scope:** `src/pqc_forge/inventory/ast_python/*`, `src/pqc_forge/inventory/scanner.py`, `src/pqc_forge/config.py`, `tests/unit/test_ast_python.py`
**Final Verdict:** **VERIFIED WITH CONDITIONS**

---

## 1. Executive Summary

The Python AST discovery engine (`src/pqc_forge/inventory/ast_python/`) provides non-executing `ast.parse()` analysis, clean integration with `ScanReport` and CycloneDX 1.6 CBOM, and backward-compatible configuration (`scan.python_ast = True`, configurable to `False`). All 238 existing and AST tests pass (6 skipped on Windows due to symlink privileges), and `ruff`, `mypy --strict`, and `python -m build` pass.

However, an independent adversarial test corpus uncovered **1 High**, **4 Medium**, and **1 Low** confirmed defects in control-flow constant propagation, Python scope/shadowing rules, same-line deduplication, and legacy `ssl` API coverage.

---

## 2. Prioritized Findings

### Confirmed Defects

| ID | Severity | Type | File & Lines | Summary |
| --- | --- | --- | --- | --- |
| **AST-01** | **High** | False Negative / Misclassification | `src/pqc_forge/inventory/ast_python/resolver.py:68-73`, `109-121` | **Conditional branch constant overwrite:** `CryptoAstVisitor` walks `if`/`else` sequentially in the same scope; `if cond(): ALG='sha256' else: ALG='md5'` overwrites `ALG` with `'md5'`, reporting only `MD5` with `confidence=0.95` and `uncertainty=None` while missing `SHA-256`. Conversely, `if False: hashlib = object()` leaks into the outer scope and suppresses subsequent detections. |
| **AST-02** | **Medium** | False Positive | `src/pqc_forge/inventory/ast_python/resolver.py:211-244` | **Missing lambda, comprehension, and walrus (`:=`) scoping:** `visit_Lambda`, `visit_ListComp`/`SetComp`/`DictComp`/`GeneratorExp`, and `visit_NamedExpr` are not implemented, so `lambda hashlib: hashlib.sha256(...)`, `[hashlib.sha256(...) for hashlib in [object()]]`, and `if (hashlib := object()): hashlib.sha256(...)` all produce false positives. |
| **AST-03** | **Medium** | False Negative | `src/pqc_forge/inventory/ast_python/resolver.py:227-240` | **Class-body vs. method scope mismatch:** `visit_ClassDef` pushes a class scope onto `self._scopes` while visiting methods inside it. In Python, class-body attributes do not enclose methods (`def m(self): hashlib...` resolves to module scope, not `C.hashlib`), causing false negatives when a class attribute shares a name with an imported module. |
| **AST-04** | **Medium** | Data Loss / Dedup | `src/pqc_forge/inventory/scanner.py:315-318` | **Same-line multiple-call deduplication:** `ast_key = (relative, det.line, det.rule_id, det.algorithm, det.operation)` omits `det.column`, dropping a second distinct call on the same line (e.g., `a, b = hashlib.sha256(b'1'), hashlib.sha256(b'2')`). |
| **AST-05** | **Medium** | False Negative | `src/pqc_forge/inventory/ast_python/registry.py:93-112` | **Missing legacy `ssl.wrap_socket`:** `ssl.wrap_socket` (present in Python <3.12 and legacy banking codebases) is absent from `STATIC_API_SPECS`. |
| **AST-06** | **Low** | False Positive | `src/pqc_forge/inventory/ast_python/resolver.py:109-121` | **`global` / `nonlocal` declarations ignored:** `def f(): global hashlib; hashlib = object()` updates only the function scope, leaving module-level `hashlib` active and causing a false positive outside `f()`. |

### Architectural Limitations (Non-Defect Gaps)

- **AL-01:** Regex scanning still runs on comment/string lines where AST produced no finding (`# hashlib.sha256(...)` still emits a lower-confidence regex finding when `python_ast=True`).
- **AL-02:** No inter-procedural data-flow or method-call tracking on returned instances (e.g., `cipher = Cipher(...); cipher.encryptor()`).
- **AL-03:** Non-constant expressions like string concatenation (`"sha" + "256"`) are treated as non-constant and produce `Hash (unresolved)` with `QuantumRisk.UNKNOWN` (safe/conservative, not a defect).

---

## 3. Reproducible Evidence

Executed via read-only `PYTHONPATH=src python -c "..."` against `analyze_python_source()`:

- **AST-01 (Conditional overwrite):**
  ```python
  import hashlib
  if cond():
      ALG = 'sha256'
  else:
      ALG = 'md5'
  hashlib.new(ALG)
  ```
  Observed: `L7:C1 MD5 (digest) risk=weakened-grover sym=hashlib.new unc=None` (`SHA-256` missed; no uncertainty).
- **AST-02 (Lambda / Comprehension / Walrus false positives):**
  - `fn = lambda hashlib: hashlib.sha256(b'x')` -> Observed: `L3:C22 SHA-256 (digest)` (false positive).
  - `[hashlib.sha256(b'x') for hashlib in [object()]]` -> Observed: `L3:C8 SHA-256 (digest)` (false positive).
  - `if (hashlib := object()): hashlib.sha256(b'x')` -> Observed: `L4:C5 SHA-256 (digest)` (false positive).
- **AST-03 (Class scope leak into method):**
  ```python
  import hashlib
  class C:
      hashlib = object()
      def m(self):
          return hashlib.sha256(b'x')
  ```
  Observed: `(no detections)` (false negative).
- **AST-04 (Same-line two calls):**
  `a, b = hashlib.sha256(b'1'), hashlib.sha256(b'2')` produces `L3:C8` and `L3:C30` in `analyze_python_source()`, but `scanner.py:315` collapses them to 1 finding because `det.column` is omitted from `ast_key`.

---

## 4. Backward-Compatibility & Test Quality Assessment

- **Backward Compatibility:** `ScanConfig.python_ast` defaults to `True`, which replaces matching-line regex findings on `.py` files with higher-confidence AST findings (preserving `also_matched_rules`). Setting `scan.python_ast = False` cleanly restores regex-only behavior. Existing config files and `ScanReport` (`1.0`) schemas remain valid.
- **Test Quality Gaps:** The existing 18 tests in `tests/unit/test_ast_python.py` do not test:
  1. Conflicting `if`/`else` constant assignments.
  2. Lambda, comprehension, or walrus (`:=`) shadowing.
  3. Class-body attribute vs. method-scope resolution.
  4. Multiple calls to the same API on the same line (`scanner.py` dedup).
  5. `global` / `nonlocal` reassignments.

---

## 5. Verification Commands & Results

Executed on Windows 11 (Python 3.13.0):

| Command | Exit Code | Observed Result |
| --- | --- | --- |
| `PYTHONPATH=src pytest -q` | `0` | **238 passed, 6 skipped** (Windows symlink tests), 1 cosmetic `PytestCollectionWarning` |
| `python -m ruff check src tests tools benchmarks` | `0` | **All checks passed** |
| `python -m ruff format --check src tests tools benchmarks` | `0` | **93 files already formatted** |
| `python -m mypy src/pqc_forge` | `0` | **Success: no issues found in 60 source files** |
| `python -m build` | `0` | **Successfully built** `pqc_forge-0.1.0.tar.gz` and `pqc_forge-0.1.0-py3-none-any.whl` |

---

## 6. Prioritized Remediation Plan

1. **Fix AST-01 (`resolver.py`):** Implement `visit_If` to snapshot/fork scope state across `body` and `orelse`, and on join, invalidate (mark `None`/ambiguous) any symbol or constant whose value differs between branches (never silently letting `else` overwrite `if`).
2. **Fix AST-02 (`resolver.py`):** Implement `visit_Lambda`, `visit_ListComp`/`SetComp`/`DictComp`/`GeneratorExp` (pushing child scope and clearing target variables), and `visit_NamedExpr` (clearing/updating walrus target).
3. **Fix AST-03 (`resolver.py`):** Do not leave `ClassDef`'s scope on `self._scopes` when visiting nested `FunctionDef`/`AsyncFunctionDef` methods (evaluate class body in a temporary scope, then pop or bypass class scope for methods).
4. **Fix AST-04 (`scanner.py`):** Include `det.column` in `ast_key` (`(relative, det.line, det.column, det.rule_id, det.algorithm, det.operation)`).
5. **Fix AST-05 (`registry.py`) & AST-06 (`resolver.py`):** Register `ssl.wrap_socket`, and handle `visit_Global`/`visit_Nonlocal` by clearing outer bindings when mutated.
6. **Add regression tests** for all 6 findings in `tests/unit/test_ast_python.py`.
