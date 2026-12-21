"""Test-first specification for reliable Python AST cryptographic discovery."""

from __future__ import annotations

from pathlib import Path

from pqc_forge.cbom import build_cbom
from pqc_forge.config import ForgeConfig, merge_overrides
from pqc_forge.inventory import scan_project
from pqc_forge.inventory.ast_python import analyze_python_source
from pqc_forge.models import AlgorithmFamily, QuantumRisk


def _analyze(code: str, filename: str = "sample.py") -> tuple[list[dict[str, object]], list[str]]:
    result = analyze_python_source(code, path=filename)
    detections = [
        {
            "algorithm": d.algorithm,
            "family": d.family,
            "operation": d.operation,
            "resolved_symbol": d.resolved_symbol,
            "line": d.line,
            "column": d.column,
            "quantum_risk": d.quantum_risk,
            "confidence": d.confidence,
            "uncertainty": d.uncertainty,
        }
        for d in result.detections
    ]
    return detections, [diag.message for diag in result.diagnostics]


# --------------------------------------------------------------------------- #
# Positive cases: imports, aliases, chained aliases, constants, scopes
# --------------------------------------------------------------------------- #


def test_direct_and_aliased_imports() -> None:
    code = (
        "import hashlib as h\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa as r\n"
        "digest = h.sha256(b'payload').digest()\n"
        "key = r.generate_private_key(public_exponent=65537, key_size=2048)\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    algs = {d["algorithm"] for d in detections}
    assert "SHA-256" in algs
    assert "RSA" in algs
    rsa_det = next(d for d in detections if d["algorithm"] == "RSA")
    assert rsa_det["line"] == 4
    assert rsa_det["operation"] == "keygen"
    assert "rsa.generate_private_key" in str(rsa_det["resolved_symbol"])


def test_chained_assignment_aliases_and_nested_attributes() -> None:
    code = (
        "import cryptography.hazmat.primitives.asymmetric.mlkem as mk\n"
        "gen_fn = mk.MLKEM768PrivateKey.generate\n"
        "alias_fn = gen_fn\n"
        "priv = alias_fn()\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    assert len(detections) == 1
    assert detections[0]["algorithm"] == "ML-KEM-768"
    assert detections[0]["family"] is AlgorithmFamily.ML_KEM
    assert detections[0]["quantum_risk"] is QuantumRisk.PQC
    assert detections[0]["line"] == 4


def test_keyword_positional_and_constant_propagation() -> None:
    code = (
        "import hashlib\n"
        "import hmac\n"
        "ALG = 'sha384'\n"
        "d1 = hashlib.new('sha256', b'a')\n"
        "d2 = hashlib.new(name=ALG)\n"
        "m = hmac.new(b'k', b'msg', digestmod='sha512')\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    algs = [d["algorithm"] for d in detections]
    assert "SHA-256" in algs
    assert "SHA-384" in algs
    assert "HMAC-SHA-512" in algs


def test_conditional_branches_functions_and_classes() -> None:
    code = (
        "import ssl\n"
        "from Crypto.Cipher import AES\n"
        "class BankChannel:\n"
        "    def connect(self, strict: bool):\n"
        "        if strict:\n"
        "            return ssl.create_default_context()\n"
        "        return AES.new(b'0' * 16, AES.MODE_GCM)\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    algs = {d["algorithm"] for d in detections}
    assert "TLS" in algs
    assert "AES" in algs


def test_pynacl_and_pycryptodome_signatures() -> None:
    code = (
        "from nacl.signing import SigningKey\n"
        "from Crypto.PublicKey import ECC\n"
        "sk = SigningKey.generate()\n"
        "ecc_key = ECC.generate(curve='P-256')\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    algs = {d["algorithm"] for d in detections}
    assert "Ed25519" in algs
    assert "ECDSA" in algs


def test_unicode_source_file() -> None:
    code = (
        "# \u9280\u884c\u30bb\u30ad\u30e5\u30ea\u30c6\u30a3\n"
        "import hashlib\n"
        "digest = hashlib.sha256('\u65e5\u672c\u8a9e'.encode('utf-8'))\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    assert len(detections) == 1
    assert detections[0]["algorithm"] == "SHA-256"


# --------------------------------------------------------------------------- #
# Negative cases: MUST NOT generate cryptographic findings
# --------------------------------------------------------------------------- #


def test_comments_docstrings_and_string_literals_ignored() -> None:
    code = (
        '"""Docstring mentioning hashlib.sha256(b"x") and rsa.generate_private_key()."""\n'
        "# rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "msg = 'MLKEM768PrivateKey.generate()'\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    assert detections == []


def test_import_only_without_call_produces_no_finding() -> None:
    code = (
        "import hashlib\n"
        "import ssl\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa, mlkem\n"
        "x = 1 + 2\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    assert detections == []


def test_unrelated_objects_and_variable_names_ignored() -> None:
    code = (
        "class FakeCrypto:\n"
        "    def generate_private_key(self):\n"
        "        return 'not-crypto'\n"
        "    def sha256(self, data):\n"
        "        return data\n"
        "rsa_token = FakeCrypto().generate_private_key()\n"
        "mlkem_dummy = FakeCrypto().sha256(b'abc')\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    assert detections == []


def test_shadowed_imports_and_reassigned_variables_ignored() -> None:
    code = (
        "import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "hashlib = object()\n"
        "def helper(rsa):\n"
        "    return rsa.generate_private_key()\n"
        "class MockHash:\n"
        "    def sha256(self, x): return x\n"
        "hashlib = MockHash()\n"
        "hashlib.sha256(b'safe')\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    assert detections == []


def test_dynamic_imports_and_unresolved_calls() -> None:
    code = (
        "import importlib\n"
        "mod = importlib.import_module('hashlib')\n"
        "fn = getattr(mod, 'sha256')\n"
        "fn(b'data')\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    assert detections == []


def test_non_constant_hashlib_new_reports_uncertainty_without_guessing() -> None:
    code = (
        "import hashlib\n"
        "def hash_it(alg_name: str, data: bytes):\n"
        "    return hashlib.new(alg_name, data)\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    assert len(detections) == 1
    assert detections[0]["quantum_risk"] is QuantumRisk.UNKNOWN
    assert detections[0]["uncertainty"] is not None


# --------------------------------------------------------------------------- #
# Error handling, diagnostics, integration, deduplication, and CBOM
# --------------------------------------------------------------------------- #


def test_syntax_error_produces_diagnostic_without_crashing() -> None:
    code = "def broken(:\n    pass\n"
    detections, diags = _analyze(code, filename="broken.py")
    assert detections == []
    assert len(diags) == 1
    assert "syntax" in diags[0].lower()


def test_scan_project_ast_integration_dedup_and_cbom(tmp_path: Path) -> None:
    root = tmp_path / "bank_repo"
    root.mkdir()
    (root / "crypto_ops.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa, mlkem\n"
        "k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "k2 = mlkem.MLKEM768PrivateKey.generate()\n"
        "# rsa.generate_private_key() in comment should not add AST finding\n",
        encoding="utf-8",
    )
    (root / "bad.py").write_text("def oops(:\n  pass\n", encoding="utf-8")

    config = ForgeConfig()
    report = scan_project(root, config)

    # Syntax error recorded in diagnostics without aborting scan
    assert any("bad.py" in err for err in report.errors)

    # AST findings present with detection_method='ast'
    ast_findings = [f for f in report.findings if f.metadata.get("detection_method") == "ast"]
    assert len(ast_findings) >= 2
    assert all(f.metadata.get("resolved_symbol") for f in ast_findings)

    # Line 2 RSA should not be duplicated by both AST and regex
    line2_rsa = [
        f
        for f in report.findings
        if f.file == "crypto_ops.py" and f.line == 2 and f.family is AlgorithmFamily.RSA
    ]
    assert len(line2_rsa) == 1
    assert line2_rsa[0].metadata.get("detection_method") == "ast"

    # CBOM integration produces clean non-duplicated components
    cbom = build_cbom(scan_report=report, deterministic=True).to_cdx_dict()
    alg_names = [c["name"] for c in cbom["components"] if c["type"] == "cryptographic-asset"]
    assert len(alg_names) == len(set(alg_names))


def test_python_ast_can_be_disabled_for_regex_only_compat(tmp_path: Path) -> None:
    root = tmp_path / "compat"
    root.mkdir()
    (root / "app.py").write_text(
        "import hashlib\nhashlib.sha256(b'hello')\n",
        encoding="utf-8",
    )
    cfg = merge_overrides(ForgeConfig(), {"scan": {"python_ast": False}})
    report = scan_project(root, cfg)
    assert all(f.metadata.get("detection_method") != "ast" for f in report.findings)


def test_loop_and_with_shadowing_and_cryptography_hashes() -> None:
    code = (
        "import hashlib\n"
        "from cryptography.hazmat.primitives import hashes\n"
        "for hashlib in [object()]:\n"
        "    pass\n"
        "hashlib.sha256(b'shadowed')\n"
        "with open('x') as hashes:\n"
        "    hashes.SHA256()\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    assert detections == []


def test_cryptography_hashes_and_pqc_public_import() -> None:
    code = (
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey\n"
        "h = hashes.SHA256()\n"
        "pk = MLKEM768PublicKey.from_public_bytes(b'0' * 1184)\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    algs = {d["algorithm"] for d in detections}
    assert algs == {"SHA-256", "ML-KEM-768"}


def test_scan_is_deterministic_with_ast(tmp_path: Path) -> None:
    root = tmp_path / "det"
    root.mkdir()
    (root / "a.py").write_text(
        "import hashlib\nhashlib.sha256(b'1')\nhashlib.sha512(b'2')\n",
        encoding="utf-8",
    )
    r1 = scan_project(root, ForgeConfig())
    r2 = scan_project(root, ForgeConfig())
    assert [f.id for f in r1.findings] == [f.id for f in r2.findings]
    assert [f.line for f in r1.findings] == [f.line for f in r2.findings]


# --------------------------------------------------------------------------- #
# AST-01: Branch-aware control flow
# --------------------------------------------------------------------------- #


def test_ast01_branch_aware_constant_propagation() -> None:
    # Different algorithms in if/else -> ambiguous/unresolved (never silently MD5)
    diff_code = (
        "import hashlib\nif cond():\n    ALG = 'sha256'\nelse:\n    ALG = 'md5'\nhashlib.new(ALG)\n"
    )
    detections, diags = _analyze(diff_code)
    assert diags == []
    assert len(detections) == 1
    assert detections[0]["algorithm"] == "Hash (unresolved)"
    assert detections[0]["quantum_risk"] is QuantumRisk.UNKNOWN
    assert detections[0]["uncertainty"] is not None

    # Same algorithm in both branches -> preserved
    same_code = (
        "import hashlib\n"
        "if cond():\n"
        "    ALG = 'sha256'\n"
        "else:\n"
        "    ALG = 'sha256'\n"
        "hashlib.new(ALG)\n"
    )
    same_dets, _ = _analyze(same_code)
    assert len(same_dets) == 1
    assert same_dets[0]["algorithm"] == "SHA-256"
    assert same_dets[0]["uncertainty"] is None

    # Missing else branch -> ambiguous
    no_else_code = (
        "import hashlib\nALG = 'sha256'\nif cond():\n    ALG = 'sha512'\nhashlib.new(ALG)\n"
    )
    no_else_dets, _ = _analyze(no_else_code)
    assert len(no_else_dets) == 1
    assert no_else_dets[0]["quantum_risk"] is QuantumRisk.UNKNOWN

    # Constant False branch does not leak into outer scope; True branch executes
    const_branch_code = (
        "import hashlib\n"
        "if False:\n"
        "    hashlib = object()\n"
        "if True:\n"
        "    d = hashlib.sha256(b'ok')\n"
        "else:\n"
        "    hashlib = object()\n"
    )
    const_dets, _ = _analyze(const_branch_code)
    assert len(const_dets) == 1
    assert const_dets[0]["algorithm"] == "SHA-256"


# --------------------------------------------------------------------------- #
# AST-02: Lambda, comprehensions, and walrus scopes
# --------------------------------------------------------------------------- #


def test_ast02_lambda_comprehension_and_walrus_shadowing() -> None:
    code = (
        "import hashlib\n"
        "fn = lambda hashlib: hashlib.sha256(b'x')\n"
        "a = [hashlib.sha256(b'x') for hashlib in [object()]]\n"
        "b = {hashlib.sha256(b'x') for hashlib in [object()]}\n"
        "c = {k: hashlib.sha256(b'x') for k, hashlib in [('k', object())]}\n"
        "g = (hashlib.sha256(b'x') for hashlib in [object()])\n"
        "if (hashlib := object()):\n"
        "    hashlib.sha256(b'x')\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    assert detections == []


def test_ast02_comprehension_does_not_corrupt_outer_scope() -> None:
    code = (
        "import hashlib\n"
        "def outer():\n"
        "    vals = [hashlib.sha256(b'x') for hashlib in [object()]]\n"
        "    return hashlib.sha256(b'real')\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    assert len(detections) == 1
    assert detections[0]["line"] == 4


# --------------------------------------------------------------------------- #
# AST-03: Class vs method scopes
# --------------------------------------------------------------------------- #


def test_ast03_class_attribute_does_not_shadow_module_import_in_method() -> None:
    code = (
        "import hashlib\n"
        "class BankService:\n"
        "    hashlib = object()\n"
        "    def real_hash(self, data: bytes):\n"
        "        return hashlib.sha256(data)\n"
        "    def shadowed_param(self, hashlib):\n"
        "        return hashlib.sha256(b'fake')\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    assert len(detections) == 1
    assert detections[0]["line"] == 5
    assert detections[0]["algorithm"] == "SHA-256"


# --------------------------------------------------------------------------- #
# AST-04: Same-line deduplication preserves distinct calls
# --------------------------------------------------------------------------- #


def test_ast04_same_line_multiple_calls_preserved(tmp_path: Path) -> None:
    root = tmp_path / "sameline"
    root.mkdir()
    (root / "ops.py").write_text(
        "import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "a, b = hashlib.sha256(b'1'), hashlib.sha256(b'2')\n"
        "c, d = hashlib.sha512(b'3'), rsa.generate_private_key(65537, 2048)\n",
        encoding="utf-8",
    )
    report = scan_project(root, ForgeConfig())
    line3 = [f for f in report.findings if f.file == "ops.py" and f.line == 3]
    line4 = [f for f in report.findings if f.file == "ops.py" and f.line == 4]
    assert len(line3) == 2
    assert len({f.id for f in line3}) == 2
    assert {f.algorithm for f in line4} == {"SHA-512", "RSA"}


# --------------------------------------------------------------------------- #
# AST-05: Legacy ssl.wrap_socket
# --------------------------------------------------------------------------- #


def test_ast05_ssl_wrap_socket_detected() -> None:
    code = "import ssl\nsock = ssl.wrap_socket(raw_sock)\n"
    detections, diags = _analyze(code)
    assert diags == []
    assert len(detections) == 1
    assert detections[0]["algorithm"] == "TLS"
    assert detections[0]["operation"] == "tls-wrap"
    assert detections[0]["quantum_risk"] is QuantumRisk.UNKNOWN


# --------------------------------------------------------------------------- #
# AST-06: Global and nonlocal invalidation
# --------------------------------------------------------------------------- #


def test_ast06_global_and_nonlocal_reassignment() -> None:
    code = (
        "import hashlib\n"
        "def mutate_global():\n"
        "    global hashlib\n"
        "    hashlib = object()\n"
        "hashlib.sha256(b'after_global')\n"
        "def outer():\n"
        "    from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "    def inner():\n"
        "        nonlocal rsa\n"
        "        rsa = object()\n"
        "    return rsa.generate_private_key(65537, 2048)\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    assert detections == []


# --------------------------------------------------------------------------- #
# Interaction tests
# --------------------------------------------------------------------------- #


def test_interaction_conditional_then_lambda() -> None:
    code = (
        "import hashlib\n"
        "if cond():\n"
        "    ALG = 'sha256'\n"
        "else:\n"
        "    ALG = 'sha384'\n"
        "fn = lambda hashlib: hashlib.new(ALG)\n"
        "out = hashlib.new(ALG)\n"
    )
    detections, diags = _analyze(code)
    assert diags == []
    assert len(detections) == 1
    assert detections[0]["line"] == 7
    assert detections[0]["quantum_risk"] is QuantumRisk.UNKNOWN
