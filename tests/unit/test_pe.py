"""Comprehensive and adversarial tests for static PE32/PE32+ cryptographic discovery."""

from __future__ import annotations

import struct
from pathlib import Path

from pqc_forge.cbom import build_cbom, validate_cbom
from pqc_forge.config import ForgeConfig, merge_overrides
from pqc_forge.inventory import scan_project
from pqc_forge.inventory.elf import ELF_MAGIC
from pqc_forge.inventory.pe import (
    DOS_MAGIC,
    PE_SIGNATURE,
    analyze_pe_bytes,
    analyze_pe_file_if_pe,
    parse_pe_bytes,
)
from pqc_forge.models import AlgorithmFamily, QuantumRisk


def _build_synthetic_pe(
    *,
    is_64: bool = True,
    machine: int = 0x8664,  # x64
    is_dll: bool = False,
    imports: dict[str, list[str]] | None = None,
    delay_imports: dict[str, list[str]] | None = None,
    exports: list[str] | None = None,
    pdb_path: str | None = None,
    rodata_strings: bytes = b"",
) -> bytes:
    """Build a minimal, structurally valid PE32 or PE32+ binary in memory."""
    e_lfanew = 0x80
    coff_size = 20
    opt_size = 240 if is_64 else 224
    num_sections = 1
    sec_table_off = e_lfanew + 4 + coff_size + opt_size
    raw_start = 0x400
    sec_rva = 0x1000
    image_base = 0x140000000 if is_64 else 0x400000

    rdata = bytearray()

    def _add_cstr(text: str) -> int:
        rva = sec_rva + len(rdata)
        rdata.extend(text.encode("utf-8") + b"\x00")
        return rva

    def _add_import_by_name(name: str) -> int:
        rva = sec_rva + len(rdata)
        rdata.extend(struct.pack("<H", 0) + name.encode("utf-8") + b"\x00")
        if len(rdata) % 2:
            rdata.append(0)
        return rva

    # 1. Standard Imports
    imp_rva = 0
    imp_size = 0
    if imports:
        dll_entries: list[tuple[int, int]] = []
        entry_sz = 8 if is_64 else 4
        fmt = "<Q" if is_64 else "<I"
        for dll_name, funcs in imports.items():
            dll_rva = _add_cstr(dll_name)
            hint_rvas = [_add_import_by_name(fn) for fn in funcs]
            ilt_rva = sec_rva + len(rdata)
            for hrva in hint_rvas:
                rdata.extend(struct.pack(fmt, hrva))
            rdata.extend(b"\x00" * entry_sz)
            dll_entries.append((ilt_rva, dll_rva))
        imp_rva = sec_rva + len(rdata)
        for ilt_rva, dll_rva in dll_entries:
            rdata.extend(struct.pack("<IIIII", ilt_rva, 0, 0, dll_rva, ilt_rva))
        rdata.extend(b"\x00" * 20)
        imp_size = (len(dll_entries) + 1) * 20

    # 2. Delay-Load Imports (RVA-based: grAttrs=1)
    delay_rva = 0
    delay_size = 0
    if delay_imports:
        delay_descs: list[tuple[int, int]] = []
        entry_sz = 8 if is_64 else 4
        fmt = "<Q" if is_64 else "<I"
        for dll_name, funcs in delay_imports.items():
            dll_rva = _add_cstr(dll_name)
            hint_rvas = [_add_import_by_name(fn) for fn in funcs]
            int_rva = sec_rva + len(rdata)
            for hrva in hint_rvas:
                rdata.extend(struct.pack(fmt, hrva))
            rdata.extend(b"\x00" * entry_sz)
            delay_descs.append((dll_rva, int_rva))
        delay_rva = sec_rva + len(rdata)
        for dll_rva, int_rva in delay_descs:
            rdata.extend(struct.pack("<IIIIIIII", 1, dll_rva, 0, 0, int_rva, 0, 0, 0))
        rdata.extend(b"\x00" * 32)
        delay_size = (len(delay_descs) + 1) * 32

    # 3. Exports
    exp_rva = 0
    exp_size = 0
    if exports:
        name_rvas = [_add_cstr(sym) for sym in exports]
        names_table_rva = sec_rva + len(rdata)
        for nrva in name_rvas:
            rdata.extend(struct.pack("<I", nrva))
        exp_rva = sec_rva + len(rdata)
        rdata.extend(
            struct.pack(
                "<IIHHIIIIIII",
                0,
                0,
                0,
                0,
                0,
                1,
                len(exports),
                len(exports),
                sec_rva,
                names_table_rva,
                sec_rva,
            )
        )
        exp_size = 40

    # 4. Debug RSDS
    dbg_rva = 0
    dbg_size = 0
    if pdb_path:
        rsds_off = raw_start + len(rdata)
        rsds_blob = (
            b"RSDS" + b"\x11" * 16 + struct.pack("<I", 1) + pdb_path.encode("utf-8") + b"\x00"
        )
        rdata.extend(rsds_blob)
        dbg_rva = sec_rva + len(rdata)
        rdata.extend(struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, len(rsds_blob), sec_rva, rsds_off))
        dbg_size = 28

    if rodata_strings:
        rdata.extend(rodata_strings)

    total_len = raw_start + len(rdata)
    buf = bytearray(total_len)
    buf[0:2] = DOS_MAGIC
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = PE_SIGNATURE

    characteristics = 0x0002 | (0x2000 if is_dll else 0)
    struct.pack_into(
        "<HHIIIHH",
        buf,
        e_lfanew + 4,
        machine,
        num_sections,
        0,
        0,
        0,
        opt_size,
        characteristics,
    )

    opt_off = e_lfanew + 4 + coff_size
    if is_64:
        struct.pack_into("<H", buf, opt_off, 0x020B)
        struct.pack_into("<Q", buf, opt_off + 24, image_base)
        struct.pack_into("<I", buf, opt_off + 108, 16)
        dd_off = opt_off + 112
    else:
        struct.pack_into("<H", buf, opt_off, 0x010B)
        struct.pack_into("<I", buf, opt_off + 28, image_base)
        struct.pack_into("<I", buf, opt_off + 92, 16)
        dd_off = opt_off + 96

    dirs = [(0, 0)] * 16
    dirs[0] = (exp_rva, exp_size)
    dirs[1] = (imp_rva, imp_size)
    dirs[6] = (dbg_rva, dbg_size)
    dirs[13] = (delay_rva, delay_size)
    for idx, (rva, sz) in enumerate(dirs):
        struct.pack_into("<II", buf, dd_off + idx * 8, rva, sz)

    # Single .rdata section
    buf[sec_table_off : sec_table_off + 8] = b".rdata\x00\x00"
    struct.pack_into(
        "<IIII",
        buf,
        sec_table_off + 8,
        len(rdata),
        sec_rva,
        len(rdata),
        raw_start,
    )
    buf[raw_start : raw_start + len(rdata)] = rdata
    return bytes(buf)


# --------------------------------------------------------------------------- #
# Format, architecture, imports, delay-imports, exports, and debug info
# --------------------------------------------------------------------------- #


def test_pe32_plus_x64_and_pe32_x86_arm64_apis() -> None:
    pe64 = _build_synthetic_pe(
        is_64=True,
        machine=0x8664,
        is_dll=False,
        imports={
            "bcrypt.dll": ["BCryptOpenAlgorithmProvider", "BCryptGenRandom"],
            "ncrypt.dll": ["NCryptCreatePersistedKey"],
            "advapi32.dll": ["CryptAcquireContextW"],
            "crypt32.dll": ["CertOpenStore"],
            "libcrypto-3-x64.dll": ["EVP_aes_256_gcm", "RSA_generate_key_ex"],
        },
        delay_imports={"schannel.dll": ["InitializeSecurityContextW"]},
        exports=["OQS_KEM_ml_kem_768_keypair"],
        pdb_path="C:\\build\\payments_gw.pdb",
    )
    res = analyze_pe_bytes(pe64, path="payments_gw.exe")
    assert res.header is not None
    assert res.header.pe_format == "PE32+"
    assert res.header.machine == "x64"
    assert res.header.pe_type == "EXE"
    assert res.header.stripped is False
    assert res.header.pdb_path == "C:\\build\\payments_gw.pdb"
    assert res.header.has_imports and res.header.has_delay_imports and res.header.has_exports

    algs = {d.algorithm for d in res.detections}
    assert {
        "Windows CNG (BCrypt)",
        "Windows CNG RNG (BCryptGenRandom)",
        "Windows CNG (NCrypt)",
        "Windows CryptoAPI",
        "TLS / X.509 (Windows)",
        "AES",
        "RSA",
        "ML-KEM",
    } <= algs

    # Generic BCrypt remains UNKNOWN; OpenSSL-compatible resolved to OpenSSL/libcrypto
    bcrypt_det = next(d for d in res.detections if d.symbol_name == "BCryptOpenAlgorithmProvider")
    assert bcrypt_det.quantum_risk is QuantumRisk.UNKNOWN
    aes_det = next(d for d in res.detections if d.symbol_name == "EVP_aes_256_gcm")
    assert aes_det.library == "OpenSSL/libcrypto"

    # PE32 x86 DLL & PE32+ ARM64
    pe32 = _build_synthetic_pe(
        is_64=False,
        machine=0x014C,
        is_dll=True,
        imports={"wolfssl.dll": ["wc_AesGcmEncrypt", "wolfSSL_CTX_new"]},
    )
    res32 = analyze_pe_bytes(pe32, path="wolf.dll")
    assert res32.header is not None
    assert res32.header.pe_format == "PE32"
    assert res32.header.machine == "x86"
    assert res32.header.pe_type == "DLL"
    assert res32.header.stripped is True
    assert {"AES", "TLS"} <= {d.algorithm for d in res32.detections}

    arm64 = _build_synthetic_pe(is_64=True, machine=0xAA64, is_dll=False)
    res_arm = analyze_pe_bytes(arm64, path="arm64.exe")
    assert res_arm.header is not None
    assert res_arm.header.machine == "ARM64"
    assert any(d.kind == "missing-imports" for d in res_arm.diagnostics)


# --------------------------------------------------------------------------- #
# Negative tests
# --------------------------------------------------------------------------- #


def test_pe_negative_controls() -> None:
    # 1. DLL filename alone (non-PE bytes) does not produce findings
    res_non_pe = analyze_pe_bytes(b"not a pe file", path="bcrypt.dll")
    assert res_non_pe.detections == []
    assert any(d.kind == "invalid-pe" for d in res_non_pe.diagnostics)

    # 2. Crypto-related strings in .rdata without imports/exports produce no findings
    pe_strings = _build_synthetic_pe(
        rodata_strings=b"RSA_generate_key_ex\x00EVP_aes_256_gcm\x00BCryptEncrypt\x00",
    )
    res_str = analyze_pe_bytes(pe_strings, path="strings_only.exe")
    assert res_str.detections == []

    # 3. Generic BCrypt + general OS advapi32.dll do not fabricate AES/RSA
    pe_bcrypt = _build_synthetic_pe(
        imports={"bcrypt.dll": ["BCryptEncrypt"], "advapi32.dll": ["RegOpenKeyExW"]}
    )
    res_bc = analyze_pe_bytes(pe_bcrypt, path="generic_bcrypt.exe")
    assert not any(d.algorithm in {"AES", "RSA"} for d in res_bc.detections)
    assert not any(d.symbol_name == "advapi32.dll" for d in res_bc.detections)


# --------------------------------------------------------------------------- #
# Malformed, truncated, invalid RVA, oversized counts
# --------------------------------------------------------------------------- #


def test_pe_malformed_and_boundary_inputs() -> None:
    for bad in (
        b"",
        b"MZ" + b"\x00" * 10,
        b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x99999999),  # bad e_lfanew
        b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x40) + b"NOPE" + b"\x00" * 40,
    ):
        parsed = parse_pe_bytes(bad, path="bad.exe")
        assert parsed.diagnostics

    # Invalid import RVA (0xdeadbeef)
    pe = bytearray(_build_synthetic_pe(imports={"bcrypt.dll": ["BCryptGenRandom"]}))
    # Overwrite DataDirectory[1] RVA in PE32+ (e_lfanew=0x80 + 4 + 20 + 112 + 8)
    dd1_off = 0x80 + 4 + 20 + 112 + 8
    struct.pack_into("<II", pe, dd1_off, 0xDEADBEEF, 40)
    res_rva = analyze_pe_bytes(bytes(pe), path="bad_rva.exe")
    assert any(d.kind == "invalid-import-rva" for d in res_rva.diagnostics)

    # Oversized NumberOfSections (5000 > _MAX_SECTIONS=256)
    pe_sec = bytearray(_build_synthetic_pe())
    struct.pack_into("<H", pe_sec, 0x80 + 6, 5000)
    res_sec = parse_pe_bytes(bytes(pe_sec), path="many_sec.exe")
    assert any(d.kind == "section-limit" for d in res_sec.diagnostics)


# --------------------------------------------------------------------------- #
# Integration: AST + ELF + PE + CBOM + backward compatibility
# --------------------------------------------------------------------------- #


def test_scan_project_ast_elf_pe_and_cbom_integration(tmp_path: Path) -> None:
    root = tmp_path / "enterprise_mixed"
    root.mkdir()
    (root / "app.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import mlkem\n"
        "k = mlkem.MLKEM768PrivateKey.generate()\n",
        encoding="utf-8",
    )
    (root / "native.so").write_bytes(ELF_MAGIC + bytes([2, 1, 1]) + b"\x00" * 10)  # malformed ELF
    (root / "crypto_gw.dll").write_bytes(
        _build_synthetic_pe(
            is_64=True,
            machine=0x8664,
            is_dll=True,
            imports={"libcrypto-3-x64.dll": ["RSA_generate_key_ex", "EVP_aes_256_gcm"]},
        )
    )

    report = scan_project(root, ForgeConfig())
    assert report.summary.files_scanned == 3
    assert any("native.so" in err for err in report.errors)

    pe_findings = [f for f in report.findings if f.metadata.get("detection_method") == "pe"]
    assert len(pe_findings) >= 3
    assert all(f.line == 0 for f in pe_findings)
    assert any(f.family is AlgorithmFamily.RSA for f in pe_findings)

    cbom = build_cbom(scan_report=report, deterministic=True).to_cdx_dict()
    assert validate_cbom(cbom).valid
    rsa_comp = next(c for c in cbom["components"] if c["name"] == "RSA")
    occ = rsa_comp["evidence"]["occurrences"][0]
    assert occ["location"] == "crypto_gw.dll"
    assert "line" not in occ
    assert "offset" in occ


def test_pe_binary_can_be_disabled(tmp_path: Path) -> None:
    root = tmp_path / "compat_pe"
    root.mkdir()
    (root / "gw.exe").write_bytes(_build_synthetic_pe(imports={"bcrypt.dll": ["BCryptGenRandom"]}))
    cfg = merge_overrides(ForgeConfig(), {"scan": {"pe_binary": False}})
    report = scan_project(root, cfg)
    assert report.findings == []
    assert any("binary" in s.reason for s in report.skipped)


# --------------------------------------------------------------------------- #
# Regression tests for PE-01 .. PE-03
# --------------------------------------------------------------------------- #


def test_pe01_overlapping_sections_and_ambiguous_rva_rejected() -> None:
    buf = bytearray(0x600)
    buf[0:2] = DOS_MAGIC
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = PE_SIGNATURE
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664, 2, 0, 0, 0, 240, 0x0002)
    opt_off = 0x84 + 20
    struct.pack_into("<H", buf, opt_off, 0x020B)
    struct.pack_into("<Q", buf, opt_off + 24, 0x140000000)
    struct.pack_into("<I", buf, opt_off + 108, 16)
    # Import table at RVA 0x1000, Delay-load at RVA 0x1100 (both inside overlapping region)
    struct.pack_into("<II", buf, opt_off + 112 + 8, 0x1000, 40)
    struct.pack_into("<II", buf, opt_off + 112 + 13 * 8, 0x1100, 32)
    sec_off = opt_off + 240
    # Identical/overlapping section RVAs
    buf[sec_off : sec_off + 8] = b".sec0\x00\x00\x00"
    struct.pack_into("<IIII", buf, sec_off + 8, 0x200, 0x1000, 0x100, 0x400)
    buf[sec_off + 40 : sec_off + 48] = b".sec1\x00\x00\x00"
    struct.pack_into("<IIII", buf, sec_off + 48, 0x200, 0x1000, 0x100, 0x500)

    res = analyze_pe_bytes(bytes(buf), path="overlap.exe")
    kinds = {d.kind for d in res.diagnostics}
    assert "overlapping-sections" in kinds
    assert "ambiguous-import-rva" in kinds
    assert "ambiguous-delay-import-rva" in kinds
    assert res.detections == []


def test_pe02_e_lfanew_validation_for_non_pe_extensions(tmp_path: Path) -> None:
    # Arbitrary file starting with MZ and containing PE\0\0 NOT at e_lfanew must be ignored
    fake = tmp_path / "fake.dat"
    fake_bytes = bytearray(
        b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x80) + b"PE\x00\x00" + b"X" * 100
    )
    fake.write_bytes(bytes(fake_bytes))
    assert analyze_pe_file_if_pe(fake, relative_path="fake.dat") is None

    # Real PE with non-standard .bin extension and e_lfanew > 4096 is still detected
    pe_bytes = _build_synthetic_pe(imports={"bcrypt.dll": ["BCryptGenRandom"]})
    real_bin = tmp_path / "real.bin"
    real_bin.write_bytes(pe_bytes)
    res = analyze_pe_file_if_pe(real_bin, relative_path="real.bin")
    assert res is not None
    assert any(d.symbol_name == "BCryptGenRandom" for d in res.detections)


def test_pe03_invalid_and_truncated_delay_load_import_diagnostics() -> None:
    # Out-of-range delay-load RVA
    pe_bad = bytearray(_build_synthetic_pe())
    dd13_off = 0x80 + 4 + 20 + 112 + 13 * 8
    struct.pack_into("<II", pe_bad, dd13_off, 0xDEADBEEF, 32)
    res_bad = analyze_pe_bytes(bytes(pe_bad), path="bad_delay.exe")
    assert any(d.kind == "invalid-delay-import-rva" for d in res_bad.diagnostics)
    assert res_bad.detections == []

    # Truncated delay-load size (< 32 bytes)
    pe_trunc = bytearray(_build_synthetic_pe())
    struct.pack_into("<II", pe_trunc, dd13_off, 0x1000, 16)
    res_trunc = analyze_pe_bytes(bytes(pe_trunc), path="trunc_delay.exe")
    assert any(d.kind == "invalid-delay-import-rva" for d in res_trunc.diagnostics)
