"""Comprehensive and adversarial tests for static Mach-O and FAT binary discovery."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from pqc_forge.cbom import build_cbom, validate_cbom
from pqc_forge.config import ForgeConfig, merge_overrides
from pqc_forge.inventory import scan_project
from pqc_forge.inventory.macho import (
    FAT_MAGIC_64_BE,
    FAT_MAGIC_BE,
    MH_CIGAM_64_LE,
    MH_CIGAM_LE,
    MH_MAGIC_64_BE,
    MH_MAGIC_BE,
    analyze_macho_bytes,
    analyze_macho_file_if_macho,
    parse_macho_bytes,
)
from pqc_forge.models import AlgorithmFamily, QuantumRisk


def _build_thin_macho(
    *,
    is_64: bool = True,
    little_endian: bool = True,
    cputype: int = 0x0100000C,  # ARM64
    filetype: int = 2,  # MH_EXECUTE
    dylibs: list[tuple[int, str]] | None = None,
    id_dylib: str | None = None,
    symbols: list[tuple[str, bool]] | None = None,
) -> bytes:
    """Build a minimal, structurally valid thin Mach-O 32/64 binary."""
    endian = "<" if little_endian else ">"
    if is_64:
        magic = MH_CIGAM_64_LE if little_endian else MH_MAGIC_64_BE
        ehdr_size = 32
    else:
        magic = MH_CIGAM_LE if little_endian else MH_MAGIC_BE
        ehdr_size = 28

    cmds_bytes = bytearray()
    ncmds = 0

    def _add_dylib_cmd(cmd_id: int, path: str) -> None:
        nonlocal ncmds
        raw_name = path.encode("utf-8") + b"\x00"
        pad = (8 - (24 + len(raw_name)) % 8) % 8
        cmdsize = 24 + len(raw_name) + pad
        cmds_bytes.extend(struct.pack(f"{endian}IIIIII", cmd_id, cmdsize, 24, 0, 0, 0))
        cmds_bytes.extend(raw_name + b"\x00" * pad)
        ncmds += 1

    if id_dylib:
        _add_dylib_cmd(0xD, id_dylib)
    for cmd_id, dpath in dylibs or []:
        _add_dylib_cmd(cmd_id, dpath)

    symtab_bytes = bytearray()
    strtab_bytes = bytearray(b"\x00")
    if symbols is not None:
        # Reserve space for LC_SYMTAB (24 bytes) + LC_DYSYMTAB (80 bytes)
        symoff = ehdr_size + len(cmds_bytes) + 24
        for sym_name, imported in symbols:
            strx = len(strtab_bytes)
            strtab_bytes.extend(sym_name.encode("utf-8") + b"\x00")
            n_type = 0x01 if imported else 0x0F  # N_EXT | (N_UNDF or N_SECT)
            if is_64:
                symtab_bytes.extend(
                    struct.pack(f"{endian}IBBHQ", strx, n_type, 0 if imported else 1, 0, 0)
                )
            else:
                symtab_bytes.extend(
                    struct.pack(f"{endian}IBBHI", strx, n_type, 0 if imported else 1, 0, 0)
                )
        stroff = symoff + len(symtab_bytes)
        cmds_bytes.extend(
            struct.pack(
                f"{endian}IIIIII",
                0x2,
                24,
                symoff,
                len(symbols),
                stroff,
                len(strtab_bytes),
            )
        )
        ncmds += 1

    sizeofcmds = len(cmds_bytes)
    if is_64:
        ehdr = magic + struct.pack(
            f"{endian}IIIIIII", cputype, 0, filetype, ncmds, sizeofcmds, 0, 0
        )
    else:
        ehdr = magic + struct.pack(f"{endian}IIIIII", cputype, 0, filetype, ncmds, sizeofcmds, 0)

    return bytes(ehdr + cmds_bytes + symtab_bytes + symtab_bytes * 0 + strtab_bytes)


def _build_fat_macho(slices: list[tuple[int, bytes]], *, is_fat64: bool = False) -> bytes:
    """Build a FAT32 or FAT64 universal binary from thin Mach-O slices."""
    magic = FAT_MAGIC_64_BE if is_fat64 else FAT_MAGIC_BE
    arch_size = 32 if is_fat64 else 20
    header_size = 8 + len(slices) * arch_size
    buf = bytearray(header_size)
    buf[0:4] = magic
    struct.pack_into(">I", buf, 4, len(slices))
    for idx, (cputype, sl_bytes) in enumerate(slices):
        off = len(buf)
        buf.extend(sl_bytes)
        aoff = 8 + idx * arch_size
        if is_fat64:
            struct.pack_into(">IIQQII", buf, aoff, cputype, 0, off, len(sl_bytes), 14, 0)
        else:
            struct.pack_into(">IIIII", buf, aoff, cputype, 0, off, len(sl_bytes), 14)
    return bytes(buf)


# --------------------------------------------------------------------------- #
# Thin Mach-O 32/64, endianness, FAT32/64, and crypto symbol discovery
# --------------------------------------------------------------------------- #


def test_macho64_le_and_macho32_be_symbols_and_dylibs() -> None:
    thin64 = _build_thin_macho(
        is_64=True,
        little_endian=True,
        cputype=0x0100000C,  # ARM64
        filetype=2,
        dylibs=[
            (0xC, "/System/Library/Frameworks/Security.framework/Security"),
            (0x80000018, "/opt/homebrew/lib/libcrypto.3.dylib"),
            (0x8000001F, "/usr/lib/system/libcommonCrypto.dylib"),
        ],
        symbols=[
            ("_CCCrypt", True),
            ("_CC_SHA256", True),
            ("_SecKeyCreateRandomKey", True),
            ("_SSLCreateContext", True),
            ("_EVP_aes_256_gcm", True),
            ("_$s9CryptoKit4P256O7SigningO", False),
        ],
    )
    res = analyze_macho_bytes(thin64, path="BankApp")
    assert res.is_fat is False
    assert len(res.slices) == 1
    assert res.slices[0].macho_format == "Mach-O 64"
    assert res.slices[0].cpu_type == "ARM64"
    assert res.slices[0].stripped is False

    algs = {d.algorithm for d in res.detections}
    assert {
        "Apple Security.framework",
        "Apple CommonCrypto",
        "OpenSSL (libcrypto)",
        "SHA-256",
        "Apple Security.framework (SecKey)",
        "TLS / X.509 (Apple)",
        "AES",
        "ECDSA",
    } <= algs

    # Generic CommonCrypto and SecKey must remain UNKNOWN
    cc_det = next(d for d in res.detections if d.symbol_name == "_CCCrypt")
    assert cc_det.quantum_risk is QuantumRisk.UNKNOWN
    assert cc_det.uncertainty is not None

    # OpenSSL-compatible resolved to OpenSSL/libcrypto
    aes_det = next(d for d in res.detections if d.symbol_name == "_EVP_aes_256_gcm")
    assert aes_det.library == "OpenSSL/libcrypto"

    # 32-bit Big-Endian Mach-O (PowerPC)
    thin32_be = _build_thin_macho(
        is_64=False,
        little_endian=False,
        cputype=18,  # PowerPC
        filetype=6,  # MH_DYLIB
        id_dylib="@rpath/liblegacy.dylib",
        symbols=[("_RSA_generate_key_ex", True)],
    )
    res32 = analyze_macho_bytes(thin32_be, path="liblegacy.dylib")
    assert res32.slices[0].macho_format == "Mach-O 32"
    assert res32.slices[0].endianness == "big"
    assert res32.slices[0].cpu_type == "PowerPC"
    assert res32.slices[0].id_dylib == "@rpath/liblegacy.dylib"
    assert any(d.family is AlgorithmFamily.RSA for d in res32.detections)


def test_fat32_and_fat64_multi_slice_provenance() -> None:
    s_x64 = _build_thin_macho(
        is_64=True,
        little_endian=True,
        cputype=0x01000007,  # x86_64
        symbols=[("_OQS_KEM_ml_kem_768_keypair", True)],
    )
    s_arm = _build_thin_macho(
        is_64=True,
        little_endian=True,
        cputype=0x0100000C,  # ARM64
        symbols=[("_OQS_KEM_ml_kem_768_keypair", True)],
    )
    for is_f64 in (False, True):
        fat = _build_fat_macho([(0x01000007, s_x64), (0x0100000C, s_arm)], is_fat64=is_f64)
        res = analyze_macho_bytes(fat, path="universal_pqc")
        assert res.is_fat is True
        assert {s.cpu_type for s in res.slices} == {"x86_64", "ARM64"}
        arches = {d.slice_arch for d in res.detections}
        assert arches == {"x86_64", "ARM64"}


# --------------------------------------------------------------------------- #
# Negative controls and adversarial malformed inputs
# --------------------------------------------------------------------------- #


def test_macho_negative_controls_and_java_class_guard(tmp_path: Path) -> None:
    # Framework/OS dylib alone (libSystem.B.dylib) does not trigger findings
    thin_os = _build_thin_macho(dylibs=[(0xC, "/usr/lib/libSystem.B.dylib")], symbols=[])
    res_os = analyze_macho_bytes(thin_os, path="clean_app")
    assert res_os.detections == []

    # Stripped binary emits stripped-binary diagnostic without fabricating findings
    stripped = _build_thin_macho(symbols=None)
    res_str = analyze_macho_bytes(stripped, path="stripped_app")
    assert res_str.detections == []
    assert any(d.kind == "stripped-binary" for d in res_str.diagnostics)

    # Java .class file (0xCAFEBABE) must NOT be misclassified as Mach-O FAT
    cls_file = tmp_path / "Hello.class"
    cls_file.write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x3d" + b"\x00" * 64)
    assert analyze_macho_file_if_macho(cls_file, relative_path="Hello.class") is None


def test_macho_malformed_overlapping_fat_and_limits() -> None:
    for bad in (
        b"",
        b"\xcf\xfa\xed\xfe" + b"\x00" * 10,  # truncated thin
        FAT_MAGIC_BE + struct.pack(">I", 0),  # 0 arches
        FAT_MAGIC_BE + struct.pack(">I", 99999),  # huge nfat_arch
    ):
        parsed = parse_macho_bytes(bad, path="bad.macho")
        assert parsed.diagnostics

    # Overlapping FAT slices must be rejected with overlapping-fat-slices
    s1 = _build_thin_macho(symbols=[("_RSA_new", True)])
    fat_overlap = bytearray(_build_fat_macho([(0x01000007, s1), (0x0100000C, s1)]))
    # Point slice[1] offset to slice[0] offset (at 8 + 20 + 8 = 36)
    (off0,) = struct.unpack_from(">I", fat_overlap, 8 + 8)
    struct.pack_into(">I", fat_overlap, 8 + 20 + 8, off0)
    res_ov = analyze_macho_bytes(bytes(fat_overlap), path="overlap.fat")
    assert any(d.kind == "overlapping-fat-slices" for d in res_ov.diagnostics)
    assert res_ov.detections == []

    # Oversized ncmds & malformed load command size
    thin_bad_cmd = bytearray(_build_thin_macho())
    struct.pack_into("<I", thin_bad_cmd, 16, 99999)  # ncmds = 99999
    res_cmd = parse_macho_bytes(bytes(thin_bad_cmd), path="bad_cmds")
    assert any(d.kind == "load-command-limit" for d in res_cmd.diagnostics)


def test_macho_single_open_and_size_limit(tmp_path: Path) -> None:
    mp = pytest.MonkeyPatch()
    try:
        target = tmp_path / "app.dylib"
        target.write_bytes(_build_thin_macho(symbols=[("_CC_SHA256", True)]))
        open_calls = 0
        orig_open = Path.open

        def counting_open(self: Path, *args: object, **kwargs: object) -> object:
            nonlocal open_calls
            if self.name == "app.dylib":
                open_calls += 1
            return orig_open(self, *args, **kwargs)  # type: ignore[arg-type]

        mp.setattr(Path, "open", counting_open)
        res = analyze_macho_file_if_macho(target, relative_path="app.dylib")
        assert res is not None and len(res.detections) == 1
        assert open_calls == 1

        res_lim = analyze_macho_file_if_macho(target, relative_path="app.dylib", max_bytes=16)
        assert res_lim is not None
        assert any(d.kind == "size-limit" for d in res_lim.diagnostics)
    finally:
        mp.undo()


def test_scan_project_macho_cbom_and_disable_flag(tmp_path: Path) -> None:
    root = tmp_path / "apple_bank"
    root.mkdir()
    (root / "BankSigner").write_bytes(
        _build_thin_macho(
            dylibs=[(0xC, "/opt/homebrew/lib/libcrypto.3.dylib")],
            symbols=[("_RSA_generate_key_ex", True)],
        )
    )
    report = scan_project(root, ForgeConfig())
    macho_findings = [f for f in report.findings if f.metadata.get("detection_method") == "macho"]
    assert len(macho_findings) >= 2
    assert all(f.line == 0 for f in macho_findings)

    cbom = build_cbom(scan_report=report, deterministic=True).to_cdx_dict()
    assert validate_cbom(cbom).valid
    rsa_comp = next(c for c in cbom["components"] if c["name"] == "RSA")
    occ = rsa_comp["evidence"]["occurrences"][0]
    assert occ["location"] == "BankSigner"
    assert "line" not in occ
    assert "offset" in occ

    # Disabled macho_binary skips as binary
    cfg_off = merge_overrides(ForgeConfig(), {"scan": {"macho_binary": False}})
    rep_off = scan_project(root, cfg_off)
    assert rep_off.findings == []
    assert any("binary" in s.reason for s in rep_off.skipped)


# --------------------------------------------------------------------------- #
# Regression tests for MACHO-01 .. MACHO-04
# --------------------------------------------------------------------------- #


def test_macho01_extensionless_java_class_not_misclassified(tmp_path: Path) -> None:
    # Extensionless Java .class file (0xCAFEBABE, minor=0, major=61) -> ignored (None)
    cls_no_ext = tmp_path / "MainClassNoExt"
    cls_no_ext.write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x3d" + b"\x00" * 64)
    assert analyze_macho_file_if_macho(cls_no_ext, relative_path="MainClassNoExt") is None

    # Genuine malformed FAT with huge nfat (99999 -> minor=1, major=34463) still diagnosed
    malformed_fat = tmp_path / "bad_fat"
    malformed_fat.write_bytes(FAT_MAGIC_BE + struct.pack(">I", 99999) + b"\x00" * 32)
    res_bad = analyze_macho_file_if_macho(malformed_fat, relative_path="bad_fat")
    assert res_bad is not None
    assert any(d.kind == "fat-arch-limit" for d in res_bad.diagnostics)


def test_macho02_unterminated_dylib_string_emits_diagnostic() -> None:
    # 23 chars + 1 NUL = 24 bytes (+ 24-byte header = 48, zero padding bytes)
    thin = bytearray(_build_thin_macho(dylibs=[(0xC, "/opt/lib/libcrypto.so.3")]))
    idx = thin.find(b"libcrypto.so.3\x00")
    thin[idx + len(b"libcrypto.so.3")] = ord("X")
    res = analyze_macho_bytes(bytes(thin), path="unterm.dylib")
    assert any(d.kind == "malformed-load-command" for d in res.diagnostics)
    assert not any("libcrypto" in d.symbol_name for d in res.detections)


def test_macho03_fat_cputype_mismatch_diagnosed_and_rejected() -> None:
    inner_arm64 = _build_thin_macho(cputype=0x0100000C, symbols=[("_CC_SHA256", True)])
    # Outer FAT claims x86_64 (0x01000007), inner claims ARM64 (0x0100000C)
    fat_mismatch = _build_fat_macho([(0x01000007, inner_arm64)])
    res = analyze_macho_bytes(fat_mismatch, path="mismatch.fat")
    assert any(d.kind == "fat-cpu-mismatch" for d in res.diagnostics)
    assert res.detections == []


def test_macho04_mixed_fat_stripped_note_scoped_to_stripped_slice(tmp_path: Path) -> None:
    unstripped_x64 = _build_thin_macho(
        cputype=0x01000007,
        symbols=[("_RSA_new", True)],
    )
    stripped_arm64 = _build_thin_macho(
        cputype=0x0100000C,
        dylibs=[(0xC, "/opt/homebrew/lib/libcrypto.3.dylib")],
        symbols=None,
    )

    for order_name, ordered in (
        ("unstripped_first", [(0x01000007, unstripped_x64), (0x0100000C, stripped_arm64)]),
        ("stripped_first", [(0x0100000C, stripped_arm64), (0x01000007, unstripped_x64)]),
    ):
        root = tmp_path / order_name
        root.mkdir()
        (root / "mixed_universal").write_bytes(_build_fat_macho(ordered))
        report = scan_project(root, ForgeConfig())
        x64_findings = [f for f in report.findings if f.metadata.get("slice_arch") == "x86_64"]
        arm_findings = [f for f in report.findings if f.metadata.get("slice_arch") == "ARM64"]
        assert x64_findings and arm_findings
        assert all("reduced_coverage" not in f.metadata for f in x64_findings)
        assert all("reduced_coverage" in f.metadata for f in arm_findings)
        assert any("stripped" in lim.lower() for lim in report.limitations)
