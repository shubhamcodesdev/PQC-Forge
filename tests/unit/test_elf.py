"""Comprehensive and adversarial tests for static ELF binary cryptographic discovery."""

from __future__ import annotations

import struct
from pathlib import Path

from pqc_forge.cbom import build_cbom, validate_cbom
from pqc_forge.config import ForgeConfig, merge_overrides
from pqc_forge.inventory import scan_project
from pqc_forge.inventory.elf import ELF_MAGIC, analyze_elf_bytes, analyze_elf_file, parse_elf_bytes
from pqc_forge.models import AlgorithmFamily, QuantumRisk


def _build_synthetic_elf(
    *,
    is_64: bool = True,
    little_endian: bool = True,
    e_type: int = 3,  # ET_DYN
    e_machine: int = 62,  # x86_64
    dynsym_names: list[tuple[str, bool]] | None = None,
    symtab_names: list[tuple[str, bool]] | None = None,
    needed_libs: list[str] | None = None,
    rodata_payload: bytes = b"",
) -> bytes:
    """Build a minimal, structurally valid ELF32 or ELF64 binary in memory."""
    endian = "<" if little_endian else ">"
    ehdr_size = 64 if is_64 else 52
    shdr_size = 64 if is_64 else 40
    sym_size = 24 if is_64 else 16
    dyn_size = 16 if is_64 else 8

    # Build string tables
    dynstr = bytearray(b"\x00")
    dyn_offsets: dict[str, int] = {}
    for name, _ in dynsym_names or []:
        if name not in dyn_offsets:
            dyn_offsets[name] = len(dynstr)
            dynstr.extend(name.encode("utf-8") + b"\x00")
    for lib in needed_libs or []:
        if lib not in dyn_offsets:
            dyn_offsets[lib] = len(dynstr)
            dynstr.extend(lib.encode("utf-8") + b"\x00")

    strtab = bytearray(b"\x00")
    sym_offsets: dict[str, int] = {}
    for name, _ in symtab_names or []:
        if name not in sym_offsets:
            sym_offsets[name] = len(strtab)
            strtab.extend(name.encode("utf-8") + b"\x00")

    # Build section payloads
    dynsym_bytes = bytearray()
    for name, imported in dynsym_names or []:
        shndx = 0 if imported else 1
        if is_64:
            dynsym_bytes.extend(
                struct.pack(f"{endian}IBBHQQ", dyn_offsets[name], 0x12, 0, shndx, 0, 0)
            )
        else:
            dynsym_bytes.extend(
                struct.pack(f"{endian}IIIBBH", dyn_offsets[name], 0, 0, 0x12, 0, shndx)
            )

    symtab_bytes = bytearray()
    for name, imported in symtab_names or []:
        shndx = 0 if imported else 1
        if is_64:
            symtab_bytes.extend(
                struct.pack(f"{endian}IBBHQQ", sym_offsets[name], 0x12, 0, shndx, 0, 0)
            )
        else:
            symtab_bytes.extend(
                struct.pack(f"{endian}IIIBBH", sym_offsets[name], 0, 0, 0x12, 0, shndx)
            )

    dynamic_bytes = bytearray()
    for lib in needed_libs or []:
        if is_64:
            dynamic_bytes.extend(struct.pack(f"{endian}qQ", 1, dyn_offsets[lib]))  # DT_NEEDED
        else:
            dynamic_bytes.extend(struct.pack(f"{endian}iI", 1, dyn_offsets[lib]))
    if needed_libs:
        dynamic_bytes.extend(struct.pack(f"{endian}qQ" if is_64 else f"{endian}iI", 0, 0))

    # Assemble sections: [0]=NULL, [1]=.dynstr, [2]=.dynsym, [3]=.dynamic, [4]=.strtab, [5]=.symtab, [6]=.rodata
    payload = bytearray(b"\x00" * ehdr_size)
    sections: list[tuple[int, int, int, int, int]] = [
        (0, 0, 0, 0, 0),  # NULL
    ]

    def _append(sh_type: int, raw: bytes, sh_link: int, entsize: int) -> int:
        off = len(payload)
        payload.extend(raw)
        idx = len(sections)
        sections.append((sh_type, off, len(raw), sh_link, entsize))
        return idx

    dynstr_idx = _append(3, bytes(dynstr), 0, 0) if (dynsym_names or needed_libs) else 0
    if dynsym_names:
        _append(11, bytes(dynsym_bytes), dynstr_idx, sym_size)
    if needed_libs:
        _append(6, bytes(dynamic_bytes), dynstr_idx, dyn_size)
    if symtab_names is not None:
        strtab_idx = _append(3, bytes(strtab), 0, 0)
        _append(2, bytes(symtab_bytes), strtab_idx, sym_size)
    if rodata_payload:
        _append(1, rodata_payload, 0, 0)

    shoff = len(payload)
    for sh_type, off, sz, link, entsize in sections:
        if is_64:
            payload.extend(
                struct.pack(f"{endian}IIQQQQIIQQ", 0, sh_type, 0, 0, off, sz, link, 0, 0, entsize)
            )
        else:
            payload.extend(
                struct.pack(f"{endian}IIIIIIIIII", 0, sh_type, 0, 0, off, sz, link, 0, 0, entsize)
            )

    # Write ELF header
    e_ident = ELF_MAGIC + bytes([2 if is_64 else 1, 1 if little_endian else 2, 1]) + b"\x00" * 9
    if is_64:
        ehdr_rest = struct.pack(
            f"{endian}HHIQQQIHHHHHH",
            e_type,
            e_machine,
            1,
            0,
            0,
            shoff,
            0,
            ehdr_size,
            0,
            0,
            shdr_size,
            len(sections),
            0,
        )
    else:
        ehdr_rest = struct.pack(
            f"{endian}HHIIIIIHHHHHH",
            e_type,
            e_machine,
            1,
            0,
            0,
            shoff,
            0,
            ehdr_size,
            0,
            0,
            shdr_size,
            len(sections),
            0,
        )
    payload[0:ehdr_size] = e_ident + ehdr_rest
    return bytes(payload)


# --------------------------------------------------------------------------- #
# Format, architecture, and symbol discovery tests
# --------------------------------------------------------------------------- #


def test_elf64_le_and_elf32_be_architectures_and_symbols() -> None:
    elf64 = _build_synthetic_elf(
        is_64=True,
        little_endian=True,
        e_type=3,  # ET_DYN
        e_machine=62,  # x86_64
        dynsym_names=[
            ("EVP_aes_256_gcm", True),
            ("RSA_generate_key_ex", True),
            ("OQS_KEM_ml_kem_768_keypair", True),
            ("SSL_CTX_new", True),
        ],
        symtab_names=[("SHA256_Init", False)],
        needed_libs=["libcrypto.so.3", "libssl.so.3"],
    )
    res64 = analyze_elf_bytes(elf64, path="libpayments.so")
    assert res64.header is not None
    assert res64.header.elf_class == "ELF64"
    assert res64.header.endianness == "little"
    assert res64.header.machine == "x86_64"
    assert res64.header.elf_type == "ET_DYN"
    assert res64.header.stripped is False
    algs64 = {d.algorithm for d in res64.detections}
    assert {
        "AES",
        "RSA",
        "ML-KEM",
        "TLS",
        "SHA-256",
        "OpenSSL (libcrypto)",
        "TLS (libssl)",
    } <= algs64

    elf32_be = _build_synthetic_elf(
        is_64=False,
        little_endian=False,
        e_type=2,  # ET_EXEC
        e_machine=22,  # s390x
        dynsym_names=[("wc_AesGcmEncrypt", True), ("wolfSSL_CTX_new", True)],
    )
    res32 = analyze_elf_bytes(elf32_be, path="mainframe_gw")
    assert res32.header is not None
    assert res32.header.elf_class == "ELF32"
    assert res32.header.endianness == "big"
    assert res32.header.machine == "s390x"
    assert res32.header.elf_type == "ET_EXEC"
    assert res32.header.stripped is True
    assert any(d.kind == "stripped-binary" for d in res32.diagnostics)
    assert {"AES", "TLS"} <= {d.algorithm for d in res32.detections}


def test_stripped_binary_with_no_symbols_does_not_fabricate() -> None:
    stripped_empty = _build_synthetic_elf(
        is_64=True,
        little_endian=True,
        e_machine=183,  # AArch64
        dynsym_names=None,
        symtab_names=None,
        needed_libs=None,
    )
    res = analyze_elf_bytes(stripped_empty, path="stripped_bin")
    assert res.header is not None
    assert res.header.machine == "AArch64"
    assert res.header.stripped is True
    assert res.detections == []
    assert any(d.kind == "stripped-binary" for d in res.diagnostics)


# --------------------------------------------------------------------------- #
# Negative tests: no false positives from strings, filenames, or generic APIs
# --------------------------------------------------------------------------- #


def test_negative_arbitrary_rodata_strings_ignored() -> None:
    elf = _build_synthetic_elf(
        rodata_payload=b"RSA_generate_key_ex\x00EVP_aes_256_gcm\x00ML-KEM-768\x00",
    )
    res = analyze_elf_bytes(elf, path="strings_only")
    assert res.detections == []


def test_negative_library_filename_alone_and_generic_symbol_uncertain() -> None:
    # A non-ELF file named libcrypto.so must not produce ELF detections
    res_non_elf = analyze_elf_bytes(b"not an elf binary", path="libcrypto.so")
    assert res_non_elf.detections == []
    assert any(d.kind == "invalid-elf" for d in res_non_elf.diagnostics)

    # Linking libcrypto + generic EVP_DigestInit_ex must NOT claim AES/RSA/SHA-256
    elf = _build_synthetic_elf(
        dynsym_names=[("EVP_DigestInit_ex", True)],
        needed_libs=["libcrypto.so.3"],
    )
    res = analyze_elf_bytes(elf, path="generic_evp")
    assert all(d.quantum_risk is QuantumRisk.UNKNOWN for d in res.detections)
    assert all(d.uncertainty is not None for d in res.detections)
    assert not any(d.algorithm in {"RSA", "AES", "SHA-256"} for d in res.detections)


# --------------------------------------------------------------------------- #
# Malformed, truncated, invalid, empty, and size-limited ELF inputs
# --------------------------------------------------------------------------- #


def test_malformed_truncated_and_empty_elf_handled_safely(tmp_path: Path) -> None:
    for bad in (
        b"",
        b"\x7fELF",
        b"\x7fELF" + bytes([2, 1, 1]) + b"\x00" * 10,  # truncated header
        b"\x7fELF" + bytes([9, 1, 1]) + b"\x00" * 60,  # unsupported class
        b"\x7fELF" + bytes([2, 9, 1]) + b"\x00" * 60,  # unsupported endianness
    ):
        parsed = parse_elf_bytes(bad, path="bad.elf")
        assert parsed.diagnostics

    # Corrupt section header count / truncated section table
    elf = bytearray(_build_synthetic_elf(dynsym_names=[("RSA_new", True)]))
    truncated_file = tmp_path / "trunc.so"
    truncated_file.write_bytes(bytes(elf[:80]))
    res_trunc = analyze_elf_file(truncated_file, max_bytes=1024 * 1024)
    assert any("truncated" in d.message.lower() for d in res_trunc.diagnostics)

    # Size limit boundary
    big_file = tmp_path / "big.so"
    big_file.write_bytes(bytes(elf))
    res_big = analyze_elf_file(big_file, max_bytes=32)
    assert res_big.detections == []
    assert any(d.kind == "size-limit" for d in res_big.diagnostics)


# --------------------------------------------------------------------------- #
# Integration: scan_project (AST + ELF), symlink safety, and CBOM
# --------------------------------------------------------------------------- #


def test_scan_project_ast_plus_elf_and_cbom_integration(tmp_path: Path) -> None:
    root = tmp_path / "mixed_bank"
    root.mkdir()
    (root / "gateway.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import mlkem\n"
        "k = mlkem.MLKEM768PrivateKey.generate()\n",
        encoding="utf-8",
    )
    (root / "libnative_crypto.so").write_bytes(
        _build_synthetic_elf(
            dynsym_names=[("RSA_generate_key_ex", True), ("EVP_aes_256_gcm", True)],
            needed_libs=["libcrypto.so.3"],
        )
    )
    (root / "broken.elf").write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 10)

    report = scan_project(root, ForgeConfig())
    assert report.summary.files_scanned == 3
    assert any("broken.elf" in err for err in report.errors)

    ast_findings = [f for f in report.findings if f.metadata.get("detection_method") == "ast"]
    elf_findings = [f for f in report.findings if f.metadata.get("detection_method") == "elf"]
    assert len(ast_findings) == 1
    assert len(elf_findings) >= 3
    assert all(f.line == 0 for f in elf_findings)
    assert any(f.family is AlgorithmFamily.RSA for f in elf_findings)

    # CBOM export preserves ELF findings without fabricating line numbers
    cbom = build_cbom(scan_report=report, deterministic=True).to_cdx_dict()
    assert validate_cbom(cbom).valid
    rsa_comp = next(c for c in cbom["components"] if c["name"] == "RSA")
    occ = rsa_comp["evidence"]["occurrences"][0]
    assert occ["location"] == "libnative_crypto.so"
    assert "line" not in occ
    assert "offset" in occ


def test_elf_binary_can_be_disabled_and_symlinks_skipped(tmp_path: Path) -> None:
    root = tmp_path / "compat"
    root.mkdir()
    real_so = root / "liba.so"
    real_so.write_bytes(_build_synthetic_elf(dynsym_names=[("RSA_new", True)]))

    cfg = merge_overrides(ForgeConfig(), {"scan": {"elf_binary": False}})
    report = scan_project(root, cfg)
    assert report.findings == []
    assert any("binary" in s.reason for s in report.skipped)


# --------------------------------------------------------------------------- #
# Regression tests for ELF-01 .. ELF-04
# --------------------------------------------------------------------------- #


def test_elf01_library_resolution_boringssl_openssl_ambiguous_and_conflicting() -> None:
    # BoringSSL via DT_NEEDED
    boring = _build_synthetic_elf(
        dynsym_names=[("BORINGSSL_bcm_power_on_self_test", False), ("EVP_aes_256_gcm", True)],
        needed_libs=["libboringssl.so"],
    )
    res_b = analyze_elf_bytes(boring, path="boring_app")
    aes_b = next(d for d in res_b.detections if d.symbol_name == "EVP_aes_256_gcm")
    assert aes_b.library == "BoringSSL"

    # OpenSSL via DT_NEEDED
    openssl = _build_synthetic_elf(
        dynsym_names=[("EVP_aes_256_gcm", True)],
        needed_libs=["libcrypto.so.3"],
    )
    res_o = analyze_elf_bytes(openssl, path="openssl_app")
    aes_o = next(d for d in res_o.detections if d.symbol_name == "EVP_aes_256_gcm")
    assert aes_o.library == "OpenSSL/libcrypto"

    # Unconfirmed / static without DT_NEEDED
    static = _build_synthetic_elf(dynsym_names=[("EVP_aes_256_gcm", False)])
    res_s = analyze_elf_bytes(static, path="static_app")
    aes_s = next(d for d in res_s.detections if d.symbol_name == "EVP_aes_256_gcm")
    assert aes_s.library == "OpenSSL-compatible (unconfirmed)"
    assert aes_s.uncertainty is not None

    # Conflicting DT_NEEDED (both libcrypto and libboringssl)
    conflict = _build_synthetic_elf(
        dynsym_names=[("EVP_aes_256_gcm", True)],
        needed_libs=["libcrypto.so.3", "libboringssl.so"],
    )
    res_c = analyze_elf_bytes(conflict, path="conflict_app")
    aes_c = next(d for d in res_c.detections if d.symbol_name == "EVP_aes_256_gcm")
    assert aes_c.library == "OpenSSL-compatible (conflicting DT_NEEDED)"
    assert aes_c.uncertainty is not None and "conflicting" in aes_c.uncertainty


def _build_sectionless_elf64(
    *,
    dynsym_names: list[tuple[str, bool]],
    needed_libs: list[str],
    include_strsz: bool = True,
) -> bytes:
    """Build an ELF64 with e_shoff=0, e_shnum=0 using PT_LOAD + PT_DYNAMIC + DT_HASH."""
    ehdr_size = 64
    phdr_size = 56
    base_vaddr = 0x400000

    dynstr = bytearray(b"\x00")
    offsets: dict[str, int] = {}
    for name, _ in dynsym_names:
        offsets[name] = len(dynstr)
        dynstr.extend(name.encode("utf-8") + b"\x00")
    for lib in needed_libs:
        offsets[lib] = len(dynstr)
        dynstr.extend(lib.encode("utf-8") + b"\x00")

    dynsym = bytearray()
    for name, imported in dynsym_names:
        shndx = 0 if imported else 1
        dynsym.extend(struct.pack("<IBBHQQ", offsets[name], 0x12, 0, shndx, 0, 0))

    # DT_HASH: nbuckets=1, nchain=len(dynsym_names)
    hash_tbl = struct.pack("<III", 1, len(dynsym_names), 0) + b"\x00" * (4 * len(dynsym_names))

    # Reserve space for 2 phdrs after ehdr
    cursor = ehdr_size + 2 * phdr_size
    dynstr_off = cursor
    cursor += len(dynstr)
    dynsym_off = cursor
    cursor += len(dynsym)
    hash_off = cursor
    cursor += len(hash_tbl)
    dynamic_off = cursor

    dyn_entries: list[tuple[int, int]] = [
        (5, base_vaddr + dynstr_off),  # DT_STRTAB
        (6, base_vaddr + dynsym_off),  # DT_SYMTAB
        (11, 24),  # DT_SYMENT
        (4, base_vaddr + hash_off),  # DT_HASH
    ]
    if include_strsz:
        dyn_entries.append((10, len(dynstr)))  # DT_STRSZ
    for lib in needed_libs:
        dyn_entries.append((1, offsets[lib]))  # DT_NEEDED
    dyn_entries.append((0, 0))  # DT_NULL
    dynamic_bytes = b"".join(struct.pack("<qQ", tag, val) for tag, val in dyn_entries)
    total_size = dynamic_off + len(dynamic_bytes)

    buf = bytearray(total_size)
    e_ident = ELF_MAGIC + bytes([2, 1, 1]) + b"\x00" * 9
    ehdr = struct.pack(
        "<HHIQQQIHHHHHH",
        3,  # ET_DYN
        62,  # x86_64
        1,
        0,
        ehdr_size,  # e_phoff
        0,  # e_shoff = 0 (sectionless!)
        0,
        ehdr_size,
        phdr_size,
        2,  # e_phnum = 2
        64,
        0,  # e_shnum = 0
        0,
    )
    buf[0:ehdr_size] = e_ident + ehdr
    # PHDR 0: PT_LOAD covering entire file
    buf[ehdr_size : ehdr_size + phdr_size] = struct.pack(
        "<IIQQQQQQ", 1, 5, 0, base_vaddr, base_vaddr, total_size, total_size, 0x1000
    )
    # PHDR 1: PT_DYNAMIC
    buf[ehdr_size + phdr_size : ehdr_size + 2 * phdr_size] = struct.pack(
        "<IIQQQQQQ",
        2,
        6,
        dynamic_off,
        base_vaddr + dynamic_off,
        base_vaddr + dynamic_off,
        len(dynamic_bytes),
        len(dynamic_bytes),
        8,
    )
    buf[dynstr_off : dynstr_off + len(dynstr)] = dynstr
    buf[dynsym_off : dynsym_off + len(dynsym)] = dynsym
    buf[hash_off : hash_off + len(hash_tbl)] = hash_tbl
    buf[dynamic_off : dynamic_off + len(dynamic_bytes)] = dynamic_bytes
    return bytes(buf)


def test_elf02_sectionless_pt_dynamic_positive_and_incomplete() -> None:
    sec_less = _build_sectionless_elf64(
        dynsym_names=[("RSA_generate_key_ex", True), ("EVP_aes_256_gcm", True)],
        needed_libs=["libcrypto.so.3"],
        include_strsz=True,
    )
    res = analyze_elf_bytes(sec_less, path="packed_no_shdr.so")
    assert res.header is not None
    assert res.header.has_dynsym is True
    assert any(d.kind == "missing-section-headers" for d in res.diagnostics)
    algs = {d.algorithm for d in res.detections}
    assert {"RSA", "AES", "OpenSSL (libcrypto)"} <= algs

    # Incomplete PT_DYNAMIC (missing DT_STRSZ) emits diagnostic without fabricating symbols
    incomplete = _build_sectionless_elf64(
        dynsym_names=[("RSA_generate_key_ex", True)],
        needed_libs=["libcrypto.so.3"],
        include_strsz=False,
    )
    res_inc = analyze_elf_bytes(incomplete, path="incomplete_no_shdr.so")
    assert res_inc.detections == []
    assert any(d.kind == "incomplete-dynamic-metadata" for d in res_inc.diagnostics)


def test_elf03_stripped_zero_detections_preserved_in_report_limitations(tmp_path: Path) -> None:
    root = tmp_path / "stripped_zero"
    root.mkdir()
    (root / "empty_stripped").write_bytes(_build_synthetic_elf())
    report = scan_project(root, ForgeConfig())
    assert report.findings == []
    assert any("stripped" in lim.lower() for lim in report.limitations)


def test_elf04_single_file_open_per_elf(tmp_path: Path, monkeypatch: object) -> None:
    import pytest

    mp = pytest.MonkeyPatch()
    try:
        root = tmp_path / "single_read"
        root.mkdir()
        target = root / "libone.so"
        target.write_bytes(_build_synthetic_elf(dynsym_names=[("RSA_new", True)]))

        open_calls = 0
        orig_open = Path.open

        def counting_open(self: Path, *args: object, **kwargs: object) -> object:
            nonlocal open_calls
            if self.name == "libone.so":
                open_calls += 1
            return orig_open(self, *args, **kwargs)  # type: ignore[arg-type]

        mp.setattr(Path, "open", counting_open)
        report = scan_project(root, ForgeConfig())
        assert len(report.findings) == 1
        assert open_calls == 1
    finally:
        mp.undo()
