"""Bounded, zero-execution pure-Python ELF32/ELF64 parser."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

from .models import ElfDiagnostic, ElfHeaderInfo, ElfSymbolRecord

ELF_MAGIC = b"\x7fELF"

_ELF_TYPES: dict[int, str] = {
    0: "ET_NONE",
    1: "ET_REL",
    2: "ET_EXEC",
    3: "ET_DYN",
    4: "ET_CORE",
}

_ELF_MACHINES: dict[int, str] = {
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    22: "s390x",
    40: "ARM",
    62: "x86_64",
    183: "AArch64",
    243: "RISC-V",
}

_SHT_SYMTAB = 2
_SHT_STRTAB = 3
_SHT_DYNAMIC = 6
_SHT_DYNSYM = 11
_PT_LOAD = 1
_PT_DYNAMIC = 2
_DT_NEEDED = 1
_DT_HASH = 4
_DT_STRTAB = 5
_DT_SYMTAB = 6
_DT_STRSZ = 10
_DT_SYMENT = 11
_DT_GNU_HASH = 0x6FFFFEF5
_SHN_UNDEF = 0

_MAX_PHDRS = 1024
_MAX_SECTIONS = 4096
_MAX_SYMBOLS = 100_000
_MAX_NEEDED = 1024
_MAX_STRTAB_BYTES = 32 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class _ProgramHeader:
    p_type: int
    p_offset: int
    p_vaddr: int
    p_filesz: int


@dataclass(frozen=True, slots=True)
class _SectionHeader:
    sh_name: int
    sh_type: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_entsize: int


@dataclass(slots=True)
class ParsedElf:
    header: ElfHeaderInfo | None = None
    needed_libraries: list[str] | None = None
    symbols: list[ElfSymbolRecord] | None = None
    diagnostics: list[ElfDiagnostic] | None = None


def is_elf_file(path: Path) -> bool:
    """Return True if ``path`` begins with the 4-byte ELF magic."""
    try:
        with path.open("rb") as handle:
            return handle.read(4) == ELF_MAGIC
    except OSError:
        return False


def _read_cstr(strtab: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(strtab):
        return ""
    end = strtab.find(b"\x00", offset)
    if end == -1:
        end = len(strtab)
    return strtab[offset:end].decode("utf-8", errors="replace")


def _vaddr_to_offset(vaddr: int, load_segments: list[_ProgramHeader]) -> int | None:
    for seg in load_segments:
        if seg.p_vaddr <= vaddr < seg.p_vaddr + seg.p_filesz:
            return seg.p_offset + (vaddr - seg.p_vaddr)
    return None


def _gnu_hash_symbol_count(
    data: bytes,
    gnu_off: int,
    *,
    endian: str,
    is_64: bool,
) -> int | None:
    if gnu_off + 16 > len(data):
        return None
    nbuckets, symoffset, bloom_size, _bloom_shift = struct.unpack_from(
        f"{endian}IIII", data, gnu_off
    )
    if nbuckets == 0 or nbuckets > 65536 or bloom_size > 65536:
        return None
    word_size = 8 if is_64 else 4
    buckets_off = gnu_off + 16 + bloom_size * word_size
    chains_off = buckets_off + nbuckets * 4
    if chains_off > len(data):
        return None
    buckets = struct.unpack_from(f"{endian}{nbuckets}I", data, buckets_off)
    max_sym = max((b for b in buckets if b >= symoffset), default=0)
    if max_sym < symoffset:
        return min(int(symoffset), _MAX_SYMBOLS)
    idx = int(max_sym)
    while True:
        chain_entry_off = chains_off + (idx - symoffset) * 4
        if chain_entry_off + 4 > len(data):
            return None
        (chain_val,) = struct.unpack_from(f"{endian}I", data, chain_entry_off)
        idx += 1
        if chain_val & 1:
            return min(idx, _MAX_SYMBOLS)
        if idx >= _MAX_SYMBOLS:
            return _MAX_SYMBOLS


def parse_elf_bytes(data: bytes, *, path: str = "<bytes>") -> ParsedElf:
    """Safely parse ELF32/ELF64 headers, dynamic dependencies, and symbol tables."""
    diagnostics: list[ElfDiagnostic] = []
    if len(data) < 16 or data[:4] != ELF_MAGIC:
        diagnostics.append(
            ElfDiagnostic(path=path, kind="invalid-elf", message=f"not a valid ELF file: {path}")
        )
        return ParsedElf(diagnostics=diagnostics)

    ei_class = data[4]
    ei_data = data[5]
    if ei_class == 1:
        elf_class = "ELF32"
        is_64 = False
        min_ehdr = 52
    elif ei_class == 2:
        elf_class = "ELF64"
        is_64 = True
        min_ehdr = 64
    else:
        diagnostics.append(
            ElfDiagnostic(
                path=path,
                kind="unsupported-elf-class",
                message=f"unsupported ELF class {ei_class} in {path}",
            )
        )
        return ParsedElf(diagnostics=diagnostics)

    if ei_data == 1:
        endian = "<"
        endian_name = "little"
    elif ei_data == 2:
        endian = ">"
        endian_name = "big"
    else:
        diagnostics.append(
            ElfDiagnostic(
                path=path,
                kind="unsupported-endianness",
                message=f"unsupported ELF data encoding {ei_data} in {path}",
            )
        )
        return ParsedElf(diagnostics=diagnostics)

    if len(data) < min_ehdr:
        diagnostics.append(
            ElfDiagnostic(
                path=path,
                kind="truncated-elf",
                message=f"truncated ELF header in {path} ({len(data)} < {min_ehdr} bytes)",
            )
        )
        return ParsedElf(diagnostics=diagnostics)

    if is_64:
        (
            e_type,
            e_machine,
            _e_ver,
            _e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            _e_shstrndx,
        ) = struct.unpack_from(f"{endian}HHIQQQIHHHHHH", data, 16)
    else:
        (
            e_type,
            e_machine,
            _e_ver,
            _e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            _e_shstrndx,
        ) = struct.unpack_from(f"{endian}HHIIIIIHHHHHH", data, 16)

    elf_type = _ELF_TYPES.get(e_type, f"UNKNOWN({e_type})")
    machine = _ELF_MACHINES.get(e_machine, f"UNKNOWN({e_machine})")

    sections: list[_SectionHeader] = []
    if e_shoff > 0 and e_shnum > 0:
        if e_shnum > _MAX_SECTIONS:
            diagnostics.append(
                ElfDiagnostic(
                    path=path,
                    kind="section-limit",
                    message=f"ELF section count {e_shnum} exceeds limit {_MAX_SECTIONS} in {path}",
                )
            )
            e_shnum = _MAX_SECTIONS
        expected_shentsize = 64 if is_64 else 40
        if e_shentsize < expected_shentsize:
            diagnostics.append(
                ElfDiagnostic(
                    path=path,
                    kind="malformed-shdr",
                    message=f"invalid ELF section header size {e_shentsize} in {path}",
                )
            )
        else:
            for idx in range(e_shnum):
                off = e_shoff + idx * e_shentsize
                if off + expected_shentsize > len(data):
                    diagnostics.append(
                        ElfDiagnostic(
                            path=path,
                            kind="truncated-shdr",
                            message=f"truncated ELF section header table at index {idx} in {path}",
                        )
                    )
                    break
                if is_64:
                    (
                        sh_name,
                        sh_type,
                        _flags,
                        _addr,
                        sh_offset,
                        sh_size,
                        sh_link,
                        _info,
                        _align,
                        sh_entsize,
                    ) = struct.unpack_from(f"{endian}IIQQQQIIQQ", data, off)
                else:
                    (
                        sh_name,
                        sh_type,
                        _flags,
                        _addr,
                        sh_offset,
                        sh_size,
                        sh_link,
                        _info,
                        _align,
                        sh_entsize,
                    ) = struct.unpack_from(f"{endian}IIIIIIIIII", data, off)
                sections.append(
                    _SectionHeader(
                        sh_name=sh_name,
                        sh_type=sh_type,
                        sh_offset=sh_offset,
                        sh_size=sh_size,
                        sh_link=sh_link,
                        sh_entsize=sh_entsize,
                    )
                )

    load_segments: list[_ProgramHeader] = []
    dynamic_phdr: _ProgramHeader | None = None
    if e_phoff > 0 and e_phnum > 0:
        if e_phnum > _MAX_PHDRS:
            diagnostics.append(
                ElfDiagnostic(
                    path=path,
                    kind="phdr-limit",
                    message=f"ELF program header count {e_phnum} exceeds limit {_MAX_PHDRS} in {path}",
                )
            )
            e_phnum = _MAX_PHDRS
        expected_phentsize = 56 if is_64 else 32
        if e_phentsize >= expected_phentsize:
            for pidx in range(e_phnum):
                poff = e_phoff + pidx * e_phentsize
                if poff + expected_phentsize > len(data):
                    break
                if is_64:
                    p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = (
                        struct.unpack_from(f"{endian}IIQQQQQQ", data, poff)
                    )
                else:
                    p_type, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_flags, _p_align = (
                        struct.unpack_from(f"{endian}IIIIIIII", data, poff)
                    )
                if p_filesz > 0 and p_offset + p_filesz <= len(data):
                    phdr = _ProgramHeader(
                        p_type=p_type, p_offset=p_offset, p_vaddr=p_vaddr, p_filesz=p_filesz
                    )
                    if p_type == _PT_LOAD:
                        load_segments.append(phdr)
                    elif p_type == _PT_DYNAMIC and dynamic_phdr is None:
                        dynamic_phdr = phdr

    has_dynsym = any(sec.sh_type == _SHT_DYNSYM for sec in sections)
    has_symtab = any(sec.sh_type == _SHT_SYMTAB for sec in sections)
    stripped = not has_symtab

    header = ElfHeaderInfo(
        elf_class=elf_class,
        endianness=endian_name,
        elf_type=elf_type,
        machine=machine,
        stripped=stripped,
        has_dynsym=has_dynsym,
        has_symtab=has_symtab,
    )

    def _slice_strtab(sec_idx: int) -> bytes | None:
        if sec_idx < 0 or sec_idx >= len(sections):
            return None
        str_sec = sections[sec_idx]
        if str_sec.sh_type != _SHT_STRTAB:
            return None
        if str_sec.sh_size > _MAX_STRTAB_BYTES:
            return None
        end = str_sec.sh_offset + str_sec.sh_size
        if str_sec.sh_offset > len(data) or end > len(data):
            return None
        return data[str_sec.sh_offset : end]

    symbols: list[ElfSymbolRecord] = []
    needed: list[str] = []

    sym_entry_size = 24 if is_64 else 16
    dyn_entry_size = 16 if is_64 else 8

    for sec in sections:
        if sec.sh_type in {_SHT_DYNSYM, _SHT_SYMTAB}:
            sec_name = ".dynsym" if sec.sh_type == _SHT_DYNSYM else ".symtab"
            strtab = _slice_strtab(sec.sh_link)
            if strtab is None:
                diagnostics.append(
                    ElfDiagnostic(
                        path=path,
                        kind="missing-strtab",
                        message=f"ELF {sec_name} in {path} has invalid or truncated string table link",
                    )
                )
                continue
            entsize = sec.sh_entsize if sec.sh_entsize >= sym_entry_size else sym_entry_size
            count = sec.sh_size // entsize
            if count > _MAX_SYMBOLS:
                diagnostics.append(
                    ElfDiagnostic(
                        path=path,
                        kind="symbol-limit",
                        message=f"ELF {sec_name} symbol count {count} truncated to {_MAX_SYMBOLS} in {path}",
                    )
                )
                count = _MAX_SYMBOLS
            for sym_idx in range(count):
                off = sec.sh_offset + sym_idx * entsize
                if off + sym_entry_size > len(data):
                    diagnostics.append(
                        ElfDiagnostic(
                            path=path,
                            kind="truncated-symtab",
                            message=f"truncated ELF {sec_name} at symbol {sym_idx} in {path}",
                        )
                    )
                    break
                if is_64:
                    st_name, _info, _other, st_shndx, _val, _sz = struct.unpack_from(
                        f"{endian}IBBHQQ", data, off
                    )
                else:
                    st_name, _val, _sz, _info, _other, st_shndx = struct.unpack_from(
                        f"{endian}IIIBBH", data, off
                    )
                name = _read_cstr(strtab, st_name)
                if name:
                    symbols.append(
                        ElfSymbolRecord(
                            name=name,
                            section=sec_name,
                            file_offset=off,
                            imported=(st_shndx == _SHN_UNDEF),
                        )
                    )

        elif sec.sh_type == _SHT_DYNAMIC:
            strtab = _slice_strtab(sec.sh_link)
            if strtab is None:
                continue
            entsize = sec.sh_entsize if sec.sh_entsize >= dyn_entry_size else dyn_entry_size
            count = min(sec.sh_size // entsize, _MAX_NEEDED * 4)
            for dyn_idx in range(count):
                off = sec.sh_offset + dyn_idx * entsize
                if off + dyn_entry_size > len(data):
                    break
                if is_64:
                    d_tag, d_val = struct.unpack_from(f"{endian}qQ", data, off)
                else:
                    d_tag, d_val = struct.unpack_from(f"{endian}iI", data, off)
                if d_tag == 0:  # DT_NULL
                    break
                if d_tag == _DT_NEEDED and len(needed) < _MAX_NEEDED:
                    lib_name = _read_cstr(strtab, d_val)
                    if lib_name:
                        needed.append(lib_name)

    if not sections:
        diagnostics.append(
            ElfDiagnostic(
                path=path,
                kind="missing-section-headers",
                message=f"ELF binary {path} has no section headers; attempting program-header (PT_DYNAMIC) discovery",
            )
        )
        if dynamic_phdr is not None:
            dyn_count = min(dynamic_phdr.p_filesz // dyn_entry_size, _MAX_NEEDED * 4)
            needed_offsets: list[int] = []
            dt_strtab: int | None = None
            dt_symtab: int | None = None
            dt_strsz: int | None = None
            dt_syment: int = sym_entry_size
            dt_hash: int | None = None
            dt_gnu_hash: int | None = None

            for didx in range(dyn_count):
                doff = dynamic_phdr.p_offset + didx * dyn_entry_size
                if doff + dyn_entry_size > len(data):
                    break
                if is_64:
                    d_tag, d_val = struct.unpack_from(f"{endian}qQ", data, doff)
                else:
                    d_tag, d_val = struct.unpack_from(f"{endian}iI", data, doff)
                if d_tag == 0:
                    break
                if d_tag == _DT_NEEDED and len(needed_offsets) < _MAX_NEEDED:
                    needed_offsets.append(d_val)
                elif d_tag == _DT_STRTAB:
                    dt_strtab = d_val
                elif d_tag == _DT_SYMTAB:
                    dt_symtab = d_val
                elif d_tag == _DT_STRSZ:
                    dt_strsz = d_val
                elif d_tag == _DT_SYMENT and d_val >= sym_entry_size:
                    dt_syment = d_val
                elif d_tag == _DT_HASH:
                    dt_hash = d_val
                elif d_tag == _DT_GNU_HASH:
                    dt_gnu_hash = d_val

            strtab_off = (
                _vaddr_to_offset(dt_strtab, load_segments) if dt_strtab is not None else None
            )
            dyn_strtab: bytes | None = None
            if strtab_off is not None and dt_strsz is not None and dt_strsz > 0:
                bounded_sz = min(dt_strsz, _MAX_STRTAB_BYTES)
                if strtab_off + bounded_sz <= len(data):
                    dyn_strtab = data[strtab_off : strtab_off + bounded_sz]

            if dyn_strtab is not None:
                for noff in needed_offsets:
                    lib_name = _read_cstr(dyn_strtab, noff)
                    if lib_name:
                        needed.append(lib_name)

            symtab_off = (
                _vaddr_to_offset(dt_symtab, load_segments) if dt_symtab is not None else None
            )
            sym_count: int | None = None
            if symtab_off is not None and dyn_strtab is not None:
                if dt_hash is not None:
                    hash_off = _vaddr_to_offset(dt_hash, load_segments)
                    if hash_off is not None and hash_off + 8 <= len(data):
                        _nb, nchain = struct.unpack_from(f"{endian}II", data, hash_off)
                        sym_count = min(nchain, _MAX_SYMBOLS)
                if sym_count is None and dt_gnu_hash is not None:
                    gnu_off = _vaddr_to_offset(dt_gnu_hash, load_segments)
                    if gnu_off is not None:
                        sym_count = _gnu_hash_symbol_count(
                            data, gnu_off, endian=endian, is_64=is_64
                        )
                if sym_count is None and strtab_off is not None and strtab_off > symtab_off:
                    sym_count = min((strtab_off - symtab_off) // dt_syment, _MAX_SYMBOLS)

            if symtab_off is not None and dyn_strtab is not None and sym_count is not None:
                extracted = 0
                for sidx in range(sym_count):
                    soff = symtab_off + sidx * dt_syment
                    if soff + sym_entry_size > len(data):
                        break
                    if is_64:
                        st_name, _info, _other, st_shndx, _val, _sz = struct.unpack_from(
                            f"{endian}IBBHQQ", data, soff
                        )
                    else:
                        st_name, _val, _sz, _info, _other, st_shndx = struct.unpack_from(
                            f"{endian}IIIBBH", data, soff
                        )
                    name = _read_cstr(dyn_strtab, st_name)
                    if name:
                        symbols.append(
                            ElfSymbolRecord(
                                name=name,
                                section=".dynsym (PT_DYNAMIC)",
                                file_offset=soff,
                                imported=(st_shndx == _SHN_UNDEF),
                            )
                        )
                        extracted += 1
                if extracted > 0:
                    header = ElfHeaderInfo(
                        elf_class=header.elf_class,
                        endianness=header.endianness,
                        elf_type=header.elf_type,
                        machine=header.machine,
                        stripped=header.stripped,
                        has_dynsym=True,
                        has_symtab=header.has_symtab,
                    )
            elif dt_symtab is not None or dt_strtab is not None or needed_offsets:
                diagnostics.append(
                    ElfDiagnostic(
                        path=path,
                        kind="incomplete-dynamic-metadata",
                        message=f"ELF binary {path} has incomplete PT_DYNAMIC metadata; dynamic symbol discovery incomplete",
                    )
                )

    return ParsedElf(
        header=header,
        needed_libraries=needed,
        symbols=symbols,
        diagnostics=diagnostics,
    )
