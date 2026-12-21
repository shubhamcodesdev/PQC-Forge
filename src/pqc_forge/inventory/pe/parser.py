"""Bounded, zero-execution pure-Python PE32/PE32+ parser."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .models import PeDiagnostic, PeHeaderInfo, PeSymbolRecord

DOS_MAGIC = b"MZ"
PE_SIGNATURE = b"PE\x00\x00"

_PE_MACHINES: dict[int, str] = {
    0x014C: "x86",
    0x8664: "x64",
    0xAA64: "ARM64",
}

_IMAGE_FILE_DLL = 0x2000
_PE32_MAGIC = 0x010B
_PE32_PLUS_MAGIC = 0x020B

_MAX_SECTIONS = 256
_MAX_DATA_DIRS = 16
_MAX_DLLS = 512
_MAX_SYMBOLS = 50_000
_MAX_DEBUG_ENTRIES = 64


@dataclass(frozen=True, slots=True)
class _PeSection:
    virtual_size: int
    virtual_address: int
    size_of_raw_data: int
    pointer_to_raw_data: int


@dataclass(slots=True)
class ParsedPe:
    header: PeHeaderInfo | None = None
    imported_dlls: list[str] | None = None
    symbols: list[PeSymbolRecord] | None = None
    diagnostics: list[PeDiagnostic] | None = None


def _read_cstr(data: bytes, offset: int, *, max_len: int = 512) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    limit = min(len(data), offset + max_len)
    end = data.find(b"\x00", offset, limit)
    if end == -1:
        end = limit
    return data[offset:end].decode("utf-8", errors="replace")


def _rva_to_offset_checked(
    rva: int, sections: list[_PeSection], data_len: int
) -> tuple[int | None, bool]:
    """Translate ``rva`` to a file offset, rejecting ambiguous overlapping sections.

    Returns ``(file_offset, is_ambiguous)``.
    """
    if rva <= 0:
        return None, False
    matches: list[_PeSection] = []
    for sec in sections:
        span = max(sec.virtual_size, sec.size_of_raw_data)
        if span <= 0:
            continue
        if sec.virtual_address <= rva < sec.virtual_address + span:
            matches.append(sec)
    if len(matches) > 1:
        return None, True
    if not matches:
        return None, False
    sec = matches[0]
    rel = rva - sec.virtual_address
    if sec.size_of_raw_data == 0 or rel >= sec.size_of_raw_data:
        return None, False
    file_off = sec.pointer_to_raw_data + rel
    if 0 <= file_off < data_len:
        return file_off, False
    return None, False


def _rva_to_offset(rva: int, sections: list[_PeSection], data_len: int) -> int | None:
    off, _ambiguous = _rva_to_offset_checked(rva, sections, data_len)
    return off


def parse_pe_bytes(data: bytes, *, path: str = "<bytes>") -> ParsedPe:
    """Safely parse PE32/PE32+ headers, imports, delay-imports, exports, and debug info."""
    diagnostics: list[PeDiagnostic] = []
    if len(data) < 64 or data[:2] != DOS_MAGIC:
        diagnostics.append(
            PeDiagnostic(path=path, kind="invalid-pe", message=f"not a valid MZ/PE file: {path}")
        )
        return ParsedPe(diagnostics=diagnostics)

    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    if e_lfanew < 64 or e_lfanew + 24 > len(data):
        diagnostics.append(
            PeDiagnostic(
                path=path,
                kind="truncated-pe",
                message=f"invalid or truncated PE header offset e_lfanew={e_lfanew} in {path}",
            )
        )
        return ParsedPe(diagnostics=diagnostics)

    if data[e_lfanew : e_lfanew + 4] != PE_SIGNATURE:
        diagnostics.append(
            PeDiagnostic(
                path=path,
                kind="invalid-pe-signature",
                message=f"missing PE signature at 0x{e_lfanew:x} in {path}",
            )
        )
        return ParsedPe(diagnostics=diagnostics)

    coff_off = e_lfanew + 4
    (
        machine_id,
        num_sections,
        _timestamp,
        ptr_symtab,
        num_syms,
        size_opt_hdr,
        characteristics,
    ) = struct.unpack_from("<HHIIIHH", data, coff_off)

    machine = _PE_MACHINES.get(machine_id, f"UNKNOWN(0x{machine_id:04x})")
    pe_type = "DLL" if (characteristics & _IMAGE_FILE_DLL) else "EXE"

    opt_off = coff_off + 20
    if size_opt_hdr < 2 or opt_off + size_opt_hdr > len(data):
        diagnostics.append(
            PeDiagnostic(
                path=path,
                kind="truncated-optional-header",
                message=f"truncated PE optional header in {path}",
            )
        )
        return ParsedPe(diagnostics=diagnostics)

    (opt_magic,) = struct.unpack_from("<H", data, opt_off)
    if opt_magic == _PE32_MAGIC:
        pe_format = "PE32"
        is_64 = False
        min_opt = 96
    elif opt_magic == _PE32_PLUS_MAGIC:
        pe_format = "PE32+"
        is_64 = True
        min_opt = 112
    else:
        diagnostics.append(
            PeDiagnostic(
                path=path,
                kind="unsupported-pe-format",
                message=f"unsupported PE optional header magic 0x{opt_magic:04x} in {path}",
            )
        )
        return ParsedPe(diagnostics=diagnostics)

    if size_opt_hdr < min_opt:
        diagnostics.append(
            PeDiagnostic(
                path=path,
                kind="truncated-optional-header",
                message=f"PE optional header too small ({size_opt_hdr} bytes) in {path}",
            )
        )
        return ParsedPe(diagnostics=diagnostics)

    if is_64:
        (image_base,) = struct.unpack_from("<Q", data, opt_off + 24)
        (num_rva_and_sizes,) = struct.unpack_from("<I", data, opt_off + 108)
        dd_off = opt_off + 112
    else:
        (image_base,) = struct.unpack_from("<I", data, opt_off + 28)
        (num_rva_and_sizes,) = struct.unpack_from("<I", data, opt_off + 92)
        dd_off = opt_off + 96

    dd_count = min(num_rva_and_sizes, _MAX_DATA_DIRS, (opt_off + size_opt_hdr - dd_off) // 8)
    data_dirs: list[tuple[int, int]] = []
    for idx in range(max(0, dd_count)):
        rva, size = struct.unpack_from("<II", data, dd_off + idx * 8)
        data_dirs.append((rva, size))

    def _dir(index: int) -> tuple[int, int]:
        return data_dirs[index] if index < len(data_dirs) else (0, 0)

    # Section table
    sec_table_off = opt_off + size_opt_hdr
    if num_sections > _MAX_SECTIONS:
        diagnostics.append(
            PeDiagnostic(
                path=path,
                kind="section-limit",
                message=f"PE section count {num_sections} exceeds limit {_MAX_SECTIONS} in {path}",
            )
        )
        num_sections = _MAX_SECTIONS

    sections: list[_PeSection] = []
    for sidx in range(num_sections):
        soff = sec_table_off + sidx * 40
        if soff + 40 > len(data):
            diagnostics.append(
                PeDiagnostic(
                    path=path,
                    kind="truncated-sections",
                    message=f"truncated PE section table at index {sidx} in {path}",
                )
            )
            break
        virtual_size, virtual_address, size_of_raw, ptr_raw = struct.unpack_from(
            "<IIII", data, soff + 8
        )
        sections.append(
            _PeSection(
                virtual_size=virtual_size,
                virtual_address=virtual_address,
                size_of_raw_data=size_of_raw,
                pointer_to_raw_data=ptr_raw,
            )
        )

    # Detect overlapping virtual address ranges between sections.
    sorted_secs = sorted(
        (s for s in sections if max(s.virtual_size, s.size_of_raw_data) > 0),
        key=lambda s: s.virtual_address,
    )
    for idx in range(len(sorted_secs) - 1):
        cur = sorted_secs[idx]
        nxt = sorted_secs[idx + 1]
        cur_end = cur.virtual_address + max(cur.virtual_size, cur.size_of_raw_data)
        if nxt.virtual_address < cur_end:
            diagnostics.append(
                PeDiagnostic(
                    path=path,
                    kind="overlapping-sections",
                    message=(
                        f"PE sections overlap around RVA 0x{nxt.virtual_address:x} in {path}; "
                        "ambiguous RVAs will be rejected"
                    ),
                )
            )
            break

    imported_dlls: list[str] = []
    symbols: list[PeSymbolRecord] = []
    seen_dlls: set[str] = set()

    def _record_dll(name: str) -> None:
        if name and name.lower() not in seen_dlls and len(imported_dlls) < _MAX_DLLS:
            seen_dlls.add(name.lower())
            imported_dlls.append(name)

    def _walk_thunk_table(
        thunk_rva: int, source: str, dll_name: str, *, is_va: bool = False
    ) -> None:
        if is_va:
            if thunk_rva < image_base:
                return
            thunk_rva -= image_base
        thunk_off = _rva_to_offset(thunk_rva, sections, len(data))
        if thunk_off is None:
            return
        entry_sz = 8 if is_64 else 4
        ord_flag = (1 << 63) if is_64 else 0x80000000
        fmt = "<Q" if is_64 else "<I"
        for idx in range(_MAX_SYMBOLS):
            pos = thunk_off + idx * entry_sz
            if pos + entry_sz > len(data) or len(symbols) >= _MAX_SYMBOLS:
                break
            (val,) = struct.unpack_from(fmt, data, pos)
            if val == 0:
                break
            if val & ord_flag:
                ordinal = val & 0xFFFF
                symbols.append(
                    PeSymbolRecord(
                        name=f"ordinal#{ordinal}",
                        source=source,
                        dll_name=dll_name,
                        file_offset=pos,
                        ordinal=ordinal,
                    )
                )
                continue
            hint_rva = val & 0x7FFFFFFF
            hint_off = _rva_to_offset(hint_rva, sections, len(data))
            if hint_off is None or hint_off + 2 >= len(data):
                continue
            func_name = _read_cstr(data, hint_off + 2)
            if func_name:
                symbols.append(
                    PeSymbolRecord(
                        name=func_name,
                        source=source,
                        dll_name=dll_name,
                        file_offset=pos,
                    )
                )

    # 1. Standard Import Table (DataDirectory[1])
    has_imports = False
    imp_rva, imp_size = _dir(1)
    if imp_rva > 0 and imp_size >= 20:
        imp_off, imp_ambiguous = _rva_to_offset_checked(imp_rva, sections, len(data))
        if imp_off is None:
            diagnostics.append(
                PeDiagnostic(
                    path=path,
                    kind="ambiguous-import-rva" if imp_ambiguous else "invalid-import-rva",
                    message=(
                        f"{'ambiguous' if imp_ambiguous else 'invalid'} PE import table RVA "
                        f"0x{imp_rva:x} in {path}"
                    ),
                )
            )
        else:
            max_desc = min(_MAX_DLLS, imp_size // 20)
            for didx in range(max_desc):
                doff = imp_off + didx * 20
                if doff + 20 > len(data):
                    break
                orig_ft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", data, doff)
                if orig_ft == 0 and name_rva == 0 and ft == 0:
                    break
                name_off = _rva_to_offset(name_rva, sections, len(data))
                dll_name = _read_cstr(data, name_off) if name_off is not None else ""
                if not dll_name:
                    continue
                has_imports = True
                _record_dll(dll_name)
                thunk_rva = orig_ft if orig_ft > 0 else ft
                if thunk_rva > 0:
                    _walk_thunk_table(thunk_rva, "import", dll_name)

    # 2. Delay-Load Import Table (DataDirectory[13])
    has_delay_imports = False
    delay_rva, delay_size = _dir(13)
    if delay_rva > 0:
        if delay_size < 32:
            diagnostics.append(
                PeDiagnostic(
                    path=path,
                    kind="invalid-delay-import-rva",
                    message=f"truncated PE delay-load import directory size ({delay_size} bytes) in {path}",
                )
            )
        else:
            delay_off, delay_ambiguous = _rva_to_offset_checked(delay_rva, sections, len(data))
            if delay_off is None:
                diagnostics.append(
                    PeDiagnostic(
                        path=path,
                        kind=(
                            "ambiguous-delay-import-rva"
                            if delay_ambiguous
                            else "invalid-delay-import-rva"
                        ),
                        message=(
                            f"{'ambiguous' if delay_ambiguous else 'invalid'} PE delay-load import "
                            f"table RVA 0x{delay_rva:x} in {path}"
                        ),
                    )
                )
            else:
                max_delay = min(_MAX_DLLS, delay_size // 32)
                for didx in range(max_delay):
                    doff = delay_off + didx * 32
                    if doff + 32 > len(data):
                        break
                    gr_attrs, sz_name, _hmod, _iat, int_addr, _bound, _unload, _ts = (
                        struct.unpack_from("<IIIIIIII", data, doff)
                    )
                    if gr_attrs == 0 and sz_name == 0 and int_addr == 0:
                        break
                    is_rva = bool(gr_attrs & 1)
                    name_rva = (
                        sz_name
                        if is_rva
                        else (sz_name - image_base if sz_name >= image_base else 0)
                    )
                    name_off = _rva_to_offset(name_rva, sections, len(data))
                    dll_name = _read_cstr(data, name_off) if name_off is not None else ""
                    if not dll_name:
                        continue
                    has_delay_imports = True
                    _record_dll(dll_name)
                    if int_addr > 0:
                        _walk_thunk_table(int_addr, "delay-import", dll_name, is_va=not is_rva)

    # 3. Export Table (DataDirectory[0])
    has_exports = False
    exp_rva, exp_size = _dir(0)
    if exp_rva > 0 and exp_size >= 40:
        exp_off = _rva_to_offset(exp_rva, sections, len(data))
        if exp_off is None or exp_off + 40 > len(data):
            diagnostics.append(
                PeDiagnostic(
                    path=path,
                    kind="invalid-export-rva",
                    message=f"invalid or truncated PE export table RVA 0x{exp_rva:x} in {path}",
                )
            )
        else:
            has_exports = True
            num_names, _addr_funcs, addr_names, _addr_ords = struct.unpack_from(
                "<IIII", data, exp_off + 24
            )
            names_off = _rva_to_offset(addr_names, sections, len(data))
            if names_off is not None:
                count = min(num_names, _MAX_SYMBOLS - len(symbols))
                for nidx in range(max(0, count)):
                    entry_off = names_off + nidx * 4
                    if entry_off + 4 > len(data):
                        break
                    (sym_rva,) = struct.unpack_from("<I", data, entry_off)
                    sym_off = _rva_to_offset(sym_rva, sections, len(data))
                    if sym_off is None:
                        continue
                    sym_name = _read_cstr(data, sym_off)
                    if sym_name:
                        symbols.append(
                            PeSymbolRecord(
                                name=sym_name,
                                source="export",
                                dll_name=None,
                                file_offset=entry_off,
                            )
                        )

    # 4. Debug Directory (DataDirectory[6]) -> CodeView RSDS PDB path
    pdb_path: str | None = None
    dbg_rva, dbg_size = _dir(6)
    if dbg_rva > 0 and dbg_size >= 28:
        dbg_off = _rva_to_offset(dbg_rva, sections, len(data))
        if dbg_off is not None:
            for eidx in range(min(_MAX_DEBUG_ENTRIES, dbg_size // 28)):
                eoff = dbg_off + eidx * 28
                if eoff + 28 > len(data):
                    break
                _char, _ts, _maj, _min, dbg_type, sz_data, _addr_raw, ptr_raw = struct.unpack_from(
                    "<IIHHIIII", data, eoff
                )
                if (
                    dbg_type == 2
                    and sz_data >= 24
                    and ptr_raw > 0
                    and ptr_raw + sz_data <= len(data)
                    and data[ptr_raw : ptr_raw + 4] == b"RSDS"
                ):
                    pdb_path = _read_cstr(data, ptr_raw + 24, max_len=min(260, sz_data - 24))
                    break

    stripped = (ptr_symtab == 0 and num_syms == 0) and pdb_path is None
    header = PeHeaderInfo(
        pe_format=pe_format,
        machine=machine,
        pe_type=pe_type,
        stripped=stripped,
        has_imports=has_imports,
        has_delay_imports=has_delay_imports,
        has_exports=has_exports,
        pdb_path=pdb_path,
    )

    return ParsedPe(
        header=header,
        imported_dlls=imported_dlls,
        symbols=symbols,
        diagnostics=diagnostics,
    )
