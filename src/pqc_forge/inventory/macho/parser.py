"""Bounded, zero-execution pure-Python Mach-O and FAT/universal binary parser."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .models import (
    MachoDiagnostic,
    MachoDylibRecord,
    MachoSliceHeader,
    MachoSymbolRecord,
)

# Exact 4-byte magic sequences
MH_MAGIC_BE = b"\xfe\xed\xfa\xce"
MH_CIGAM_LE = b"\xce\xfa\xed\xfe"
MH_MAGIC_64_BE = b"\xfe\xed\xfa\xcf"
MH_CIGAM_64_LE = b"\xcf\xfa\xed\xfe"

FAT_MAGIC_BE = b"\xca\xfe\xba\xbe"
FAT_CIGAM_LE = b"\xbe\xba\xfe\xca"
FAT_MAGIC_64_BE = b"\xca\xfe\xba\xbf"
FAT_CIGAM_64_LE = b"\xbf\xba\xfe\xca"

MACHO_THIN_MAGICS = frozenset({MH_MAGIC_BE, MH_CIGAM_LE, MH_MAGIC_64_BE, MH_CIGAM_64_LE})
MACHO_FAT_MAGICS = frozenset({FAT_MAGIC_BE, FAT_CIGAM_LE, FAT_MAGIC_64_BE, FAT_CIGAM_64_LE})

_CPU_TYPES: dict[int, str] = {
    7: "x86",
    0x01000007: "x86_64",
    12: "ARM",
    0x0100000C: "ARM64",
    0x0200000C: "ARM64_32",
    18: "PowerPC",
    0x01000012: "PowerPC64",
}

_FILE_TYPES: dict[int, str] = {
    1: "MH_OBJECT",
    2: "MH_EXECUTE",
    3: "MH_FVMLIB",
    4: "MH_CORE",
    5: "MH_PRELOAD",
    6: "MH_DYLIB",
    7: "MH_DYLINKER",
    8: "MH_BUNDLE",
    9: "MH_DYLIB_STUB",
    10: "MH_DSYM",
    11: "MH_KEXT_BUNDLE",
}

_LC_SYMTAB = 0x2
_LC_DYSYMTAB = 0xB
_LC_LOAD_DYLIB = 0xC
_LC_ID_DYLIB = 0xD
_LC_LOAD_WEAK_DYLIB = 0x80000018
_LC_REEXPORT_DYLIB = 0x8000001F
_LC_LOAD_UPWARD_DYLIB = 0x80000023

_DYLIB_CMD_NAMES: dict[int, str] = {
    _LC_LOAD_DYLIB: "LC_LOAD_DYLIB",
    _LC_LOAD_WEAK_DYLIB: "LC_LOAD_WEAK_DYLIB",
    _LC_REEXPORT_DYLIB: "LC_REEXPORT_DYLIB",
    _LC_LOAD_UPWARD_DYLIB: "LC_LOAD_UPWARD_DYLIB",
}

_N_STAB = 0xE0
_N_TYPE = 0x0E
_N_EXT = 0x01
_N_UNDF = 0x00

_MAX_FAT_ARCHES = 32
_MAX_LOAD_CMDS = 4096
_MAX_SYMBOLS = 100_000
_MAX_STRTAB_BYTES = 32 * 1024 * 1024


@dataclass(slots=True)
class ParsedMacho:
    is_fat: bool = False
    slices: list[MachoSliceHeader] | None = None
    dylibs: list[MachoDylibRecord] | None = None
    symbols: list[MachoSymbolRecord] | None = None
    diagnostics: list[MachoDiagnostic] | None = None


def _read_cstr_bounded(data: bytes, start: int, end_limit: int) -> tuple[str, bool]:
    """Read a null-terminated UTF-8 string within ``[start, end_limit)``.

    Returns ``(text, is_terminated)``. Unterminated strings return ``("", False)``.
    """
    if start < 0 or start >= end_limit or end_limit > len(data):
        return "", False
    nul = data.find(b"\x00", start, end_limit)
    if nul == -1:
        return "", False
    return data[start:nul].decode("utf-8", errors="replace"), True


def _parse_thin_slice(
    data: bytes,
    *,
    slice_offset: int,
    slice_size: int,
    path: str,
    slices: list[MachoSliceHeader],
    dylibs: list[MachoDylibRecord],
    symbols: list[MachoSymbolRecord],
    diagnostics: list[MachoDiagnostic],
    expected_cputype: int | None = None,
) -> None:
    slice_end = slice_offset + slice_size
    if slice_offset < 0 or slice_size < 28 or slice_end > len(data):
        diagnostics.append(
            MachoDiagnostic(
                path=path,
                kind="truncated-macho",
                message=f"truncated Mach-O slice at offset 0x{slice_offset:x} in {path}",
            )
        )
        return

    magic = data[slice_offset : slice_offset + 4]
    if magic == MH_MAGIC_BE:
        endian, is_64, ehdr_size = ">", False, 28
    elif magic == MH_CIGAM_LE:
        endian, is_64, ehdr_size = "<", False, 28
    elif magic == MH_MAGIC_64_BE:
        endian, is_64, ehdr_size = ">", True, 32
    elif magic == MH_CIGAM_64_LE:
        endian, is_64, ehdr_size = "<", True, 32
    else:
        diagnostics.append(
            MachoDiagnostic(
                path=path,
                kind="invalid-macho",
                message=f"invalid Mach-O magic at offset 0x{slice_offset:x} in {path}",
            )
        )
        return

    if slice_size < ehdr_size:
        diagnostics.append(
            MachoDiagnostic(
                path=path,
                kind="truncated-macho",
                message=f"truncated Mach-O header at offset 0x{slice_offset:x} in {path}",
            )
        )
        return

    if is_64:
        _m, cputype, cpusubtype, filetype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
            f"{endian}IIIIIIII", data, slice_offset
        )
    else:
        _m, cputype, cpusubtype, filetype, ncmds, sizeofcmds, _flags = struct.unpack_from(
            f"{endian}IIIIIII", data, slice_offset
        )

    cpu_name = _CPU_TYPES.get(cputype, f"UNKNOWN(0x{cputype:08x})")
    if expected_cputype is not None and expected_cputype != cputype:
        expected_name = _CPU_TYPES.get(expected_cputype, f"UNKNOWN(0x{expected_cputype:08x})")
        diagnostics.append(
            MachoDiagnostic(
                path=path,
                kind="fat-cpu-mismatch",
                message=(
                    f"FAT header cputype {expected_name} disagrees with inner Mach-O cputype "
                    f"{cpu_name} at offset 0x{slice_offset:x} in {path}; slice rejected"
                ),
            )
        )
        return
    file_type = _FILE_TYPES.get(filetype, f"UNKNOWN({filetype})")
    macho_format = "Mach-O 64" if is_64 else "Mach-O 32"
    endian_name = "little" if endian == "<" else "big"

    cmds_start = slice_offset + ehdr_size
    if sizeofcmds > slice_size - ehdr_size:
        diagnostics.append(
            MachoDiagnostic(
                path=path,
                kind="truncated-load-commands",
                message=f"Mach-O sizeofcmds ({sizeofcmds}) exceeds slice bounds in {path}",
            )
        )
        cmds_end = slice_end
    else:
        cmds_end = cmds_start + sizeofcmds

    if ncmds > _MAX_LOAD_CMDS:
        diagnostics.append(
            MachoDiagnostic(
                path=path,
                kind="load-command-limit",
                message=f"Mach-O ncmds ({ncmds}) exceeds limit {_MAX_LOAD_CMDS} in {path}",
            )
        )
        ncmds = _MAX_LOAD_CMDS

    has_symtab = False
    has_dysymtab = False
    id_dylib: str | None = None
    symtab_info: tuple[int, int, int, int] | None = None

    cursor = cmds_start
    for cidx in range(ncmds):
        if cursor + 8 > cmds_end:
            diagnostics.append(
                MachoDiagnostic(
                    path=path,
                    kind="truncated-load-commands",
                    message=f"truncated Mach-O load command at index {cidx} in {path}",
                )
            )
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, cursor)
        if cmdsize < 8 or cursor + cmdsize > cmds_end:
            diagnostics.append(
                MachoDiagnostic(
                    path=path,
                    kind="malformed-load-command",
                    message=f"invalid Mach-O load command size {cmdsize} at index {cidx} in {path}",
                )
            )
            break

        if cmd in _DYLIB_CMD_NAMES or cmd == _LC_ID_DYLIB:
            if cmdsize < 24:
                diagnostics.append(
                    MachoDiagnostic(
                        path=path,
                        kind="malformed-load-command",
                        message=f"truncated dylib load command at index {cidx} in {path}",
                    )
                )
            else:
                (name_offset,) = struct.unpack_from(f"{endian}I", data, cursor + 8)
                if name_offset < 24 or name_offset >= cmdsize:
                    diagnostics.append(
                        MachoDiagnostic(
                            path=path,
                            kind="malformed-load-command",
                            message=f"invalid dylib name offset {name_offset} at index {cidx} in {path}",
                        )
                    )
                else:
                    dylib_path, terminated = _read_cstr_bounded(
                        data, cursor + name_offset, cursor + cmdsize
                    )
                    if not terminated:
                        diagnostics.append(
                            MachoDiagnostic(
                                path=path,
                                kind="malformed-load-command",
                                message=f"unterminated dylib name in load command {cidx} in {path}",
                            )
                        )
                    elif dylib_path:
                        if cmd == _LC_ID_DYLIB:
                            id_dylib = dylib_path
                        else:
                            dylibs.append(
                                MachoDylibRecord(
                                    path=dylib_path,
                                    command=_DYLIB_CMD_NAMES[cmd],
                                    slice_arch=cpu_name,
                                    slice_offset=slice_offset,
                                    file_offset=cursor,
                                )
                            )
        elif cmd == _LC_SYMTAB:
            if cmdsize < 24:
                diagnostics.append(
                    MachoDiagnostic(
                        path=path,
                        kind="malformed-symtab",
                        message=f"truncated LC_SYMTAB command in {path}",
                    )
                )
            else:
                has_symtab = True
                symoff, nsyms, stroff, strsize = struct.unpack_from(
                    f"{endian}IIII", data, cursor + 8
                )
                symtab_info = (symoff, nsyms, stroff, strsize)
        elif cmd == _LC_DYSYMTAB:
            has_dysymtab = True

        cursor += cmdsize

    if symtab_info is not None:
        symoff, nsyms, stroff, strsize = symtab_info
        abs_symoff = slice_offset + symoff
        abs_stroff = slice_offset + stroff
        if (
            strsize > _MAX_STRTAB_BYTES
            or abs_stroff < slice_offset
            or abs_stroff + strsize > slice_end
        ):
            diagnostics.append(
                MachoDiagnostic(
                    path=path,
                    kind="malformed-symtab",
                    message=f"invalid Mach-O string table bounds in {path} ({cpu_name})",
                )
            )
        else:
            strtab_end = abs_stroff + strsize
            nlist_size = 16 if is_64 else 12
            if nsyms > _MAX_SYMBOLS:
                diagnostics.append(
                    MachoDiagnostic(
                        path=path,
                        kind="symbol-limit",
                        message=f"Mach-O nsyms ({nsyms}) truncated to {_MAX_SYMBOLS} in {path}",
                    )
                )
                nsyms = _MAX_SYMBOLS
            for sidx in range(nsyms):
                soff = abs_symoff + sidx * nlist_size
                if soff < slice_offset or soff + nlist_size > slice_end:
                    diagnostics.append(
                        MachoDiagnostic(
                            path=path,
                            kind="truncated-symtab",
                            message=f"truncated Mach-O symbol table at index {sidx} in {path}",
                        )
                    )
                    break
                if is_64:
                    n_strx, n_type, _n_sect, _n_desc, _n_val = struct.unpack_from(
                        f"{endian}IBBHQ", data, soff
                    )
                else:
                    n_strx, n_type, _n_sect, _n_desc, _n_val = struct.unpack_from(
                        f"{endian}IBBHI", data, soff
                    )
                if n_type & _N_STAB:
                    continue
                if n_strx == 0 or n_strx >= strsize:
                    continue
                sym_name, sym_terminated = _read_cstr_bounded(data, abs_stroff + n_strx, strtab_end)
                if not sym_terminated:
                    diagnostics.append(
                        MachoDiagnostic(
                            path=path,
                            kind="malformed-symtab",
                            message=f"unterminated symbol string at index {sidx} in {path}",
                        )
                    )
                    continue
                if not sym_name:
                    continue
                is_ext = bool(n_type & _N_EXT)
                is_undef = (n_type & _N_TYPE) == _N_UNDF
                symbols.append(
                    MachoSymbolRecord(
                        name=sym_name,
                        imported=(is_ext and is_undef),
                        exported=(is_ext and not is_undef),
                        slice_arch=cpu_name,
                        slice_offset=slice_offset,
                        file_offset=soff,
                    )
                )

    slices.append(
        MachoSliceHeader(
            macho_format=macho_format,
            endianness=endian_name,
            cpu_type=cpu_name,
            cpu_subtype=cpusubtype,
            file_type=file_type,
            slice_offset=slice_offset,
            slice_size=slice_size,
            stripped=not has_symtab,
            has_symtab=has_symtab,
            has_dysymtab=has_dysymtab,
            id_dylib=id_dylib,
        )
    )


def parse_macho_bytes(data: bytes, *, path: str = "<bytes>") -> ParsedMacho:
    """Safely parse thin Mach-O (32/64) and FAT/universal (32/64) binaries."""
    diagnostics: list[MachoDiagnostic] = []
    if len(data) < 8:
        diagnostics.append(
            MachoDiagnostic(
                path=path, kind="invalid-macho", message=f"not a valid Mach-O file: {path}"
            )
        )
        return ParsedMacho(diagnostics=diagnostics)

    magic = data[:4]
    slices: list[MachoSliceHeader] = []
    dylibs: list[MachoDylibRecord] = []
    symbols: list[MachoSymbolRecord] = []

    if magic in MACHO_THIN_MAGICS:
        _parse_thin_slice(
            data,
            slice_offset=0,
            slice_size=len(data),
            path=path,
            slices=slices,
            dylibs=dylibs,
            symbols=symbols,
            diagnostics=diagnostics,
        )
        return ParsedMacho(
            is_fat=False,
            slices=slices,
            dylibs=dylibs,
            symbols=symbols,
            diagnostics=diagnostics,
        )

    if magic in MACHO_FAT_MAGICS:
        is_fat64 = magic in {FAT_MAGIC_64_BE, FAT_CIGAM_64_LE}
        fat_endian = ">" if magic in {FAT_MAGIC_BE, FAT_MAGIC_64_BE} else "<"
        (nfat_arch,) = struct.unpack_from(f"{fat_endian}I", data, 4)
        if nfat_arch == 0 or nfat_arch > _MAX_FAT_ARCHES:
            diagnostics.append(
                MachoDiagnostic(
                    path=path,
                    kind="fat-arch-limit",
                    message=f"invalid FAT architecture count {nfat_arch} in {path}",
                )
            )
            if nfat_arch == 0:
                return ParsedMacho(is_fat=True, diagnostics=diagnostics)
            nfat_arch = _MAX_FAT_ARCHES

        arch_size = 32 if is_fat64 else 20
        header_end = 8 + nfat_arch * arch_size
        if header_end > len(data):
            diagnostics.append(
                MachoDiagnostic(
                    path=path,
                    kind="truncated-fat",
                    message=f"truncated FAT header table in {path}",
                )
            )
            return ParsedMacho(is_fat=True, diagnostics=diagnostics)

        raw_slices: list[tuple[int, int, int]] = []
        for idx in range(nfat_arch):
            aoff = 8 + idx * arch_size
            if is_fat64:
                cputype, _cpusub, offset, size, _align, _res = struct.unpack_from(
                    f"{fat_endian}IIQQII", data, aoff
                )
            else:
                cputype, _cpusub, offset, size, _align = struct.unpack_from(
                    f"{fat_endian}IIIII", data, aoff
                )
            if offset < header_end or size == 0 or offset + size > len(data):
                diagnostics.append(
                    MachoDiagnostic(
                        path=path,
                        kind="invalid-fat-slice",
                        message=f"invalid FAT slice[{idx}] offset=0x{offset:x} size={size} in {path}",
                    )
                )
                continue
            raw_slices.append((cputype, offset, size))

        # Check for overlapping FAT slices and reject overlapping pairs.
        overlapping_indices: set[int] = set()
        for i in range(len(raw_slices)):
            _, off_i, sz_i = raw_slices[i]
            for j in range(i + 1, len(raw_slices)):
                _, off_j, sz_j = raw_slices[j]
                if off_i < off_j + sz_j and off_j < off_i + sz_i:
                    overlapping_indices.add(i)
                    overlapping_indices.add(j)

        if overlapping_indices:
            diagnostics.append(
                MachoDiagnostic(
                    path=path,
                    kind="overlapping-fat-slices",
                    message=f"overlapping FAT architecture slices detected in {path}; ambiguous slices rejected",
                )
            )

        for idx, (fat_cpu, offset, size) in enumerate(raw_slices):
            if idx in overlapping_indices:
                continue
            _parse_thin_slice(
                data,
                slice_offset=offset,
                slice_size=size,
                path=path,
                slices=slices,
                dylibs=dylibs,
                symbols=symbols,
                diagnostics=diagnostics,
                expected_cputype=fat_cpu,
            )

        return ParsedMacho(
            is_fat=True,
            slices=slices,
            dylibs=dylibs,
            symbols=symbols,
            diagnostics=diagnostics,
        )

    diagnostics.append(
        MachoDiagnostic(path=path, kind="invalid-macho", message=f"not a valid Mach-O file: {path}")
    )
    return ParsedMacho(diagnostics=diagnostics)
