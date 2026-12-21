# PE Binary Cryptographic Discovery

PQC-Forge supports zero-execution, static cryptographic discovery for Windows **PE32** and **PE32+** executables and DLLs (`src/pqc_forge/inventory/pe/`).

## Safety & Dependency Model

- **Zero external runtime dependencies:** Implemented as a pure-Python, bounds-checked `struct`-based parser (`parser.py`) so offline/air-gapped environments do not require `pefile`.
- Scanned binaries are **never executed, loaded, or passed to external tools**.
- Bounded by `scan.max_file_size_bytes`, `_MAX_SECTIONS = 256`, `_MAX_DATA_DIRS = 16`, `_MAX_DLLS = 512`, `_MAX_SYMBOLS = 50,000`, and `_MAX_DEBUG_ENTRIES = 64`.
- Single-open/single-read detection (`analyze_pe_file_if_pe`) checks `MZ` magic before bounded reading.

## Supported PE Capabilities

1. **Format & Architecture (`parser.py`):**
   - DOS `MZ` header, `e_lfanew`, `PE\x00\x00` signature, COFF header.
   - `PE32` (`0x010B`) and `PE32+` (`0x020B`), `EXE` and `DLL` (`IMAGE_FILE_DLL`).
   - Machines: `x86` (`0x014C`), `x64` (`0x8664`), `ARM64` (`0xAA64`).
   - Data directories: Import Table (`[1]`), Delay-Load Import Table (`[13]`, RVA and VA modes), Export Table (`[0]`), and Debug CodeView `RSDS` PDB path (`[6]`).
   - Safe RVA-to-file-offset translation (`_rva_to_offset`) rejecting invalid or out-of-bounds RVAs.
2. **Cryptographic & TLS APIs (`registry.py`):**
   - Windows CNG (`BCrypt*`, `BCryptGenRandom`), `NCrypt*`, legacy CryptoAPI (`Crypt*`), and Windows Certificate/Schannel TLS APIs (`CertOpenStore`, `PFXImportCertStore`, `AcquireCredentialsHandle`, `InitializeSecurityContext`, `AcceptSecurityContext`).
   - Third-party C/C++ libraries: OpenSSL, BoringSSL, wolfSSL, and liboqs (`OQS_*`), with `DT_NEEDED`/DLL-aware `resolve_pe_library()`.
   - Dedicated crypto/TLS DLLs (`bcrypt.dll`, `ncrypt.dll`, `crypt32.dll`, `schannel.dll`, `libcrypto*.dll`, `libssl*.dll`, `boringssl*.dll`, `wolfssl*.dll`, `liboqs*.dll`) are reported as `linked-dll` (`QuantumRisk.UNKNOWN`); general OS DLLs (`advapi32.dll`, `secur32.dll`) are **not** flagged by filename alone.

## Integration & Limitations

- Enabled by default (`scan.pe_binary = true` in `ScanConfig`). Set `scan.pe_binary = false` to skip PE files as binary.
- Binary findings use `line = 0, column = 0`; CycloneDX 1.6 CBOM omits `line` and preserves `offset = file_offset`.
- Generic Windows CNG/CryptoAPI imports remain `QuantumRisk.UNKNOWN` with explicit `uncertainty` because static import presence does not reveal runtime `pszAlgId` / `ALG_ID` arguments.
- `.rdata` strings without symbol/import/export entries are ignored.
