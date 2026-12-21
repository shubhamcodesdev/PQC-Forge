# ELF Binary Cryptographic Discovery

PQC-Forge supports zero-execution, static cryptographic discovery for Linux **ELF32** and **ELF64** executables and shared libraries (`src/pqc_forge/inventory/elf/`).

## Safety & Resource Bounds

- Scanned binaries are **never executed, loaded, or passed to external tools**.
- File reading is strictly bounded by `scan.max_file_size_bytes`.
- Section headers (`_MAX_SECTIONS = 4096`), symbols (`_MAX_SYMBOLS = 100,000`), `DT_NEEDED` entries (`_MAX_NEEDED = 1024`), and string tables (`_MAX_STRTAB_BYTES = 32 MiB`) are bounds-checked against truncated or malformed offsets.
- Symlinks outside the scan root are never followed (`iter_scan_files`).

## Capabilities

1. **ELF Identification (`parser.py`):** Detects `\x7fELF` magic, `ELF32`/`ELF64`, little/big-endianness, `e_type` (`ET_REL`, `ET_EXEC`, `ET_DYN`, `ET_CORE`), `e_machine` (`x86`, `x86_64`, `ARM`, `AArch64`, `MIPS`, `PowerPC`, `PowerPC64`, `s390x`, `RISC-V`), and `stripped` status (absence of `.symtab`).
2. **Symbol & Library Discovery (`registry.py`, `analyzer.py`):**
   - Inspects `.dynsym` (imported/exported dynamic symbols), `.symtab` (when unstripped), and `.dynamic` `DT_NEEDED` dependencies.
   - Identifies specific cryptographic APIs across OpenSSL/libcrypto (`EVP_aes_*`, `RSA_*`, `ECDSA_*`, `ECDH_*`, `DSA_*`, `DH_*`, `SHA256_*`, `SHA512_*`, `MD5_*`, `EVP_chacha20_poly1305`), liboqs (`OQS_KEM_ml_kem_*`, `OQS_SIG_ml_dsa_*`), wolfSSL (`wc_Aes*`, `wc_Rsa*`, `wc_ecc_*`, `wc_Sha256*`), and TLS APIs (`SSL_CTX_new`, `wolfSSL_CTX_new`).
   - Distinguishes `linked-library` (`DT_NEEDED`) and `generic-symbol` (`EVP_DigestInit_ex`, `EVP_CIPHER_CTX_new`, `BORINGSSL_bcm_*`) findings as `QuantumRisk.UNKNOWN` with explicit `uncertainty` notes—never inferring an algorithm from a filename or generic API.
   - Ignores arbitrary strings in `.rodata`/`.data`.

## Integration & Configuration

- Enabled by default (`scan.elf_binary = true` in `ScanConfig`). Set `scan.elf_binary = false` to skip ELF files as binary.
- Binary findings use `line = 0, column = 0` (no fabricated source lines) and preserve `file_offset`, `section`, `symbol_name`, and ELF header metadata.
- CycloneDX 1.6 CBOM export (`src/pqc_forge/cbom/builder.py`) omits `line` and records `offset = file_offset`. SARIF 2.1.0 omits `region` when `line < 1`.

## Limitations

- **Stripped binaries:** When `.symtab` is absent, discovery is limited to `.dynsym` and `.dynamic` `DT_NEEDED`; statically linked, stripped binaries without dynamic symbols yield no findings and emit a `stripped-binary` reduced-coverage diagnostic.
- **No disassembly or control-flow analysis:** Symbol presence indicates linkage/definition, not runtime reachability or key-size parameters.
- **ELF only:** PE, Mach-O, JAR, APK, and firmware unpacking are out of scope for this stage.
