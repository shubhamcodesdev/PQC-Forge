# Mach-O Binary Cryptographic Discovery

PQC-Forge supports zero-execution, static cryptographic discovery for macOS and iOS **Mach-O** (32-bit and 64-bit, little- and big-endian) and **FAT/universal** (`FAT_MAGIC`, `FAT_MAGIC_64`) binaries (`src/pqc_forge/inventory/macho/`).

## Supported Formats & Architectures

- **Thin Mach-O:** `MH_MAGIC` / `MH_CIGAM` (32-bit BE/LE) and `MH_MAGIC_64` / `MH_CIGAM_64` (64-bit BE/LE).
- **FAT / Universal:** `FAT_MAGIC` / `FAT_CIGAM` (32-bit arch headers) and `FAT_MAGIC_64` / `FAT_CIGAM_64` (64-bit arch headers).
- **CPUs:** `x86`, `x86_64`, `ARM`, `ARM64`, `ARM64_32`, `PowerPC`, `PowerPC64`.
- **Load commands:** `LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB`, `LC_LOAD_UPWARD_DYLIB`, `LC_ID_DYLIB`, `LC_SYMTAB`, and `LC_DYSYMTAB`.

## Security Boundaries & Resource Bounds

- Scanned binaries are **never executed, dynamically loaded, or passed to macOS tools** (`otool`, `nm`, `codesign`).
- Single-open/single-read detection (`analyze_macho_file_if_macho`) guards against Java `.class` files (`0xCAFEBABE`).
- Bounded by `scan.max_file_size_bytes`, `_MAX_FAT_ARCHES = 32`, `_MAX_LOAD_CMDS = 4096`, `_MAX_SYMBOLS = 100,000`, and `_MAX_STRTAB_BYTES = 32 MiB`.
- Overlapping FAT slices are rejected with an explicit `overlapping-fat-slices` diagnostic rather than guessing.

## Cryptographic Registry Coverage

- **Apple CommonCrypto:** `CCCrypt*`, `CCHmac*`, `CCKeyDerivationPBKDF` (`QuantumRisk.UNKNOWN`), `CC_SHA256*`/`CC_SHA512*`/`CC_SHA1*`/`CC_MD5*` (`WEAKENED_GROVER`), `CCRandomGenerateBytes` (`NOT_QUANTUM_VULNERABLE`).
- **Apple Security.framework & CryptoKit:** `SecKey*` (`QuantumRisk.UNKNOWN`), `SecCertificate*`/`SecTrustEvaluate*`/`SSLCreateContext`/`SSLHandshake`/`nw_tls_create_options` (`AlgorithmFamily.TLS`, `QuantumRisk.UNKNOWN`), and Swift `CryptoKit` (`$s9CryptoKit*`).
- **Third-party libraries:** OpenSSL, BoringSSL, LibreSSL, wolfSSL, and liboqs (`OQS_*`), stripping Mach-O's leading `_` on C symbols and resolving library identity from `LC_LOAD_DYLIB`.
- **Framework/dylib linkage:** `Security.framework`, `libcommonCrypto`, `libcrypto`, `libssl`, `libtls`, `boringssl`, `wolfssl`, `liboqs` are flagged as `linked-dylib` (`QuantumRisk.UNKNOWN`); general OS dylibs (`libSystem.B.dylib`) are ignored.

## Limitations

- Stripped binaries lacking `LC_SYMTAB` emit `stripped-binary` diagnostics and rely solely on `LC_LOAD_*` dylib dependencies (chained fixups / dyld trie exports are not parsed in this stage).
- Generic CommonCrypto/SecKey APIs do not reveal runtime algorithm parameters and remain `QuantumRisk.UNKNOWN`.
