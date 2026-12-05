# Providers

PQC-Forge depends on cryptographic libraries rather than implementing
primitives. Providers isolate all algorithm- and library-specific code behind
a single interface.

## Interface

```python
class Provider(ABC):
    name: str
    def probe(self) -> ProviderInfo: ...
    def capabilities(self) -> list[Capability]: ...
    def keygen(self, algorithm, parameter_set) -> KeyPair: ...
    def encapsulate(self, algorithm, parameter_set, public_key) -> tuple[bytes, bytes]: ...
    def decapsulate(self, algorithm, parameter_set, private_key, ciphertext) -> bytes: ...
    def sign(self, algorithm, parameter_set, private_key, message, *, context=None) -> bytes: ...
    def verify(self, algorithm, parameter_set, public_key, message, signature, *, context=None) -> bool: ...
    def keygen_from_seed(self, algorithm, parameter_set, seed) -> KeyPair: ...
    def validate_public_key(self, algorithm, parameter_set, public_key) -> tuple[bool, str]: ...
    def supports_context(self, algorithm, parameter_set) -> bool: ...
    def close(self) -> None: ...
```

`encapsulate` returns `(shared_secret, ciphertext)`. Private keys returned by
`keygen` are seed-like representations used for deterministic derivation; they
are redacted from `repr` and never written to reports.

## Capability probing

`probe()` performs real work:

- For KEMs: generate a key pair, encapsulate, derive from the same seed, and
  decapsulate. Shared secrets must match and sizes must be plausible.
- For signatures: generate a key pair, sign a probe message, and verify it, plus
  a negative verification where practical.
- Capabilities are cached per provider instance.

If a backend does not expose an algorithm, the provider reports an empty or
partial capability list. It never claims support based on a version number.

## `cryptography` provider

Backed by the `cryptography` package and its OpenSSL backend.

Verified in the reference environment:

| Family | Parameter sets | Notes |
| --- | --- | --- |
| ML-KEM | 768, 1024 | Private key is the 64-byte FIPS 203 seed (`d || z`). |
| ML-DSA | 44, 65, 87 | 32-byte seed; context strings supported. |
| ML-KEM-512 | — | Exposed only if the backend provides it. |
| SLH-DSA | — | Exposed only if the backend provides it. |

`cryptography` 51.0.0 with OpenSSL 4.1.1 was used to verify the supported sets.
Different builds may expose different capabilities; run `pqc-forge providers
probe cryptography` to see yours.

The provider imports seed-form private keys. ACVP decapsulation vectors provide
a full `dk`, which this backend does not accept; those cases are reported as
unsupported rather than guessed.

## OpenSSL CLI provider

Optional. Requires an `openssl` executable with PQC support (3.5+ builds that
advertise ML-KEM/ML-DSA). The provider discovers the binary from configuration
or `PATH` and performs a real command-line round trip before advertising
support. If the binary is missing or lacks the algorithm, the provider is
reported unavailable with the observed error.

OpenSSL emits SubjectPublicKeyInfo and PKCS#8 containers. The provider parses
them into raw public keys and seeds whenever the local `cryptography` backend
can rebuild the private key, so cross-provider cells can compare like with
like. ML-KEM-512, which the reference `cryptography` build does not expose,
keeps an OpenSSL PEM private key so self round-trips still work; its encoding is
reported as `mixed`. The CLI also cannot sign or verify empty messages with
`-rawin`, and it does not support ML-DSA context strings; both cases are
reported as unsupported.

## liboqs provider

Optional (`liboqs-python`). Projects liboqs mechanisms into the same interface
and marks results as a **research provider**, not a validated module. liboqs
does not support ML-DSA context strings through this binding; requests for
context return `unsupported`.

## Registry and discovery

Built-in providers: `cryptography`, `openssl`, `liboqs`. Configure with:

```toml
[providers]
enabled = ["cryptography", "openssl", "liboqs"]
openssl_path = "/usr/local/bin/openssl"
probe_timeout_seconds = 10.0
load_entry_points = true
```

Third-party providers can register an entry point in the
`pqc_forge.providers` group that loads a `Provider` subclass/instance.

## Failure behavior

| Situation | Behavior |
| --- | --- |
| Dependency not installed | Provider unavailable; error recorded. |
| Binary missing | Provider unavailable. |
| Probe round trip fails | Capability omitted; failure may be recorded. |
| Parameter set unsupported | `UnsupportedCapability` / report `unsupported`. |
| Operation unsupported | `UnsupportedCapability`; report `unsupported`. |

## Choosing a provider

- Use `cryptography` for routine local assurance.
- Use OpenSSL CLI to confirm behavior of a specific system binary that will be
  deployed.
- Use liboqs for research comparisons. Do not present liboqs results as
  validation.

Interoperability between two providers is evidence of agreement, not proof of
correctness. Self-interoperability is explicitly labelled as non-independent.

`cryptography` and the OpenSSL CLI provider share OpenSSL libcrypto. The OpenSSL
CLI provider also uses `cryptography` to expand raw FIPS 203/204 private seeds
because OpenSSL requires the expanded key, not a seed-only PKCS#8 container.
Interoperability cells for that pair are labelled `shared-backend`; they are not
independent implementation validation. A `liboqs` pair with an OpenSSL-backed
provider is labelled `independent`, with the caveat that shared utility or hash
dependencies may still exist.

Adversarial malformed-input operations run in a separate worker process by
default (`adversarial.process_isolation = true`). Untrusted known-answer vector
operations use the same mechanism (`lab.process_isolation = true`). Providers
that cannot be reconstructed by name fall back to a thread and record that
limitation.
