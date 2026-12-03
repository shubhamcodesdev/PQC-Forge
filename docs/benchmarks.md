# Benchmarks

PQC-Forge measures operation latency and, optionally, peak process memory for
the providers installed on the local machine. It does not publish universal
performance numbers: results depend on CPU, OS, build flags, provider version,
and load.

## Running

```bash
pqc-forge benchmark run -a ml-kem -p ML-KEM-768
pqc-forge benchmark run -a ml-kem -p ML-KEM-1024 --format json --output kem.json
pqc-forge benchmark run -a ml-dsa -p ML-DSA-65 --format csv --output dsa.csv
```

Options: `--algorithm/-a`, `--parameter-set/-p` (repeatable), `--provider`,
`--format`, `--output`, `--no-save`.

## Methodology

For each parameter set:

1. Generate one key pair (and a ciphertext or signature as needed).
2. Run `warmup_iterations` unmeasured calls.
3. Run up to `trials` measured calls.
4. Stop early if the configured time budget is exhausted; report truncation.
5. Compute statistics and optionally measure peak memory.

Configuration defaults:

```toml
[benchmark]
warmup_iterations = 10
trials = 50
timeout_seconds = 60.0
measure_memory = true
outlier_method = "iqr"
iqr_multiplier = 1.5
```

## Statistics

Each operation reports:

- `count` — measured samples after outlier handling;
- `min`, `max`, `mean`, `median`;
- `stdev`;
- `p90`, `p95`, `p99`;
- `outliers_excluded`;
- `unit` (milliseconds).

With `outlier_method = "iqr"`, samples outside
`[Q1 - k*IQR, Q3 + k*IQR]` are excluded, where `k = iqr_multiplier`. At least
one sample is always retained.

## Operations measured

| Family | Operations |
| --- | --- |
| ML-KEM | `keygen`, `encapsulate`, `decapsulate` |
| ML-DSA | `keygen`, `sign`, `verify` |
| SLH-DSA (if available) | `keygen`, `sign`, `verify` |

Sizes reported include public key, private seed, ciphertext, shared secret, and
signature lengths. No key bytes are included.

## Environment metadata

Reports include OS, release, processor, Python version, provider name/version,
provider build information, and benchmark configuration. Include this metadata
when comparing runs.

## Interpreting results

- Use medians and p95/p99 for planning; means are sensitive to outliers.
- Compare runs on the same machine and provider build.
- Do not compare results across different CPU generations, virtualization
  settings, or compiler flags as if they were equivalent.
- Benchmark latency is not a security property. A fast implementation can still
  be wrong, and a slow one can still be secure.
- Memory measurement is best-effort and process-wide; it is not a precise
  allocator profile.
- Benchmarks run in-process and may be affected by Python GC, background load,
  and CPU frequency scaling.

## Avoiding misleading claims

Do not use PQC-Forge benchmarks to claim that one algorithm is "secure" or
"unsafe". They measure operation time on one machine. Report the environment,
sample count, provider, and dispersion alongside any number you publish.

## Reproducing a comparison

```bash
# Same machine, same provider, multiple runs
for i in 1 2 3; do
  pqc-forge benchmark run -a ml-kem -p ML-KEM-768 --format json \
    --output "kem-$i.json" --no-save
done
```

Compare medians and p95 values, and keep the raw JSON. If results disagree
substantially, investigate CPU load and thermal state before drawing
conclusions.
