# Benchmarks

This directory contains reproducible benchmark helpers. It does not contain
recorded performance claims: timings are specific to the machine, provider
build, and load.

## Quick run

```bash
python benchmarks/run_benchmarks.py --output benchmarks/results
```

The script runs the CLI for each available parameter set, writes one JSON file
per algorithm, and prints a compact median summary. It uses `--no-save` so it
does not pollute your local result store.

Useful options:

```bash
python benchmarks/run_benchmarks.py --algorithm ml-kem --trials 20
python benchmarks/run_benchmarks.py --algorithm ml-dsa --provider cryptography
```

## Manual runs

```bash
pqc-forge benchmark run -a ml-kem -p ML-KEM-768 --format json --output kem.json
pqc-forge benchmark run -a ml-dsa -p ML-DSA-65 --format csv --output dsa.csv
```

## Configuration

`pqc-forge-benchmark.toml` is a minimal config with a short, CI-friendly
benchmark workload. Use it explicitly:

```bash
pqc-forge --config benchmarks/pqc-forge-benchmark.toml benchmark run -a ml-kem
```

## Reporting results

When publishing numbers, include:

- provider name/version and build info (present in the JSON report);
- CPU/OS/Python metadata (present in the report);
- warmup/trial counts and outlier method;
- median and p95, not just the mean;
- the raw JSON file or a hash of it.

See [docs/benchmarks.md](../docs/benchmarks.md) for methodology and caveats.
