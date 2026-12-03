"""Run a small, reproducible benchmark matrix through the PQC-Forge CLI.

This script intentionally uses only the standard library. It writes raw JSON
reports and prints medians; it does not claim universal performance numbers.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

DEFAULT_SETS = {
    "ml-kem": ["ML-KEM-768", "ML-KEM-1024"],
    "ml-dsa": ["ML-DSA-44", "ML-DSA-65"],
}


def _run(command: list[str], output: Path) -> int:
    output.parent.mkdir(parents=True, exist_ok=True)
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        print(completed.stdout, file=sys.stderr)
        print(completed.stderr, file=sys.stderr)
        return completed.returncode
    if not output.exists():
        print(f"expected report was not written: {output}", file=sys.stderr)
        return 1
    return 0


def _summarize(path: Path) -> None:
    payload = json.loads(path.read_text(encoding="utf-8"))
    print(f"\n{path.name}")
    results = payload.get("results", [])
    provider = results[0].get("provider") if results else None
    print(f"  provider: {provider}")
    for result in results:
        stats = result.get("stats", {})
        print(
            f"  {result['parameter_set']:<14} {result['operation']:<12} "
            f"median={stats.get('median')} ms  p95={stats.get('p95')} ms  "
            f"n={stats.get('count')}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--algorithm", action="append", choices=sorted(DEFAULT_SETS))
    parser.add_argument("--provider", default=None)
    parser.add_argument("--output", type=Path, default=Path("benchmarks/results"))
    parser.add_argument("--trials", type=int, default=None)
    parser.add_argument("--config", type=Path, default=None)
    args = parser.parse_args()

    algorithms = args.algorithm or list(DEFAULT_SETS)
    config_path = args.config
    if args.trials is not None:
        config_path = args.output / f"trials-{args.trials}.toml"
        config_path.parent.mkdir(parents=True, exist_ok=True)
        config_path.write_text(
            f"schema_version = 1\n[benchmark]\ntrials = {args.trials}\nmeasure_memory = false\n",
            encoding="utf-8",
        )
    failures = 0
    for algorithm in algorithms:
        for parameter_set in DEFAULT_SETS[algorithm]:
            output = args.output / f"{algorithm}-{parameter_set}.json"
            command = [
                sys.executable,
                "-m",
                "pqc_forge.cli",
                "benchmark",
                "run",
                "--algorithm",
                algorithm,
                "--parameter-set",
                parameter_set,
                "--format",
                "json",
                "--output",
                str(output),
                "--no-save",
            ]
            if args.provider:
                command.extend(["--provider", args.provider])
            if config_path:
                command[3:3] = ["--config", str(config_path)]
            print(f"running {algorithm} {parameter_set} -> {output}")
            code = _run(command, output)
            if code != 0:
                failures += 1
                continue
            _summarize(output)

    if failures:
        print(f"\n{failures} benchmark run(s) failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
