"""Fetch and curate official NIST ACVP vectors into PQC-Forge fixtures.

This developer tool downloads a pinned commit of the public NIST ACVP-Server
repository, verifies that the files parse, imports a deterministic subset, and
records source URLs plus SHA-256 digests. It does not modify cryptographic
values. Run it only when intentionally refreshing the bundled vectors.

Usage:
    python tools/fetch_acvp_vectors.py
"""

from __future__ import annotations

import argparse
import tempfile
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from pqc_forge.lab.acvp import import_acvp_vectors
from pqc_forge.lab.vectors import write_vector_file
from pqc_forge.models import VectorProvenance

ACVP_COMMIT = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
RAW_BASE = (
    f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{ACVP_COMMIT}/gen-val/json-files"
)
SOURCE_URL = f"https://github.com/usnistgov/ACVP-Server/tree/{ACVP_COMMIT}/gen-val/json-files"

# (directory, prompt filename, expected filename, output name, algorithm, max cases per group)
DATASETS = [
    (
        "ML-KEM-keyGen-FIPS203",
        "prompt.json",
        "expectedResults.json",
        "ml-kem-keygen.json",
        "ML-KEM",
        3,
    ),
    (
        "ML-KEM-encapDecap-FIPS203",
        "prompt.json",
        "expectedResults.json",
        "ml-kem-decap.json",
        "ML-KEM",
        3,
    ),
    (
        "ML-DSA-keyGen-FIPS204",
        "prompt.json",
        "expectedResults.json",
        "ml-dsa-keygen.json",
        "ML-DSA",
        3,
    ),
    (
        "ML-DSA-sigVer-FIPS204",
        "prompt.json",
        "expectedResults.json",
        "ml-dsa-sigver.json",
        "ML-DSA",
        2,
    ),
    (
        "SLH-DSA-keyGen-FIPS205",
        "prompt.json",
        "expectedResults.json",
        "slh-dsa-keygen.json",
        "SLH-DSA",
        1,
    ),
    (
        "SLH-DSA-sigVer-FIPS205",
        "prompt.json",
        "expectedResults.json",
        "slh-dsa-sigver.json",
        "SLH-DSA",
        1,
    ),
]


def _download(url: str, destination: Path) -> None:
    request = urllib.request.Request(url, headers={"User-Agent": "pqc-forge-vector-fetch/1.0"})
    with urllib.request.urlopen(request, timeout=120) as response:
        destination.write_bytes(response.read())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("src/pqc_forge/data/vectors"),
        help="destination directory for normalized vectors",
    )
    parser.add_argument("--commit", default=ACVP_COMMIT, help="ACVP-Server commit to fetch")
    args = parser.parse_args()

    retrieved_at = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="pqc-forge-acvp-") as temporary:
        temp = Path(temporary)
        for directory, prompt_name, expected_name, output_name, algorithm, max_cases in DATASETS:
            prompt_path = temp / f"{directory}-{prompt_name}"
            expected_path = temp / f"{directory}-{expected_name}"
            _download(f"{RAW_BASE}/{directory}/{prompt_name}", prompt_path)
            _download(f"{RAW_BASE}/{directory}/{expected_name}", expected_path)
            provenance = VectorProvenance(
                name=directory,
                source="NIST ACVP-Server",
                url=f"{SOURCE_URL}/{directory}",
                revision=args.commit,
                retrieved_at=retrieved_at,
                license="NIST public repository; see source repository for terms",
                notes=(
                    "Deterministic subset selected from the first tests of each supported ACVP "
                    "test group. Values are copied byte-for-byte from the official files."
                ),
            )
            report = import_acvp_vectors(
                prompt_path,
                expected_path,
                name=f"{algorithm} {directory} (curated subset)",
                provenance=provenance,
                max_cases_per_group=max_cases,
            )
            destination = args.output / output_name
            write_vector_file(report.vector, destination)
            print(
                f"{destination}: {report.cases_imported} cases, "
                f"{report.groups_imported} groups, {len(report.groups_skipped)} skipped"
            )
            for reason in report.groups_skipped:
                print(f"  skipped: {reason}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
