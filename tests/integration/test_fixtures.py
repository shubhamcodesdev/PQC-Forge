"""Fixture-driven checks for report validation and ACVP import."""

from __future__ import annotations

import json
from pathlib import Path

from pqc_forge.lab import import_acvp_vectors, write_vector_file
from pqc_forge.migration import load_policy
from pqc_forge.models import VectorProvenance
from pqc_forge.reporting import validate_report

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"


def test_minimal_inventory_fixture_is_schema_valid() -> None:
    payload = json.loads(
        (FIXTURES / "reports" / "minimal-inventory.json").read_text(encoding="utf-8")
    )
    report = validate_report(payload, "inventory")
    assert report.summary.findings_total == 1
    assert report.findings[0].algorithm == "RSA"


def test_synthetic_acvp_fixture_round_trips_through_importer(tmp_path: Path) -> None:
    provenance = VectorProvenance(
        name="synthetic-format-fixture",
        source="tests/fixtures/acvp (synthetic, not authoritative)",
        notes="Format-only fixture; never use for cryptographic validation.",
    )
    imported = import_acvp_vectors(
        FIXTURES / "acvp" / "synthetic-prompt.json",
        FIXTURES / "acvp" / "synthetic-expected.json",
        name="synthetic-format-fixture",
        provenance=provenance,
    )
    assert imported.cases_imported == 1
    assert imported.vector.cases[0].operation == "keygen"
    assert imported.vector.cases[0].parameter_set == "ML-KEM-768"

    destination = tmp_path / "imported.json"
    write_vector_file(imported.vector, destination)
    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert payload["provenance"]["source"].startswith("tests/fixtures")
    assert "sha256" in payload["provenance"]["notes"]


def test_example_policy_loads() -> None:
    policy = load_policy(FIXTURES / "policies" / "example-policy.toml")
    assert policy.forbidden_algorithms == ["ecdsa", "rsa"]
    assert policy.required_algorithms == ["ml-dsa", "ml-kem"]
    assert policy.require_pqc_for_public_key is True
