"""Property-based tests for invariants that must hold for arbitrary input.

Hypothesis is a development dependency. These tests skip cleanly when it is
not installed so that a minimal runtime environment can still run the suite.
"""

from __future__ import annotations

import pytest

hypothesis = pytest.importorskip("hypothesis")
st = pytest.importorskip("hypothesis.strategies")

from hypothesis import given, settings  # noqa: E402

from pqc_forge.benchmark import compute_stats  # noqa: E402
from pqc_forge.errors import ValidationError  # noqa: E402
from pqc_forge.providers.base import (  # noqa: E402
    canonical_algorithm,
    canonical_parameter_set,
)
from pqc_forge.tls import validate_target  # noqa: E402
from pqc_forge.util.redact import (  # noqa: E402
    REDACTED,
    contains_private_key_marker,
    redact_text,
)

_ALGORITHM_NAMES = ["ml-kem", "mlkem", "kyber", "ml-dsa", "dilithium", "slh-dsa", "sphincs"]


@settings(max_examples=100, deadline=None)
@given(st.text(max_size=500))
def test_redaction_always_removes_private_key_markers(body: str) -> None:
    text = f"prefix\n-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\nsuffix"
    redacted = redact_text(text)
    assert not contains_private_key_marker(redacted)
    assert REDACTED in redacted


@settings(max_examples=100, deadline=None)
@given(st.text(max_size=200))
def test_redaction_is_idempotent(text: str) -> None:
    once = redact_text(text)
    assert redact_text(once) == once


@settings(max_examples=100, deadline=None)
@given(
    st.sampled_from(_ALGORITHM_NAMES),
    st.sampled_from(["", "-", "_", " ", ".", "/"]),
    st.booleans(),
)
def test_algorithm_normalization_is_stable(base: str, separator: str, upper: bool) -> None:
    candidate = base.replace("-", separator)
    if upper:
        candidate = candidate.upper()
    canonical = canonical_algorithm(candidate)
    assert canonical in {"ML-KEM", "ML-DSA", "SLH-DSA"}
    # A canonical name is itself accepted and stable.
    assert canonical_algorithm(canonical) == canonical


@settings(max_examples=100, deadline=None)
@given(st.sampled_from(["ML-KEM-768", "ML-KEM-1024", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]))
def test_parameter_set_normalization_is_stable(name: str) -> None:
    assert canonical_parameter_set(name) == name
    assert canonical_parameter_set(name.lower().replace("-", "_")) == name


@settings(max_examples=100, deadline=None)
@given(st.text(max_size=120))
def test_target_validation_never_crashes(target: str) -> None:
    try:
        normalized = validate_target(target)
    except ValidationError:
        return
    assert normalized == normalized.strip()
    assert "://" not in normalized
    assert "/" not in normalized


@settings(max_examples=100, deadline=None)
@given(st.lists(st.floats(min_value=0.0, max_value=1e9), min_size=1, max_size=50))
def test_benchmark_stats_invariants(samples: list[float]) -> None:
    stats = compute_stats([value * 1_000_000 for value in samples], outlier_method="none")
    assert stats.count == len(samples)
    assert stats.min <= stats.median <= stats.max
    assert stats.min - 1e-6 <= stats.mean <= stats.max + 1e-6
    assert stats.unit == "ms"
