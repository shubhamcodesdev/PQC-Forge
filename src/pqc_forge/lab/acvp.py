"""Import official NIST ACVP prompt/expected-result pairs.

The importer preserves cryptographic values byte-for-byte and records the
SHA-256 of both source files. It does not invent, synthesize, or modify test
vectors. Unsupported ACVP modes (for example key checks or pre-hash signature
interfaces) are skipped and reported.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..errors import ValidationError
from ..models import VectorProvenance
from ..providers.base import canonical_algorithm, canonical_parameter_set
from .vectors import KatCase, KatVectorFile


@dataclass(slots=True)
class ImportReport:
    """Summary of an ACVP import operation."""

    vector: KatVectorFile
    groups_imported: int = 0
    groups_skipped: list[str] = field(default_factory=list)
    cases_imported: int = 0


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1_048_576), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(f"cannot read ACVP file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValidationError(f"ACVP file is not a JSON object: {path}")
    return data


def _expected_by_tc(expected: dict[str, Any]) -> dict[tuple[int, int], dict[str, Any]]:
    mapping: dict[tuple[int, int], dict[str, Any]] = {}
    for group in expected.get("testGroups", []):
        tg_id = int(group["tgId"])
        for test in group.get("tests", []):
            mapping[(tg_id, int(test["tcId"]))] = test
    return mapping


def _operation_for(group: dict[str, Any], mode: str) -> str | None:
    normalized_mode = mode.lower()
    if normalized_mode == "keygen":
        return "keygen"
    if normalized_mode in {"encapdecap"}:
        function = str(group.get("function", "")).lower()
        if function == "encapsulation":
            return "encapsulate"
        if function == "decapsulation":
            return "decapsulate"
        return None
    if normalized_mode == "siggen":
        return "sign"
    if normalized_mode == "sigver":
        return "verify"
    return None


def import_acvp_vectors(
    prompt_path: Path,
    expected_path: Path,
    *,
    name: str,
    provenance: VectorProvenance,
    parameter_sets: set[str] | None = None,
    max_cases_per_group: int | None = None,
    include_pre_hash: bool = False,
) -> ImportReport:
    """Convert an ACVP prompt/expected pair into a normalized vector file.

    Parameters
    ----------
    prompt_path, expected_path:
        Official ACVP JSON files. Their SHA-256 digests are recorded.
    name:
        Human-readable name for the normalized vector set.
    provenance:
        Source metadata. ``source`` must be non-empty.
    parameter_sets:
        Optional allow-list of normalized parameter sets.
    max_cases_per_group:
        Deterministically retain only the first N cases per test group.
    include_pre_hash:
        When false, skip ACVP pre-hash signature groups that require ``verify_mu``.
    """
    prompt = _load_json(prompt_path)
    expected = _load_json(expected_path)
    algorithm = canonical_algorithm(str(prompt.get("algorithm", "")))
    mode = str(prompt.get("mode", ""))
    expected_map = _expected_by_tc(expected)
    normalized_parameter_sets = (
        {canonical_parameter_set(value) for value in parameter_sets} if parameter_sets else None
    )

    cases: list[KatCase] = []
    groups_imported = 0
    skipped: list[str] = []
    for group in prompt.get("testGroups", []):
        tg_id = int(group["tgId"])
        parameter_set = group.get("parameterSet")
        if not parameter_set:
            skipped.append(f"group {tg_id}: no parameterSet")
            continue
        parameter_set = canonical_parameter_set(str(parameter_set))
        if normalized_parameter_sets is not None and parameter_set not in normalized_parameter_sets:
            skipped.append(f"group {tg_id}: parameter set {parameter_set} not selected")
            continue
        operation = _operation_for(group, mode)
        if operation is None:
            skipped.append(
                f"group {tg_id}: unsupported mode/function {mode}/{group.get('function')}"
            )
            continue
        if operation in {"sign", "verify"}:
            pre_hash = group.get("preHash")
            signature_interface = group.get("signatureInterface")
            if signature_interface and str(signature_interface).lower() == "internal":
                skipped.append(f"group {tg_id}: internal signature interface requires mu API")
                continue
            if pre_hash and str(pre_hash).lower() != "pure" and not include_pre_hash:
                skipped.append(f"group {tg_id}: pre-hash interface requires mu API")
                continue
        group_cases = 0
        for test in group.get("tests", []):
            tc_id = int(test["tcId"])
            expected_test = expected_map.get((tg_id, tc_id), {})
            try:
                case = _build_case(
                    algorithm=algorithm,
                    operation=operation,
                    parameter_set=parameter_set,
                    tg_id=tg_id,
                    test=test,
                    expected=expected_test,
                    group=group,
                )
            except (KeyError, ValueError, TypeError) as exc:
                skipped.append(f"group {tg_id} tc {tc_id}: {exc}")
                continue
            cases.append(case)
            group_cases += 1
            if max_cases_per_group is not None and group_cases >= max_cases_per_group:
                break
        if group_cases:
            groups_imported += 1

    if not cases:
        raise ValidationError("no supported ACVP test cases were imported")

    prompt_hash = _sha256(prompt_path)
    expected_hash = _sha256(expected_path)
    notes = (
        f"{provenance.notes or ''}\n"
        f"Imported from {prompt_path.name} (sha256 {prompt_hash}) and "
        f"{expected_path.name} (sha256 {expected_hash})."
    ).strip()
    updated_provenance = provenance.model_copy(update={"notes": notes})
    vector = KatVectorFile(
        name=name,
        algorithm=algorithm,
        provenance=updated_provenance,
        cases=cases,
    )
    return ImportReport(
        vector=vector,
        groups_imported=groups_imported,
        groups_skipped=skipped,
        cases_imported=len(cases),
    )


def _build_case(
    *,
    algorithm: str,
    operation: str,
    parameter_set: str,
    tg_id: int,
    test: dict[str, Any],
    expected: dict[str, Any],
    group: dict[str, Any],
) -> KatCase:
    case_id = f"{algorithm}-{parameter_set}-{operation}-{tg_id}-{test['tcId']}"
    if operation == "keygen":
        if algorithm == "ML-KEM":
            seed = str(test["d"]) + str(test["z"])
            public_key = str(expected["ek"])
        elif algorithm == "SLH-DSA":
            seed = str(test["skSeed"]) + str(test["skPrf"]) + str(test["pkSeed"])
            public_key = str(expected["pk"])
        elif algorithm == "ML-DSA":
            seed = str(test["seed"])
            public_key = str(expected["pk"])
        else:  # pragma: no cover - guarded by canonical algorithm
            raise ValueError(f"unsupported keygen algorithm {algorithm}")
        return KatCase(
            id=case_id,
            parameter_set=parameter_set,
            operation="keygen",
            seed=seed,
            public_key=public_key,
        )
    if operation == "encapsulate":
        return KatCase(
            id=case_id,
            parameter_set=parameter_set,
            operation="encapsulate",
            public_key=str(test["ek"]),
            ciphertext=str(expected["c"]),
            shared_secret=str(expected["k"]),
            notes="deterministic encapsulation requires explicit randomness; runner may skip",
        )
    if operation == "decapsulate":
        return KatCase(
            id=case_id,
            parameter_set=parameter_set,
            operation="decapsulate",
            private_key=str(test["dk"]),
            ciphertext=str(test["c"]),
            shared_secret=str(expected["k"]),
        )
    if operation == "sign":
        return KatCase(
            id=case_id,
            parameter_set=parameter_set,
            operation="sign",
            private_key=str(test["sk"]),
            message=str(test["message"]),
            context=str(test.get("context", "")) if "context" in test else None,
            signature=str(expected["signature"]),
            pre_hash=str(group.get("preHash", "pure")),
            notes="deterministic signing requires explicit randomness; runner may skip",
        )
    if operation == "verify":
        return KatCase(
            id=case_id,
            parameter_set=parameter_set,
            operation="verify",
            public_key=str(test["pk"]),
            message=str(test["message"]),
            context=str(test.get("context", "")) if "context" in test else None,
            signature=str(test["signature"]),
            expected_valid=bool(expected["testPassed"]),
            pre_hash=str(group.get("preHash", "pure")),
        )
    raise ValueError(f"unsupported operation {operation}")


def list_acvp_groups(prompt_path: Path) -> list[dict[str, Any]]:
    """Return a compact description of ACVP test groups for inspection."""
    prompt = _load_json(prompt_path)
    return [
        {
            "tgId": group.get("tgId"),
            "parameterSet": group.get("parameterSet"),
            "testType": group.get("testType"),
            "function": group.get("function"),
            "signatureInterface": group.get("signatureInterface"),
            "preHash": group.get("preHash"),
            "tests": len(group.get("tests", [])),
        }
        for group in prompt.get("testGroups", [])
    ]
