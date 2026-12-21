"""Heuristic cryptographic inventory scanner.

The scanner is intentionally transparent: every finding carries the rule that
produced it, a confidence value, a redacted evidence excerpt, and a context
classification. It does not perform data-flow analysis, resolve dynamic
dispatch, or prove that a detected primitive is reachable or exploitable.
"""

from __future__ import annotations

import fnmatch
import hashlib
from dataclasses import dataclass
from pathlib import Path

from ..config import ForgeConfig
from ..errors import ValidationError
from ..logging import get_logger
from ..models import (
    FindingContext,
    ScanFinding,
    ScanReport,
    ScanSummary,
    SkippedFile,
)
from ..util.paths import (
    SkippedFile as PathSkippedFile,
)
from ..util.paths import (
    iter_scan_files,
    read_text_limited,
    resolve_existing,
)
from ..util.platform import platform_info, tool_metadata, utc_now_iso
from ..util.redact import redact_evidence
from .ast_python import analyze_python_source
from .elf import analyze_elf_file_if_elf
from .macho import analyze_macho_file_if_macho
from .pe import analyze_pe_file_if_pe
from .rules import COMPILED_RULES, CompiledRule

log = get_logger("inventory.scanner")

_LANGUAGE_BY_EXTENSION: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
    ".cs": "csharp",
    ".rb": "ruby",
    ".php": "php",
    ".sh": "shell",
    ".bash": "shell",
    ".ps1": "shell",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".toml": "toml",
    ".json": "json",
    ".xml": "xml",
    ".gradle": "gradle",
    ".tf": "hcl",
    ".tfvars": "hcl",
    ".hcl": "hcl",
    ".ini": "config",
    ".conf": "config",
    ".config": "config",
    ".properties": "config",
    ".env": "config",
    ".md": "text",
    ".rst": "text",
    ".txt": "text",
}

_DEPENDENCY_FILES = {
    "requirements.txt",
    "requirements-dev.txt",
    "requirements-prod.txt",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "pipfile",
    "poetry.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "go.mod",
    "go.sum",
    "cargo.toml",
    "cargo.lock",
    "gemfile",
    "gemfile.lock",
    "composer.json",
    "composer.lock",
    "mix.exs",
    "pubspec.yaml",
    "vcpkg.json",
    "conanfile.txt",
    "packages.config",
}

_CI_FILES = {
    "jenkinsfile",
    ".gitlab-ci.yml",
    ".travis.yml",
    "azure-pipelines.yml",
    "bitbucket-pipelines.yml",
    ".drone.yml",
    "appveyor.yml",
}

_INFRA_DIRS = {"terraform", "k8s", "kubernetes", "helm", "ansible", "cloudformation", "deploy"}


def detect_language(path: Path) -> str:
    """Classify a file by language or configuration format."""
    name = path.name.lower()
    if name.startswith("dockerfile") or name in {
        "containerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
    }:
        return "docker"
    if name in _CI_FILES:
        return "ci"
    if name in _DEPENDENCY_FILES:
        return "dependency"
    return _LANGUAGE_BY_EXTENSION.get(path.suffix.lower(), "unknown")


def classify_context(path: Path) -> FindingContext:
    """Classify where a file sits in the project."""
    parts = {part.lower() for part in path.parts}
    name = path.name.lower()
    posix = path.as_posix().lower()
    if ".github/workflows" in posix or ".circleci" in parts or name in _CI_FILES:
        return FindingContext.CI
    if name.startswith(("dockerfile", "containerfile")) or "docker-compose" in name:
        return FindingContext.CONTAINER
    if name in _DEPENDENCY_FILES or (name.startswith("requirements") and name.endswith(".txt")):
        return FindingContext.DEPENDENCY_MANIFEST
    if path.suffix.lower() in {".tf", ".tfvars", ".hcl"} or parts & _INFRA_DIRS:
        return FindingContext.INFRASTRUCTURE
    if path.suffix.lower() in {
        ".yml",
        ".yaml",
        ".toml",
        ".ini",
        ".conf",
        ".config",
        ".properties",
        ".env",
    }:
        return FindingContext.CONFIGURATION
    return FindingContext.SOURCE


def _is_dependency_file(name: str) -> bool:
    return name.lower() in _DEPENDENCY_FILES or (
        name.lower().startswith("requirements") and name.lower().endswith(".txt")
    )


@dataclass(frozen=True, slots=True)
class IgnoreRules:
    """Project-local exclusion patterns."""

    patterns: tuple[str, ...] = ()

    def matches(self, relative: str) -> bool:
        return any(
            fnmatch.fnmatch(relative, pattern) or fnmatch.fnmatch(Path(relative).name, pattern)
            for pattern in self.patterns
        )


def load_ignore_rules(root: Path) -> IgnoreRules:
    """Load ``.pqcforgeignore`` / ``.pqc-forge-ignore`` patterns."""
    patterns: list[str] = []
    for filename in (".pqcforgeignore", ".pqc-forge-ignore"):
        candidate = root / filename
        if not candidate.is_file():
            continue
        try:
            for raw_line in candidate.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                patterns.append(line.replace("\\", "/"))
        except OSError as exc:
            log.warning("cannot read ignore file %s: %s", candidate, exc)
    return IgnoreRules(tuple(patterns))


def _inline_suppressed(lines: list[str], index: int) -> bool:
    """Return true when the current or previous line contains a suppression marker."""
    marker = "pqc-forge: ignore"
    marker_alt = "pqcforge: ignore"
    candidates = [lines[index]]
    if index > 0:
        candidates.append(lines[index - 1])
    return any(marker in line.lower() or marker_alt in line.lower() for line in candidates)


def _finding_id(relative: str, line: int, rule_id: str) -> str:
    digest = hashlib.sha256(f"{relative}:{line}:{rule_id}".encode()).hexdigest()[:16]
    return f"PF-{digest}"


def _rules_for(
    language: str,
    context: FindingContext,
    rules: list[CompiledRule] | None = None,
) -> list[CompiledRule]:
    selected: list[CompiledRule] = []
    for compiled in rules or COMPILED_RULES:
        rule = compiled.rule
        if (
            rule.languages is not None
            and language not in rule.languages
            and context is not FindingContext.DEPENDENCY_MANIFEST
        ):
            # Dependency manifests are classified as language "dependency"; allow
            # language-specific dependency rules by re-checking the context.
            continue
        if rule.contexts is not None and context not in rule.contexts:
            continue
        selected.append(compiled)
    return selected


def scan_project(
    target: str | Path,
    config: ForgeConfig | None = None,
    *,
    rules: list[CompiledRule] | None = None,
) -> ScanReport:
    """Scan a project directory and return an evidence-backed inventory."""
    from ..config import load_config

    active_config = config or load_config()
    scan_config = active_config.scan
    root = resolve_existing(target)
    if not root.is_dir():
        raise ValidationError(f"scan target is not a directory: {target}")

    ignore = load_ignore_rules(root)
    findings: list[ScanFinding] = []
    skipped: list[SkippedFile] = []
    errors: list[str] = []
    files_scanned = 0
    truncated = False
    extra_limitations: list[str] = []
    active_rules = rules or COMPILED_RULES
    seen: set[tuple[str, int, str, str]] = set()

    for item in iter_scan_files(root, scan_config):
        if isinstance(item, PathSkippedFile):
            skipped.append(SkippedFile(path=item.path, reason=item.reason))
            continue
        path = item
        relative = path.relative_to(root).as_posix()
        if ignore.matches(relative):
            skipped.append(SkippedFile(path=relative, reason="matched project ignore rules"))
            continue
        if scan_config.elf_binary:
            elf_result = analyze_elf_file_if_elf(
                path,
                relative_path=relative,
                max_bytes=scan_config.max_file_size_bytes,
            )
            if elf_result is not None:
                files_scanned += 1
                elf_context = classify_context(path)
                stripped_note: str | None = None
                for elf_diag in elf_result.diagnostics:
                    if elf_diag.kind in {"stripped-binary", "missing-section-headers"}:
                        if elf_diag.kind == "stripped-binary":
                            stripped_note = elf_diag.message
                        if elf_diag.message not in extra_limitations:
                            extra_limitations.append(elf_diag.message)
                    else:
                        errors.append(elf_diag.message)
                seen_elf: set[tuple[str, str, str]] = set()
                for elf_det in elf_result.detections:
                    if elf_det.confidence < scan_config.min_confidence:
                        continue
                    elf_key = (elf_det.rule_id, elf_det.symbol_name, elf_det.section)
                    if elf_key in seen_elf:
                        continue
                    seen_elf.add(elf_key)
                    if len(findings) >= scan_config.max_findings:
                        truncated = True
                        break
                    elf_meta: dict[str, object] = {
                        "detection_method": "elf",
                        "evidence_kind": elf_det.evidence_kind,
                        "symbol_name": elf_det.symbol_name,
                        "section": elf_det.section,
                        "elf_class": elf_det.header.elf_class,
                        "endianness": elf_det.header.endianness,
                        "elf_type": elf_det.header.elf_type,
                        "machine": elf_det.header.machine,
                        "stripped": elf_det.header.stripped,
                    }
                    if elf_det.file_offset is not None:
                        elf_meta["file_offset"] = elf_det.file_offset
                    if elf_det.library is not None:
                        elf_meta["library"] = elf_det.library
                    if elf_det.primitive is not None:
                        elf_meta["primitive"] = elf_det.primitive
                    if elf_det.uncertainty is not None:
                        elf_meta["uncertainty"] = elf_det.uncertainty
                    if stripped_note is not None:
                        elf_meta["reduced_coverage"] = stripped_note
                    findings.append(
                        ScanFinding(
                            id=_finding_id(
                                relative,
                                0,
                                f"{elf_det.rule_id}:{elf_det.symbol_name}:{elf_det.section}",
                            ),
                            rule_id=elf_det.rule_id,
                            file=relative,
                            line=0,
                            column=0,
                            algorithm=elf_det.algorithm,
                            family=elf_det.family,
                            algorithm_class=elf_det.algorithm_class,
                            quantum_risk=elf_det.quantum_risk,
                            context=elf_context,
                            language="elf",
                            confidence=elf_det.confidence,
                            evidence=elf_det.evidence,
                            suppressed=False,
                            suppression_reason=None,
                            metadata=elf_meta,
                        )
                    )
                if truncated:
                    errors.append("finding limit reached; inventory is truncated")
                    break
                continue
        if scan_config.pe_binary:
            pe_result = analyze_pe_file_if_pe(
                path,
                relative_path=relative,
                max_bytes=scan_config.max_file_size_bytes,
            )
            if pe_result is not None:
                files_scanned += 1
                pe_context = classify_context(path)
                pe_stripped_note: str | None = None
                for pe_diag in pe_result.diagnostics:
                    if pe_diag.kind in {"stripped-binary", "missing-imports"}:
                        if pe_diag.kind == "stripped-binary":
                            pe_stripped_note = pe_diag.message
                        if pe_diag.message not in extra_limitations:
                            extra_limitations.append(pe_diag.message)
                    else:
                        errors.append(pe_diag.message)
                seen_pe: set[tuple[str, str, str, str | None]] = set()
                for pe_det in pe_result.detections:
                    if pe_det.confidence < scan_config.min_confidence:
                        continue
                    pe_key = (pe_det.rule_id, pe_det.symbol_name, pe_det.source, pe_det.dll_name)
                    if pe_key in seen_pe:
                        continue
                    seen_pe.add(pe_key)
                    if len(findings) >= scan_config.max_findings:
                        truncated = True
                        break
                    pe_meta: dict[str, object] = {
                        "detection_method": "pe",
                        "evidence_kind": pe_det.evidence_kind,
                        "symbol_name": pe_det.symbol_name,
                        "source": pe_det.source,
                        "pe_format": pe_det.header.pe_format,
                        "machine": pe_det.header.machine,
                        "pe_type": pe_det.header.pe_type,
                        "stripped": pe_det.header.stripped,
                    }
                    if pe_det.dll_name is not None:
                        pe_meta["dll_name"] = pe_det.dll_name
                    if pe_det.file_offset is not None:
                        pe_meta["file_offset"] = pe_det.file_offset
                    if pe_det.library is not None:
                        pe_meta["library"] = pe_det.library
                    if pe_det.primitive is not None:
                        pe_meta["primitive"] = pe_det.primitive
                    if pe_det.uncertainty is not None:
                        pe_meta["uncertainty"] = pe_det.uncertainty
                    if pe_stripped_note is not None:
                        pe_meta["reduced_coverage"] = pe_stripped_note
                    if pe_det.header.pdb_path is not None:
                        pe_meta["pdb_path"] = pe_det.header.pdb_path
                    findings.append(
                        ScanFinding(
                            id=_finding_id(
                                relative,
                                0,
                                f"{pe_det.rule_id}:{pe_det.symbol_name}:{pe_det.source}:{pe_det.dll_name or ''}",
                            ),
                            rule_id=pe_det.rule_id,
                            file=relative,
                            line=0,
                            column=0,
                            algorithm=pe_det.algorithm,
                            family=pe_det.family,
                            algorithm_class=pe_det.algorithm_class,
                            quantum_risk=pe_det.quantum_risk,
                            context=pe_context,
                            language="pe",
                            confidence=pe_det.confidence,
                            evidence=pe_det.evidence,
                            suppressed=False,
                            suppression_reason=None,
                            metadata=pe_meta,
                        )
                    )
                if truncated:
                    errors.append("finding limit reached; inventory is truncated")
                    break
                continue
        if scan_config.macho_binary:
            macho_result = analyze_macho_file_if_macho(
                path,
                relative_path=relative,
                max_bytes=scan_config.max_file_size_bytes,
            )
            if macho_result is not None:
                files_scanned += 1
                macho_context = classify_context(path)
                stripped_by_slice: dict[tuple[str, int], str] = {}
                for sl in macho_result.slices:
                    if sl.stripped:
                        stripped_by_slice[(sl.cpu_type, sl.slice_offset)] = (
                            f"Mach-O slice {sl.cpu_type} @ 0x{sl.slice_offset:x} in {relative} is "
                            "stripped (LC_SYMTAB absent); discovery is limited to dylib dependencies"
                        )
                for macho_diag in macho_result.diagnostics:
                    if macho_diag.kind == "stripped-binary":
                        if macho_diag.message not in extra_limitations:
                            extra_limitations.append(macho_diag.message)
                    else:
                        errors.append(macho_diag.message)
                seen_macho: set[tuple[str, str, str, int]] = set()
                for macho_det in macho_result.detections:
                    if macho_det.confidence < scan_config.min_confidence:
                        continue
                    macho_key = (
                        macho_det.rule_id,
                        macho_det.symbol_name,
                        macho_det.slice_arch,
                        macho_det.slice_offset,
                    )
                    if macho_key in seen_macho:
                        continue
                    seen_macho.add(macho_key)
                    if len(findings) >= scan_config.max_findings:
                        truncated = True
                        break
                    macho_meta: dict[str, object] = {
                        "detection_method": "macho",
                        "evidence_kind": macho_det.evidence_kind,
                        "symbol_name": macho_det.symbol_name,
                        "slice_arch": macho_det.slice_arch,
                        "slice_offset": macho_det.slice_offset,
                        "macho_format": macho_det.header.macho_format,
                        "endianness": macho_det.header.endianness,
                        "file_type": macho_det.header.file_type,
                        "stripped": macho_det.header.stripped,
                        "is_fat": macho_result.is_fat,
                    }
                    if macho_det.file_offset is not None:
                        macho_meta["file_offset"] = macho_det.file_offset
                    if macho_det.library is not None:
                        macho_meta["library"] = macho_det.library
                    if macho_det.primitive is not None:
                        macho_meta["primitive"] = macho_det.primitive
                    if macho_det.uncertainty is not None:
                        macho_meta["uncertainty"] = macho_det.uncertainty
                    slice_stripped_note = stripped_by_slice.get(
                        (macho_det.slice_arch, macho_det.slice_offset)
                    )
                    if slice_stripped_note is not None:
                        macho_meta["reduced_coverage"] = slice_stripped_note
                    findings.append(
                        ScanFinding(
                            id=_finding_id(
                                relative,
                                0,
                                f"{macho_det.rule_id}:{macho_det.symbol_name}:{macho_det.slice_arch}:{macho_det.slice_offset}",
                            ),
                            rule_id=macho_det.rule_id,
                            file=relative,
                            line=0,
                            column=0,
                            algorithm=macho_det.algorithm,
                            family=macho_det.family,
                            algorithm_class=macho_det.algorithm_class,
                            quantum_risk=macho_det.quantum_risk,
                            context=macho_context,
                            language="macho",
                            confidence=macho_det.confidence,
                            evidence=macho_det.evidence,
                            suppressed=False,
                            suppression_reason=None,
                            metadata=macho_meta,
                        )
                    )
                if truncated:
                    errors.append("finding limit reached; inventory is truncated")
                    break
                continue
        try:
            text = read_text_limited(path, scan_config.max_file_size_bytes)
        except OSError as exc:
            skipped.append(SkippedFile(path=relative, reason=f"read failed: {type(exc).__name__}"))
            continue
        if text is None:
            skipped.append(SkippedFile(path=relative, reason="binary file"))
            continue
        files_scanned += 1
        language = detect_language(path)
        context = classify_context(path)
        if _is_dependency_file(path.name) and context is FindingContext.SOURCE:
            context = FindingContext.DEPENDENCY_MANIFEST
        applicable = _rules_for(language, context, active_rules)
        lines = text.splitlines()
        ast_by_line_family: dict[tuple[str, int, str], ScanFinding] = {}
        ast_by_line_alg: dict[tuple[str, int, str], ScanFinding] = {}
        seen_ast: set[tuple[str, int, int, str, str, str]] = set()

        if scan_config.python_ast and language == "python":
            ast_result = analyze_python_source(
                text,
                path=relative,
                max_evidence_chars=active_config.reporting.max_evidence_chars,
            )
            for diag in ast_result.diagnostics:
                errors.append(diag.message)
            for det in ast_result.detections:
                if det.confidence < scan_config.min_confidence:
                    continue
                ast_key = (
                    relative,
                    det.line,
                    det.column,
                    det.rule_id,
                    det.algorithm,
                    det.operation,
                )
                if ast_key in seen_ast:
                    continue
                seen_ast.add(ast_key)
                if len(findings) >= scan_config.max_findings:
                    truncated = True
                    break
                suppressed = (
                    _inline_suppressed(lines, det.line - 1) if det.line <= len(lines) else False
                )
                meta: dict[str, object] = {
                    "detection_method": "ast",
                    "resolved_symbol": det.resolved_symbol,
                    "operation": det.operation,
                    "library": det.library,
                }
                if det.primitive is not None:
                    meta["primitive"] = det.primitive
                if det.uncertainty is not None:
                    meta["uncertainty"] = det.uncertainty
                if det.is_hybrid:
                    meta["hybrid"] = "true"
                ast_finding = ScanFinding(
                    id=_finding_id(
                        relative, det.line, f"{det.rule_id}:{det.operation}:{det.column}"
                    ),
                    rule_id=det.rule_id,
                    file=relative,
                    line=det.line,
                    column=det.column,
                    algorithm=det.algorithm,
                    family=det.family,
                    algorithm_class=det.algorithm_class,
                    quantum_risk=det.quantum_risk,
                    context=context,
                    language=language,
                    confidence=det.confidence,
                    evidence=det.evidence,
                    suppressed=suppressed,
                    suppression_reason="inline pqc-forge: ignore" if suppressed else None,
                    metadata=meta,
                )
                findings.append(ast_finding)
                ast_by_line_family.setdefault((relative, det.line, det.family.value), ast_finding)
                ast_by_line_alg.setdefault((relative, det.line, det.algorithm.lower()), ast_finding)
            if truncated:
                errors.append("finding limit reached; inventory is truncated")
                break

        for line_index, line in enumerate(lines):
            if not line:
                continue
            for compiled in applicable:
                match = compiled.regex.search(line)
                if match is None:
                    continue
                rule = compiled.rule
                if rule.confidence < scan_config.min_confidence:
                    continue
                line_num = line_index + 1
                existing_ast = ast_by_line_family.get(
                    (relative, line_num, rule.family.value)
                ) or ast_by_line_alg.get((relative, line_num, rule.algorithm.lower()))
                if existing_ast is not None:
                    matched_rules = existing_ast.metadata.setdefault("also_matched_rules", [])
                    if isinstance(matched_rules, list) and rule.id not in matched_rules:
                        matched_rules.append(rule.id)
                    continue
                key = (relative, line_num, rule.id, rule.algorithm)
                if key in seen:
                    continue
                seen.add(key)
                suppressed = _inline_suppressed(lines, line_index)
                if len(findings) >= scan_config.max_findings:
                    truncated = True
                    break
                findings.append(
                    ScanFinding(
                        id=_finding_id(relative, line_index + 1, rule.id),
                        rule_id=rule.id,
                        file=relative,
                        line=line_index + 1,
                        column=match.start() + 1,
                        algorithm=rule.algorithm,
                        family=rule.family,
                        algorithm_class=rule.algorithm_class,
                        quantum_risk=rule.quantum_risk,
                        context=context,
                        language=language,
                        confidence=rule.confidence,
                        evidence=redact_evidence(
                            line, max_chars=active_config.reporting.max_evidence_chars
                        ),
                        suppressed=suppressed,
                        suppression_reason="inline pqc-forge: ignore" if suppressed else None,
                        metadata=dict(rule.metadata),
                    )
                )
            if truncated:
                break
        if truncated:
            errors.append("finding limit reached; inventory is truncated")
            break

    findings.sort(key=lambda finding: (finding.file, finding.line, finding.column, finding.rule_id))
    summary = summarize(findings, files_scanned=files_scanned, files_skipped=len(skipped))
    return ScanReport(
        tool=tool_metadata(),
        timestamp=utc_now_iso(),
        platform=platform_info().to_dict(),
        target=str(root),
        config=scan_config.model_dump(mode="json"),
        findings=findings,
        summary=summary,
        skipped=skipped,
        limitations=inventory_limitations() + extra_limitations,
        errors=errors,
    )


def summarize(
    findings: list[ScanFinding], *, files_scanned: int, files_skipped: int
) -> ScanSummary:
    """Aggregate findings into stable count buckets."""
    summary = ScanSummary(files_scanned=files_scanned, files_skipped=files_skipped)
    summary.findings_total = len(findings)
    for finding in findings:
        if finding.suppressed:
            summary.findings_suppressed += 1
            continue
        summary.findings_active += 1
        summary.by_algorithm[finding.algorithm] = summary.by_algorithm.get(finding.algorithm, 0) + 1
        family = finding.family.value
        summary.by_family[family] = summary.by_family.get(family, 0) + 1
        risk = finding.quantum_risk.value
        summary.by_risk[risk] = summary.by_risk.get(risk, 0) + 1
        context = finding.context.value
        summary.by_context[context] = summary.by_context.get(context, 0) + 1
        bucket = (
            "high"
            if finding.confidence >= 0.85
            else "medium"
            if finding.confidence >= 0.6
            else "low"
        )
        summary.by_confidence[bucket] = summary.by_confidence.get(bucket, 0) + 1
        if finding.family.value in {"ml-kem", "ml-dsa", "slh-dsa"}:
            summary.pqc_references += 1
        elif finding.family.value in {
            "rsa",
            "dsa",
            "ecdsa",
            "ecdh",
            "x25519",
            "x448",
            "dh",
            "ed25519",
            "ed448",
            "tls",
        }:
            summary.classical_references += 1
        if finding.metadata.get("hybrid") == "true":
            summary.hybrid_references += 1
    return summary


def inventory_limitations() -> list[str]:
    """Return the documented limitations attached to every inventory report."""
    return [
        "Inventory results are produced by heuristic pattern matching, not data-flow or reachability analysis.",
        "Dynamic algorithm selection, reflection, generated code, and obfuscated code may be missed.",
        "Confidence values are heuristic and do not represent exploitability or severity.",
        "Evidence excerpts are redacted and truncated; always review the referenced source.",
        "The absence of findings does not prove that a repository is free of cryptography.",
        "PQC references do not prove that a post-quantum algorithm is correctly configured or actually negotiated.",
    ]


def scan_files_summary(report: ScanReport) -> dict[str, int]:
    """Small helper used by the CLI for concise output."""
    return {
        "files_scanned": report.summary.files_scanned,
        "files_skipped": report.summary.files_skipped,
        "findings": report.summary.findings_active,
        "suppressed": report.summary.findings_suppressed,
        "pqc_references": report.summary.pqc_references,
        "classical_references": report.summary.classical_references,
    }
