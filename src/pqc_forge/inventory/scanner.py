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
                key = (relative, line_index + 1, rule.id, rule.algorithm)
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
        limitations=inventory_limitations(),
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
