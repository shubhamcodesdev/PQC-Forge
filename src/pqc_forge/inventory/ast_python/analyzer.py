"""Safe Python AST parser and analyzer entrypoint."""

from __future__ import annotations

import ast

from .models import AstDiagnostic, AstScanResult
from .resolver import CryptoAstVisitor


def analyze_python_source(
    source: str,
    *,
    path: str = "<string>",
    max_evidence_chars: int = 240,
) -> AstScanResult:
    """Parse and analyze Python source code without executing it.

    Syntax errors and recursion limits are captured as diagnostics rather than
    raising exceptions so a single malformed file never aborts a repository scan.
    """
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as exc:
        return AstScanResult(
            diagnostics=[
                AstDiagnostic(
                    path=path,
                    kind="syntax-error",
                    message=f"AST syntax error in {path}: {exc.msg}",
                    line=exc.lineno,
                )
            ]
        )
    except (RecursionError, ValueError) as exc:
        return AstScanResult(
            diagnostics=[
                AstDiagnostic(
                    path=path,
                    kind="parse-error",
                    message=f"AST parse error in {path}: {type(exc).__name__}: {exc}",
                )
            ]
        )

    visitor = CryptoAstVisitor(source.splitlines(), max_evidence_chars=max_evidence_chars)
    try:
        visitor.visit(tree)
    except RecursionError as exc:
        return AstScanResult(
            detections=visitor.detections,
            diagnostics=[
                AstDiagnostic(
                    path=path,
                    kind="recursion-error",
                    message=f"AST traversal depth exceeded in {path}: {exc}",
                )
            ],
        )

    return AstScanResult(detections=visitor.detections)
