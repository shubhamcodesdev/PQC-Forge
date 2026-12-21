"""Scope-aware Python AST symbol, alias, and constant resolver."""

from __future__ import annotations

import ast
from collections.abc import Sequence

from ...util.redact import redact_evidence
from .models import AstDetection
from .registry import DYNAMIC_API_SYMBOLS, STATIC_API_SPECS, resolve_dynamic_call
from .scope import ScopeStack


class CryptoAstVisitor(ast.NodeVisitor):
    """Walks a Python AST without executing code, resolving crypto API calls."""

    def __init__(self, source_lines: list[str], *, max_evidence_chars: int = 240) -> None:
        self._lines = source_lines
        self._max_evidence_chars = max_evidence_chars
        self._scope = ScopeStack()
        self.detections: list[AstDetection] = []

    def _resolve_symbol(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self._scope.lookup_symbol(node.id)
        if isinstance(node, ast.Attribute):
            base = self._resolve_symbol(node.value)
            if base is None:
                return None
            return f"{base}.{node.attr}"
        return None

    def _resolve_constant(self, node: ast.AST) -> object | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, bytes, bool)):
            return node.value
        if isinstance(node, ast.Name):
            return self._scope.lookup_constant(node.id)
        return None

    def _evidence_for(self, lineno: int) -> str:
        if 1 <= lineno <= len(self._lines):
            return redact_evidence(self._lines[lineno - 1], max_chars=self._max_evidence_chars)
        return ""

    def _clear_target(self, target: ast.AST | None, *, allow_comprehension: bool = True) -> None:
        if target is None:
            return
        if isinstance(target, ast.Name):
            self._scope.bind_symbol(target.id, None, allow_comprehension=allow_comprehension)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._clear_target(elt, allow_comprehension=allow_comprehension)

    def _handle_target_assign(
        self,
        target: ast.AST,
        value: ast.AST | None,
        *,
        allow_comprehension: bool = True,
    ) -> None:
        if isinstance(target, ast.Name):
            if value is None:
                self._scope.bind_symbol(target.id, None, allow_comprehension=allow_comprehension)
                return
            const_val = self._resolve_constant(value)
            if const_val is not None:
                self._scope.bind_constant(
                    target.id, const_val, allow_comprehension=allow_comprehension
                )
                return
            sym = self._resolve_symbol(value)
            self._scope.bind_symbol(target.id, sym, allow_comprehension=allow_comprehension)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._clear_target(elt, allow_comprehension=allow_comprehension)

    # -- Imports --------------------------------------------------------------

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self._scope.bind_symbol(alias.asname, alias.name)
            else:
                top_level = alias.name.split(".", 1)[0]
                self._scope.bind_symbol(top_level, top_level)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if not node.module or node.level != 0:
            for alias in node.names:
                bound = alias.asname or alias.name
                if bound != "*":
                    self._scope.bind_symbol(bound, None)
            return
        for alias in node.names:
            if alias.name == "*":
                continue
            bound = alias.asname or alias.name
            self._scope.bind_symbol(bound, f"{node.module}.{alias.name}")

    # -- Assignments, Global/Nonlocal, Walrus ---------------------------------

    def visit_Global(self, node: ast.Global) -> None:
        for name in node.names:
            self._scope.declare_global(name)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        for name in node.names:
            self._scope.declare_nonlocal(name)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        for target in node.targets:
            self._handle_target_assign(target, node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.visit(node.value)
        self._handle_target_assign(node.target, node.value)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.visit(node.value)
        if isinstance(node.target, ast.Name):
            self._scope.bind_symbol(node.target.id, None)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        self.visit(node.value)
        self._handle_target_assign(node.target, node.value, allow_comprehension=False)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            self._clear_target(target)

    # -- Control Flow ---------------------------------------------------------

    def _visit_stmts(self, stmts: Sequence[ast.stmt]) -> None:
        for stmt in stmts:
            self.visit(stmt)

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        if isinstance(node.test, ast.Constant) and isinstance(node.test.value, bool):
            if node.test.value:
                self._visit_stmts(node.body)
            else:
                self._visit_stmts(node.orelse)
            return

        before = self._scope.snapshot()
        self._visit_stmts(node.body)
        then_snap = self._scope.snapshot()

        self._scope.restore(before)
        self._visit_stmts(node.orelse)
        else_snap = self._scope.snapshot()

        self._scope.merge_branches([then_snap, else_snap])

    def _visit_loop(
        self,
        iter_or_test: ast.AST,
        target: ast.AST | None,
        body: Sequence[ast.stmt],
        orelse: Sequence[ast.stmt],
    ) -> None:
        self.visit(iter_or_test)
        before = self._scope.snapshot()
        if target is not None:
            self._clear_target(target)
        self._visit_stmts(body)
        body_snap = self._scope.snapshot()

        self._scope.restore(before)
        self._visit_stmts(orelse)
        orelse_snap = self._scope.snapshot()

        self._scope.merge_branches([before, body_snap, orelse_snap])

    def visit_For(self, node: ast.For) -> None:
        self._visit_loop(node.iter, node.target, node.body, node.orelse)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._visit_loop(node.iter, node.target, node.body, node.orelse)

    def visit_While(self, node: ast.While) -> None:
        self._visit_loop(node.test, None, node.body, node.orelse)

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            self._clear_target(item.optional_vars)
        self._visit_stmts(node.body)

    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            self._clear_target(item.optional_vars)
        self._visit_stmts(node.body)

    def _visit_try_block(
        self,
        body: Sequence[ast.stmt],
        handlers: Sequence[ast.ExceptHandler],
        orelse: Sequence[ast.stmt],
        finalbody: Sequence[ast.stmt],
    ) -> None:
        before = self._scope.snapshot()
        self._visit_stmts(body)
        try_snap = self._scope.snapshot()
        self._visit_stmts(orelse)
        normal_snap = self._scope.snapshot()

        branch_snaps = [normal_snap]
        for handler in handlers:
            # An exception could occur at any point inside try: merge conservatively from before/try_snap.
            self._scope.restore(before)
            self.visit(handler)
            branch_snaps.append(self._scope.snapshot())

        if handlers:
            branch_snaps.append(try_snap)
        self._scope.merge_branches(branch_snaps)
        self._visit_stmts(finalbody)

    def visit_Try(self, node: ast.Try) -> None:
        self._visit_try_block(node.body, node.handlers, node.orelse, node.finalbody)

    def visit_TryStar(self, node: ast.TryStar) -> None:
        self._visit_try_block(node.body, node.handlers, node.orelse, node.finalbody)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is not None:
            self.visit(node.type)
        if node.name is not None:
            self._scope.bind_symbol(node.name, None)
        self._visit_stmts(node.body)

    # -- Scopes (Functions, Classes, Lambdas, Comprehensions) -----------------

    def _bind_arguments(self, args: ast.arguments) -> None:
        all_args = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
        for arg in all_args:
            self._scope.bind_symbol(arg.arg, None)
        if args.vararg is not None:
            self._scope.bind_symbol(args.vararg.arg, None)
        if args.kwarg is not None:
            self._scope.bind_symbol(args.kwarg.arg, None)

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        self._scope.push("function")
        try:
            self._bind_arguments(node.args)
            self._visit_stmts(node.body)
        finally:
            self._scope.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._scope.push("function")
        try:
            self._bind_arguments(node.args)
            self.visit(node.body)
        finally:
            self._scope.pop()

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for dec in node.decorator_list:
            self.visit(dec)
        for base in node.bases:
            self.visit(base)
        for kw in node.keywords:
            self.visit(kw.value)
        self._scope.push("class")
        try:
            self._visit_stmts(node.body)
        finally:
            self._scope.pop()

    def _visit_comprehension(
        self, generators: Sequence[ast.comprehension], elements: Sequence[ast.AST]
    ) -> None:
        self._scope.push("comprehension")
        try:
            for gen in generators:
                self.visit(gen.iter)
                self._clear_target(gen.target)
                for cond in gen.ifs:
                    self.visit(cond)
            for elt in elements:
                self.visit(elt)
        finally:
            self._scope.pop()

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension(node.generators, [node.elt])

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension(node.generators, [node.elt])

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension(node.generators, [node.elt])

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node.generators, [node.key, node.value])

    # -- Calls ----------------------------------------------------------------

    def visit_Call(self, node: ast.Call) -> None:
        self.generic_visit(node)
        symbol = self._resolve_symbol(node.func)
        if symbol is None:
            return

        spec = None
        uncertainty: str | None = None

        if symbol in DYNAMIC_API_SYMBOLS:
            resolved = resolve_dynamic_call(
                symbol,
                node,
                self._resolve_constant,
                self._resolve_symbol,
            )
            if resolved is not None:
                spec, uncertainty = resolved
        else:
            spec = STATIC_API_SPECS.get(symbol)

        if spec is None:
            return

        lineno = node.lineno
        col = node.col_offset + 1
        self.detections.append(
            AstDetection(
                rule_id=spec.rule_id,
                line=lineno,
                column=col,
                algorithm=spec.algorithm,
                family=spec.family,
                algorithm_class=spec.algorithm_class,
                quantum_risk=spec.quantum_risk,
                operation=spec.operation,
                resolved_symbol=symbol,
                library=spec.library,
                confidence=spec.confidence,
                evidence=self._evidence_for(lineno),
                primitive=spec.primitive,
                uncertainty=uncertainty,
                is_hybrid=spec.is_hybrid,
            )
        )
