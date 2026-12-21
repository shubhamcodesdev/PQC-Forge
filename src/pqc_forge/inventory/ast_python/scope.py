"""Lexical scope management and conservative control-flow merging for Python AST."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

ScopeKind = Literal["module", "function", "class", "comprehension"]


@dataclass(slots=True)
class ScopeFrame:
    """One lexical scope frame for symbols, constants, and global/nonlocal declarations."""

    kind: ScopeKind
    symbols: dict[str, str | None] = field(default_factory=dict)
    constants: dict[str, object | None] = field(default_factory=dict)
    globals_declared: set[str] = field(default_factory=set)
    nonlocals_declared: set[str] = field(default_factory=set)

    def copy(self) -> ScopeFrame:
        return ScopeFrame(
            kind=self.kind,
            symbols=dict(self.symbols),
            constants=dict(self.constants),
            globals_declared=set(self.globals_declared),
            nonlocals_declared=set(self.nonlocals_declared),
        )


class ScopeStack:
    """Maintains Python LEGB scope frames with conservative branch merging.

    Key invariants:
    - Enclosing ``class`` frames are visible only to the class body itself, never
      to methods or nested functions (matching Python's LEGB semantics).
    - ``global`` declarations redirect writes to the module frame.
    - ``nonlocal`` declarations redirect writes to the nearest enclosing
      ``function`` frame that defines the name.
    - Control-flow branch merging preserves only bindings that agree across
      every path; conflicting bindings are invalidated to ``None``.
    """

    def __init__(self) -> None:
        self._frames: list[ScopeFrame] = [ScopeFrame(kind="module")]

    def push(self, kind: ScopeKind) -> None:
        self._frames.append(ScopeFrame(kind=kind))

    def pop(self) -> None:
        if len(self._frames) > 1:
            self._frames.pop()

    def snapshot(self) -> list[ScopeFrame]:
        return [frame.copy() for frame in self._frames]

    def restore(self, snap: list[ScopeFrame]) -> None:
        self._frames = [frame.copy() for frame in snap]

    def _visible_frames(self) -> list[ScopeFrame]:
        """Return frames visible under Python LEGB rules from the current scope."""
        current = self._frames[-1]
        visible: list[ScopeFrame] = [current]
        for frame in reversed(self._frames[:-1]):
            if frame.kind == "class":
                # Class attributes do not enclose nested functions/methods/comprehensions.
                continue
            visible.append(frame)
        return visible

    def lookup_symbol(self, name: str) -> str | None:
        current = self._frames[-1]
        if name in current.globals_declared:
            return self._frames[0].symbols.get(name)
        for frame in self._visible_frames():
            if name in frame.symbols:
                return frame.symbols[name]
        return None

    def lookup_constant(self, name: str) -> object | None:
        current = self._frames[-1]
        if name in current.globals_declared:
            return self._frames[0].constants.get(name)
        for frame in self._visible_frames():
            if name in frame.constants:
                return frame.constants[name]
        return None

    def declare_global(self, name: str) -> None:
        self._frames[-1].globals_declared.add(name)

    def declare_nonlocal(self, name: str) -> None:
        self._frames[-1].nonlocals_declared.add(name)

    def _target_frame(self, name: str, *, allow_comprehension: bool = True) -> ScopeFrame:
        current = self._frames[-1]
        if name in current.globals_declared:
            return self._frames[0]
        if name in current.nonlocals_declared:
            for frame in reversed(self._frames[:-1]):
                if frame.kind == "function" and (name in frame.symbols or name in frame.constants):
                    return frame
            return current
        if not allow_comprehension:
            for frame in reversed(self._frames):
                if frame.kind != "comprehension":
                    return frame
        return current

    def bind_symbol(
        self, name: str, symbol: str | None, *, allow_comprehension: bool = True
    ) -> None:
        frame = self._target_frame(name, allow_comprehension=allow_comprehension)
        frame.symbols[name] = symbol
        frame.constants[name] = None

    def bind_constant(
        self, name: str, value: object | None, *, allow_comprehension: bool = True
    ) -> None:
        frame = self._target_frame(name, allow_comprehension=allow_comprehension)
        frame.constants[name] = value
        frame.symbols[name] = None

    def merge_branches(self, branch_snaps: list[list[ScopeFrame]]) -> None:
        """Conservatively join multiple control-flow snapshots into ``self._frames``.

        Only bindings that are identical across all branches are retained; any
        divergent or partially assigned binding is invalidated to ``None``.
        """
        if not branch_snaps:
            return
        depth = len(branch_snaps[0])
        merged: list[ScopeFrame] = []
        for idx in range(depth):
            kind = branch_snaps[0][idx].kind
            all_sym_keys: set[str] = set()
            all_const_keys: set[str] = set()
            all_globals: set[str] = set()
            all_nonlocals: set[str] = set()
            for snap in branch_snaps:
                frame = snap[idx]
                all_sym_keys.update(frame.symbols.keys())
                all_const_keys.update(frame.constants.keys())
                all_globals.update(frame.globals_declared)
                all_nonlocals.update(frame.nonlocals_declared)

            merged_syms: dict[str, str | None] = {}
            for key in all_sym_keys:
                values = [snap[idx].symbols.get(key) for snap in branch_snaps]
                first = values[0]
                if first is not None and all(v == first for v in values[1:]):
                    merged_syms[key] = first
                else:
                    merged_syms[key] = None

            merged_consts: dict[str, object | None] = {}
            for key in all_const_keys:
                values_c = [snap[idx].constants.get(key) for snap in branch_snaps]
                first_c = values_c[0]
                if first_c is not None and all(
                    type(v) is type(first_c) and v == first_c for v in values_c[1:]
                ):
                    merged_consts[key] = first_c
                else:
                    merged_consts[key] = None

            merged.append(
                ScopeFrame(
                    kind=kind,
                    symbols=merged_syms,
                    constants=merged_consts,
                    globals_declared=all_globals,
                    nonlocals_declared=all_nonlocals,
                )
            )
        self._frames = merged
