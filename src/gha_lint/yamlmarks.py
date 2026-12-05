"""YAML loading that keeps line/column marks.

PyYAML's ``safe_load`` throws away positions. Here we let a ``SafeLoader``
subclass compose the node graph and build Python values ourselves, so every
mapping, list and string remembers where it came from.

Mapping keys are taken from the raw scalar text. That sidesteps the YAML 1.1
quirk where the workflow key ``on`` resolves to the boolean ``True``.
"""

from __future__ import annotations

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode


class MarkedLoader(yaml.SafeLoader):
    """SafeLoader used only to compose nodes and construct plain scalars."""


class MStr(str):
    """A string that knows its source position (1-based line and column)."""

    line: int = 0
    col: int = 0
    style: str | None = None
    src: str = ""
    start: int = 0
    end: int = 0


class MDict(dict):
    def __init__(self) -> None:
        super().__init__()
        self.line = 0
        self.col = 0
        self.keypos: dict[str, tuple[int, int]] = {}
        self.valpos: dict[str, tuple[int, int]] = {}


class MList(list):
    def __init__(self) -> None:
        super().__init__()
        self.line = 0
        self.col = 0
        self.itempos: list[tuple[int, int]] = []


_CONTAINER_TAGS = frozenset({"tag:yaml.org,2002:map", "tag:yaml.org,2002:seq"})


def _pos(mark) -> tuple[int, int]:
    return mark.line + 1, mark.column + 1


class _Builder:
    def __init__(self, loader: MarkedLoader, src: str) -> None:
        self.loader = loader
        self.src = src
        self.memo: dict[int, object] = {}

    def build(self, node):
        if id(node) in self.memo:
            return self.memo[id(node)]
        if not isinstance(node, ScalarNode) and node.tag not in _CONTAINER_TAGS:
            raise yaml.constructor.ConstructorError(None, None, f"unsupported tag {node.tag!r}", node.start_mark)
        if isinstance(node, MappingNode):
            out = MDict()
            out.line, out.col = _pos(node.start_mark)
            self.memo[id(node)] = out
            self.loader.flatten_mapping(node)
            for knode, vnode in node.value:
                key = knode.value if isinstance(knode, ScalarNode) else str(self.build(knode))
                out[key] = self.build(vnode)
                out.keypos[key] = _pos(knode.start_mark)
                out.valpos[key] = _pos(vnode.start_mark)
            return out
        if isinstance(node, SequenceNode):
            out = MList()
            out.line, out.col = _pos(node.start_mark)
            self.memo[id(node)] = out
            for item in node.value:
                out.append(self.build(item))
                out.itempos.append(_pos(item.start_mark))
            return out
        value = self.loader.construct_object(node, deep=True)
        if isinstance(value, str):
            s = MStr(value)
            s.line, s.col = _pos(node.start_mark)
            s.style = node.style
            s.src = self.src
            s.start = node.start_mark.index
            s.end = node.end_mark.index
            return s
        return value


def load(text: str):
    """Parse one YAML document into MDict/MList/MStr values. Raises yaml.YAMLError."""
    loader = MarkedLoader(text)
    try:
        node = loader.get_single_node()
        return None if node is None else _Builder(loader, text).build(node)
    finally:
        loader.dispose()


def _line_col(src: str, index: int) -> tuple[int, int]:
    line = src.count("\n", 0, index) + 1
    col = index - (src.rfind("\n", 0, index) + 1) + 1
    return line, col


def locate(s, offset: int = 0) -> tuple[int, int]:
    """Map a character offset inside a parsed string back to a source line/column.

    Block and folded scalars change the text (indentation, folding), so we look
    for the same snippet in the raw source slice, trying shorter snippets if
    folding broke the longer one. Falls back to counting newlines.
    """
    if not isinstance(s, MStr):
        return getattr(s, "line", 1) or 1, getattr(s, "col", 1) or 1
    raw = s.src[s.start : s.end]
    rest = s[offset:].split("\n", 1)[0]
    for size in (24, 8, 3):
        needle = rest[:size]
        if not needle.strip():
            continue
        k = s[:offset].count(needle)
        idx, pos = -1, 0
        for _ in range(k + 1):
            idx = raw.find(needle, pos)
            if idx < 0:
                break
            pos = idx + 1
        if idx >= 0:
            return _line_col(s.src, s.start + idx)
    extra = 1 if s.style in ("|", ">") else 0
    return s.line + extra + s[:offset].count("\n"), 1
