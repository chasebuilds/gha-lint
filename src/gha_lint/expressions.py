"""Find ``${{ ... }}`` expressions and decide whether they carry untrusted input."""

from __future__ import annotations

import re
from collections.abc import Iterator

from .contexts import UNTRUSTED_RES

EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}", re.S)
_BRACKET = re.compile(r"\[\s*['\"]([\w-]+)['\"]\s*\]")
_INDEX = re.compile(r"\[\s*(\d+|\*)\s*\]")
_BOOL_CALL = re.compile(r"^!?\s*(contains|startswith|endswith)\s*\(.*\)$", re.S)
_COMPARE = re.compile(r"==|!=|<=|>=|(?<![-=])[<>](?!=)")
_ENV_REF = re.compile(r"(?<![\w.])env\.([\w-]+)")
_MATRIX_REF = re.compile(r"(?<![\w.])matrix\.([\w-]+)")
SECRET_RE = re.compile(r"(?<![\w.])secrets\.(?!github_token(?![\w-]))([\w-]+)", re.I)


def iter_expressions(text: str) -> Iterator[tuple[int, str]]:
    """Yield (offset, inner text) for each expression. Expressions may span lines."""
    for m in EXPR_RE.finditer(text):
        yield m.start(), m.group(1)


def normalize(expr: str) -> str:
    """Lowercase, collapse whitespace, turn ``a['b']`` into ``a.b``."""
    e = _BRACKET.sub(r".\1", expr)
    e = _INDEX.sub(r".\1", e)
    e = re.sub(r"\s+", " ", e)
    e = re.sub(r"\s*\.\s*", ".", e)
    return e.strip().lower()


def is_boolean(norm: str) -> bool:
    """True when the expression can only produce true/false, so its text never reaches the shell."""
    if _BOOL_CALL.match(norm):
        return True
    return bool(_COMPARE.search(norm)) and "&&" not in norm and "||" not in norm


def untrusted_refs(
    expr: str,
    tainted_env: frozenset[str] = frozenset(),
    tainted_matrix: frozenset[str] = frozenset(),
) -> list[str]:
    """Return untrusted context paths used by one expression (empty when safe)."""
    norm = normalize(expr)
    if is_boolean(norm):
        return []
    refs: list[str] = []
    for pat in UNTRUSTED_RES:
        for m in pat.finditer(norm):
            if not any(m.group(0) in r or r in m.group(0) for r in refs):
                refs.append(m.group(0))
    for m in _ENV_REF.finditer(norm):
        if m.group(1) in tainted_env:
            refs.append(f"env.{m.group(1)}")
    for m in _MATRIX_REF.finditer(norm):
        if m.group(1) in tainted_matrix or "*" in tainted_matrix:
            refs.append(f"matrix.{m.group(1)}")
    return refs


def text_has_untrusted(text: str, tainted_env=frozenset(), tainted_matrix=frozenset()) -> list[str]:
    refs: list[str] = []
    for _, inner in iter_expressions(text):
        refs.extend(untrusted_refs(inner, tainted_env, tainted_matrix))
    return refs
