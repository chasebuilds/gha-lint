"""File discovery and the lint entry points."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import suppress
from .model import RULES, Finding
from .rules import CHECKS, Ctx, Options
from .yamlmarks import MDict, load

SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache"})
YAML_EXT = (".yml", ".yaml")


@dataclass
class Result:
    files: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def active(self) -> list[Finding]:
        return [f for f in self.findings if not f.suppressed]


def classify(doc) -> str | None:
    if not isinstance(doc, dict):
        return None
    if "jobs" in doc:
        return "workflow"
    if "runs" in doc:
        return "action"
    return None


def lint_text(text: str, path: str = "<string>", options: Options | None = None) -> list[Finding]:
    options = options or Options()
    text = text.lstrip("﻿")
    try:
        doc = load(text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None) or getattr(exc, "context_mark", None)
        line, col = (mark.line + 1, mark.column + 1) if mark else (1, 1)
        problem = getattr(exc, "problem", None) or str(exc).splitlines()[0]
        return [Finding("GHA000", "high", f"YAML parse error: {problem}", path, line, col)]
    kind = classify(doc)
    if kind is None:
        return [Finding("GHA000", "high", "Not a workflow (no jobs:) or action (no runs:).", path, 1, 1)]
    assert isinstance(doc, MDict)
    ctx = Ctx(path, text, doc, kind, options)
    for check in CHECKS:
        check(ctx)
    found = [
        f
        for f in ctx.findings
        if (options.select is None or f.rule_id in options.select) and f.rule_id not in options.ignore
    ]
    found = suppress.apply(found, text, path)
    found.sort(key=lambda f: (f.line, f.col, f.rule_id))
    return found


def discover(target: Path) -> list[Path]:
    """A file is linted as given. A directory is searched for .github/workflows/*.yml|yaml and action.yml|yaml."""
    if target.is_file():
        return [target]
    found: list[Path] = []
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        rp = Path(root)
        for name in sorted(files):
            low = name.lower()
            in_workflows = rp.name == "workflows" and rp.parent.name == ".github"
            if low in ("action.yml", "action.yaml") or (in_workflows and low.endswith(YAML_EXT)):
                found.append(rp / name)
    if not found:
        found = sorted(p for p in target.iterdir() if p.is_file() and p.name.lower().endswith(YAML_EXT))
    return found


def display_path(p: Path) -> str:
    try:
        return p.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return p.resolve().as_posix()


def lint_paths(paths: list[str | Path], options: Options | None = None) -> Result:
    res = Result()
    seen: set[Path] = set()
    for raw in paths:
        target = Path(raw)
        if not target.exists():
            res.errors.append(f"{raw}: no such file or directory")
            continue
        for fp in discover(target):
            key = fp.resolve()
            if key in seen:
                continue
            seen.add(key)
            shown = display_path(fp)
            try:
                text = fp.read_bytes().decode("utf-8", errors="replace")
            except OSError as exc:
                res.errors.append(f"{shown}: {exc.strerror or exc}")
                continue
            res.files.append(shown)
            res.findings.extend(lint_text(text, shown, options))
    return res


def rule_catalog() -> list[dict]:
    return [
        {"id": r.id, "name": r.name, "severity": r.severity, "summary": r.summary, "explanation": r.explanation, "fix": r.fix}
        for r in RULES.values()
    ]
