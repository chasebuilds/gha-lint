"""Text, JSON, SARIF 2.1.0 and Markdown output."""

from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .engine import Result
from .model import RULES, SEV_RANK, SEVERITIES, Finding

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def _visible(res: Result, show_suppressed: bool) -> list[Finding]:
    return res.findings if show_suppressed else res.active


def counts(findings: list[Finding]) -> dict[str, int]:
    c = Counter(f.severity for f in findings)
    return {s: c.get(s, 0) for s in reversed(SEVERITIES)}


def to_text(res: Result, show_suppressed: bool = False) -> str:
    out = []
    for f in _visible(res, show_suppressed):
        tag = " (suppressed: " + (f.suppress_reason or "") + ")" if f.suppressed else ""
        out.append(f"{f.path}:{f.line}:{f.col}: {f.severity.upper()} {f.rule_id} [{RULES[f.rule_id].name}] {f.message}{tag}")
    for e in res.errors:
        out.append(f"error: {e}")
    c = counts(res.active)
    summary = ", ".join(f"{n} {s}" for s, n in c.items() if n) or "no findings"
    sup = len(res.findings) - len(res.active)
    out.append(f"{len(res.files)} file(s) checked: {summary}" + (f"; {sup} suppressed" if sup else ""))
    return "\n".join(out) + "\n"


def to_json(res: Result) -> str:
    payload = {
        "tool": "gha-lint",
        "version": __version__,
        "files": res.files,
        "errors": res.errors,
        "summary": counts(res.active),
        "suppressed": len(res.findings) - len(res.active),
        "findings": [f.to_dict() for f in res.findings],
    }
    return json.dumps(payload, indent=2) + "\n"


def to_sarif(res: Result) -> str:
    rule_ids = list(RULES)
    rules = []
    for rid in rule_ids:
        r = RULES[rid]
        rules.append(
            {
                "id": r.id,
                "name": r.name,
                "shortDescription": {"text": r.summary},
                "fullDescription": {"text": r.explanation},
                "help": {"text": r.fix, "markdown": f"**Fix:** {r.fix}"},
                "defaultConfiguration": {"level": SARIF_LEVEL[r.severity]},
                "properties": {"tags": list(r.tags), "security-severity": SECURITY_SEVERITY[r.severity]},
            }
        )
    results = []
    for f in res.findings:
        item = {
            "ruleId": f.rule_id,
            "ruleIndex": rule_ids.index(f.rule_id),
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.path, "uriBaseId": "%SRCROOT%"},
                        "region": {"startLine": f.line, "startColumn": f.col},
                    }
                }
            ],
            "properties": {"severity": f.severity},
        }
        if f.suppressed:
            item["suppressions"] = [{"kind": "inSource", "justification": f.suppress_reason or ""}]
        results.append(item)
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "gha-lint", "version": __version__, "rules": rules}},
                "results": results,
                "columnKind": "unicodeCodePoints",
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def _md_cell(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def to_markdown(res: Result, show_suppressed: bool = False) -> str:
    c = counts(res.active)
    lines = ["# gha-lint report", "", f"{len(res.files)} file(s) checked.", ""]
    lines += ["| Severity | Count |", "|---|---:|"] + [f"| {s} | {n} |" for s, n in c.items()] + [""]
    shown = sorted(_visible(res, show_suppressed), key=lambda f: (-SEV_RANK[f.severity], f.path, f.line))
    if shown:
        lines += ["| Severity | Rule | Location | Message |", "|---|---|---|---|"]
        for f in shown:
            msg = _md_cell(f.message) + (f" (suppressed: {_md_cell(f.suppress_reason or '')})" if f.suppressed else "")
            lines.append(f"| {f.severity} | {f.rule_id} {RULES[f.rule_id].name} | `{_md_cell(f.path)}:{f.line}` | {msg} |")
    else:
        lines.append("No findings.")
    if res.errors:
        lines += ["", "## Errors", ""] + [f"- {_md_cell(e)}" for e in res.errors]
    return "\n".join(lines) + "\n"


def rules_text() -> str:
    out = []
    for r in RULES.values():
        out.append(f"{r.id}  {r.name}  ({r.severity})\n  {r.summary}\n  Why: {r.explanation}\n  Fix: {r.fix}\n")
    return "\n".join(out)


def rules_markdown() -> str:
    lines = ["| Id | Name | Default severity | What it flags |", "|---|---|---|---|"]
    for r in RULES.values():
        lines.append(f"| {r.id} | {r.name} | {r.severity} | {_md_cell(r.summary)} |")
    return "\n".join(lines) + "\n"
