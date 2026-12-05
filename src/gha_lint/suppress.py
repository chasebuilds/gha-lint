"""Inline suppressions.

    uses: acme-widgets/build@v2  # gha-lint: ignore[GHA001] vendor tags are immutable, reviewed 2026-11
    # gha-lint: ignore[GHA013] -- base image pinned by the platform team   (applies to the next line)
    # gha-lint: ignore-file[GHA005] reusable workflow, caller sets permissions

A reason is required. A suppression without one is not applied and is reported as GHA900.
"""

from __future__ import annotations

import re

from .model import RULES, Finding

SUPP_RE = re.compile(r"#\s*gha-lint:\s*(ignore|ignore-file)\[([A-Za-z0-9_,\s]+)\]\s*(?:(?:--|-|:)\s*)?(.*)$")


def parse(text: str):
    """Return (per-line map, file-wide map, list of lines missing a reason)."""
    lines = text.splitlines()
    by_line: dict[int, dict[str, str]] = {}
    file_wide: dict[str, str] = {}
    missing: list[int] = []
    for i, line in enumerate(lines, 1):
        m = SUPP_RE.search(line)
        if not m:
            continue
        ids = {x.strip().upper() for x in m.group(2).split(",") if x.strip()}
        reason = m.group(3).strip()
        if not reason:
            missing.append(i)
            continue
        if m.group(1) == "ignore-file":
            for rid in ids:
                file_wide[rid] = reason
            continue
        targets = [i]
        if not line[: m.start()].strip():
            for j in range(i + 1, len(lines) + 1):
                nxt = lines[j - 1].strip()
                if nxt and not nxt.startswith("#"):
                    targets.append(j)
                    break
        for t in targets:
            for rid in ids:
                by_line.setdefault(t, {})[rid] = reason
    return by_line, file_wide, missing


def apply(findings: list[Finding], text: str, path: str) -> list[Finding]:
    by_line, file_wide, missing = parse(text)
    for f in findings:
        reason = by_line.get(f.line, {}).get(f.rule_id) or file_wide.get(f.rule_id)
        if reason:
            f.suppressed, f.suppress_reason = True, reason
    for line in missing:
        msg = "Suppression has no reason, so it was not applied."
        findings.append(Finding("GHA900", RULES["GHA900"].severity, msg, path, line, 1))
    return findings
