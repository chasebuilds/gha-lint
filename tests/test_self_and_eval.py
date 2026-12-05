"""Run gha-lint on this repository's own CI workflow, check the eval, and check text hygiene."""

from pathlib import Path

from gha_lint.cli import main
from gha_lint.engine import lint_paths
from gha_lint.evaluation import build_corpus, evaluate
from gha_lint.rules import Options

ROOT = Path(__file__).resolve().parents[1]
CI = ROOT / ".github" / "workflows" / "ci.yml"


def test_own_ci_is_clean_with_default_allowlist():
    res = lint_paths([CI])
    assert res.files and res.findings == []


def test_own_ci_strict_pinning_flags_the_two_tag_pins():
    # Documented in the README: actions/checkout@v7 and actions/setup-python@v7 are tag pins.
    # They are exempt by default because actions/* is on the first-party allow-list.
    res = lint_paths([CI], Options(allowed_owners=()))
    assert [(f.rule_id, f.severity) for f in res.findings] == [("GHA001", "medium"), ("GHA001", "medium")]
    assert main(["check", str(CI), "--no-default-allowlist", "--fail-on", "high"]) == 0


def test_eval_corpus_parses_and_scores():
    result = evaluate(build_corpus(seed=7, variants=1))
    assert result["errors"] == []
    total = result["total"]
    assert total.precision is not None and total.precision >= 0.9
    assert total.recall is not None and total.recall >= 0.9
    # Known gaps stay visible: these must be reported as misses, not silently pass.
    missed = " ".join(result["misses"])
    assert "inj-step-output-gap" in missed and "env-reassign-gap" in missed


def test_eval_is_deterministic():
    a = [c.text for c in build_corpus(seed=3, variants=2)]
    b = [c.text for c in build_corpus(seed=3, variants=2)]
    assert a == b


def test_corpus_uses_fictional_hosts_only():
    import re

    for case in build_corpus(variants=1):
        for host in re.findall(r"https?://([^/\s\"']+)", case.text):
            assert host.endswith("example.com"), host


def test_no_em_dashes_in_repo():
    dash = chr(0x2014)
    skip = {".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".ruff_cache"}
    suffixes = {".py", ".md", ".yml", ".yaml", ".toml", ".txt", ".html", ""}
    for p in ROOT.rglob("*"):
        if p.is_file() and not skip.intersection(p.parts) and p.suffix in suffixes:
            assert dash not in p.read_text(encoding="utf-8", errors="ignore"), p
