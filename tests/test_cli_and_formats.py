import json
import re
from pathlib import Path

import pytest

from gha_lint import formats
from gha_lint.cli import main
from gha_lint.engine import lint_paths, lint_text
from gha_lint.html_report import to_html

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"

BAD = """name: bad
on: issues
permissions:
  contents: read
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.title }}"
"""
LOW_ONLY = """name: low
on: push
permissions:
  contents: read
jobs:
  j:
    runs-on: ubuntu-latest
    container: node:22
    steps:
      - run: make
"""


def write_repo(tmp_path: Path, name: str, text: str) -> Path:
    wf = tmp_path / "repo" / ".github" / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / name).write_text(text, encoding="utf-8")
    return tmp_path / "repo"


def test_discovery_finds_workflows_and_actions():
    res = lint_paths([EXAMPLES])
    assert sorted(f.rsplit("/", 1)[-1] for f in res.files) == ["action.yml", "pr-preview.yml", "safe-ci.yml"]
    assert all("\\" not in f for f in res.files)
    safe = [f for f in res.findings if f.path.endswith("safe-ci.yml")]
    assert safe == []


def test_exit_codes(tmp_path, capsys):
    repo = write_repo(tmp_path, "bad.yml", BAD)
    assert main(["check", str(repo)]) == 1
    assert main(["check", str(repo), "--fail-on", "critical"]) == 0
    assert main(["check", str(repo), "--fail-on", "never"]) == 0
    low = write_repo(tmp_path / "low", "low.yml", LOW_ONLY)
    assert main(["check", str(low)]) == 1
    assert main(["check", str(low), "--fail-on", "medium"]) == 0
    assert main(["check", str(tmp_path / "missing")]) == 2
    broken = write_repo(tmp_path / "broken", "x.yml", "jobs: [\n")
    assert main(["check", str(broken)]) == 2
    capsys.readouterr()


def test_select_and_ignore(tmp_path, capsys):
    repo = write_repo(tmp_path, "bad.yml", BAD)
    assert main(["check", str(repo), "--ignore", "GHA004"]) == 0
    assert main(["check", str(repo), "--select", "GHA001"]) == 0
    with pytest.raises(SystemExit):
        main(["check", str(repo), "--select", "NOPE1"])
    capsys.readouterr()


def test_json_output(tmp_path):
    repo = write_repo(tmp_path, "bad.yml", BAD)
    out = tmp_path / "r.json"
    main(["check", str(repo), "-f", "json", "-o", str(out)])
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["summary"]["high"] == 1
    assert data["findings"][0]["rule_id"] == "GHA004"
    assert data["findings"][0]["line"] == 9


def test_sarif_shape():
    res = lint_paths([EXAMPLES])
    sarif = json.loads(formats.to_sarif(res))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    for result in run["results"]:
        assert rule_ids[result["ruleIndex"]] == result["ruleId"]
        region = result["locations"][0]["physicalLocation"]["region"]
        assert region["startLine"] >= 1 and region["startColumn"] >= 1
        uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert "\\" not in uri
    suppressed = [r for r in run["results"] if "suppressions" in r]
    assert suppressed and suppressed[0]["suppressions"][0]["justification"]


def test_markdown_and_text():
    res = lint_paths([EXAMPLES])
    md = formats.to_markdown(res)
    assert md.startswith("# gha-lint report") and "| critical |" in md
    text = formats.to_text(res)
    assert "1 suppressed" in text


def test_html_is_self_contained_and_escapes():
    nasty = BAD.replace("name: bad", "name: </script><img src=x onerror=alert(1)>")
    res = lint_paths([EXAMPLES])
    res.findings += lint_text(nasty, "evil</script>.yml")
    html = to_html(res)
    assert "</script><img" not in html
    assert not re.search(r"(src|href)=[\"']?https?://", html)
    assert "@import" not in html and "fonts.googleapis" not in html
    assert "prefers-color-scheme: dark" in html and 'data-theme="dark"' in html


def test_rules_and_eval_commands(capsys):
    assert main(["rules"]) == 0
    assert "GHA004" in capsys.readouterr().out
    assert main(["rules", "-f", "json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) >= 15
    assert main(["eval", "--variants", "1"]) == 0
    assert "precision" in capsys.readouterr().out


def test_paths_with_spaces_and_unicode(tmp_path, capsys):
    repo = write_repo(tmp_path / "dir with space" / "café", "bad workflow.yml", BAD)
    assert main(["check", str(repo)]) == 1
    assert "bad workflow.yml" in capsys.readouterr().out
