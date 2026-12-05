from gha_lint.engine import lint_text

BASE = """name: t
on: push
permissions:
  contents: read
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
{step}
"""


def run(step):
    return lint_text(BASE.format(step=step), "w.yml")


def test_same_line_with_reason():
    (f,) = run("      - uses: acme-widgets/x@v1  # gha-lint: ignore[GHA001] tags are immutable at this vendor")
    assert f.suppressed and f.suppress_reason == "tags are immutable at this vendor"


def test_previous_line_with_reason():
    (f,) = run("      # gha-lint: ignore[GHA001] -- reviewed 2026-11\n      - uses: acme-widgets/x@v1")
    assert f.suppressed and f.suppress_reason == "reviewed 2026-11"


def test_missing_reason_is_not_applied():
    found = run("      - uses: acme-widgets/x@v1  # gha-lint: ignore[GHA001]")
    assert sorted((f.rule_id, f.suppressed) for f in found) == [("GHA001", False), ("GHA900", False)]


def test_other_rule_not_suppressed():
    (f,) = run("      - uses: acme-widgets/x@v1  # gha-lint: ignore[GHA013] wrong rule")
    assert not f.suppressed


def test_file_wide():
    text = "# gha-lint: ignore-file[GHA001] mirror of upstream, pins managed elsewhere\n" + BASE.format(
        step="      - uses: acme-widgets/x@v1\n      - uses: acme-widgets/y@main"
    )
    found = lint_text(text, "w.yml")
    assert len(found) == 2 and all(f.suppressed for f in found)


def test_suppression_inside_run_block():
    step = (
        "      - run: |\n"
        "          curl -s https://get.example.com | sh  # gha-lint: ignore[GHA014] internal mirror, checksum in image"
    )
    (f,) = run(step)
    assert f.rule_id == "GHA014" and f.suppressed
