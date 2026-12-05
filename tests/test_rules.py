import textwrap

import pytest

from gha_lint.engine import lint_text
from gha_lint.rules import Options

PERM = "permissions:\n  contents: read\n"


def ids(text, **opts):
    return [f.rule_id for f in lint_text(textwrap.dedent(text), "w.yml", Options(**opts)) if not f.suppressed]


def wf(on, steps, extra_job="", top=PERM):
    body = textwrap.indent(textwrap.dedent(steps).strip("\n"), "      ")
    return f"name: t\non: {on}\n{top}jobs:\n  j:\n    runs-on: ubuntu-latest\n{extra_job}    steps:\n{body}\n"


def test_tag_and_branch_pins():
    found = lint_text(wf("push", "- uses: acme-widgets/tool@v2\n- uses: acme-widgets/tool@main\n"), "w.yml")
    sev = {f.message.split("'")[1]: f.severity for f in found}
    assert sev == {"acme-widgets/tool@v2": "medium", "acme-widgets/tool@main": "high"}


def test_sha_pin_local_and_first_party_are_fine():
    sha = "a" * 40
    assert ids(wf("push", f"- uses: acme-widgets/tool@{sha}\n- uses: ./local\n- uses: actions/checkout@v4\n")) == []


def test_allowlist_is_configurable():
    text = wf("push", "- uses: actions/checkout@v4\n- uses: acme-widgets/tool@v1\n")
    assert ids(text, allowed_owners=()) == ["GHA001", "GHA001"]
    assert ids(text, allowed_owners=("actions", "acme-widgets")) == []


def test_privileged_checkout_and_secrets():
    steps = """
    - uses: actions/checkout@v4
      with:
        ref: ${{ github.event.pull_request.head.sha }}
    - run: make
      env:
        T: ${{ secrets.DEPLOY_TOKEN }}
    """
    assert sorted(ids(wf("pull_request_target", steps))) == ["GHA002", "GHA003"]
    assert ids(wf("pull_request", steps)) == []


def test_same_repo_guard_silences_privileged_rules():
    steps = """
    - uses: actions/checkout@v4
      with:
        ref: ${{ github.event.pull_request.head.sha }}
    """
    guard = "    if: github.event.pull_request.head.repo.full_name == github.repository\n"
    assert ids(wf("pull_request_target", steps, extra_job=guard)) == []


@pytest.mark.parametrize(
    "run",
    [
        'echo "${{ github.event.issue.title }}"',
        "echo ${{ github.event.comment.body }}",
        "echo ${{ github.event.commits[0].message }}",
        "echo ${{ github.event['pull_request']['title'] }}",
        "echo ${{ toJSON(github.event.pull_request) }}",
        "echo ${{ github.event.issue.title || 'none' }}",
    ],
)
def test_injection_positive(run):
    assert ids(wf("issues", f"- run: |\n    {run}\n")) == ["GHA004"]


@pytest.mark.parametrize(
    "run",
    [
        'echo "$TITLE"',
        "echo ${{ github.event.issue.number }}",
        "echo ${{ contains(github.event.issue.title, 'bug') }}",
        "echo ${{ github.event.issue.title == 'x' }}",
        "echo ${{ github.sha }}",
    ],
)
def test_injection_negative(run):
    assert ids(wf("issues", f"- run: |\n    {run}\n")) == []


def test_injection_through_env_and_matrix():
    top = PERM + "env:\n  T: ${{ github.event.issue.title }}\n"
    assert ids(wf("issues", "- run: echo ${{ env.T }}\n", top=top)) == ["GHA004"]
    matrix = "    strategy:\n      matrix:\n        m: ['${{ github.head_ref }}']\n"
    assert ids(wf("push", "- run: echo ${{ matrix.m }}\n", extra_job=matrix)) == ["GHA004"]


def test_github_script_injection():
    steps = "- uses: actions/github-script@v7\n  with:\n    script: console.log(`${{ github.event.review.body }}`)\n"
    assert ids(wf("pull_request_review", steps)) == ["GHA004"]


def test_permissions():
    no_perm = "name: t\non: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"
    assert ids(no_perm) == ["GHA005"]
    assert ids(wf("push", "- run: make\n", top="permissions: write-all\n")) == ["GHA006"]
    assert ids(wf("push", "- run: make\n", top="permissions:\n  contents: write\n")) == ["GHA006"]
    job_write = "    permissions:\n      contents: write\n"
    assert ids(wf("push", "- run: make\n", extra_job=job_write)) == ["GHA006"]
    assert ids(wf("push", "- run: git push\n", extra_job=job_write)) == []


def test_reusable_workflow_without_permissions_is_low():
    text = "on: workflow_call\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"
    found = lint_text(text, "w.yml")
    assert [(f.rule_id, f.severity) for f in found] == [("GHA005", "low")]


def test_self_hosted():
    text = wf("pull_request", "- run: make\n").replace("ubuntu-latest", "[self-hosted, linux]")
    assert ids(text) == ["GHA007"]
    assert ids(text.replace("on: pull_request", "on: push")) == []


def test_fork_secrets_and_inherit():
    assert ids(wf("pull_request_target", "- run: x\n  env:\n    K: ${{ secrets.KEY }}\n")) == ["GHA008"]
    assert ids(wf("pull_request_target", "- run: x\n  env:\n    K: ${{ secrets.GITHUB_TOKEN }}\n")) == []
    sha = "b" * 40
    call = f"name: t\non: push\n{PERM}jobs:\n  c:\n    uses: contoso-ci/wf/.github/workflows/d.yml@{sha}\n    secrets: inherit\n"
    assert ids(call) == ["GHA009"]
    assert ids(call, repo="contoso-ci/wf") == []


def test_github_env_injection():
    steps = '- run: echo "B=$HEAD" >> $GITHUB_ENV\n  env:\n    HEAD: ${{ github.head_ref }}\n'
    assert ids(wf("pull_request", steps)) == ["GHA010"]
    assert ids(wf("pull_request", '- run: echo "S=$GITHUB_SHA" >> $GITHUB_ENV\n')) == []


def test_unsecure_commands():
    job_env = "    env:\n      ACTIONS_ALLOW_UNSECURE_COMMANDS: true\n"
    assert ids(wf("push", "- run: make\n", extra_job=job_env)) == ["GHA011"]


def test_cache_poisoning():
    assert ids(wf("pull_request_target", "- uses: actions/cache@v4\n")) == ["GHA012"]
    assert ids(wf("pull_request_target", "- uses: actions/cache/restore@v4\n")) == []
    assert ids(wf("pull_request", "- uses: actions/cache@v4\n")) == []


def test_containers_and_curl():
    found = lint_text(wf("push", "- run: make\n", extra_job="    container: node\n"), "w.yml")
    assert [(f.rule_id, f.severity) for f in found] == [("GHA013", "medium")]
    digest = "node@sha256:" + "c" * 64
    assert ids(wf("push", "- run: make\n", extra_job=f"    container: {digest}\n")) == []
    assert ids(wf("push", "- run: curl -sL https://get.example.com | sh\n")) == ["GHA014"]
    assert ids(wf("push", "- run: curl -sL https://api.example.com | jq .\n")) == []


def test_composite_action():
    action = textwrap.dedent(
        """
        name: a
        runs:
          using: composite
          steps:
            - uses: fabrikam-labs/x@v1
            - shell: bash
              run: echo "${{ github.event.issue.body }}"
        """
    )
    assert sorted(ids(action)) == ["GHA001", "GHA004"]


def test_parse_error_and_non_workflow():
    assert ids("jobs: [unclosed\n") == ["GHA000"]
    assert ids("just: a mapping\n") == ["GHA000"]


def test_finding_lines_point_at_the_problem():
    text = wf("issues", "- run: |\n    echo ok\n    echo ${{ github.event.issue.title }}\n")
    (f,) = lint_text(text, "w.yml")
    assert text.splitlines()[f.line - 1].strip().startswith("echo ${{")
