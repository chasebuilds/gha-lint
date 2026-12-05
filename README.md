# gha-lint

Offline security linter for GitHub Actions workflows and composite actions. It reads
`.github/workflows/*.yml` and `action.yml` files from disk, never calls the GitHub API,
and reports findings as text, JSON, SARIF 2.1.0, Markdown or a self-contained HTML page.

This is a portfolio project. It is not related to actionlint, zizmor, or any other tool with
a similar purpose or name, and it is not a replacement for them. The PyPI name `gha-lint`
was unused when checked on 2026-12-05; the package is not published.

![Overview of the HTML report](docs/overview.png)

## Install and run

```
python -m pip install -e ".[dev]"
gha-lint check .                       # a repository: finds .github/workflows and action.yml
gha-lint check path/to/workflow.yml    # one file
gha-lint check . -f sarif -o gha-lint.sarif
gha-lint check . -f html -o report.html
gha-lint rules                         # every rule with why and fix
gha-lint eval                          # precision/recall on the synthetic corpus
```

Python 3.11 or newer. PyYAML is the only runtime dependency.

### Options for `check`

| Option | Meaning |
|---|---|
| `-f text\|json\|sarif\|markdown\|html` | Output format (default text). |
| `-o FILE` | Write the report to a file. |
| `--fail-on SEVERITY` | Exit 1 when an active finding is at or above `info`, `low` (default), `medium`, `high` or `critical`; `never` always exits 0 for findings. |
| `--select ID,...` / `--ignore ID,...` | Run only, or skip, these rules. |
| `--allow-owner OWNER` | Owners whose actions need not be SHA-pinned. `actions` and `github` are allowed by default. |
| `--no-default-allowlist` | Require SHA pins for `actions/*` and `github/*` too. |
| `--repo OWNER/NAME` | The repository being checked, so its own reusable workflows are not reported by GHA009. |
| `--show-suppressed` | Include suppressed findings in text and Markdown output. |

Exit codes: `0` nothing at or above `--fail-on`, `1` findings at or above it, `2` usage error,
missing path, no files found, or a file that does not parse.

## Rules

| Id | Name | Default severity | What it flags |
|---|---|---|---|
| GHA000 | parse-error | high | File could not be parsed as YAML or is not a workflow/action. |
| GHA001 | unpinned-action | medium | Third-party action or reusable workflow not pinned to a full commit SHA (branch refs are high). |
| GHA002 | privileged-checkout | high | pull_request_target / workflow_run / issue_comment workflow checks out pull request code. |
| GHA003 | privileged-checkout-with-secrets | critical | Pull request code is checked out in a privileged job that also uses secrets. |
| GHA004 | script-injection | high | Untrusted context expression interpolated into `run:` or `actions/github-script`. |
| GHA005 | missing-permissions | medium | No top-level `permissions:` and some jobs have none either. |
| GHA006 | broad-permissions | medium | `write-all` (high), top-level write scopes, or `contents: write` on a job with no visible need (low). |
| GHA007 | self-hosted-public-trigger | high | Self-hosted runner used by a workflow that outside users can trigger. |
| GHA008 | secrets-in-fork-trigger | medium | Secrets used in a pull_request_target or workflow_run workflow. |
| GHA009 | secrets-inherit-external | medium | `secrets: inherit` passed to a reusable workflow in another repository. |
| GHA010 | github-env-injection | high | Untrusted input written to `GITHUB_ENV` or `GITHUB_PATH`. |
| GHA011 | unsecure-commands | high | `ACTIONS_ALLOW_UNSECURE_COMMANDS` or the old `::set-env` / `::add-path` commands. |
| GHA012 | cache-poisoning | medium | Cache written in a pull_request_target or workflow_run job (high with a PR checkout). |
| GHA013 | unpinned-container | low | Job container, service or `docker://` image not pinned by digest (no tag or `:latest` is medium). |
| GHA014 | curl-pipe-shell | medium | `curl \| bash`, `bash <(curl ...)`, `iwr ... \| iex` and similar. |
| GHA900 | suppression-missing-reason | info | A suppression comment without a reason (it is not applied). |

`gha-lint rules` prints the full explanation and fix for each one.

Notes on specific rules:

- **GHA001** reports the pin problem, and its message says that a SHA alone does not prove the
  commit belongs to the named repository. Check that the SHA is on a tag or branch of the
  upstream repository itself.
- **GHA004** keeps its list of untrusted contexts as data in `src/gha_lint/contexts.py`
  (issue/PR/discussion titles and bodies, comment and review bodies, head refs and labels,
  commit messages and author names, workflow_run head branch and commit). It also follows
  taint through `env:` values (`${{ env.X }}`) and matrix values (`${{ matrix.x }}`), handles
  `a['b']` and `a[0]` syntax, and expressions split across lines. Expressions that can only
  produce a boolean (`contains(...)`, comparisons) are not reported.
- **GHA002, GHA003, GHA008 and GHA012** are silenced for a job or step guarded by a
  same-repository check such as
  `if: github.event.pull_request.head.repo.full_name == github.repository`. A label gate is not
  treated as a guard.

### Suppressions

```yaml
- uses: acme-widgets/build@v2  # gha-lint: ignore[GHA001] vendor tags are immutable, reviewed 2026-11
# gha-lint: ignore[GHA013] -- base image pinned by the platform team      (applies to the next line)
# gha-lint: ignore-file[GHA005] reusable workflow, caller sets permissions
```

A reason is required. Without one the suppression is ignored and GHA900 is reported.
Suppressed findings stay in JSON and SARIF output (SARIF `suppressions` with the reason).

## How it parses

`yaml.safe_load` drops positions, so `yamlmarks.py` uses a `SafeLoader` subclass to compose the
node graph and builds values itself: mappings, lists and strings keep 1-based line and column.
Mapping keys come from the raw scalar text, so the workflow key `on` stays `"on"` instead of
becoming `True` (YAML 1.1). For findings inside block (`|`) and folded (`>`) scalars the line is
found by matching the snippet in the raw source. Tags outside the YAML core schema are rejected.

## Evaluation

`gha-lint eval` builds a synthetic corpus from templates in `src/gha_lint/evaluation.py` and
scores each rule. Expected findings are written as comments in the templates
(`# expect: GHA004`). Categories:

- **positive**: a planted problem.
- **safe**: the fixed equivalent, which should produce nothing.
- **hard**: split expressions, folded scalars, bracket syntax, env and matrix taint, reusable
  workflows, matrix-driven runners, a quoted `"on"` key, label gates and same-repo guards,
  suppressions with and without a reason.
- **gap**: cases the rules are known to get wrong, kept so the numbers are not inflated.

Result with the default seed (237 cases from 79 templates, 3 name variants each):

| rule | name | TP | FP | FN | precision | recall | line match |
|---|---|---|---|---|---|---|---|
| GHA001 | unpinned-action | 21 | 0 | 0 | 1.00 | 1.00 | 21/21 |
| GHA002 | privileged-checkout | 18 | 0 | 0 | 1.00 | 1.00 | 18/18 |
| GHA003 | privileged-checkout-with-secrets | 3 | 0 | 0 | 1.00 | 1.00 | 3/3 |
| GHA004 | script-injection | 39 | 0 | 3 | 1.00 | 0.93 | 39/39 |
| GHA005 | missing-permissions | 3 | 0 | 0 | 1.00 | 1.00 | 3/3 |
| GHA006 | broad-permissions | 9 | 3 | 0 | 0.75 | 1.00 | 9/9 |
| GHA007 | self-hosted-public-trigger | 9 | 3 | 0 | 0.75 | 1.00 | 9/9 |
| GHA008 | secrets-in-fork-trigger | 3 | 0 | 0 | 1.00 | 1.00 | 3/3 |
| GHA009 | secrets-inherit-external | 3 | 0 | 0 | 1.00 | 1.00 | 3/3 |
| GHA010 | github-env-injection | 15 | 0 | 3 | 1.00 | 0.83 | 15/15 |
| GHA011 | unsecure-commands | 6 | 0 | 0 | 1.00 | 1.00 | 6/6 |
| GHA012 | cache-poisoning | 9 | 0 | 0 | 1.00 | 1.00 | 9/9 |
| GHA013 | unpinned-container | 12 | 0 | 0 | 1.00 | 1.00 | 12/12 |
| GHA014 | curl-pipe-shell | 12 | 0 | 0 | 1.00 | 1.00 | 12/12 |
| GHA900 | suppression-missing-reason | 3 | 0 | 0 | 1.00 | 1.00 | n/a |
| all |  | 165 | 6 | 6 | 0.96 | 0.96 | 162/162 |

All misses and false positives come from the four `gap` templates:

- `inj-step-output-gap`: untrusted text passed through a step output (`steps.x.outputs.y`) is not tracked.
- `env-reassign-gap`: an env var copied to a shell variable before writing to `GITHUB_ENV` is not tracked.
- `perm-unknown-release-action-gap`: a third-party action that needs `contents: write` but is not on the known list.
- `sh-private-repo-gap`: self-hosted runners on a private repository are fine, but visibility is not visible offline.

**Read these numbers with care.** One author wrote both the corpus generator and the rules, so
the corpus tests the rules against the same understanding that produced them. Name variants
only change organization, action, job and secret names, so the 237 cases are really 79
distinct shapes. The numbers show the rules are internally consistent, not how they perform on
real repositories. No real repository was scanned for this project.

## This repository's own CI

`.github/workflows/ci.yml` runs ruff and pytest on ubuntu-latest and windows-latest with
Python 3.11 and 3.14, with top-level `permissions: contents: read`. A test runs gha-lint on it:

- Default settings: **no findings**, because `actions/checkout@v7` and `actions/setup-python@v7`
  belong to the `actions` owner, which is on the default allow-list.
- With `--no-default-allowlist`: **two GHA001 findings (medium)**, one per tag pin. They are left
  as tags on purpose for readability in a portfolio repository; a production repository should pin
  them to SHAs and let Dependabot or Renovate update them. The test asserts both results so the
  behavior is visible, not hidden by a suppression.

## Examples and screenshots

`examples/` holds synthetic files with planted problems (fictional organizations, example.com
hosts) and one clean workflow. `docs/example-report.html` is the HTML report for them, and
`docs/overview.png`, `docs/overview-dark.png` and `docs/findings.png` are headless Edge
screenshots of it. The report has no external fonts, scripts or URLs; add `?theme=dark` or
`?theme=light` to the file URL to force a theme.

## Limits

- No data flow beyond `env:` and matrix values: step outputs, job outputs, artifacts and
  variables assigned inside scripts are not followed.
- Workflow inputs (`inputs.*`) are treated as trusted; whether they are depends on the caller.
- Shell parsing is line-based regex, not a real parser. Multi-line `GITHUB_ENV` writes are
  recognized only in the `{ ... } >> "$GITHUB_ENV"` group form.
- Repository visibility, default token permissions, branch protection and org settings are not
  visible offline, so GHA005 and GHA007 may be false positives for private repositories.
- The list of actions that legitimately need `contents: write` is short and hand-written.
- GHA001 cannot check whether a SHA really belongs to the named repository; that needs network access.
- Expressions in fields other than `run:` and `github-script`'s `script` are not checked for injection.

## Reference

- GitHub Docs, "Security hardening for GitHub Actions" (read 2026-12-05):
  https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions

## Development

```
python -m pip install -e ".[dev]"
ruff check .
pytest -q
```

MIT license, copyright chasebuilds.

## Related projects

- [osv-lockcheck](https://github.com/chasebuilds/osv-lockcheck): lockfile vulnerability checker
- [sbom-diff](https://github.com/chasebuilds/sbom-diff): SBOM comparison between releases
- [dockerfile-lint](https://github.com/chasebuilds/dockerfile-lint): offline Dockerfile and .dockerignore security linter
