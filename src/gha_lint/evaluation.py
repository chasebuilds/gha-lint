"""Synthetic evaluation corpus and per-rule precision/recall.

Every case is a small workflow or action with expectations written as comments:

    # expect: GHA004 GHA010       a finding of each rule is expected on this line
    // expect: GHA004             same, for JavaScript inside github-script
    # expect-anywhere: GHA900     expected somewhere in the file (no line check)

Categories: positive (planted issue), safe (the fixed equivalent), hard (tricky
syntax or a mitigation the linter must notice), gap (a real issue the rules are
known to miss; kept so recall is not overstated).

The same person wrote these templates and the rules, so the numbers measure
consistency with the author's own understanding, not real-world accuracy.
"""

from __future__ import annotations

import random
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .engine import lint_text
from .model import RULES

ORGS = ("acme-widgets", "northwind-tools", "contoso-ci", "fabrikam-labs", "tailspin-dev", "globex-build", "initech-ops")
ACTIONS = ("setup-toolkit", "deploy-action", "lint-runner", "release-bot", "notify-chat", "bundle-size")
SECRETS = ("DEPLOY_TOKEN", "NPM_TOKEN", "PREVIEW_KEY", "CHAT_WEBHOOK", "REGISTRY_PASSWORD")
JOBS = ("build", "test", "check", "verify", "ci")

PERM = "permissions:\n  contents: read\n"

# (template id, category, file kind, text). Tokens <org> <act> <ver> <sha> <sha7> <secret> <job> <digest>.
TEMPLATES: list[tuple[str, str, str, str]] = [
    # ---- GHA001 pinning
    ("pin-tag", "positive", "workflow", """name: build
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: <org>/<act>@v<ver>  # expect: GHA001
"""),
    ("pin-branch", "positive", "workflow", """name: build
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - uses: <org>/<act>@main  # expect: GHA001
"""),
    ("pin-reusable-branch", "positive", "workflow", """name: call shared
on: push
""" + PERM + """jobs:
  call:
    uses: <org>/shared-workflows/.github/workflows/build.yml@main  # expect: GHA001
"""),
    ("pin-short-sha", "positive", "workflow", """name: build
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - uses: <org>/<act>@<sha7>  # expect: GHA001
"""),
    ("pin-full-sha", "safe", "workflow", """name: build
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: <org>/<act>@<sha>  # v<ver>
"""),
    ("pin-local-action", "safe", "workflow", """name: build
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ./.github/actions/<act>
"""),
    ("pin-subpath-sha", "hard", "workflow", """name: build
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - uses: <org>/monorepo-actions/tools/<act>@<sha>
      - uses: <org>/monorepo-actions/tools/<act>@v<ver>  # expect: GHA001
"""),
    # ---- GHA002 / GHA003 privileged checkout
    ("prt-checkout-head", "positive", "workflow", """name: pr tests
on: pull_request_target
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}  # expect: GHA002
      - run: npm ci && npm test
"""),
    ("prt-checkout-secrets", "positive", "workflow", """name: preview
on:
  pull_request_target:
    types: [opened, synchronize]
""" + PERM + """jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.ref }}  # expect: GHA002
          repository: ${{ github.event.pull_request.head.repo.full_name }}
      - run: ./scripts/deploy-preview.sh
        env:
          PREVIEW_TOKEN: ${{ secrets.<secret> }}  # expect: GHA003
"""),
    ("wfrun-checkout-head", "positive", "workflow", """name: after ci
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
""" + PERM + """jobs:
  report:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.workflow_run.head_sha }}  # expect: GHA002
      - run: make report
"""),
    ("prt-label-gate", "hard", "workflow", """name: e2e
on:
  pull_request_target:
    types: [labeled]
""" + PERM + """jobs:
  e2e:
    if: contains(github.event.pull_request.labels.*.name, 'safe-to-test')
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}  # expect: GHA002
      - run: make e2e
"""),
    ("comment-gh-pr-checkout", "hard", "workflow", """name: bench on comment
on:
  issue_comment:
    types: [created]
""" + PERM + """jobs:
  bench:
    if: github.event.issue.pull_request && contains(github.event.comment.body, '/bench')
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: |
          gh pr checkout ${{ github.event.issue.number }}  # expect: GHA002
          make bench
        env:
          GH_TOKEN: ${{ github.token }}
"""),
    ("prt-checkout-base", "safe", "workflow", """name: label
on: pull_request_target
permissions:
  contents: read
jobs:
  label:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/labeler@v5
"""),
    ("pr-checkout-head", "safe", "workflow", """name: pr
on: pull_request
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: make test
"""),
    ("prt-same-repo-guard", "hard", "workflow", """name: preview
on: pull_request_target
""" + PERM + """jobs:
  preview:
    if: github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: ./deploy-preview.sh
        env:
          TOKEN: ${{ secrets.<secret> }}
"""),
    # ---- GHA004 script injection
    ("inj-issue-title", "positive", "workflow", """name: triage
on:
  issues:
    types: [opened]
""" + PERM + """jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "New issue: ${{ github.event.issue.title }}"  # expect: GHA004
"""),
    ("inj-github-script", "positive", "workflow", """name: reply
on: issue_comment
""" + PERM + """jobs:
  reply:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/github-script@v7
        with:
          script: |
            const body = `${{ github.event.comment.body }}`;  // expect: GHA004
            core.info(body.length.toString());
"""),
    ("inj-head-ref", "positive", "workflow", """name: branch check
on: pull_request
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "checking branch"
          ./check-branch.sh "${{ github.head_ref }}"  # expect: GHA004
"""),
    ("inj-commit-message", "positive", "workflow", """name: changelog
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: echo '${{ github.event.head_commit.message }}' >> notes.txt  # expect: GHA004
"""),
    ("inj-tojson-object", "positive", "workflow", """name: dump
on:
  issues:
    types: [opened]
""" + PERM + """jobs:
  dump:
    runs-on: ubuntu-latest
    steps:
      - run: echo '${{ toJSON(github.event.issue) }}' > issue.json  # expect: GHA004
"""),
    ("inj-split-lines", "hard", "workflow", """name: pr title
on: pull_request
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "${{  # expect: GHA004
            github.event.pull_request.title
          }}"
"""),
    ("inj-folded-scalar", "hard", "workflow", """name: pr body
on: pull_request
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: >
          echo
          "${{ github.event.pull_request.body }}"  # expect: GHA004
"""),
    ("inj-bracket-syntax", "hard", "workflow", """name: pr body
on: pull_request
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event['pull_request']['body'] }}"  # expect: GHA004
"""),
    ("inj-env-expr", "hard", "workflow", """name: pr title
on: pull_request
""" + PERM + """env:
  PR_TITLE: ${{ github.event.pull_request.title }}
jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ env.PR_TITLE }}"  # expect: GHA004
"""),
    ("inj-matrix", "hard", "workflow", """name: matrix
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        msg: ["${{ github.event.head_commit.message }}"]
    steps:
      - run: echo "${{ matrix.msg }}"  # expect: GHA004
"""),
    ("inj-reusable-event", "hard", "workflow", """name: reusable lint
on:
  workflow_call:
    inputs:
      level:
        type: string
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Linting ${{ github.event.pull_request.title }} at ${{ inputs.level }}"  # expect: GHA004
"""),
    ("inj-via-env-var", "safe", "workflow", """name: triage
on:
  issues:
    types: [opened]
""" + PERM + """jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "New issue: $TITLE"
        env:
          TITLE: ${{ github.event.issue.title }}
"""),
    ("inj-issue-number", "safe", "workflow", """name: triage
on:
  issues:
    types: [opened]
""" + PERM + """jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - run: echo "Issue ${{ github.event.issue.number }} by ${{ github.actor }}"
"""),
    ("inj-boolean-only", "hard", "workflow", """name: triage
on:
  issues:
    types: [opened]
""" + PERM + """jobs:
  triage:
    runs-on: ubuntu-latest
    steps:
      - run: echo "is bug ${{ contains(github.event.issue.title, 'bug') }}"
      - run: echo "is long ${{ github.event.issue.title == 'x' }}"
"""),
    ("inj-in-if-only", "safe", "workflow", """name: deploy on comment
on: issue_comment
""" + PERM + """jobs:
  deploy:
    if: startsWith(github.event.comment.body, '/deploy')
    runs-on: ubuntu-latest
    steps:
      - run: echo "deploy requested"
"""),
    ("inj-step-output-gap", "gap", "workflow", """name: meta
on:
  issues:
    types: [opened]
""" + PERM + """jobs:
  meta:
    runs-on: ubuntu-latest
    steps:
      - id: meta
        run: echo "title=$TITLE" >> "$GITHUB_OUTPUT"
        env:
          TITLE: ${{ github.event.issue.title }}
      - run: echo "${{ steps.meta.outputs.title }}"  # expect: GHA004
"""),
    # ---- GHA005 / GHA006 permissions
    ("perm-missing", "positive", "workflow", """name: ci
on: push
jobs:  # expect: GHA005
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: make
"""),
    ("perm-write-all", "positive", "workflow", """name: ci
on: push
permissions: write-all  # expect: GHA006
jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: make
"""),
    ("perm-top-write", "positive", "workflow", """name: ci
on: push
permissions:
  contents: write  # expect: GHA006
  pull-requests: read
jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: make
"""),
    ("perm-job-unused-write", "positive", "workflow", """name: ci
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    permissions:
      contents: write  # expect: GHA006
    steps:
      - uses: actions/checkout@v4
      - run: make build
"""),
    ("perm-job-write-push", "safe", "workflow", """name: bump
on: workflow_dispatch
""" + PERM + """jobs:
  bump:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@v4
      - run: |
          ./bump-version.sh
          git push origin HEAD
"""),
    ("perm-all-jobs-set", "safe", "workflow", """name: ci
on: push
jobs:
  <job>:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - run: make
"""),
    ("perm-read-all", "safe", "workflow", """name: ci
on: push
permissions: read-all
jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: make
"""),
    ("perm-unknown-release-action-gap", "gap", "workflow", """name: release
on:
  push:
    tags: ["v*"]
""" + PERM + """jobs:
  release:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@v4
      # This third-party action creates a GitHub release, so the write scope is needed.
      # gha-lint cannot know that; the expected result is no finding.
      - uses: <org>/publish-release@<sha>
"""),
    # ---- GHA007 self-hosted
    ("sh-private-repo-gap", "gap", "workflow", """name: pr
# Private repository: only members can open pull requests, so this is acceptable.
# The linter cannot see repository visibility offline; the expected result is no finding.
on: pull_request
""" + PERM + """jobs:
  <job>:
    runs-on: [self-hosted, linux]
    steps:
      - run: make test
"""),
    ("sh-pull-request", "positive", "workflow", """name: pr
on: pull_request
""" + PERM + """jobs:
  <job>:
    runs-on: [self-hosted, linux, x64]  # expect: GHA007
    steps:
      - run: make test
"""),
    ("sh-matrix", "hard", "workflow", """name: pr
on: [push, pull_request]
""" + PERM + """jobs:
  <job>:
    strategy:
      matrix:
        runner: [ubuntu-latest, self-hosted]
    runs-on: ${{ matrix.runner }}  # expect: GHA007
    steps:
      - run: make test
"""),
    ("sh-quoted-on-key", "hard", "workflow", """name: pr
"on":
  pull_request:
    branches: [main]
""" + PERM + """jobs:
  <job>:
    runs-on: self-hosted  # expect: GHA007
    steps:
      - run: make test
"""),
    ("sh-push-only", "safe", "workflow", """name: nightly
on:
  push:
    branches: [main]
  schedule:
    - cron: "0 3 * * *"
""" + PERM + """jobs:
  <job>:
    runs-on: [self-hosted, gpu]
    steps:
      - run: make train
"""),
    # ---- GHA008 secrets in fork-reachable trigger
    ("prt-secret-no-checkout", "positive", "workflow", """name: notify
on: pull_request_target
""" + PERM + """jobs:
  notify:
    runs-on: ubuntu-latest
    steps:
      - run: |
          curl -sS -X POST -H "Authorization: Bearer $HOOK" https://hooks.example.com/pr
        env:
          HOOK: ${{ secrets.<secret> }}  # expect: GHA008
"""),
    ("push-secret", "safe", "workflow", """name: deploy
on:
  push:
    branches: [main]
""" + PERM + """jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: ./deploy.sh
        env:
          TOKEN: ${{ secrets.<secret> }}
"""),
    ("wfrun-fork-guard", "hard", "workflow", """name: after ci
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
""" + PERM + """jobs:
  upload:
    if: github.event.workflow_run.head_repository.fork == false
    runs-on: ubuntu-latest
    steps:
      - run: ./upload-coverage.sh
        env:
          TOKEN: ${{ secrets.<secret> }}
"""),
    # ---- GHA009 secrets: inherit
    ("inherit-external", "positive", "workflow", """name: deploy
on:
  push:
    branches: [main]
""" + PERM + """jobs:
  deploy:
    uses: <org>/deploy-workflows/.github/workflows/deploy.yml@<sha>
    secrets: inherit  # expect: GHA009
"""),
    ("inherit-local", "safe", "workflow", """name: deploy
on:
  push:
    branches: [main]
""" + PERM + """jobs:
  deploy:
    uses: ./.github/workflows/deploy.yml
    secrets: inherit
"""),
    ("inherit-explicit", "safe", "workflow", """name: deploy
on:
  push:
    branches: [main]
""" + PERM + """jobs:
  deploy:
    uses: <org>/deploy-workflows/.github/workflows/deploy.yml@<sha>
    secrets:
      token: ${{ secrets.<secret> }}
"""),
    # ---- GHA010 GITHUB_ENV / GITHUB_PATH
    ("env-direct", "positive", "workflow", """name: env
on:
  issues:
    types: [opened]
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: echo "TITLE=${{ github.event.issue.title }}" >> "$GITHUB_ENV"  # expect: GHA004 GHA010
"""),
    ("env-tainted-var", "positive", "workflow", """name: env
on: pull_request
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: echo "BRANCH=$HEAD" >> $GITHUB_ENV  # expect: GHA010
        env:
          HEAD: ${{ github.head_ref }}
"""),
    ("env-pwsh", "positive", "workflow", """name: env
on: pull_request
""" + PERM + """jobs:
  <job>:
    runs-on: windows-latest
    steps:
      - shell: pwsh
        run: |
          "PR_BODY=$env:BODY" | Out-File -FilePath $env:GITHUB_ENV -Append  # expect: GHA010
        env:
          BODY: ${{ github.event.pull_request.body }}
"""),
    ("env-path", "positive", "workflow", """name: path
on: pull_request
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: echo "$PWD/$DIR" >> "$GITHUB_PATH"  # expect: GHA010
        env:
          DIR: ${{ github.event.pull_request.head.ref }}
"""),
    ("env-heredoc-group", "hard", "workflow", """name: notes
on: issue_comment
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: |
          {
            echo "NOTES<<EOF"
            echo "$NOTES"
            echo "EOF"
          } >> "$GITHUB_ENV"  # expect: GHA010
        env:
          NOTES: ${{ github.event.comment.body }}
"""),
    ("env-sha", "safe", "workflow", """name: env
on: pull_request
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: echo "SHORT_SHA=${GITHUB_SHA::7}" >> "$GITHUB_ENV"
      - run: echo "RUN=${{ github.run_id }}" >> "$GITHUB_ENV"
"""),
    ("env-reassign-gap", "gap", "workflow", """name: env
on:
  issues:
    types: [opened]
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: |
          T="$TITLE"
          echo "T=$T" >> "$GITHUB_ENV"  # expect: GHA010
        env:
          TITLE: ${{ github.event.issue.title }}
"""),
    # ---- GHA011 unsecure commands
    ("unsecure-env", "positive", "workflow", """name: legacy
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    env:
      ACTIONS_ALLOW_UNSECURE_COMMANDS: true  # expect: GHA011
    steps:
      - run: make
"""),
    ("unsecure-set-env", "positive", "workflow", """name: legacy
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: echo "::set-env name=MODE::release"  # expect: GHA011
"""),
    ("unsecure-false", "safe", "workflow", """name: legacy
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    env:
      ACTIONS_ALLOW_UNSECURE_COMMANDS: "false"
    steps:
      - run: make
"""),
    # ---- GHA012 cache poisoning
    ("cache-prt", "positive", "workflow", """name: pr lint
on: pull_request_target
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/cache@v4  # expect: GHA012
        with:
          path: ~/.npm
          key: npm-${{ hashFiles('package-lock.json') }}
"""),
    ("cache-setup-node", "positive", "workflow", """name: pr lint
on: pull_request_target
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4  # expect: GHA012
        with:
          node-version: 22
          cache: npm
"""),
    ("cache-setup-go-head", "hard", "workflow", """name: pr build
on: pull_request_target
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}  # expect: GHA002
      - uses: actions/setup-go@v5  # expect: GHA012
        with:
          go-version: "1.23"
"""),
    ("cache-pr", "safe", "workflow", """name: pr
on: pull_request
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/cache@v4
        with:
          path: ~/.npm
          key: npm-${{ hashFiles('package-lock.json') }}
"""),
    ("cache-restore-only", "safe", "workflow", """name: pr lint
on: pull_request_target
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/cache/restore@v4
        with:
          path: ~/.npm
          key: npm-${{ hashFiles('package-lock.json') }}
      - uses: actions/setup-go@v5
        with:
          go-version: "1.23"
          cache: false
"""),
    # ---- GHA013 containers
    ("img-job-tag", "positive", "workflow", """name: c
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    container: node:<ver>  # expect: GHA013
    steps:
      - run: npm test
"""),
    ("img-service-untagged", "positive", "workflow", """name: c
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    services:
      redis:
        image: redis  # expect: GHA013
    steps:
      - run: make itest
"""),
    ("img-docker-step", "positive", "workflow", """name: c
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - uses: docker://registry.example.com/tools/linter:latest  # expect: GHA013
"""),
    ("img-digest", "safe", "workflow", """name: c
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    container:
      image: node:<ver>@sha256:<digest>
    services:
      db:
        image: registry.example.com/postgres@sha256:<digest>
    steps:
      - run: npm test
"""),
    # ---- GHA014 curl | bash
    ("curl-bash", "positive", "workflow", """name: tools
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: curl -fsSL https://get.example.com/install.sh | bash  # expect: GHA014
"""),
    ("curl-process-sub", "positive", "workflow", """name: tools
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: bash <(curl -s https://tools.example.com/setup.sh)  # expect: GHA014
"""),
    ("curl-pwsh-iex", "positive", "workflow", """name: tools
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: windows-latest
    steps:
      - shell: pwsh
        run: iwr https://tools.example.com/install.ps1 -UseBasicParsing | iex  # expect: GHA014
"""),
    ("curl-sudo", "hard", "workflow", """name: tools
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: |
          set -eu
          curl -fsSL https://deb.example.com/setup_22.x | sudo -E bash -  # expect: GHA014
"""),
    ("curl-verified", "safe", "workflow", """name: tools
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - run: |
          curl -fsSLo install.sh https://get.example.com/install.sh
          echo "0123abcd  install.sh" | sha256sum -c -
          bash install.sh
          curl -sSf https://api.example.com/status | jq .
"""),
    # ---- composite action
    ("action-composite", "positive", "action", """name: Comment helper
description: Posts a summary
inputs:
  level:
    description: verbosity
runs:
  using: composite
  steps:
    - uses: <org>/<act>@v<ver>  # expect: GHA001
    - shell: bash
      run: echo "Head ref is ${{ github.head_ref }}"  # expect: GHA004
"""),
    ("action-composite-safe", "safe", "action", """name: Comment helper
description: Posts a summary
runs:
  using: composite
  steps:
    - uses: <org>/<act>@<sha>
    - shell: bash
      run: echo "Head ref is $HEAD_REF"
      env:
        HEAD_REF: ${{ github.head_ref }}
"""),
    ("action-docker-image", "positive", "action", """name: Lint
description: Runs the linter image
runs:
  using: docker
  image: docker://registry.example.com/lint:<ver>  # expect: GHA013
"""),
    # ---- suppressions
    ("suppress-with-reason", "hard", "workflow", """name: build
on: push
""" + PERM + """jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      - uses: <org>/<act>@v<ver>  # gha-lint: ignore[GHA001] vendor tags are immutable by contract
"""),
    ("suppress-no-reason", "hard", "workflow", """name: build
on: push
""" + PERM + """# expect-anywhere: GHA900
jobs:
  <job>:
    runs-on: ubuntu-latest
    steps:
      # gha-lint: ignore[GHA001]
      - uses: <org>/<act>@v<ver>  # expect: GHA001
"""),
]

_EXPECT_LINE = re.compile(r"(?:#|//)\s*expect:\s*([A-Z0-9 ,]+)")
_EXPECT_ANY = re.compile(r"#\s*expect-anywhere:\s*([A-Z0-9 ,]+)")


@dataclass
class Case:
    name: str
    template: str
    category: str
    kind: str
    text: str
    expected_lines: list[tuple[str, int]] = field(default_factory=list)
    expected_any: list[str] = field(default_factory=list)

    @property
    def filename(self) -> str:
        return "action.yml" if self.kind == "action" else f".github/workflows/{self.template}.yml"


def _fill(text: str, r: random.Random) -> str:
    sha = "".join(r.choice("0123456789abcdef") for _ in range(40))
    digest = "".join(r.choice("0123456789abcdef") for _ in range(64))
    subs = {
        "<org>": r.choice(ORGS),
        "<act>": r.choice(ACTIONS),
        "<ver>": str(r.randint(1, 24)),
        "<sha7>": sha[:7],
        "<sha>": sha,
        "<digest>": digest,
        "<secret>": r.choice(SECRETS),
        "<job>": r.choice(JOBS),
    }
    for k, v in subs.items():
        text = text.replace(k, v)
    return text


def _parse_expect(case: Case) -> Case:
    for i, line in enumerate(case.text.splitlines(), 1):
        m = _EXPECT_ANY.search(line)
        if m:
            case.expected_any += m.group(1).replace(",", " ").split()
            continue
        m = _EXPECT_LINE.search(line)
        if m:
            case.expected_lines += [(rid, i) for rid in m.group(1).replace(",", " ").split()]
    return case


def build_corpus(seed: int = 7, variants: int = 3) -> list[Case]:
    r = random.Random(seed)
    cases = []
    for tid, cat, kind, text in TEMPLATES:
        for v in range(variants):
            cases.append(_parse_expect(Case(f"{tid}-{v + 1}", tid, cat, kind, _fill(text, r))))
    return cases


@dataclass
class RuleScore:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    line_hits: int = 0
    line_total: int = 0

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None


def evaluate(cases: list[Case]) -> dict:
    scores: dict[str, RuleScore] = {rid: RuleScore() for rid in RULES if rid != "GHA000"}
    misses: list[str] = []
    errors: list[str] = []
    for case in cases:
        found = [f for f in lint_text(case.text, case.filename) if not f.suppressed]
        if any(f.rule_id == "GHA000" for f in found):
            errors.append(case.name)
            continue
        exp = Counter([rid for rid, _ in case.expected_lines] + case.expected_any)
        got = Counter(f.rule_id for f in found)
        for rid in set(exp) | set(got):
            s = scores.setdefault(rid, RuleScore())
            tp = min(exp[rid], got[rid])
            s.tp += tp
            s.fp += got[rid] - tp
            s.fn += exp[rid] - tp
            if got[rid] != exp[rid] and case.name.endswith("-1"):
                misses.append(f"{case.template} ({case.category}): {rid} expected {exp[rid]}, got {got[rid]}")
        lines_by_rule: dict[str, set[int]] = {}
        for f in found:
            lines_by_rule.setdefault(f.rule_id, set()).add(f.line)
        for rid, line in case.expected_lines:
            if got[rid]:
                scores[rid].line_total += 1
                scores[rid].line_hits += line in lines_by_rule.get(rid, set())
    total = RuleScore()
    for s in scores.values():
        total.tp += s.tp
        total.fp += s.fp
        total.fn += s.fn
        total.line_hits += s.line_hits
        total.line_total += s.line_total
    return {
        "cases": len(cases),
        "templates": len({c.template for c in cases}),
        "by_category": dict(Counter(c.category for c in cases)),
        "scores": scores,
        "total": total,
        "misses": misses,
        "errors": errors,
    }


def _fmt(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.2f}"


def report_rows(result: dict) -> list[list[str]]:
    rows = []
    for rid, s in sorted(result["scores"].items()):
        if s.tp + s.fp + s.fn == 0:
            continue
        line_acc = f"{s.line_hits}/{s.line_total}" if s.line_total else "n/a"
        rows.append([rid, RULES[rid].name, str(s.tp), str(s.fp), str(s.fn), _fmt(s.precision), _fmt(s.recall), line_acc])
    t = result["total"]
    rows.append(["all", "", str(t.tp), str(t.fp), str(t.fn), _fmt(t.precision), _fmt(t.recall), f"{t.line_hits}/{t.line_total}"])
    return rows


HEADER = ["rule", "name", "TP", "FP", "FN", "precision", "recall", "line match"]


def to_text(result: dict) -> str:
    rows = [HEADER] + report_rows(result)
    widths = [max(len(r[i]) for r in rows) for i in range(len(HEADER))]
    out = [
        f"{result['cases']} cases from {result['templates']} templates "
        + ", ".join(f"{k} {v}" for k, v in sorted(result["by_category"].items())),
        "",
    ]
    out += ["  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip() for r in rows]
    if result["misses"]:
        out += ["", "Mismatches (first variant of each template):"] + [f"  {m}" for m in result["misses"]]
    if result["errors"]:
        out += ["", "Cases that failed to parse: " + ", ".join(result["errors"])]
    return "\n".join(out) + "\n"


def to_markdown(result: dict) -> str:
    rows = report_rows(result)
    out = ["| " + " | ".join(HEADER) + " |", "|" + "---|" * len(HEADER)]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    if result["misses"]:
        out += ["", "Mismatches (first variant of each template):", ""] + [f"- {m}" for m in result["misses"]]
    return "\n".join(out) + "\n"


def to_json_obj(result: dict) -> dict:
    return {
        "cases": result["cases"],
        "templates": result["templates"],
        "by_category": result["by_category"],
        "rules": {
            rid: {
                "tp": s.tp,
                "fp": s.fp,
                "fn": s.fn,
                "precision": s.precision,
                "recall": s.recall,
                "line_hits": s.line_hits,
                "line_total": s.line_total,
            }
            for rid, s in sorted(result["scores"].items())
            if s.tp + s.fp + s.fn
        },
        "misses": result["misses"],
        "errors": result["errors"],
    }


def write_corpus(cases: list[Case], out_dir: Path) -> int:
    for c in cases:
        target = out_dir / c.name / Path(c.filename)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(c.text, encoding="utf-8", newline="\n")
    return len(cases)
