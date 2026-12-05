"""Data tables the rules read. Kept separate from the rule logic so they can be reviewed and extended.

Patterns are dotted context paths, lowercase. ``*`` matches one path segment
(an index like ``0``, a key, or the ``*`` object filter).
"""

from __future__ import annotations

import re

# Context values an outside contributor can set (titles, bodies, branch names,
# commit messages, author names). Interpolating them into a script lets the
# contributor write shell code.
UNTRUSTED_LEAVES: tuple[str, ...] = (
    "github.event.issue.title",
    "github.event.issue.body",
    "github.event.pull_request.title",
    "github.event.pull_request.body",
    "github.event.pull_request.head.ref",
    "github.event.pull_request.head.label",
    "github.event.pull_request.head.repo.default_branch",
    "github.event.pull_request.head.repo.description",
    "github.event.comment.body",
    "github.event.review.body",
    "github.event.review_comment.body",
    "github.event.discussion.title",
    "github.event.discussion.body",
    "github.event.pages.*.page_name",
    "github.event.commits.*.message",
    "github.event.commits.*.author.email",
    "github.event.commits.*.author.name",
    "github.event.head_commit.message",
    "github.event.head_commit.author.email",
    "github.event.head_commit.author.name",
    "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_commit.message",
    "github.event.workflow_run.head_commit.author.email",
    "github.event.workflow_run.head_commit.author.name",
    "github.event.workflow_run.pull_requests.*.head.ref",
    "github.head_ref",
)

# Whole objects that contain untrusted fields (for example ``toJSON(github.event.issue)``).
# Matched only when the path ends there, so ``github.event.issue.number`` is not flagged.
UNTRUSTED_OBJECTS: tuple[str, ...] = (
    "github.event",
    "github.event.issue",
    "github.event.pull_request",
    "github.event.pull_request.head",
    "github.event.comment",
    "github.event.review",
    "github.event.review_comment",
    "github.event.discussion",
    "github.event.head_commit",
    "github.event.commits",
    "github.event.workflow_run",
    "github.event.workflow_run.head_commit",
)

# Triggers that run with the base repository's secrets and a write token while
# reacting to content from forks or outside users.
PRIVILEGED_TRIGGERS = frozenset({"pull_request_target", "workflow_run", "issue_comment"})

# Triggers reachable from forks where secrets are available (subset of the above).
FORK_SECRET_TRIGGERS = frozenset({"pull_request_target", "workflow_run"})

# Triggers any outside user can fire on a public repository.
PUBLIC_TRIGGERS = frozenset(
    {
        "pull_request",
        "pull_request_target",
        "pull_request_review",
        "pull_request_review_comment",
        "issue_comment",
        "issues",
        "discussion",
        "discussion_comment",
        "fork",
        "watch",
    }
)

# Owners whose actions are not required to be SHA-pinned by default (GitHub's own).
DEFAULT_ALLOWED_OWNERS: tuple[str, ...] = ("actions", "github")

# Actions and commands that plausibly need ``contents: write``.
CONTENTS_WRITE_ACTIONS: tuple[str, ...] = (
    "softprops/action-gh-release",
    "ncipollo/release-action",
    "actions/create-release",
    "actions/upload-release-asset",
    "stefanzweifel/git-auto-commit-action",
    "endbug/add-and-commit",
    "peter-evans/create-pull-request",
    "peaceiris/actions-gh-pages",
    "jamesives/github-pages-deploy-action",
    "googleapis/release-please-action",
    "google-github-actions/release-please-action",
    "changesets/action",
    "actions/github-script",
)
CONTENTS_WRITE_COMMANDS = re.compile(
    r"\bgit\s+push\b|\bgh\s+release\b|\bgit\s+tag\b|\bgh\s+api\b|\bgh\s+pr\s+(create|merge)\b|\bnpm\s+version\b",
    re.I,
)

# Actions that write a cache. ``actions/cache/restore`` only reads, so it is not listed.
CACHE_ACTIONS: tuple[str, ...] = ("actions/cache", "actions/cache/save", "swatinem/rust-cache")
# setup-* actions that write a cache when a ``cache`` input is given.
SETUP_CACHE_ACTIONS: tuple[str, ...] = (
    "actions/setup-node",
    "actions/setup-python",
    "actions/setup-java",
    "actions/setup-dotnet",
)
# setup-* actions that cache by default unless ``cache: false``.
SETUP_CACHE_DEFAULT_ON: tuple[str, ...] = ("actions/setup-go",)


def _compile(path: str, leaf: bool) -> re.Pattern[str]:
    body = re.escape(path).replace(r"\*", r"[\w*-]+")
    tail = r"(?![\w-])" if leaf else r"(?![\w.\[-])"
    return re.compile(r"(?<![\w.])" + body + tail)


UNTRUSTED_RES: tuple[re.Pattern[str], ...] = tuple(
    [_compile(p, True) for p in UNTRUSTED_LEAVES] + [_compile(p, False) for p in UNTRUSTED_OBJECTS]
)
