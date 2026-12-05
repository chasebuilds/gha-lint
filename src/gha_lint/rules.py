"""The checks. Each check reads a Ctx and calls ctx.add(...)."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from .contexts import (
    CACHE_ACTIONS,
    CONTENTS_WRITE_ACTIONS,
    CONTENTS_WRITE_COMMANDS,
    DEFAULT_ALLOWED_OWNERS,
    FORK_SECRET_TRIGGERS,
    PRIVILEGED_TRIGGERS,
    PUBLIC_TRIGGERS,
    SETUP_CACHE_ACTIONS,
    SETUP_CACHE_DEFAULT_ON,
)
from .expressions import SECRET_RE, iter_expressions, normalize, text_has_untrusted, untrusted_refs
from .model import RULES, Finding
from .yamlmarks import MDict, locate


@dataclass
class Options:
    allowed_owners: tuple[str, ...] = DEFAULT_ALLOWED_OWNERS
    repo: str | None = None
    select: frozenset[str] | None = None
    ignore: frozenset[str] = frozenset()


@dataclass
class StepInfo:
    job_id: str | None
    job: dict
    step: dict
    env: frozenset[str]
    matrix: frozenset[str]


@dataclass
class Ctx:
    path: str
    text: str
    doc: MDict
    kind: str  # "workflow" or "action"
    options: Options
    findings: list[Finding] = field(default_factory=list)
    triggers: frozenset[str] = frozenset()
    dangerous: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.kind == "workflow":
            self.triggers = get_triggers(self.doc)
            if self.triggers & PRIVILEGED_TRIGGERS:
                for jid, job in self.jobs():
                    if is_guarded(job):
                        continue
                    hits = []
                    for st in steps_of(job):
                        if is_guarded(st):
                            continue
                        hit = dangerous_checkout(st)
                        if hit:
                            hits.append(hit)
                    if hits:
                        self.dangerous[jid] = hits

    def add(self, rule_id: str, where, message: str, severity: str | None = None, job: str | None = None):
        if isinstance(where, tuple):
            line, col = where
        else:
            line, col = getattr(where, "line", 1) or 1, getattr(where, "col", 1) or 1
        self.findings.append(
            Finding(rule_id, severity or RULES[rule_id].severity, message, self.path, line, col, job)
        )

    def jobs(self) -> Iterator[tuple[str, MDict]]:
        jobs = self.doc.get("jobs") if self.kind == "workflow" else None
        if isinstance(jobs, dict):
            for jid, job in jobs.items():
                if isinstance(job, dict):
                    yield jid, job

    def steps(self) -> Iterator[StepInfo]:
        wenv = taint_env(self.doc.get("env"), frozenset(), frozenset())
        if self.kind == "action":
            runs = self.doc.get("runs")
            for st in steps_of(runs if isinstance(runs, dict) else {}):
                yield StepInfo(None, {}, st, taint_env(st.get("env"), wenv, frozenset()), frozenset())
            return
        for jid, job in self.jobs():
            mt, _ = matrix_info(job)
            jenv = taint_env(job.get("env"), wenv, mt)
            for st in steps_of(job):
                yield StepInfo(jid, job, st, taint_env(st.get("env"), jenv, mt), mt)


# ---------------------------------------------------------------- helpers


def get_triggers(doc: dict) -> frozenset[str]:
    on = doc.get("on")
    if on is None:
        on = doc.get("true") or doc.get("True")
    if isinstance(on, str):
        return frozenset({on.strip()})
    if isinstance(on, list):
        return frozenset(str(x).strip() for x in on)
    if isinstance(on, dict):
        return frozenset(on.keys())
    return frozenset()


def steps_of(container) -> list[MDict]:
    steps = container.get("steps") if isinstance(container, dict) else None
    return [s for s in steps if isinstance(s, dict)] if isinstance(steps, list) else []


def walk_strings(obj) -> Iterator[str]:
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from walk_strings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from walk_strings(v)


def taint_env(envmap, inherited: frozenset[str], matrix: frozenset[str]) -> frozenset[str]:
    if not isinstance(envmap, dict):
        return inherited
    out = set(inherited)
    for k, v in envmap.items():
        if isinstance(v, str) and text_has_untrusted(v, frozenset(out), matrix):
            out.add(str(k).lower())
    return frozenset(out)


def matrix_info(job: dict) -> tuple[frozenset[str], dict[str, list[str]]]:
    """Return (tainted matrix keys, values per key). '*' means the whole matrix is tainted."""
    strategy = job.get("strategy")
    m = strategy.get("matrix") if isinstance(strategy, dict) else None
    values: dict[str, list[str]] = {}
    if isinstance(m, str):
        return (frozenset({"*"}) if text_has_untrusted(m) else frozenset()), values
    if not isinstance(m, dict):
        return frozenset(), values
    for k, v in m.items():
        if k in ("include", "exclude") and isinstance(v, list):
            for item in v:
                if isinstance(item, dict):
                    for kk, vv in item.items():
                        values.setdefault(str(kk).lower(), []).extend(walk_strings(vv))
        else:
            values.setdefault(str(k).lower(), []).extend(walk_strings(v))
    tainted = {k for k, vals in values.items() if any(text_has_untrusted(x) for x in vals)}
    return frozenset(tainted), values


_GUARD_RE = re.compile(
    r"head\.repo\.full_name\s*==\s*github\.repository(?![\w.])"
    r"|github\.repository\s*==\s*github\.event\.pull_request\.head\.repo\.full_name"
    r"|head\.repo\.fork\s*==\s*false|!\s*github\.event\.pull_request\.head\.repo\.fork(?![\w.])"
    r"|head\.repo\.fork\s*!=\s*true"
    r"|head_repository\.fork\s*==\s*false|head_repository\.full_name\s*==\s*github\.repository(?![\w.])"
)


def is_guarded(node: dict) -> bool:
    cond = node.get("if")
    return isinstance(cond, str) and bool(_GUARD_RE.search(normalize(cond)))


_CHECKOUT_REF = re.compile(
    r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|github\.event\.workflow_run\.head_(sha|branch)"
    r"|refs/pull/|github\.event\.pull_request\.merge_commit_sha|github\.event\.pull_request\.head\.repo\.full_name"
    r"|github\.event\.workflow_run\.head_repository\.full_name",
)
_RUN_CHECKOUT = re.compile(
    r"\bgh\s+pr\s+checkout\b|\bgit\s+(fetch|checkout|pull)\b[^\n]*(pull/|head\.sha|head_ref|head\.ref|head_sha|head_branch|fetch_head)",
    re.I,
)


def action_name(uses) -> str:
    return str(uses).split("@", 1)[0].strip().lower() if isinstance(uses, str) else ""


def dangerous_checkout(step: dict):
    """Return (string node, offset) where a step checks out pull request code, else None."""
    if action_name(step.get("uses")) == "actions/checkout":
        w = step.get("with")
        if isinstance(w, dict):
            for key in ("ref", "repository"):
                v = w.get(key)
                if isinstance(v, str) and _CHECKOUT_REF.search(normalize(v)):
                    return v, 0
    run = step.get("run")
    if isinstance(run, str):
        m = _RUN_CHECKOUT.search(run)
        if m:
            return run, m.start()
    return None


def first_secret(obj):
    for s in walk_strings(obj):
        m = SECRET_RE.search(s)
        if m:
            return s, m.start()
    return None


# ---------------------------------------------------------------- checks

_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_SHORT_SHA = re.compile(r"[0-9a-f]{7,39}")
_TAG = re.compile(r"v?\d+(\.\d+)*([-+.][\w.-]*)?")
_PIN_NOTE = (
    " Pin a full SHA, and check the SHA is on an upstream tag or branch of {repo}: a SHA alone does not prove that."
)


def _uses_nodes(ctx: Ctx) -> Iterator[tuple[str | None, str]]:
    for jid, job in ctx.jobs():
        if isinstance(job.get("uses"), str):
            yield jid, job["uses"]
    for si in ctx.steps():
        if isinstance(si.step.get("uses"), str):
            yield si.job_id, si.step["uses"]


def check_pinning(ctx: Ctx) -> None:
    allowed = {o.lower() for o in ctx.options.allowed_owners}
    for jid, uses in _uses_nodes(ctx):
        u = uses.strip()
        if u.startswith(("./", "docker://")) or "${{" in u:
            continue
        if "@" not in u:
            ctx.add("GHA001", uses, f"'{u}' has no @ref, so it cannot be pinned.", "high", jid)
            continue
        target, ref = u.rsplit("@", 1)
        owner = target.split("/", 1)[0].lower()
        if owner in allowed:
            continue
        ref_l = ref.lower()
        repo = "/".join(target.split("/")[:2])
        if _SHA.fullmatch(ref_l):
            continue
        if _SHORT_SHA.fullmatch(ref_l):
            msg, sev = f"'{u}' uses a short SHA; use the full 40-character SHA.", "medium"
        elif _TAG.fullmatch(ref):
            msg, sev = f"'{u}' is pinned to tag '{ref}', which can be moved.", "medium"
        else:
            msg, sev = f"'{u}' tracks branch-like ref '{ref}', which changes on every push.", "high"
        ctx.add("GHA001", uses, msg + _PIN_NOTE.format(repo=repo), sev, jid)


def check_privileged_checkout(ctx: Ctx) -> None:
    trig = ", ".join(sorted(ctx.triggers & PRIVILEGED_TRIGGERS))
    for jid, hits in ctx.dangerous.items():
        for node, off in hits:
            ctx.add(
                "GHA002",
                locate(node, off),
                f"Job '{jid}' checks out pull request code in a privileged workflow ({trig}).",
                job=jid,
            )
        job = ctx.doc["jobs"][jid]
        sec = first_secret(job)
        if sec:
            ctx.add(
                "GHA003",
                locate(*sec),
                f"Job '{jid}' checks out pull request code and also uses secrets ({trig}).",
                job=jid,
            )


def _script_targets(step: dict) -> Iterator[tuple[str, str]]:
    run = step.get("run")
    if isinstance(run, str):
        yield "run", run
    if action_name(step.get("uses")) == "actions/github-script":
        w = step.get("with")
        if isinstance(w, dict) and isinstance(w.get("script"), str):
            yield "github-script", w["script"]


def check_script_injection(ctx: Ctx) -> None:
    for si in ctx.steps():
        for where, text in _script_targets(si.step):
            for off, inner in iter_expressions(text):
                refs = untrusted_refs(inner, si.env, si.matrix)
                if refs:
                    ctx.add(
                        "GHA004",
                        locate(text, off),
                        f"Untrusted {', '.join(refs)} interpolated into {where}; pass it through env and quote it.",
                        job=si.job_id,
                    )


def check_permissions(ctx: Ctx) -> None:
    if ctx.kind != "workflow":
        return
    doc = ctx.doc
    jobs = list(ctx.jobs())
    if "permissions" not in doc and any("permissions" not in j for _, j in jobs):
        where = doc.keypos.get("jobs", (1, 1))
        sev = "low" if ctx.triggers == {"workflow_call"} else None
        ctx.add("GHA005", where, "No top-level permissions: and not every job sets its own.", sev)

    def write_all(perm, pos, jid):
        if isinstance(perm, str) and perm.strip().lower() == "write-all":
            ctx.add("GHA006", pos, "permissions: write-all grants every scope.", "high", jid)
            return True
        return False

    top = doc.get("permissions")
    if not write_all(top, doc.valpos.get("permissions", (1, 1)), None) and isinstance(top, dict):
        writes = [k for k, v in top.items() if str(v).strip().lower() == "write"]
        if writes:
            ctx.add(
                "GHA006",
                top.keypos[writes[0]],
                f"Top-level permissions grant write ({', '.join(writes)}) to every job; move them to the job.",
            )
    for jid, job in jobs:
        perm = job.get("permissions")
        if write_all(perm, job.valpos.get("permissions", (job.line, job.col)), jid):
            continue
        if isinstance(perm, dict) and str(perm.get("contents", "")).strip().lower() == "write":
            if "uses" in job or _needs_contents_write(job):
                continue
            ctx.add(
                "GHA006",
                perm.keypos["contents"],
                f"Job '{jid}' has contents: write but no step appears to push, tag, release or call the API.",
                "low",
                jid,
            )


def _needs_contents_write(job: dict) -> bool:
    for st in steps_of(job):
        name = action_name(st.get("uses"))
        if name in CONTENTS_WRITE_ACTIONS:
            return True
        run = st.get("run")
        if isinstance(run, str) and CONTENTS_WRITE_COMMANDS.search(run):
            return True
        if any(re.search(r"github\.token|secrets\.github_token", normalize(s)) for s in walk_strings(st.get("with"))):
            return True
    return False


def _runner_labels(runs_on, job) -> list[str]:
    if isinstance(runs_on, dict):
        runs_on = runs_on.get("labels", [])
    labels = list(walk_strings(runs_on))
    _, values = matrix_info(job)
    out: list[str] = []
    for lab in labels:
        m = re.search(r"\$\{\{\s*matrix\.([\w-]+)\s*\}\}", lab)
        out.extend(values.get(m.group(1).lower(), []) if m else [lab])
    return out


def check_self_hosted(ctx: Ctx) -> None:
    public = ctx.triggers & PUBLIC_TRIGGERS
    if not public:
        return
    for jid, job in ctx.jobs():
        if "runs-on" not in job:
            continue
        labels = [lab.strip().lower() for lab in _runner_labels(job["runs-on"], job)]
        if "self-hosted" in labels:
            ctx.add(
                "GHA007",
                job.valpos["runs-on"],
                f"Job '{jid}' runs on a self-hosted runner and the workflow runs on {', '.join(sorted(public))}.",
                job=jid,
            )


def check_fork_secrets(ctx: Ctx) -> None:
    if not ctx.triggers & FORK_SECRET_TRIGGERS:
        return
    trig = ", ".join(sorted(ctx.triggers & FORK_SECRET_TRIGGERS))
    for jid, job in ctx.jobs():
        if jid in ctx.dangerous or is_guarded(job) or "uses" in job:
            continue
        hit = first_secret(job.get("env"))
        if hit:
            ctx.add("GHA008", locate(*hit), f"Job '{jid}' exposes secrets in a {trig} workflow.", job=jid)
        for st in steps_of(job):
            if is_guarded(st):
                continue
            hit = first_secret(st)
            if hit:
                ctx.add("GHA008", locate(*hit), f"Step in job '{jid}' uses secrets in a {trig} workflow.", job=jid)


def check_secrets_inherit(ctx: Ctx) -> None:
    repo = (ctx.options.repo or "").lower()
    for jid, job in ctx.jobs():
        uses, sec = job.get("uses"), job.get("secrets")
        if not isinstance(uses, str) or not (isinstance(sec, str) and sec.strip().lower() == "inherit"):
            continue
        u = uses.strip().lower()
        if u.startswith("./"):
            continue
        target = "/".join(u.split("@", 1)[0].split("/")[:2])
        if repo and target == repo:
            continue
        sev = "low" if repo and target.split("/")[0] == repo.split("/")[0] else None
        ctx.add("GHA009", sec, f"Job '{jid}' passes secrets: inherit to external workflow '{uses.strip()}'.", sev, jid)


_ENV_WRITE = re.compile(r"GITHUB_(ENV|PATH)\b")
_WRITE_OP = re.compile(r">>|>|\bOut-File\b|\bAdd-Content\b|\bSet-Content\b|\btee\b", re.I)
_SHELL_VAR = re.compile(r"\$env:([A-Za-z_]\w*)|\$\{?([A-Za-z_]\w*)\}?", re.I)


def check_github_env(ctx: Ctx) -> None:
    for si in ctx.steps():
        run = si.step.get("run")
        if not isinstance(run, str):
            continue
        lines = run.split("\n")
        offset = 0
        for i, line in enumerate(lines):
            start = offset
            offset += len(line) + 1
            if not (_ENV_WRITE.search(line) and _WRITE_OP.search(line)):
                continue
            block = [line]
            stripped = line.lstrip()
            if stripped.startswith(("}", ")")):
                opener = "{" if stripped.startswith("}") else "("
                for j in range(i - 1, max(-1, i - 21), -1):
                    block.insert(0, lines[j])
                    if opener in lines[j]:
                        break
            seg = "\n".join(block)
            bad = text_has_untrusted(seg, si.env, si.matrix)
            for m in _SHELL_VAR.finditer(seg):
                name = (m.group(1) or m.group(2)).lower()
                if name in si.env and name not in ("github_env", "github_path"):
                    bad.append("$" + (m.group(1) or m.group(2)))
            if bad:
                target = "GITHUB_PATH" if "GITHUB_PATH" in line else "GITHUB_ENV"
                ctx.add(
                    "GHA010",
                    locate(run, start + len(line) - len(stripped)),
                    f"Untrusted {', '.join(dict.fromkeys(bad))} written to {target}.",
                    job=si.job_id,
                )


_UNSECURE_RUN = re.compile(r"ACTIONS_ALLOW_UNSECURE_COMMANDS\s*=\s*['\"]?true|::set-env\s|::add-path::", re.I)


def check_unsecure_commands(ctx: Ctx) -> None:
    envs = [(None, ctx.doc.get("env"))]
    envs += [(jid, job.get("env")) for jid, job in ctx.jobs()]
    steps = list(ctx.steps())
    envs += [(si.job_id, si.step.get("env")) for si in steps]
    for jid, env in envs:
        if not isinstance(env, MDict):
            continue
        for k, v in env.items():
            if str(k).upper() == "ACTIONS_ALLOW_UNSECURE_COMMANDS" and str(v).strip().lower() in ("true", "1"):
                ctx.add("GHA011", env.keypos[k], "ACTIONS_ALLOW_UNSECURE_COMMANDS re-enables set-env/add-path.", job=jid)
    for si in steps:
        run = si.step.get("run")
        if isinstance(run, str):
            for m in _UNSECURE_RUN.finditer(run):
                ctx.add("GHA011", locate(run, m.start()), "Deprecated unsecure workflow command enabled or used.", job=si.job_id)


def check_cache_poisoning(ctx: Ctx) -> None:
    if not ctx.triggers & FORK_SECRET_TRIGGERS:
        return
    trig = ", ".join(sorted(ctx.triggers & FORK_SECRET_TRIGGERS))
    for jid, job in ctx.jobs():
        if is_guarded(job):
            continue
        for st in steps_of(job):
            name = action_name(st.get("uses"))
            w = st.get("with") if isinstance(st.get("with"), dict) else {}
            cache_in = str(w.get("cache", "")).strip().lower()
            writes = (
                name in CACHE_ACTIONS
                or (name in SETUP_CACHE_ACTIONS and cache_in not in ("", "false"))
                or (name in SETUP_CACHE_DEFAULT_ON and cache_in != "false")
            )
            if writes and not is_guarded(st):
                sev = "high" if jid in ctx.dangerous else None
                ctx.add("GHA012", st["uses"], f"'{name}' writes a cache in a {trig} workflow.", sev, jid)


def _image_finding(ctx: Ctx, node, what: str, jid) -> None:
    img = str(node).strip()
    if not img or "${{" in img or "@sha256:" in img.lower():
        return
    last = img.rsplit("/", 1)[-1]
    tag = last.split(":", 1)[1] if ":" in last else ""
    if not tag or tag.lower() == "latest":
        ctx.add("GHA013", node, f"{what} image '{img}' has no tag or uses :latest.", "medium", jid)
    else:
        ctx.add("GHA013", node, f"{what} image '{img}' is pinned by tag, not digest.", "low", jid)


def check_containers(ctx: Ctx) -> None:
    for jid, job in ctx.jobs():
        c = job.get("container")
        if isinstance(c, dict):
            c = c.get("image")
        if isinstance(c, str):
            _image_finding(ctx, c, "Job container", jid)
        services = job.get("services")
        if isinstance(services, dict):
            for name, svc in services.items():
                img = svc.get("image") if isinstance(svc, dict) else None
                if isinstance(img, str):
                    _image_finding(ctx, img, f"Service '{name}'", jid)
    for si in ctx.steps():
        u = si.step.get("uses")
        if isinstance(u, str) and u.strip().startswith("docker://"):
            _image_finding(ctx, MStrLike(u, u.strip()[len("docker://") :]), "Step docker://", si.job_id)
    if ctx.kind == "action":
        runs = ctx.doc.get("runs")
        img = runs.get("image") if isinstance(runs, dict) else None
        if isinstance(img, str) and img.strip().startswith("docker://"):
            _image_finding(ctx, MStrLike(img, img.strip()[len("docker://") :]), "Action docker://", None)


class MStrLike(str):
    """A substring that keeps the position of the node it came from."""

    def __new__(cls, node, value: str):
        obj = super().__new__(cls, value)
        obj.line, obj.col = getattr(node, "line", 1), getattr(node, "col", 1)
        return obj


_PIPE_SHELL = [
    re.compile(
        r"\b(curl|wget)\b[^|\n;]*\|\s*(sudo\s+(-\S+\s+)*)?(env\s+)?(ba|z|da|k|fi)?sh\b|\b(curl|wget)\b[^|\n;]*\|\s*(sudo\s+)?(python3?|perl|ruby|node)\b"
    ),
    re.compile(r"\b(ba|z)?sh\s+(-c\s+)?[\"']?(<\(|\$\()\s*(curl|wget)\b"),
    re.compile(
        r"\b(iex|invoke-expression)\b[^\n]*\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b"
        r"|\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]*\|\s*(iex|invoke-expression)\b",
        re.I,
    ),
]


def check_curl_pipe(ctx: Ctx) -> None:
    for si in ctx.steps():
        run = si.step.get("run")
        if not isinstance(run, str):
            continue
        seen: set[int] = set()
        for pat in _PIPE_SHELL:
            for m in pat.finditer(run):
                line_no = run.count("\n", 0, m.start())
                if line_no in seen:
                    continue
                seen.add(line_no)
                ctx.add("GHA014", locate(run, m.start()), "Remote script piped into a shell without verification.", job=si.job_id)


CHECKS = (
    check_pinning,
    check_privileged_checkout,
    check_script_injection,
    check_permissions,
    check_self_hosted,
    check_fork_secrets,
    check_secrets_inherit,
    check_github_env,
    check_unsecure_commands,
    check_cache_poisoning,
    check_containers,
    check_curl_pipe,
)

__all__ = ["CHECKS", "Ctx", "Options"]
