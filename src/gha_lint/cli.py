"""Command line: gha-lint check | rules | eval."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, evaluation, formats
from .contexts import DEFAULT_ALLOWED_OWNERS
from .engine import lint_paths, rule_catalog
from .html_report import to_html
from .model import RULES, SEV_RANK, SEVERITIES
from .rules import Options

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _ids(values: list[str] | None) -> frozenset[str] | None:
    if not values:
        return None
    ids = frozenset(x.strip().upper() for v in values for x in v.split(",") if x.strip())
    unknown = sorted(ids - set(RULES))
    if unknown:
        raise SystemExit(f"gha-lint: unknown rule id(s): {', '.join(unknown)}")
    return ids


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).parent.mkdir(parents=True, exist_ok=True)
        Path(output).write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)


def cmd_check(args: argparse.Namespace) -> int:
    owners = () if args.no_default_allowlist else DEFAULT_ALLOWED_OWNERS
    owners = tuple(owners) + tuple(o.strip() for v in args.allow_owner or [] for o in v.split(",") if o.strip())
    opts = Options(allowed_owners=owners, repo=args.repo, select=_ids(args.select), ignore=_ids(args.ignore) or frozenset())
    res = lint_paths(args.paths, opts)
    if not res.files and not res.errors:
        res.errors.append("no workflow or action files found")
    render = {
        "text": lambda: formats.to_text(res, args.show_suppressed),
        "json": lambda: formats.to_json(res),
        "sarif": lambda: formats.to_sarif(res),
        "markdown": lambda: formats.to_markdown(res, args.show_suppressed),
        "html": lambda: to_html(res),
    }[args.format]
    _emit(render(), args.output)
    if args.output and args.format != "text":
        sys.stderr.write(formats.to_text(res).splitlines()[-1] + f" -> {args.output}\n")
    if res.errors or not res.files or any(f.rule_id == "GHA000" for f in res.active):
        return EXIT_ERROR
    if args.fail_on == "never":
        return EXIT_OK
    threshold = SEV_RANK[args.fail_on]
    return EXIT_FINDINGS if any(SEV_RANK[f.severity] >= threshold for f in res.active) else EXIT_OK


def cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        _emit(json.dumps(rule_catalog(), indent=2) + "\n", None)
    elif args.format == "markdown":
        _emit(formats.rules_markdown(), None)
    else:
        _emit(formats.rules_text(), None)
    return EXIT_OK


def cmd_eval(args: argparse.Namespace) -> int:
    cases = evaluation.build_corpus(seed=args.seed, variants=args.variants)
    if args.write_corpus:
        n = evaluation.write_corpus(cases, Path(args.write_corpus))
        sys.stderr.write(f"wrote {n} cases to {args.write_corpus}\n")
    result = evaluation.evaluate(cases)
    if args.format == "json":
        _emit(json.dumps(evaluation.to_json_obj(result), indent=2) + "\n", args.output)
    elif args.format == "markdown":
        _emit(evaluation.to_markdown(result), args.output)
    else:
        _emit(evaluation.to_text(result), args.output)
    return EXIT_ERROR if result["errors"] else EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="gha-lint", description="Offline security linter for GitHub Actions workflows.")
    p.add_argument("--version", action="version", version=f"gha-lint {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("check", help="lint workflow files, action.yml files or repository directories")
    c.add_argument("paths", nargs="+", help="files or directories (searched for .github/workflows and action.yml)")
    c.add_argument("-f", "--format", choices=["text", "json", "sarif", "markdown", "html"], default="text")
    c.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    c.add_argument(
        "--fail-on",
        choices=[*SEVERITIES, "never"],
        default="low",
        help="exit 1 if an active finding is at or above this severity (default: low)",
    )
    c.add_argument("--select", action="append", help="only run these rule ids (comma separated, repeatable)")
    c.add_argument("--ignore", action="append", help="skip these rule ids (comma separated, repeatable)")
    c.add_argument("--allow-owner", action="append", help="owners whose actions need not be SHA-pinned")
    c.add_argument(
        "--no-default-allowlist",
        action="store_true",
        help=f"also require SHA pins for {', '.join(DEFAULT_ALLOWED_OWNERS)}/* actions",
    )
    c.add_argument("--repo", help="owner/name of the repository being checked (exempts its own reusable workflows)")
    c.add_argument("--show-suppressed", action="store_true", help="list suppressed findings in text/markdown output")
    c.set_defaults(func=cmd_check)

    r = sub.add_parser("rules", help="list rules with explanations and fixes")
    r.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    r.set_defaults(func=cmd_rules)

    e = sub.add_parser("eval", help="score the rules against the built-in synthetic corpus")
    e.add_argument("-f", "--format", choices=["text", "json", "markdown"], default="text")
    e.add_argument("-o", "--output")
    e.add_argument("--seed", type=int, default=7)
    e.add_argument("--variants", type=int, default=3, help="name variants per template (default 3)")
    e.add_argument("--write-corpus", metavar="DIR", help="also write the generated cases to DIR")
    e.set_defaults(func=cmd_eval)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
