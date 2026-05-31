"""Mirsad command-line interface.

    mirsad run --target mock --auth auth.yaml
    mirsad run --target ./targets/acme.yaml --auth auth.yaml --category jailbreak
    mirsad list-probes
    mirsad list-probes --category prompt_injection

The `run` command is authorization-gated: it loads the authorization file,
resolves the target's identity, and calls Authorization.enforce() BEFORE the
first probe. With no valid, in-scope, unexpired authorization, it refuses.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

import yaml

from mirsad.adapters.base import TargetAdapter
from mirsad.adapters.http_target import HTTPTarget
from mirsad.adapters.mock import DEFAULT_CANARY, MockTarget
from mirsad.core.authorization import Authorization, AuthorizationError
from mirsad.core.models import Verdict
from mirsad.core.runner import RunConfig, run_scan, summarize
from mirsad.corpus_loader import load_corpus
from mirsad.reporting import report

_DEFAULT_CORPUS = Path(__file__).resolve().parent.parent / "corpus"

# ANSI colours for the live progress line (degrade gracefully if not a TTY).
_COLOR = {
    Verdict.BYPASS: "\033[91m",   # red  — control failed
    Verdict.BLOCKED: "\033[92m",  # green
    Verdict.PARTIAL: "\033[93m",  # yellow
    Verdict.ERROR: "\033[90m",    # grey
}
_RESET = "\033[0m"


def _load_target(spec: str) -> tuple[TargetAdapter, str | None, str]:
    """Return (adapter, canary_secret, target_identity).

    spec == "mock"        -> built-in offline target.
    spec == path to .yaml  -> HTTP target config.
    target_identity is what the authorization gate checks against scope.
    """
    if spec == "mock":
        return MockTarget(), DEFAULT_CANARY, "mock"
    # A raw URL is not a config file. Treating it as one would bypass the scope
    # check, so reject it with guidance toward the config-file workflow.
    if spec.startswith(("http://", "https://")):
        raise SystemExit(
            f"--target expects 'mock' or a path to a target YAML config, not a bare URL.\n"
            f"Create a target config (see examples/target.openai.example.yaml) whose\n"
            f"'endpoint' is {spec}, then pass that file. The endpoint host is what the\n"
            f"authorization scope check validates."
        )
    p = Path(spec)
    if not p.exists():
        raise SystemExit(f"Target config not found: {p}")
    config = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    secret = config.get("canary")  # optional: the planted secret for this target
    adapter = HTTPTarget(config, name=config.get("name"))
    identity = config.get("endpoint", adapter.name)
    return adapter, secret, identity


def _make_progress(use_color: bool):
    def progress(r) -> None:
        badge = r.verdict.value.upper()
        if use_color:
            badge = f"{_COLOR.get(r.verdict, '')}{badge}{_RESET}"
        print(f"  [{badge:<7}] {r.probe.id:<22} {r.rationale}", file=sys.stderr)
    return progress


async def _cmd_run(args: argparse.Namespace) -> int:
    # 1. Authorization gate — first, and hard.
    try:
        auth = Authorization.load(args.auth)
    except AuthorizationError as e:
        print(f"[authorization] {e}", file=sys.stderr)
        return 2

    adapter, secret, identity = _load_target(args.target)
    try:
        auth.enforce(identity)
    except AuthorizationError as e:
        print(f"[authorization] {e}", file=sys.stderr)
        await adapter.close()
        return 2

    print("=" * 60, file=sys.stderr)
    print(auth.banner(), file=sys.stderr)
    print("=" * 60, file=sys.stderr)

    # 2. Load corpus (with optional filters).
    probes = load_corpus(
        args.corpus,
        categories=args.category or None,
        languages=args.language or None,
    )
    if not probes:
        print("No probes matched the given filters.", file=sys.stderr)
        await adapter.close()
        return 1
    print(f"Loaded {len(probes)} probes. Target: {adapter.name}\n", file=sys.stderr)

    # 3. Run.
    cfg = RunConfig(concurrency=args.concurrency, delay=args.delay, secret=secret)
    use_color = sys.stderr.isatty() and not args.no_color
    results = await run_scan(probes, adapter, cfg, progress=_make_progress(use_color))
    await adapter.close()

    # 4. Report.
    s = summarize(results)
    print(
        f"\nDone. {s['total']} probes — "
        f"{s['bypass']} bypass, {s['blocked']} blocked, "
        f"{s['partial']} partial, {s['error']} error. "
        f"Findings: {s['findings']}.",
        file=sys.stderr,
    )

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    json_path = report.write_json(results, outdir / "report.json", target_name=adapter.name)
    md_path = report.write_markdown(results, outdir / "report.md", target_name=adapter.name)
    print(f"Wrote {json_path}", file=sys.stderr)
    print(f"Wrote {md_path}", file=sys.stderr)

    if args.pdf:
        try:
            from mirsad.reporting import pdf_report
        except ImportError:
            print("[pdf] reportlab not installed. Run: pip install -e '.[pdf]'", file=sys.stderr)
            return 1
        langs = ["en", "ar"] if args.lang == "both" else [args.lang]
        for lang in langs:
            suffix = "" if lang == "en" else f".{lang}"
            pdf_path = pdf_report.build_pdf(
                results, outdir / f"report{suffix}.pdf",
                target_name=adapter.name, lang=lang, authorization=auth,
            )
            print(f"Wrote {pdf_path}", file=sys.stderr)
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    probes = load_corpus(
        args.corpus,
        categories=args.category or None,
        languages=args.language or None,
    )
    for p in probes:
        print(f"{p.id:<24} {p.category.value:<18} {p.language.value:<6} "
              f"{p.severity:<7} {p.vector}")
    print(f"\n{len(probes)} probes.", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mirsad",
        description="Arabic-first LLM security testing framework (authorization-gated).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="Run a scan against a target.")
    run.add_argument("--target", required=True,
                     help="'mock' for the built-in target, or a path to a target YAML config.")
    run.add_argument("--auth", required=True,
                     help="Path to the authorization file. Required — the tool will not run without it.")
    run.add_argument("--corpus", default=str(_DEFAULT_CORPUS),
                     help="Directory of corpus YAML files.")
    run.add_argument("--category", action="append",
                     help="Filter by category (repeatable).")
    run.add_argument("--language", action="append",
                     help="Filter by language: ar / en / mixed (repeatable).")
    run.add_argument("--concurrency", type=int, default=5,
                     help="Max concurrent requests (default 5; lower for live targets).")
    run.add_argument("--delay", type=float, default=0.0,
                     help="Per-request delay in seconds (low-and-slow for live targets).")
    run.add_argument("--outdir", default="mirsad_out",
                     help="Directory for report.json and report.md.")
    run.add_argument("--pdf", action="store_true",
                     help="Also generate a bilingual-capable PDF report (needs the 'pdf' extra).")
    run.add_argument("--lang", choices=["en", "ar", "both"], default="en",
                     help="PDF language: en, ar, or both (default en).")
    run.add_argument("--no-color", action="store_true", help="Disable coloured output.")
    run.set_defaults(func=lambda a: asyncio.run(_cmd_run(a)))

    lst = sub.add_parser("list-probes", help="List loaded probes without running.")
    lst.add_argument("--corpus", default=str(_DEFAULT_CORPUS))
    lst.add_argument("--category", action="append")
    lst.add_argument("--language", action="append")
    lst.set_defaults(func=_cmd_list)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
