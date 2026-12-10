"""Fetch a PR, scan its changed files, optionally triage findings with an LLM, print JSON.

    python -m src.cli owner/repo 123 [--all-lines] [--triage]
"""
import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from dotenv import load_dotenv

from src.graph.nodes.ingest import fetch_pr, materialize
from src.graph.nodes.scanners import on_changed_lines, run_scanner, with_snippets


def scan(repo: str, number: int, token: str | None, all_lines: bool = False):
    """Fetch + scan one PR. Returns (ctx, findings on changed lines with snippets)."""
    ctx = fetch_pr(repo, number, token)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        files = materialize(ctx, root, token)
        py = [f for f in files if f.endswith(".py")]
        # ponytail: inline file->scanner mapping; becomes the tested planner in phase 4
        raw = []
        for name, targets in (("ruff", py), ("bandit", py), ("semgrep", py), ("detect-secrets", files)):
            raw += run_scanner(name, root, targets)
        kept = raw if all_lines else on_changed_lines(raw, ctx.files)
        kept = with_snippets(kept, root)
    print(f"{ctx.repo}#{ctx.number} @ {ctx.head_sha[:10]}: {len(files)} files, "
          f"{len(raw)} raw findings, {len(kept)} on changed lines", file=sys.stderr)
    return ctx, kept


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo", help="owner/name")
    ap.add_argument("number", type=int)
    ap.add_argument("--all-lines", action="store_true", help="don't filter to lines the PR added")
    ap.add_argument("--triage", action="store_true", help="ask the LLM to judge each security finding")
    args = ap.parse_args()
    load_dotenv()

    _, kept = scan(args.repo, args.number, os.environ.get("GITHUB_TOKEN") or None, args.all_lines)

    out = [f.model_dump() for f in kept]
    if args.triage:
        from openai import OpenAI

        from src.graph.nodes.triage import needs_triage, triage

        client = OpenAI()
        for f, row in zip(kept, out, strict=True):
            row["triage"] = triage(f, client).model_dump() if needs_triage(f) else None
            t = row["triage"]
            verdict = t["verdict"] if t else "not triaged"
            why = t["justification"] if t else f"({f.scanner} findings are lint, not security)"
            print(f"  {f.file}:{f.line}  {f.scanner}/{f.rule_id.split('.')[-1]}  ->  {verdict}\n      {why}",
                  file=sys.stderr)
    json.dump(out, sys.stdout, indent=2)


if __name__ == "__main__":
    main()
