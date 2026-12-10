"""Phase-1 end-to-end: fetch a PR, scan its changed files, print findings as JSON.

    python -m src.cli owner/repo 123 [--all-lines]
"""
import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from src.graph.nodes.ingest import fetch_pr, materialize
from src.graph.nodes.scanners import on_changed_lines, run_scanner, with_snippets


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("repo", help="owner/name")
    ap.add_argument("number", type=int)
    ap.add_argument("--all-lines", action="store_true", help="don't filter to lines the PR added")
    args = ap.parse_args()

    token = os.environ.get("GITHUB_TOKEN") or None
    ctx = fetch_pr(args.repo, args.number, token)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        files = materialize(ctx, root, token)
        py = [f for f in files if f.endswith(".py")]
        # ponytail: inline file->scanner mapping; becomes the tested planner in phase 4
        raw = []
        for name, targets in (("ruff", py), ("bandit", py), ("semgrep", py), ("detect-secrets", files)):
            raw += run_scanner(name, root, targets)
        kept = raw if args.all_lines else on_changed_lines(raw, ctx.files)
        kept = with_snippets(kept, root)

    print(f"{ctx.repo}#{ctx.number} @ {ctx.head_sha[:10]}: {len(files)} files, "
          f"{len(raw)} raw findings, {len(kept)} on changed lines", file=sys.stderr)
    json.dump([f.model_dump() for f in kept], sys.stdout, indent=2)


if __name__ == "__main__":
    main()
