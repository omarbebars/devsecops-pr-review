"""Scan every PR listed in eval/prs.txt and freeze its security findings.

    python -m eval.collect

Findings (with their code snippets) go to eval/findings.jsonl, so the dataset
never changes even if the PRs do. PRs already scanned are skipped, so it's
safe to re-run after adding lines to prs.txt.
"""
import hashlib
import json
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

from src.cli import scan
from src.graph.nodes.triage import needs_triage

HERE = Path(__file__).parent
PRS = HERE / "prs.txt"
SCANNED = HERE / "scanned.jsonl"
FINDINGS = HERE / "findings.jsonl"
TEST_SHARE = 4  # out of 10 PRs go to the held-out test split
MAX_PER_PR = 20  # so one huge PR can't dominate the dataset


def split_for(pr: str) -> str:
    """Split by PR, not by finding: findings from one PR are correlated.

    dev = tune prompts against it. test = only look at it for the final numbers.
    """
    return "test" if int(hashlib.sha1(pr.encode()).hexdigest(), 16) % 10 < TEST_SHARE else "dev"


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def append_jsonl(path: Path, row: dict) -> None:
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")


def pr_refs() -> list[str]:
    refs = []
    for line in PRS.read_text(encoding="utf-8").splitlines():
        line = line.split("//")[0].strip()  # allow "owner/repo#12  // why it's here"
        if line:
            refs.append(line)
    return refs


def main() -> None:
    load_dotenv()
    token = os.environ.get("GITHUB_TOKEN") or None
    done = {row["pr"] for row in read_jsonl(SCANNED)}
    for pr in pr_refs():
        if pr in done:
            continue
        repo, number = pr.split("#")
        try:
            ctx, findings = scan(repo, int(number), token)
        except Exception as exc:  # noqa: BLE001 - one bad PR shouldn't stop the batch
            print(f"  skipped {pr}: {type(exc).__name__}: {exc}", file=sys.stderr)
            continue
        security = [f for f in findings if needs_triage(f)]
        kept = sorted(security, key=lambda f: f.id)[:MAX_PER_PR]  # id order = stable pseudo-random sample
        for f in kept:
            append_jsonl(FINDINGS, {"pr": pr, "split": split_for(pr), **f.model_dump()})
        append_jsonl(SCANNED, {"pr": pr, "head_sha": ctx.head_sha, "title": ctx.title,
                               "split": split_for(pr), "findings": len(kept), "before_cap": len(security)})

    rows = read_jsonl(FINDINGS)
    print(f"\n{len(read_jsonl(SCANNED))} PRs scanned, {len(rows)} findings "
          f"({sum(r['split'] == 'dev' for r in rows)} dev / {sum(r['split'] == 'test' for r in rows)} test)")


if __name__ == "__main__":
    main()
