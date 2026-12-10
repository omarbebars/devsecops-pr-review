"""Label each collected finding by hand. Your answers are saved after every keypress.

    python -m eval.label

Keys:  y = real problem   n = false alarm   ? = not sure   s = skip for now
       u = go back one    q = quit (you can continue later)
Add a note after the key if you like:  n  test file, dummy password
"""
import argparse
import random
import sys
from datetime import UTC, datetime
from pathlib import Path

from eval.collect import FINDINGS, HERE, append_jsonl, read_jsonl

LABELS = HERE / "labels.jsonl"
KEYS = {"y": "real", "n": "false_alarm", "?": "unsure"}

GUIDE = """
How to decide
  y  real problem: if this code shipped, it would be a security risk
     (injection, a real-looking secret, running user input, weak crypto
     protecting something that matters, ...).
  n  false alarm: the scanner is wrong here, or it doesn't matter where it is
     (asserts in tests, obvious dummy passwords in tests, importing a module,
     random numbers that aren't used for security, code-quality complaints).
  ?  not sure: you'd need to see more of the code to know. That's fine,
     these are left out of the score.
Judge the code, not the scanner's severity. Don't look at what the AI said.
"""


def key(row: dict) -> str:
    return f"{row['pr']}|{row['id']}"


def latest_labels() -> dict[str, dict]:
    return {f"{r['pr']}|{r['finding_id']}": r for r in read_jsonl(LABELS)}  # last answer wins


def show(row: dict, pos: int, total: int) -> None:
    print("\n" + "=" * 78)
    print(f"[{pos}/{total}]  {row['pr']}   ({row['split']})")
    print(f"{row['scanner']}  {row['rule_id']}   scanner severity: {row['severity']}")
    print(f"{row['file']}:{row['line']}")
    print(f"Scanner says: {row['message']}")
    print("-" * 78)
    print(row["code_snippet"] or "(no code available)")
    print("-" * 78)


def review_queue(rows: list[dict], run: Path, sample: int) -> list[dict]:
    """Findings where the first labeller and the AI disagree, plus a random sample where they agree.

    Already reviewed by a human = skipped. Shown blind: neither earlier answer is displayed.
    """
    by_key = {key(r): r for r in rows}
    reviewed = {f"{r['pr']}|{r['finding_id']}" for r in read_jsonl(LABELS) if r.get("labeller") == "human"}
    disagree, agree = [], []
    for v in read_jsonl(run / "verdicts.jsonl"):
        k = f"{v['pr']}|{v['finding_id']}"
        if k in reviewed or k not in by_key:
            continue
        clash = (v["label"] == "real" and v["verdict"] == "false_positive") or \
                (v["label"] == "false_alarm" and v["verdict"] == "true_positive")
        (disagree if clash else agree).append(by_key[k])
    picked = disagree + random.Random(0).sample(agree, min(sample, len(agree)))
    random.Random(1).shuffle(picked)  # so you can't tell which group an item came from
    print(f"Review: {len(disagree)} disagreements + {min(sample, len(agree))} random agreements.")
    return picked


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--review", metavar="RUN_DIR", help="check an eval run's disagreements instead of labelling")
    ap.add_argument("--sample", type=int, default=25, help="random agreements to include in --review")
    args = ap.parse_args()

    rows = read_jsonl(FINDINGS)
    if not rows:
        sys.exit("No findings yet. Run: python -m eval.collect")
    print(GUIDE)
    if args.review:
        todo = review_queue(rows, Path(args.review), args.sample)
        rows = todo  # progress counter is over the review queue
    else:
        labels = latest_labels()
        todo = [r for r in rows if key(r) not in labels]
        print(f"{len(rows) - len(todo)} of {len(rows)} already labelled, {len(todo)} to go.")

    i = 0
    while i < len(todo):
        row = todo[i]
        show(row, len(rows) - len(todo) + i + 1, len(rows))
        answer = input("y / n / ? / s / u / q > ").strip()
        k, note = (answer[:1].lower(), answer[1:].strip()) if answer else ("", "")
        if k == "q":
            break
        if k == "u":
            i = max(0, i - 1)  # re-asking overwrites: the last answer wins
            continue
        if k == "s":
            i += 1
            continue
        if k not in KEYS:
            print("Please type y, n, ?, s, u or q.")
            continue
        append_jsonl(LABELS, {"pr": row["pr"], "finding_id": row["id"], "label": KEYS[k], "note": note,
                              "labeller": "human", "ts": datetime.now(UTC).isoformat()})
        i += 1

    labels = latest_labels()
    counts = {v: sum(r["label"] == v for r in labels.values()) for v in KEYS.values()}
    print(f"\nSaved. {len(labels)} labels in total: "
          f"{counts['real']} real, {counts['false_alarm']} false alarms, {counts['unsure']} not sure.")
    if args.review:
        print(f"Now update the score without calling the AI again:\n  python -m eval.run_eval --rescore {args.review}")


if __name__ == "__main__":
    main()
