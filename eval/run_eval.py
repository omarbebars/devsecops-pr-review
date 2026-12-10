"""Run AI triage on the labelled findings and score it against the human labels.

    python -m eval.run_eval                 # dev split: use this while improving prompts
    python -m eval.run_eval --split test    # held-out split: only for the final numbers

Prompt and model come from TRIAGE_PROMPT / TRIAGE_MODEL (see .env.example).
Each run is saved in eval/results/<time>_<prompt>_<split>/: summary.json,
one verdict per finding, and the raw traces of every AI call.
"""
import argparse
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from dotenv import load_dotenv

from eval.collect import FINDINGS, HERE, read_jsonl
from eval.label import latest_labels


def score(rows: list[dict]) -> dict:
    """rows: dicts with 'label' (real / false_alarm) and 'verdict'. Pure function, unit-tested."""
    n = len(rows)
    real = [r for r in rows if r["label"] == "real"]
    fake = [r for r in rows if r["label"] == "false_alarm"]
    suppressed = [r for r in rows if r["verdict"] == "false_positive"]
    confirmed = [r for r in rows if r["verdict"] == "true_positive"]
    missed = [r for r in real if r["verdict"] == "false_positive"]

    def pct(a, b):
        return round(100 * a / b, 1) if b else None

    return {
        "findings": n,
        "labelled_real": len(real),
        "labelled_false_alarm": len(fake),
        # How much of the scanners' output a human no longer has to read.
        "noise_reduction_pct": pct(len(suppressed), n),
        # Of the real problems, how many still reach a human (true_positive or needs_context).
        # needs_context counts as surfaced: it's shown to a person, not hidden.
        "recall_pct": pct(len(real) - len(missed), len(real)),
        # Real problems the AI hid. The number that matters most for a security tool.
        "false_negatives": len(missed),
        # Of the false alarms, how many the AI correctly set aside.
        "false_alarms_removed_pct": pct(sum(r["label"] == "false_alarm" for r in suppressed), len(fake)),
        # When the AI says "real", how often a human agrees.
        "precision_pct": pct(sum(r["label"] == "real" for r in confirmed), len(confirmed)),
        # Scanners alone: what share of their output is real.
        "scanner_only_precision_pct": pct(len(real), n),
        "needs_context_pct": pct(sum(r["verdict"] == "needs_context" for r in rows), n),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--split", choices=["dev", "test", "all"], default="dev")
    ap.add_argument("--workers", type=int, default=8, help="parallel AI calls (each call is still one finding)")
    ap.add_argument("--rescore", metavar="RUN_DIR",
                    help="recompute a saved run's scores with the current labels, without calling the AI again")
    args = ap.parse_args()
    load_dotenv()

    if args.rescore:
        run = Path(args.rescore)
        labels = latest_labels()
        verdicts = []
        for v in read_jsonl(run / "verdicts.jsonl"):
            label = labels.get(f"{v['pr']}|{v['finding_id']}", {}).get("label", "unsure")
            if label != "unsure":
                verdicts.append(v | {"label": label})
        report(run, verdicts, json.loads((run / "meta.json").read_text(encoding="utf-8")))
        return

    from openai import OpenAI

    from src.graph.nodes import triage as tri
    from src.graph.state import Finding

    labels = latest_labels()
    rows = [
        {**f, "label": labels[f"{f['pr']}|{f['id']}"]["label"]}
        for f in read_jsonl(FINDINGS)
        if f"{f['pr']}|{f['id']}" in labels
        and labels[f"{f['pr']}|{f['id']}"]["label"] != "unsure"
        and (args.split == "all" or f["split"] == args.split)
    ]
    if not rows:
        raise SystemExit("No labelled findings in this split yet. Run: python -m eval.label")

    run = HERE / "results" / f"{datetime.now(UTC):%Y%m%d-%H%M}_{tri.PROMPT_VERSION}_{args.split}"
    run.mkdir(parents=True, exist_ok=True)
    tri.TRACE_DIR = run  # keep this run's traces with its results
    client = OpenAI()
    print(f"Triaging {len(rows)} findings with {tri.PROMPT_VERSION} / {tri.MODEL} ...")

    fields = set(Finding.model_fields)
    with ThreadPoolExecutor(args.workers) as pool:
        results = list(pool.map(lambda r: tri.triage(Finding(**{k: r[k] for k in fields}), client), rows))

    verdicts = [
        {"pr": r["pr"], "split": r["split"], "finding_id": r["id"], "scanner": r["scanner"],
         "rule_id": r["rule_id"], "file": r["file"], "line": r["line"], "label": r["label"], **res.model_dump()}
        for r, res in zip(rows, results, strict=True)
    ]
    traces = [t for p in run.glob("*.jsonl") for t in read_jsonl(p)]  # written by triage() above
    meta = {
        "triage_errors": sum(t["error"] is not None for t in traces),  # these became needs_context
        "split": args.split, "prompt_version": tri.PROMPT_VERSION, "model": tri.MODEL,
        "prs": len({v["pr"] for v in verdicts}),
        "input_tokens": sum((t["usage"] or {}).get("input_tokens", 0) for t in traces),
        "output_tokens": sum((t["usage"] or {}).get("output_tokens", 0) for t in traces),
        "avg_seconds_per_finding": round(sum(t["seconds"] for t in traces) / len(traces), 1),
    }
    (run / "verdicts.jsonl").write_text("".join(json.dumps(v) + "\n" for v in verdicts), encoding="utf-8")
    (run / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    report(run, verdicts, meta)


def report(run: Path, verdicts: list[dict], meta: dict) -> None:
    summary = score(verdicts) | {
        "by_split": {s: score([v for v in verdicts if v["split"] == s])
                     for s in ("dev", "test") if any(v["split"] == s for v in verdicts)},
    } | meta
    (run / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    for k, v in summary.items():
        if k != "by_split":
            print(f"  {k:<28} {v}")
    for s, sc in summary["by_split"].items():
        print(f"  [{s}] recall {sc['recall_pct']}%  noise reduction {sc['noise_reduction_pct']}%  "
              f"false negatives {sc['false_negatives']}  (n={sc['findings']})")
    print("\nReal problems the AI hid (false negatives):")
    for v in verdicts:
        if v["label"] == "real" and v["verdict"] == "false_positive":
            print(f"  {v['pr']}  {v['file']}:{v['line']}  {v['rule_id']}\n      AI said: {v['justification']}")
    print(f"\nSaved to {run}")


if __name__ == "__main__":
    main()
