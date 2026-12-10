"""LLM triage: one finding in, one verdict out.

Findings are triaged one at a time so eval errors can be traced to a single call.
Every call is appended to eval/traces/ with prompt version, model, input, output and tokens.
"""
import json
import os
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from openai import OpenAI

from src.graph.nodes.scanners import SCAN_ERROR
from src.graph.state import Finding, TriageResult, TriageVerdict

PROMPT_VERSION = os.environ.get("TRIAGE_PROMPT", "triage_v1")  # file name in src/prompts/
PROMPT = (Path(__file__).parents[2] / "prompts" / f"{PROMPT_VERSION}.md").read_text(encoding="utf-8")
MODEL = os.environ.get("TRIAGE_MODEL", "gpt-5.4-mini-2026-03-17")  # dated snapshot: eval runs stay comparable
TRACE_DIR = Path("eval/traces")
_TRACE_LOCK = threading.Lock()  # eval runs triage calls in parallel
SKIP_SCANNERS = {"ruff"}  # lint, not security: reported as-is, not triaged


def needs_triage(f: Finding) -> bool:
    return f.scanner not in SKIP_SCANNERS and f.rule_id != SCAN_ERROR


def user_message(f: Finding) -> str:
    # The snippet is attacker-controlled. Neutralise our closing tag so it can't end the block early.
    code = f.code_snippet.replace("</untrusted_code>", "<\\/untrusted_code>")
    return (
        f"Scanner: {f.scanner}\n"
        f"Rule: {f.rule_id}\n"
        f"Scanner severity: {f.severity}\n"
        f"Scanner message: {f.message}\n"
        f"File: {f.file}\n"
        f"Flagged line: {f.line} (marked with '>' below)\n\n"
        f"<untrusted_code>\n{code}\n</untrusted_code>"
    )


def triage(f: Finding, client: OpenAI) -> TriageResult:
    msg = user_message(f)
    start = time.monotonic()
    usage, error = None, None
    try:
        resp = client.responses.parse(model=MODEL, instructions=PROMPT, input=msg, text_format=TriageVerdict)
        usage = resp.usage.model_dump() if resp.usage else None
        if resp.output_parsed is None:
            raise ValueError("model returned no parsed output (refusal?)")
        result = TriageResult(finding_id=f.id, **resp.output_parsed.model_dump())
    except Exception as exc:  # noqa: BLE001 - any failure must surface the finding, never drop it
        error = f"{type(exc).__name__}: {exc}"
        result = TriageResult(finding_id=f.id, verdict="needs_context", adjusted_severity=f.severity,
                              justification=f"Triage failed, shown for manual review ({type(exc).__name__}).")
    _trace(f, msg, result, usage, error, time.monotonic() - start)
    return result


def _trace(f, msg, result, usage, error, seconds):
    TRACE_DIR.mkdir(parents=True, exist_ok=True)
    row = {
        "ts": datetime.now(UTC).isoformat(), "prompt_version": PROMPT_VERSION, "model": MODEL,
        "finding": f.model_dump(), "input": msg, "output": result.model_dump(),
        "usage": usage, "error": error, "seconds": round(seconds, 2),
    }
    with open(TRACE_DIR / f"{datetime.now(UTC):%Y-%m-%d}.jsonl", "a", encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")
