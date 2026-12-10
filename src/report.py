"""Turn the CLI's findings JSON into a markdown PR comment.

    python -m src.report findings.json > review.md

Deterministic: no LLM writes the comment. Findings the AI set aside are still
listed, folded, so a person can check them. Silent suppression is not an option
in a security tool.
"""
import json
import sys

MARKER = "<!-- devsecops-pr-review -->"
ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
WEIGHT = {"critical": 10, "high": 5, "medium": 2, "low": 1}


def esc(text: str) -> str:
    """Scanner messages and AI reasons can quote PR code: keep them from becoming markdown/HTML."""
    text = " ".join(str(text).split())[:300]
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")  # no raw HTML
    for ch in "\\|[]`!*_":  # no links, images, code spans or broken tables
        text = text.replace(ch, "\\" + ch)
    return text


def severity(f: dict) -> str:
    return (f.get("triage") or {}).get("adjusted_severity") or f["severity"]


def table(findings: list[dict], reason) -> str:
    lines = ["| Severity | Where | Scanner says | Why |", "|---|---|---|---|"]
    for f in sorted(findings, key=lambda f: (ORDER[severity(f)], f["file"], f["line"])):
        rule = f["rule_id"].split(".")[-1]
        lines.append(f"| {severity(f)} | {esc(f['file'])}:{f['line']} | {esc(f['scanner'])} {esc(rule)}: "
                     f"{esc(f['message'])} | {esc(reason(f))} |")
    return "\n".join(lines)


def why(f: dict) -> str:
    t = f.get("triage")
    if f["rule_id"] == "SCAN_ERROR":
        return "Scanner couldn't read this file, so it wasn't fully checked."
    if not t:
        return "Not triaged."
    return ("AI unsure: " if t["verdict"] == "needs_context" else "") + t["justification"]


def render(findings: list[dict]) -> str:
    lint = [f for f in findings if f["scanner"] == "ruff"]
    security = [f for f in findings if f["scanner"] != "ruff"]
    dismissed = [f for f in security if (f.get("triage") or {}).get("verdict") == "false_positive"]
    attention = [f for f in security if f not in dismissed]
    risk = sum(WEIGHT[severity(f)] for f in attention)  # a formula, not an LLM opinion

    out = [MARKER, "## Security review", ""]
    if attention:
        out += [f"**{len(attention)} to look at** (risk score {risk}), all in lines this pull request adds.",
                "", table(attention, why)]
    else:
        out.append("No security problems found in the lines this pull request adds.")
    if dismissed:
        out += ["", (f"<details><summary>{len(dismissed)} set aside by the AI as false alarms "
                     "(click to check them)</summary>"), "", table(dismissed, why), "", "</details>"]
    if lint:
        out += ["", f"<details><summary>{len(lint)} code-quality notes from ruff</summary>", "",
                table(lint, lambda f: "Lint, not security."), "", "</details>"]
    out += ["", ("<sub>Scanners: ruff, bandit, semgrep, detect-secrets. The AI only sorts findings; "
                 "it can't approve or block anything.</sub>")]
    return "\n".join(out) + "\n"


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as fh:
        sys.stdout.write(render(json.load(fh)))
