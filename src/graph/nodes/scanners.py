"""Deterministic scanner runners. Thin subprocess wrappers + output normalisation.

A scanner that crashes raises ScannerError: "no findings" must never mean
"the scanner didn't run". Per-file errors (e.g. a syntax error in PR code)
become SCAN_ERROR findings so they stay visible.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from src.graph.state import ChangedFile, Finding

SCAN_ERROR = "SCAN_ERROR"
# Absolute: scanners run with cwd = the PR workdir.
SEMGREP_RULES = str(Path(os.environ.get("SEMGREP_RULES", ".semgrep-rules/python")).resolve())
TIMEOUT = 300


class ScannerError(RuntimeError):
    pass


def _bin(name: str) -> str:
    # Prefer the tool installed next to the running interpreter (venv not activated).
    return shutil.which(name, path=str(Path(sys.executable).parent)) or name


def _rel(root: Path, path: str) -> str:
    p = Path(path)
    if not p.is_absolute():
        p = root / p
    return p.resolve().relative_to(root.resolve()).as_posix()


def _error(scanner: str, root: Path, path: str, msg: str) -> Finding:
    return Finding(
        scanner=scanner, rule_id=SCAN_ERROR, file=_rel(root, path) if path else "",
        line=0, severity="medium", message=msg[:500],
    )


# --- parsers: scanner JSON -> list[Finding] -------------------------------

def parse_ruff(data: list, root: Path) -> list[Finding]:
    return [
        Finding(scanner="ruff", rule_id=r["code"] or "syntax-error", file=_rel(root, r["filename"]),
                line=r["location"]["row"], severity="low", message=r["message"])
        for r in data
    ]


_BANDIT_SEV = {"LOW": "low", "MEDIUM": "medium", "HIGH": "high"}


def parse_bandit(data: dict, root: Path) -> list[Finding]:
    out = [
        Finding(scanner="bandit", rule_id=r["test_id"], file=_rel(root, r["filename"]),
                line=r["line_number"], severity=_BANDIT_SEV.get(r["issue_severity"], "medium"),
                message=r["issue_text"])
        for r in data["results"]
    ]
    out += [_error("bandit", root, e["filename"], e["reason"]) for e in data.get("errors", [])]
    return out


_SEMGREP_SEV = {"INFO": "low", "WARNING": "medium", "ERROR": "high"}


def parse_semgrep(data: dict, root: Path) -> list[Finding]:
    out = [
        # A local rules dir prefixes check_id with its path ("C.Users...semgrep-rules.python.lang...").
        # Strip it so ids are the same on every machine — eval labels are keyed on them.
        Finding(scanner="semgrep", rule_id=r["check_id"].split("semgrep-rules.", 1)[-1], file=_rel(root, r["path"]),
                line=r["start"]["line"], severity=_SEMGREP_SEV.get(r["extra"]["severity"], "medium"),
                message=r["extra"]["message"])
        for r in data["results"]
    ]
    out += [_error("semgrep", root, e.get("path", ""), e.get("message", str(e))) for e in data.get("errors", [])]
    return out


def parse_secrets(data: dict, root: Path) -> list[Finding]:
    # detect-secrets reports one secret several times (one per detector); merge them.
    merged: dict[tuple, dict[str, None]] = {}  # dict as ordered set
    for path, hits in data["results"].items():
        for h in hits:
            merged.setdefault((_rel(root, path), h["line_number"]), {})[h["type"]] = None
    return [
        Finding(scanner="detect-secrets", rule_id=next(iter(types)), file=file, line=line,
                severity="high", message="Possible secret: " + ", ".join(types))
        for (file, line), types in merged.items()
    ]


# name -> (argv prefix, accepted exit codes, parser)
SCANNERS = {
    "ruff": (["ruff", "check", "--output-format=json", "--no-cache", "--isolated", "--select=E,F,B"],
             {0, 1}, parse_ruff),
    "bandit": (["bandit", "-f", "json", "-q"], {0, 1}, parse_bandit),
    "semgrep": (["semgrep", "scan", "--config", SEMGREP_RULES, "--json", "--metrics=off",
                 "--disable-version-check", "--quiet"], {0, 1}, parse_semgrep),
    "detect-secrets": (["detect-secrets", "scan"], {0}, parse_secrets),
}


def run_scanner(name: str, root: Path, files: list[str]) -> list[Finding]:
    if not files:
        return []
    argv, ok_codes, parse = SCANNERS[name]
    # "./" prefix: a PR file named e.g. "--exclude-lines=[a-z]" must stay a file name,
    # never become a scanner option that switches the scan off (argument injection).
    paths = [f"./{f}" for f in files]
    # ponytail: one argv for all files; batch if Windows' 32k command-line limit is hit
    proc = subprocess.run(
        [_bin(argv[0]), *argv[1:], *paths], check=False, cwd=root, capture_output=True,
        text=True, encoding="utf-8", timeout=TIMEOUT,
    )
    if proc.returncode not in ok_codes:
        raise ScannerError(f"{name} exited {proc.returncode}: {proc.stderr[-2000:]}")
    try:
        return parse(json.loads(proc.stdout), root)
    except (json.JSONDecodeError, KeyError) as exc:
        raise ScannerError(f"{name} output unparseable: {exc}; stderr: {proc.stderr[-1000:]}") from exc


# --- post-processing -------------------------------------------------------

def on_changed_lines(findings: list[Finding], files: list[ChangedFile]) -> list[Finding]:
    """Keep findings on lines the PR added. Pre-existing issues aren't this PR's fault.

    ponytail: matches the finding's start line only; a multi-line statement whose
    *start* is unchanged context is dropped. Use end lines if eval shows misses.
    """
    added = {f.path: f.added_lines for f in files}
    return [
        f for f in findings
        if f.rule_id == SCAN_ERROR
        or f.file not in added  # unknown file: keep rather than silently drop
        or added[f.file] is None
        or f.line in added[f.file]
    ]


def with_snippets(findings: list[Finding], root: Path, context: int = 10) -> list[Finding]:
    cache: dict[str, list[str]] = {}
    out = []
    for f in findings:
        if f.file and f.line:
            if f.file not in cache:
                cache[f.file] = (root / f.file).read_text(encoding="utf-8", errors="replace").splitlines()
            lines = cache[f.file]
            lo, hi = max(1, f.line - context), min(len(lines), f.line + context)
            snippet = "\n".join(f"{i:>5}{'>' if i == f.line else '|'} {lines[i - 1]}" for i in range(lo, hi + 1))
            f = f.model_copy(update={"code_snippet": snippet})
        out.append(f)
    return out
