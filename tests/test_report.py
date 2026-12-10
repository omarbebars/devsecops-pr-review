from src.report import MARKER, render


def f(scanner="bandit", rule="B602", line=4, sev="high", verdict=None, why="reason", msg="shell=True"):
    t = {"verdict": verdict, "adjusted_severity": sev, "justification": why, "finding_id": "x"} if verdict else None
    return {"scanner": scanner, "rule_id": rule, "file": "app.py", "line": line, "severity": sev,
            "message": msg, "triage": t}


def test_sections_and_nothing_hidden():
    md = render([
        f(verdict="true_positive"),
        f(rule="B404", line=1, sev="low", verdict="false_positive", why="import only"),
        f(rule="X", line=9, sev="medium", verdict="needs_context", why="depends on caller"),
        f(scanner="ruff", rule="F401", sev="low"),
    ])
    assert md.startswith(MARKER)
    assert "**2 to look at** (risk score 7)" in md          # high 5 + medium 2; dismissed one not counted
    assert "AI unsure: depends on caller" in md
    assert "1 set aside by the AI" in md and "import only" in md  # dismissed findings stay visible
    assert "1 code-quality notes from ruff" in md


def test_clean_pr():
    assert "No security problems found" in render([f(scanner="ruff", rule="F401", sev="low")])


def test_pr_content_cannot_inject_markdown():
    md = render([f(verdict="true_positive", why="![x](http://evil.example/t.png) <img src=x> | col")])
    assert "![x](" not in md and "<img" not in md
    assert "\\| col" in md  # can't break the table either
