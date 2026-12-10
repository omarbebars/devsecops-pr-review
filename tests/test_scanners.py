import sys
from pathlib import Path

import pytest

from src.graph.nodes import scanners
from src.graph.nodes.scanners import (
    SCAN_ERROR,
    ScannerError,
    on_changed_lines,
    parse_secrets,
    run_scanner,
    with_snippets,
)
from src.graph.state import ChangedFile, Finding

VULN = '''\
import subprocess

AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def get_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)
    subprocess.call("ls " + name, shell=True)
'''


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "db.py").write_text(VULN)
    (tmp_path / "app" / "broken.py").write_text("def (:\n")
    return tmp_path


def rules(f):
    return {(x.scanner, x.rule_id, x.line) for x in f}


def test_bandit_finds_shell_and_sql_and_reports_parse_errors(repo):
    found = run_scanner("bandit", repo, ["app/db.py", "app/broken.py"])
    ids = {(x.rule_id, x.file, x.line) for x in found}
    assert ("B608", "app/db.py", 7) in ids  # SQL injection
    assert ("B602", "app/db.py", 8) in ids  # shell=True
    assert any(x.rule_id == SCAN_ERROR and x.file == "app/broken.py" for x in found)


@pytest.mark.skipif(not Path(scanners.SEMGREP_RULES).exists(), reason="run scripts/fetch_semgrep_rules.py")
def test_semgrep_finds_sql_injection(repo):
    found = run_scanner("semgrep", repo, ["app/db.py"])
    assert any("sql" in x.rule_id and x.line == 7 for x in found)
    assert all(x.rule_id.startswith("python.") for x in found)  # no local path baked in


def test_ruff_paths_are_repo_relative(repo):
    found = run_scanner("ruff", repo, ["app/db.py", "app/broken.py"])
    assert found and all(x.file in {"app/db.py", "app/broken.py"} for x in found)


def test_secrets_merged_to_one_finding_per_line(repo):
    found = run_scanner("detect-secrets", repo, ["app/db.py"])
    assert [(x.file, x.line, x.severity) for x in found] == [("app/db.py", 3, "high")]


@pytest.mark.parametrize("scanner", ["detect-secrets", "bandit"])
def test_filename_cannot_switch_scanner_off(repo, scanner):
    """A PR can add files with any name. Names that look like options must stay file names."""
    evil = {"detect-secrets": "--exclude-lines=[a-z]", "bandit": "--skip=B602,B608.py"}[scanner]
    (repo / evil).write_text("")
    normal = run_scanner(scanner, repo, ["app/db.py"])
    attacked = run_scanner(scanner, repo, ["app/db.py", evil])
    assert normal
    assert {(x.rule_id, x.line) for x in normal} <= {(x.rule_id, x.line) for x in attacked}


def test_parse_secrets_merges_detectors(tmp_path):
    data = {"results": {"a.py": [{"type": "AWS Access Key", "line_number": 2},
                                 {"type": "Secret Keyword", "line_number": 2},
                                 {"type": "Secret Keyword", "line_number": 2}]}}
    [f] = parse_secrets(data, tmp_path)
    assert f.message == "Possible secret: AWS Access Key, Secret Keyword"


def test_crashing_scanner_raises_not_empty(repo, monkeypatch):
    monkeypatch.setitem(scanners.SCANNERS, "bandit",
                        ([sys.executable, "-c", "import sys; sys.exit(3)"], {0, 1}, scanners.parse_bandit))
    with pytest.raises(ScannerError):
        run_scanner("bandit", repo, ["app/db.py"])


def test_changed_line_filter():
    def f(file, line, rule="R"):
        return Finding(scanner="s", rule_id=rule, file=file, line=line, severity="low", message="m")
    findings = [f("a.py", 5), f("a.py", 6), f("big.py", 99), f("a.py", 0, SCAN_ERROR), f("other.py", 1)]
    files = [ChangedFile(path="a.py", status="modified", added_lines=[5]),
             ChangedFile(path="big.py", status="modified", added_lines=None)]
    kept = on_changed_lines(findings, files)
    assert [(x.file, x.line) for x in kept] == [("a.py", 5), ("big.py", 99), ("a.py", 0), ("other.py", 1)]


def test_snippet_marks_line(repo):
    [f] = with_snippets([Finding(scanner="s", rule_id="R", file="app/db.py", line=7,
                                 severity="low", message="m")], repo, context=1)
    assert f.code_snippet.splitlines()[1].startswith("    7> ")
    assert len(f.code_snippet.splitlines()) == 3


def test_finding_id_stable():
    a = Finding(scanner="s", rule_id="R", file="x.py", line=1, severity="low", message="m")
    assert a.id == a.model_copy(update={"message": "other"}).id
    assert "id" in a.model_dump()
