import hashlib
from typing import Literal

from pydantic import BaseModel, computed_field

Severity = Literal["low", "medium", "high", "critical"]


class ChangedFile(BaseModel):
    path: str
    status: str  # added / modified / renamed / ...
    # Line numbers (in the new file) added by the PR.
    # None = GitHub sent no patch (too large/binary): treat every line as changed.
    added_lines: list[int] | None


class PRContext(BaseModel):
    repo: str  # "owner/name"
    number: int
    title: str
    body: str
    base_ref: str
    head_sha: str
    files: list[ChangedFile]


class Finding(BaseModel):
    scanner: str
    rule_id: str
    file: str  # repo-relative, posix
    line: int
    severity: Severity
    message: str
    code_snippet: str = ""  # +/- 10 lines of context

    @computed_field
    @property
    def id(self) -> str:
        key = f"{self.scanner}|{self.rule_id}|{self.file}|{self.line}"
        return hashlib.sha1(key.encode()).hexdigest()[:12]


class TriageVerdict(BaseModel):
    """What the LLM fills in. No free text outside these fields."""
    verdict: Literal["true_positive", "false_positive", "needs_context"]
    adjusted_severity: Severity
    justification: str  # one sentence, must reference the code


class TriageResult(TriageVerdict):
    # ponytail: spec's `confidence` float left out: LLM self-confidence isn't calibrated
    # and nothing consumes it. Add if eval wants to threshold on it.
    finding_id: str  # set by our code, never by the model
