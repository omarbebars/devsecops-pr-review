"""Fetch a PR from GitHub and materialise its changed files on disk."""
import hashlib
import hmac
import re
from pathlib import Path
from urllib.parse import quote

import httpx

from src.graph.state import ChangedFile, PRContext

API = "https://api.github.com"
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def verify_signature(secret: bytes, body: bytes, header: str | None) -> bool:
    """Check GitHub's X-Hub-Signature-256 header. Unsigned = rejected."""
    if not secret or not header:
        return False
    expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header)


def added_lines(patch: str) -> list[int]:
    """New-file line numbers of '+' lines in a unified-diff patch."""
    out, n = [], 0
    for line in patch.splitlines():
        if m := _HUNK.match(line):
            n = int(m[1])
        elif line.startswith("+"):
            out.append(n)
            n += 1
        elif line.startswith(" "):
            n += 1
        # '-' lines and '\ No newline at end of file' don't advance the new file
    return out


def _client(token: str | None) -> httpx.Client:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return httpx.Client(base_url=API, headers=headers, timeout=30, follow_redirects=True)


def fetch_pr(repo: str, number: int, token: str | None) -> PRContext:
    with _client(token) as gh:
        pr = gh.get(f"/repos/{repo}/pulls/{number}")
        pr.raise_for_status()
        pr = pr.json()

        files, page = [], 1
        while True:  # GitHub caps this endpoint at 3000 files
            r = gh.get(f"/repos/{repo}/pulls/{number}/files", params={"per_page": 100, "page": page})
            r.raise_for_status()
            batch = r.json()
            files += batch
            if len(batch) < 100:
                break
            page += 1

    return PRContext(
        repo=repo,
        number=number,
        title=pr["title"],
        body=pr.get("body") or "",
        base_ref=pr["base"]["ref"],
        head_sha=pr["head"]["sha"],
        files=[
            ChangedFile(
                path=f["filename"],
                status=f["status"],
                added_lines=added_lines(f["patch"]) if "patch" in f else None,
            )
            for f in files
            if f["status"] != "removed"
        ],
    )


def materialize(ctx: PRContext, dest: Path, token: str | None) -> list[str]:
    """Write each changed file at head_sha under dest. Returns the written paths.

    Scanners need whole files, not diffs; findings are filtered back to the
    changed lines afterwards.
    """
    written = []
    with _client(token) as gh:
        for f in ctx.files:
            r = gh.get(
                f"/repos/{ctx.repo}/contents/{quote(f.path)}",
                params={"ref": ctx.head_sha},
                headers={"Accept": "application/vnd.github.raw"},
            )
            r.raise_for_status()
            target = (dest / f.path).resolve()
            if not target.is_relative_to(dest.resolve()):  # path traversal from a hostile PR
                raise ValueError(f"refusing path outside workdir: {f.path}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(r.content)
            written.append(f.path)
    return written
