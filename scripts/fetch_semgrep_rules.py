"""Download the semgrep-rules python/ directory at a pinned commit.

Rules are fetched, not committed: they are under the Semgrep Rules License.
Usage: python scripts/fetch_semgrep_rules.py [dest_dir]   (default .semgrep-rules)
"""
import io
import sys
import tarfile
import urllib.request

SHA = "8eb1ac1eaf0926a8b0434a68552f74edcda40db4"  # bump deliberately; eval results depend on it
URL = f"https://github.com/semgrep/semgrep-rules/archive/{SHA}.tar.gz"

dest = sys.argv[1] if len(sys.argv) > 1 else ".semgrep-rules"
prefix = f"semgrep-rules-{SHA}/"
with urllib.request.urlopen(URL, timeout=120) as resp:
    data = io.BytesIO(resp.read())
with tarfile.open(fileobj=data, mode="r:gz") as tar:
    members = []
    for m in tar.getmembers():
        if m.name.startswith(prefix + "python/"):
            m.name = m.name[len(prefix):]
            members.append(m)
    tar.extractall(dest, members=members, filter="data")
print(f"extracted {len(members)} entries to {dest}/python @ {SHA[:10]}")
