import hashlib
import hmac

from src.graph.nodes.ingest import added_lines, verify_signature


def test_signature_valid_invalid_missing():
    body = b'{"action":"opened"}'
    sig = "sha256=" + hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    assert verify_signature(b"s3cret", body, sig)
    assert not verify_signature(b"wrong", body, sig)
    assert not verify_signature(b"s3cret", body + b" ", sig)
    assert not verify_signature(b"s3cret", body, None)
    assert not verify_signature(b"", body, sig)  # unconfigured secret must not accept anything


def test_added_lines_multi_hunk_with_deletions():
    patch = (
        "@@ -1,3 +1,4 @@\n"
        " import os\n"        # 1
        "-import sys\n"
        "+import json\n"      # 2
        "+import re\n"        # 3
        " \n"                 # 4
        "@@ -20,2 +21,3 @@ def f():\n"
        "     x = 1\n"        # 21
        "+    y = 2\n"        # 22
        "     return x\n"     # 23
        r"\ No newline at end of file"
    )
    assert added_lines(patch) == [2, 3, 22]


def test_added_lines_new_file():
    assert added_lines("@@ -0,0 +1,2 @@\n+a\n+b") == [1, 2]
