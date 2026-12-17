"""No engagement-derived name may appear in a tracked file.

Client binaries, products and targets met during assessments must never ship in the
repository: not in prompts or tool descriptions the model reads, not in tests, not in docs.
The guard stores only SHA-256 digests of the forbidden names (lower-cased), so the test
itself does not reintroduce them. To add a name, append the digest of its lower-cased form.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# sha256(lower(name)) of names that must never appear in a tracked file.
_FORBIDDEN = frozenset({
    "aaec8d40a3eb1aea57d693196e01f4caa7520e9902e0b7a17bfae0522df7498b",
    "7764ac76df14c29d0d4f5993c0d4aafcc6dd4cee7aa3cc6ddc253080618b9fb9",
    "121df5d2ccb2866a7a2af0f8bc0da0303e73845c4c1b703db3d1a83dd0092dd4",
    "bc9f2743a8458d5033ba735c44ad3bfac239bdf2cab53793a0f8bb9672504729",
    "9bf4f6215b2e0045d1a40aaf8e978124c5f8f8fdd3c37cd2a9f1d032125f93ff",
})

_TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9]{3,39}")
_MAX_BYTES = 8 << 20


def _tracked_files():
    try:
        out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True,
                             check=True, timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        pytest.skip("not a git checkout")
    return [ROOT / p for p in out.decode("utf-8", "replace").split("\0") if p]


def _digest(token: str) -> str:
    return hashlib.sha256(token.lower().encode("ascii")).hexdigest()


def test_the_guard_matches_a_forbidden_token_inside_text():
    # The guard finds a name when it is part of a file name or joined to digits.
    sample = "load C:\\x\\Foo24.exe now"
    tokens = {t.lower() for t in _TOKEN.findall(sample)}
    assert "foo24" in tokens and "exe" not in tokens


def test_no_tracked_file_names_an_engagement_target():
    hits = []
    for path in _tracked_files():
        try:
            if not path.is_file() or path.is_symlink() or path.stat().st_size > _MAX_BYTES:
                continue
            text = path.read_bytes().decode("utf-8", "ignore")
        except OSError:
            continue
        names = {t.lower() for t in _TOKEN.findall(text)}
        # A name may also be a prefix of a longer token (e.g. a name followed by a version).
        for token in names:
            if _digest(token) in _FORBIDDEN:
                hits.append(str(path.relative_to(ROOT)))
                break
        else:
            stripped = {re.sub(r"\d+$", "", t) for t in names}
            if any(_digest(t) in _FORBIDDEN for t in stripped if len(t) >= 4):
                hits.append(str(path.relative_to(ROOT)))
    assert not hits, f"engagement-derived name found in: {sorted(hits)}"
