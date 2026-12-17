"""No tracked file may contain a literal that looks like a real secret.

The redaction tests need secret-shaped inputs, and GitHub secret scanning (like any other scanner)
flags them as leaked credentials even when they are documentation examples or invented values. Write
such fixtures as adjacent string literals so the parser joins them and no scanner sees the whole value:

    ("AKIA" "IOSFODNN7EXAMPLE")          # never the joined 20-character value
    ("-----BEGIN RSA PRIVATE" " KEY-----")

The patterns below are the shapes GitHub's push protection and common scanners match. A real secret
must never be committed at all; this test exists so that fake ones are written in a way that does not
raise alerts on every push.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

SECRET_SHAPES = {
    "AWS access key id": r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b",
    "Google API key": r"\bAIza[0-9A-Za-z_\-]{30,}",
    "GitHub token": r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{30,}",
    "GitHub fine-grained token": r"\bgithub_pat_[0-9A-Za-z_]{20,}",
    "GitLab token": r"\bglpat-[0-9A-Za-z_\-]{10,}",
    "Slack token": r"\bxox[abposr]-[0-9A-Za-z\-]{10,}",
    "Anthropic key": r"\bsk-ant-[0-9A-Za-z_\-]{10,}",
    "OpenAI key": r"\bsk-(?:proj-)?[0-9A-Za-z]{32,}",
    "Stripe key": r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,}",
    "private key block": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "JSON Web Token": r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
}
_SHAPES = re.compile("|".join(f"(?P<g{i}>{p})" for i, p in enumerate(SECRET_SHAPES.values())))
_NAMES = list(SECRET_SHAPES)


def _tracked_files():
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True)
    if out.returncode != 0:
        pytest.skip("not a git checkout")
    return [ROOT / p for p in out.stdout.decode("utf-8", "replace").split("\0") if p]


def test_no_tracked_file_contains_a_secret_shaped_literal():
    hits = []
    for path in _tracked_files():
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if b"\0" in data[:8192]:
            continue  # binary
        text = data.decode("utf-8", "replace")
        for m in _SHAPES.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            kind = _NAMES[int(m.lastgroup[1:])]
            hits.append(f"{path.relative_to(ROOT)}:{line}: {kind} ({m.group(0)[:12]}…)")
    assert not hits, (
        "secret-shaped literals in tracked files; if they are test fixtures, split them into "
        "adjacent string literals (see this module's docstring):\n  " + "\n  ".join(hits))


@pytest.mark.parametrize("name,sample", [
    ("AWS access key id", "AKIA" "IOSFODNN7EXAMPLE"),
    ("Google API key", "AIza" "SyA1234567890abcdefghijklmnopqrstuv"),
    ("GitHub token", "ghp_" "abcdefghijklmnopqrstuvwxyz0123456789"),
    ("Slack token", "xoxb" "-1234567890-abcdefghij"),
    ("Anthropic key", "sk-a" "nt-api03-ABCDEFGHIJKLMNOP1234"),
    ("private key block", "-----BEGIN RSA PRIVATE" " KEY-----"),
])
def test_the_shapes_catch_the_values_github_flagged(name, sample):
    """The guard must match the joined value; the split literal in this file must not."""
    assert re.search(SECRET_SHAPES[name], sample)


def test_the_runtime_guards_know_every_shape_this_test_knows():
    """Batch 27: the settings writer (`secret_store.KEY_PATTERNS`) and the commit guard
    (`.githooks/pre-commit`, which mirrors it; checked in test_batch27_config_and_secrets) refuse
    at least the shapes this test keeps out of the tree. Word boundaries are dropped there (POSIX
    `grep -E` has none), so they match a little more, never less."""
    from reforge.secret_store import KEY_PATTERNS

    for name, pattern in SECRET_SHAPES.items():
        loose = pattern.replace(r"\b", "").replace(r"\-", "-")
        assert KEY_PATTERNS.get(name) == loose, name


def test_config_py_holds_no_credential_assignment():
    """Batch 27: `reforge/config.py` is code only. No `*_API_KEY = "..."`, `*_TOKEN = "..."` or
    `*_PASSWORD = "..."` literal (the old USER CONFIG block held them), and no secret shape."""
    text = (ROOT / "reforge" / "config.py").read_text(encoding="utf-8")
    assignment = re.compile(r"^\s*[A-Z0-9_]*(?:API_KEY|TOKEN|PASSWORD|SECRET)\s*(?::[^=\n]+)?="
                            r"\s*[rbuf]*['\"]", re.M)
    assert not assignment.search(text), assignment.search(text).group(0)
    assert not _SHAPES.search(text)
