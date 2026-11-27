"""Redaction profiles (W1-5): `outbound` is today's behaviour byte for byte; `ingest` preserves
evidence (digests, byte runs, hex dumps) and fingerprints credentials instead of erasing them.

The outbound golden below was captured from `redact.redact()` BEFORE the profiles existed. It pins
the egress path (model gateway, LocalLLM, logs): nothing in W1-5 may change what leaves the host.
"""
from __future__ import annotations

import pytest

from reforge import config, redact

_KNOWN = ("ANTHROPIC_API_KEY", "NVD_API_KEY", "LOCAL_API_KEY", "AUTH_TOKEN")


@pytest.fixture(autouse=True)
def _known_secret(monkeypatch):
    """One configured secret, the others blank, so known-secret replacement is exercised too."""
    for name in _KNOWN:
        monkeypatch.setattr(config, name, "", raising=False)
    monkeypatch.setattr(config, "ANTHROPIC_API_KEY", "CONFIGURED-KEY-123456")


# --------------------------------------------------------------------------- outbound golden
#: (input, output of redact() on main before W1-5). Do not edit an expected value to make a
#: change pass: a difference here is a change to what leaves the host.
OUTBOUND_GOLDEN = [
    ("SHA-256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
     "SHA-256: [REDACTED]"),
    ("SHA-1 da39a3ee5e6b4b0d3255bfef95601890afd80709 md5 d41d8cd98f00b204e9800998ecf8427e",
     "SHA-1 [REDACTED] md5 d41d8cd98f00b204e9800998ecf8427e"),
    ("bytes at 0x140012a40: 4883ec28488b0d1122334455667788994883c428c3cc",
     "bytes at 0x140012a40: [REDACTED]"),
    ("00401000  48 83 ec 28 48 8b 0d 11 22 33 44 55 66 77 88 99  H..(H...\"3DUfw..",
     "00401000  48 83 ec 28 48 8b 0d 11 22 33 44 55 66 77 88 99  H..(H...\"3DUfw.."),
    ("Overflow input: password: hunter2hunter2", "Overflow input: [REDACTED]"),
    ("password: hunter2", "password: hunter2"),
    ("token sk-ABCDEFGHIJKLMNOP1234 here", "token [REDACTED] here"),
    ("Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345", "Authorization: [REDACTED]"),
    ("api_key=0123456789abcdef0123456789abcdef01234567", "api_key=[REDACTED]"),
    ("Server=db01;Database=app;User Id=sa;Password=Sup3rS3cretP4ss;",
     "Server=db01;Database=app;User Id=sa;[REDACTED];"),
    ("AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    ("secret = 'abcdefghijklmnop' and TOKEN:QWERTYUIOPASDFGH", "[REDACTED]' and [REDACTED]"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAuG0sQ2y5hP4Hk4bA1vVYvUjv0wQbXr2N\n"
     "-----END RSA PRIVATE KEY-----",
     "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAuG0sQ2y5hP4Hk4bA1vVYvUjv0wQbXr2N\n"
     "-----END RSA PRIVATE KEY-----"),
    ("postgres://admin:Pa55word123@db.example:5432/app",
     "postgres://admin:Pa55word123@db.example:5432/app"),
    ("", ""),
    ("nothing secret here, FUN_00414878 at 0x00414878",
     "nothing secret here, FUN_00414878 at 0x00414878"),
    ("configured key CONFIGURED-KEY-123456 appears", "configured key [REDACTED] appears"),
]


@pytest.mark.parametrize("text,expected", OUTBOUND_GOLDEN)
def test_outbound_default_is_unchanged(text, expected):
    assert redact.redact(text) == expected


def test_outbound_passes_non_strings_through():
    assert redact.redact(None) is None
