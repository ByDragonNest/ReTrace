"""Redaction profiles (W1-5): `outbound` is today's behaviour byte for byte; `ingest` preserves
evidence (digests, byte runs, hex dumps) and fingerprints credentials instead of erasing them.

The outbound golden below was captured from `redact.redact()` BEFORE the profiles existed. It pins
the egress path (model gateway, LocalLLM, logs): nothing in W1-5 may change what leaves the host.
"""
from __future__ import annotations

import pytest

from reforge import config, redact

@pytest.fixture(autouse=True)
def _known_secret(monkeypatch):
    """A configured API key, so known-secret replacement is exercised too. (The others keep their
    values: none occurs in the texts below, and the API tests need the real AUTH_TOKEN.)"""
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


# --------------------------------------------------------------------------- profile selection
def test_an_unknown_profile_raises():
    for bad in ("Ingest", "inbound", "", None):
        with pytest.raises(ValueError):
            redact.redact("password: hunter2hunter2", profile=bad)
    with pytest.raises(ValueError):
        redact.redact("", profile="nope")        # checked before the empty-text shortcut


def test_the_default_profile_is_outbound():
    text = "SHA-256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    assert redact.redact(text) == redact.redact(text, profile="outbound") == "SHA-256: [REDACTED]"


# --------------------------------------------------------------------------- ingest keeps evidence
SHA256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
MD5 = "d41d8cd98f00b204e9800998ecf8427e"

EVIDENCE_KEPT = [
    f"SHA-256: {SHA256}",
    f"SHA-1 {SHA1} md5 {MD5}",
    f"target sha256={SHA256} size=1048576",                         # a digest behind `=`
    "bytes at 0x140012a40: 4883ec28488b0d1122334455667788994883c428c3cc",        # opcode run
    "Overflow input: " + "41" * 64 + "efbeadde",                                 # payload bytes
    "00401000  48 83 ec 28 48 8b 0d 11 22 33 44 55 66 77 88 99  H..(H...\"3DUfw..",  # hex dump
    "shellcode: \\x31\\xc0\\x50\\x68\\x2f\\x2f\\x73\\x68\\x68\\x2f\\x62\\x69\\x6e\\x89\\xe3",
    "EIP=41414141 ESP=0019ff2c  stack: 4141414141414141414141414141414141414141414141",
    "public key: 04aabbccddeeff00112233445566778899aabbccddeeff0011",
    "{4D36E972-E325-11CE-BFC1-08002BE10318} at module.dll+0x1a2b3",
    "registry key: HKLM\\Software\\Vendor\\Product",
    "token_type: bearer  password_policy: strong  bypass=enabled  secretary: Alice",
    "PWD=/home/analyst/case OLDPWD=/tmp",
    "risk-assessment-for-the-whole-system",
    "https://vendor.example:443/download@latest",
    # decompiled code around a credential is the evidence of how it is handled
    "  password = FUN_00401a30(param_1);\n  token = *(char **)(param_2 + 8);",
    "  pcVar1 = local_password;\n  password = user_input;\n  secret = NULL;",
    "  session_id = 0x41414141;  password_len = in_EAX;  token = DAT_0041a2c0;",
    'sprintf(buf, "token=%s&user=%s", t, u);  printf("Password: %s\\n", pwd);',
]


@pytest.mark.parametrize("text", EVIDENCE_KEPT)
def test_ingest_keeps_digests_byte_runs_and_hex_dumps(text):
    assert redact.redact(text, profile="ingest") == text


# --------------------------------------------------------------------------- fingerprints
def _fp(value: str) -> str:
    import hashlib
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
    head = value[:2] + "…" if len(value) >= 8 else ""
    return f"{head}[REDACTED len={len(value)} sha256:{digest}]"


def test_the_fingerprint_format():
    """Key name kept by the caller; first 2 characters, length, 16 hex of SHA-256 of the value."""
    assert redact.fingerprint("hunter2hunter2") == _fp("hunter2hunter2")
    assert redact.fingerprint("hunter2hunter2").startswith("hu…[REDACTED len=14 sha256:")
    # Short values keep no characters: two of five would be most of the secret.
    assert redact.fingerprint("abc12").startswith("[REDACTED len=5 sha256:")


def test_the_fingerprint_digest_matches_the_engines_value_hash():
    """An evidence record and an engine CWE-798 finding about the same value can be matched."""
    from reforge.engine import secrets
    value = "Sup3rS3cretP4ss"
    assert redact.fingerprint(value).endswith(secrets._hash(value) + "]")


CREDENTIALS = [
    ("Overflow input: password: hunter2hunter2", "Overflow input: password: ", "hunter2hunter2"),
    ("password: hunter2", "password: ", "hunter2"),
    ('{"password":"P@ss w0rd!", "user":"bob"}', '{"password":"', "P@ss w0rd!"),
    ('char *db_password = "letmein99";', 'char *db_password = "', "letmein99"),
    ("apiKey: AbCdEf0123456789", "apiKey: ", "AbCdEf0123456789"),
    ("x-api-key=Zz9Yy8Xx7Ww6Vv5", "x-api-key=", "Zz9Yy8Xx7Ww6Vv5"),
    ("client_secret := 'k3y-m4t3r1al'", "client_secret := '", "k3y-m4t3r1al"),
    ("<Password>Tr0ub4dor&3</Password>", "<Password>", "Tr0ub4dor&3"),
    ("pwd=abcdef12", "pwd=", "abcdef12"),
    # a value that looks like a call is still a value outside a C-style ` = ` assignment
    ("password=Passw0rd(1)", "password=", "Passw0rd(1)"),
    ("password: get_it(now)", "password: ", "get_it(now)"),
    # quoted values: the other quote kind, an escaped quote, and a literal cut by the excerpt
    ("secret = \"it's \\\"quoted\\\" here\";", 'secret = "', "it's \\\"quoted\\\" here"),
    ("api_key = 'AbCdEf0123456789", "api_key = '", "AbCdEf0123456789"),
]


@pytest.mark.parametrize("text,kept,value", CREDENTIALS)
def test_ingest_fingerprints_credentials_and_keeps_the_key(text, kept, value):
    out = redact.redact(text, profile="ingest")
    assert value not in out
    assert out.startswith(kept + _fp(value)), out


# --------------------------------------------------------------------------- real secrets
REAL_SECRETS = [
    # (text, the secret value, what must survive in front of it)
    ("token sk-ant-api03-ABCDEFGHIJKLMNOP1234 here", "sk-ant-api03-ABCDEFGHIJKLMNOP1234", "token "),
    ("Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345",
     "abcdefghijklmnopqrstuvwxyz012345", "Authorization: Bearer "),
    ("Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA==", "Authorization: Basic "),
    ("aws AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE", "aws "),
    ("gh ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
     "gh "),
    ("slack xoxb-1234567890-abcdefghij", "xoxb-1234567890-abcdefghij", "slack "),
    ("google AIzaSyA1234567890abcdefghijklmnopqrstuv", "AIzaSyA1234567890abcdefghijklmnopqrstuv",
     "google "),
    ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N_XgL0n3",
     "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N_XgL0n3", "jwt "),
    ("api_key=0123456789abcdef0123456789abcdef01234567",
     "0123456789abcdef0123456789abcdef01234567", "api_key="),
    ("session_id: 5f2b9c0e7a1d4c3b8e6f", "5f2b9c0e7a1d4c3b8e6f", "session_id: "),
    ("AES key: 00112233445566778899aabbccddeeff", "00112233445566778899aabbccddeeff", "AES key: "),
    # passwords in connection strings
    ("Server=db01;Database=app;User Id=sa;Password=Sup3rS3cretP4ss;", "Sup3rS3cretP4ss",
     "Server=db01;Database=app;User Id=sa;Password="),
    ("Data Source=.;Initial Catalog=x;pwd=Adm1nAdm1n;", "Adm1nAdm1n",
     "Data Source=.;Initial Catalog=x;pwd="),
    ("postgres://admin:Pa55word123@db.example:5432/app", "Pa55word123", "postgres://admin:"),
]


@pytest.mark.parametrize("text,secret,kept", REAL_SECRETS)
def test_ingest_still_masks_real_secrets(text, secret, kept):
    out = redact.redact(text, profile="ingest")
    assert secret not in out
    assert out.startswith(kept + _fp(secret)), out


def test_ingest_masks_private_key_bodies_complete_or_cut():
    body = "MIIEowIBAAKCAQEAuG0sQ2y5hP4Hk4bA1vVYvUjv0wQbXr2N\nq7Lr0zG8m1x9Qk2pZ8Vb\n"
    pem = f"-----BEGIN RSA PRIVATE KEY-----\n{body}-----END RSA PRIVATE KEY-----\nnext"
    out = redact.redact(pem, profile="ingest")
    assert "uG0sQ2y5" not in out and "q7Lr0zG8" not in out
    assert out.startswith("-----BEGIN RSA PRIVATE KEY-----\n" + _fp("".join(body.split())))
    assert out.endswith("-----END RSA PRIVATE KEY-----\nnext")
    cut = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAE\n…(truncated)"
    out = redact.redact(cut, profile="ingest")
    assert "b3BlbnNzaC1rZXkt" not in out and out.endswith("\n…(truncated)")


def test_ingest_masks_retraces_own_configured_secrets_plainly():
    """Known secrets get the plain mask in both profiles: no fingerprint of ReTrace's own key."""
    text = "key CONFIGURED-KEY-123456 and password=CONFIGURED-KEY-123456"
    out = redact.redact(text, profile="ingest")
    assert out == "key [REDACTED] and password=[REDACTED]"


def test_ingest_is_idempotent_and_survives_the_outbound_pass():
    """Evidence redacted at ingest may be re-posted, and leaves the host through `outbound`:
    neither pass may mangle a fingerprint or mask it again."""
    text = ("password: hunter2hunter2 api_key=0123456789abcdef0123456789abcdef01234567 "
            "Bearer abcdefghijklmnopqrstuvwxyz012345 -----BEGIN PRIVATE KEY-----\nMIIEowIBAAKC\n"
            "-----END PRIVATE KEY----- postgres://a:Pa55word123@h/db")
    once = redact.redact(text, profile="ingest")
    assert redact.redact(once, profile="ingest") == once
    out = redact.redact(once, profile="outbound")
    for value in ("hunter2hunter2", "0123456789abcdef0123456789abcdef01234567", "Pa55word123"):
        assert _fp(value) in out


# --------------------------------------------------------------------------- CWE-798 end to end
@pytest.fixture()
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from reforge.server import app
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


@pytest.mark.parametrize("authority", ["deterministic", "llm"])
def test_a_cwe798_finding_from_ingest_redacted_evidence_shows_the_fingerprint(
        api, monkeypatch, authority):
    """The external bridge stores tool output as evidence through the ingest profile. A CWE-798
    finding citing it is admitted (engine/intake.admit), and the report's Appendix B excerpt and
    the raw export show the fingerprint, the binary's digest and the byte run, never the value."""
    from reforge import raw_export, report_pt
    from reforge.server import store

    monkeypatch.setattr(config, "FINDING_AUTHORITY", authority)
    pid = api.post("/api/projects", json={"name": "cwe798"}).json()["id"]
    value = "Sup3rS3cretP4ss"
    output = (f"strings svc.exe (sha256 {SHA256})\n"
              f"0x0041a2c0  Server=db01;Database=app;User Id=sa;Password={value};\n"
              "0x0041a300  4883ec28488b0d1122334455667788994883c428c3cc")
    r = api.post(f"/api/projects/{pid}/evidence",
                 json={"tool": "mcp__ghidra__list_strings", "args": {"address": "0x0041a2c0"},
                       "output": output, "agent": "static-analyst"})
    assert r.status_code == 200, r.text
    eid = r.json()["evidence_id"]
    r = api.post(f"/api/projects/{pid}/findings", json={"agent": "static-analyst", "finding": {
        "title": "Hardcoded database password", "severity": "HIGH", "status": "HYPOTHESIS",
        "cwe": "CWE-798", "location": "svc.exe+0x1a2c0", "evidence_refs": [eid],
        "plain": "The program carries the database password in its own file.",
        "description": "A SQL Server connection string with a password is embedded in .rdata."}})
    assert r.status_code == 200, r.text
    assert r.json()["finding"]["cwe"] == "CWE-798"

    session = store.get(pid)
    rec = next(e for e in session.evidence if e["id"] == eid)
    assert value not in rec["raw_excerpt"]
    assert SHA256 in rec["raw_excerpt"]

    fp = _fp(value)
    for rendered in (report_pt._deterministic(session), raw_export.build_markdown(session)):
        assert value not in rendered
        assert "Password=" + fp in rendered, "the CWE-798 proof must survive into the report"
        assert SHA256 in rendered
        assert "4883ec28488b0d1122334455667788994883c428c3cc" in rendered
