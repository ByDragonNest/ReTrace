"""Batch 21, task 9: false positives of the ingest redaction found in a real run.

A tool reply quoted in a finding came back as `[REDACTED len=236]`: a sentence after `session:`,
a function's signature bytes, a registry path behind `lpSubKey`, a JSON `null`. Each false
positive below is pinned in both profiles, and next to it the secret of the same shape that must
still be masked; the true-positive tables of `test_redaction_profiles.py` are unchanged.
"""
from __future__ import annotations

import hashlib
import hmac

import pytest

from reforge import redact

KEY = bytes(range(32))


def ingest(text: str) -> str:
    return redact.redact(text, profile="ingest", fp_key=KEY)


def outbound(text: str) -> str:
    return redact.redact(text, profile="outbound")


def _fp(value: str) -> str:
    digest = hmac.new(KEY, value.encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    return f"[REDACTED len={len(value)} hmac:{digest}]"


def _both(text: str) -> None:
    assert ingest(text) == text
    assert outbound(text) == text


# ---- 1. an unquoted sentence behind session / PIN / auth / token
PROSE_UNQUOTED = [
    "Frida session: failed to attach to process 1234 because it was not found",
    "PIN: please enter the four digit code shown on the device screen",
    "auth: the server rejected the request because the scheme was unsupported",
    "token: not present in the response from the license server at all",
    "sig: not checked by the loader because the image is not signed",
    "UserPass: the first pass over the import table found nothing at all",
    "session_id: none was created because the handshake failed at step two",
]


@pytest.mark.parametrize("text", PROSE_UNQUOTED)
def test_a_sentence_after_a_session_pin_auth_or_token_key_is_kept(text):
    _both(text)


# ---- 2. a quoted sentence behind "session" / "token" / "pass"
PROSE_QUOTED = [
    '{"session": "failed to attach to process 1234 because it was not found"}',
    '{"token": "the license server returned no token for this machine today"}',
    '{"pass": "the first pass over the import table found nothing at all"}',
    "auth='the request was refused by the proxy before it reached the host'",
]


@pytest.mark.parametrize("text", PROSE_QUOTED)
def test_a_quoted_sentence_after_such_a_key_is_kept(text):
    _both(text)


def test_a_credential_inside_such_a_sentence_is_still_masked():
    """A sentence keeps its words, not its credentials: the first word when it is no plain word
    (a PIN, a token), and any word that looks generated, quoted or not."""
    tok = "Zk9vYmFy" "QmF6UXV4MTIz"
    assert ingest(f"token: {tok} was rejected by the server at noon") == \
        f"token: {_fp(tok)} was rejected by the server at noon"
    assert ingest("PIN: 4711 was rejected by the device because it is locked") == \
        f"PIN: {_fp('4711')} was rejected by the device because it is locked"
    sid = "5f2b9c0e" "7a1d4c3b8e6f"
    assert ingest(f"session: the {sid} session expired because of the timeout") == \
        f"session: the {_fp(sid)} session expired because of the timeout"
    assert ingest(f'{{"token": "the value is {tok} and it was set by the tool"}}') == \
        f'{{"token": "the value is {_fp(tok)} and it was set by the tool"}}'
    for text in (f"token: {tok} was rejected by the server at noon",
                 f"session: the {sid} session expired because of the timeout"):
        out = outbound(text)
        assert tok not in out and sid not in out
        assert "because" in out or "rejected by the server" in out


def test_an_address_or_a_pid_in_such_a_sentence_is_not_a_credential():
    _both("session: failed at 0x00401234 because it was not found in process 4242")


@pytest.mark.parametrize("text,value", [
    ("password: correct horse battery staple", "correct horse battery staple"),
    ("password: it is the name of my dog and the year", "it is the name of my dog and the year"),
    ("passphrase: the quick brown fox jumps over the lazy dog",
     "the quick brown fox jumps over the lazy dog"),
    ("secret: it is the name of my dog and the year", "it is the name of my dog and the year"),
    ("pass: correct horse battery staple", "correct horse battery staple"),
    ("token: abcdefghijklmnopqrstuv", "abcdefghijklmnopqrstuv"),
    ("auth: abcdefghijklmnopqrstuv", "abcdefghijklmnopqrstuv"),
    ("session=Ab12Cd34Ef56", "Ab12Cd34Ef56"),
    ("PIN=1234", "1234"),
    ('{"token": "Zk9vYmFy' 'QmF6UXV4MTIz"}', "Zk9vYmFy" "QmF6UXV4MTIz"),
    # Four words, no sentence: a passphrase behind any key stays masked whole.
    ("token: correct horse battery staple", "correct horse battery staple"),
    ("session: correct horse battery staple", "correct horse battery staple"),
])
def test_a_passphrase_or_a_token_is_still_masked_whole(text, value):
    assert ingest(text) == text.replace(value, _fp(value))
    assert value not in outbound(text)


# ---- 3. crypto labels read as whole words
MATERIAL_FP = [
    "The function signature: 4883ec28488b0d112233445566778899aabb",  # 36 hex digits
    "signature: QmFzZTY0U2Vj" "cmV0S2V5TWF0ZXJpYWxGb3JUZXN0aW5nMQ==",
    "authority: QmFzZTY0U2Vj" "cmV0S2V5TWF0ZXJpYWxGb3JUZXN0aW5nMQ==",
    "lpSubKey: SOFTWARE/Microsoft/Windows/CurrentVersion/RunOnceExtraLongPathA1",
    "hSubKey RegOpenKeyExW/SOFTWARE/Policies/Microsoft/Windows/System/Scripts",
    "signing key at /Users/analyst/Desktop/project/keys/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "keyboard: QmFzZTY0U2Vj" "cmV0S2V5TWF0ZXJpYWxGb3JUZXN0aW5nMQ==",
    "hotkey: QmFzZTY0U2Vj" "cmV0S2V5TWF0ZXJpYWxGb3JUZXN0aW5nMQ==",
]


@pytest.mark.parametrize("text", MATERIAL_FP)
def test_a_label_holding_sign_key_or_auth_inside_a_word_is_no_crypto_label(text):
    _both(text)


@pytest.mark.parametrize("text,value", [
    ("signing key: QmFzZTY0U2Vj" "cmV0S2V5TWF0ZXJpYWxGb3JUZXN0aW5nMQ==",
     "QmFzZTY0U2Vj" "cmV0S2V5TWF0ZXJpYWxGb3JUZXN0aW5nMQ=="),
    ("signing key QmFzZTY0U2Vj" "cmV0S2V5TWF0ZXJpYWxGb3JUZXN0aW5nMQ==",
     "QmFzZTY0U2Vj" "cmV0S2V5TWF0ZXJpYWxGb3JUZXN0aW5nMQ=="),
    ("KeyBlob: QmFzZTY0U2Vj" "cmV0S2V5TWF0ZXJpYWxGb3JUZXN0aW5nMQ==",
     "QmFzZTY0U2Vj" "cmV0S2V5TWF0ZXJpYWxGb3JUZXN0aW5nMQ=="),
    ("dpapi_machinekey:0x" + "34" * 20, "34" * 20),
    ("authtoken " + "a7" * 20, "a7" * 20),
    ("JWT_SIGN=" + "e5" * 16, "e5" * 16),
    ("awssecretaccesskey: " + "b8" * 20, "b8" * 20),
    ("githubtoken=" + "c9" * 20, "c9" * 20),
])
def test_a_crypto_label_as_a_whole_or_glued_word_still_masks(text, value):
    assert ingest(text) == text.replace(value, _fp(value))
    assert value not in outbound(text)


# ---- 4. literals and closing brackets
@pytest.mark.parametrize("text", [
    '{"token": null}', '{"password": true}', '[{"secret": false}]', "{'auth': None}",
    "token: null", 'x = {"session": nil}',
])
def test_a_literal_is_never_masked_and_the_brace_stays(text):
    _both(text)


def test_a_closing_brace_after_a_value_belongs_to_the_object():
    assert ingest('{"token": Abcd1234}') == '{"token": ' + _fp("Abcd1234") + "}"
    assert ingest('[{"pin": 98765}]') == '[{"pin": ' + _fp("98765") + "}]"
    # No opener before the key: the brace is part of the value.
    assert ingest("password=Ab12}") == "password=" + _fp("Ab12}")
    assert ingest('{"token": Abcd123}}') == '{"token": ' + _fp("Abcd123}") + "}"


@pytest.mark.parametrize("text", PROSE_UNQUOTED + PROSE_QUOTED + MATERIAL_FP + [
    "token: Zk9vYmFy" "QmF6UXV4MTIz was rejected by the server at noon",
    "PIN: 4711 was rejected by the device because it is locked",
    '{"token": Abcd1234}',
])
def test_every_case_is_idempotent(text):
    once = ingest(text)
    assert ingest(once) == once
