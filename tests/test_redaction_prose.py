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


# ---- 1. a tool's status or error sentence behind session / auth / token / sig (fix round: only
# a sentence that opens with a status or error phrase and names no credential)
PROSE_UNQUOTED = [
    "Frida session: failed to attach to process 1234 because it was not found",
    "token: not present in the response from the license server at all",
    "sig: not checked by the loader because the image is not signed",
    "session_id: none was created because the handshake failed at step two",
    "auth: unable to reach the domain controller in the time allowed",
    "Session: Timed out after 30 seconds while waiting for the debuggee to stop",
]


@pytest.mark.parametrize("text", PROSE_UNQUOTED)
def test_a_status_sentence_after_a_session_auth_or_token_key_is_kept(text):
    _both(text)


# ---- 2. the same, quoted
PROSE_QUOTED = [
    '{"session": "failed to attach to process 1234 because it was not found"}',
    "auth='refused by the proxy before it reached the host at all'",
    '{"token": "expired at noon and the server did not issue another one"}',
]


@pytest.mark.parametrize("text", PROSE_QUOTED)
def test_a_quoted_status_sentence_after_such_a_key_is_kept(text):
    _both(text)


def test_a_generated_word_inside_a_status_sentence_is_still_masked():
    sid = "5f2b9c0e" "7a1d4c3b8e6f"
    text = f"session: failed to resume {sid} because the handshake was reset"
    assert ingest(text) == f"session: failed to resume {_fp(sid)} because the handshake was reset"
    out = outbound(text)
    assert sid not in out and "because the handshake was reset" in out


def test_an_address_or_a_pid_in_such_a_sentence_is_not_a_credential():
    _both("session: failed at 0x00401234 because it was not found in process 4242")


#: Security review of the first round (reproduced): a sentence that tells a credential. Each is
#: masked whole, in both profiles, as on main.
TELLS_A_SECRET = [
    ("pin: the default pin is 4711 for all the devices",
     "the default pin is 4711 for all the devices"),
    ("pass: the password is Winter2024! and it is the same on all hosts",
     "the password is Winter2024! and it is the same on all hosts"),
    ("auth: user admin with the password letmein is used for the login",
     "user admin with the password letmein is used for the login"),
    ("sig: the HMAC key is supersecretkey and it signs every request",
     "the HMAC key is supersecretkey and it signs every request"),
    ("auth: the shared secret is correct horse battery staple and it never changes",
     "the shared secret is correct horse battery staple and it never changes"),
    ('HKLM\\SOFTWARE\\Vendor\\Auth = "the service password is Pa55word and it is used"',
     "the service password is Pa55word and it is used"),
    ("auth_token: the token is abcdefghijklmnop and it is sent with every request",
     "the token is abcdefghijklmnop and it is sent with every request"),
    ('{"token": "the token for the service is QWERTYqwertyQWERTY and it never expires"}',
     "the token for the service is QWERTYqwertyQWERTY and it never expires"),
    ("admin_pass: the first one is Winter2024 and it is used on the hosts",
     "the first one is Winter2024 and it is used on the hosts"),
    ("access_token: valid for one hour and it is Zk9vYmFyQmF6 for the api",
     "valid for one hour and it is Zk9vYmFyQmF6 for the api"),
    ("user_pin: the pin of the operator is 9921 and it is on the card",
     "the pin of the operator is 9921 and it is on the card"),
    # A status opening that then names a credential is no status sentence.
    ("auth: failed for user admin because the password letmein was wrong",
     "failed for user admin because the password letmein was wrong"),
    ("PIN: 4711 was rejected by the device because it is locked",
     "4711 was rejected by the device because it is locked"),
]


@pytest.mark.parametrize("text,value", TELLS_A_SECRET)
def test_a_sentence_that_tells_a_credential_is_masked_whole(text, value):
    assert ingest(text) == text.replace(value, _fp(value))
    assert value not in outbound(text)
    for word in ("4711", "Winter2024", "letmein", "supersecretkey", "battery", "Pa55word",
                 "abcdefghijklmnop", "QWERTYqwertyQWERTY", "Zk9vYmFyQmF6", "9921"):
        if word in text:
            assert word not in ingest(text) and word not in outbound(text)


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
    # Security review of the first round: the label is the word before "is".
    ("the AWS secret access key is wJalrXUtnFEMI" "/K7MDENG/bPxRfiCYEXAMPLEKEY",
     "wJalrXUtnFEMI" "/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    ("The hardcoded API key is Zm9vYmFyYmF6" "cXV4MTIzNDU2Nzg5MGFiY2RlZg==",
     "Zm9vYmFyYmF6" "cXV4MTIzNDU2Nzg5MGFiY2RlZg=="),
    ("the secret is " + "7f" * 18, "7f" * 18),
    ("license key is QUJDREVGR0hJSktMTU5P" "UFFSU1RVVldYWVo3Nzc3", "QUJDREVGR0hJSktMTU5P" "UFFSU1RVVldYWVo3Nzc3"),
    ("the signing key is QmFzZTY0U2Vj" "cmV0S2V5TWF0ZXJpYWxGb3JUZXN0aW5nMQ==",
     "QmFzZTY0U2Vj" "cmV0S2V5TWF0ZXJpYWxGb3JUZXN0aW5nMQ=="),
    ("IV is " + "0a1b2c3d" * 4, "0a1b2c3d" * 4),
    ("X-Signature: " + "9e" * 32, "9e" * 32),
    ("X-Amz-Signature=" + "5d" * 32, "5d" * 32),
    ("X-Hub-Signature-256: QmFzZTY0U2Vj" "cmV0S2V5TWF0ZXJpYWxGb3JUZXN0aW5nMQ==",
     "QmFzZTY0U2Vj" "cmV0S2V5TWF0ZXJpYWxGb3JUZXN0aW5nMQ=="),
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
