"""Secret redaction for anything that could end up in logs, tool outputs, the UI, or reports.

Treat all of those surfaces as potentially observable. We mask (a) the concrete secrets we
know about from config (API keys, auth token) and (b) common secret-looking patterns, so a
leaked key in a tool output / LLM message / exception never reaches the screen verbatim.

Two profiles, because the same text has two different jobs:

* ``outbound`` (the default) is for text leaving the host: model egress, operational logs, the
  support bundle. It keeps the broad catch-all that masks any run of 40 or more hex characters,
  so an unlabelled key printed alone does not leave. Its output is pinned byte for byte by
  ``tests/test_redaction_profiles.py``; do not change it without the threat-model owner.
* ``ingest`` is for tool output becoming stored evidence, and for framing target-derived content
  to the model. Hashes, byte runs, hex dumps, opcode sequences and overflow payload bytes are the
  proof of a finding, so the hex catch-all is dropped. Secrets are still masked, but a value
  found in the target (a credential behind a ``password=`` / ``api_key:`` key, a provider token, a
  private key body, a URL password) is replaced with a fingerprint instead of erased, so a CWE-798
  hardcoded-credential finding stays provable without carrying the value::

      password: hu…[REDACTED len=14 sha256:76880d60191af3b3]

  The key name and separator are kept verbatim; then the first 2 characters (only when the value
  is at least 8 characters long), the length, and the first 16 hex digits of the SHA-256 of the
  value. That is the same digest as ``engine.secrets`` stores in ``value_hash``, so an evidence
  record and a CWE-798 finding about the same value can be matched, and the client can match it
  against its own secret store. ReTrace's own configured secrets are replaced by the plain mask in
  both profiles, never fingerprinted. Code behind a credential key is not a value and is kept
  (`password = FUN_00401a30(param_1);`, `printf("Password: %s")`), so decompiled evidence of how
  a program handles its password stays readable.

  Limits: a low-entropy password can be confirmed by guessing against its fingerprint (the same
  holds for ``value_hash``); a hex dump of memory that holds a secret still encodes it; a literal
  with no credential key in front of it (`strcmp(input, "s3cret")`) is not recognised. Text sent
  to a remote model passes through the model gateway, which applies ``outbound`` on top.
"""
import hashlib
import re
from collections.abc import Callable
from typing import Iterable

_MASK = "[REDACTED]"

#: The profiles `redact()` accepts. Anything else is a caller bug and raises ValueError.
PROFILES = ("outbound", "ingest")

# --------------------------------------------------------------------------- outbound
# Generic high-confidence secret patterns (provider keys, bearer tokens, long hex/base64 blobs).
# The outbound profile: do not edit (pinned by the golden test).
_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9\-_]{16,}"),                 # OpenAI / Anthropic style
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-_\.=]{16,}"),  # Authorization: Bearer ...
    re.compile(r"\b[A-Fa-f0-9]{40,}\b"),                   # long hex (sha/tokens)
    re.compile(r"(?i)(api[_-]?key|token|secret|password)\s*[=:]\s*['\"]?[A-Za-z0-9\-_\.]{12,}"),
]


# --------------------------------------------------------------------------- ingest
#: Minimum length of an unquoted value behind a credential key before it is fingerprinted.
_MIN_VALUE = 4
#: Values at least this long keep their first 2 characters; shorter ones keep none.
_KEEP_HEAD_FROM = 8


def fingerprint(value: str) -> str:
    """The ingest mask for one secret value: ``hu…[REDACTED len=14 sha256:<16 hex>]``.

    The digest is the first 16 hex digits of SHA-256 over the value as found (UTF-8), the same
    as `engine.secrets` stores as ``value_hash``. The first 2 characters are kept only for
    values of at least 8 characters, so a short value does not lose half of itself.
    """
    v = str(value)
    digest = hashlib.sha256(v.encode("utf-8", "replace")).hexdigest()[:16]
    head = v[:2] + "…" if len(v) >= _KEEP_HEAD_FROM else ""
    return f"{head}[REDACTED len={len(v)} sha256:{digest}]"


def _already_masked(value: str) -> bool:
    return "[REDACTED" in value


# Words that make the key of a key/value pair a credential key. A key may carry any prefix
# (`db_password`, `client_secret`, `x-api-key`, `accessToken`) but must END with one of these and
# be followed directly by its separator, so `token_type`, `secretary` and `password_policy` are
# not credential keys. Bare `pass` must start the key or follow a separator (`bypass` is not one).
_CRED_WORDS = (
    r"pass(?:word|wd|phrase)|pwd|(?<![A-Za-z0-9])pass|secret|api[_.\-]?key|apikey|"
    r"access[_.\-]?key|account[_.\-]?key|private[_.\-]?key|secret[_.\-]?key|token|"
    r"session[_.\-]?(?:id|key|token)|sessionid|credentials?"
)
_CRED_KV = re.compile(
    r"(?i)(?P<key>(?<![A-Za-z0-9_.\-])[A-Za-z0-9_.\-]*?(?:" + _CRED_WORDS + r"))"
    r"(?P<sep>[\"']?\s*(?::=|=>|[:=])\s*)"
    # A quoted value runs to its closing quote (backslash escapes included) or to the end of the
    # line when the excerpt cut it, so a long or unterminated literal is not left in clear.
    r"(?:(?P<q>[\"'`])(?P<qv>(?:\\.|(?!(?P=q))[^\r\n\\]){1,4096})(?P<qe>(?P=q)?)"
    r"|(?P<v>[^\s\"'`,;&<>]{" + str(_MIN_VALUE) + r",}))"
)
# An unquoted value that is code, not a credential, so `password = FUN_00401a30(param_1);` (the
# evidence of how the program handles its password) stays readable. Decompiler and disassembler
# names and constants are code anywhere; an expression (a call, a dereference, a cast) only in a
# C-style assignment with spaces around `=`, because `password=Passw0rd(1)` is a value.
_CODE_NAME = re.compile(
    r"(?:param_\d+|local_[0-9A-Fa-f]+|[a-z]{1,3}Var\d+|unaff_\w+|extraout_\w+|in_(?:[A-Z]{2}\w*|stack_\w+)"
    r"|(?:FUN|DAT|PTR|LAB|SUB|UNK|sub|unk|off|byte|word|dword|qword)_[0-9A-Fa-f]+"
    r"|NULL|nullptr|null|None|true|false|TRUE|FALSE|0x[0-9A-Fa-f]{1,16})\Z"
    r"|%[-+ #0-9.*]*(?:hh|ll|[hlLqjztIw])?[diouxXeEfFgGaAcCsSpnZ]"    # printf: "Password: %s\n"
)
_CODE_EXPR = re.compile(r"[*&(!]|[A-Za-z_]\w*\(")
_C_IDENT = re.compile(r"[A-Za-z_]\w*\Z")
# `<password>hunter2</password>`, `<ApiKey>...</ApiKey>`.
_CRED_XML = re.compile(
    r"(?i)(?P<open><(?P<tag>[A-Za-z0-9_.\-]*?(?:" + _CRED_WORDS + r"))>)"
    r"(?P<v>[^<\r\n]{1,512})(?P<close></(?P=tag)>)"
)
# A crypto key given as hex behind a `key` label (`AES key: 0011...`, `key=0x...`): CWE-321 proof
# that must not travel verbatim. Only hex of 128 bits or more, so `registry key: HKLM\...` stays,
# and never behind `public key`, which is not a secret.
_HEX_KEY = re.compile(
    r"(?i)(?P<key>(?<![A-Za-z0-9])(?<!public[_.\- ])(?!public[_.\- ]?key)"
    r"(?:[A-Za-z0-9]+[_.\- ])?key\s*[:=]\s*(?:0x)?)"
    r"(?P<v>[A-Fa-f0-9]{32,})\b"
)
# `-----BEGIN RSA PRIVATE KEY----- ... -----END RSA PRIVATE KEY-----`, also when the excerpt was
# cut before the END line: the body runs to the END line or to the first non-PEM character.
_PEM = re.compile(
    r"(?P<begin>-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)"
    r"(?P<body>[A-Za-z0-9+/=:,\-\s]*?)"
    r"(?P<end>-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|(?=[^A-Za-z0-9+/=:,\-\s])|\Z)"
)
# `scheme://user:password@host`: the password, nothing else of the URL.
_URL_CRED = re.compile(
    r"(?i)(?P<pre>\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@'\"<>]{1,128}:)"
    r"(?P<v>[^\s@/'\"<>]{1,256})(?P<at>@)"
)
# `Authorization: Basic dXNlcjpwYXNz`, `Authorization: Bearer ...`: the scheme stays.
_AUTH_HEADER = re.compile(
    r"(?i)(?P<pre>\bauthorization[\"']?\s*[:=]\s*[\"']?(?:basic|bearer|ntlm|negotiate|token)\s+)"
    r"(?P<v>[A-Za-z0-9+/=._\-~]{4,})"
)
_BEARER = re.compile(r"(?i)(?P<pre>\bbearer\s+)(?P<v>[A-Za-z0-9+/=._\-~]{16,})")
# Provider token formats, recognisable with no key in front of them.
_PROVIDER = re.compile(
    r"(?P<v>(?<![A-Za-z0-9])sk-[A-Za-z0-9\-_]{16,}"                    # OpenAI / Anthropic
    r"|\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b"     # AWS key ids
    r"|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}"   # GitHub
    r"|\bxox[abposr]-[A-Za-z0-9\-]{10,}"                                 # Slack
    r"|\bAIza[0-9A-Za-z\-_]{35}"                                         # Google API key
    r"|\b[rsp]k_(?:live|test)_[A-Za-z0-9]{16,}"                          # Stripe
    r"|\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})"  # JWT
)


def _sub_value(m: re.Match[str]) -> str:
    """Replace the `v` group of a match with its fingerprint, keeping everything around it."""
    value = m.group("v")
    if _already_masked(value):
        return m.group(0)
    start, end = m.span("v")
    whole = m.group(0)
    base = m.start(0)
    return whole[:start - base] + fingerprint(value) + whole[end - base:]


def _is_code(value: str, sep: str, following: str) -> bool:
    """True when an unquoted value behind a credential key is program code, not a value."""
    if _CODE_NAME.match(value):
        return True
    c_assignment = sep.strip() == "=" and sep[:1].isspace() and sep[-1:].isspace()
    if not c_assignment:
        return False
    # `password = *(char **)...`, `token = get_token(ctx);`, and `password = user_input;` (an
    # identifier closed by `;`). A connection string's `Password=Sup3r;` has no spaces.
    return bool(_CODE_EXPR.match(value)) or (following == ";" and bool(_C_IDENT.match(value)))


def _sub_kv(m: re.Match[str]) -> str:
    key, sep, q = m.group("key"), m.group("sep"), m.group("q")
    value = m.group("qv") if q else m.group("v")
    if _already_masked(value):
        return m.group(0)
    # `PWD=/home/user` is the shell's working directory, not an ODBC password.
    if key.lower() in ("pwd", "oldpwd") and value.startswith(("/", "~")):
        return m.group(0)
    if not q and _is_code(value, sep, m.string[m.end():m.end() + 1]):
        return m.group(0)
    masked = fingerprint(value)
    return f"{key}{sep}{q}{masked}{m.group('qe')}" if q else f"{key}{sep}{masked}"


def _sub_pem(m: re.Match[str]) -> str:
    body = m.group("body")
    core = "".join(body.split())
    after = m.string[m.end("body"):m.end("body") + len(_MASK) + 1]
    if not core or _already_masked(body) or _already_masked(after):
        return m.group(0)          # an empty body, or one fingerprinted already
    lead = body[:len(body) - len(body.lstrip())]
    trail = body[len(body.rstrip()):]
    return f"{m.group('begin')}{lead}{fingerprint(core)}{trail}{m.group('end')}"


#: The ingest rules, applied in order after the known-secret replacement.
_INGEST_RULES: list[tuple[re.Pattern[str], Callable[[re.Match[str]], str]]] = [
    (_PEM, _sub_pem),
    (_URL_CRED, _sub_value),
    (_AUTH_HEADER, _sub_value),
    (_BEARER, _sub_value),
    (_PROVIDER, _sub_value),
    (_CRED_XML, _sub_value),
    (_CRED_KV, _sub_kv),
    (_HEX_KEY, _sub_value),
]


def _known_secrets() -> Iterable[str]:
    # Imported lazily to avoid a circular import with config.
    try:
        from . import config
    except Exception:  # noqa: BLE001
        return []
    out = []
    for name in ("ANTHROPIC_API_KEY", "NVD_API_KEY", "LOCAL_API_KEY", "AUTH_TOKEN"):
        v = getattr(config, name, "")
        if isinstance(v, str) and len(v) >= 6 and v.lower() not in ("ollama", ""):
            out.append(v)
    return out


def redact(text: str, profile: str = "outbound") -> str:
    """Return text with known secrets and secret-looking tokens masked.

    `profile` is ``"outbound"`` (default: text leaving the host, today's rules unchanged) or
    ``"ingest"`` (tool output becoming evidence, and framing for the model: evidence kept,
    credentials fingerprinted). See the module docstring. Any other profile raises ValueError.
    """
    if profile not in PROFILES:
        raise ValueError(f"unknown redaction profile {profile!r}; expected one of {PROFILES}")
    if not text or not isinstance(text, str):
        return text
    out = text
    for sec in _known_secrets():
        if sec:
            out = out.replace(sec, _MASK)
    if profile == "outbound":
        for pat in _PATTERNS:
            out = pat.sub(_MASK, out)
        return out
    for pat, repl in _INGEST_RULES:
        out = pat.sub(repl, out)
    return out


def mask(value: str, keep: int = 4) -> str:
    """Mask a value for display: keep the last few chars, hide the rest. Empty stays empty."""
    if not value:
        return ""
    v = str(value)
    if len(v) <= keep:
        return "•" * len(v)
    return "•" * (len(v) - keep) + v[-keep:]
