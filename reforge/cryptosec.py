"""Weak-cryptography and hardcoded-secret detection for binary vulnerability auditing.

Signature-based scan over the binary's bytes/strings (+ imports) for:
  - weak/broken crypto algorithms (MD5/SHA1/DES/RC4/RC2/Blowfish/ECB)  -> CWE-327/328/326
  - insecure RNG (rand/srand for security)                              -> CWE-338/330
  - hardcoded secrets (private keys, cloud/API tokens, passwords)       -> CWE-798/321

Secrets are REDACTED in the output: no character of a value is kept, only its length and, with
the project's fingerprint key (`fp_key`), its keyed fingerprint (`engine.secrets.mask_value`, the
shape `redact.fingerprint` writes into evidence). A key name, a separator and a known non-secret
format prefix (`AKIA`, `ghp_`, `eyJ`, ...) are kept. The context shown for a secret is the match
itself with the value masked, never the bytes around it. As always, presence is a strong lead,
not proof of misuse.

What a secret value is (W2-14), stated because it is a deliberate trade-off:

* A control byte (NUL, any byte below 0x20, DEL) ends a value, and only spaces or tabs may sit
  between a key and its `=`/`:`. A value never spans two C strings, so a "Password:" label
  followed by the next NUL-terminated UI string is not a password. The cost: a credential stored
  with an embedded control byte, or split across two strings, is not reported.
* A quoted value (`Password="..."`, `'...'`) may contain spaces; an unquoted one may not.
* An unquoted, all-letter value followed, in the same C string, by another word that is not a
  `key=` pair is a UI message, not a credential: "Password: must be at least 8 characters" has
  "must" as its "value" (R2-25c). The cost: `Password: letmein now` is not reported either. A
  value with a digit or a symbol, or one followed by nothing, a delimiter, punctuation or another
  `key=value` pair, is still a credential.
* A connection string is one C string; its parts are bounded (the server part 1024 bytes, then up
  to 10 `key=value;` pairs of 128 bytes before the password), so the scan is linear in the size of
  the image. A password match at a connection string's own `Pwd=` is that connection string's
  credential, not a second finding; any other password match is reported.
* Each type reports at most `_MAX_PER_TYPE` distinct matches; the rest are counted in
  `secrets_truncated` and named, with their first offsets, in one INFO note (a lower bound past
  `_MAX_TRACKED`, listed in `secrets_truncated_lower_bound`). Memory does not grow with the
  number of matches.
"""
import hashlib
import re
from typing import Any, Dict, List, Optional

# (label, STRONG-regex, WEAK-regex, cwe, severity, note)
#   STRONG = an actual crypto API/constant reference (EVP_*, CALG_*, *_Init/_set_key): a real use
#            signal → keep at `severity`, still a HYPOTHESIS until confirmed it's used for security.
#   WEAK   = the bare algorithm name somewhere in the image. In a large binary (RTL, UI strings,
#            resource tables, protocol lists) the name alone is almost always a false positive, so a
#            weak-only match is demoted to a low-severity INDICATOR instead of a MEDIUM/HIGH finding.
_WEAK = [
    ("MD5",        re.compile(rb"MD5_Init|MD5_Update|EVP_md5|CALG_MD5"),
                   re.compile(rb"(?i)\bMD5\b"),                                 "CWE-328", "MEDIUM",
     "Cryptographically broken hash (collisions). Do not use for security signatures/integrity."),
    ("MD4/MD2",    re.compile(rb"EVP_md4|EVP_md2|CALG_MD4|CALG_MD2|MD4_Init"),
                   re.compile(rb"(?i)\bMD4\b|\bMD2\b"),                         "CWE-328", "MEDIUM",
     "Obsolete and broken hash."),
    ("SHA-1",      re.compile(rb"SHA1_Init|SHA1_Update|EVP_sha1|CALG_SHA1"),
                   re.compile(rb"(?i)\bSHA-?1\b"),                              "CWE-328", "MEDIUM",
     "SHA-1 is subject to collisions; deprecated for security uses."),
    ("RC4",        re.compile(rb"RC4_set_key|RC4\(|EVP_rc4|CALG_RC4"),
                   re.compile(rb"(?i)\bRC4\b|ARCFOUR"),                         "CWE-327", "HIGH",
     "Broken stream cipher; does not offer adequate confidentiality."),
    ("DES/3DES",   re.compile(rb"DES_set_key|DES_ecb|DES_cbc|EVP_des|CALG_3?DES"),
                   re.compile(rb"(?i)\b3DES\b|triple ?des|\bdes-(?:cbc|ecb)\b"), "CWE-327", "HIGH",
     "DES/3DES: key too weak, deprecated."),
    ("RC2",        re.compile(rb"CALG_RC2|EVP_rc2|RC2_set_key"),
                   re.compile(rb"(?i)\bRC2\b"),                                 "CWE-327", "MEDIUM",
     "Weak legacy cipher."),
    ("Blowfish",   re.compile(rb"EVP_bf_|BF_set_key"),
                   re.compile(rb"(?i)\bblowfish\b"),                            "CWE-327", "LOW",
     "Legacy cipher (64-bit block)."),
    ("ECB mode",   re.compile(rb"MODE_ECB|CRYPT_MODE_ECB|EVP_[a-z0-9_]*_ecb"),
                   re.compile(rb"(?i)\b-ecb\b|ECB mode"),                       "CWE-327", "HIGH",
     "ECB mode: does not hide plaintext patterns."),
]

_RNG_SYMS = {"rand", "srand", "random", "drand48", "lrand48"}

_CTRL = rb"\x00-\x1f\x7f"
#: The unquoted value of a `password=` / `api_key=` pair: printable, no quote or delimiter. Control
#: bytes (NUL above all) end it: a value never spans two C strings, and without this a "Password:"
#: label followed by the next NUL-terminated UI string ("Password:\0Remember my password") read as
#: a password with "\0Remember" as its value (benchmarks fixture `pe_password_ui_label.exe`).
_VALUE = rb"[^\x00-\x20\x7f'\";<>]"
#: Between a key and its value: spaces and tabs only. `\s` let "Password:\nRemember me" through.
_SEP = rb"[ \t]*[=:][ \t]*"


def _key_value(keys: bytes, min_len: int) -> "re.Pattern[bytes]":
    """`key = value`, the value unquoted (`_VALUE`) or quoted, bounded (Oracle and .NET quote
    passwords: `Password="..."`)."""
    quoted = (rb'"[^"' + _CTRL + rb"]{%d,256}\"|'[^'" + _CTRL + rb"]{%d,256}'") % (min_len, min_len)
    return re.compile(rb"(?i)(?:" + keys + rb")" + _SEP + rb"(?P<val>" + quoted + rb"|" + _VALUE
                      + rb"{%d,})" % min_len)


_PART = rb"[^;" + _CTRL + rb"]"
#: One connection string, inside one C string: no control byte anywhere in it, every part bounded.
#: The key starts the string or follows a separator (`;`, a space, a quote, `(`), so `--server=`
#: in prose is not a start. The server part may be 1024 bytes (an Oracle TNS `Data Source=
#: (DESCRIPTION=...)` is several hundred), then up to 10 `key=value;` pairs of at most 128 bytes
#: before `Pwd=` / `Password=`, whose value may be quoted. The credential is the `cred` group, and
#: its offset is the one reported. The previous `[^;]{2,};.*?` ran from each `server=` to the end
#: of the line: quadratic, 40 s of CPU on 256 KB of `server=ab;`. Bounded, the worst shape measured
#: (` server=` x16 then `;`, repeated) costs under 1 s of CPU per MB.
_CONNECTION_STRING = re.compile(
    rb"(?i)(?:(?<=[\x00-\x20;\"'(])|^)(?:data source|server|initial catalog)[ \t]*=" + _PART
    + rb"{2,1024};(?:" + _PART + rb"{0,128};){0,10}?[ \t]*(?P<cred>(?:pwd|password)[ \t]*=[ \t]*"
    rb"(?P<cval>\"[^\"" + _CTRL + rb"]{1,256}\"|'[^'" + _CTRL + rb"]{1,256}'|" + _PART
    + rb"{2,256}))")

# (label, byte-regex, cwe, severity)
_SECRETS = [
    ("Private key", re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
     "CWE-321", "CRITICAL"),
    ("AWS Access Key", re.compile(rb"\bAKIA[0-9A-Z]{16}\b"), "CWE-798", "HIGH"),
    ("Google API key", re.compile(rb"\bAIza[0-9A-Za-z_\-]{35}\b"), "CWE-798", "HIGH"),
    ("Slack token",    re.compile(rb"\bxox[baprs]-[0-9A-Za-z-]{10,}"), "CWE-798", "HIGH"),
    ("GitHub token",   re.compile(rb"\bghp_[0-9A-Za-z]{36}\b|\bgithub_pat_[0-9A-Za-z_]{22,}"),
     "CWE-798", "HIGH"),
    ("JWT",            re.compile(rb"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
     "CWE-798", "MEDIUM"),
    ("Bearer token",   re.compile(rb"(?i)bearer [A-Za-z0-9._\-]{12,}"), "CWE-798", "MEDIUM"),
    ("Plaintext password", _key_value(rb"password|passwd|pwd", 4), "CWE-798", "MEDIUM"),
    ("API/secret key", _key_value(rb"api[_-]?key|secret[_-]?key|access[_-]?token", 6),
     "CWE-798", "MEDIUM"),
    ("Connection string", _CONNECTION_STRING, "CWE-798", "MEDIUM"),
]


#: The non-secret head a provider token keeps (its documented format prefix). The mask covers the
#: whole token, as the ingest redaction's does, so its length and fingerprint match the evidence.
_TOKEN_PREFIX = {
    "AWS Access Key": re.compile(rb"AKIA"),
    "Google API key": re.compile(rb"AIza"),
    "Slack token": re.compile(rb"xox[baprs]-"),
    "GitHub token": re.compile(rb"github_pat_|ghp_"),
    "JWT": re.compile(rb"eyJ"),
    "Bearer token": re.compile(rb"(?i)bearer "),
}
#: Connection-string keys whose value is not a secret and is kept in the context (server, port,
#: database, provider, user, options). Free-text keys (`Application Name`) are not on it. Every
#: other pair value is masked (security M2), and so is an allow-listed value with a credential
#: shape (`_pair_context`):
#: an allow-list, because a deny-list of secret-looking keys misses `AccountKey`, `Extended
#: Properties="...Password=..."` and the next vendor's spelling. Compared lower case, with `_`
#: and runs of spaces read as one space.
_NON_SECRET_KEYS = frozenset({
    "server", "data source", "datasource", "address", "addr", "network address", "host",
    "hostname", "port", "database", "initial catalog", "provider", "driver", "dsn", "uid",
    "user id", "userid", "user", "username", "connect timeout", "connection timeout", "timeout",
    "command timeout", "encrypt", "trustservercertificate", "trusted connection",
    "integrated security", "multipleactiveresultsets", "pooling", "min pool size",
    "max pool size", "persist security info",
    "network library", "failover partner", "charset", "sslmode", "mars connection",
    "connection lifetime", "packet size", "language", "current language", "applicationintent",
    "multisubnetfailover", "protocol", "service name", "sid",
})


def _text(b: bytes) -> str:
    """Printable ASCII of a key or a format prefix (everything else becomes "?"), one line."""
    return "".join(chr(c) if 32 <= c < 127 else "?" for c in b)


def _unquote(b: bytes) -> bytes:
    return b[1:-1] if len(b) >= 2 and b[:1] in (b'"', b"'") and b[-1:] == b[:1] else b


def _mask(value: bytes, fp_key: Optional[bytes]) -> str:
    from .engine.secrets import mask_value
    return mask_value(value.decode("latin-1"), fp_key)


def _redact(m: "re.Match[bytes]", label: str, fp_key: Optional[bytes] = None) -> str:
    """A secret match with no character of its value: the key and separator (or the provider's
    format prefix) as written, the value as its length and keyed fingerprint (R1-42)."""
    whole = m.group(0)
    if label == "Private key":
        return _text(whole) + " (key body not shown)"
    groups = m.re.groupindex
    if "cval" in groups:                              # a connection string: mask the credential
        return _connection_context(m, fp_key)
    if "val" in groups:                               # key = value
        start = m.start("val") - m.start()
        return _text(whole[:start]) + _mask(_unquote(m.group("val")), fp_key)
    prefix = _TOKEN_PREFIX.get(label)
    head = prefix.match(whole) if prefix else None
    cut = head.end() if head else 0
    # The format prefix is shown, and the mask is the one the ingest redaction writes: of the
    # whole token for a provider token (`AKIA...`, `ghp_...`), of the credential after the
    # scheme word for `Bearer <credential>` (the word is not part of the token).
    masked = whole[cut:] if label == "Bearer token" else whole
    return _text(whole[:cut]) + _mask(masked, fp_key)


def _key_name(key: bytes) -> str:
    return " ".join(_text(key).replace("_", " ").lower().split())


def _pair_context(segment: bytes, fp_key: Optional[bytes]) -> str:
    """One `key=value` part of a connection string: the value kept only when the key is on the
    allow-list and the value is one plain token - no second pair (`Uid=app Password=x`), no
    quote (a nested `Extended Properties="..."`), no whitespace (`Uid=sa S3cr3t`), no `/` or
    `:` (`User Id=scott/T1ger`, `Database=prod:S3cr3t`, which also masks `tcp:host,1433`: the
    cost of not guessing). A `user:pass@` / `user/pass@` keeps only the part after `@`. A part
    without `=` is masked whole."""
    eq = segment.find(b"=")
    if eq < 0:
        return _mask(segment, fp_key) if segment.strip() else _text(segment)
    key, value = segment[:eq], segment[eq + 1:]
    if not value.strip():
        return _text(segment)
    if _key_name(key) not in _NON_SECRET_KEYS or any(c in value for c in b"=\"'"):
        return _text(key) + "=" + _mask(_unquote(value.strip()), fp_key)
    at = value.rfind(b"@")
    if at > 0:
        host = value[at + 1:]
        shown = _text(value[at:]) if not re.search(rb"[\s/:]", host) else "@" + _mask(host, fp_key)
        return _text(key) + "=" + _mask(value[:at], fp_key) + shown
    if re.search(rb"[\s/:]", value.strip()):
        return _text(key) + "=" + _mask(value.strip(), fp_key)
    return _text(segment)


def _connection_context(m: "re.Match[bytes]", fp_key: Optional[bytes]) -> str:
    """A connection string with no secret in it (security M2): its `Pwd=` credential masked,
    every other pair value masked unless its key is on `_NON_SECRET_KEYS` (`_pair_context`),
    then the ingest redaction over the whole as a backstop."""
    from .redact import redact
    whole = m.group(0)
    cred = m.start("cred") - m.start()
    c0 = m.start("cval") - m.start()
    head = whole[:cred]
    parts = [_pair_context(seg, fp_key) for seg in head.split(b";")]
    text = ";".join(parts) + _text(whole[cred:c0]) + _mask(_unquote(m.group("cval")), fp_key)
    return redact(text, profile="ingest", fp_key=fp_key)


def _ui_message(data: bytes, m: "re.Match[bytes]") -> bool:
    """An unquoted, all-letter `key: value` followed, in the same C string, by another word that
    is not a `key=` / `key:` pair: prose ("Password: must be at least 8 characters"), not a
    credential. A value with a digit or a symbol (`password=Bkp#2024!x now`, `password: admin1
    for user`) is a credential whatever follows it. Reads at most 64 bytes past the match."""
    if "val" not in m.re.groupindex or not m.group("val").isalpha():
        return False
    rest = data[m.end():m.end() + 64]
    stop = re.search(rb"[\x00-\x08\x0a-\x1f\x7f]", rest)
    rest = (rest[:stop.start()] if stop else rest).lstrip(b" \t")
    if not rest or not rest[:1].isalpha():
        return False
    word = re.match(rb"[A-Za-z][A-Za-z0-9_.-]{0,63}", rest)
    after = rest[word.end():].lstrip(b" \t") if word else b""
    return after[:1] not in (b"=", b":")


def _ref(offset: int) -> str:
    """A precise, verifiable file reference (hex offset) for an offline byte-scan hit."""
    return f"file offset 0x{offset:X} ({offset})"


#: Bytes searched on either side of a weak-crypto match: the bound of its C string and of the
#: search for a secret that reaches into its window.
_CONTEXT_MARGIN = 512
#: Bytes that end a key or a value: the window never starts or ends inside a token.
_WINDOW_SEP = frozenset(b";, \t&\"'()<>|")


def _is_ctrl(b: int) -> bool:
    return b < 0x20 or b == 0x7F


def _context(data: bytes, offset: int, span: int = 40, fp_key: Optional[bytes] = None) -> str:
    """A short printable window around a weak-crypto match so the analyst can locate/verify it
    immediately. A secret match never gets a window (its context is `_redact`), and none shows
    through this one (R1-42, security L1):

    * the window stays inside the match's own C string (read at most _CONTEXT_MARGIN bytes either
      side), and is widened to whole tokens, so it never starts in the middle of a key
      (`...ntKey=<value>`) whose value the redaction would then not recognise; a token cut by
      the margin itself is dropped;
    * every byte of a secret match that reaches into it becomes `*`;
    * the ingest redaction runs over the result."""
    from .redact import redact
    s_lo, floor = offset, max(0, offset - _CONTEXT_MARGIN)
    while s_lo > floor and not _is_ctrl(data[s_lo - 1]):
        s_lo -= 1
    s_hi, ceil = offset, min(len(data), offset + _CONTEXT_MARGIN)
    while s_hi < ceil and not _is_ctrl(data[s_hi]):
        s_hi += 1
    lo, hi = max(s_lo, offset - span), min(s_hi, offset + span)
    while lo > s_lo and data[lo - 1] not in _WINDOW_SEP:
        lo -= 1
    while hi < s_hi and data[hi] not in _WINDOW_SEP:
        hi += 1
    if lo == s_lo == floor and floor > 0 and not _is_ctrl(data[floor - 1]):
        while lo < offset and data[lo] not in _WINDOW_SEP:   # the margin cut a token: drop it
            lo += 1
    if hi == s_hi == ceil and ceil < len(data) and not _is_ctrl(data[ceil]):
        while hi > offset + 1 and data[hi - 1] not in _WINDOW_SEP:
            hi -= 1
    window = bytearray(data[lo:hi])
    base = max(0, lo - _CONTEXT_MARGIN)
    region = data[base:min(len(data), hi + _CONTEXT_MARGIN)]
    for _label, pat, _cwe, _sev in _SECRETS:
        for m in pat.finditer(region):
            a, b = base + m.start(), base + m.end()
            for k in range(max(a, lo), min(b, hi)):
                window[k - lo] = 0x2A                                   # "*"
    printable = "".join(chr(c) if 32 <= c < 127 else "·" for c in window)
    return f"…{redact(printable, profile='ingest', fp_key=fp_key)}…"


#: Loose key=value matches that restate a connection string's own password: a match of these
#: types that starts exactly where a connection string's `cred` group starts is that connection
#: string's credential, so one finding. Only the same offset counts: a span would also hide a
#: different credential sitting inside one of the string's pairs (`Uid=app Password=<real>;Pwd=x`).
_SAME_AS_CONNECTION_CREDENTIAL = {"Plaintext password"}

#: Distinct matches of one secret type that become findings; the rest are counted and noted.
_MAX_PER_TYPE = 5
#: Offsets the truncation note lists per type.
_NOTE_OFFSETS = 5
#: Distinct matches past the caps tracked in one scan (all types together). Beyond it the counts
#: stop growing and the note says "at least": memory stays bounded whatever the image holds.
_MAX_TRACKED = 4096


class _Tally:
    """What `_scan_secrets` reports, counts and remembers. Memory is bounded: at most
    `_MAX_PER_TYPE` entries per type, and at most `_MAX_PER_TYPE` per type plus `_MAX_TRACKED`
    digests in `seen`, whatever the number of matches."""

    def __init__(self, data: bytes, fp_key: Optional[bytes] = None):
        self.data = data
        self.fp_key = fp_key
        self.entries: Dict[str, List[Dict[str, Any]]] = {label: [] for label, *_ in _SECRETS}
        self.meta = {label: (cwe, sev) for label, _pat, cwe, sev in _SECRETS}
        self.seen = set()
        self.tracked = 0
        self.truncated: Dict[str, int] = {}
        self.at_least: set = set()
        self.more_offsets: Dict[str, List[int]] = {}

    def add(self, label: str, m: "re.Match[bytes]") -> None:
        key = (label, hashlib.blake2b(m.group(0), digest_size=16).digest())
        if key in self.seen:
            return                                        # a byte-equal repeat: one match
        offset = m.start("cred") if "cred" in m.re.groupindex else m.start()
        shown = self.entries[label]
        if len(shown) < _MAX_PER_TYPE:
            self.seen.add(key)
            cwe, sev = self.meta[label]
            masked = _redact(m, label, self.fp_key)
            shown.append({"type": label, "cwe": cwe, "severity": sev,
                          "strong": label in _STRONG_SECRETS, "offset": offset,
                          "match_offset": m.start(), "context": masked, "evidence": masked})
            return
        if self.tracked >= _MAX_TRACKED:
            # Stop remembering: the count becomes a lower bound (this match is new, so >= 1).
            self.at_least.add(label)
            self.truncated[label] = max(self.truncated.get(label, 0), 1)
            return
        self.seen.add(key)
        self.tracked += 1
        self.truncated[label] = self.truncated.get(label, 0) + 1
        offsets = self.more_offsets.setdefault(label, [])
        if len(offsets) < _NOTE_OFFSETS:
            offsets.append(offset)


def _scan_secrets(data: bytes, fp_key: Optional[bytes] = None) -> _Tally:
    """Every secret rule over `data`, in one linear pass per rule and bounded memory.

    * The connection-string matches are walked alongside the `Plaintext password` matches (both
      come in offset order), so a password match starting at a connection string's `cred` offset
      is recognised without storing any span; no connection string is cut off by a cap first.
    * Identity is the whole match (a digest of its bytes), not its redaction: two credentials
      sharing an 8-byte prefix and a length are two findings. A byte-equal repeat is one.
    * Past `_MAX_PER_TYPE` distinct matches the scan keeps counting (it never stops early) and
      the overflow is returned, not dropped; past `_MAX_TRACKED` the count is a lower bound.
    """
    tally = _Tally(data, fp_key)
    conns = _CONNECTION_STRING.finditer(data)

    def next_conn():
        m = next(conns, None)
        if m is not None:
            tally.add("Connection string", m)
        return m

    conn = next_conn()
    for label, pat, _cwe, _sev in _SECRETS:
        if pat is _CONNECTION_STRING:
            continue
        for m in pat.finditer(data):
            if _ui_message(data, m):
                continue                  # "Password: must be at least 8 characters"
            if label in _SAME_AS_CONNECTION_CREDENTIAL:
                while conn is not None and conn.start("cred") < m.start():
                    conn = next_conn()
                if conn is not None and conn.start("cred") == m.start():
                    continue
            tally.add(label, m)
    while conn is not None:
        conn = next_conn()
    return tally


def _truncation_note(tally: _Tally) -> Dict[str, Any]:
    """One INFO note for every secret type past its cap: how many matches are not shown, and
    where the first ones are. A coverage note, not a weakness: no CWE."""
    parts = []
    for label, n in tally.truncated.items():
        count = f"at least {n}" if label in tally.at_least else str(n)
        offsets = ", ".join(f"0x{o:X}" for o in tally.more_offsets.get(label, []))
        parts.append(f"{count} more {label} match{'' if n == 1 else 'es'} not shown"
                     + (f"; first offsets {offsets}" if offsets else ""))
    first = next((o[0] for o in tally.more_offsets.values() if o), None)
    return {
        "title": "Secret scan: matches not shown", "severity": "INFO", "status": "INDICATOR",
        "vuln_type": "scan_coverage", "location": _ref(first) if first is not None else "",
        "evidence_source": "string scan", "evidence_type": "match count",
        "evidence": "; ".join(parts) + ".",
        "description": "; ".join(parts) + f". Only the first {_MAX_PER_TYPE} distinct matches of "
                       "each secret type become findings; review the others at the offsets "
                       "above before concluding the image holds no further credential.",
        "recommendation": "Review the listed offsets (or search the image for the same pattern) "
                          "for credentials beyond the ones reported.",
    }


def scan(data: bytes, imports: Optional[List[str]] = None,
         fp_key: Optional[bytes] = None) -> Dict[str, Any]:
    """Weak crypto, insecure RNG and hardcoded secrets in `data`. `fp_key` is the project's
    fingerprint key: with it a masked secret carries its keyed fingerprint, without it only its
    length."""
    weak: List[Dict[str, Any]] = []
    for label, strong_pat, weak_pat, cwe, sev, note in _WEAK:
        m = strong_pat.search(data)
        if m:
            weak.append({"algo": label, "cwe": cwe, "severity": sev, "note": note, "strong": True,
                         "offset": m.start(), "context": _context(data, m.start(), fp_key=fp_key),
                         "evidence": m.group(0).decode("ascii", "ignore")})
            continue
        m = weak_pat.search(data)
        if m:
            # bare-name only: recorded as context so the analyst can eyeball it, but it does NOT
            # become a finding — a lone "MD5"/"RC4" string in a large binary is almost always a
            # resource/UI/protocol-option string, i.e. a false positive as a vulnerability.
            weak.append({"algo": label, "cwe": cwe, "severity": "INFO", "note": note, "strong": False,
                         "offset": m.start(), "context": _context(data, m.start(), fp_key=fp_key),
                         "evidence": m.group(0).decode("ascii", "ignore")})
    rng = sorted({s for s in (imports or []) if s.lower() in _RNG_SYMS})
    tally = _scan_secrets(data, fp_key)
    secrets = [entry for label, *_ in _SECRETS for entry in tally.entries[label]]
    truncated = tally.truncated

    findings: List[Dict[str, Any]] = []
    # Weak crypto: ONLY a real crypto-API/constant reference is a lead worth recording. Bare-name
    # matches are context, not findings (see above) — this is the biggest single false-positive
    # source on large real-world binaries.
    for w in [w for w in weak if w["strong"]]:
        findings.append({
            "title": f"Weak crypto: {w['algo']}", "severity": w["severity"],
            "status": "HYPOTHESIS", "vuln_type": "weak_crypto", "cwe": w["cwe"],
            "location": _ref(w["offset"]),
            "evidence_source": "crypto API symbol", "evidence_type": "crypto token",
            "evidence": f"Crypto API/constant reference '{w['evidence']}' at {_ref(w['offset'])}. "
                        f"Context: `{w['context']}`.",
            "missing_validation_steps": [
                "xref the symbol to confirm it is called for a security purpose "
                "(integrity/confidentiality) and not a non-security checksum or dead code",
                "trace what data is protected and whether a stronger primitive is also available",
            ],
            "plain": "The program references a protection method (encryption/signing) now considered "
                     "weak: if it is actually used for security, an attacker with modest means could "
                     "bypass it.",
            "description": w["note"] + " A crypto-API reference is a concrete lead, but it must still "
                           "be confirmed (by xref) that the algorithm is used for a security purpose "
                           "and is reachable — only then is it a confirmed vulnerability.",
            "impact": "If confirmed as a security use: bypassable cryptographic protection — low-cost "
                      "collisions/preimages or decryption → forged signatures/hashes, recovery of "
                      "encrypted data, authentication bypass.",
            "recommendation": "Replace with robust primitives (SHA-256+, HMAC, AES-GCM, "
                              "ChaCha20-Poly1305); for passwords use Argon2/bcrypt/PBKDF2 with a salt.",
        })
    if rng:
        # Import presence of rand/srand is NOT a vulnerability — these are ubiquitous in benign,
        # non-security code. It is only a lead: confirmed only if the output feeds a token/key/nonce.
        # So it stays as context (res["rng"], rendered in the text), never a standalone finding.
        pass
    for s in secrets:
        strong = s.get("strong", False)
        # High-precision matches (PEM key, AKIA…, ghp_…) are strong leads at their severity. The
        # loose "password=" / "api_key=" / connection-string matches are kept (a cleartext password
        # IS worth surfacing) but at a low severity and always with a precise, verifiable reference
        # so the analyst can confirm-or-dismiss it in seconds.
        sev = s["severity"] if strong else ("LOW" if s["severity"] in ("HIGH", "MEDIUM") else s["severity"])
        # The reported offset is where the credential is (a connection string's `Pwd=`), and the
        # match's own start is named beside it when the two differ.
        where = _ref(s["offset"]) + (f" (the {s['type'].lower()} starts at "
                                     f"{_ref(s['match_offset'])})"
                                     if s.get("match_offset", s["offset"]) != s["offset"] else "")
        f = {
            "title": f"Hardcoded secret: {s['type']}", "severity": sev,
            "status": "HYPOTHESIS" if strong else "INDICATOR",
            "vuln_type": "hardcoded_secret", "cwe": s["cwe"], "location": _ref(s["offset"]),
            "evidence_source": "string scan", "evidence_type": "redacted match",
            "evidence": f"{s['type']} (redacted): {s['evidence']} at {where}. "
                        f"Context: `{s['context']}`.",
            # §8: a byte-scan match is a lead, not a confirmed secret — confirmation needs an xref
            # to an auth/connection/decryption function, which this offline scan cannot establish.
            "missing_validation_steps": [
                "confirm a concrete value (not a label/placeholder/UI resource) at the offset above",
                "xref the value to an authentication/connection/decryption function",
            ],
            "assumptions": ["string assumed to be a live credential rather than a placeholder"],
            "plain": "A password or secret key may be written inside the program. Anyone with the "
                     "file could find it with trivial tools — verify at the offset above before "
                     "treating it as a real credential.",
            "description": f"Possible credential/secret embedded in the binary (redacted): "
                           f"{s['evidence']} at {where}. If confirmed as a live value, "
                           "anyone who has the binary can extract it.",
            "impact": "If confirmed, exposure of credentials/keys to anyone who has the file → possible "
                      "unauthorized access; the exposed secret would need immediate rotation.",
            "recommendation": "If confirmed, remove the secrets from the binary; use a secret store / "
                              "external configuration and rotate the exposed credentials.",
        }
        if not strong:
            f["evidence_bundle"] = {"string_context": True}   # coherent context → HYPOTHESIS ceiling
        findings.append(f)
    if truncated:
        findings.append(_truncation_note(tally))
    res = {"weak_crypto": weak, "rng": rng, "secrets": secrets, "findings": findings,
           "secrets_truncated": dict(truncated),
           "secrets_truncated_lower_bound": sorted(tally.at_least)}
    res["text"] = render(res)
    return res


# high-precision secret types whose severity is trusted as-is; everything else is a demoted lead.
_STRONG_SECRETS = {"Private key", "AWS Access Key", "Google API key", "Slack token",
                   "GitHub token", "JWT"}


def render(res: Dict[str, Any]) -> str:
    L = ["## Weak crypto & hardcoded secrets", ""]
    weak, rng, secrets = res["weak_crypto"], res["rng"], res["secrets"]
    if weak:
        L += ["**Weak algorithms:**", "", "| Algorithm | CWE | Severity | Note |", "|---|---|---|---|"]
        L += [f"| {w['algo']} | {w['cwe']} | {w['severity']} | {w['note']} |" for w in weak]
        L.append("")
    if rng:
        L += [f"**Insecure RNG:** {', '.join(rng)} (CWE-338).", ""]
    if secrets:
        L += ["**Hardcoded secrets (redacted):**", "", "| Type | CWE | Severity | Evidence |",
              "|---|---|---|---|"]
        L += [f"| {s['type']} | {s['cwe']} | {s['severity']} | `{s['evidence']}` |" for s in secrets]
        L.append("")
    lower = set(res.get("secrets_truncated_lower_bound") or [])
    for label, n in (res.get("secrets_truncated") or {}).items():
        L += [f"*{'at least ' if label in lower else ''}{n} more {label} "
              f"match{'' if n == 1 else 'es'} not shown (only the first "
              f"{_MAX_PER_TYPE} distinct matches of each type are listed).*", ""]
    if not (weak or rng or secrets):
        L += ["No indicator of weak crypto or hardcoded secrets detected.", ""]
    return "\n".join(L)
