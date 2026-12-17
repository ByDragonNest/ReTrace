"""Secret redaction for anything that could end up in logs, tool outputs, the UI, or reports.

Treat all of those surfaces as potentially observable. We mask (a) the concrete secrets we
know about from config (API keys, auth token) and (b) secret-looking values, so a leaked key in a
tool output / LLM message / exception never reaches the screen verbatim.

Two profiles, because the same text has two different jobs:

* ``ingest`` is for tool output becoming stored evidence, and for framing target-derived content
  to the model. Stored evidence reaches the client report, the hand-off export, the SPA, and the
  external agent (`retrace_list_evidence` returns its summary), so secrets are masked here, once.
  Hashes, byte runs, hex dumps, opcode sequences and overflow payload bytes are the proof of a
  finding, so there is no broad hex catch-all. A secret found in the target (a credential behind a
  ``password=`` / ``api_key:`` key, a connection-string or URL password, an ``Authorization``
  header, a provider token, a private key body, key material behind a crypto label, an NTLM or
  Kerberos hash, a password on a command line) is replaced with a keyed fingerprint, so a
  CWE-798 finding stays provable without carrying the value::

      password: [REDACTED len=14 hmac:3f0c9d7a1b2e4c58]
      token sk-[REDACTED len=33 hmac:91aa04c2d6e8f710]

  The key name and separator are kept verbatim, then the length and the first 16 hex digits of
  HMAC-SHA256 over the value under the PROJECT's fingerprint key (`project_key`). Keyed, so a
  weak password cannot be confirmed by guessing against a report; per project, so values match
  within one engagement (``engine.secrets`` stores the same digest as ``value_hash``) and not
  across clients. A known non-secret format prefix (``sk-``, ``AKIA``, ``ghp_``, ``eyJ``...) is
  kept; no character of a credential value is. **Without a key** (`fp_key=None`) a credential
  becomes the plain ``[REDACTED]``: there is no unsalted fallback.

* ``outbound`` (the default) is for text leaving the host: model egress, operational logs, the
  support bundle. It masks a superset of ``ingest`` AND of the pre-W1-5 outbound, by
  construction: it marks what its catch-alls (the pre-W1-5 rules, then any run of 40 or more
  hex characters, glued to a letter or not) mask in the input as it came, runs the same rules as
  ingest on the same text with the plain ``[REDACTED]``, masks every 40+ hex run while it is
  whole, then whatever marked text is still there, then runs the catch-alls once more. A keyed
  fingerprint already present is left intact: it carries no secret. Owner decision 2026-11-27;
  review N3; M-06.

Both profiles run the same rules on the same text: outbound, and ingest without a key, write the
keyed shape with throw-away digests and turn those masks plain at the end, so what one rule wrote
cannot change what a later rule sees.

Both profiles first neutralise a literal ``[REDACTED`` in the input that is not a mask of the
exact shape this module writes, or that does not end its value (it becomes ``[redacted``, with
``_`` for spaces), so a target cannot plant a mask that hides the secret behind it, and a mask in
the output was made by ReTrace with one exception: an exact keyed mask in the input
(``[REDACTED len=9 hmac:0123456789abcdef]``) passes, because ReTrace's own fingerprints must
pass a later outbound pass. A planted one carries no secret, and cannot match a ``value_hash``
without the project key. ``outbound`` also neutralises the plain ``[REDACTED]``, so
``out.count(_MASK)`` counts the masks that call added. Every rule matches on a copy of the text
where a character NFKC turns into one ASCII character, and a look-alike letter from another
script (Cyrillic, Greek, Coptic, Lisu, small capitals), reads as its ASCII twin; the output keeps
the text as it came. Zero-width and bidi characters between ASCII letters are removed (W1-5's
list); a key name right before its separator, and a hex run, are read through every other
invisible character and combining mark in the matching copy only.
Code behind a credential key is not a value and is kept (``password = FUN_00401a30(param_1);``,
``printf("Password: %s")``, ``token: TOKEN_ELEVATION``), so decompiled evidence of how a program
handles its password stays readable, and a prompt literal (``"Enter password: "``) is not a key.

Besides ``key=value`` forms (``cred=``; ``password -> x`` only behind a bare credential word, or
behind ``token`` / ``api_key`` before a generated-looking value, as call chains and import lists
use the arrow too; a value glued to the next key takes that key's value with it) the rules know:
PEM and PuTTY (``.ppk``) private key bodies, as files (LF or CRLF, real or escaped breaks) or one
``strings`` row per line (bare, behind an offset or address, quoted, or as a JSON row's
``value``, at a key file's width); JWTs, unbroken or split across lines; the ``PASS <password>``
protocol command.

Limits: a hex dump of memory that holds a secret still encodes it (ingest keeps hex dumps as
proof; outbound masks only runs of 40 or more hex characters); a literal with no credential key
or known format (`strcmp(input, "s3cret")`) is not recognised; a split JWT whose first line
follows a line that ends in a token character is not recognised (an unbroken one is); key body
rows in other layouts (one JSON array on a single line, a width other than 64 or 76) are not
reassembled; a `.ppk` body is exactly the count its `Private-Lines:` line gives; bare lines after
a BEGIN line are a PEM body whatever they hold (the strict rule, as before W25-1).
"""
from __future__ import annotations

import bisect
import hashlib
import hmac
import re
import secrets as _secrets
import unicodedata
from collections.abc import Callable, Iterable
from typing import Any

from . import textfold as _textfold

_MASK = "[REDACTED]"

#: The profiles `redact()` accepts. Anything else is a caller bug and raises ValueError.
PROFILES = ("outbound", "ingest")

# --------------------------------------------------------------------------- the pre-W1-5 rules
# Kept byte for byte and applied LAST in the outbound profile, after the precise rules: a run of
# 40+ hex characters still never leaves the host.
_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9\-_]{16,}"),                 # OpenAI / Anthropic style
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-_\.=]{16,}"),  # Authorization: Bearer ...
    re.compile(r"\b[A-Fa-f0-9]{40,}\b"),                   # long hex (sha/tokens)
    re.compile(r"(?i)(api[_-]?key|token|secret|password)\s*[=:]\s*['\"]?[A-Za-z0-9\-_\.]{12,}"),
]
#: M-06: `\b` needs a word boundary, so a run glued to a letter or `_` (`key_9f86…`, `g9f86…`,
#: `0x9f86…`) passed the hex rule above. This one bounds the run by any character that is not hex
#: (a superset of it, owner decision 2026-11-27). Outbound only: ingest keeps byte runs as proof.
#: `llm_context.safe_bounds` never splits such a run: a hex run lies inside one run of its token
#: characters, which a cut keeps whole or leaves out.
_HEX_RUN = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40,}(?![0-9A-Fa-f])")
#: The outbound catch-alls, applied last, in this order.
_CATCH_ALL = _PATTERNS + [_HEX_RUN]

# --------------------------------------------------------------------------- the mask shape
#: Known non-secret format prefixes, kept in front of a masked token.
_PFX = (r"(?:sk-|AKIA|ASIA|gh[pousr]_|github_pat_|xox[abposr]-|AIza|[rsp]k_(?:live|test)_|eyJ"
        r"|glpat-|\$krb5(?:tgs|asrep)\$|\$(?:1|5|6|y|2[abxy]?)\$)")
_EXACT_MASK = re.compile(r"\A(?:" + _PFX + r")?\[REDACTED(?: len=\d+ hmac:[0-9a-f]{16})?\]\Z")
# A mask ends a value: one followed directly by more value (`[REDACTED]Hunter2`) is not a mask.
# `@` ends one only in front of a host (`scheme://user:[REDACTED]@host`), `\` before an escaped
# line break or an escaped quote (`password=\"[REDACTED …]\"`, JSON inside a string, escaped
# once or more: W3-6, so a second pass keeps the mask), `-----` before a PEM END line.
_MASK_END_RE = (r"(?:\Z|[\s\"'`,;&<>|)\]}:]|@(?=[A-Za-z0-9\[])|\\[nr]|\\{1,8}[\"'`]|-----"
                r"|\[(?:END )?UNTRUSTED DATA\b)")
_MASK_END = re.compile(_MASK_END_RE)
_MASK_LIKE = re.compile(r"\[REDACTED(?P<tail>\]| len=\d+ hmac:[0-9a-f]{16}\])?")


def _neutralise(text: str, profile: str) -> str:
    """Rewrite every `[REDACTED` that is not a mask this module would keep: ingest keeps an
    exact plain or keyed mask, outbound only a keyed one (so it counts only its own), and only
    where the mask ends its value. The rest becomes `[redacted` with no spaces, so a planted
    mask in front of a secret is masked together with it."""
    def sub(m: re.Match) -> str:
        tail = m.group("tail") or ""
        keep = bool(tail) and (profile == "ingest" or tail != "]")
        if keep and _MASK_END.match(text, m.end()):
            return m.group(0)
        return "[redacted" + tail.replace(" ", "_")
    return _MASK_LIKE.sub(sub, text) if "[REDACTED" in text else text


# A keyed-shape mask; those a call wrote with throw-away digests are made plain (see `redact`).
_KEYED_ANY = re.compile(r"(?P<pfx>" + _PFX + r")?\[REDACTED len=\d+ hmac:(?P<d>[0-9a-f]{16})\]")
_MASK_TOKEN = r"(?:" + _PFX + r")?\[REDACTED(?: len=\d+ hmac:[0-9a-f]{16})?\]"
#: A value is not re-masked when it IS a mask (a whole one, ending its value). A mask followed
#: by more value (`[REDACTED]!tail`, left by an earlier rule) is masked again with that value.
#: Case-sensitive: a neutralised `[redacted` is text.
_NOT_A_MASK = r"(?-i:(?!" + _MASK_TOKEN + _MASK_END_RE + r"))"
_MASK_TOKEN_RE = re.compile(_MASK_TOKEN)


def _already_masked(value: str) -> bool:
    """True only for a whole value of the exact mask shape; `[REDACTED]Hunter2` is not masked."""
    return bool(_EXACT_MASK.match(value))


# --------------------------------------------------------------------------- the fingerprint key
def project_key(pid: str | None) -> bytes | None:
    """The project's 32-byte fingerprint key, created on first use. None when there is no stored
    project to hold it (the caller then gets plain masks, never an unsalted digest).

    The key lives in its own table of the project database (`project_fingerprint_keys`, created
    by migration 4), `ON DELETE CASCADE` from the project row, so every way a project is deleted (`Session.delete`, `purge_expired`) deletes its key,
    and nothing that serialises a project payload (the JSON mirror, raw export, hand-off, support
    bundle) can carry it.
    """
    if not pid:
        return None
    import sqlite3
    import time

    from . import db

    try:
        db.init()
        with db._LOCK, db._connect() as con:
            row = con.execute("SELECT fp_key FROM project_fingerprint_keys WHERE project_id = ?",
                              (pid,)).fetchone()
            if row:
                return bytes(row[0])
            try:
                con.execute("INSERT INTO project_fingerprint_keys(project_id, fp_key, created) "
                            "VALUES(?, ?, ?)", (pid, _secrets.token_bytes(32), time.time()))
            except sqlite3.IntegrityError:
                return None                          # no project row (yet): no key
            row = con.execute("SELECT fp_key FROM project_fingerprint_keys WHERE project_id = ?",
                              (pid,)).fetchone()
            return bytes(row[0]) if row else None
    except sqlite3.Error:
        return None


def keyed_digest(value: str, fp_key: bytes | None) -> str:
    """``hmac:<16 hex>``: HMAC-SHA256 of the value under the project key, or "" without a key."""
    if not fp_key:
        return ""
    mac = hmac.new(bytes(fp_key), str(value).encode("utf-8", "replace"), hashlib.sha256)
    return "hmac:" + mac.hexdigest()[:16]


def fingerprint(value: str, fp_key: bytes | None = None, prefix: str = "") -> str:
    """The ingest mask for one secret value: ``<prefix>[REDACTED len=N hmac:<16 hex>]``, or the
    plain ``<prefix>[REDACTED]`` when there is no key."""
    digest = keyed_digest(value, fp_key)
    if not digest:
        return prefix + _MASK
    return f"{prefix}[REDACTED len={len(str(value))} {digest}]"


# --------------------------------------------------------------------------- normalisation
#: Invisible characters, one by one (`xref_enrich.clean_name` tests membership in this string).
_INVISIBLE = ("\u00ad\u034f\u115f\u1160\u17b4\u17b5\u180e\u200b\u200c\u200d\u200e\u200f"
              "\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068"
              "\u2069\u3164\uffa0\ufeff")
#: The same in a character class, with the variation selectors and the tag characters.
_INVISIBLE_CLASS = _INVISIBLE + "\ufe00-\ufe0f\U000e0000-\U000e007f"
#: The zero-width and bidi characters dropped from the stored text between ASCII word characters
#: (W1-5's list, unchanged): every other invisible character stays in the text, where it still
#: ends a token, and is read through only in a key name's matching copy and in hex runs.
_ZERO_WIDTH = ("\u00ad\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2061"
               "\u2062\u2063\u2064\u2066\u2067\u2068\u2069\ufeff")
#: Combining marks (the common blocks of category Mn): invisible noise inside a key name.
_COMBINING = "\u0300-\u036f\u1ab0-\u1aff\u1dc0-\u1dff\u20d0-\u20ff\ufe20-\ufe2f"
#: Letters from other scripts that look like a Latin one: `password=` written with a Cyrillic `a`
#: (U+0430) and `o` (U+043E) is a key. The one shared table (`textfold.CONFUSABLE`, the agent's
#: marker defusing and the report's label neutralising read it too), so a look-alike the table
#: learns is a key letter here at once. Every rule matches on a copy of the text where these, like
#: the characters NFKC turns into one ASCII character, are read as their ASCII twin; the output
#: keeps the text as it came.
_CONFUSABLE = _textfold.CONFUSABLE
# Zero-width and bidi characters between ASCII word characters: `pass\u200bword=` is a key, and a
# hex run split by one is one run.
_INVIS_IN_WORD = re.compile(
    f"(?<=[A-Za-z0-9_])[{_ZERO_WIDTH}]+(?=[A-Za-z0-9_]|[ \\t]*[:=\uff1a\uff1d])")
# A key name written with look-alike letters and invisible characters or combining marks mixed in
# (`p`, ZWSP, Cyrillic `a`, `ss`, CGJ, `word=`): the key token right before its separator reads
# without the noise in the matching copy only (`_key_noise_view`); the stored text keeps every
# character it had.
_WORD_CH = "A-Za-z0-9_" + "".join(_CONFUSABLE)
_NOISE = _INVISIBLE_CLASS + _COMBINING
_KEY_NOISE = re.compile(
    f"(?<![{_WORD_CH}{_NOISE}])(?=[{_WORD_CH}{_NOISE}]{{1,96}}[ \\t]*(?:[:=\uff1a\uff1d]|->))"
    f"[{_WORD_CH}{_NOISE}]{{1,96}}")
_NOISE_CH = re.compile(f"[{_NOISE}]")
_WORD_RE = re.compile(f"[{_WORD_CH}]")


def _hex_spans(text: str) -> list[tuple[int, int]]:
    """Outbound: the spans of `text` that hold a 40+ hex run once read through `_norm` with the
    `_NOISE` characters left out (each span covers the noise inside its run too)."""
    if text.isascii():
        return [h.span() for h in _HEX_RUN.finditer(text)]
    norm = _norm(text)
    kept = [i for i, c in enumerate(norm) if not _NOISE_CH.match(c)]
    squeezed = "".join(norm[i] for i in kept)
    return [(kept[h.start()], kept[h.end() - 1] + 1) for h in _HEX_RUN.finditer(squeezed)]


_KEY_SPAN = 64          # the cleaned tail of a token a key can be read from


def _key_noise_view(norm: str) -> str:
    """The matching copy with the `_NOISE` characters of each key token moved out of the way.
    The last `_KEY_SPAN` letters of the token are read without the noise, behind as many U+0001
    as there were noise characters (not a key character, so a key can start right there):
    `pa<U+0301>ss<U+034F>word=` reads `password=` behind two U+0001. Same length, so every span is
    still the text's, and the stored text keeps its marks (an NFD `resume:` keeps its accents).
    Noise left of that tail stays where it is, a border as in the text."""
    if norm.isascii() or not _NOISE_CH.search(norm):
        return norm
    spans = []
    for m in _KEY_NOISE.finditer(norm):
        tok = m.group(0)
        if not _NOISE_CH.search(tok):
            continue
        kept, w = 0, len(tok)
        while w > 0 and kept < _KEY_SPAN:
            w -= 1
            if not _NOISE_CH.match(tok[w]):
                kept += 1
        tail = tok[w:]
        clean = _NOISE_CH.sub("", tail)
        if len(clean) == len(tail) or not _WORD_RE.search(clean):
            continue
        spans.append((m.start() + w, m.end(), "\x01" * (len(tail) - len(clean)) + clean))
    return _splice(norm, spans) if spans else norm


_NFKC_CACHE: dict = {}


def _norm(text: str) -> str:
    """A same-length copy for matching: each character NFKC-normalised when that gives exactly
    one ASCII character (fullwidth `ｐａｓｓｗｏｒｄ＝`, NBSP), else its Latin look-alike
    (`_CONFUSABLE`), otherwise kept. Same length, so a match on the copy is a span of the
    original."""
    if text.isascii():
        return text
    out = []
    for ch in text:
        if ch.isascii():
            out.append(ch)
            continue
        n = _NFKC_CACHE.get(ch)
        if n is None:
            m = unicodedata.normalize("NFKC", ch)
            n = m if len(m) == 1 and m.isascii() else _CONFUSABLE.get(ch, ch)
            _NFKC_CACHE[ch] = n
        out.append(n)
    return "".join(out)


# --------------------------------------------------------------------------- the rules
class _Ctx:
    """One `redact()` call: its profile, key, and the literal scanner of the current rule pass
    (per call, so concurrent calls from worker threads share nothing)."""

    def __init__(self, profile: str, fp_key: bytes | None):
        self.profile = profile
        self.fp_key = fp_key
        self.literal: _LiteralState | None = None
        self.made: set = set()        # outbound / keyless ingest: throw-away digests it wrote
        self.written: set = set()     # every digest a mask of this call carries
        self.base = int.from_bytes(_secrets.token_bytes(8), "big")

    def mask(self, value: str, prefix: str = "") -> str:
        if self.profile == "outbound" or not self.fp_key:
            # The keyed shape with a unique per-call digest (no HMAC needed: it becomes the plain
            # mask before the call returns), so every profile's rules see the same text.
            digest = f"{(self.base + len(self.made)) & 0xFFFFFFFFFFFFFFFF:016x}"
            self.made.add(digest)
            self.written.add(digest)
            return f"{prefix}[REDACTED len={len(value)} hmac:{digest}]"
        self.written.add(keyed_digest(value, self.fp_key)[5:])
        return fingerprint(value, self.fp_key, prefix)


# A replacement function gets the match (on the normalised copy), the original text and the
# context, and returns the replacement for the whole match, or None to leave it, or
# (replacement, end) when the value runs on past the match (a mask the input carried inside it).
_Repl = Callable[[re.Match, str, _Ctx], Any]


_VGROUPS: dict = {}


def _value_end(orig: str, vs: int, ve: int, ctx: _Ctx) -> int:
    """Where a value that would end inside a keyed mask really ends (a value class stops at the
    mask's first space). The mask is part of the value, and so is the value after it: a mask an
    earlier rule of this call wrote (`password=Hunter2/sk-[REDACTED len=22 hmac:…]:Secret9`) or
    one the input carried (`password=Hunter2[REDACTED len=4 hmac:0123456789abcdef]:Secret9`).
    Cutting into the mask would leave a broken one behind; stopping in front of it would leave
    the value after it in clear. One exception: in front of a mask of this call that only escaped
    line breaks precede (`"token:\\n` and a JWT), there is no value."""
    if "[REDACTED" not in orig[vs:ve]:
        return ve
    for mt in _KEYED_ANY.finditer(orig, vs, ve + 64):
        if mt.start() >= ve:
            break
        if mt.end() > ve:
            if mt.group("d") in ctx.written and _ESCAPED_BREAKS.fullmatch(orig, vs, mt.start()):
                return mt.start()
            return _VALUE_TAIL.match(orig, mt.end()).end()
    return ve


def _sub_values(m: re.Match, orig: str, ctx: _Ctx) -> str | None:
    """Mask every matched group named `v`, `v2`, ... keeping the rest of the match verbatim; a
    `pfx` group inside a value is a format prefix kept in front of the mask."""
    names = _VGROUPS.get(m.re)
    if names is None:
        names = _VGROUPS[m.re] = [g for g in m.re.groupindex if re.fullmatch(r"v\d*", g)]
    spans = sorted((m.span(g), g) for g in names if m.group(g) is not None)
    if not spans:
        return None
    start, end = m.span()
    out, last, changed = [], start, False
    for (vs, ve), _g in spans:
        if vs < last:
            continue                                 # inside a value that ran past the match
        lead = _MASK_TOKEN_RE.match(orig, vs)
        if lead and _MASK_END.match(orig, lead.end()):
            # A value that opens with a whole mask (an earlier pass's, `net use \\h\c$
            # [REDACTED],x`) is that mask, as for the key/value rule (`_NOT_A_MASK`): masking
            # it again with what follows would change it on every pass (W3-6, idempotence).
            continue
        ve = _value_end(orig, vs, ve, ctx)
        value = orig[vs:ve]
        if not value or _already_masked(value):
            continue
        inner = _MASK_TOKEN_RE.match(orig, vs)
        if inner and inner.end() >= ve:
            continue                                 # the value is a piece of a mask
        # A mask followed by more value (`[REDACTED]!tail`) is masked again with that value.
        prefix = ""
        if "pfx" in m.re.groupindex and m.group("pfx") is not None:
            ps, pe = m.span("pfx")
            if vs <= ps < pe <= ve:
                prefix = orig[ps:pe]
        out += [orig[last:vs], ctx.mask(value, prefix)]
        last, changed = ve, True
    if not changed:
        return None
    if last > end:
        return "".join(out), last                    # a planted mask took the value past the match
    out.append(orig[last:end])
    return "".join(out)


# ---- PEM private keys: strict body (base64 lines of up to 76 characters, after optional
# Proc-Type / DEK-Info / Version / Comment headers), ending at the first other line. A planted
# BEGIN line in front of disassembly masks nothing. A line break is real or escaped, LF or CRLF
# (the Ghidra bridge shows a CRLF string, a Windows PEM or `.ppk`, as `\r\n`).
_NL = r"(?:\r?\n|(?:\\r)?\\n)"
_NL_RE = re.compile(_NL)
_PEM = re.compile(
    r"(?P<begin>-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----)"
    r"(?P<hdr>(?:" + _NL + r"(?:Proc-Type|DEK-Info|Version|Comment):[^\r\n\\]{0,200})*"
    r"(?:" + _NL + r"(?=" + _NL + r"))?)"
    r"(?P<body>(?:" + _NL + r"[A-Za-z0-9+/]{2,76}={0,2}(?![^\r\n\\]))+)"
    r"(?P<end>" + _NL + r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----)?"
)


def _nl_of(body: str) -> str:
    return next((t for t in ("\\r\\n", "\\n", "\r\n") if body.startswith(t)), "\n")


def _sub_pem(m: re.Match, orig: str, ctx: _Ctx) -> str | None:
    bs, be = m.span("body")
    body = orig[bs:be]
    core = _NL_RE.sub("", body)
    if not core:
        return None
    return orig[m.start():bs] + _nl_of(body) + ctx.mask(core) + orig[be:m.end()]


# ---- PuTTY private keys (`.ppk`, versions 2 and 3): exactly the N base64 lines after
# `Private-Lines: N`, as the file has them, and only in a `.ppk` (its `Public-Lines:` or
# `PuTTY-User-Key-File-` line in the 2,048 characters before), so a planted `Private-Lines: 1`
# in front of a strings listing masks nothing. The public lines and the MAC line stay.
_PUTTY = re.compile(
    r"Private-Lines:[ \t]*(?P<n>\d{1,5})"
    r"(?P<body>(?:" + _NL + r"[A-Za-z0-9+/]{1,128}={0,2}(?![^\r\n\\]))+)")
_PUTTY_REACH = 2048


def _in_ppk(norm: str, at: int) -> bool:
    lo = max(0, at - _PUTTY_REACH)
    return (norm.rfind("Public-Lines:", lo, at) >= 0
            or norm.rfind("PuTTY-User-Key-File-", lo, at) >= 0)


def _sub_putty(m: re.Match, orig: str, ctx: _Ctx) -> str | None:
    n = int(m.group("n"))
    if n < 1 or not _in_ppk(m.string, m.start()):
        return None
    bs, be = m.span("body")
    breaks = list(_NL_RE.finditer(orig, bs, be))
    cut = breaks[n].start() if len(breaks) > n else be
    core = _NL_RE.sub("", orig[bs:cut])
    return orig[m.start():bs] + _nl_of(orig[bs:be]) + ctx.mask(core) + orig[cut:m.end()]


# ---- the same key bodies (PEM or PuTTY) printed one `strings` row per line. A row may start with
# an offset or an address (`strings -t x`: `   3024 MIIE…`; `0x00403024  MIIE…`), or quote its
# string: the first quoted string on the row (Ghidra: `00403024: "MIIE…"`, a listing
# `0x00403024  "MIIE…"  ds  65`), or the `value` / `string` of a JSON row
# (`{"address": "0x403024", "value": "MIIE…"}`), with anything after the closing quote. Each
# row's base64 is masked where it stands, so the rows keep their addresses. A body is rows of
# exactly the width key files are written in (64 characters, or 76), then at most one shorter
# row; a PuTTY body is at most its N rows, inside a `.ppk`. So a planted BEGIN line in front of
# disassembly, ordinary strings or quoted literals in code masks nothing.
_B64_CHUNK = r"[A-Za-z0-9+/]{2,76}={0,2}"
_ROW_WIDTHS = (64, 76)


def _row_alts(named: bool) -> str:
    def chunk(g: str) -> str:
        return (f"(?P<{g}>" if named else "(?:") + _B64_CHUNK + ")"
    return (r"[ \t]*(?:(?:0x)?[0-9A-Fa-f]{1,16}:?[ \t]+)?" + chunk("c1") + r"[ \t]*"
            r"|[^\r\n]{0,96}?[\"'](?:value|string|str|text|data|content)[\"'][ \t]*:[ \t]*[\"']"
            + chunk("c3") + r"[\"'][^\r\n]{0,96}"
            r"|[^\r\n\"']{0,96}[\"']" + chunk("c2") + r"[\"'][^\r\n]{0,96}")


_KEY_ROWS = re.compile(
    r"(?:-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|Private-Lines:[ \t]*(?P<n>\d{1,5}))"
    r"[^\r\n]{0,96}(?=\r?\n)"
    r"(?:\r?\n[^\r\n]{0,96}?(?:Proc-Type|DEK-Info):[^\r\n]{0,200}(?=\r?\n))*"
    r"(?P<body>(?:\r?\n(?:" + _row_alts(False) + r")(?=\r?\n|\Z)){1,%d})" % 128)
_ROW_LINE = re.compile(_row_alts(True))


_ROW_MAX = 400          # a longer line is no key row


def _sub_rows(m: re.Match, orig: str, ctx: _Ctx):
    """Mask the rows of a key body. The regex takes at most 128 rows; the rows after them are
    read here, one line at a time, and consumed with the body (review R3-2), so a long body is
    masked whole and still scanned once. A refused body is returned unchanged as a replacement,
    so the scan moves past it: a header row that is also a body row (review N2) is not rescanned
    with every row after it."""
    norm = m.string
    unchanged = (orig[m.start():m.end()], m.end())
    limit = None
    if m.group("n") is not None:
        limit = int(m.group("n"))
        if limit < 1 or not _in_ppk(norm, m.start()):
            return unchanged
    bs = m.start("body")
    n = len(norm)
    chunks: list[tuple[int, int]] = []
    width = 0
    pos = end = bs
    while limit is None or len(chunks) < limit:
        if norm.startswith("\r\n", pos):
            ls = pos + 2
        elif norm.startswith("\n", pos):
            ls = pos + 1
        else:
            break
        le = norm.find("\n", ls, ls + _ROW_MAX + 2)
        if le < 0:
            if n - ls > _ROW_MAX + 1:
                break
            le = n
        if le > ls and norm[le - 1] == "\r":
            le -= 1
        row = _ROW_LINE.fullmatch(norm, ls, le)
        if not row:
            break
        cs, ce = next(row.span(g) for g in ("c1", "c2", "c3") if row.group(g) is not None)
        if not chunks:
            width = ce - cs
            if width not in _ROW_WIDTHS:
                return unchanged
        elif ce - cs > width:
            break
        chunks.append((cs, ce))
        pos = end = le
        if ce - cs < width:
            break                                    # the last, shorter row
    if not chunks:
        return unchanged
    out, last = [orig[m.start():bs]], bs
    for cs, ce in chunks:
        out += [orig[last:cs], ctx.mask(orig[cs:ce])]
        last = ce
    stop = max(end, m.end())
    out.append(orig[last:stop])
    return ("".join(out), stop) if stop > m.end() else "".join(out)


# ---- the key/value credential rule
# A key may carry any prefix (`db_password`, `client_secret`, `x-api-key`, `accessToken`) but must
# END with one of these words and be followed directly by its separator, so `token_type`,
# `secretary` and `password_policy` are not keys. Bare `pass` / `pin` must start the key or
# follow a separator or a lower-case letter in camelCase (`UserPass`), so `bypass` and `spin`
# are not keys; bare `cred` / `creds` likewise (`db_cred`, `userCred`, not `sacred`). `sig` is an
# Azure SAS signature.
_CRED_WORDS = (
    r"pass(?:word|wd|phrase|code)|pwd|secret|api[_.\-]?key|apikey|access[_.\-]?key|"
    r"account[_.\-]?key|private[_.\-]?key|token|auth|credentials?|"
    r"(?:secret|encryption|decryption|signing|hmac|master|aes|enc|crypt|licen[cs]e)[_.\-]?key|"
    r"session(?:[_.\-]?(?:id|key|token))?|sessid|"
    r"(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=P)))pass|(?<![A-Za-z0-9])(?:pin|sig)|"
    r"(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=C)))creds?"
)
# The lookahead is a cheap pre-check: only a token followed by a separator is tried against the
# word list (the word search is the expensive part, and most tokens are not keys).
#: A quote after a key may be escaped (`{\"password\":\"x\"}`, JSON inside a string: W3-6).
_KEY = (r"(?P<key>(?<![A-Za-z0-9_.\-$])(?=[A-Za-z0-9_.\-$]{1,72}(?:\\{0,8}[\"'])?[ \t]*(?:[:=]|->))"
        r"[A-Za-z0-9_.\-$]{0,64}?(?:" + _CRED_WORDS + r"))")
# `password -> hunter2` (a hook or debug print) needs a space on both sides of the arrow: a
# member access (`param_1->password->len`) has none, and is code.
_SEP = r"(?P<sep>(?:\\{0,8}[\"'])?(?:[ \t]*(?::=|=>|[:=])[ \t]*|[ \t]+->[ \t]+))"
_VALUE_CH = r"[^\s\"'`,;&<>|]"
#: The key glued to the end of a value: a credential word and the snake_case words in front of
#: it (`…6bclient_secret`), so `cached_password` is one identifier, not `cached_` and a key.
#: Inside a value, a glued `pass` / `cred` needs no border of its own (`Hunter2Secret9pass = …`).
_GLUED_KEY = re.compile(r"(?i)(?:[A-Za-z]+_)*(?:" + _CRED_WORDS + r"|pass|creds?)\Z")
#: After a spaced separator the next value counts only as one word ending its line, or when it
#: looks generated (a digit and a letter, 8 characters or more).
_HOP_END = re.compile(r"[ \t\r)\]};,]*(?:\n|\Z)")
_HOP_STRONG = re.compile(r"(?=[^\n]*?\d)(?=[^\n]*?[A-Za-z])[^\n]{8,}\Z")
#: What follows a mask the input carried inside a value: more value, masks included.
_VALUE_TAIL = re.compile(r"(?:" + _MASK_TOKEN + r"|" + _VALUE_CH + r")*")
# W1-6's frame markers (`[UNTRUSTED DATA <nonce> …]`, `[END UNTRUSTED DATA <nonce>]`): a value
# that runs to the end of its line or of an unterminated literal stops before one.
_FRAME = r"\[(?:END )?UNTRUSTED DATA\b"
#: A glued key's separator and value: one word, or the rest of the line when only words follow,
#: as for a key of its own (`_CRED_KV`).
_SEP_VALUE = re.compile(
    r"(?P<s>[\"']?[ \t]*(?::=|=>|[:=])[ \t]*)(?P<hv>(?:->|" + _VALUE_CH + r")+"
    r"(?:(?:[ \t]+(?!" + _FRAME + r")[^\s\"'`,;&<>|=:]+)+(?=[ \t]*(?:\r?\n|\Z)))?)")
_CRED_KV = re.compile(
    r"(?i)" + _KEY + _SEP + _NOT_A_MASK + r"(?!=)"
    # A quoted value (`L"…"`, `u8"…"` too) runs to its closing quote, backslash escapes included,
    # or to the end of the line when the excerpt cut it. An escaped opening quote (`password=\"x\"`,
    # JSON inside a string) runs to the escaped closing quote.
    r"(?:(?P<cp>(?:u8|[LuU])?)(?P<eb>\\{1,8})?(?P<q>[\"'`])"
    r"(?P<qv>(?:(?(eb)(?!(?P=eb)(?P=q)))(?:\\.|(?!(?P=q)|" + _FRAME + r")[^\r\n\\])){1,4096})"
    r"(?P<qe>(?(eb)(?:(?P=eb)(?P=q))?|(?P=q)?))"
    # An unquoted value is one word, or the rest of the line when only words follow
    # (`password: correct horse battery staple`).
    r"|(?P<v>(?-i:" + _MASK_TOKEN + r")?(?:->|" + _VALUE_CH + r")+(?:(?:[ \t]+(?!" + _FRAME + r")[^\s\"'`,;&<>|=:]+)+"
    r"(?=[ \t]*(?:\r?\n|\Z)))?))"
)
_MIN_VALUE = 4
#: A value that is only escaped line breaks (`"token:\r\n` before a token an earlier rule
#: masked) is no value.
_ESCAPED_BREAKS = re.compile(r"(?:\\[rnt])+")

#: A value that is a literal, not a credential (`{"token": null}`, `"auth": false`): never masked.
_LITERAL_VALUE = re.compile(r"(?i)(?:null|none|nil|true|false)\Z")
#: Keys whose word also names an everyday thing (a Frida session, an auth step, a PIN prompt, a
#: signature): behind them a tool's status or error sentence (`Frida session: failed to attach
#: to process 1234 because it was not found`) is prose, not a credential (batch 21). Only such a
#: sentence: one that opens with a status or error phrase (`_STATUS_START`) and names no
#: credential (`_CRED_NOUN`); any other value is masked whole, as before (`pin: the default pin
#: is 4711 …`, `auth: the shared secret is correct horse battery staple …`).
_PROSE_KEY = re.compile(r"(?i)(?:session(?:[_.\-]?(?:id|key|token))?|sessid|auth|token|pin|sig|"
                        r"(?<![A-Za-z0-9])pass|(?-i:(?<=[a-z0-9])Pass))\Z")
_STATUS_START = re.compile(
    r"(?i)[ \t]*(?:failed|failure|fail(?:s|ing)?|not|no|none|unable|cannot|can't|could not|"
    r"couldn't|error|errors|expired|invalid|missing|unknown|timed out|timeout|denied|refused|"
    r"closed|lost|already|unavailable|disconnected|terminated|detached)(?![A-Za-z0-9_'\-])")
#: A credential named inside the sentence: it may be telling the value (`… the password is …`).
_CRED_NOUN = re.compile(r"(?i)(?<![A-Za-z0-9])(?:pass(?:word|wd|phrase|code)?|pwd|secrets?|"
                        r"credentials?|keys?|pins?|tokens?|hmac|apikey|login|cookie)(?![A-Za-z0-9])")
#: Function words: a sentence holds several, a passphrase or a token does not.
_FUNCTION_WORDS = frozenset(
    "a an the to of in on at by for from with without because is are was were be been not no "
    "it its this that and or but as into than then when while there".split())
#: A word inside such a sentence that still looks generated: 16 characters or more with a digit
#: and a letter, or 12 or more with a digit, an upper- and a lower-case letter. An address
#: (`0x00401234`), a PID or a word is none.
_GENERATED_WORD = re.compile(r"(?=\S*?\d)(?:(?=\S*?[A-Za-z])\S{16,}|(?=\S*?[A-Z])(?=\S*?[a-z])\S{12,})\Z")
#: A word of such a sentence; a mask (an earlier pass's, or an earlier rule's) is one word.
_WORD_SPAN = re.compile(r"(?P<mask>" + _MASK_TOKEN + r")|\S+")


def _prose_spans(key: str, value: str) -> list[tuple[int, int]] | None:
    """For a value behind a `_PROSE_KEY` key that is a tool's status or error sentence: it opens
    with a status or error phrase (`_STATUS_START`), names no credential (`_CRED_NOUN`), has more
    than four words or more than 64 characters, and two function words or more. Returns the spans
    of it that still look generated, to mask one by one (an empty list when there are none), or
    None when the value is no such sentence: then it is masked whole, as before. A mask already
    in the sentence is one word and stays as it is (idempotence)."""
    if not _PROSE_KEY.search(key.strip("\\\"'` \t")) or not _STATUS_START.match(value):
        return None
    tokens = list(_WORD_SPAN.finditer(value))
    if any(t.group("mask") and not _MASK_END.match(value, t.end()) for t in tokens):
        return None                                  # a mask glued to more text: masked whole
    words = [t.group() for t in tokens if not t.group("mask")]
    if len(tokens) < 2 or not (len(tokens) > 4 or len(value) > 64):
        return None
    if any(_CRED_NOUN.search(w) for w in words):
        return None
    if len({w.strip(".,;:!?()").lower() for w in words} & _FUNCTION_WORDS) < 2:
        return None
    spans = []
    for w in tokens:
        if w.group("mask"):
            continue                                 # kept as it is: idempotent
        ws, we = w.span()
        while we > ws and value[we - 1] in ".,;:!?)":
            we -= 1                                  # the sentence's punctuation stays
        if _GENERATED_WORD.match(value, ws, we):
            spans.append((ws, we))
    return spans


def _mask_spans(orig: str, vs: int, ve: int, spans: list[tuple[int, int]], ctx: _Ctx) -> str:
    """`orig[vs:ve]` with each of `spans` (relative to `vs`) masked."""
    out, last = [], vs
    for a, b in spans:
        out += [orig[last:vs + a], ctx.mask(orig[vs + a:vs + b])]
        last = vs + b
    out.append(orig[last:ve])
    return "".join(out)


def _closers(norm: str, key_start: int, value: str) -> int:
    """How many closing braces or brackets end `value` that close an opener on the key's line
    before the key (`{"token": abc}`, `[{"pin": 1234}]`): JSON or a dict's syntax, not the value.
    A closer with no opener before it stays (`password=Ab1}`)."""
    if not value.endswith(("}", "]")):
        return 0                                     # cheap: most values end in neither
    ls = norm.rfind("\n", max(0, key_start - 4096), key_start) + 1
    head = norm[max(ls, key_start - 4096):key_start]
    opens = {"}": head.count("{") - head.count("}"), "]": head.count("[") - head.count("]")}
    n = 0
    for ch in reversed(value):
        if opens.get(ch, 0) <= 0:
            break
        opens[ch] -= 1
        n += 1
    return n

# Code behind a credential key, anywhere: decompiler names, constants, Win32 API names,
# printf conversions, template placeholders, a cast, a member access through `->`.
_CODE_ANY = re.compile(r"""(?x)(?:
    param_\d+ | local_[0-9A-Fa-f]+ | [a-z]{1,3}Var\d+ | unaff_\w+ | extraout_\w+
  | in_(?:[A-Z]{2}\w*|stack_\w+)
  | (?:FUN|DAT|PTR|LAB|SUB|UNK|sub|unk|off|byte|word|dword|qword)_[0-9A-Fa-f]+
  | NULL | nullptr | null | NONE | None | none | true | false | TRUE | FALSE
  | 0x[0-9A-Fa-f]{1,16}
  | [A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+
  | Se[A-Z][A-Za-z]+Privilege
  | (?:Get|Set|Open|Close|Create|Adjust|Query|Duplicate|Impersonate|Revert|Lookup|Logon|Cred
     |Crypt|BCrypt|NCrypt|Reg|Nt|Zw|Rtl|Lsa|Sam|Net|Internet|Http|Win)(?:[A-Z][a-z]+)+(?:Ex)?[AW]?
  | %[-+\ #0-9.*]*(?:hh|ll|[hlLqjztIw])?[diouxXeEfFgGaAcCsSpnZ](?:\\[nrt0])*
  | \$\{[^}\s]*\} | \{\{[^}]*\}\} | \{[A-Za-z_]\w*\} | %[A-Za-z_]\w*% | \$\(?[A-Z_][A-Z0-9_]*\)?
  | [A-Za-z_]\w*(?:->[A-Za-z_]\w*)+(?:\[[^\]]*\])?
)\Z""")
# Code only in a C-style assignment (`=` with spaces around it): a call, a dereference or an
# address-of, `.` or `[` member access. `password=Passw0rd(1)` is a value.
_CODE_ASSIGN = re.compile(r"""(?x)(?:
    [*&]\(? [A-Za-z_(]
  | [A-Za-z_]\w*\(
  | [A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+(?:\[[^\]]*\])?\Z
  | [A-Za-z_]\w*\[[^\]]*\]\Z
)""")
# An identifier closed by `;` in a C assignment is code only when it does not look like a value:
# snake_case or camelCase letters, `m_` / `g_` members. `hunter2hunter2hunter2;`, `Hunter;` and
# Ghidra string labels (`s_Sup3rS3cretP4ss_0041a2c0`, which carry the string) are values.
_CODE_IDENT = re.compile(r"(?:(?:[a-z]+_)+[a-z]+\d{0,2}|[a-z]+(?:[A-Z][a-z]+)+\d{0,2}|[mg]_[A-Za-z]\w*)\Z")


# A quoted value that is a placeholder, not a value: `password='%s'`, `token="{token}"`.
_PLACEHOLDER = re.compile(r"""(?x)(?:
    %[-+\ #0-9.*]*(?:hh|ll|[hlLqjztIw])?[diouxXeEfFgGaAcCsSpnZ](?:\\[nrt0])*
  | \$\{[^}\s]*\} | \{\{[^}]*\}\} | \{[A-Za-z_]\w*\} | %[A-Za-z_]\w*% | \$\(?[A-Z_][A-Z0-9_]*\)?
)\Z""")
# A leading cast: `(char *)param_1`, `(undefined4 *)local_28`.
_CAST = re.compile(r"\(\s*(?:(?:const|unsigned|signed|struct|volatile)\s+)*[A-Za-z_]\w*\s*\**\s*\)")


def _is_code(value: str, sep: str, rest: str) -> bool:
    """`value` is the matched value, `rest` the text from its start to the end of its line (or
    at least 256 characters of it)."""
    # The whole value, or the first word of a rest-of-line value (`token = DAT_0041a2c0 + 8`).
    if _CODE_ANY.match(value) or _CODE_ANY.match(value.split(None, 1)[0]) or _CAST.match(rest):
        return True
    following = rest[len(value):len(value) + 1]
    c_assign = sep.strip() == "=" and sep[:1] in " \t" and sep[-1:] in " \t"
    if not c_assign:
        return False
    if _CODE_ASSIGN.match(value):
        return True
    return following == ";" and bool(_CODE_IDENT.match(value))


class _LiteralState:
    """Whether a position on its line is inside a string literal, scanned left to right once per
    rule pass. `'` opens a literal only after a non-word character (`It's` is an apostrophe)."""

    def __init__(self, text: str):
        self.text = text
        self.pos = 0
        self.quote = ""

    def at(self, pos: int) -> str:
        t, q, i = self.text, self.quote, self.pos
        while i < pos:
            c = t[i]
            if c == "\n":
                q = ""
            elif q:
                if c == "\\":
                    i += 1
                elif c == q:
                    q = ""
            elif c == '"' or (c == "'" and (i == 0 or not (t[i - 1].isalnum() or t[i - 1] == "_"))):
                q = c
            i += 1
        self.pos, self.quote = max(i, pos), q
        return q


# The arrow separator (`password -> hunter2`) is also how call chains, data-flow paths and the
# Ghidra bridge's import / export lists are written (`check_password -> strcmp`,
# `CheckPassword -> 00401a30`). So it counts only behind a bare credential word, on a line with
# no other arrow, before a value that is not an address or an identifier, with nothing after it.
_ARROW_KEY = re.compile(r"(?i)(?:password|passwd|pwd|secret|creds?)\Z")
#: Behind `token` / `api_key` the arrow counts only before a value that looks generated: a digit,
#: an upper-case and a lower-case letter (`token -> Ab3dEf…`); behind a password word such a
#: value counts even when it reads like camelCase (`password -> letMeIn2024`).
_ARROW_KEY_STRONG = re.compile(r"(?i)(?:token|api[_\-]?key)\Z")
_STRONG_VALUE = re.compile(r"(?=[^\n]*?\d)(?=[^\n]*?[A-Z])(?=[^\n]*?[a-z])")
_ARROW_LINE = re.compile(r"[ \t]->[ \t]")
_ARROW_REST = re.compile(r"[ \t\r)\]};,]*(?:\n|\Z)")
_ARROW_ADDRESS = re.compile(
    r"(?:(?:0x)?[0-9A-Fa-f]{4,16}|(?:[A-Za-z]+:)?[0-9A-Fa-f]{6,16}|EXTERNAL:\w+)\Z")
_ARROW_IDENT = re.compile(r"(?:[a-z][a-z0-9]*(?:_[a-z0-9]+)+|[a-z][a-z0-9]*(?:[A-Z][a-z0-9]*)+)\Z")


def _arrow_refused(m: re.Match, value_end: int) -> bool:
    norm = m.string
    ks, ke = m.start("key"), m.end("key")
    vs = m.start("qv") if m.group("q") is not None else m.start("v")
    ve = m.end("qv") if m.group("q") is not None else value_end
    strong = bool(_STRONG_VALUE.match(norm[vs:ve]))
    if _ARROW_KEY_STRONG.match(norm, ks, ke):
        if not strong:
            return True
    elif not _ARROW_KEY.match(norm, ks, ke):
        return True
    if m.group("q") is None:
        if _ARROW_ADDRESS.match(norm, vs, ve):
            return True
        if not strong and _ARROW_IDENT.match(norm, vs, ve):
            return True
        if not _ARROW_REST.match(norm, value_end):
            return True                              # more on the line: an expression
    lo = max(0, ks - 512)
    ls = norm.rfind("\n", lo, ks) + 1 or lo
    le = norm.find("\n", value_end, value_end + 512)
    le = min(len(norm), value_end + 512) if le < 0 else le
    return bool(_ARROW_LINE.search(norm, ls, ks) or _ARROW_LINE.search(norm, value_end, le))


def _glued_hops(norm: str, orig: str, vs: int, ve: int, ctx: _Ctx) -> int:
    """A value glued to the next key (`token=02180e7b61e6api_key=>7b01a9…`): the key is not a
    key of its own (a character in front of it), so the value runs on through its separator and
    its value. Only when a value character other than `_` is glued to the key
    (`cached_password` is one identifier), and the next value is no code
    (`= DecryptBlob(local_28,0x40);`); after a spaced separator it must also be one word that
    ends its line, or look generated (`/bin/sh -c id` is a command). A few hops at most, each
    bounded (review R3-1). Returns the value's new end."""
    for _hop in range(8):
        ke = ve
        while ke > vs and norm[ke - 1] in "=:":
            ke -= 1                                  # `…pwd=>`: the value class took the `=`
        nxt = _SEP_VALUE.match(norm, ke)             # cheap, anchored: first
        if not nxt or not norm[ke - 1:ke].isalpha():
            break
        g = _GLUED_KEY.search(norm, max(vs, ke - 48), ke)
        if not g or g.start() <= vs or norm[g.start() - 1] in "_.-$":
            break
        hs, he = nxt.span("hv")
        hop_sep = nxt.group("s")
        hop_rest = norm[hs:max(he + 1, hs + 256)].split("\n", 1)[0]
        if _is_code(norm[hs:he], hop_sep, hop_rest) or _CAST.match(norm, hs):
            break
        spaced = hop_sep != hop_sep.strip()
        if spaced and not (_HOP_STRONG.match(norm, hs, he) or (
                _HOP_END.match(norm, he) and not any(c in " \t" for c in norm[hs:he]))):
            break                                    # one word ending its line, or generated
        ve = _value_end(orig, vs, he, ctx)
    return ve


#: A key and its separator: a value that is only this is no value (two keys deep: the next key
#: gets its own match).
_KEY_TOKEN = re.compile(r"[{\[(]*[A-Za-z0-9_.\-$]{1,64}(?::=|=>|[:=])(?:u8|[LuU])?")
#: A key and its separator at the start of a value (W3-6): `credential: password="…"`,
#: `credential: password = "…"`, `credential: 'password': '…'`, `{auth:{pass:"…"}}`,
#: `{\"auth\":{\"password\":\"…\"}}`. The value class stops at the quote or the space, so the
#: credential is what follows. Only a credential key counts (`_INNER_CRED`), so
#: `token: n="Authorization"` and `auth: scheme="Negotiate"` keep their values.
_INNER_KEY = re.compile(
    r"[{\[(]*(?:\\{0,8}[\"'])?(?P<ik>[A-Za-z0-9_.\-$]{1,64})"
    r"(?P<is>(?:\\{0,8}[\"'])?[\])}]?[ \t]*(?::=|=>|[:=]|->)[ \t]*)"
    r"(?:(?:u8|[LuU])(?=\\{0,8}[\"'`]))?")
#: An inner key: a credential word, alone or after whole words joined by `_ . -` or in camelCase
#: (`password`, `db_password`, `dbPassword`, `$pwd`). Not a value glued to a key
#: (`02180e7b61e6api_key`, `abcdpwd`, `xsecret`): those keep the glued-value reading
#: (`_glued_hops`), which masks the value with the key.
#: Behind a credential key, `key` and `bearer` name the credential too (`secret: key='…'`,
#: `token: Bearer="…"`).
_INNER_CRED = re.compile(
    r"\$?(?:[A-Za-z][A-Za-z0-9]*[_.\-])*(?:[a-z][a-z0-9]*(?=[A-Z]))?"
    r"(?i:" + _CRED_WORDS + r"|(?<![A-Za-z0-9])(?:key|bearer))")
_KEY_JOINERS = re.compile(r"[_.\-]")
#: What follows such a key: a quoted value (to its closing quote, an escaped one after an escaped
#: opening quote, or the end of the line), or one unquoted word. Anchored and bounded.
_INNER_VALUE = re.compile(
    r"(?:(?P<eb>\\{1,8})?(?P<q>[\"'`])"
    r"(?P<qv>(?:(?(eb)(?!(?P=eb)(?P=q)))(?:\\.|(?!(?P=q)|" + _FRAME + r")[^\r\n\\])){1,4096})"
    r"(?:(?(eb)(?:(?P=eb)(?P=q))?|(?P=q)?))"
    r"|(?P<v>" + _VALUE_CH + r"{1,4096}))")
#: A quoted value of format conversions and punctuation only, with at least one conversion
#: (`"%s:%s"`, `"%s;%s"`), is a template.
_FMT_CONV = r"%[-+ #0-9.*]*(?:hh|ll|[hlLqjztIw])?[diouxXeEfFgGaAcCsSpnZ]"
_FORMAT_ONLY = re.compile(
    r"(?=[\s:;,/|@=.\-]*" + _FMT_CONV + r")(?:" + _FMT_CONV + r"|[\s:;,/|@=.\-]|\\[nrt0])+\Z")


def _inner_kv(m: re.Match, orig: str, ctx: _Ctx, head: str, ts: int, whole: int = -1):
    """A credential key and its separator at `ts`, the start of a value, followed by the real
    value (W3-6): the inner key stays and the value after it is masked, so a password is not left
    in clear behind a masked key name. `whole`, for a quoted value, is where it ends: the
    inner key must be all of it (`'password': '…'`).

    None, and the caller reads the value as before, when the inner key is no credential key
    (`type=`, `n=`, `scheme=`: the value after it is evidence), or what follows is no value: too
    short, a mask, a placeholder or a format string, code, another key (two keys deep, which then
    gets its own match: `auth: user: password="…"`, `password: password: password="…"`), or,
    after a spaced separator, more than one word that does not look generated (`abcdpwd=>
    /bin/sh -c id`)."""
    norm = m.string
    h = _INNER_KEY.match(norm, ts)
    if not h:
        return None
    ik = h.group("ik")
    # `pass.word`, `pass_word`: the word split by a joiner is still the credential word.
    if not (_INNER_CRED.fullmatch(ik) or _INNER_CRED.fullmatch(_KEY_JOINERS.sub("", ik))):
        return None
    if whole >= 0 and h.end("ik") != whole:
        return None
    nxt = _INNER_VALUE.match(norm, h.end())
    if not nxt:
        return None
    gv = "qv" if nxt.group("q") is not None else "v"
    mt = _MASK_TOKEN_RE.match(norm, nxt.start(gv))
    if mt and _MASK_END.match(norm, mt.end()):
        # Masked by an earlier pass (ingest, then the model's frame, then the report): the text
        # stays exactly as it is, so the fingerprint never changes (idempotence).
        return orig[m.start():m.end()]
    if nxt.group("q") is not None:
        ivs, ive = nxt.span("qv")
        if _PLACEHOLDER.match(norm[ivs:ive]) or _FORMAT_ONLY.match(norm, ivs, ive):
            return None
    else:
        ivs, ive = nxt.span("v")
        if _KEY_TOKEN.fullmatch(norm, ivs, ive) or _CRED_KV.match(norm, ivs):
            return None
        sep = h.group("is")
        rest = norm[ivs:max(ive + 1, ivs + 256)].split("\n", 1)[0]
        if _is_code(norm[ivs:ive], sep, rest):
            return None
        if sep != sep.rstrip(" \t") and not (
                _HOP_STRONG.match(norm, ivs, ive) or _HOP_END.match(norm, ive)):
            return None
    value = orig[ivs:ive]
    if len(value) < _MIN_VALUE or _already_masked(value):
        return None
    end = nxt.end()
    out = head + orig[ts:ivs] + ctx.mask(value) + orig[ive:end]
    return (out, end) if end > m.end() else out + orig[end:m.end()]


def _kv_repl(m: re.Match, orig: str, ctx: _Ctx):
    norm = m.string
    sep = m.group("sep")
    key = orig[m.start("key"):m.end("key")]
    sep_o = orig[m.start("sep"):m.end("sep")]
    arrow = "->" in sep
    if arrow and _arrow_refused(m, m.end("qe") if m.group("q") is not None else m.end("v")):
        return None
    if m.group("q") is not None:
        lit = ctx.literal.at(m.start("key")) if ctx.literal else ""
        # A key inside an open literal whose quote would close that literal is a prompt
        # (`printf("Password: ")`), not a key. A quoted key (`"password": "x"`) closes its literal
        # right after the key, and a value in the OTHER quote is a credential inside a string
        # (`"host=db password='Sup3r'"`).
        vs, ve = m.span("qv")
        if lit and m.group("q") == lit and not sep.startswith(lit):
            # An escaped quote does not close the literal. Inside it, a value in escaped quotes is
            # a credential only behind a key in escaped quotes too (JSON in a string:
            # `"{\"password\":\"…\"}"`) or when it looks generated; otherwise it is a message
            # (`puts("Invalid password: \"too short\"")`, `log("auth=\"none\" …")`).
            if not m.group("eb"):
                return None
            json_key = sep[:1] == "\\" and sep.lstrip("\\")[:1] == m.group("q")
            if not (json_key or _HOP_STRONG.match(norm, vs, ve)):
                return None
        if m.group("qe"):
            # `credential: 'password': 'x'`: the quoted value is a key of its own.
            inner = _inner_kv(m, orig, ctx, key + sep_o + orig[m.start("cp"):m.end("q")], vs, ve)
            if inner is not None:
                return inner
        value = orig[vs:ve]
        if (_already_masked(value) or _PLACEHOLDER.match(norm[vs:ve])
                or _FORMAT_ONLY.match(norm, vs, ve) or _LITERAL_VALUE.match(value)):
            return None
        prose = _prose_spans(m.group("key"), norm[vs:ve])
        if prose == []:
            return None                              # a sentence: `"session": "failed to …"`
        if prose:
            return (key + sep_o + orig[m.start("cp"):m.end("q")]
                    + _mask_spans(orig, vs, ve, prose, ctx) + orig[m.start("qe"):m.end("qe")])
        return (key + sep_o + orig[m.start("cp"):m.end("q")] + ctx.mask(value)
                + orig[m.start("qe"):m.end("qe")])
    vs, ve = m.span("v")
    ve = _value_end(orig, vs, ve, ctx)
    # `{"token": null}`: the brace closes the object, it is not the value's.
    ve -= _closers(norm, m.start("key"), norm[vs:ve])
    if _LITERAL_VALUE.match(norm[vs:ve]):
        return None
    inner = _inner_kv(m, orig, ctx, key + sep_o, vs)
    if inner is not None:
        return inner
    value = orig[vs:ve]
    if len(value) < _MIN_VALUE or _already_masked(value) or _ESCAPED_BREAKS.fullmatch(value):
        return None
    prose = _prose_spans(m.group("key"), norm[vs:ve])
    if prose == []:
        return None                                  # a sentence: `Frida session: failed to …`
    if prose:
        return key + sep_o + _mask_spans(orig, vs, ve, prose, ctx) + orig[ve:m.end()]
    # `PWD=/home/user` is the shell's working directory, not an ODBC password.
    if key.lower() in ("pwd", "oldpwd") and value.startswith(("/", "~")):
        return None
    rest = norm[vs:max(ve + 1, vs + 256)].split("\n", 1)[0]       # bounded: no rescans
    if _is_code(norm[vs:ve], sep, rest):
        return None
    ve = _glued_hops(norm, orig, vs, ve, ctx)
    value = orig[vs:ve]
    if ve > m.end():
        return key + sep_o + ctx.mask(value), ve     # a planted mask took the value past the match
    return key + sep_o + ctx.mask(value) + orig[ve:m.end()]

# `<password>hunter2</password>`, `<Password><![CDATA[x]]></Password>`.
_XML_TAG = r"(?P<tag>[A-Za-z0-9_.\-:]{0,64}?(?:" + _CRED_WORDS + r"))"
_CRED_XML = re.compile(
    r"(?i)<" + _XML_TAG + r">(?:<!\[CDATA\[(?P<v>[^\]\r\n]{1,4096})\]\]>"
    r"|" + _NOT_A_MASK + r"(?P<v2>[^<\r\n]{1,4096}))</(?P=tag)>")
# `<add key="AdminPassword" value="…" />` (.NET appSettings).
_XML_ADD = re.compile(
    r"(?i)<add\b[^>]{0,200}?\bkey[ \t]*=[ \t]*[\"'][^\"'<>]{0,64}?(?:" + _CRED_WORDS + r")[\"']"
    r"[^>]{0,200}?\bvalue[ \t]*=[ \t]*(?P<q>[\"'])(?P<v>[^\"'\r\n]{1,4096})(?P=q)")
# `reg query`: `DefaultPassword    REG_SZ    Winter2024!` (the rest of the line).
_REG = re.compile(
    r"(?i)(?<![A-Za-z0-9_])(?=[A-Za-z0-9_.\-]{1,72}[ \t]+REG_)"
    r"[A-Za-z0-9_.\-]{0,64}?(?:" + _CRED_WORDS + r")[ \t]+REG_(?:EXPAND_|MULTI_)?SZ"
    r"[ \t]+(?P<v>[^\r\n]*?[^\s])(?=[ \t]*(?:\r?\n|\Z))")
# `scheme://user:password@host`, the password may hold `@` or `/`; a port is not a password.
_URL_CRED = re.compile(
    r"(?i)\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@'\"<>]{1,128}:"
    r"(?!\d{1,5}(?:/|\Z|\s))(?P<v>[^\s'\"<>@/]{1,128}(?:[@/][^\s'\"<>@/]{1,128}){0,3})"
    r"@(?=[A-Za-z0-9\[])")
# `Authorization: Basic …`, `Proxy-Authorization: Bearer …`: the scheme stays.
_AUTH_HEADER = re.compile(
    r"(?i)\b(?:proxy-)?authorization[\"']?[ \t]*[:=][ \t]*[\"']?(?:basic|bearer|ntlm|negotiate|token)"
    r"[ \t]+(?P<v>[A-Za-z0-9+/=._\-~]{4,})")
_BEARER = re.compile(r"(?i)\bbearer[ \t]+(?P<v>[A-Za-z0-9+/=._\-~]{16,})")
_SMTP_AUTH = re.compile(r"\bAUTH[ \t]+(?:PLAIN|LOGIN)[ \t]+(?P<v>[A-Za-z0-9+/]{8,}={0,2})")
# Provider tokens, recognisable with no key in front of them; the format prefix stays.
_PROVIDER = re.compile(
    r"(?P<v>(?<![A-Za-z0-9])sk-[A-Za-z0-9\-_]{16,}"
    r"|\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_[A-Za-z0-9_]{22,}|\bglpat-[A-Za-z0-9\-_]{20,}"
    r"|\bxox[abposr]-[A-Za-z0-9\-]{10,}"
    r"|\bAIza[0-9A-Za-z\-_]{35}"
    r"|\b[rsp]k_(?:live|test)_[A-Za-z0-9]{16,}"
    # JWT. Not `\beyJ`: in `eyJ-eyJ-…` that starts a scan before every `eyJ` (quadratic).
    r"|(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})")
_PROVIDER_PFX = re.compile(r"sk-|AKIA|ASIA|gh[pousr]_|github_pat_|glpat-|xox[abposr]-|AIza"
                           r"|[rsp]k_(?:live|test)_|eyJ")


def _sub_provider(m: re.Match, orig: str, ctx: _Ctx):
    vs, ve = m.span("v")
    value = orig[vs:ve]
    if _already_masked(value):
        return None
    p = _PROVIDER_PFX.match(value)
    # A token glued to a key (`sk-…client_secret=>0c2e…`): that key's value goes with it.
    end = _glued_hops(m.string, orig, vs, ve, ctx)
    if end > ve:
        return orig[m.start():vs] + ctx.mask(orig[vs:end], p.group(0) if p else ""), end
    return ctx.mask(value, p.group(0) if p else "")


# ---- a JWT split across lines: wrapped, or broken at its dots, with real or escaped LF or CRLF
# line breaks. It runs before `_PROVIDER`: a wrapped JWT whose first line is a whole JWT already
# (`header.payload.sig…` at any width) is masked with all its lines, and one right after an
# escaped `\n`, which `_PROVIDER`'s lookbehind refuses, is taken too. A start is never the
# continuation of a line that ends in a token character, so each line is scanned from one start
# at most and the rule stays linear; the cost is that a split JWT right after such a line
# (`Bearer` alone on the line above) is not recognised. The last segment runs on over a line break
# only to a line that ends there, and only when the lines before it are a wrap (see below): a
# word alone on the line after a wrapped token is not taken with it.
_JC = r"[A-Za-z0-9_\-]"
_JNL = r"(?:\r?\n|(?:\\r)?\\n)"
_JWT_SPLIT = re.compile(
    r"(?:(?<![A-Za-z0-9_\-])(?<![A-Za-z0-9_\-]\n)(?<![A-Za-z0-9_\-]\r\n)"
    r"|(?<=\\r\\n)(?<![A-Za-z0-9_\-]\\r\\n)"
    r"|(?<=\\n)(?<!\\r\\n)(?<![A-Za-z0-9_\-]\\n))"
    r"(?P<v>eyJ" + _JC + r"*(?:" + _JNL + _JC + r"+)*"
    + _JNL + r"?\." + _JNL + r"?" + _JC + r"+(?:" + _JNL + _JC + r"+)*"
    + _JNL + r"?\." + _JNL + r"?" + _JC + r"+(?:(?<=[A-Za-z0-9_\-.]{16})" + _JNL + _JC
    + r"+(?=[\r\n\"'`,;)\]}]|\\[rn]|\Z))*)")
_JNL_RE = re.compile(_JNL)


def _sub_jwt_split(m: re.Match, orig: str, ctx: _Ctx) -> str | None:
    vs, ve = m.span("v")
    value = orig[vs:ve]
    breaks = list(_JNL_RE.finditer(value))
    lines, last = [], 0
    for b in breaks:
        lines.append(value[last:b.start()])
        last = b.end()
    lines.append(value[last:])
    # The line the last segment starts on.
    dots, s3 = 0, len(lines) - 1
    for i, line in enumerate(lines):
        dots += line.count(".")
        if dots >= 2:
            s3 = i + 1 if line.endswith(".") else i
            break
    # One pass: `same` says whether lines[1:j] all have the width of lines[1]. A wrap: the lines
    # between the first and this one all have the first line's width (the token's, or measured
    # from its line start), or there are two or more of them, as wide as each other and 16 or
    # more; right after the first line, that line is 16 or more (it cannot be told from a word
    # on the next line).
    norm = m.string
    lo = max(0, vs - 256)
    esc = norm.rfind("\\n", lo, vs)
    head = max(norm.rfind("\n", lo, vs) + 1, esc + 2 if esc >= 0 else 0, lo)
    phys0 = vs - head + len(lines[0])
    width = len(lines[1]) if len(lines) > 1 else 0
    same = True
    cut = len(value)
    for j in range(1, len(lines)):
        if j > s3:
            wrapped = (max(len(lines[0]), phys0) >= 16 if j == 1 else same and (
                width in (len(lines[0]), phys0) or (j > 2 and width >= 16)))
            if not wrapped:
                cut = breaks[j - 1].start()
                break
        same = same and len(lines[j]) == width
    core = _JNL_RE.sub("", value[:cut])
    parts = core.split(".")
    if len(parts) != 3 or len(parts[0]) < 11 or min(len(parts[1]), len(parts[2])) < 8:
        return None
    return ctx.mask(core, "eyJ") + orig[vs + cut:ve]


# ---- `PASS <password>`: the FTP / POP3 / IRC command, the last word on its line or of a C string
# (`"PASS hunter2\r\n"`), where a command starts: at a line start (indented or not), after a
# quote, an escaped line break, or `:` `=` `>` `]` `|` `(` and spaces (`Request: PASS x`,
# `C> PASS x`, `[12:00:01] PASS x`). One or two spaces or a tab before the value. Not a command:
# `"test PASS ok"`, `#define PASS 1`, a format (`PASS %s`), a count, ratio or duration
# (`PASS 3/3`, `PASS (0.02s)`), a status word (`PASS OK`), a test file (`PASS  src/a.test.js`).
# Lower or mixed case (`pass x`) counts only on the line right after a `USER` command, and the
# regex itself starts at that `USER`. The value's alternatives never overlap (a `[` is either the
# start of a whole keyed mask or a plain character that is not one), so a failed match costs
# one pass over the value, not one per way to split it (review N1).
_PASS_VALUE = (r"(?:\[REDACTED len=\d{1,9} hmac:[0-9a-f]{16}\]|\[(?!REDACTED len=)"
               r"|\\[^rn\s]|[^\s\"'`\\\[])+")
_PASS_CMD = re.compile(
    r"(?:(?:(?<![^\s\"'`>\]|(:=])|(?<=\\[nrt]))(?P<cmd>PASS)"
    r"|(?i:(?<![A-Za-z0-9_])user[ \t]+[^\s\\]{1,128}[ \t]*(?:\r?\n|(?:\\r)?\\n)[ \t\"'>]{0,8}pass))"
    # A `:` there is always the separator (`PASS :x`), never part of the value: otherwise a second
    # pass read `:[REDACTED …]` as a new value and re-masked it (W3-6, idempotence).
    r"[ \t]{1,2}(?::|(?!:))" + _NOT_A_MASK + r"(?P<v>" + _PASS_VALUE + r")"
    r"(?=[ \t]*(?:[\r\n]|\\[rnt0]|\\x00|\Z|[\"'`)]))")
_PASS_PLACEHOLDER = re.compile(r"(?:\{\d*\}|<[A-Za-z_ ]{1,32}>|\?|\*+)\Z")
_PASS_NOT_VALUE = re.compile(
    r"(?i)(?:\(?\d[\d.:/]*(?:m?s)?\)?|OK|FAIL(?:ED)?|SKIP(?:PED)?"
    r"|(?:[\w.\-]+/)*[\w.\-]+\.(?:test|spec)\.[jt]sx?)\Z")


def _sub_pass_cmd(m: re.Match, orig: str, ctx: _Ctx):
    norm = m.string
    value = m.group("v")
    if _PLACEHOLDER.match(value) or _PASS_PLACEHOLDER.match(value) or _PASS_NOT_VALUE.match(value):
        return None
    if m.group("cmd") is not None:                   # `PASS`: where a command starts
        s = m.start()
        lo = max(0, s - 96)                          # bounded: no rescan of a long line
        before = norm[max(lo, norm.rfind("\n", lo, s) + 1):s]
        if before.lstrip().startswith("#"):
            return None                              # `#define PASS 1` is a constant
        tail = before.rstrip(" \t")
        if tail and not (tail[-1] in "\"'`>:])|(=\r" or tail.endswith(("\\n", "\\r", "\\t"))):
            return None                              # a word in a sentence: `test PASS ok`
    return _sub_values(m, orig, ctx)


# Password hashes and Windows credential material.
_NTLM_DUMP = re.compile(       # pwdump / secretsdump: user:rid:LM:NT:::
    r"(?<!\S)[^\s:]{1,256}:\d{1,10}:(?P<v>[0-9A-Fa-f]{32}):(?P<v2>[0-9A-Fa-f]{32}):")
_KRB_KEYS = re.compile(        # secretsdump Kerberos keys: user:aes256-cts-hmac-sha1-96:<hex>
    r"(?<!\S)[^\s:]{1,256}:(?:aes(?:128|256)-cts-hmac-sha1-96|des-cbc-(?:md5|crc)|rc4[_-]hmac(?:[_-]nt)?)"
    r":(?P<v>[0-9A-Fa-f]{16,})")
_NETNTLM = re.compile(         # user::DOMAIN:challenge:response:blob (v1 and v2)
    r"(?<!\S)[^\s:]{1,256}::[^\s:]{0,256}:(?P<v>[0-9A-Fa-f]{16,}(?::[0-9A-Fa-f]{16,}){1,2})")
_KRB_HASH = re.compile(r"(?P<v>(?P<pfx>\$krb5(?:tgs|asrep)\$)[^\s]{8,})")
_CRYPT = re.compile(
    r"(?<![A-Za-z0-9$])(?P<v>(?P<pfx>\$(?:1|5|6|y|2[abxy]?)\$)[./A-Za-z0-9$,=+\-]{8,})")
# Passwords on command lines.
_CLI = [
    re.compile(r"(?i)\bnet(?:\.exe)?[ \t]+use(?:[ \t]+(?:[A-Za-z]:|\*))?[ \t]+\\\\[^\s]+[ \t]+"
               r"(?P<v>[^\s/*][^\s]*)"),
    re.compile(r"(?i)\bnet(?:\.exe)?[ \t]+use(?:[ \t]+[^\s/][^\s]*){0,3}?[ \t]+/user:[^\s]+[ \t]+"
               r"(?P<v>[^\s/*][^\s]*)"),
    re.compile(r"(?i)\b(?:psexec(?:64)?|paexec|sshpass)(?:\.exe)?\b[^\r\n]{0,120}?[ \t]-p[ \t]+"
               r"(?P<v>[^\s]+)"),
    re.compile(r"(?i)\bmysql(?:dump|admin)?(?:\.exe)?\b[^\r\n]{0,120}?[ \t]-p(?P<v>[^\s-][^\s]*)"),
    re.compile(r"(?i)\bcurl(?:\.exe)?\b[^\r\n]{0,120}?[ \t](?:-u|--user)[ \t]+[\"']?[^\s:\"']+:"
               r"(?P<v>[^\s\"']+)"),
    re.compile(r"(?i)(?<![\w-])--?(?:password|passwd|pass|pwd|token|api-?key|secret|client-secret"
               r"|access-token)[ \t]+(?P<v>[^\s\"'\-][^\s\"']*)"),
]

# ---- key material behind a crypto label (S-F2): 32+ hex, or long base64, behind a label that
# names a key, secret, token, salt, HMAC, signing, validation, decryption or machine key, or AES /
# DES / IV. Digest labels (sha*, md5, hash, digest, checksum) and non-crypto labels (cache key,
# registry key, public key, CLSID) keep their value in clear.
_MATERIAL = re.compile(
    r"(?P<label>(?<![A-Za-z0-9_.\-])[A-Za-z0-9_.\-]{1,64}(?![A-Za-z0-9_.\-]))"
    r"[\"']?(?:[ \t]*(?::=|=>|[:=])[ \t]*|[ \t]+)[\"']?(?:0x)?"
    + _NOT_A_MASK +
    r"(?P<v>[0-9A-Fa-f]{32,}|[A-Za-z0-9+/]{32,}={0,2})(?![A-Za-z0-9+/=])")
#: A label word that names key material (batch 21: whole words, no longer substrings, which
#: read `signature`, `authority` or `keyboard` as "sign", "auth" or "key" and masked a function's
#: signature bytes). A word ending in a credential noun, glued or not (`key`, `apikey`,
#: `awssecretaccesskey`, `githubtoken`, `hmacsecret`, `keyblob`), or one of the words that name
#: key material only as a whole word (`signing`, `validation`, `machine`, `auth`, `jwtsign`).
_MAT_TAIL = r"(?:data|blob|material|bytes|value|val|b64|hex|base64|str|buf|buffer|\d+)?"
_MAT_STRONG = re.compile(
    r"(?:[a-z0-9]*?(?:key|keys|secrets?|tokens?|salt|hmac|passw(?:or)?d?|pwd|credentials?|"
    r"passphrase)|(?:jwt|hmac|oauth|api|key)?(?:sign|signing|validation|decryption|machine|oauth|"
    r"auth))" + _MAT_TAIL + r"\Z")
_MAT_PREPOSITIONS = frozenset(("at", "in", "from", "to", "for", "on", "under"))
#: Label words that make `signature` a request signature (a header or a query parameter).
_MAT_SIGNED = frozenset(("x", "amz", "goog", "hub", "webhook", "hmac", "request", "sas", "api",
                         "oauth", "jwt", "slack", "stripe", "ms"))
#: Words that end in "key" and name no key material (`subkey` and `hkey` are in `_MAT_EXCLUDE`).
_MAT_NOT_KEY = re.compile(r"(?:mon|don|tur|hot|hoc|joc|whis)keys?\Z")
_MAT_EXACT = re.compile(r"(?:aes|des|3des|tdes|iv|rc4)\d*\Z")
_MAT_EXCLUDE = ("hash", "digest", "checksum", "fingerprint", "thumbprint", "cache", "registry",
                "public", "pubkey", "clsid", "guid", "uuid", "subkey", "hkey")
_MAT_FORCE = ("nthash", "lmhash", "ntlm", "nt", "lm")
_MAT_EXCLUDE_EXACT = re.compile(r"(?:sha\d*|md[45]|crc\d*)\Z")


_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_WORD_SPLIT = re.compile(r"[_.\-\s]+")


def _words(label: str) -> list[str]:
    return [w for w in _WORD_SPLIT.split(_CAMEL.sub("_", label).lower()) if w]


def _sub_material(m: re.Match, orig: str, ctx: _Ctx) -> str | None:
    value = m.group("v")
    if value.isalpha() and value.isascii():
        return None                                  # a long identifier, not material
    norm = m.string
    ls = m.start("label")
    lo = max(0, ls - 96)                             # bounded: no rescan of a long line
    before = norm[max(lo, norm.rfind("\n", lo, ls) + 1):ls]
    words = _words(m.group("label")) + _words(" ".join(before.split()[-2:]))
    if any(w in _MAT_FORCE for w in words):
        return _sub_values(m, orig, ctx)             # `NTHash:` is a credential, not a digest
    if any(_MAT_EXCLUDE_EXACT.match(w) or any(x in w for x in _MAT_EXCLUDE) for w in words):
        return None
    label = _words(m.group("label"))
    if "subkey" in "".join(label):
        return None                                  # `lpSubKey`: a registry path, split by case
    # A value right after a preposition is a place, not the key (`signing key at /Users/…`).
    if len(label) == 1 and label[0] in _MAT_PREPOSITIONS:
        return None
    # The word before the label counts too (`AES key: …`, `the signing key is …`, `IV is …`).
    own = label + _words(" ".join(before.split()[-1:]))
    if not any(_MAT_EXACT.match(w) or (_MAT_STRONG.match(w) and not _MAT_NOT_KEY.match(w))
               for w in own):
        # `X-Signature`, `X-Amz-Signature`, `X-Hub-Signature-256`: a request signature header or
        # parameter; a bare `signature` (a function's) is none.
        if not ("signature" in label and _MAT_SIGNED.intersection(label)):
            return None
    return _sub_values(m, orig, ctx)


def _rules() -> list[tuple[re.Pattern, _Repl, str | None]]:
    """(pattern, replacement, cheap pre-check on the lower-cased text or None)."""
    rules: list[tuple[re.Pattern, _Repl, str | None]] = [
        (_PEM, _sub_pem, "private key"),
        (_PUTTY, _sub_putty, "private-lines"),
        (_KEY_ROWS, _sub_rows, "private"),
        # Before the header rules: `Bearer` takes only the first line of a wrapped JWT.
        (_JWT_SPLIT, _sub_jwt_split, "eyj"),
        (_URL_CRED, _sub_values, "://"),
        (_AUTH_HEADER, _sub_values, "authorization"),
        (_BEARER, _sub_values, "bearer"),
        (_SMTP_AUTH, _sub_values, "auth"),
        (_PROVIDER, _sub_provider, None),
        (_NTLM_DUMP, _sub_values, ":"),
        (_KRB_KEYS, _sub_values, "-"),
        (_NETNTLM, _sub_values, "::"),
        (_KRB_HASH, _sub_values, "$krb5"),
        (_CRYPT, _sub_values, "$"),
    ]
    rules += [(p, _sub_values, None) for p in _CLI]
    rules.append((_PASS_CMD, _sub_pass_cmd, "pass"))
    rules += [
        (_XML_ADD, _sub_values, "<add"),
        (_CRED_XML, _sub_values, "<"),
        (_REG, _sub_values, "reg_"),
        (_CRED_KV, _kv_repl, None),
        (_MATERIAL, _sub_material, None),
    ]
    return rules


_RULES = _rules()
_KEY_RULES_FROM = _XML_ADD          # the first rule that reads key names through `_key_noise_view`


def _apply(orig: str, norm: str, marks: str | None, pat: re.Pattern, repl: _Repl,
           ctx: _Ctx) -> tuple[str, str, str | None]:
    """One rule over the text. Matched on the normalised copy, replaced in both (same length per
    character, so spans agree), and in the outbound marks when there are any. A refused match
    lets the scan resume one character later."""
    ctx.literal = _LiteralState(norm) if repl is _kv_repl else None
    spans: list[tuple[int, int, str]] = []
    pos = 0
    n = len(norm)
    while pos <= n:
        m = pat.search(norm, pos)
        if not m:
            break
        r = repl(m, orig, ctx)
        if r is None:
            pos = m.start() + 1
            continue
        s, e = m.span()
        if isinstance(r, tuple):                     # (replacement, end past the match)
            r, e = r
        spans.append((s, e, r))
        pos = e if e > s else e + 1
    if not spans:
        return orig, norm, marks
    new_o = _splice(orig, spans)
    new_n = new_o if orig is norm else _splice(norm, [(s, e, _norm(r)) for s, e, r in spans])
    new_m = None if marks is None else _splice(
        marks, [(s, e, _replacement_marks(r, orig[s:e], marks[s:e])) for s, e, r in spans])
    return new_o, new_n, new_m


_ANY_MASK = re.compile(r"\[REDACTED(?: len=\d+ hmac:[0-9a-f]{16})?\]")


def _replacement_marks(r: str, span: str, old: str) -> str:
    """Marks for a replacement: its masks are unmarked, and each piece of text it kept verbatim
    from the span (a key name, a separator, a quote) keeps that text's marks. So a key the old
    rules swallowed with its value is still masked in outbound, as it was before W1-5, and a key
    they did not touch is not."""
    if "1" not in old:
        return "0" * len(r)
    out: list[str] = []
    cur = last = 0
    for m in list(_ANY_MASK.finditer(r)) + [None]:
        end = m.start() if m else len(r)
        piece = r[last:end]
        if piece:
            i = span.find(piece, cur)
            if i < 0:
                out.append("1" * len(piece))         # not found verbatim: keep it masked
            else:
                out.append(old[i:i + len(piece)])
                cur = i + len(piece)
        if m:
            out.append("0" * (m.end() - m.start()))
            last = m.end()
    return "".join(out)


def _splice(text: str, spans: list[tuple[int, int, str]]) -> str:
    parts: list[str] = []
    last = 0
    for s, e, r in spans:
        parts += [text[last:s], r]
        last = e
    parts.append(text[last:])
    return "".join(parts)


def _sub_marked(pattern: re.Pattern, func: Callable[[re.Match], str], text: str,
                marks: str | None) -> tuple[str, str | None]:
    """`pattern.sub(func, text)`, keeping the outbound marks aligned (a replacement is unmarked)."""
    spans = []
    for m in pattern.finditer(text):
        r = func(m)
        if r != m.group(0):
            spans.append((m.start(), m.end(), r))
    if not spans:
        return text, marks
    new_m = None if marks is None else _splice(marks, [(s, e, "0" * len(r)) for s, e, r in spans])
    return _splice(text, spans), new_m


def _pre_w15_marks(text: str) -> str | None:
    """Outbound: every character the catch-alls (`_CATCH_ALL`: the pre-W1-5 rules, applied one
    after the other exactly as before W1-5, then `_HEX_RUN`) mask in the input as it came, as a
    `0`/`1` string aligned with the text (W1-5 review N3). A later rule never matches inside an
    earlier mask (`[` is in none of their classes), so each match maps back to one span of the
    input."""
    marks: bytearray | None = None
    cur = text
    # Masks in `cur`: start in `cur`, and the input span it replaced.
    masks: list[tuple[int, int, int]] = []
    for pattern in _CATCH_ALL:
        found = [m.span() for m in pattern.finditer(cur)]
        if not found:
            continue
        if marks is None:
            marks = bytearray(b"0" * len(text))
        starts = [c for c, _a, _b in masks]
        shift = [0]
        for c, a, b in masks:
            shift.append(shift[-1] + (b - a) - len(_MASK))
        for cs, ce in found:
            k = bisect.bisect_right(starts, cs)       # masks entirely before this match
            a = cs + shift[k]
            b = ce + shift[k]
            marks[a:b] = b"1" * (b - a)
        # Rebuild `cur` and the mask list with this pattern's matches replaced.
        merged: list[tuple[int, int, int]] = []
        parts: list[str] = []
        last = 0
        k = 0
        offset = 0                                    # len(new) - len(old) so far
        events = sorted([(c, c + len(_MASK), "old", a, b) for c, a, b in masks]
                        + [(cs, ce, "new", 0, 0) for cs, ce in found])
        for st, en, kind, a, b in events:
            if kind == "old":
                merged.append((st + offset, a, b))
                continue
            kk = bisect.bisect_right(starts, st)
            ia, ib = st + shift[kk], en + shift[kk]
            parts += [cur[last:st], _MASK]
            last = en
            merged.append((st + offset, ia, ib))
            offset += len(_MASK) - (en - st)
        parts.append(cur[last:])
        cur = "".join(parts)
        masks = sorted(merged)
    return None if marks is None else marks.decode("ascii")


def _outbound_marks(text: str) -> str | None:
    """The pre-W1-5 marks, plus every hex run as `_hex_spans` reads it (through look-alikes,
    invisible characters and combining marks) in the input as it came: a rule that masks the
    head of such a run cannot leave a tail shorter than 40 in clear (review L5)."""
    marks = _pre_w15_marks(text)
    spans = _hex_spans(text)
    if not spans:
        return marks
    out = bytearray(marks.encode("ascii") if marks is not None else b"0" * len(text))
    for a, b in spans:
        out[a:b] = b"1" * (b - a)
    return out.decode("ascii")


_MARKED = re.compile(r"1+")
_MASK_RUN = re.compile(r"(?:\[REDACTED\]){2,}")


def _known_secrets() -> Iterable[str]:
    # Imported lazily to avoid a circular import with config.
    try:
        from . import config
    except Exception:  # noqa: BLE001
        return []
    import os
    values = [getattr(config, name, "")
              for name in ("ANTHROPIC_API_KEY", "OPENROUTER_API_KEY", "LOCAL_API_KEY",
                           "AUTH_TOKEN", "NEO4J_PASSWORD")]
    # Provider keys replaced or deleted through the API this process (batch 27): not in force any
    # more, still secrets wherever text written before the change carries them.
    values += sorted(getattr(config, "REPLACED_SECRETS", ()) or ())
    # Access tokens this process rotated away (`auth.REPLACED_TOKENS`): no longer credentials,
    # but text written before the rotation can still carry one, and it stays a secret.
    try:
        from . import auth as _auth
        values += sorted(_auth.REPLACED_TOKENS)
    except Exception:  # noqa: BLE001
        pass
    # The NVD lookup is gone (W1-9) and config no longer reads its key, but an old value can still
    # sit in the environment, which MCP subprocesses inherit, or in the secrets store. It is still
    # a secret wherever it turns up.
    stored = getattr(config, "_secrets", None)
    values += [os.environ.get("NVD_API_KEY", ""),
               stored.get("nvd_api_key", "") if isinstance(stored, dict) else ""]
    out = []
    for v in values:
        if isinstance(v, str) and len(v) >= 6 and v.lower() not in ("ollama", ""):
            out.append(v)
    return out


def redact(text: str, profile: str = "outbound", fp_key: bytes | None = None) -> str:
    """Return text with known secrets and secret-looking values masked.

    `profile` is ``"outbound"`` (default: text leaving the host; plain masks, a superset of
    ingest) or ``"ingest"`` (tool output becoming evidence, and framing for the model: evidence
    kept, secrets fingerprinted with `fp_key`, the project's key from `project_key`). Without
    `fp_key`, ingest masks secrets with the plain ``[REDACTED]``. See the module docstring. Any
    other profile raises ValueError.
    """
    if profile not in PROFILES:
        raise ValueError(f"unknown redaction profile {profile!r}; expected one of {PROFILES}")
    if not text or not isinstance(text, str):
        return text
    # Every profile runs the same rules on the same text shapes: outbound and keyless ingest
    # write keyed-shape masks with throw-away digests and turn them into plain masks at the end.
    # So outbound masks a superset of what ingest masks by construction, before its catch-alls.
    ctx = _Ctx(profile, fp_key if profile == "ingest" else None)
    out = _neutralise(text, profile)
    for sec in _known_secrets():
        if sec:
            out = out.replace(sec, _MASK)
    # Outbound marks what the pre-W1-5 rules match in the input as it came, carries the marks
    # through every step below, and masks whatever marked text survives: nothing here (such as
    # dropping a zero-width character that joins a hex run to the next word) can make outbound
    # mask less than it did before W1-5, and the rules still see the same text as ingest.
    marks = _outbound_marks(out) if profile == "outbound" else None
    out, marks = _sub_marked(_INVIS_IN_WORD, lambda m: "", out, marks)
    norm = _norm(out)
    low = norm.lower()
    for pat, repl, needle in _RULES:
        if pat is _KEY_RULES_FROM:
            # The key-name rules read key tokens without their noise; the rules before them
            # (provider tokens, JWTs, key bodies) see every character where it is, so a key
            # token's padding never splits a token that ends right before a separator.
            norm = _key_noise_view(norm)
        if needle is not None and needle not in low:
            continue
        out, norm, marks = _apply(out, norm, marks, pat, repl, ctx)
    if ctx.made:
        # The masks this call made with throw-away digests become plain: outbound drops the
        # format prefix too, ingest without a key keeps it.
        keep_pfx = profile == "ingest"
        out, marks = _sub_marked(
            _KEYED_ANY, lambda m: m.group(0) if m.group("d") not in ctx.made else
            ((m.group("pfx") or "") if keep_pfx else "") + _MASK, out, marks)
    if profile == "outbound":
        # A hex run first, while it is whole: the marks below can mask one piece of a run that a
        # dropped zero-width character joined (`g<20 hex>`ZWSP`<44 hex>g`) and leave the rest
        # shorter than 40. Matched on the normalised copy without invisible characters and
        # combining marks (`_hex_spans`), so fullwidth or mathematical digits and look-alike
        # letters spell hex too, and a mark inside a run does not split it.
        spans = [(a, b, _MASK) for a, b in _hex_spans(out)]
        if spans:
            if marks is not None:
                marks = _splice(marks, [(a, b, "0" * len(_MASK)) for a, b, _r in spans])
            out = _splice(out, spans)
        if marks is not None and "1" in marks:
            out = _splice(out, [(m.start(), m.end(), _MASK) for m in _MARKED.finditer(marks)])
            out = _MASK_RUN.sub(_MASK, out)          # a key and its value: one mask, as before
        for p in _CATCH_ALL:
            out = p.sub(_MASK, out)
    return out


def mask(value: str, keep: int = 4) -> str:
    """Mask a value for display: keep the last few chars, hide the rest. Empty stays empty."""
    if not value:
        return ""
    v = str(value)
    if len(v) <= keep:
        return "•" * len(v)
    return "•" * (len(v) - keep) + v[-keep:]
