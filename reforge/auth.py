"""Centralized, pure authorization decision for the local API.

Kept dependency-free and side-effect-free so it is trivially unit-testable. The HTTP middleware
in server.py extracts the request fields and delegates the decision here. The one exception is
the token-rotation section at the end (`rotate_access_token`), which writes the secrets store for
`retrace rotate-token` and `POST /api/auth/rotate-token`.

Three credentials exist besides loopback trust (owner decision Q1):

* the **access token** in the `X-Reforge-Token` header: the analyst, with full rights;
* a **browser session** (`browser_session`): the cookie a one-time sign-in link (`?login=`) sets
  holds a random session id, never the access token. `GET /?token=` no longer signs anything in
  (owner decision 2026-12-14): a permanent token in a URL reaches browser history, proxy logs
  and Referer headers. The session-only permissions
  (`identity.SESSION_ONLY`: `settings:write`, `approval:grant`, `finding:review`,
  `project:delete`, `raw:export`) also need the session's check value in a header, which only
  the signed-in tab holds;
* the **harness token** (`servers/retrace_mcp.py`): the external agent harness, with its own
  narrow permissions (`identity.HARNESS_PERMISSIONS`). Checked before anything else, so a request
  bearing it is the harness whatever else would have let it in.
"""
import hashlib
import hmac
import secrets
import time
from typing import Dict, Optional

LOOPBACK = {"127.0.0.1", "::1", "localhost"}

#: How a request was let through the door (`admitted_by`). "" means refused.
PUBLIC_PATH = "public_path"      # not an API path, or a preflight
OPEN = "open"                    # auth_required is off
TOKEN = "token"                  # the analyst's access token (X-Reforge-Token header)
SESSION = "session"              # a live browser session (cookie)
HARNESS = "harness"              # the harness token
LOOPBACK_TRUST = "loopback"      # no valid credential; a loopback client with loopback trusted


def _same(provided: str, expected: str) -> bool:
    """Constant-time equality for a non-empty expected secret."""
    if not expected or not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8", "surrogatepass"),
                               expected.encode("utf-8", "surrogatepass"))


def admitted_by(path: str, method: str, client_host: str, *,
                token_provided: str, token_expected: str,
                auth_required: bool, trust_localhost: bool,
                harness_token: str = "", session_valid: bool = False) -> str:
    """Why the request may pass the door, or "" when it may not.

    `token_provided` is the `X-Reforge-Token` header; `session_valid` says whether the request
    carries a live browser session (`browser_session.lookup`).

    The harness token is recognised first, even with authentication off, so a request bearing it
    always gets the harness's permissions and its egress gate, never more because something else
    (an open API, loopback trust) would also have let it in.
    """
    if not path.startswith("/api/"):
        return PUBLIC_PATH
    if method == "OPTIONS":
        return PUBLIC_PATH
    if harness_token and _same(token_provided, harness_token):
        return HARNESS
    if not auth_required:
        return OPEN
    if _same(token_provided, token_expected):
        return TOKEN
    if session_valid:
        return SESSION
    if trust_localhost and (client_host or "") in LOOPBACK:
        return LOOPBACK_TRUST
    return ""


# --------------------------------------------------------------------------- sign-in links
#: How long a one-time sign-in link stays usable (owner decision 2026-12-14: 10 minutes).
LOGIN_TTL_S = 10 * 60
#: Format v2: expiry in milliseconds. v1 codes (seconds, `retrace-login-v1`) are refused: their
#: MAC is under another context, and they lived 10 minutes at most anyway.
_LOGIN_CONTEXT = b"retrace-login-v2"
#: At most this many used codes are remembered (each until its expiry). Past it, minting and
#: redeeming are refused (`SignInCodesExhausted`) instead of the set growing without bound. Only
#: a valid code adds an entry, so reaching it needs the access token: 10,000 sign-ins in 10 min.
MAX_USED_CODES = 10_000


class SignInCodesExhausted(RuntimeError):
    """Too many sign-in codes were used within their lifetime; try again when they expire."""


def _ms(seconds: float) -> int:
    return int(seconds * 1000)


def _login_mac(key: str, expires_ms: int, nonce: str) -> str:
    msg = _LOGIN_CONTEXT + b"|" + str(expires_ms).encode() + b"|" + nonce.encode()
    return hmac.new(key.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:32]


def prune_used(used: Dict[str, int], *, now: Optional[float] = None) -> None:
    """Forget used codes that have expired (`used`: nonce -> expiry in ms)."""
    now_ms = _ms(now if now is not None else time.time())
    for nonce, expires in list(used.items()):
        if expires < now_ms:
            used.pop(nonce, None)


def ensure_capacity(used: Dict[str, int], *, now: Optional[float] = None) -> None:
    """Raise `SignInCodesExhausted` when no further code could be recorded as used."""
    prune_used(used, now=now)
    if len(used) >= MAX_USED_CODES:
        raise SignInCodesExhausted(
            f"{MAX_USED_CODES} sign-in links were used in the last {LOGIN_TTL_S // 60} minutes; "
            "no more can be issued or redeemed until they expire")


def mint_login_code(key: str, *, now: Optional[float] = None, ttl: int = LOGIN_TTL_S) -> str:
    """A one-time sign-in code: `<expiry ms>.<nonce>.<mac>`, keyed with the access token.

    Not the token, and not derivable into it: the nonce is 128 random bits (`secrets`) and the
    MAC 128 bits of HMAC-SHA256 under the access token, so a code cannot be guessed or forged
    without the token. It exchanges for the session cookie once, within `ttl`, and is worthless
    afterwards. Nothing about it is stored on disk: the server keeps only the nonces already
    used, in memory. The server and `retrace login` mint the same shape from the same key, so the
    CLI can hand the analyst a fresh link without talking to the server.
    """
    if not key:
        raise ValueError("no access token to key the sign-in code with")
    expires = _ms((now if now is not None else time.time()) + ttl)
    nonce = secrets.token_hex(16)
    return f"{expires}.{nonce}.{_login_mac(key, expires, nonce)}"


def sign_in_url(code: str, host: str, port: int) -> str:
    """The one-time sign-in link for `code` on the address ReTrace serves."""
    host = str(host or "")
    if host in ("", "0.0.0.0", "::"):
        host = "127.0.0.1"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"http://{host}:{int(port)}/?login={code}"


def check_login_code(code: str, key: str, used: Dict[str, int], *,
                     now: Optional[float] = None, ttl: int = LOGIN_TTL_S,
                     not_before: Optional[float] = None) -> bool:
    """True once for a valid, unexpired, unused code; records it in `used` (nonce -> expiry ms).

    The MAC is compared in constant time (`hmac.compare_digest`). The nonce is recorded before
    True is returned, so a code is consumed by its first successful check even if whatever the
    caller does next fails. `not_before` (the server's start time, in seconds; compared in
    milliseconds) refuses codes minted before it: `used` lives in this process's memory only, so
    without it a code already exchanged would work again after a restart, within its lifetime.
    Expired, used, forged and malformed codes all answer False alike. A valid unused code that
    cannot be recorded because `used` is full raises `SignInCodesExhausted` and stays unused.
    """
    now = now if now is not None else time.time()
    prune_used(used, now=now)
    if not key or not code or len(code) > 128:
        return False
    parts = code.split(".")
    if len(parts) != 3:
        return False
    raw_exp, nonce, mac = parts
    if not raw_exp.isascii() or not raw_exp.isdigit() or not nonce or not mac:
        return False
    expires = int(raw_exp)
    now_ms, ttl_ms = _ms(now), ttl * 1000
    if expires < now_ms or expires > now_ms + ttl_ms + 60_000:   # expired, or a longer ttl
        return False
    if not_before is not None and expires - ttl_ms < _ms(not_before):
        return False                                    # minted before this server started
    if not hmac.compare_digest(mac.encode("utf-8", "surrogatepass"),
                               _login_mac(key, expires, nonce).encode()):
        return False
    if nonce in used:
        return False
    if len(used) >= MAX_USED_CODES:
        raise SignInCodesExhausted("too many sign-in links used within their lifetime")
    used[nonce] = expires
    return True


# --------------------------------------------------------------------------- token rotation
#: The key of the access token in the secrets store (`config.SECRETS_FILE`).
TOKEN_KEY = "auth_token"
#: The environment variable that overrides the stored token (`config.AUTH_TOKEN`).
TOKEN_ENV = "REFORGE_TOKEN"


class RotationRefused(RuntimeError):
    """The access token cannot be rotated here (it comes from the environment, the secrets file
    is a link or unreadable). Nothing was written."""


def new_access_token() -> str:
    """A fresh access token, the same shape the first start mints (`config.AUTH_TOKEN`)."""
    return secrets.token_urlsafe(24)


def masked(token: str) -> str:
    """A token as the startup log shows it: its last four characters, never the value."""
    return f"…{token[-4:]}" if token and len(token) >= 16 else "(set)"


def write_access_token(path, token: str, *, legacy=None) -> None:
    """Store `token` under `TOKEN_KEY` in the secrets file at `path`, atomically, mode 0600.

    The other secrets in the file (provider keys, the Neo4j password) are kept. A temporary file
    is created next to it, 0600 from the first byte (`O_EXCL`), written, fsynced and renamed over
    the file, and the directory is fsynced: a crash leaves the old file or the new one, never a
    truncated one that loses the provider keys. When there is no file at `path` yet, the other
    secrets are carried over from `legacy` (an install that still keeps them next to the source;
    that file is not modified). Refuses (`RotationRefused`) a symbolic link or a non-regular file
    at `path`, and a file whose content is not a JSON object: rewriting it would follow someone
    else's choice of target or lose secrets it could not read.
    """
    import json
    import os
    import stat
    from pathlib import Path

    path = Path(path)
    current: Dict[str, object] = {}
    source = None
    if os.path.lexists(path):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise RotationRefused(f"{path} is not a regular file; nothing was written")
        source = path
    elif legacy is not None and Path(legacy).is_file():
        source = Path(legacy)
    if source is not None:
        try:
            loaded = json.loads(source.read_text(encoding="utf-8") or "{}")
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise RotationRefused(f"{source} cannot be read as JSON ({type(exc).__name__}); "
                                  "nothing was written, so no other secret is lost") from None
        if not isinstance(loaded, dict):
            raise RotationRefused(f"{source} does not hold a JSON object; nothing was written")
        current = loaded
    current[TOKEN_KEY] = token
    text = json.dumps(current, indent=2)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        os.chmod(path, 0o600)              # os.replace keeps the temporary file's 0600 already
    except OSError:
        pass
    if hasattr(os, "O_DIRECTORY"):
        try:
            dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass


def rotate_access_token(*, environ=None):
    """Replace the access token in the secrets store. Returns (new token, path written).

    The caller never prints the token: it names the path (`config.SECRETS_FILE`, key
    `TOKEN_KEY`). Sign-in codes minted under the old token stop verifying at once wherever the
    new one is in force (they are HMACs keyed with it). Refused while `REFORGE_TOKEN` is set: the
    environment wins over the file, so a new value there would change nothing.
    """
    import os

    from . import config

    env = os.environ if environ is None else environ
    if env.get(TOKEN_ENV):
        raise RotationRefused(f"the access token comes from the {TOKEN_ENV} environment "
                              "variable; change it there")
    token = new_access_token()
    write_access_token(config.SECRETS_FILE, token, legacy=config.LEGACY_SECRETS_FILE)
    return token, config.SECRETS_FILE
