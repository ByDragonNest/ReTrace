"""Centralized, pure authorization decision for the local API.

Kept dependency-free and side-effect-free so it is trivially unit-testable. The HTTP middleware
in server.py extracts the request fields and delegates the decision here.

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
_LOGIN_CONTEXT = b"retrace-login-v1"


def _login_mac(key: str, expires: int, nonce: str) -> str:
    msg = _LOGIN_CONTEXT + b"|" + str(expires).encode() + b"|" + nonce.encode()
    return hmac.new(key.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:32]


def mint_login_code(key: str, *, now: Optional[float] = None, ttl: int = LOGIN_TTL_S) -> str:
    """A one-time sign-in code: `<expiry>.<nonce>.<mac>`, keyed with the access token.

    Not the token, and not derivable into it: the nonce is 128 random bits (`secrets`) and the
    MAC 128 bits of HMAC-SHA256 under the access token, so a code cannot be guessed or forged
    without the token. It exchanges for the session cookie once, within `ttl`, and is worthless
    afterwards. Nothing about it is stored on disk: the server keeps only the nonces already
    used, in memory. The server and `retrace login` mint the same shape from the same key, so the
    CLI can hand the analyst a fresh link without talking to the server.
    """
    if not key:
        raise ValueError("no access token to key the sign-in code with")
    expires = int((now if now is not None else time.time()) + ttl)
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
    """True once for a valid, unexpired, unused code; records it in `used` (nonce -> expiry).

    The MAC is compared in constant time (`hmac.compare_digest`). The nonce is recorded before
    True is returned, so a code is consumed by its first successful check even if whatever the
    caller does next fails. `not_before` (the server's start time) refuses codes minted before
    it: `used` lives in memory only, so without it a code already exchanged would work again
    after a restart, within its lifetime. Expired, used, forged and malformed codes all answer
    False alike; the caller cannot tell them apart and neither can whoever sent the code.
    """
    now = now if now is not None else time.time()
    for nonce, expires in list(used.items()):
        if expires < now:
            used.pop(nonce, None)
    if not key or not code or len(code) > 128:
        return False
    parts = code.split(".")
    if len(parts) != 3:
        return False
    raw_exp, nonce, mac = parts
    if not raw_exp.isascii() or not raw_exp.isdigit() or not nonce or not mac:
        return False
    expires = int(raw_exp)
    if expires < now or expires > now + ttl + 60:       # expired, or minted with a longer ttl
        return False
    if not_before is not None and expires - ttl < int(not_before):
        return False                                    # minted before this server started
    if not hmac.compare_digest(mac.encode("utf-8", "surrogatepass"),
                               _login_mac(key, expires, nonce).encode()):
        return False
    if nonce in used:
        return False
    used[nonce] = expires
    return True
