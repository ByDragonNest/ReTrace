"""Browser sessions: what a sign-in link or `?token=` exchanges for (owner decision Q1, M1).

The session cookie used to hold the access token itself. Whoever redeemed a sign-in link (a
process that read the console) then held the analyst's permanent credential, valid across
restarts; and browsers send a `127.0.0.1` cookie to every port on that host (RFC 6265 §8.5), so
any local listener the signed-in browser visited received it too.

Now a sign-in creates a session on the server:

* the cookie carries a random session id, never the access token. The session expires on the
  server (`SESSION_TTL_S`), is forgotten at restart, and `POST /api/session/logout` revokes it;
* the acts loopback trust may not perform (`identity.SESSION_ONLY`: changing settings,
  granting approvals, reviewing findings, deleting projects, the raw export) also need the
  session's **check value**, sent by the SPA in the
  `X-Retrace-Session` header. The browser learns it once, from the sign-in redirect's URL
  fragment (never sent to a server, removed from the address bar at once), and keeps it in
  `sessionStorage`, which is per origin and therefore per port. A cookie replayed from another
  port, or by a process that captured it, carries no check value and gets the session's
  everyday rights only, the same as loopback trust.

The access token in the `X-Reforge-Token` header keeps full rights: it is what automation holds.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

#: The cookie's name is kept from before; its value is now a session id. A cookie still holding
#: the access token (set before the upgrade) matches no session and is cleared on the next page
#: load.
COOKIE = "reforge_token"
#: The header the SPA sends the session's check value in.
CHECK_HEADER = "X-Retrace-Session"
#: The URL fragment the sign-in redirect carries the check value in.
FRAGMENT_KEY = "retrace-session"
SESSION_TTL_S = 12 * 3600
#: Oldest sessions are dropped past this many: a sign-in loop cannot grow memory without bound.
#: Only a valid sign-in creates one (a single-use link, or `?token=`), never a request that
#: merely carries the token, so nobody without a credential can push the analyst's out.
MAX_SESSIONS = 64


@dataclass
class BrowserSession:
    check: str
    created: float
    expires: float


_lock = threading.Lock()
_sessions: Dict[str, BrowserSession] = {}


def _key(sid: str) -> str:
    """Sessions are stored by a digest of their id, so the table holds no usable credential."""
    return hashlib.sha256(sid.encode("utf-8", "surrogatepass")).hexdigest()


def create(*, now: Optional[float] = None) -> Tuple[str, str]:
    """A new session: (session id for the cookie, check value for the SPA)."""
    now = time.time() if now is None else now
    sid = secrets.token_urlsafe(32)
    check = secrets.token_urlsafe(24)
    with _lock:
        _purge(now)
        while len(_sessions) >= MAX_SESSIONS:
            oldest = min(_sessions, key=lambda k: _sessions[k].created)
            _sessions.pop(oldest, None)
        _sessions[_key(sid)] = BrowserSession(check, now, now + SESSION_TTL_S)
    return sid, check


def lookup(sid: str, *, now: Optional[float] = None) -> Optional[BrowserSession]:
    """The live session `sid` names, or None (unknown, expired, revoked, or not an id at all)."""
    if not sid or len(sid) > 128:
        return None
    now = time.time() if now is None else now
    with _lock:
        found = _sessions.get(_key(sid))
        if found is None:
            return None
        if found.expires <= now:
            _sessions.pop(_key(sid), None)
            return None
        return found


def check_ok(session: Optional[BrowserSession], provided: str) -> bool:
    if session is None or not provided:
        return False
    return hmac.compare_digest(session.check.encode(), provided.encode("utf-8", "surrogatepass"))


def revoke(sid: str) -> bool:
    if not sid:
        return False
    with _lock:
        return _sessions.pop(_key(sid), None) is not None


def clear() -> int:
    """Forget every session (a restart, or an access-token rotation). Returns how many were
    live or not yet purged."""
    with _lock:
        n = len(_sessions)
        _sessions.clear()
        return n


def _purge(now: float) -> None:
    for key in [k for k, s in _sessions.items() if s.expires <= now]:
        _sessions.pop(key, None)
