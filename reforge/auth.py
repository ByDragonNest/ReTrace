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
import re
import secrets
import threading
import time
from contextlib import contextmanager
from typing import Callable, Dict, Iterator, Optional, Set, Tuple

LOOPBACK = {"127.0.0.1", "::1", "localhost"}

#: How a request was let through the door (`admitted_by`). "" means refused.
PUBLIC_PATH = "public_path"      # not an API path, or a preflight
OPEN = "open"                    # auth_required is off
TOKEN = "token"                  # the analyst's access token (X-Reforge-Token header)
SESSION = "session"              # a live browser session (cookie)
HARNESS = "harness"              # the harness token
LOOPBACK_TRUST = "loopback"      # no valid credential; a loopback client with loopback trusted
HELLO = "hello"                  # GET /api/auth/hello from a loopback client: the server's
                                 # proof of the token, no credential needed (`hello_proof`)

#: The one API path the door opens without a credential (GET only, and only to a loopback
#: client: elsewhere it takes the usual credentials, so a shared deployment publishes no proof
#: oracle): `retrace rotate-token --live` asks it to prove, before the CLI sends the access
#: token, that the peer on the port holds that token. Its answer is `hello_proof`, useless for
#: anything else.
HELLO_PATH = "/api/auth/hello"
#: The hello nonce: lowercase hex, 32 to 64 characters (128 to 256 bits).
HELLO_NONCE_RE = re.compile(r"[0-9a-f]{32,64}")
_HELLO_CONTEXT = b"retrace-hello-v2"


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
    if path == HELLO_PATH and method == "GET" and _is_loopback(client_host):
        return HELLO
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


def _is_loopback(host: str) -> bool:
    """A loopback client address: 127.0.0.0/8, ::1, or either IPv4-mapped. Not a name."""
    import ipaddress

    try:
        addr = ipaddress.ip_address((host or "").split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_loopback


def hello_binding(host: str, port) -> str:
    """The socket address a hello proof is bound to, one spelling on both sides: an IPv4
    address as is, an IPv4-mapped IPv6 address as the IPv4 address, an IPv6 address compressed
    in brackets (zone dropped), a name lowercased; then `:port`. The server uses the accepted
    connection's local address (uvicorn's `scope["server"]`, the socket's `getsockname()`), the
    CLI the address it connected to."""
    import ipaddress

    raw = str(host or "").strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    try:
        addr = ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        name = raw.lower()
        if not name or len(name) > 255 or not re.fullmatch(r"[a-z0-9.\-]+", name):
            raise ValueError("a hello binding needs an address or a host name") from None
        text = name
    else:
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        text = f"[{addr.compressed}]" if addr.version == 6 else str(addr)
    port = int(port)
    if not 0 < port < 65536:
        raise ValueError("a hello binding needs a TCP port")
    return f"{text}:{port}"


def hello_proof(key: str, nonce: str, binding: str) -> str:
    """HMAC-SHA256(access token, "retrace-hello-v2|" + nonce + "|" + binding), hex, where
    `binding` is `hello_binding(host, port)` of the server's own socket. What a running ReTrace
    answers on `GET /api/auth/hello?n=<nonce>` so `retrace rotate-token --live` can tell it from a
    process holding the port before sending the token.

    The binding defeats a relay: a process on the CLI's target port that forwards the
    connection to the real ReTrace on another address or port obtains a proof bound to THAT
    address, which the CLI (computing with its own target) rejects, so the token is never sent
    through it (batch 14 review R1).

    Only a loopback client may ask without a credential (`admitted_by`), so it is an oracle for
    this one context only: domain-separated from the sign-in codes (`retrace-login-v2|...`), the
    only other MAC keyed with the token; the nonce is hex only and the binding is `host:port`."""
    if not key or not HELLO_NONCE_RE.fullmatch(nonce or ""):
        raise ValueError("a hello proof needs an access token and a hex nonce")
    if not binding or "|" in binding or len(binding) > 300:
        raise ValueError("a hello proof needs a socket binding")
    msg = (_HELLO_CONTEXT + b"|" + nonce.encode("ascii") + b"|"
           + binding.encode("ascii", "strict"))
    return hmac.new(key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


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

#: Serialises every write of the secrets store in this process: a rotation (write the file, swap
#: the token in memory, revoke sessions) and `config.save_secrets` never interleave. Across
#: processes (`retrace rotate-token` next to a running server) the state directory is also
#: `flock`ed for the duration (`secrets_lock`).
_SECRETS_LOCK = threading.Lock()
#: Bumped on every swap of the access token in memory (`swap_token`). `_auth_guard` records it
#: on a request admitted by the token; a credential-minting handler refuses a request whose
#: recorded generation is no longer current, and an open event stream admitted by the token
#: ends when it changes.
_generation = 0
#: Every access token this process replaced, for the rest of its life: redaction keeps masking
#: them (`redact._known_secrets`), since text written before the rotation can still hold one.
REPLACED_TOKENS: Set[str] = set()


class RotationRefused(RuntimeError):
    """The access token cannot be rotated here (it comes from the environment, the secrets file
    is a link or unreadable, the legacy file cannot be cleaned). Nothing was written."""


class SecretsUnreadable(RuntimeError):
    """A secrets file exists but cannot be used (not a regular file, unreadable, not a JSON
    object). Never silently replaced by an older copy or by an empty store."""


class StaleCredential(RuntimeError):
    """The token a request was admitted with is no longer the token in force."""


def generation() -> int:
    """How many times this process swapped the access token (`swap_token`)."""
    return _generation


def new_access_token() -> str:
    """A fresh access token, the same shape the first start mints (`config.AUTH_TOKEN`)."""
    return secrets.token_urlsafe(24)


def masked(token: str) -> str:
    """A token as the startup log shows it: its last four characters, never the value."""
    return f"…{token[-4:]}" if token and len(token) >= 16 else "(set)"


#: The lock file next to the secrets store. A dedicated 0600 file owned by this account, never
#: the directory: anyone who can open a directory read-only can `flock` it (batch 13 re-check).
LOCK_FILENAME = ".reforge_secrets.json.lock"
#: How long a writer waits for the secrets lock before giving up (`SecretsBusy`).
SECRETS_LOCK_TIMEOUT_S = 5.0
_LOCK_POLL_S = 0.05


class SecretsBusy(RuntimeError):
    """The secrets store is locked by another writer for longer than `SECRETS_LOCK_TIMEOUT_S`,
    or its lock file is unsafe. Nothing was written."""


def _open_lock_file(directory) -> int:
    """Open (creating it 0600) the lock file in `directory`. Refuses a link, a non-regular file,
    and a file another account owns: whoever controls the lock file could hold the lock. Run as
    root, the directory owner's lock file is accepted and a new one is given to that owner."""
    import os
    import stat

    path = os.path.join(os.fspath(directory), LOCK_FILENAME)
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError as exc:
        raise SecretsBusy(f"the secrets lock file {path} cannot be opened "
                          f"({exc.strerror or type(exc).__name__}; a symbolic link is refused)"
                          ) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecretsBusy(f"the secrets lock file {path} is not a regular file")
        if hasattr(os, "geteuid"):
            me = os.geteuid()
            mine = {me}
            if me == 0:
                # Under sudo in the analyst's state directory the lock file is the directory
                # owner's (like the store, `atomic_write_json`): a root-owned 0600 lock file
                # would lock the analyst's own ReTrace out of every later write.
                d_st = os.stat(directory)
                mine.add(d_st.st_uid)
                if st.st_uid == 0 and d_st.st_uid != 0 and hasattr(os, "fchown"):
                    os.fchown(fd, d_st.st_uid, d_st.st_gid)
            if st.st_uid not in mine:
                raise SecretsBusy(f"the secrets lock file {path} belongs to another account; "
                                  "remove it")
        if hasattr(os, "fchmod") and stat.S_IMODE(st.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
    except BaseException:
        os.close(fd)
        raise
    return fd


@contextmanager
def secrets_lock(directory, *, timeout: Optional[float] = None) -> Iterator[None]:
    """Hold the in-process secrets lock and, where `fcntl` exists, an exclusive `flock` on the
    store's lock file (`LOCK_FILENAME`, 0600, ours), so another ReTrace process writing the same
    store waits instead of interleaving. Never blocks without bound: both are tried for at most
    `timeout` (default `SECRETS_LOCK_TIMEOUT_S`), then `SecretsBusy` is raised and nothing is
    written."""
    import os

    limit = SECRETS_LOCK_TIMEOUT_S if timeout is None else timeout
    deadline = time.monotonic() + limit
    if not _SECRETS_LOCK.acquire(timeout=max(0.0, limit)):
        raise SecretsBusy(f"the secrets store is busy (another write in this process took "
                          f"over {limit:g} s); nothing was written")
    fd = None
    try:
        try:
            import fcntl
        except ImportError:
            fcntl = None
        if fcntl is not None:
            os.makedirs(directory, exist_ok=True)
            fd = _open_lock_file(directory)
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise SecretsBusy(
                            f"the secrets store is locked by another process "
                            f"({os.path.join(os.fspath(directory), LOCK_FILENAME)}) for over "
                            f"{limit:g} s; nothing was written. Try again.") from None
                    time.sleep(_LOCK_POLL_S)
        yield
    finally:
        if fd is not None:
            os.close(fd)                        # closing releases the flock
        _SECRETS_LOCK.release()


def read_secrets_file(path, *, nofollow: bool = True) -> Optional[Dict[str, object]]:
    """The secrets file at `path` as a dict; None when there is none (missing, or empty).

    Opened with `O_NOFOLLOW` (when `nofollow`) and checked with `fstat` on the open descriptor,
    so what is read is the regular file that was checked. Raises `SecretsUnreadable` for
    anything else at the path: a link (with `nofollow`), a directory, an unreadable file, or
    content that is not a JSON object. An empty file is "no store yet", not an error."""
    import json
    import os
    import stat

    flags = os.O_RDONLY | (getattr(os, "O_NOFOLLOW", 0) if nofollow else 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise SecretsUnreadable(f"{path} cannot be opened ({exc.strerror or type(exc).__name__}"
                                "; a symbolic link is not followed)") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SecretsUnreadable(f"{path} is not a regular file")
        with os.fdopen(fd, "rb") as fh:
            fd = None
            raw = fh.read()
    finally:
        if fd is not None:
            os.close(fd)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise SecretsUnreadable(f"{path} is not UTF-8 text") from None
    if not text.strip():
        return None
    try:
        loaded = json.loads(text)
    except ValueError as exc:
        raise SecretsUnreadable(f"{path} is not valid JSON (line {getattr(exc, 'lineno', '?')})"
                                ) from None
    if not isinstance(loaded, dict):
        raise SecretsUnreadable(f"{path} does not hold a JSON object")
    return loaded


def atomic_write_json(path, data: Dict[str, object]) -> None:
    """Replace the file at `path` with `data` as JSON, atomically, mode 0600.

    A temporary file is created next to it (`O_EXCL`, `O_NOFOLLOW`, 0600, then `fchmod` 0600 on
    the descriptor, whatever the umask), written, fsynced and renamed over the file, and the
    directory is fsynced: a crash leaves the old file or the new one, never a truncated one.
    Refuses (`SecretsUnreadable`) a link or a non-regular file at `path`.

    Run as root (sudo) in a state directory someone else owns, the new file keeps the owner of
    the file it replaces (or of the directory, when there was none): a root-owned 0600 store
    would lock the analyst's own ReTrace out of its token and provider keys."""
    import json
    import os
    import stat
    from pathlib import Path

    path = Path(path)
    if os.path.lexists(path):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise SecretsUnreadable(f"{path} is not a regular file; nothing was written")
        owner = (st.st_uid, st.st_gid)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        dst = os.stat(path.parent)
        owner = (dst.st_uid, dst.st_gid)
    as_root = hasattr(os, "geteuid") and os.geteuid() == 0
    text = json.dumps(data, indent=2)
    tmp = path.with_name(f"{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        if as_root and owner != (0, 0) and hasattr(os, "fchown"):
            os.fchown(fd, owner[0], owner[1])
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = None
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if fd is not None:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    if hasattr(os, "O_DIRECTORY"):
        try:
            dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass


def write_access_token(path, token: str, *, legacy=None) -> None:
    """Store `token` under `TOKEN_KEY` in the secrets file at `path` (`atomic_write_json`),
    keeping the other secrets in it. When there is no store at `path` yet (missing or empty),
    the other secrets are carried over from `legacy` (an install that still keeps them next to
    the source). Refuses (`RotationRefused`) a store it cannot read: rewriting it would lose
    the secrets it could not read. The caller holds `secrets_lock`."""
    try:
        current = read_secrets_file(path)
        if current is None and legacy is not None:
            current = read_secrets_file(legacy)
    except SecretsUnreadable as exc:
        raise RotationRefused(f"{exc}; nothing was written, so no other secret is lost") from None
    current = dict(current or {})
    current[TOKEN_KEY] = token
    try:
        atomic_write_json(path, current)
    except SecretsUnreadable as exc:
        raise RotationRefused(str(exc)) from None


def _legacy_with_token(legacy) -> Optional[Dict[str, object]]:
    """The legacy store's content when it still holds an access token, else None."""
    if legacy is None:
        return None
    try:
        content = read_secrets_file(legacy)
    except SecretsUnreadable as exc:
        raise RotationRefused(f"{exc}; it may hold the previous token, so nothing was "
                              "written. Fix or remove it, then rotate again.") from None
    return content if content and TOKEN_KEY in content else None


def _rotate_file_locked(env, report: Optional[Dict[str, object]]) -> Tuple[str, object]:
    import os

    from . import config

    if env.get(TOKEN_ENV):
        raise RotationRefused(f"the access token comes from the {TOKEN_ENV} environment "
                              "variable; change it there")
    legacy = config.LEGACY_SECRETS_FILE
    path = config.SECRETS_FILE
    stale = _legacy_with_token(legacy) if legacy != path else None
    if stale is not None and not os.access(os.path.dirname(os.path.abspath(legacy)) or ".",
                                           os.W_OK | os.X_OK):
        raise RotationRefused(f"{legacy} (an older location) still holds the access token and "
                              "its directory cannot be written, so the old token could not be "
                              "removed from it; nothing was written. Remove its 'auth_token' "
                              "key yourself, then rotate again.")
    token = new_access_token()
    write_access_token(path, token, legacy=legacy)
    if stale is not None:
        stale.pop(TOKEN_KEY, None)
        try:
            atomic_write_json(legacy, stale)
        except (OSError, SecretsUnreadable) as exc:
            raise RotationRefused(
                f"the new token was written to {path}, but the previous one could not be "
                f"removed from {legacy} ({type(exc).__name__}); remove its 'auth_token' key "
                "yourself") from None
        if report is not None:
            report["legacy_stripped"] = str(legacy)
    return token, path


def rotate_access_token(*, environ=None, report: Optional[Dict[str, object]] = None):
    """Replace the access token in the secrets store. Returns (new token, path written).

    The caller never prints the token: it names the path (`config.SECRETS_FILE`, key
    `TOKEN_KEY`). A legacy store next to the source that still holds a token has that key
    removed (its other keys kept, `report["legacy_stripped"]`); when it cannot be, nothing is
    written. Sign-in codes minted under the old token stop verifying wherever the new one is in
    force (they are HMACs keyed with it). Refused while `REFORGE_TOKEN` is set: the environment
    wins over the file, so a new value there would change nothing. Does not touch the token in
    this process's memory (`rotate_live` does)."""
    import os

    from . import config

    env = os.environ if environ is None else environ
    with secrets_lock(config.SECRETS_FILE.parent):
        return _rotate_file_locked(env, report)


def swap_token(new: str) -> None:
    """Put `new` in force in this process. The token is assigned before the generation moves:
    a reader that sees the new generation also sees the new token. The old token joins
    `REPLACED_TOKENS`. The caller holds `secrets_lock` (`rotate_live`)."""
    global _generation
    from . import config

    old = getattr(config, "AUTH_TOKEN", "") or ""
    if old:
        REPLACED_TOKENS.add(old)
    config.AUTH_TOKEN = new
    _generation += 1


def rotate_live(presented: str, recorded_generation: Optional[int], *, environ=None,
                on_swap: Optional[Callable[[], object]] = None,
                report: Optional[Dict[str, object]] = None):
    """Rotate in a running server, as one step under `secrets_lock`: check that the caller's
    token is still the one in force (`StaleCredential` otherwise, nothing written), write the
    store, swap the token in memory, then `on_swap()` (revoke sessions, forget used codes).
    Returns (path written, what `on_swap` returned). A failed write swaps nothing."""
    import os

    from . import config

    env = os.environ if environ is None else environ
    with secrets_lock(config.SECRETS_FILE.parent):
        if (recorded_generation is None or recorded_generation != _generation
                or not _same(presented, getattr(config, "AUTH_TOKEN", "") or "")):
            raise StaleCredential("the access token this request carried was replaced")
        token, path = _rotate_file_locked(env, report)
        swap_token(token)
        del token
        result = on_swap() if on_swap is not None else None
    return path, result
