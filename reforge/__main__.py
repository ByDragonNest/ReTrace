"""Entry point and the small command line that automation needs.

    retrace                       start the API and the SPA (same as `retrace serve`)
    retrace serve [--host H] [--port P]
    retrace config show           the effective settings as JSON (keys: set or not, never a value)
    retrace config set KEY VALUE  validate and persist one setting to CONFIG_DIR/settings.json
    retrace check                 import the app, report the profile and the state directory
    retrace login [--open]        print (and open) a one-time browser sign-in link
    retrace harness-token [path|rotate]   where the external harness's token is, or replace it
    retrace rotate-token          replace the access token (never printed; restart to apply)
    retrace rotate-token --live [--host H] [--port P] [--fallback-to-file]
                                  ask the running ReTrace (loopback only) to rotate it now

`config set` goes through the same `Settings` model as the file and the environment, so a value
the server would refuse is refused here too, and `team` hardening applies to it exactly as it
would at start-up. It never writes the source tree, and it never accepts a secret: those go in
the secrets store (see docs/installation.md).
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import secret_store as _secret_store  # standard library only at import: no settings

#: The provider keys: secrets, never settings (`secret_store.NAMES`, the closed list).
_SECRET_FIELDS = frozenset(_secret_store.NAMES)


def _parse_value(raw: str) -> Any:
    """`true`/`false`, integers, floats and JSON lists/objects are typed; anything else is text."""
    low = raw.strip().lower()
    if low in ("true", "false"):
        return low == "true"
    try:
        return json.loads(raw)
    except ValueError:
        return raw


def cmd_serve(args: argparse.Namespace) -> int:
    import os

    import uvicorn

    from . import config

    host, port = args.host or config.HOST, args.port or config.PORT
    # The sign-in link printed at start must name the address actually served.
    os.environ["RETRACE_SERVE_HOST"], os.environ["RETRACE_SERVE_PORT"] = str(host), str(port)
    uvicorn.run("reforge.server:app", host=host, port=port, reload=config.RELOAD)
    return 0


def cmd_config_show(args: argparse.Namespace) -> int:
    from . import config
    from . import settings as settings_mod
    from .model_gateway import display_url

    payload = config.SETTINGS.model_dump(mode="json")
    # URLs without a user:password@ part, and any value shaped like a credential withheld (the
    # rule of the Settings schema): this output gets pasted into tickets.
    for key in ("local_base_url", "neo4j_uri", "oidc_jwks_url"):
        payload[key] = display_url(payload.get(key, ""))
    withheld = sorted(settings_mod.secret_shaped_keys(payload))
    for key in withheld:
        payload[key] = None
    if withheld:
        payload["_withheld"] = withheld
    # Provider keys are not settings: whether each is set, and where from, never a value.
    payload["_secrets"] = config.secrets_status()
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


def cmd_config_set(args: argparse.Namespace) -> int:
    from . import config
    from . import settings as settings_mod

    key = args.key.strip().lower()
    if key in _SECRET_FIELDS:
        print(f"refusing to store the secret '{key}' in settings.json; use the secrets store "
              "(Settings > Models & keys, or the environment variable)", file=sys.stderr)
        return 2
    if key not in settings_mod.Settings.model_fields:
        print(f"unknown setting '{key}'. `retrace config show` lists the valid ones.", file=sys.stderr)
        return 2
    requested = _parse_value(args.value)
    # Validated on its own and written on its own. This used to start from the EFFECTIVE settings
    # (team-forced values, environment values, defaults) and save all of them: `config set
    # deployment_profile workstation` on a team install then persisted hybrid, no loopback trust
    # and no unisolated execution as if the operator had chosen them (W25-3).
    try:
        value = settings_mod.Settings(**{key: requested}).model_dump(mode="json")[key]
    except Exception as exc:  # pydantic ValidationError, kept generic so the message is the model's
        print(f"rejected: {settings_mod.describe_errors(exc)}", file=sys.stderr)
        return 2
    # Then against the settings in force: some rules depend on another key (an explicit
    # oidc_jwks_url must be https off the workstation profile, whichever of the two is set
    # now). Refused here with the model's message, instead of being saved and then dropped at
    # the next load.
    try:
        in_force, _notes, _dropped = settings_mod.load_report(config.CONFIG_DIR)
    except (Exception, SystemExit):  # an unreadable file: `save` below says so
        in_force = None
    if in_force is not None:
        quiet = settings_mod._QUIET.set(True)
        try:
            settings_mod.Settings(**{**in_force.model_dump(), key: value})
        except Exception as exc:  # pydantic ValidationError
            print(f"rejected: {settings_mod.describe_errors(exc)}", file=sys.stderr)
            return 2
        finally:
            settings_mod._QUIET.reset(quiet)
    try:
        path = settings_mod.Settings().save(config.CONFIG_DIR, changes={key: value})
    except ValueError as exc:
        print(f"not saved: {exc}", file=sys.stderr)
        return 2
    effective_settings, _notes, _dropped = settings_mod.load_report(config.CONFIG_DIR)
    effective = getattr(effective_settings, key)
    note = ""
    if effective != value:
        note = (f"  (forced to {effective!r} by the {effective_settings.deployment_profile} "
                "profile or the environment)")
    print(f"{key} = {effective!r}{note}\nsaved to {path}")
    return 0


def cmd_login(args: argparse.Namespace) -> int:
    """Print a fresh one-time sign-in link (and open it with --open).

    The link carries a single-use code keyed with the access token, never the token itself; it
    works once, for `auth.LOGIN_TTL_S`, against a ReTrace that reads the same access token (the
    same state directory, or the same REFORGE_TOKEN), started before the link was minted (a
    restart refuses older links). Minted here from the access token the server code path reads,
    which is never printed: the CLI cannot reach the running server's memory, and needs no
    network call to it. Signing a browser in is what lets it change settings and grant
    approvals on a workstation where loopback is trusted (owner decision Q1). `?token=` links no
    longer sign anything in (owner decision 2026-12-14).
    """
    from . import auth, config

    if not config.AUTH_REQUIRED:
        print("authentication is off (auth_required=false): there is nothing to sign in to",
              file=sys.stderr)
        return 2
    try:
        code = auth.mint_login_code(config.AUTH_TOKEN)
    except ValueError as exc:
        print(f"cannot mint a sign-in link: {exc}", file=sys.stderr)
        return 2
    url = auth.sign_in_url(code, args.host or config.HOST, args.port or config.PORT)
    print(f"One-time sign-in link (valid {auth.LOGIN_TTL_S // 60} minutes, works once):\n  {url}")
    if args.open:
        import webbrowser

        webbrowser.open(url)
    return 0


def cmd_harness_token(args: argparse.Namespace) -> int:
    """Where the harness token lives, or replace it. Never prints the token itself."""
    from . import harness

    if args.action == "rotate":
        try:
            path = harness.rotate()
        except (OSError, RuntimeError) as exc:
            print(f"not rotated: {exc}", file=sys.stderr)
            return 2
        print(f"new harness token written to {path} (mode 0600). A running ReTrace uses it from "
              "the next request; restart retrace_mcp (your harness's MCP server) so it reads it.")
        return 0
    print(harness.location())
    if not harness.current():
        print("no usable harness token there yet: start ReTrace on the workstation profile, or "
              "run `retrace harness-token rotate`", file=sys.stderr)
        return 1
    return 0


def cmd_rotate_token(args: argparse.Namespace) -> int:
    """Replace the permanent access token. Never prints it: names the file that holds it.

    Writes the secrets store atomically (0600, other secrets kept) and records the rotation in
    the audit trail, without the value. A legacy store next to the source that still holds the
    token has that key removed (its other keys kept); when it cannot be, nothing is written. A
    ReTrace already running keeps the old token in memory until it restarts (or rotates live
    through `POST /api/auth/rotate-token`); its browser sessions are in memory too, so the
    restart signs every browser out. Sign-in links made with the old token stop working
    wherever the new one is in force. The harness token is a separate credential and is not
    changed (`retrace harness-token rotate` replaces it).

    `--live` rotates the running ReTrace instead (`_rotate_token_live`: loopback only, the server
    writes the file and signs every browser out); `--fallback-to-file` rotates the file as above
    when no server answers.
    """
    if getattr(args, "live", False):
        return _rotate_token_live(args)
    if getattr(args, "fallback_to_file", False) or getattr(args, "host", None) \
            or getattr(args, "port", None):
        print("--fallback-to-file, --host and --port only apply with --live", file=sys.stderr)
        return 2
    return _rotate_token_file()


def _rotate_token_file(*, fallback: bool = False) -> int:
    from . import audit, auth, config
    from .identity import LOCAL_OPERATOR

    try:
        token, path = auth.rotate_access_token()
    except (OSError, auth.RotationRefused, auth.SecretsBusy) as exc:
        print(f"not rotated: {exc}", file=sys.stderr)
        return 2
    audit.record("auth.token_rotated", principal=LOCAL_OPERATOR, outcome="ok", via="cli",
                 location=str(path), takes_effect="at the next restart")
    tail = auth.masked(token)
    del token
    if fallback:
        print("No running ReTrace answered, so the token was rotated in the file only "
              "(--fallback-to-file).")
    print(f"New access token ({tail}) written to {path} (key '{auth.TOKEN_KEY}', mode 0600).\n"
          f"It is never printed: read it from that file, which only your user can read.\n"
          "A running ReTrace still accepts the old token until it is restarted; restart it now "
          "(or, next time, use `retrace rotate-token --live` while it runs). "
          "The restart signs every browser out; run `retrace login` afterwards for a new "
          "sign-in link. Sign-in links made before the rotation no longer work.\n"
          f"A ReTrace started with {auth.TOKEN_ENV} in its own environment keeps using that "
          "token, whatever the file says: change the variable there.\n"
          "Update scripts that send the X-Reforge-Token header. The harness token "
          "(`retrace harness-token`) is separate and unchanged.")
    if not config.AUTH_REQUIRED:
        print("note: authentication is off (auth_required=false); the token takes effect when "
              "it is turned on.", file=sys.stderr)
    return 0

#: Exit statuses of `rotate-token --live`: 0 rotated; 2 not rotated (refused, or the peer did not
#: prove it holds the token, which was then never sent); EXIT_UNREACHABLE when the connection
#: could not even be opened (the only case `--fallback-to-file` covers); EXIT_UNKNOWN when the
#: rotation request was sent and its answer was lost (the server may have rotated).
EXIT_UNREACHABLE = 3
EXIT_UNKNOWN = 4
#: Seconds the whole exchange may take (connect, hello, rotation, every byte of both answers):
#: a peer that drips bytes cannot hold the command past it.
LIVE_TIMEOUT_S = 15.0
#: Seconds to wait for the connection itself.
LIVE_CONNECT_TIMEOUT_S = 5.0
#: Largest answer read from the peer.
LIVE_MAX_BODY = 64 * 1024

_ANSI_RE = None


def _printable(text: str, limit: int = 500) -> str:
    """Server text made safe for a terminal: ANSI escape sequences, control characters and
    format characters (bidi overrides, zero-width) removed, length bounded."""
    import re
    import unicodedata

    global _ANSI_RE
    if _ANSI_RE is None:
        _ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|.)?")
    text = _ANSI_RE.sub("", str(text))
    text = "".join(ch for ch in text if unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Co"))
    return text[:limit]


def _loopback_target(host: str) -> str:
    """The loopback address `rotate-token --live` connects to for the configured `host`, or
    ValueError. Loopback only, so the access token in the request never leaves the machine:
    a loopback IP as given; `localhost` as 127.0.0.1 (never resolved: a hosts file could point
    it elsewhere); a wildcard bind (0.0.0.0, ::) as the loopback address of its family, which
    such a server also listens on. Any other address or name is refused, unresolved."""
    import ipaddress

    raw = (host or "").strip()
    name = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw
    if name.lower() == "localhost":
        return "127.0.0.1"
    try:
        addr = ipaddress.ip_address(name.split("%", 1)[0])
    except ValueError:
        raise ValueError(f"{raw!r} is not a loopback address; --live connects over loopback only "
                         "(127.0.0.1, ::1 or localhost)") from None
    if addr.is_unspecified:
        return "::1" if addr.version == 6 else "127.0.0.1"
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if not addr.is_loopback:
        raise ValueError(f"{raw!r} is not a loopback address; --live connects over loopback only "
                         "(127.0.0.1, ::1 or localhost). Rotate on the ReTrace machine itself.")
    return str(addr)


def _live_token() -> str:
    """The access token this machine's configuration holds (the one a running ReTrace on the same
    state directory accepts). Read through the config facade; never printed."""
    from . import config

    return config.AUTH_TOKEN or ""


class _Deadline:
    """One deadline over the whole exchange. Each socket operation gets the time left as its
    timeout, and a timer shuts the socket down at the deadline, so a peer that sends a byte just
    before each per-operation timeout still cannot stall `getresponse` or `read`."""

    def __init__(self, seconds: float):
        import time

        self._time = time
        self.end = time.monotonic() + seconds
        self._timer = None
        self.expired = False

    def left(self) -> float:
        return max(0.05, self.end - self._time.monotonic())

    def arm(self, sock) -> None:
        import socket
        import threading

        def fire():
            self.expired = True
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        self._timer = threading.Timer(self.left(), fire)
        self._timer.daemon = True
        self._timer.start()

    def cancel(self) -> None:
        if self._timer is not None:
            self._timer.cancel()


def _exchange(conn, sock, deadline, method: str, path: str, headers: dict):
    """One request and its whole answer on the connection's existing socket: (status, body,
    will_close). Raises on any error, including the deadline."""
    sock.settimeout(deadline.left())
    conn.request(method, path, body=b"" if method == "POST" else None, headers=headers)
    sock.settimeout(deadline.left())
    resp = conn.getresponse()
    chunks, size = [], 0
    while True:
        try:
            sock.settimeout(deadline.left())
        except OSError:
            pass                  # http.client closed it after a `Connection: close` answer
        chunk = resp.read(8192)
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
        if size > LIVE_MAX_BODY:
            raise ValueError("answer too large")
    if deadline.expired:
        raise TimeoutError("deadline")
    return resp.status, b"".join(chunks), bool(resp.will_close)


def _json_body(raw: bytes) -> dict:
    try:
        body = json.loads(raw.decode("utf-8", "replace") or "{}")
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def _rotate_token_live(args: argparse.Namespace) -> int:
    """Ask the running ReTrace to rotate its access token (`POST /api/auth/rotate-token`).

    The server writes the secrets store, swaps the token in memory, revokes every browser
    session and records the rotation in the audit trail; the CLI only asks, over loopback, using
    stdlib `http.client` (no proxy is ever consulted). Three steps on ONE TCP connection, so one
    peer:

    1. connect. Failing here (refused, connect timeout) is the only "nobody answered": exit
       EXIT_UNREACHABLE, or with `--fallback-to-file` the file-only rotation;
    2. hello: `GET /api/auth/hello?n=<random 128-bit hex>`; the peer must answer
       `auth.hello_proof(token, n, <target>:<port>)`, bound to the address the CLI connected
       to (the server binds it to its socket's local address), checked in constant time. A peer
       that cannot (a process squatting the port while ReTrace is stopped, one relaying it to a
       ReTrace on another address or port, an older ReTrace, another state directory) never
       receives the token: exit 2, nothing rotated, no fallback;
    3. rotate, with the token in `X-Reforge-Token`, on the same socket (a peer that closed it
       after the hello is refused: no reconnection carries the token). Once this request is
       sent, a lost answer (timeout, reset, a truncated body) means the server may have rotated:
       exit EXIT_UNKNOWN, never the fallback, and the operator is told to check first.

    One deadline (LIVE_TIMEOUT_S) bounds the whole exchange. Neither token is printed: the
    answer names the file, never the value; server text shown is scrubbed of the token and of
    control and escape characters.
    """
    import http.client
    import secrets as _secrets

    from . import auth, config

    host = args.host or config.HOST
    port = int(args.port or config.PORT)
    try:
        target = _loopback_target(str(host))
    except ValueError as exc:
        print(f"not rotated: {exc}", file=sys.stderr)
        return 2
    if not 0 < port < 65536:
        print(f"not rotated: {port} is not a TCP port", file=sys.stderr)
        return 2
    token = _live_token()
    if not token:
        print("not rotated: no access token is configured here, so the running ReTrace cannot be "
              "asked (authentication off, or no secrets store); use `retrace rotate-token`",
              file=sys.stderr)
        return 2
    where = f"[{target}]:{port}" if ":" in target else f"{target}:{port}"

    def scrub(text) -> str:
        return _printable(str(text).replace(token, "***"))

    deadline = _Deadline(LIVE_TIMEOUT_S)
    conn = http.client.HTTPConnection(target, port,
                                      timeout=min(LIVE_CONNECT_TIMEOUT_S, LIVE_TIMEOUT_S))
    # Step 1: connect. Only a failure here means nothing answered.
    try:
        conn.connect()
    except OSError as exc:
        conn.close()
        reason = type(exc).__name__
        if getattr(args, "fallback_to_file", False):
            print(f"No ReTrace answered at {where} ({reason}): the connection could not be "
                  "opened.", file=sys.stderr)
            return _rotate_token_file(fallback=True)
        print(f"not rotated: no ReTrace answered at {where} ({reason}). Start it, check "
              "`host`/`port` (or pass --host/--port), or rotate the file only with "
              "`retrace rotate-token` (or add --fallback-to-file) and restart ReTrace.",
              file=sys.stderr)
        return EXIT_UNREACHABLE
    sock = conn.sock
    conn.auto_open = 0            # never reconnect silently: a new socket may be another peer
    deadline.arm(sock)
    try:
        # Step 2: the peer proves it holds the token. The token is not sent.
        nonce = _secrets.token_hex(16)
        try:
            status, raw, will_close = _exchange(
                conn, sock, deadline, "GET", f"{auth.HELLO_PATH}?n={nonce}",
                {"Accept": "application/json"})
        except (OSError, ValueError, http.client.HTTPException) as exc:
            print(f"not rotated: the peer at {where} accepted the connection but did not answer "
                  f"the identity check ({type(exc).__name__}). The access token was NOT sent. "
                  "Check what listens on that port.", file=sys.stderr)
            return 2
        proof = _json_body(raw).get("proof") if status == 200 else None
        expected = auth.hello_proof(token, nonce, auth.hello_binding(target, port))
        if not (isinstance(proof, str) and hmac_equal(proof, expected)):
            hint = (" (no such route: a ReTrace older than this command?)" if status == 404
                    else " (authentication is off there)" if status == 409 else "")
            print(f"not rotated: the peer at {where} did not prove that it holds the access token "
                  f"configured here (answer {status}{hint}). The access token was NOT sent. It "
                  "may be another program, or another user's, holding the port (perhaps "
                  "relaying it to a ReTrace elsewhere), or a ReTrace on another state "
                  "directory or with REFORGE_TOKEN in its environment.",
                  file=sys.stderr)
            return 2
        if will_close or conn.sock is not sock or deadline.expired:
            print(f"not rotated: the ReTrace at {where} closed the connection after proving "
                  "itself; the token is only sent on that same connection, so it was NOT sent. "
                  "Try again.", file=sys.stderr)
            return 2
        # Step 3: the rotation, on the same socket. From here on the outcome may be unknown.
        try:
            status, raw, _ = _exchange(
                conn, sock, deadline, "POST", "/api/auth/rotate-token",
                {"X-Reforge-Token": token, "Content-Length": "0",
                 "Accept": "application/json"})
        except (OSError, ValueError, http.client.HTTPException) as exc:
            print(f"OUTCOME UNKNOWN: the rotation request was sent to the ReTrace at {where} but "
                  f"its answer was lost ({type(exc).__name__}). It may have rotated the token "
                  "and signed every browser out. Do NOT rotate the file now: check first (run "
                  "`retrace rotate-token --live` again, or look for `auth.token_rotated` in the "
                  "audit trail); if the token in the secrets file no longer works, the rotation "
                  "happened and that file holds the new one.", file=sys.stderr)
            return EXIT_UNKNOWN
    finally:
        deadline.cancel()
        try:
            conn.close()
        except Exception:  # noqa: BLE001 - closing must not mask the outcome
            pass
    body = _json_body(raw)
    error = body.get("error") if isinstance(body.get("error"), dict) else {}
    code = scrub(error.get("code") or "")
    message = scrub(error.get("message") or body.get("detail") or "")
    if status == 200 and body.get("rotated") is True:
        stored = scrub(body.get("stored_in") or "the secrets store")
        revoked = body.get("sessions_revoked")
        revoked = revoked if isinstance(revoked, int) and not isinstance(revoked, bool) \
            else "every"
        print(f"Rotated live: the ReTrace running at {where} now accepts only the new access "
              f"token, written to {stored} (key '{scrub(body.get('key') or 'auth_token')}', "
              "mode 0600). It is never printed: read it from that file.\n"
              f"The old token stopped working, {revoked} browser session(s) were signed out, "
              "and sign-in links made before the rotation no longer work; run `retrace login` "
              "for a new one. Update scripts that send the X-Reforge-Token header. The harness "
              "token (`retrace harness-token`) is separate and unchanged.")
        if body.get("warning"):
            print(f"warning: {scrub(body['warning'])}", file=sys.stderr)
        return 0
    if status == 401 or (status == 403 and code == "session_required"):
        # 403 session_required: with loopback trust on, a token the server does not hold is
        # ignored and the request is served as plain loopback, which may not rotate.
        print(f"not rotated: the ReTrace at {where} did not accept the access token configured "
              f"here ({status}{' ' + code if code else ''}). It may run on another state "
              "directory or with REFORGE_TOKEN in its own environment, or the token was already "
              "rotated: check which ReTrace answers there.", file=sys.stderr)
    elif status == 503 and code == "secrets_busy":
        print(f"not rotated: the ReTrace at {where} could not take the secrets store lock "
              f"(503 secrets_busy: another write is in progress). Try again in a moment."
              + (f" Server: {message}" if message else ""), file=sys.stderr)
    elif status == 429:
        print(f"not rotated: the ReTrace at {where} is rate limiting this client (429). Try "
              "again in a minute.", file=sys.stderr)
    else:
        label = f"{status} {code}".strip()
        print(f"not rotated: the ReTrace at {where} answered {label}"
              + (f": {message.rstrip('.')}" if message else "")
              + ". Nothing was changed by this command.", file=sys.stderr)
    return 2


def hmac_equal(a: str, b: str) -> bool:
    import hmac

    return hmac.compare_digest(a.encode("utf-8", "replace"), b.encode("utf-8", "replace"))


def cmd_check(args: argparse.Namespace) -> int:
    import reforge.server as server

    from . import config

    s = config.SETTINGS
    print(f"retrace {getattr(__import__('reforge'), '__version__', '?')}")
    print(f"profile: {s.deployment_profile} | safety: {s.safety_mode} | egress: {s.operating_profile}")
    print(f"state dir: {config.STATE_ROOT}")
    print(f"config dir: {config.CONFIG_DIR}")
    leftovers = config.config_leftovers()
    for path in leftovers:
        print(f"left behind (not read; move what you need, then delete it): {path}")
    print(f"settings file: {config.SETTINGS_FILE} ({'present' if config.SETTINGS_FILE.exists() else 'defaults'})")
    print(f"routes: {len(server.app.routes)}")
    import asyncio as _asyncio

    from . import llm as _llm
    problem = _llm.provider_problem()
    reachable, probe_error = _asyncio.run(_llm.local_reachable())
    if s.llm_provider == "none":
        print("llm: none (offline deterministic analysis only)")
    elif problem:
        print(f"llm: {s.llm_provider} - NOT READY: {problem}")
    elif reachable is False:
        from .model_gateway import display_url
        print(f"llm: {s.llm_provider} - NOT READY: {display_url(s.local_base_url)} is not "
              f"reachable ({probe_error})")
    elif probe_error:
        print(f"llm: {s.llm_provider} - NOT READY: {probe_error}")
    else:
        print(f"llm: {s.llm_provider} ({config.active_model()}) - ready")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="retrace", description="ReTrace - binary vulnerability research workbench")
    sub = p.add_subparsers(dest="command")
    serve = sub.add_parser("serve", help="start the API and the SPA")
    serve.add_argument("--host"); serve.add_argument("--port", type=int)
    serve.set_defaults(func=cmd_serve)
    cfg = sub.add_parser("config", help="show or change settings")
    cfg_sub = cfg.add_subparsers(dest="config_command")
    cfg_sub.add_parser("show", help="effective settings as JSON").set_defaults(func=cmd_config_show)
    st = cfg_sub.add_parser("set", help="validate and persist one setting")
    st.add_argument("key"); st.add_argument("value"); st.set_defaults(func=cmd_config_set)
    sub.add_parser("check", help="import the app and report profile, state dir, routes").set_defaults(func=cmd_check)
    login = sub.add_parser("login", help="print a one-time browser sign-in link")
    login.add_argument("--open", action="store_true", help="also open it in the default browser")
    login.add_argument("--host"); login.add_argument("--port", type=int)
    login.set_defaults(func=cmd_login)
    ht = sub.add_parser("harness-token",
                        help="where the external harness's token is, or rotate it")
    ht.add_argument("action", choices=("path", "rotate"), nargs="?", default="path")
    ht.set_defaults(func=cmd_harness_token)
    rt = sub.add_parser("rotate-token",
                        help="replace the access token (never printed; restart ReTrace to "
                             "apply, or --live to rotate a running ReTrace now)")
    rt.add_argument("--live", action="store_true",
                    help="ask the ReTrace running on this machine to rotate it now "
                         "(POST /api/auth/rotate-token over loopback, with the current token); "
                         "it writes the file and signs every browser out")
    rt.add_argument("--host", help="with --live: the server's address (loopback only; default "
                                   "the configured host)")
    rt.add_argument("--port", type=int, help="with --live: the server's port (default the "
                                             "configured port)")
    rt.add_argument("--fallback-to-file", action="store_true",
                    help="with --live: when no ReTrace answers, rotate the file only, as without "
                         "--live (never when a server answers and refuses)")
    rt.set_defaults(func=cmd_rotate_token)
    return p


def main(argv: list[str] | None = None) -> int:
    """Exposed as the `retrace` console script. No subcommand means `serve`."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        args.host = None; args.port = None
        return cmd_serve(args)
    if args.command == "config" and args.config_command is None:
        parser.parse_args(["config", "--help"])
        return 2
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
