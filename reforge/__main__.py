"""Entry point and the small command line that automation needs.

    retrace                       start the API and the SPA (same as `retrace serve`)
    retrace serve [--host H] [--port P]
    retrace config show           the effective settings, secrets masked, as JSON
    retrace config set KEY VALUE  validate and persist one setting to STATE_ROOT/settings.json
    retrace check                 import the app, report the profile and the state directory
    retrace login [--open]        print (and open) a one-time browser sign-in link
    retrace harness-token [path|rotate]   where the external harness's token is, or replace it
    retrace rotate-token          replace the access token (never printed; restart to apply)

`config set` goes through the same `Settings` model as the file and the environment, so a value
the server would refuse is refused here too, and `team` hardening applies to it exactly as it
would at start-up. It never writes the source tree, and it never accepts a secret: those go in
the secrets store (see docs/installation.md).
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, List, Optional

_SECRET_FIELDS = {"anthropic_api_key", "local_api_key"}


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
    import uvicorn

    import os

    from . import config

    host, port = args.host or config.HOST, args.port or config.PORT
    # The sign-in link printed at start must name the address actually served.
    os.environ["RETRACE_SERVE_HOST"], os.environ["RETRACE_SERVE_PORT"] = str(host), str(port)
    uvicorn.run("reforge.server:app", host=host, port=port, reload=config.RELOAD)
    return 0


def cmd_config_show(args: argparse.Namespace) -> int:
    from . import config

    from .model_gateway import display_url

    payload = config.SETTINGS.model_dump(mode="json")
    for key in _SECRET_FIELDS:
        if payload.get(key):
            payload[key] = "***"
    payload["local_base_url"] = display_url(payload.get("local_base_url", ""))
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


def cmd_config_set(args: argparse.Namespace) -> int:
    from . import config, settings as settings_mod

    key = args.key.strip().lower()
    if key in _SECRET_FIELDS:
        print(f"refusing to store the secret '{key}' in settings.json; use the secrets store",
              file=sys.stderr)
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
        in_force, _notes, _dropped = settings_mod.load_report(config.STATE_ROOT)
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
        path = settings_mod.Settings().save(config.STATE_ROOT, changes={key: value})
    except ValueError as exc:
        print(f"not saved: {exc}", file=sys.stderr)
        return 2
    effective_settings, _notes, _dropped = settings_mod.load_report(config.STATE_ROOT)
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
    """
    from . import audit, auth, config
    from .identity import LOCAL_OPERATOR

    report: dict = {}
    try:
        token, path = auth.rotate_access_token(report=report)
    except (OSError, auth.RotationRefused, auth.SecretsBusy) as exc:
        print(f"not rotated: {exc}", file=sys.stderr)
        return 2
    audit.record("auth.token_rotated", principal=LOCAL_OPERATOR, outcome="ok", via="cli",
                 location=str(path), takes_effect="at the next restart",
                 legacy_cleaned=bool(report.get("legacy_stripped")))
    tail = auth.masked(token)
    del token
    print(f"New access token ({tail}) written to {path} (key '{auth.TOKEN_KEY}', mode 0600).\n"
          f"It is never printed: read it from that file, which only your user can read.\n"
          "A running ReTrace still accepts the old token until it is restarted; restart it now. "
          "The restart signs every browser out; run `retrace login` afterwards for a new "
          "sign-in link. Sign-in links made before the rotation no longer work.\n"
          f"A ReTrace started with {auth.TOKEN_ENV} in its own environment keeps using that "
          "token, whatever the file says: change the variable there.\n"
          "Update scripts that send the X-Reforge-Token header. The harness token "
          "(`retrace harness-token`) is separate and unchanged.")
    if report.get("legacy_stripped"):
        print(f"note: the previous token was also removed from {report['legacy_stripped']} (an "
              "older location next to the source); its other keys were kept there and copied "
              f"to {path}.", file=sys.stderr)
    if not config.AUTH_REQUIRED:
        print("note: authentication is off (auth_required=false); the token takes effect when "
              "it is turned on.", file=sys.stderr)
    return 0

def cmd_check(args: argparse.Namespace) -> int:
    from . import config
    import reforge.server as server

    s = config.SETTINGS
    print(f"retrace {getattr(__import__('reforge'), '__version__', '?')}")
    print(f"profile: {s.deployment_profile} | safety: {s.safety_mode} | egress: {s.operating_profile}")
    print(f"state dir: {config.STATE_ROOT}")
    print(f"settings file: {config.SETTINGS_FILE} ({'present' if config.SETTINGS_FILE.exists() else 'defaults'})")
    print(f"routes: {len(server.app.routes)}")
    from . import llm as _llm
    import asyncio as _asyncio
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
    sub.add_parser("rotate-token",
                   help="replace the access token (never printed; restart ReTrace to apply)"
                   ).set_defaults(func=cmd_rotate_token)
    return p


def main(argv: Optional[List[str]] = None) -> int:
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
