"""The external agent harness as a principal of its own (owner decision Q1, R1-16 / R1-51).

On the workstation profile any loopback process used to count as the analyst. An external harness
(Claude Code driving `servers/retrace_mcp.py`) could therefore POST `/api/settings`, grant its own
approvals, and read project data past `retrace_mcp`'s egress declaration by calling the API
directly. Two things changed:

* **The harness token.** ReTrace keeps a second credential, separate from the analyst's access
  token, in its own file in the state directory (`.reforge_harness_token`, mode 0600).
  `retrace_mcp` sends it; a request bearing it resolves to `identity.HARNESS` (subject `harness`
  in the audit trail), which holds only `identity.HARNESS_PERMISSIONS`, whatever loopback trust
  would otherwise have granted. The analyst's secrets file is never needed by the harness.
* **The server-side egress gate.** Every answer ReTrace gives the harness principal leaves through
  `release`: redacted with the outbound profile, classified (by the route's known shape, as
  `retrace_mcp` classifies its results), decided under the operating profile exactly like a
  declaration, and recorded in the egress ledger by the server. A refused answer never leaves.
  `retrace_mcp` still redacts, cuts and declares what it hands its model; that declaration, made
  by the harness principal, is audited (`harness.declared`) instead of being counted a second
  time, because the server already recorded the read it came from.

Token lifecycle: minted at server start on the workstation profile when there is none
(`ensure`), replaced by `retrace harness-token rotate` (`rotate`, takes effect on the next request
without a restart), or supplied with `REFORGE_HARNESS_TOKEN`. It is never logged or printed.
"""
from __future__ import annotations

import json
import logging
import os
import secrets
import stat
from pathlib import Path
from typing import Any, Dict, Tuple

#: The ledger entry's actor: `model_gateway.record` passes the `principal` of a decision's extra
#: to the audit trail, which records its description (subject `harness`).
from .identity import HARNESS as _HARNESS_ACTOR

log = logging.getLogger("reforge.harness")

#: The file in the state directory that holds the harness token. Git-ignored and excluded from
#: release archives (`scripts/build_release.py`) like the secrets store.
TOKEN_FILENAME = ".reforge_harness_token"
#: Overrides the file (a read-only state directory, a harness on another host).
TOKEN_ENV = "REFORGE_HARNESS_TOKEN"
#: Sent by `retrace_mcp` on every request. A request that carries it without the harness token
#: (the analyst's token in RETRACE_TOKEN, or no token at all over loopback) is refused, so a
#: misconfigured bridge fails closed instead of reading as the analyst past the egress gate.
CLIENT_HEADER = "X-Retrace-Harness"
_MIN_LEN = 32

_cache: Dict[str, Any] = {"key": None, "token": ""}


def token_path() -> Path:
    from . import config

    return Path(config.STATE_ROOT) / TOKEN_FILENAME


def location() -> str:
    """Where the harness token in force lives, for the startup log. Never the value."""
    if os.environ.get(TOKEN_ENV):
        return f"the {TOKEN_ENV} environment variable"
    return str(token_path())


def _read(path: Path) -> str:
    """The token in `path`, or "" when there is none fit to use. Never raises."""
    try:
        st = os.lstat(path)
    except OSError:
        return ""
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        log.error("%s is not a regular file; the harness token is not used until it is", path)
        return ""
    if os.name == "posix" and st.st_mode & 0o077:
        try:
            os.chmod(path, 0o600)
            log.warning("%s was readable by other users; its mode is now 0600. Rotate the "
                        "harness token (`retrace harness-token rotate`).", path)
        except OSError:
            log.error("%s is readable by other users and could not be restricted; the harness "
                      "token is not used until it is (`chmod 600`)", path)
            return ""
    try:
        token = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return ""
    if len(token) < _MIN_LEN:
        log.error("%s holds no usable harness token; run `retrace harness-token rotate`", path)
        return ""
    return token


def current() -> str:
    """The harness token in force, or "" when there is none. Re-read when the file changes, so
    a rotation takes effect on the next request and the old token stops working."""
    env = os.environ.get(TOKEN_ENV, "").strip()
    if env:
        return env if len(env) >= _MIN_LEN else ""
    path = token_path()
    try:
        st = os.lstat(path)
        key = (str(path), st.st_mtime_ns, st.st_size, st.st_ino, st.st_mode)
    except OSError:
        _cache.update(key=None, token="")
        return ""
    if _cache["key"] != key:
        _cache.update(key=key, token=_read(path))
    return _cache["token"]


def _write_new(path: Path) -> None:
    """Write a fresh token to `path` atomically, 0600 from the first byte."""
    token = secrets.token_urlsafe(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(token + "\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _cache.update(key=None, token="")


def ensure() -> bool:
    """Mint the harness token if there is none. True when one is in force afterwards."""
    if current():
        return True
    if os.environ.get(TOKEN_ENV):
        return False                    # an unusable override is reported, never replaced
    path = token_path()
    if os.path.lexists(path):
        return False                    # present but unusable: `_read` said why
    try:
        _write_new(path)
    except OSError as exc:
        log.error("could not write the harness token to %s (%s); retrace_mcp cannot "
                  "authenticate until it exists", path, exc)
        return False
    return bool(current())


def rotate() -> Path:
    """Replace the harness token. The old one stops working at the server's next request."""
    if os.environ.get(TOKEN_ENV):
        raise RuntimeError(f"the harness token comes from {TOKEN_ENV}; change it there")
    path = token_path()
    if os.path.islink(path):
        raise RuntimeError(f"{path} is a symbolic link; remove it, then rotate again")
    _write_new(path)
    return path


# --------------------------------------------------------------------------- server-side egress
#: Answers whose shape is known, as `servers/retrace_mcp.py` `_SHAPES` knows them: a list of
#: findings or project metadata is not an extract of the artifact, so the length rule is dropped
#: for these. The content rules (code markers, hex dumps) still apply.
SHAPES: Dict[Tuple[str, str], str] = {
    ("GET", "/api/projects"): "metadata",
    ("GET", "/api/projects/{pid}/findings"): "findings",
    ("POST", "/api/projects/{pid}/findings"): "findings",
    ("GET", "/api/projects/{pid}/assessment"): "findings",
    ("GET", "/api/projects/{pid}/validate-findings"): "findings",
    ("GET", "/api/projects/{pid}/graph/unvalidated-sinks"): "findings",
    ("GET", "/api/projects/{pid}/graph/weak-findings"): "findings",
}

#: Answers that carry no project data and leave ungated: the egress decision itself (gating it
#: would withhold the verdict under `local_only`), and the two public routes.
UNGATED = frozenset({
    ("POST", "/api/egress/harness"),
    ("GET", "/api/status"),
    ("GET", "/api/whoami"),
})

#: Answers that never end. Refused before dispatch: the gate cannot read a stream to the end.
STREAMING = frozenset({("GET", "/api/stream/{session_id}")})

_WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _redact_json(value: Any, redact, mask: str) -> Tuple[Any, int]:
    """`value` with every string redacted (outbound profile), and how many masks were added.
    Keys are ReTrace's schema and stay as they are; the JSON stays valid."""
    if isinstance(value, str):
        out = redact(value)
        return out, max(0, out.count(mask) - value.count(mask))
    if isinstance(value, list):
        items, n = [], 0
        for item in value:
            new, k = _redact_json(item, redact, mask)
            items.append(new)
            n += k
        return items, n
    if isinstance(value, dict):
        obj, n = {}, 0
        for key, item in value.items():
            new, k = _redact_json(item, redact, mask)
            obj[key] = new
            n += k
        return obj, n
    return value, 0


def release(method: str, template: str, status: int, body: bytes, content_type: str, *,
            project: str, cfg) -> Tuple[bool, Any, str]:
    """(allowed, payload, reason) for one answer to the harness principal.

    `payload` is the redacted JSON when allowed. The decision is recorded in the egress ledger
    either way (provider `external_harness`, purpose `harness-api:<METHOD> <route>`), with shape
    and provenance only, never the content.
    """
    from . import model_gateway
    from .redact import _MASK, redact

    method = method.upper()
    original = body.decode("utf-8", "replace") if body else ""
    data: Any = None
    reason = ""
    if not (content_type or "").lower().startswith("application/json"):
        reason = "only JSON answers are released to the external harness"
    else:
        try:
            data = json.loads(original or "null")
        except ValueError:
            reason = "the answer is not valid JSON"
    endpoint = model_gateway.Endpoint("external_harness", remote=True)
    purpose = f"harness-api:{method} {template}"
    if reason:
        decision = model_gateway.EgressDecision(
            False, model_gateway.active_profile(cfg), model_gateway.DataClass.ARTIFACT_BYTES,
            "external_harness", "", purpose, payload_chars=len(original), reason=reason,
            extra=endpoint.as_ledger())
        decision.extra.update(sent_chars=0, redactions=0, project=project,
                              principal=_HARNESS_ACTOR, served_by="server", status=status)
        model_gateway.record(decision)
        return False, None, reason

    redacted, masks = _redact_json(data, redact, _MASK)
    # Serialised as the answer is sent (FastAPI's compact separators), so the sizes compare.
    text = json.dumps(redacted, ensure_ascii=False, separators=(",", ":"), default=str)
    shape = SHAPES.get((method, template))
    if shape:
        found = model_gateway.classify(text, by_size=False).value
        data_class = shape if found in ("findings", "metadata") else found
    else:
        data_class = model_gateway.classify(text).value
    decision = model_gateway.evaluate("", provider="external_harness", model="", purpose=purpose,
                                      cfg=cfg, declared=model_gateway.DataClass(data_class),
                                      endpoint=endpoint)
    decision.payload_chars = len(original)
    decision.extra.update(redactions=masks, sent_chars=len(text) if decision.allowed else 0,
                          project=project, principal=_HARNESS_ACTOR, served_by="server",
                          status=status)
    if decision.allowed:
        decision.redacted_chars = max(0, len(original) - len(text))
    model_gateway.record(decision)
    if decision.allowed:
        return True, redacted, decision.reason
    return False, None, decision.reason


def withheld_message(reason: str, *, write: bool) -> str:
    """What the harness is told in place of a withheld answer. Carries no ReTrace data."""
    head = ("The call was applied, but ReTrace withheld its answer from the external harness"
            if write else "ReTrace withheld this answer from the external harness")
    return (f"{head} ({reason}). The egress ledger records the refusal."
            + (" Do not repeat the call: it would apply again." if write else ""))


def is_write(method: str) -> bool:
    return method.upper() in _WRITES
