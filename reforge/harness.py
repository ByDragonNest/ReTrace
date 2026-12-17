"""The external agent harness as a principal of its own (owner decision Q1, R1-16 / R1-51).

On the workstation profile any loopback process used to count as the analyst. An external harness
(Claude Code driving `servers/retrace_mcp.py`) could therefore POST `/api/settings`, grant its own
approvals, and read project data past `retrace_mcp`'s egress declaration by calling the API
directly. Two things changed:

* **The harness token.** ReTrace keeps a second credential, separate from the analyst's access
  token, in its own file in the config directory (`.reforge_harness_token`, mode 0600).
  `retrace_mcp` sends it; a request bearing it resolves to `identity.HARNESS` (subject `harness`
  in the audit trail), which holds only `identity.HARNESS_PERMISSIONS`, whatever loopback trust
  would otherwise have granted. The harness never needs or sends the analyst's access token.
* **The server-side egress gate.** Every answer ReTrace gives the harness principal leaves through
  `release`: redacted with the outbound profile (each value with its key as context), declared at
  the higher of its route's least class (`ROUTE_CLASSES`) and what its content shows, decided
  under the operating profile exactly like a declaration, and recorded in the egress ledger by
  the server. A refused answer never leaves; a route with no declared class is never served.
  `retrace_mcp` still redacts, cuts and declares what it hands its model; that declaration, made
  by the harness principal, is audited (`harness.declared`) instead of being counted a second
  time, because the server already recorded the read it came from.

Token lifecycle: minted at server start on the workstation profile when there is none
(`ensure`), replaced by `retrace harness-token rotate` (`rotate`, takes effect on the next request
without a restart), or supplied with `REFORGE_HARNESS_TOKEN`. It is never logged or printed.
"""
from __future__ import annotations

import hmac
import json
import logging
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Any

#: The ledger entry's actor: `model_gateway.record` passes the `principal` of a decision's extra
#: to the audit trail, which records its description (subject `harness`).
from .identity import HARNESS as _HARNESS_ACTOR

log = logging.getLogger("reforge.harness")

#: The file in the config directory that holds the harness token. Git-ignored and excluded from
#: release archives (`scripts/build_release.py`) like the secrets store.
TOKEN_FILENAME = ".reforge_harness_token"
#: Overrides the file (a read-only config directory, a harness on another host).
TOKEN_ENV = "REFORGE_HARNESS_TOKEN"
#: Sent by `retrace_mcp` on every request. A request that carries it without the harness token
#: (the analyst's token in RETRACE_TOKEN, or no token at all over loopback) is refused, so a
#: misconfigured bridge fails closed instead of reading as the analyst past the egress gate.
CLIENT_HEADER = "X-Retrace-Harness"
_MIN_LEN = 32

_cache: dict[str, Any] = {"key": None, "token": ""}


def token_path() -> Path:
    """In the config directory, beside the secrets store (batch 27; `servers/retrace_mcp.py`
    finds it there through `state_root.default_config_dir`)."""
    from . import config

    return Path(config.CONFIG_DIR) / TOKEN_FILENAME


def location() -> str:
    """Where the harness token in force lives, for the startup log. Never the value."""
    if os.environ.get(TOKEN_ENV):
        return f"the {TOKEN_ENV} environment variable"
    return str(token_path())


def _same_as_access_token(token: str) -> bool:
    """A harness token equal to the analyst's access token would make the analyst the harness
    (and the harness the analyst): never accepted (review L2)."""
    from . import config

    access = getattr(config, "AUTH_TOKEN", "") or ""
    return bool(token and access) and hmac.compare_digest(token.encode(), access.encode())


def env_conflict() -> str:
    """Why ReTrace must not start with this REFORGE_HARNESS_TOKEN, or ""."""
    env = os.environ.get(TOKEN_ENV, "").strip()
    if env and _same_as_access_token(env):
        return (f"{TOKEN_ENV} is the same value as the access token; the harness token must be "
                "a different secret. Unset it (ReTrace then uses the harness token file) or set "
                "a different value.")
    return ""


def _problem(path: Path) -> str:
    """Why the file at `path` cannot hold the harness token, or "" (also "" when missing)."""
    try:
        st = os.lstat(path)
    except OSError:
        return ""
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return "not a regular file"
    if os.name == "posix" and st.st_mode & 0o077:
        return f"readable or writable by other users (mode {stat.S_IMODE(st.st_mode):04o})"
    return ""


def _read(path: Path) -> str:
    """The token in `path`, or "" when there is none fit to use. Never raises.

    A file other users can read is not used at all (review L3): the token may already be in
    someone else's hands, so tightening the mode would not help. `ensure` replaces it at start;
    `retrace harness-token rotate` replaces it at any time."""
    problem = _problem(path)
    if problem:
        log.error("%s is %s; the harness token is not used. Run `retrace harness-token rotate` "
                  "(ReTrace also replaces it at the next start).", path, problem)
        return ""
    try:
        token = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return ""
    if len(token) < _MIN_LEN or _same_as_access_token(token):
        log.error("%s holds no usable harness token; run `retrace harness-token rotate`", path)
        return ""
    return token


def current() -> str:
    """The harness token in force, or "" when there is none. Re-read when the file changes, so
    a rotation takes effect on the next request and the old token stops working."""
    env = os.environ.get(TOKEN_ENV, "").strip()
    if env:
        return env if len(env) >= _MIN_LEN and not _same_as_access_token(env) else ""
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
    """Mint the harness token if there is none fit to use. True when one is in force afterwards.

    A regular file that is unusable (readable by other users, empty, too short) is replaced with
    a new token: the old one may have leaked. A link or a non-regular file is left alone and
    reported; writing next to it would follow someone else's choice of target."""
    if current():
        return True
    if os.environ.get(TOKEN_ENV):
        return False                    # an unusable override is reported, never replaced
    path = token_path()
    if os.path.lexists(path):
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return False                # `_read` said why
        log.warning("%s held no usable harness token; a new one was written (restart the "
                    "harness's MCP server so it reads it)", path)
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
METADATA, FINDINGS, DERIVED, BYTES = "metadata", "findings", "derived_analysis", "artifact_bytes"
_SENSITIVITY = (METADATA, FINDINGS, DERIVED, BYTES)


def higher(a: str, b: str) -> str:
    rank = {c: i for i, c in enumerate(_SENSITIVITY)}
    return max((a, b), key=lambda c: rank.get(c, len(_SENSITIVITY)))


#: The least class every answer a harness-readable route gives is declared at (owner decision Q1,
#: review M2). The class sent is the higher of this and what the content shows (`classify`), so a
#: route that serves the target's strings, imports or code is never released as "findings"
#: because its text happened to pass the heuristics. `True` marks a route whose shape is known
#: (a list of findings, project metadata, ReTrace's own catalogue): its length is not taken for
#: bulk extraction; the content rules still apply. A route that is not here is REFUSED to the
#: harness: a new route must be classed before the harness can read it (a test keeps every
#: route the harness's permissions reach in this table).
ROUTE_CLASSES: dict[tuple[str, str], tuple[str, bool]] = {
    # project metadata and ReTrace's own catalogue
    ("GET", "/api/projects"): (METADATA, True),
    ("GET", "/api/projects/{pid}/usage"): (METADATA, True),
    ("GET", "/api/egress"): (METADATA, True),
    ("GET", "/api/graph/neo4j/status"): (METADATA, True),
    ("GET", "/api/metrics"): (METADATA, True),
    ("GET", "/api/playbooks"): (METADATA, True),
    ("GET", "/api/playbooks/for-module/{module}"): (METADATA, True),
    ("GET", "/api/report/template"): (METADATA, True),
    ("GET", "/api/roles"): (METADATA, True),
    # The install's and the project's model settings: profiles, role names, model references.
    ("GET", "/api/projects/{pid}/model_settings"): (METADATA, True),
    ("GET", "/api/servers"): (METADATA, True),
    ("GET", "/api/tools"): (METADATA, True),
    ("POST", "/api/session/logout"): (METADATA, True),
    ("POST", "/api/projects/{pid}/evidence"): (METADATA, True),          # an id, recorded or not
    ("POST", "/api/projects/{pid}/leads/promote"): (METADATA, True),     # a count
    # Batch 29: need analysis:run, which the harness never holds (refused before dispatch);
    # classed so a refusal is released like any answer of its class. Answers: role names and
    # counts.
    ("POST", "/api/projects/{pid}/wrap_up"): (METADATA, True),
    ("POST", "/api/projects/{pid}/pause/retry"): (METADATA, True),
    # Batch 30: needs analysis:run, which the harness never holds; the answer is a file name.
    ("DELETE", "/api/projects/{pid}/staged_inputs/{name}"): (METADATA, True),
    # the uniform 404 (it repeats the path the caller sent)
    ("GET", "/api/{rest:path}"): (METADATA, True),
    ("POST", "/api/{rest:path}"): (METADATA, True),
    ("PUT", "/api/{rest:path}"): (METADATA, True),
    ("PATCH", "/api/{rest:path}"): (METADATA, True),
    ("DELETE", "/api/{rest:path}"): (METADATA, True),
    # conclusions: findings and the engine's view of them
    ("GET", "/api/projects/{pid}/findings"): (FINDINGS, True),
    ("POST", "/api/projects/{pid}/findings"): (FINDINGS, True),
    # Batch 22: the handlers refuse the harness (it never writes as the analyst); classed so a
    # refusal is released like any answer of this class.
    ("PATCH", "/api/projects/{pid}/findings/{fid}"): (FINDINGS, True),
    ("POST", "/api/projects/{pid}/ledger/{entry_id}"): (FINDINGS, True),
    # The call-site ledger: API names, addresses and functions of the located call sites, and
    # the outcomes' reasons. Like the unvalidated sinks; the content rules still apply.
    ("GET", "/api/projects/{pid}/ledger"): (FINDINGS, False),
    ("GET", "/api/projects/{pid}/assessment"): (FINDINGS, True),
    ("GET", "/api/projects/{pid}/validate-findings"): (FINDINGS, True),
    # Readiness (W3-4): titles, statuses and bands of the report entries plus ReTrace's fixed
    # wording, never evidence or code. The same class as the findings it summarises.
    ("GET", "/api/projects/{pid}/report/readiness"): (FINDINGS, True),
    ("GET", "/api/projects/{pid}/graph/unvalidated-sinks"): (FINDINGS, True),
    ("GET", "/api/projects/{pid}/graph/weak-findings"): (FINDINGS, True),
    ("GET", "/api/projects/{pid}/workflow"): (FINDINGS, False),
    ("POST", "/api/projects/{pid}/agent-tools/{name}"): (FINDINGS, False),
    # the target's own content, or analysis derived from it
    ("GET", "/api/projects/{pid}"): (DERIVED, False),                   # strings, imports, ...
    ("GET", "/api/projects/{pid}/artifacts"): (DERIVED, False),
    ("GET", "/api/projects/{pid}/evidence"): (DERIVED, False),          # see EVIDENCE_SUMMARY
    ("GET", "/api/projects/{pid}/evidence/{eid}/raw"): (DERIVED, False),  # full tool output
    ("GET", "/api/projects/{pid}/strings"): (DERIVED, False),
    ("GET", "/api/projects/{pid}/toollog"): (DERIVED, False),
    # Runtime plans (ADR 0008): the model's hypothesis, addresses, API names, read expressions,
    # the target's SHA-256 and, in a VM, the debugged file's name, like the tool log.
    ("GET", "/api/projects/{pid}/plans"): (DERIVED, False),
    # Inputs at runtime (batch 30): the command line's arguments, staged files' names and
    # hashes, breakpoints and outcomes, and the run folder's path, like the tool log. A staged
    # file itself is bytes written for the target (and only JSON is released anyway).
    ("GET", "/api/projects/{pid}/runtime_inputs"): (DERIVED, False),
    ("GET", "/api/projects/{pid}/staged_inputs/{name}"): (BYTES, False),
    ("GET", "/api/projects/{pid}/graph"): (DERIVED, False),
    ("GET", "/api/projects/{pid}/graph/summary"): (DERIVED, False),
    ("GET", "/api/projects/{pid}/graph/runtime"): (DERIVED, False),
    ("GET", "/api/projects/{pid}/graph/node/{node_id:path}"): (DERIVED, False),
    ("GET", "/api/projects/{pid}/graph/neighborhood/{node_id:path}"): (DERIVED, False),
    ("GET", "/api/projects/{pid}/graph/neo4j/cypher"): (DERIVED, False),
    ("GET", "/api/projects/{pid}/source-to-sink"): (DERIVED, False),
    ("GET", "/api/jobs"): (DERIVED, False),
    ("GET", "/api/jobs/{job_id}"): (DERIVED, False),
    # The analyst library (batch 26): text the analyst wrote, not the target's, but free text
    # all the same, so its least class is "findings" and its content is judged (a skill with
    # code pasted in classifies higher). The listing adds each item's description; the usage is
    # names, versions and counts. Every one may carry a project's items (`?project=`): none is
    # NO_PROJECT_DATA.
    ("GET", "/api/library"): (FINDINGS, True),
    ("GET", "/api/library/usage"): (METADATA, True),
    ("GET", "/api/library/{scope}/{kind}/{name}"): (FINDINGS, False),
    ("GET", "/api/library/{scope}/{kind}/{name}/versions/{n}"): (FINDINGS, False),
    # Writes need settings:write or project:write, which the harness never holds; classed so a
    # refusal is released like any answer of the item's class.
    ("PUT", "/api/library/install/{kind}/{name}"): (FINDINGS, True),
    ("POST", "/api/library/install/{kind}/{name}/restore"): (FINDINGS, True),
    ("DELETE", "/api/library/install/{kind}/{name}"): (FINDINGS, True),
    ("PUT", "/api/projects/{pid}/library/{kind}/{name}"): (FINDINGS, True),
    ("POST", "/api/projects/{pid}/library/{kind}/{name}/restore"): (FINDINGS, True),
    ("DELETE", "/api/projects/{pid}/library/{kind}/{name}"): (FINDINGS, True),
}

#: Routes without a project in their path whose answer carries no project's data: ReTrace's own
#: catalogue and the uniform 404 (it repeats the path the caller sent). They are decided under
#: the install's profile. Every other route without a project (the project list, the egress
#: ledger, metrics, jobs) may carry any project's data: it is decided under the narrowest of
#: the install's profile and every project's override (`server._harness_scope`).
NO_PROJECT_DATA = frozenset({
    ("GET", "/api/graph/neo4j/status"),
    ("GET", "/api/playbooks"),
    ("GET", "/api/playbooks/for-module/{module}"),
    ("GET", "/api/report/template"),
    ("GET", "/api/roles"),
    ("GET", "/api/servers"),
    ("GET", "/api/tools"),
    ("POST", "/api/session/logout"),
    ("GET", "/api/{rest:path}"),
    ("POST", "/api/{rest:path}"),
    ("PUT", "/api/{rest:path}"),
    ("PATCH", "/api/{rest:path}"),
    ("DELETE", "/api/{rest:path}"),
})

#: `GET .../evidence?view=summary` (what `retrace_mcp` asks for): id, tool, summary, location and
#: agent, no excerpt. Its least class is "findings"; a summary that carries code or a long list
#: still classifies higher.
EVIDENCE_SUMMARY = (FINDINGS, False)

#: Answers that carry no project data and leave ungated: the egress decision itself (gating it
#: would withhold the verdict under `local_only`), and the public routes (the hello's proof is
#: answered to anyone; the door admits it without recognising any credential, `auth.HELLO`).
UNGATED = frozenset({
    ("POST", "/api/egress/harness"),
    ("GET", "/api/status"),
    ("GET", "/api/whoami"),
    ("GET", "/api/auth/hello"),
})

#: Answers that never end. Refused before dispatch: the gate cannot read a stream to the end.
STREAMING = frozenset({("GET", "/api/stream/{session_id}")})

_WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE"})


#: The provider-key routes (batch 27) and the settings routes beside them. Never served to the
#: harness, whatever its permissions become: `route_class` answers None for them before looking
#: at `ROUTE_CLASSES`, so a class added there by mistake cannot open them. (Today the harness
#: holds neither `settings:read` nor `settings:write`, and is refused at the door first.)
SECRET_ROUTES = frozenset({
    ("GET", "/api/secrets"),
    ("PUT", "/api/secrets/{name}"),
    ("DELETE", "/api/secrets/{name}"),
    ("POST", "/api/secrets/{name}/test"),
    ("GET", "/api/settings"),
    ("POST", "/api/settings"),
    ("GET", "/api/settings/schema"),
    ("POST", "/api/settings/preview"),
    ("GET", "/api/settings/security"),
})


def route_class(method: str, template: str, query=None) -> tuple[str, bool] | None:
    """(least class, known shape) for an answer on this route, or None: not served."""
    key = (method.upper(), template)
    if key in SECRET_ROUTES:
        return None
    if key == ("GET", "/api/projects/{pid}/evidence") and (query or {}).get("view") == "summary":
        return EVIDENCE_SUMMARY
    return ROUTE_CLASSES.get(key)


#: A value no rule takes for a secret on its own: a key under which even this is masked is a
#: secret's key (`password`, `api_key`, `client_secret`).
_PROBE = "placeholder value"


def _secret_key(key: str, redact) -> bool:
    pair = json.dumps({key: _PROBE}, ensure_ascii=False)
    return redact(pair) != pair


def _odd_key(key: str) -> bool:
    """A key the pair technique cannot be trusted with: a quote, a backslash or a control
    character changes how the pair is spelt, and so what the rules see (round 2)."""
    return any(ch in key for ch in "\"'\\`") or any(ord(ch) < 32 for ch in key)


def _redact_value(key: str | None, value: str, redact, mask: str) -> str:
    """`value` redacted with its key as context. A secret is often recognisable only by the key
    it is filed under (`{"password": "Tr0ub4dor&3xyz"}`), so the pair is redacted as the JSON it
    is, and the whole value is masked when the pair cannot be read back."""
    if key is None:
        return redact(value)
    pair = json.dumps({str(key): value}, ensure_ascii=False)
    out = redact(pair)
    if out == pair:
        return value
    try:
        back = json.loads(out)
    except ValueError:
        back = None
    if isinstance(back, dict) and list(back) == [str(key)] and isinstance(back[str(key)], str):
        return back[str(key)]
    return mask


#: ReTrace's own identifiers filed under a name the rules take for a secret: in this API a
#: `session_id` is a project id (the jobs, the approvals). Released when the value is one; a
#: value of any other shape under these keys is redacted as usual (round 3).
_IDENTIFIER_KEYS = frozenset({"session_id", "session_a", "session_b", "project_id", "pid"})

#: One-time codes the redaction rules do not know by name (round 3): `otp`, `totp`, `hotp`,
#: `mfa_code`, `2fa_code`, `verification_code`, `one_time_code`/`one_time_password`,
#: `passcode`, `auth_code`. Matched as a word of the key, case-insensitive.
_ONE_TIME_CODE_KEY = re.compile(
    r"(^|[_\-.])(otp|totp|hotp|mfa(_?code)?|2fa(_?code)?|verification_?code|"
    r"one_?time_?(code|password|pin)|passcode|auth_?code)($|[_\-.])", re.IGNORECASE)


def _is_project_id(value: str) -> bool:
    from . import workspace

    return workspace.is_project_id(value)


def redact_json(value: Any, redact, mask: str, key: str | None = None) -> tuple[Any, int]:
    """`value` with every string redacted (outbound profile) in the context of the key it is
    filed under, and how many masks were added. The JSON stays valid.

    Round 2: a number or a boolean under a secret's key (`{"pin": 4711}`, `{"password":
    123456}`) is masked too; a value under a key the pair technique cannot read (a quote, a
    backslash, a control character in it) is masked whole; and a key that is itself a secret is
    replaced by a mask (`[REDACTED]`, `[REDACTED]#2`, ...)."""
    if key is not None and _odd_key(key) and value is not None:
        return mask, 1
    if (key is not None and _ONE_TIME_CODE_KEY.search(key)
            and isinstance(value, (str, bool, int, float)) and value != ""):
        return mask, 1
    if key in _IDENTIFIER_KEYS and isinstance(value, str) and _is_project_id(value):
        return value, 0
    if isinstance(value, str):
        out = _redact_value(key, value, redact, mask)
        return out, max(0, out.count(mask) - value.count(mask))
    if isinstance(value, (bool, int, float)):
        if key is not None and _secret_key(key, redact):
            return mask, 1
        return value, 0
    if isinstance(value, list):
        items, n = [], 0
        for item in value:
            new, k = redact_json(item, redact, mask, key)
            items.append(new)
            n += k
        return items, n
    if isinstance(value, dict):
        obj, n = {}, 0
        for k_, item in value.items():
            name = str(k_)
            new, k = redact_json(item, redact, mask, name)
            shown = redact(name)
            if shown != name:
                shown, k = mask, k + 1
            while shown in obj:
                shown = f"{mask}#{sum(1 for o in obj if o.startswith(mask)) + 1}"
            obj[shown] = new
            n += k
        return obj, n
    return value, 0


def _record_refusal(cfg, purpose: str, payload_chars: int, reason: str, *, project: str,
                    status: int) -> None:
    from . import model_gateway

    endpoint = model_gateway.Endpoint("external_harness", remote=True)
    decision = model_gateway.EgressDecision(
        False, model_gateway.active_profile(cfg), model_gateway.DataClass.ARTIFACT_BYTES,
        "external_harness", "", purpose, payload_chars=payload_chars, reason=reason,
        extra=endpoint.as_ledger())
    decision.extra.update(sent_chars=0, redactions=0, project=project,
                          principal=_HARNESS_ACTOR, served_by="server", status=status)
    model_gateway.record(decision)


def release(method: str, template: str, status: int, body: bytes, content_type: str, *,
            project: str, cfg, query=None) -> tuple[bool, Any, str]:
    """(allowed, payload, reason) for one answer to the harness principal.

    `payload` is the redacted JSON when allowed. The decision is recorded in the egress ledger
    either way (provider `external_harness`, purpose `harness-api:<METHOD> <route>`, actor
    `harness`), with shape and provenance only, never the content.
    """
    from . import model_gateway
    from .redact import _MASK, redact

    method = method.upper()
    original = body.decode("utf-8", "replace") if body else ""
    purpose = f"harness-api:{method} {template}"
    declared = route_class(method, template, query)
    reason, data = "", None
    if declared is None:
        reason = ("no egress class is declared for this route, so it is not served to the "
                  "external harness")
    elif not (content_type or "").lower().startswith("application/json"):
        reason = "only JSON answers are released to the external harness"
    else:
        try:
            data = json.loads(original or "null")
        except ValueError:
            reason = "the answer is not valid JSON"
    if reason:
        _record_refusal(cfg, purpose, len(original), reason, project=project, status=status)
        return False, None, reason

    least, shaped = declared
    redacted, masks = redact_json(data, redact, _MASK)
    # Serialised as the answer is sent (FastAPI's compact separators), so the sizes compare.
    text = json.dumps(redacted, ensure_ascii=False, separators=(",", ":"), default=str)
    found = model_gateway.classify(text, by_size=not shaped).value
    data_class = higher(least, found)
    endpoint = model_gateway.Endpoint("external_harness", remote=True)
    decision = model_gateway.evaluate("", provider="external_harness", model="", purpose=purpose,
                                      cfg=cfg, declared=model_gateway.DataClass(data_class),
                                      endpoint=endpoint)
    decision.payload_chars = len(original)
    decision.extra.update(redactions=masks, sent_chars=len(text) if decision.allowed else 0,
                          project=project, principal=_HARNESS_ACTOR, served_by="server",
                          status=status, least_class=least)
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
