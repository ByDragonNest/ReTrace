"""MCP server: ReTrace as the system of record for an external agent harness (Claude Code).

ReTrace's deterministic core - write-time finding admission, the evidence store, the Evidence
Graph, the finding validator, the assessment snapshot, the methodology library - stays the one
place where an assessment's facts live. Claude Code (or any MCP client) does the investigating with
its own subagents and talks to ReTrace through this server, so a project can be worked from the
ReTrace UI with a local model one day and from Claude Code the next, against the same findings.

Talks to a running ReTrace over HTTP (`/api/v1/...`). Configure with environment variables:

    RETRACE_URL      default http://127.0.0.1:8000
    RETRACE_HARNESS_TOKEN_FILE
                     the file holding ReTrace's harness token; default
                     $REFORGE_STATE_DIR/.reforge_harness_token (ReTrace creates it at start on
                     the workstation profile; `retrace harness-token` prints where it is)
    RETRACE_TOKEN    the harness token itself, instead of the file (a harness on another host)
    RETRACE_PROJECT  the project id this session works on (or pass project= on each call)

Authentication (owner decision Q1): this server sends the HARNESS token, never the analyst's
access token, and never rides on loopback trust. ReTrace resolves it to its own principal
(subject `harness` in the audit trail) holding only `project:read`, `finding:write`,
`egress:declare` and `evidence:record`: it cannot change settings, grant approvals, choose the
target or run anything. Every request also carries `X-Retrace-Harness`, so ReTrace refuses one
that comes with any other credential instead of serving it as the analyst. With no harness token
every tool answers with an error that says where to find it; nothing is sent.

ReTrace gates every answer to the harness principal on its side too: redacted, classified,
decided under the operating profile and recorded in the egress ledger before it leaves. A
refused read answers 403 `egress_withheld`; a refused write answers `{"applied": true,
"withheld": ...}`.

Findings are proposed with an `llm` origin and go through ReTrace's admission, which applies the
same rules as to ReTrace's own model (ADR 0006 as amended by ADR 0007). The model owns judgement:
under the default `finding_authority = llm` your status, severity and CVSS vector stand for your
own findings, with the engine's verdict stored beside them as `deterministic_review`; under
`deterministic` the evidence gate caps them. ReTrace owns provenance, in both modes: CONFIRMED
needs a cited evidence id that resolves to a tool record, CONFIRMED_DYNAMIC needs a runtime
record ReTrace's own host produced (evidence posted through this server is `produced_by: bridge`),
proof fields you send are ignored, and a finding someone else owns can only be disputed.

Everything this server returns is EGRESS (W1-11). The harness is a model client: a tool result
becomes part of a prompt that the harness's model provider receives, and ReTrace does not know
where that model runs. Running on the same host as ReTrace does not make it local; the destination
of the data does. So every result built from ReTrace data is handed over through `_served`:
redacted with the outbound profile, cut to `CAP`, then declared to ReTrace
(`POST /api/v1/egress/harness`), which applies the operating profile to it, as to ReTrace's own
providers, and records it in the egress ledger. A result the profile refuses (e.g. decompiled code
under `hybrid`, anything under `local_only`) is withheld. Messages this server writes itself
(an invalid project id, a refused export path) carry no ReTrace data and are raised as they are.
A write tool whose answer is withheld says that the write was applied, so the harness does not
retry it. `retrace_raw_export` declares the unredacted dump's own class first and writes the file
only if the profile allows that class (the harness can read any file it is pointed at); then only
the path and size reach the harness.

Errors follow the bundled servers' contract (`servers/_contract.py`, W2-5): a call that did not do
its job raises `ToolError`, so the harness sees `isError` and never takes a refusal for data. That
covers a bad project id, ReTrace unreachable, a refused export path, a read the profile withholds,
and ReTrace answering with an error. ReTrace's own error text is ReTrace data: it is redacted, cut
and declared like a result, and when the profile does not release it the harness gets the HTTP
status and the tool name only.
"""
import contextvars
import functools
import json
import os
import re
import sys
from typing import Any, Dict, List, Literal, Optional
from urllib.parse import quote

import requests
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

mcp = FastMCP("retrace")
CAP = 14000
#: ReTrace's error text is short; anything longer is cut before it is declared.
ERROR_CAP = 1500
#: The most of one evidence output ReTrace keeps (reforge/agent_bridge.py `_MAX_RAW`; a test
#: keeps the two equal). Mirrored, not imported: this server runs without reforge too.
MAX_EVIDENCE_CHARS = 400_000
_TIMEOUT = 30

#: The workflow phases `retrace_set_phase` accepts (reforge/workflow.py PHASES), and "auto".
PHASES = ("triage", "classification", "imports", "attack_surface", "vuln_hunting",
          "exploitability", "reporting", "validation", "auto")
Phase = Literal["triage", "classification", "imports", "attack_surface", "vuln_hunting",
                "exploitability", "reporting", "validation", "auto"]


class CallTimeout(ToolError):
    """ReTrace did not answer in time. For a read that means nothing; for a write it means the
    write may have been applied, and `_served` says so (a blind retry would apply it twice)."""


class ApiRefusal(Exception):
    """ReTrace answered the call with an error (HTTP 4xx/5xx, or an `error` object).

    Raised by `_call` and turned into a ToolError by `_served`, after ReTrace's text has been
    redacted and declared like any other result (it can quote what the caller sent)."""

    def __init__(self, status: int, detail: Any):
        super().__init__(f"HTTP {status}")
        self.status = status
        self.detail = detail


def _base() -> str:
    return os.environ.get("RETRACE_URL", "http://127.0.0.1:8000").rstrip("/") + "/api/v1"


#: The harness token's file name in ReTrace's state directory (reforge/harness.py
#: TOKEN_FILENAME; a test keeps the two equal). Mirrored: this server runs without reforge too.
HARNESS_TOKEN_FILENAME = ".reforge_harness_token"
TOKEN_FILE_ENV = "RETRACE_HARNESS_TOKEN_FILE"
#: Tells ReTrace this request is the harness's, so any credential but the harness token is refused.
HARNESS_HEADER = "X-Retrace-Harness"


def _token_file() -> str:
    """Where the harness token is read from: RETRACE_HARNESS_TOKEN_FILE, else the state
    directory (REFORGE_STATE_DIR, else the one the `reforge` package next to this server uses)."""
    env = os.environ.get(TOKEN_FILE_ENV, "").strip()
    if env:
        return os.path.expanduser(env)
    state = os.environ.get("REFORGE_STATE_DIR", "").strip()
    if state:
        return os.path.join(os.path.expanduser(state), HARNESS_TOKEN_FILENAME)
    try:
        here = os.path.dirname(os.path.abspath(__file__))
        if here not in sys.path:
            sys.path.insert(0, here)
        from _reforge_locator import ensure_reforge

        root, _tried = ensure_reforge()
        if root:
            from reforge import config

            return str(config.STATE_ROOT / HARNESS_TOKEN_FILENAME)
    except SystemExit:
        raise ToolError("ReTrace's settings file cannot be read (ReTrace refuses to load it and "
                        "says why when it starts), so its state directory and the harness token "
                        f"in it are unknown. Fix settings.json, or set {TOKEN_FILE_ENV}.") from None
    except Exception:  # noqa: BLE001 - a broken reforge must not take the server down
        pass
    return ""


def _harness_token() -> str:
    """The harness token, or a ToolError saying where to get it. Never the analyst's token:
    ReTrace refuses that from this server (`X-Retrace-Harness`)."""
    tok = os.environ.get("RETRACE_TOKEN", "").strip()
    if tok:
        return tok
    path = _token_file()
    if not path:
        raise ToolError(f"no harness token: set {TOKEN_FILE_ENV} to the file `retrace "
                        "harness-token` prints (or REFORGE_STATE_DIR to ReTrace's state "
                        "directory), then retry. Nothing was sent.")
    try:
        with open(path, encoding="utf-8") as fh:
            tok = fh.read(4096).strip()
    except OSError:
        tok = ""
    if not tok:
        raise ToolError(f"no harness token at {path}. Start ReTrace (it creates the token on the "
                        "workstation profile), or run `retrace harness-token rotate`, or set "
                        f"{TOKEN_FILE_ENV} to the file `retrace harness-token` prints. Nothing "
                        "was sent.")
    return tok


def _headers() -> Dict[str, str]:
    return {"Content-Type": "application/json", HARNESS_HEADER: "retrace_mcp",
            "X-Reforge-Token": _harness_token()}


# A project id is spliced into a URL path. Unchecked, `x/../../retention/purge?...#` from a
# read-classed tool reached any route of the API (requests resolves `..` and drops `#`).
_PROJECT_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")


def _pid(project: str) -> str:
    pid = project or os.environ.get("RETRACE_PROJECT", "")
    if not pid:
        raise ToolError("no project: set RETRACE_PROJECT or pass project=<id> "
                        "(retrace_projects lists them)")
    if not _PROJECT_ID.fullmatch(pid):
        raise ToolError(f"invalid project id {pid[:80]!r}: an id is 1-64 letters, digits, '-' "
                        "or '_' (retrace_projects lists them)")
    return quote(pid, safe="")


def _call(method: str, path: str, body: Optional[Dict[str, Any]] = None,
          params: Optional[Dict[str, Any]] = None) -> Any:
    """ReTrace's answer. Raises ToolError when the call did not reach ReTrace (the message is
    this server's own) and ApiRefusal when ReTrace answered with an error."""
    # Second line of defence behind _pid: every path is built here from constants and ids, so a
    # dot segment, a query or a fragment in it can only be an injection.
    if any(seg in (".", "..") for seg in path.split("/")) or "?" in path or "#" in path:
        raise ToolError(f"refused: unsafe API path {path[:120]!r}")
    try:
        r = requests.request(method, _base() + path, headers=_headers(), json=body,
                             params=params, timeout=_TIMEOUT)
        _FETCHED.set(_FETCHED.get() + 1)
    except requests.ConnectionError:
        raise ToolError(f"ReTrace is not reachable at {_base()}. Start it with `retrace` "
                        "(or set RETRACE_URL), then retry.") from None
    except requests.Timeout:
        raise CallTimeout(f"ReTrace did not answer within {_TIMEOUT}s. Retry once; if it "
                          "repeats, check the ReTrace window for a long-running job.") from None
    try:
        data = r.json()
    except ValueError:
        data = {"raw": r.text[:2000]}
    if r.status_code >= 400:
        err = data.get("error", data) if isinstance(data, dict) else data
        raise ApiRefusal(r.status_code, err)
    if isinstance(data, dict) and "error" in data:
        raise ApiRefusal(r.status_code, data.get("error"))
    return data


def _out(data: Any) -> str:
    """Serialise a result. Not cut here: `_served` redacts first and cuts after, so a secret
    straddling the cap is masked whole instead of reaching the harness as a stub."""
    return data if isinstance(data, str) else json.dumps(data, indent=1, ensure_ascii=False,
                                                          default=str)


# --------------------------------------------------------------------------- egress
#: How many ReTrace responses the current tool call has read. A result is gated only when it was
#: built from ReTrace data; a message this server wrote itself is returned as it is.
_FETCHED: contextvars.ContextVar = contextvars.ContextVar("retrace_fetched", default=0)


#: Why ReTrace data cannot be redacted here, said in place of the data.
_NOT_IMPORTABLE = ("the `reforge` package is not importable here, so this result cannot be "
                   "redacted before it reaches the harness's model. Set REFORGE_PATH to the "
                   "folder that contains `reforge`.")
_SETTINGS_UNREADABLE = ("ReTrace's settings file cannot be read (ReTrace refuses to load it and "
                        "says why when it starts), so this result cannot be redacted before it "
                        "reaches the harness's model. Fix settings.json, then retry.")
_NO_GATEWAY = [_NOT_IMPORTABLE]


def _gateway():
    """(redact, classify, mask) from the `reforge` package, or None when it is not importable.

    Without it there is no outbound redaction, and ReTrace data is not handed over at all. An
    unreadable settings.json makes `reforge.config` raise SystemExit at import: caught too, so a
    tool call answers instead of ending the server (and the harness's connection) with no word.
    """
    try:
        here = os.path.dirname(os.path.abspath(__file__))
        if here not in sys.path:
            sys.path.insert(0, here)
        from _reforge_locator import ensure_reforge

        ensure_reforge()
        from reforge import model_gateway, redact

        return redact.redact, model_gateway.classify, redact._MASK
    except SystemExit:
        _NO_GATEWAY[0] = _SETTINGS_UNREADABLE
        return None
    except Exception:  # noqa: BLE001 - degrade to "withheld", never crash the server
        _NO_GATEWAY[0] = _NOT_IMPORTABLE
        return None


def _ledger_project(kwargs: Dict[str, Any]) -> str:
    pid = kwargs.get("project") or os.environ.get("RETRACE_PROJECT", "")
    return pid if pid and _PROJECT_ID.fullmatch(pid) else ""


#: Tools whose output has a known shape: a list of findings (title, status, severity, CWE,
#: location, evidence ids - never an evidence excerpt or a description; see
#: `agent_bridge._finding_view`) or project metadata. A long list of findings is not an extract of
#: the artifact, so for these the length rule is dropped and the shape is declared. The content
#: rules (code markers, hex dumps) still run on the text, so a declared shape cannot carry code.
_SHAPES = {"retrace_findings": "findings", "retrace_validate_findings": "findings",
           "retrace_assessment": "findings", "retrace_graph_gaps": "findings",
           "retrace_projects": "metadata"}

#: How to ask for less when a result is withheld for what it carries.
_NARROW = {
    "retrace_findings": "Ask for less: status= (e.g. CONFIRMED) or min_severity= (e.g. HIGH).",
    "retrace_list_evidence": "Ask for less: contains= and a smaller limit=.",
    "retrace_validate_findings": "Ask for less: retrace_findings with status= or min_severity=.",
    "retrace_assessment": "Ask for less: retrace_findings with status= or min_severity=.",
    "retrace_methodology": "Ask for less: a narrower query= or a smaller k=.",
}

#: Tools that change ReTrace before they answer. Their write has happened by the time the answer
#: is declared, so a withheld answer must say so: a harness told only "withheld" retries, and the
#: retry writes again.
_WRITES = {"retrace_add_finding", "retrace_record_evidence", "retrace_record_dataflow",
           "retrace_set_phase"}

#: What a write that timed out says: ReTrace may have applied it before the answer was lost, so a
#: blind retry could apply it twice. Each names the read that tells whether it happened.
_WRITE_TIMEOUT = {
    "": ("ReTrace did not answer {tool} within {timeout}s, and the call MAY HAVE BEEN APPLIED. "
         "Check before you repeat it."),
    "retrace_add_finding": (
        "ReTrace did not answer retrace_add_finding within {timeout}s, and the finding MAY HAVE "
        "BEEN STORED. Check with retrace_findings before you repeat it; repeating the same title "
        "and location updates that finding rather than adding one."),
    "retrace_record_evidence": (
        "ReTrace did not answer retrace_record_evidence within {timeout}s, and the evidence MAY "
        "HAVE BEEN RECORDED. Check with retrace_list_evidence (contains= a phrase of the output) "
        "before you repeat it, or you may record it twice."),
    "retrace_record_dataflow": (
        "ReTrace did not answer retrace_record_dataflow within {timeout}s, and the chain MAY HAVE "
        "BEEN RECORDED. Check with retrace_graph_gaps or retrace_source_to_sink before you "
        "repeat it."),
    "retrace_set_phase": (
        "ReTrace did not answer retrace_set_phase within {timeout}s; the phase MAY HAVE BEEN "
        "SET. Check with retrace_workflow before you repeat it."),
}


#: Data classes by sensitivity (model_gateway.DataClass), for "the higher of two".
_SENSITIVITY = ("metadata", "findings", "derived_analysis", "artifact_bytes")


def _higher(a: str, b: str) -> str:
    rank = {c: i for i, c in enumerate(_SENSITIVITY)}
    return max((a, b), key=lambda c: rank.get(c, len(_SENSITIVITY)))


def _data_class(tool: str, text: str, classify) -> str:
    if tool in _SHAPES:
        found = classify(text, by_size=False).value
        return _SHAPES[tool] if found in ("findings", "metadata") else found
    return classify(text).value


def _sent_class(tool: str, original: str, sent: str, classify) -> str:
    """The class declared for what leaves: the string actually sent, and the source window it was
    cut from, whichever is higher. Redaction shortens text, so a cut taken after redaction can
    reach past the window classified before it (S-L1)."""
    return _higher(_data_class(tool, sent, classify), _data_class(tool, original, classify))


def _declare(tool: str, project: str, data_class: str, payload: int, sent: int,
             redactions: int) -> str:
    """"" when ReTrace releases it, else why not."""
    try:
        verdict = _call("POST", "/egress/harness", {
            "tool": tool, "project_id": project, "data_class": data_class,
            "payload_chars": payload, "sent_chars": sent, "redactions": redactions})
    except ApiRefusal as exc:
        detail = exc.detail.get("message") if isinstance(exc.detail, dict) else exc.detail
        return str(detail or f"ReTrace refused the declaration (HTTP {exc.status})")[:300]
    except ToolError as exc:
        return str(exc)[:300]
    if isinstance(verdict, dict) and verdict.get("allowed"):
        return ""
    why = str(verdict.get("reason") or "") if isinstance(verdict, dict) else ""
    return why or "no answer from ReTrace"


def _hand_over(tool: str, project: str, text: str, wrote: bool = False) -> str:
    """Redact, cut, declare; return what the harness may see.

    A write whose answer is withheld returns "done: ... withheld" (the write happened; a retry
    would write again). A read whose answer is withheld raises ToolError: the harness got
    nothing it can use, and must not take the refusal for data."""
    done = (f"done: {tool} was applied in ReTrace, but " if wrote else "")
    retry = (" Do not repeat the call: it would apply again." if wrote else "")
    gateway = _gateway()
    if gateway is None:
        msg = (done or "withheld: ") + _NO_GATEWAY[0] + retry
        if wrote:
            return msg
        raise ToolError(msg)
    redact, classify, mask = gateway
    original = text[:CAP]
    sent = redact(text)
    sent = sent[:CAP] + ("\n…(truncated)" if len(sent) > CAP else "")
    why = _declare(tool, project, _sent_class(tool, original, sent, classify), len(original),
                   len(sent), sent.count(mask))
    if why:
        if wrote:
            return (done + f"its result is withheld ({why}). The egress ledger records the "
                    "refusal." + retry)
        raise ToolError("withheld: ReTrace did not release this result to the external harness "
                        f"({why}). The egress ledger records the refusal."
                        + (" " + _NARROW.get(tool, "")).rstrip())
    return sent


def _refusal_message(tool: str, project: str, exc: ApiRefusal) -> str:
    """What the harness is told when ReTrace answered `tool` with an error.

    ReTrace's text says what to fix (a CONFIRMED finding with no cited record, an unknown
    phase), but it is ReTrace data and may quote what was sent, so it leaves like a result:
    redacted, cut, declared. Withheld, the harness still learns the status and the tool."""
    head = f"ReTrace refused {tool}" + (f" (HTTP {exc.status})" if exc.status >= 400 else "")
    detail = exc.detail
    if isinstance(detail, dict):
        detail = detail.get("message") or detail.get("detail") or detail
    text = detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False,
                                                             default=str)
    gateway = _gateway()
    if gateway is None:
        return head + ". Its reason is withheld: " + _NO_GATEWAY[0]
    redact, classify, mask = gateway
    original = text[:ERROR_CAP]
    sent = redact(text)[:ERROR_CAP]
    data_class = _higher(classify(sent, by_size=False).value,
                         classify(original, by_size=False).value)
    why = _declare(tool + ".error", project, data_class, len(original), len(sent),
                   sent.count(mask))
    if why:
        return head + f". Its reason is withheld ({why}); the egress ledger records the refusal."
    return f"{head}: {sent}"


def _served(fn):
    """Every tool's result leaves through here (see the module docstring). A refusal raised by
    the tool or by `_call` is a ToolError; ReTrace's own error text is gated on the way out."""
    @functools.wraps(fn)
    def wrapper(*a, **k):
        token = _FETCHED.set(0)
        try:
            try:
                out = fn(*a, **k)
            except ApiRefusal as exc:
                message = _refusal_message(fn.__name__, _ledger_project(k), exc)
                if isinstance(exc.detail, dict) and exc.detail.get("code") == "egress_withheld":
                    # ReTrace's own gate withheld the answer: say how to ask for less.
                    message = (message + " " + _NARROW.get(fn.__name__, "")).rstrip()
                raise ToolError(message) from None
            except CallTimeout:
                if fn.__name__ not in _WRITES:
                    raise
                raise ToolError(_WRITE_TIMEOUT.get(fn.__name__, _WRITE_TIMEOUT[""]).format(
                    tool=fn.__name__, timeout=_TIMEOUT)) from None
            fetched = _FETCHED.get()
        finally:
            _FETCHED.reset(token)
        if not fetched:
            return out
        return _hand_over(fn.__name__, _ledger_project(k), str(out),
                          wrote=fn.__name__ in _WRITES)
    return wrapper


# --------------------------------------------------------------------------- orientation
@mcp.tool()
@_served
def retrace_projects() -> str:
    """List ReTrace projects (id, name, target). Use the id as RETRACE_PROJECT or project=."""
    return _out(_call("GET", "/projects"))


@mcp.tool()
@_served
def retrace_assessment(project: str = "") -> str:
    """Deterministic assessment snapshot: target profile, risk band with its reasoning, findings
    split into vulnerabilities/hardening/informational, attack surface, coverage, workflow phase
    and recommended next actions. The lead agent's 'where are we' in one call."""
    return _out(_call("GET", f"/projects/{_pid(project)}/assessment"))


@mcp.tool()
@_served
def retrace_workflow(project: str = "") -> str:
    """Read the current workflow phase (triage → classification → imports → attack surface →
    vuln hunting → exploitability → reporting → validation): its objective, recommended tools,
    required evidence, next steps, and whether it is pinned. Changes nothing; to pin a phase
    use retrace_set_phase."""
    return _out(_call("POST", f"/projects/{_pid(project)}/agent-tools/workflow_status",
                      {"args": {}}))


@mcp.tool()
@_served
def retrace_set_phase(phase: Phase, project: str = "") -> str:
    """Pin the project's workflow phase, or pass 'auto' to let ReTrace derive it from the
    evidence again. Writes to the project: use it when the work has moved on (for example to
    'exploitability' once a sink is confirmed reachable). Returns the phase guidance, as
    retrace_workflow does."""
    if phase not in PHASES:
        raise ToolError(f"unknown phase {str(phase)[:40]!r}; one of: {', '.join(PHASES)}")
    return _out(_call("POST", f"/projects/{_pid(project)}/agent-tools/workflow_status",
                      {"args": {"set": phase}}))


# --------------------------------------------------------------------------- evidence
@mcp.tool()
@_served
def retrace_record_evidence(tool: str, output: str, args_json: str = "{}", agent: str = "",
                            project: str = "") -> str:
    """Record evidence that did not come from an MCP call the hook already captured - a pasted
    icacls output, a Procmon extract, a log excerpt the user provided. Returns an id (E-NNNN) to
    cite in findings. `tool` names where it came from (e.g. 'manual:icacls'). The record is
    stored as `produced_by: bridge`: it can back a CONFIRMED (static) finding, never a
    CONFIRMED_DYNAMIC one, because ReTrace did not observe it itself."""
    try:
        args = json.loads(args_json or "{}")
    except ValueError:
        args = {"raw_args": args_json}
    pid = _pid(project)
    # ReTrace keeps at most MAX_EVIDENCE_CHARS of one record (agent_bridge._MAX_RAW) and refuses
    # a request body over 4 MiB: cut here, so a large pasted log is recorded, marked truncated,
    # instead of refused whole.
    output = output or ""
    cut = len(output) > MAX_EVIDENCE_CHARS
    if cut:
        output = output[:MAX_EVIDENCE_CHARS]
    reply = _call("POST", f"/projects/{pid}/evidence",
                  {"tool": tool, "args": args, "output": output, "agent": agent})
    if cut and isinstance(reply, dict):
        reply = {**reply, "truncated": True,
                 "note": f"output cut to its first {MAX_EVIDENCE_CHARS:,} characters before it "
                         "was sent; record the rest as a separate piece of evidence if it "
                         "matters"}
    return _out(reply)


@mcp.tool()
@_served
def retrace_list_evidence(contains: str = "", limit: int = 40, project: str = "") -> str:
    """List evidence records (id, tool, summary, location), newest first; filter by substring."""
    # ReTrace filters, cuts and projects (newest first, summary fields only), so the answer its
    # egress gate classifies is the list handed over, not every record with its excerpt.
    limit = max(1, min(int(limit or 40), 1000))
    data = _call("GET", f"/projects/{_pid(project)}/evidence",
                 params={"contains": contains, "limit": limit, "view": "summary"})
    if isinstance(data, dict) and "evidence" in data:
        rows = data["evidence"]
        data = [{k: e.get(k) for k in ("id", "tool_name", "summary", "location",
                                       "external_agent")} for e in rows[:limit]]
    return _out(data)


# --------------------------------------------------------------------------- findings
@mcp.tool()
@_served
def retrace_add_finding(title: str, cwe: str, location: str, plain: str, description: str,
                        severity: str = "MEDIUM", status: str = "HYPOTHESIS",
                        evidence_refs: List[str] | None = None, impact: str = "",
                        recommendation: str = "", vuln_type: str = "", agent: str = "",
                        project: str = "") -> str:
    """Propose (or update - same title+location) a finding. ReTrace admits it with an `llm`
    origin. Under the default LLM authority your status and severity stand for findings you
    created, and `deterministic_review` in the reply says where the engine disagrees; under
    deterministic authority the evidence gate caps them. In both modes:
    - CONFIRMED is refused (error, nothing stored) unless evidence_refs cites at least one id
      that resolves to a tool record;
    - CONFIRMED_DYNAMIC is stored as CONFIRMED_STATIC (see `status_capped_note`) unless a cited
      runtime record was produced by ReTrace itself; evidence you post is `produced_by: bridge`;
    - on a finding you did not create (an analyst's, an analyzer's) a status or severity change
      is stored as `model_dispute` for an analyst to decide, not applied.
    Read `status`, `status_capped_note`, `unresolved_evidence_refs`, `deterministic_review` and
    `blocked_enrichment` in the reply to learn what the evidence does not yet support.

    status: HYPOTHESIS | CONFIRMED | CONFIRMED_DYNAMIC | REJECTED.
    evidence_refs: E-NNNN ids from tool results or retrace_record_evidence.
    location: module+RVA and/or function, e.g. 'target.exe+0x14878 (FUN_00414878)'."""
    finding = {"title": title, "cwe": cwe, "location": location, "plain": plain,
               "description": description, "severity": severity.upper(),
               "status": status.upper(), "evidence_refs": list(evidence_refs or []),
               "impact": impact, "recommendation": recommendation, "vuln_type": vuln_type}
    return _out(_call("POST", f"/projects/{_pid(project)}/findings",
                      {"finding": {k: v for k, v in finding.items() if v not in ("", None)},
                       "agent": agent}))


@mcp.tool()
@_served
def retrace_findings(status: str = "", min_severity: str = "", project: str = "") -> str:
    """Findings in their admitted shape (status, potential vs confirmed severity, CVSS when
    justified, evidence refs, origin). Filter by status or minimum severity."""
    return _out(_call("GET", f"/projects/{_pid(project)}/findings",
                      params={"status": status, "min_severity": min_severity}))


@mcp.tool()
@_served
def retrace_validate_findings(project: str = "") -> str:
    """ReTrace's deterministic validator over every finding: the engine's verdict
    (`engine_status`, the same one stored as `deterministic_review`), confidence, and for each
    one what is still missing to promote it (call site, evidence id, source→sink, dynamic
    confirmation from a runtime record ReTrace produced)."""
    return _out(_call("GET", f"/projects/{_pid(project)}/validate-findings"))


@mcp.tool()
@_served
def retrace_graph_gaps(project: str = "") -> str:
    """Evidence Graph gaps: dangerous sinks never validated, and HIGH/CRITICAL findings with too
    little evidence. The natural to-do list for the next static/dynamic round."""
    pid = _pid(project)
    return _out({"unvalidated_sinks": _call("GET", f"/projects/{pid}/graph/unvalidated-sinks"),
                 "weak_findings": _call("GET", f"/projects/{pid}/graph/weak-findings")})


@mcp.tool()
@_served
def retrace_source_to_sink(project: str = "") -> str:
    """Candidate source→sink chains ReTrace derived from the binary's sources and sinks
    (low confidence until refined with a call site and evidence)."""
    return _out(_call("GET", f"/projects/{_pid(project)}/source-to-sink"))


# --------------------------------------------------------------------------- analysis helpers
@mcp.tool()
@_served
def retrace_record_dataflow(source: str, sink: str, function: str = "", callsite: str = "",
                            argument: str = "", validation_seen: bool = False,
                            confirmed_dynamic: bool = False,
                            evidence_refs: List[str] | None = None, project: str = "") -> str:
    """Persist a source→sink chain you established with real evidence (xref + decompiled
    caller, or a runtime observation) into the Evidence Graph. Not for the mere presence of a sink."""
    args = {"source": source, "sink": sink, "function": function, "callsite": callsite,
            "argument": argument, "validation_seen": validation_seen,
            "confirmed_dynamic": confirmed_dynamic, "evidence_refs": list(evidence_refs or [])}
    return _out(_call("POST", f"/projects/{_pid(project)}/agent-tools/record_dataflow",
                      {"args": args}))


@mcp.tool()
@_served
def retrace_exploitability(vuln_class: str, reachable: str = "unknown",
                           controllable: str = "unknown", project: str = "") -> str:
    """Exploitability verdict combining the bug class, the binary's missing mitigations (read
    from the project), reachability and attacker control. reachable/controllable: yes|no|unknown."""
    return _out(_call("POST", f"/projects/{_pid(project)}/agent-tools/exploitability",
                      {"args": {"vuln_class": vuln_class, "reachable": reachable,
                                "controllable": controllable}}))


@mcp.tool()
@_served
def retrace_methodology(query: str = "", vuln_class: str = "", k: int = 4,
                        project: str = "") -> str:
    """ReTrace's methodology library. With vuln_class: a hunting checklist for that class
    (command_injection, buffer_overflow, dll_hijack, weak_crypto, …). With query: passages from
    the built-in methodology and any books/notes in knowledge/, with source and page."""
    pid = _pid(project)
    if vuln_class:
        return _out(_call("POST", f"/projects/{pid}/agent-tools/vuln_checklist",
                          {"args": {"vuln_class": vuln_class}}))
    return _out(_call("POST", f"/projects/{pid}/agent-tools/consult_methodology",
                      {"args": {"query": query, "k": k}}))


@mcp.tool()
@_served
def retrace_raw_export(save_to: str, project: str = "") -> str:
    """Write the whole investigation as one Markdown document (target, findings, strings, imports,
    evidence, graph) and return its path - too large to return inline. Input for the reporter.

    save_to: a new file name such as 'raw-export.md', written under the project's exports folder
    (workspace/<project>/exports, or RETRACE_EXPORT_DIR). It must end in .md and must not exist:
    nothing is overwritten. It is unredacted project data and stays in the engagement folder.

    Needs `raw:export`, which the harness token does not hold (owner decision Q1): with it,
    ReTrace refuses this call (HTTP 403) and nothing is written. The analyst exports the raw
    dump from the ReTrace window (Reports & exports) instead."""
    path, refused = _export_path(_pid(project), save_to)
    if refused:
        raise ToolError(refused)
    data = _call("GET", f"/projects/{_pid(project)}/raw-export")
    if not isinstance(data, dict) or "markdown" not in data:
        raise ToolError("ReTrace's raw export answered without a document; nothing was written. "
                        "Retry once; if it repeats, export from the ReTrace window instead.")
    # The file is unredacted, and the harness can read any file it is pointed at, so the dump is
    # declared at its own class BEFORE it is written, and written only if the profile allows it.
    refused = _declare_dump(_pid(project), str(data["markdown"]))
    if refused:
        # This message is ours and carries no ReTrace data: raised as it is, not gated.
        raise ToolError(refused)
    try:
        # "x": never overwrite, and never follow a link planted at the final name.
        with open(path, "x", encoding="utf-8") as fh:
            fh.write(data["markdown"])
    except FileExistsError:
        raise ToolError(f"refused: {path} already exists; pass a new file name") from None
    return _out({"saved_to": path, "bytes": data.get("bytes")})


def _declare_dump(pid: str, markdown: str) -> str:
    """"" when the profile lets the unredacted dump be written where the harness can read it."""
    gateway = _gateway()
    if gateway is None:
        if _NO_GATEWAY[0] is _SETTINGS_UNREADABLE:
            return ("refused: the export was not written. ReTrace's settings file cannot be "
                    "read, so the dump cannot be classified. Fix settings.json, then retry.")
        return ("refused: the export was not written. The `reforge` package is not importable "
                "here, so the dump cannot be classified. Set REFORGE_PATH.")
    _redact, classify, _mask = gateway
    size = min(len(markdown), 50_000_000)
    why = _declare("retrace_raw_export.file", pid, classify(markdown).value, size, size, 0)
    if why:
        return (f"refused: the export was not written ({why}). The dump holds strings, "
                "decompiled code and evidence verbatim; the operating profile does not let it "
                "reach the harness.")
    return ""


#: Overrides the folder raw exports are written to (absolute path).
EXPORT_DIR_ENV = "RETRACE_EXPORT_DIR"


def _export_dir(pid: str) -> Optional[str]:
    """The engagement folder for exports: RETRACE_EXPORT_DIR, else <workspace>/<pid>/exports."""
    env = os.environ.get(EXPORT_DIR_ENV, "").strip()
    if env:
        env = os.path.expanduser(env)
        return os.path.realpath(env) if os.path.isabs(env) else None
    try:
        here = os.path.dirname(os.path.abspath(__file__))
        if here not in sys.path:
            sys.path.insert(0, here)
        from _reforge_locator import ensure_reforge

        root, _tried = ensure_reforge()
        if not root:
            return None
        from reforge import workspace

        return os.path.realpath(str(workspace.project_dir(pid) / "exports"))
    except SystemExit:
        # reforge refuses to load an unreadable settings.json with SystemExit; that must not end
        # this server. Said without the file's content.
        raise ToolError("refused: ReTrace's settings file cannot be read (ReTrace refuses to "
                        "load it and says why when it starts), so the project's export folder "
                        f"is unknown. Fix settings.json, or set {EXPORT_DIR_ENV} to an absolute "
                        "folder.") from None
    except Exception:  # noqa: BLE001 - a broken reforge must not take the server down
        return None


def _export_path(pid: str, save_to: str):
    """(absolute path, "") for a new Markdown file inside the export folder, else (None, why).

    The export holds target strings verbatim, one per line. Written to `~/.zshrc` it is a shell
    script the analyst runs at the next login, so the destination is confined and never replaced.
    """
    base = _export_dir(pid)
    if not base:
        return None, (f"refused: no export folder. Set {EXPORT_DIR_ENV} to an absolute folder, or "
                      "run this server next to ReTrace so the project workspace can be found.")
    name = (save_to or "").strip() or "raw-export.md"
    target = os.path.realpath(os.path.join(base, name))
    try:
        inside = os.path.commonpath([target, base]) == base and target != base
    except ValueError:
        inside = False
    if not inside:
        return None, (f"refused: {save_to!r} is outside the export folder {base}. Pass a file "
                      "name such as 'raw-export.md'; it is written there.")
    if not target.lower().endswith(".md"):
        return None, "refused: the export is Markdown; give the file name a .md extension"
    if os.path.lexists(target):
        return None, f"refused: {target} already exists; pass a new file name"
    os.makedirs(os.path.dirname(target), exist_ok=True)
    return target, ""


if __name__ == "__main__":
    mcp.run()
