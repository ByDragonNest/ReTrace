"""Per-conversation session state (a "project"): message history, investigation log,
findings, an event queue (drained by SSE), and pending approval futures.
Projects are persisted in SQLite and mirrored to JSON files for compatibility/export.
"""
import asyncio
import contextvars
import json
import math
import os
import re
import secrets
import stat
import time
import uuid
from pathlib import Path
from typing import Any

from . import config
from . import execution as _execution

# A project's stored tool outputs (`<project>/evidence/E-NNNN.txt`) are read and written without
# following a link (W3-3 security review): the evidence directory is opened with O_NOFOLLOW and
# the file relative to it, so a symlink or a hard link planted at E-NNNN.txt can neither make the
# raw route serve a file outside the project nor make a write land in one.
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_AT_SUPPORTED = bool(_NOFOLLOW and _DIRECTORY and os.open in os.supports_dir_fd
                     and os.replace in getattr(os, "supports_dir_fd", set()))


def _open_dir_nofollow(folder: Path) -> int:
    return os.open(str(folder), os.O_RDONLY | _DIRECTORY | _NOFOLLOW)


def open_evidence_file(folder: Path, name: str) -> int | None:
    """A read-only fd of `folder/name`, or None when either is a link, the file is not a
    regular file, or it has another hard link (st_nlink != 1). The caller closes the fd."""
    try:
        if _AT_SUPPORTED:
            dfd = _open_dir_nofollow(folder)
            try:
                fd = os.open(name, os.O_RDONLY | _NOFOLLOW, dir_fd=dfd)
            finally:
                os.close(dfd)
        else:                                    # no *at() calls (Windows): path checks only
            path = folder / name
            if folder.is_symlink() or path.is_symlink():
                return None
            fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
    except OSError:
        os.close(fd)
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        os.close(fd)
        return None
    return fd


def write_evidence_file(folder: Path, name: str, text: str) -> None:
    """Write `folder/name` as a new file: a temporary created with O_CREAT|O_EXCL|O_NOFOLLOW in
    the (unfollowed) directory, then renamed over `name`. A symlink or hard link planted at
    `name` is replaced, never written through. Raises OSError on failure."""
    tmp = f".{name}.{secrets.token_hex(6)}.tmp"
    data = text.encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | getattr(os, "O_BINARY", 0)
    if _AT_SUPPORTED:
        dfd = _open_dir_nofollow(folder)
        try:
            fd = os.open(tmp, flags, 0o600, dir_fd=dfd)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
            except BaseException:
                os.unlink(tmp, dir_fd=dfd)
                raise
            os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        finally:
            os.close(dfd)
        return
    if folder.is_symlink():
        raise OSError("the evidence directory is a link")
    fd = os.open(str(folder / tmp), flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.replace(str(folder / tmp), str(folder / name))


#: Longest application name kept (a file name; NTFS and ext4 stop at 255).
TARGET_NAME_MAX = 255
#: Uploads whose original name a project remembers (the oldest are forgotten first).
UPLOAD_NAMES_MAX = 200
#: Combining marks kept after one base character (a "zalgo" name stacks hundreds).
COMBINING_MAX = 2
#: Removed from a name: control, format (bidi, zero-width), private-use, surrogate and
#: unassigned code points, and line and paragraph separators.
_NAME_DROP = ("Cc", "Cf", "Co", "Cs", "Cn", "Zl", "Zp")


def clean_name(value: Any) -> str:
    """An uploaded file's name as one line of text: the last path component only, in NFC,
    without the `_NAME_DROP` categories, at most `COMBINING_MAX` combining marks per base
    character, whitespace collapsed, at most `TARGET_NAME_MAX` characters. "" when nothing is
    left. The name is the uploader's: the report and the SPA still escape it wherever they
    print it."""
    import unicodedata
    if not isinstance(value, str):
        return ""
    text = unicodedata.normalize("NFC", value.replace("\\", "/").rsplit("/", 1)[-1])
    kept: list[str] = []
    marks = 0
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in _NAME_DROP:
            continue
        if cat.startswith("M"):
            marks += 1
            if marks > COMBINING_MAX or not kept:
                continue
        else:
            marks = 0
        kept.append(ch)
    return " ".join("".join(kept).split())[:TARGET_NAME_MAX]


#: How much of a role's brief or the operator's message an approval card or a pause carries (W3-5).
REQUEST_TEXT_MAX = 300
#: The longest note an operator may give with an approval decision (`resolve_approval`).
APPROVAL_NOTE_MAX = 500
#: Single-agent run records a project keeps (`Session.agent_runs`), as many as role reports.
AGENT_RUNS_KEPT = 200
#: Pauses one role asks of the operator with no runtime progress in between (`runtime_progress`)
#: at which ReTrace stops asking (batch 29, owner Q1): that request is refused and the project's
#: runtime queue is blocked (`ledger.BLOCK_OPERATOR_UNREACHABLE`) until the operator retries,
#: runtime progress is made, or the analysis ends.
PAUSE_CAP = 3
#: Requests and debugger states a pause streak keeps, newest last.
PAUSE_STREAK_KEPT = 10
#: A request's text in a streak: the pause record's own ceiling (`agent.PAUSE_TEXT_MAX`).
PAUSE_STREAK_TEXT_MAX = 2000
_PAUSE_KINDS = ("process_ended", "operator_action")
#: Every word a streak's `states` can hold (`agent._pause_state`): the debugger's state as the
#: model last read it (x64dbg_state's and the wait tools' words, ReTrace's own reading), else
#: ReTrace's check of a claimed exit, else `not_checked` (nothing was read: an operator action).
#: Any other value is `unknown`.
PAUSE_STATES = ("running", "paused", "no_debuggee", "terminated", "terminated_confirmed",
                "timeout", "unrecognised", "unknown", "unchecked", "not_checked")
_STREAK_ROLE = re.compile(r"[a-z0-9_-]{1,64}")
#: Servers whose runtime evidence is progress on a pause (`runtime_progress`).
_PROGRESS_SERVERS = frozenset({"x64dbg", "frida"})


def _num(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return float(value)


def load_pause_streak(raw: Any) -> dict[str, Any] | None:
    """A stored pause streak in shape (`Session.pause_streak`), or None: the stored row is not
    trusted to be in shape, and what cannot be read is no streak."""
    if not isinstance(raw, dict):
        return None
    role, kind, count = raw.get("role"), raw.get("kind"), raw.get("count")
    if role is not None and not (isinstance(role, str) and _STREAK_ROLE.fullmatch(role)):
        return None
    if kind not in _PAUSE_KINDS or isinstance(count, bool) or not isinstance(count, int) \
            or count < 1:
        return None
    first_at, last_at = _num(raw.get("first_at")), _num(raw.get("last_at"))
    if first_at is None or last_at is None:
        return None
    states = [s for s in raw.get("states") or [] if s in PAUSE_STATES][-PAUSE_STREAK_KEPT:]
    requests = [{"at": _num(r.get("at")), "text": str(r.get("text") or "")[
        :PAUSE_STREAK_TEXT_MAX]} for r in raw.get("requests") or []
        if isinstance(r, dict) and _num(r.get("at")) is not None][-PAUSE_STREAK_KEPT:]
    return {"role": role, "kind": kind, "count": count, "first_at": first_at,
            "last_at": last_at, "states": states, "requests": requests}


def _runtime_inputs():
    from . import runtime_inputs
    return runtime_inputs


def runtime_progress(rec: dict[str, Any]) -> bool:
    """Whether an evidence record is runtime progress on a pause (batch 29): ReTrace's own
    verdict that a debugger or Frida call observed the target at runtime (`RUNTIME_FLAG`, a break
    hit, arguments read, a hooked call). A state read that says there is no debuggee is not."""
    from . import evidence as _evidence
    return (rec.get(_evidence.RUNTIME_FLAG) is True
            and _evidence.server_of(rec) in _PROGRESS_SERVERS)


def pause_streak_view(streak: Any) -> dict[str, Any] | None:
    """The streak as `pending` and `awaiting_reload` show it."""
    if not isinstance(streak, dict):
        return None
    return {k: (list(streak[k]) if isinstance(streak.get(k), list) else streak.get(k))
            for k in ("role", "kind", "count", "first_at", "last_at", "states", "requests")}


#: How much of a failed approved call's output its card and the export repeat (batch 29).
ERROR_LINE_MAX = 160


def first_line(text: Any) -> str:
    """The first non-blank line of a tool's output, whole, stripped ("" if there is none)."""
    return next((ln.strip() for ln in str(text or "").splitlines() if ln.strip()), "")


def error_line(text: Any) -> str:
    """The first non-blank line of a tool's output, at most ERROR_LINE_MAX characters. The
    caller passes text that is already redacted."""
    line = first_line(text)
    return line if len(line) <= ERROR_LINE_MAX else line[:ERROR_LINE_MAX - 1] + "…"


def pause_escalated(session: Any) -> bool:
    """One role asked the operator PAUSE_CAP times with no runtime progress in between: the
    operator is taken as unreachable for it (`ledger.runtime_block`)."""
    streak = getattr(session, "pause_streak", None)
    count = streak.get("count") if isinstance(streak, dict) else None
    return isinstance(count, int) and not isinstance(count, bool) and count >= PAUSE_CAP

#: The role whose agent loop is running in this task, set by `team.run_role` around the role's
#: loop and nowhere else (W3-8). A context variable, not `session.active_role` alone: an HTTP
#: request (the analyst's review, the external harness posting a finding) or a background job
#: that emits while a role runs is not that role's work, and runs in a context of its own.
ROLE_CONTEXT: "contextvars.ContextVar[str | None]" = contextvars.ContextVar(
    "reforge_role", default=None)
#: The events a role's work produces, tagged with `role` while it runs (W3-8): the SPA files each
#: tool card under the role that ran it. Every other event is as it was.
ROLE_TAGGED_EVENTS = frozenset({"tool_call", "tool_result", "evidence", "finding"})
#: A role's streamed text, tagged the same way. Live, the SPA files it under the role's block
#: (the block is open); replayed after a reopen, the transcript holds only the role's report, so
#: the tag is how the SPA tells the role's text from the lead's and leaves it out of the main
#: chat (FU-C1 follow-up).
ROLE_TEXT_EVENTS = frozenset({"assistant_delta", "assistant_end"})
#: The model's id for the tool call being dispatched in this task (`agent._dispatch`). A tool
#: event carries it as `tool_call_id`, and the transcript's tool item as `id`, so a tab that
#: reopens a project pairs the stream's replay with the card it already drew from the transcript
#: instead of drawing that call a second time. A background job's events (`job`) are not tagged:
#: the job is not the call it was started from.
TOOL_CALL_CONTEXT: "contextvars.ContextVar[str | None]" = contextvars.ContextVar(
    "reforge_tool_call", default=None)
TOOL_CALL_EVENTS = frozenset({"tool_call", "tool_result"})


def running_role(session: Any) -> str | None:
    """The name of the role whose loop is running in this task on `session`, or None (the
    single agent, the lead, or code outside the agent loop)."""
    name = ROLE_CONTEXT.get()
    role = getattr(session, "active_role", None)
    if not name or not isinstance(role, dict) or str(role.get("name") or "") != name:
        return None
    return name


#: The control events the investigation log records (`Session.log_control`, batch 31).
CONTROL_EVENTS = ("pause", "resume", "operator_message", "stop", "wrap_up", "escalation")
#: The structured fields a control row may carry, with their types (`Session.log_control`).
CONTROL_FIELDS: dict[str, type] = {"length": int, "resumes": bool, "pause_kind": str,
                                   "source": str}
#: Caps of a meta row's summary and a control row's detail.
LOG_SUMMARY_MAX = 200
LOG_DETAIL_MAX = 400


#: What a log entry or an approval card holds in place of an argument whose redaction failed.
ARGS_WITHHELD = "<withheld: it could not be redacted>"


def _withheld(args: Any) -> Any:
    """Argument names only, for when redaction fails: never the raw values."""
    if not isinstance(args, dict):
        return ARGS_WITHHELD
    return {str(k)[:60]: ARGS_WITHHELD for k in list(args)[:20]}


def _logged_args(args: Any, session: Any) -> Any:
    """A tool call's arguments as the investigation log keeps them (FU-C1 follow-up): every
    string leaf redacted like the live `tool_call` event. Withheld if the redaction fails."""
    try:
        from .agent import redacted_args
        return redacted_args(args if args is not None else {}, session)
    except Exception:  # noqa: BLE001 - a log entry never holds what could not be redacted
        return _withheld(args)


def _card_args(args: Any, session: Any, target_identity: dict[str, Any] | None,
               payload_keys: list[str] | None = None) -> Any:
    """An approval card's arguments (`agent.approval_card_args`). Withheld if it fails."""
    try:
        from .agent import approval_card_args
        return approval_card_args(args, session, target_identity, payload_keys=payload_keys)
    except Exception:  # noqa: BLE001 - a card never shows what could not be redacted
        return _withheld(args)


def _evidence_dedup_key(rec: dict[str, Any]) -> tuple:
    """What makes two evidence records the same record: the output's hash, who produced it, the
    tool and its source, and the call's location (the function and address the call asked
    about, as the host recorded them). Without the location, two calls with different addresses
    and identical output shared one id (batch 21)."""
    loc = rec.get("location")
    if isinstance(loc, dict) and loc:
        where = json.dumps({str(k): str(v) for k, v in loc.items()}, sort_keys=True)
    else:
        where = ""
    return (rec.get("hash"), rec.get("produced_by"), rec.get("tool_name"), rec.get("source"),
            where)


#: How many earlier ids a finding keeps (`Session.admit_finding`).
PREVIOUS_IDS_MAX = 16


class Session:
    def __init__(self, sid: str | None = None, name: str | None = None):
        self.id = sid or uuid.uuid4().hex[:12]
        self.name = name
        self.created = time.time()
        self.updated = self.created
        self.target_path: str | None = None       # binary under audit (drives always-on static analysis)
        self.static_done = False                     # static analysis already run for this target
        # Why that pass did not complete (`static_analysis.analyze_bounded` stopped it, or it
        # failed), else None: its empty result is then "not analysed", never "nothing found".
        self.static_stopped: str | None = None
        # The application's name as the analyst knows it (W3-4): the original file name of an
        # uploaded target (stored under a generated `A-....bin` name), None for a local path,
        # whose own file name is the name. The report cover and the Overview print it.
        self.target_name: str | None = None
        # {stored upload name: original file name} for this project's uploads, so setting an
        # uploaded file as the target can recover its name (`upload_name_for`).
        self.upload_names: dict[str, str] = {}
        # {file,format,arch,size,md5,sha256,import_count,mitigations}
        self.target_profile: dict[str, Any] | None = None
        self.mode = "auto"                           # analysis mode: auto | static | dynamic (prompt; static never runs the target)
        self.phase: str | None = None             # workflow phase manual override (None = auto)
        self.report_generated = False       # set once a report has been produced
        self.static_strings: list[str] = []
        self.static_imports: list[str] = []
        self.attack_surface: dict[str, Any] = {}   # dangerous sinks + input sources — leads, not findings
        # High-signal strings: persisted category overrides {string: category}. These are applied
        # (the string is actually MOVED to the target group) by the local LLM reassignment flow and
        # survive reload / are honoured by every strings consumer, not just the live UI session.
        self.string_overrides: dict[str, str] = {}
        self.messages: list[dict[str, Any]] = []           # neutral message history
        self.investigation_log: list[dict[str, Any]] = []
        self.findings: list[dict[str, Any]] = []
        self.evidence: list[dict[str, Any]] = []           # evidence objects (E-0001…)
        self.llm_usage: list[dict[str, Any]] = []          # per-call token/cost estimates
        self.artifacts: list[dict[str, Any]] = []          # uploaded artifacts (A-xxxx) registry
        # --- LLM-first and team mode ------------------------------------------------------------
        #: Deterministic analyzer output held for the model to review (finding_authority=llm). They
        #: become findings only when the model records them, or through the deterministic fallback.
        self.leads: list[dict[str, Any]] = []
        #: The call-site ledger's recorded outcomes (batch 22, `engine.ledger.record`): entry id
        #: -> {outcome, reason, evidence_refs, decided_by, updated_at, history}. The entries
        #: themselves are derived from the project's data on every read; only what the model or
        #: an analyst decided is stored.
        self.ledger_outcomes: dict[str, dict[str, Any]] = {}
        #: Checklists the model asked vuln_checklist for that ReTrace does not have (batch 23,
        #: `knowledge.note_miss`): the keys only, bounded; the raw export lists them.
        self.checklist_misses: dict[str, Any] = {"keys": {}, "malformed": 0, "dropped": 0}
        #: Loads of analyst library items in this project (batch 26, `library.note_use`): per
        #: item and version {kind, name, scope, version, sha256, count, roles, last}, bounded.
        #: The report lists the skills loaded; the Library view counts uses.
        self.library_usage: dict[str, Any] = {"loads": [], "dropped": 0}
        #: Transient: the list the running run (a single-agent turn, or a delegation) records
        #: its library loads in (`agent.note_library_load`); None outside a run.
        self._run_library: list[dict[str, Any]] | None = None
        self.agent_mode: str | None = None               # None = settings default (single|team)
        #: The project's override of the install's model settings (ADR 0009, D3), or None:
        #: {"operating_profile", "role_models", "role_fallbacks"}, each None when not overridden.
        #: Written by `PUT /api/projects/{pid}/model_settings` only; read through
        #: `role_models.effective(session)`. Sanitised on load (`load_model_settings`).
        self.model_settings: dict[str, Any] | None = None
        self.role_reports: list[dict[str, Any]] = []        # what each delegated role handed back
        #: One record per single-agent turn: when it started and the state of every catalogued
        #: MCP server then (`team.run_server_report`), so the report can state which tools a
        #: single-agent run did not have (`report_pt.analysis_coverage`). Team runs record theirs
        #: per role report.
        self.agent_runs: list[dict[str, Any]] = []
        self.role_threads: dict[str, list[dict[str, Any]]] = {}   # paused role conversations
        self.active_role: dict[str, Any] | None = None   # transient: role currently running
        self._ev_seq = 0
        self.loaded_tools: set = set()
        #: Load-or-use order of `loaded_tools`, oldest first. A local model's tool list is capped
        #: (`config.LOCAL_MAX_TOOLS`); the cap keeps the most recent, not the last alphabetically.
        #: A loaded tool missing from this list (set directly, or from an older project) counts
        #: as the oldest. Write through `note_tools` so the two stay in step.
        self.loaded_order: list[str] = []
        #: Transient, recomputed each turn (and per role): the tools the analysis mode needs
        #: (static: decompiler and xrefs; dynamic: debugger and decompiler), in priority order.
        #: The local cap keeps them ahead of anything older.
        self.mode_tools: list[str] = []
        #: Transient: what the latest search_tools call loaded. The local cap never drops it in
        #: the step that follows, because the model was just told it is callable.
        self.last_search: list[str] = []
        # Events. `events` is the backlog: what was emitted while no stream was attached (and what
        # tests read). Each attached stream gets its own queue through subscribe(), because one
        # shared queue has one consumer: with the project open in two tabs, each event went to
        # whichever tab's reader woke first, and the other tab sat on "Sending…" forever.
        self.events: asyncio.Queue = asyncio.Queue()
        self._subscribers: list[asyncio.Queue] = []
        self.pending: dict[str, asyncio.Future] = {}
        #: What each pending approval is for (tool, risk class), so a switch to static can deny
        #: the open cards of calls that would run the target (W2-16 R2).
        self.pending_meta: dict[str, dict[str, str]] = {}
        # --- decisions waiting for the analyst (W3-5); transient, never serialised -----------
        #: Each open approval as its card shows it (the `awaiting_approval` event's fields plus
        #: `requested_at`), keyed by id, so a tab that opens or reloads mid-turn can show the
        #: card again (`pending_view`). Dropped when the approval is answered, expires, or the
        #: turn is stopped; it cannot outlive the turn that waits on it.
        self.pending_info: dict[str, dict[str, Any]] = {}
        #: The pause for the operator (`wait_for_reload`) the last turn ended on, or None. Set when
        #: the pause is accepted, it outlives that turn on purpose: it is what the analyst has to
        #: act on. Cleared when a turn that confirms it starts (the resume button, a confirmation
        #: word, a kickoff; a typed instruction leaves it open, batch 29), on Stop, and by Stop
        #: and summarise.
        self.pending_reload: dict[str, Any] | None = None
        #: The pauses one role asked with no runtime progress in between (batch 29, owner Q1):
        #: {role, kind (the latest request's), count, first_at, last_at, states, requests}, or
        #: None. Persisted: a streak spans turns. Dropped on runtime progress (`add_evidence`,
        #: `ledger.record`), a mode change, and Stop and summarise.
        self.pause_streak: dict[str, Any] | None = None
        #: The inputs ReTrace gave the target at runtime (batch 30, `runtime_inputs`): the
        #: command line it set, the files it staged in the run folder and every run-class call
        #: with the input set it ran with. Persisted; the staged files' content never is.
        self.runtime_inputs: dict[str, Any] = _runtime_inputs().empty()
        #: Breakpoints ReTrace set in this project ({addr, tool, at}, batch 30), so one x64dbg
        #: kept from an earlier session is named as foreign. Persisted.
        self.runtime_breakpoints: list[dict[str, Any]] = []
        #: New input sets that reset a role's pause streak since its last runtime progress
        #: (owner Q2, batch 30): {role ("" for a single agent): count}, at most
        #: `runtime_inputs.NEW_INPUTS_CAP` each. Persisted: a streak spans turns.
        self.input_resets: dict[str, int] = {}
        #: Transient, set by POST .../wrap_up from its start until its turn ends: no other turn
        #: starts (`server._start_turn`), and no delegation and no tool runs
        #: (`agent._dispatch_call`).
        self.wrapping_up = False
        #: Transient: /api/stop came while POST .../wrap_up waited for the stopped turn, so the
        #: wrap-up makes no model call and shows ReTrace's summary.
        self.wrap_up_stopped = False
        #: Transient, for the turn a typed message started while a pause was open and the
        #: message was not a resume (batch 29, owner Q2): {"role", "kind", "roles"}, else None.
        #: No delegation to those roles runs in that turn (`team.run_role`).
        self.instruction_paused: dict[str, Any] | None = None
        #: Transient, for a turn that answers a pause (a confirmation, a kickoff, "Try once
        #: more"): the one role the operator confirmed. `delegate(resume=true)` to any other
        #: role is refused in that turn (`team.run_role`).
        self.confirmed_role: str | None = None
        # --- runtime plans (ADR 0008, `reforge/runtime_plan.py`); in-process, never serialised:
        # a plan ends with its turn, and a restart ends every one. A finished plan's record goes
        # to the investigation log, which is what survives.
        #: plan_id -> plan, the open one and the recent ones of this process.
        self.runtime_plans: dict[str, dict[str, Any]] = {}
        #: plan_id -> the future the proposing turn waits on for the operator's decision.
        self.plan_waiters: dict[str, asyncio.Future] = {}
        #: `plan_ended` events decided where nothing can be awaited, emitted by the next flush.
        self.plan_events: list[dict[str, Any]] = []
        #: Transient, set while a role runs (`team.run_role`): the lead's brief, redacted and cut.
        self.role_task: str | None = None
        #: Transient (W3-8): the tool-log length when the running role started.
        self._role_log_from: int | None = None
        #: Transient, set while a turn runs (`agent.run_turn`): the message that started it, cut.
        self.turn_request: str | None = None
        # --- ownership (slice P2-S1) -----------------------------------------------------
        # Who created the project, and who else may see it. Empty `owner` means a project from
        # before ownership existed: those stay visible to everyone who can read projects at all,
        # because retroactively locking an analyst out of their own work would be the wrong
        # failure. New projects always have an owner.
        self.owner: str = ""
        self.members: dict[str, str] = {}          # subject -> role name
        #: Row version this instance last saw. None until it has been loaded or saved once, which
        #: is why a brand-new project does not collide with itself on its first write.
        self._db_version: int | None = None
        self.busy = False
        self.task: asyncio.Task[Any] | None = None   # the running turn's Task (for Stop)
        self.awaiting_reload = False           # dynamic analysis: paused waiting for binary reload
        # --- per-turn agent state. Declared here rather than grown onto the instance by the agent,
        # so the type checker can see them and a typo in `agent.py` is an error, not a new attribute.
        self._call_counts: dict[str, int] = {}     # identical-call counter (anti-loop), reset per turn
        #: What started the running turn (batch 29, `agent.run_turn`): "kickoff", "resume" or
        #: "instruction"; "" outside a turn.
        self._turn_kind: str = ""
        #: The investigation log's length when the running turn started (`failed_in_turn`).
        self._turn_log_from: int = 0
        self._sent_tools: list[str] | None = None   # tool names sent in the current step
        #: Meta tools a local model loaded by name with search_tools, per role ("" = no role).
        self._meta_loaded: dict[str, set] = {}
        # --- wait_for_reload (W2-12, agent.probe_debuggee); transient, reset every turn.
        self._dbg_reading: dict[str, Any] | None = None   # the model's last debugger reading
        self._reload_unconfirmed: int = 0          # unconfirmed exit claims refused this turn
        # --- context shaping (W2-8, reforge/llm_context.py); transient, never serialised.
        self._ctx_budget: Any | None = None     # this step's llm_context.Budget
        #: Some tool output this agent's view did not show in full: read_evidence is offered.
        self._evidence_hidden: bool = False
        #: Per agent ("" or the role's name): (id of the message list, first message kept,
        #: context it was computed for). Where the view's cut was, so it moves in chunks.
        self._view_floor: dict[str, tuple] = {}
        #: {"key": "<provider>:<model>", "chars_per_token": rate} from a provider's own count.
        self._ctx_calibration: dict[str, Any] | None = None

    EVENT_BACKLOG_MAX = 5000      # emitted with no stream attached; oldest dropped beyond this
    EVENT_QUEUE_MAX = 2000        # per attached stream; a stalled tab loses old events, not new ones

    async def emit(self, kind: str, **data: Any) -> None:
        event = {"kind": kind, "ts": time.time(), **data}
        if (kind in ROLE_TAGGED_EVENTS or kind in ROLE_TEXT_EVENTS) and "role" not in event:
            name = running_role(self)
            if name:
                event["role"] = name
        if kind in TOOL_CALL_EVENTS and "tool_call_id" not in event and "job" not in event:
            call = TOOL_CALL_CONTEXT.get()
            if call:
                event["tool_call_id"] = call
        if not self._subscribers:
            if self.events.qsize() >= self.EVENT_BACKLOG_MAX:
                try:
                    self.events.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            await self.events.put(event)
            return
        for q in list(self._subscribers):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            q.put_nowait(event)

    def subscribe(self) -> "asyncio.Queue[dict[str, Any]]":
        """A queue that receives every event from now on. The first subscriber also gets the
        backlog, so a tab that opens mid-turn sees what the turn already said."""
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self.EVENT_QUEUE_MAX)
        if not self._subscribers:
            while not q.full():
                try:
                    q.put_nowait(self.events.get_nowait())
                except asyncio.QueueEmpty:
                    break
        self._subscribers.append(q)
        return q

    def unsubscribe(self, q: "asyncio.Queue[dict[str, Any]]") -> None:
        try:
            self._subscribers.remove(q)
        except ValueError:
            pass

    async def request_approval(self, tool: str, args: dict[str, Any], reason: str,
                               risk_class: str = "", consequence: str = "",
                               risk_level: str = "",
                               provenance: dict[str, Any] | None = None,
                               target_name: str = "",
                               target_identity: dict[str, Any] | None = None,
                               timeout: float | None = None,
                               card_args: Any = None,
                               payload_keys: list[str] | None = None,
                               decision: dict[str, Any] | None = None,
                               runtime_input: dict[str, Any] | None = None) -> bool | None:
        """Pause the turn until the operator decides: True approved, False denied, None when
        nobody answered within `timeout` seconds (W25-4). `card_args`: the arguments as the card
        shows them, when the caller made that copy (`agent.approval_card_args`); otherwise it is
        made here from `args`.

        The risk metadata travels with the event so the UI can present *informed* consent — which
        tool, which operation, on what target, why, and what approving it permits — instead of a
        bare Approve/Deny over a JSON blob. All three fields are optional and default to empty so
        older callers keep working unchanged. `provenance` says which model (and, in team mode,
        which role, briefed by the lead model) proposed the call (`agent.approval_provenance`).
        `target_name` is the binary's cleaned basename (`policy.card_basename`) when the call
        would run it unisolated; the card shows it in its own element. `target_identity` is what
        the host read from that file itself (`binary_identity.identify`: SHA-256 and, when the
        file carries one, its code-signing identity, unverified); never anything a model wrote.

        `timeout` (seconds; None or 0: no limit) bounds the wait for an unattended run. When it
        passes, the card is withdrawn (`approval_expired`), a late click finds nothing to answer
        (`resolve_approval` returns False) and the caller does not run the call.

        `decision`: a dict the caller passes to learn the operator's note (ARTEX "deny with a
        note"). When the operator answered, its `note` is set to what they typed with the
        decision (`resolve_approval`, cleaned and bounded), "" when they typed nothing. The
        note comes only from the operator's answer to this card, never from the call's
        arguments or from anything the target or a model wrote.

        `runtime_input` (batch 30): what a call that sets the debuggee's inputs would set (a
        command line, breakpoints to disable, a staged file), for its card.
        """
        if payload_keys is None:
            try:
                from .agent import declared_payload_args
                payload_keys = declared_payload_args(tool)
            except Exception:  # noqa: BLE001 - the always-payload names still apply
                payload_keys = []
        approval_id = uuid.uuid4().hex[:8]
        fut: asyncio.Future = asyncio.get_event_loop().create_future()
        self.pending[approval_id] = fut
        self.pending_meta[approval_id] = {"tool": tool, "risk_class": risk_class}
        limit = float(timeout) if timeout and float(timeout) > 0 else None
        requested_at = time.time()
        # `requested_at` rides on the event too: a tab compares it with the project's pending
        # list to tell the same request replayed from a newer one (W3-5).
        # The card shows the arguments redacted (`agent.approval_card_args`), as the call's
        # tool card does, with the file that will run named exactly; the caller runs the call
        # with its own arguments, never with these.
        card = {"approval_id": approval_id, "tool": tool,
                "args": (card_args if card_args is not None
                         else _card_args(args, self, target_identity, payload_keys)),
                "reason": reason,
                "risk_class": risk_class, "consequence": consequence, "risk_level": risk_level,
                "provenance": dict(provenance or {}),
                **({"target_name": target_name} if target_name else {}),
                **({"target_identity": dict(target_identity)} if target_identity else {}),
                # The tool's declared executing arguments (`agent.declared_payload_args`): the
                # SPA gives each its own row, as it does the names it always treats so.
                **({"payload_keys": [str(k) for k in payload_keys]} if payload_keys else {}),
                **({"expires_in_s": int(limit)} if limit else {}),
                **({"runtime_input": runtime_input} if runtime_input else {}),
                "requested_at": requested_at,
                **self.requester()}
        self.pending_info[approval_id] = {
            **card, **({"expires_at": requested_at + limit} if limit else {})}
        try:
            await self.emit("awaiting_approval", **card)
            if limit is None:
                answer = bool(await fut)
            else:
                try:
                    answer = bool(await asyncio.wait_for(fut, limit))
                except asyncio.TimeoutError:
                    await self.emit("approval_expired", approval_id=approval_id, tool=tool)
                    return None
            if decision is not None:
                decision["note"] = str((self.pending_meta.get(approval_id) or {}).get("note")
                                       or "")
            return answer
        finally:
            self.pending.pop(approval_id, None)
            self.pending_meta.pop(approval_id, None)
            self.pending_info.pop(approval_id, None)

    def requester(self) -> dict[str, Any]:
        """Who is asking, for an approval card or a pause (W3-5): `role`, the running role's
        name (None for the single agent), and `role_task`, what it is working on: the lead
        model's brief for a role, the operator's own message for the single agent."""
        role = self.active_role or {}
        name = str(role.get("name") or "") or None
        task = self.role_task if name else self.turn_request
        return {"role": name, "role_task": (str(task)[:REQUEST_TEXT_MAX] if task else None)}

    def pending_view(self) -> dict[str, Any]:
        """The decisions waiting for the analyst (W3-5), newest first: the open approvals as
        their cards show them, with the time left recomputed now, and the pause the last turn
        ended on (or None). `as_of` is the server's clock when the list was read: an approval a
        tab holds that is older than that and not listed has been answered or withdrawn. Batch
        29: `pause_streak`, the repeated pause (or None)."""
        now = time.time()
        approvals = []
        for approval_id, info in list(self.pending_info.items()):
            fut = self.pending.get(approval_id)
            if fut is None or fut.done():
                continue                     # answered or withdrawn; its waiter has not run yet
            row = dict(info)
            expires_at = row.pop("expires_at", None)
            if expires_at is not None:
                row["expires_in_s"] = max(0, int(expires_at - now))
            approvals.append(row)
        approvals.sort(key=lambda r: r.get("requested_at") or 0, reverse=True)
        return {"approvals": approvals,
                "reload": dict(self.pending_reload) if self.pending_reload else None,
                "pause_streak": pause_streak_view(self.pause_streak),
                "as_of": now}

    def clear_pending(self, *, pause: bool = False) -> list[str]:
        """Stop (W3-5): withdraw every open approval, so a late click finds nothing to answer.
        Returns the withdrawn approval ids: only those still open, never one already answered
        whose waiter has not run yet. `pause`: also drop the pause the last turn ended on (only
        when Stop actually cancelled a turn; a Stop with nothing running leaves it waiting)."""
        withdrawn = []
        for approval_id, fut in list(self.pending.items()):
            if fut.done():
                continue
            fut.cancel()
            withdrawn.append(approval_id)
        self.pending_info.clear()
        if pause:
            self.pending_reload = None
        return withdrawn

    def deny_pending(self, predicate) -> list[str]:
        """Deny every open approval whose metadata satisfies `predicate`; returns their ids."""
        denied = []
        for approval_id, meta in list(self.pending_meta.items()):
            if predicate(meta) and self.resolve_approval(approval_id, False):
                denied.append(approval_id)
        return denied

    def resolve_approval(self, approval_id: str, approved: bool, note: str = "") -> bool:
        """Answer an open approval. `note`: the operator's optional plain-text note with the
        decision ("wrong address, use 0x...", "launch the target first"), which the waiting
        call hands to the model as the operator's words (`request_approval`'s `decision`).
        Control and invisible format characters are dropped, whitespace is collapsed to single
        spaces, and it is cut to `APPROVAL_NOTE_MAX` characters."""
        fut = self.pending.get(approval_id)
        if fut and not fut.done():
            import unicodedata
            text = "".join(ch if unicodedata.category(ch)[0] != "C" else " "
                           for ch in str(note or ""))
            text = " ".join(text.split())[:APPROVAL_NOTE_MAX].strip()
            if text and approval_id in self.pending_meta:
                self.pending_meta[approval_id]["note"] = text
            fut.set_result(approved)
            # Off the list now, not when the waiting turn next runs: a tab that reads the project
            # right after deciding must not be shown the card again (W3-5).
            self.pending_info.pop(approval_id, None)
            return True
        return False

    def log_tool(self, tool: str, args: dict[str, Any], result: str,
                 is_error: bool, approved: bool | None,
                 duration_ms: float | None = None, refused: str | None = None,
                 produced_by: str | None = None, pasted: bool = False,
                 truncated: bool = False, redacted_args: Any = None,
                 plan_id: str | None = None) -> None:
        """Record one tool call. `duration_ms` is the time the tool itself took (not the wait for
        an operator's approval), when the caller measured it. `refused` names the rule that
        stopped the call before anyone was asked (`static_mode`, `denial_limit`): no operator
        decided, so `approved` is None, and the call did not run. `produced_by="bridge"` marks a
        call an external harness ran and posted, `pasted` output the analyst pasted
        (`manual:<label>`); neither is ReTrace's own observation (ADR 0007), which the workflow
        reads (W2-16 R1/R5). `truncated`: the host cut the output at its ceiling and did not
        keep the rest (`mcp_host`, the result's `truncated`), the marker report readiness reads
        (W3-4).

        `args` is stored redacted (`agent.redacted_args`, as the call's tool card shows it): the
        log is read only to show and export the call (Tool log, palette, raw export). The tool
        ran with the model's own arguments, and the model's history keeps them.
        `redacted_args`: that copy, when the caller already made it (the agent's gated call).
        `plan_id`: the runtime plan the call ran under without its own card (ADR 0008); no
        operator decided this call, so `approved` is None."""
        entry = {
            "ts": time.time(), "tool": tool,
            "args": redacted_args if redacted_args is not None else _logged_args(args, self),
            "result_preview": (result or "")[:500], "is_error": is_error, "approved": approved,
        }
        if refused:
            entry["refused"] = str(refused)
        if produced_by:
            entry["produced_by"] = str(produced_by)
        if pasted:
            entry["pasted"] = True
        if truncated:
            entry["truncated"] = True
        if plan_id:
            entry["plan_id"] = str(plan_id)
        role = running_role(self)
        if role:
            entry["role"] = role                  # which role ran it, in team mode (W3-8)
        if duration_ms is not None:
            try:
                entry["duration_ms"] = max(0, int(round(float(duration_ms))))
            except (TypeError, ValueError, OverflowError):
                pass
        self.investigation_log.append(entry)

    def log_meta(self, tool: str, summary: str) -> None:
        """Record one call of a ReTrace tool that is not an MCP call (search_tools, add_finding,
        read_evidence, delegate, ...): `{"kind": "meta", "tool", "role"?, "step", "summary"}`
        (batch 31, A3). In the owner's third run about 230 model steps called only these and
        appeared in no export row. `summary` is ReTrace's one line about the outcome, built from
        ids and counts, never the model's text or a tool's content. Not a tool call: every
        count of tool calls skips it (`runtime_plan.is_record`)."""
        step = getattr(self, "_step", 0)
        entry: dict[str, Any] = {
            "ts": time.time(), "kind": "meta", "tool": str(tool),
            "step": step if isinstance(step, int) and not isinstance(step, bool) else 0,
            "summary": " ".join(str(summary or "").split())[:LOG_SUMMARY_MAX]}
        role = running_role(self)
        if role:
            entry["role"] = role                  # absent for the lead and a single agent
        self.investigation_log.append(entry)

    def log_control(self, event: str, detail: str, role: str | None = None,
                    **fields: Any) -> None:
        """Record an operator or control event (batch 31, A3): `{"kind": "control", "event",
        "detail"}` plus `role` when one is concerned and the structured `fields` of
        CONTROL_FIELDS (`length` and `resumes` of an operator message, `pause_kind` of a pause,
        a resume or an escalation, `source` of a wrap-up's summary). `event` is one of
        CONTROL_EVENTS; `detail` is a string: ReTrace's own wording, or a role's pause request
        redacted and capped by the caller. An operator's text is never in it."""
        if event not in CONTROL_EVENTS:
            raise ValueError(f"unknown control event {event!r}")
        entry: dict[str, Any] = {"ts": time.time(), "kind": "control", "event": event,
                                 "detail": " ".join(str(detail or "").split())[:LOG_DETAIL_MAX]}
        if role:
            entry["role"] = str(role)
        for key, value in fields.items():
            if not isinstance(value, CONTROL_FIELDS[key]) or (
                    isinstance(value, bool) and CONTROL_FIELDS[key] is int):
                raise ValueError(f"control field {key!r} must be {CONTROL_FIELDS[key].__name__}")
            entry[key] = value
        self.investigation_log.append(entry)

    def add_evidence(self, ev: dict[str, Any], raw_full: str | None = None,
                     store_over: int = 2000) -> str:
        """Store an evidence record, returning its stable ID. Dedups by content hash. Raw outputs
        longer than `store_over` characters are written under the project's workspace and
        referenced (not kept in the prompt); the agent lowers it to the cap the model was shown,
        so read_evidence can always read what a cut left out."""
        from . import evidence as _evidence

        # The runtime flag is the HOST's verdict on its own tool output (ADR 0007 §3): never
        # true for a record the host did not produce, recomputed on the full output when it is
        # given, and completed with the project's target for target-bound checks (a triaged
        # crash must be a crash of THIS target, not of /usr/bin/false).
        built_by_make = isinstance(ev, _evidence.EvidenceRecord)
        ev = dict(ev)
        flag = _evidence.RUNTIME_FLAG
        if ev.get("produced_by") != _evidence.PRODUCED_BY_HOST:
            ev[flag] = False
        elif raw_full is not None:
            ev[flag] = _evidence.runtime_observation(ev, raw_full, target=self.target_path)
        elif built_by_make and not _evidence.needs_target(ev):
            ev[flag] = ev.get(flag) is True          # computed by make() on the full output
        elif not ev.get("truncated"):
            # The excerpt IS the full output: recompute (a hand-built dict's own flag is ignored).
            ev[flag] = _evidence.runtime_observation(ev, None, target=self.target_path)
        else:
            ev[flag] = False                         # nothing complete to check it against
        # The identity of the image the tool ran (P1-1) follows the same rule: the host's own
        # reading of the server's header, never a value the caller put on the dict.
        ident_key = _evidence.IDENTITY_FIELD
        if ev.get("produced_by") != _evidence.PRODUCED_BY_HOST:
            ident = None
        elif raw_full is not None:
            ident = _evidence.runtime_identity(ev, raw_full)
        elif built_by_make:
            ident = ev.get(ident_key)                # computed by make() on the full output
        elif not ev.get("truncated"):
            ident = _evidence.runtime_identity(ev, None)
        else:
            ident = None
        ev.pop(ident_key, None)
        if ident is not None:
            ev[ident_key] = ident
        h = ev.get("hash")
        if h:
            # Dedup only within the same producer and tool. Matching on the output hash alone let
            # an external agent pre-post output it could predict (a decompilation) under a runtime
            # tool's name; the host's later call then got that record's id back, and with it a
            # runtime label it never earned (ADR 0007 §1, §3). A host call always gets a host
            # record of its own tool; a bridge record stays a bridge record.
            # And only for the same call (batch 21): two debugger reads at different addresses
            # can print the same bytes, and keyed on the output alone the second got the first's
            # id, so a citation named the wrong address. The call's arguments the host records
            # (`location`: the function and address asked about) are part of the key.
            same = _evidence_dedup_key(ev)
            for e in self.evidence:
                if _evidence_dedup_key(e) == same:
                    return e["id"]
        self._ev_seq += 1
        eid = f"E-{self._ev_seq:04d}"
        rec = {"id": eid, "ts": time.time(), **ev}
        # Kept whenever the excerpt cannot hold it all (W3-3: an output of 1,501 to 2,000
        # characters was cut to its excerpt and its rest was lost).
        if raw_full and len(raw_full) > min(_evidence.EXCERPT_CAP, max(0, int(store_over))):
            try:
                from . import workspace
                d = workspace.project_dir(self.id) / "evidence"   # refuses a deleted project
                d.mkdir(parents=True, exist_ok=True)
                p = d / f"{eid}.txt"
                write_evidence_file(d, p.name, raw_full)
                if workspace.is_deleted(self.id):
                    # Deleted while this was being written: do not leave it behind.
                    p.unlink(missing_ok=True)
                else:
                    rec["raw_ref"] = str(p)
            except Exception:
                pass
        self.evidence.append(rec)
        if runtime_progress(rec) and not any(
                e.get("hash") == rec.get("hash") and runtime_progress(e)
                for e in self.evidence[:-1]):
            # Runtime progress (batch 29), an observation no earlier one made: the operator's
            # last step did something, so the pauses asked before it no longer count, and the
            # block they set lifts now. The new input sets counted since start again (batch 30).
            self.pause_streak = None
            self.input_resets = {}
        return eid


    def note_agent_run(self, servers: list[dict[str, Any]],
                       step_limit: int | None = None) -> None:
        """Record the start of a single-agent turn and the state of each MCP server then
        (`team.run_server_report`: server, state, tools, a fixed reason), and the step limit the
        run has when given (0: none). Kept to the last `AGENT_RUNS_KEPT`."""
        rows = [{"server": str(r.get("server") or ""), "state": str(r.get("state") or "unknown"),
                 "tools": int(r.get("tools") or 0), "reason": str(r.get("reason") or "")}
                for r in servers or [] if isinstance(r, dict) and r.get("server")]
        run: dict[str, Any] = {"ts": time.time(), "mode": "single", "servers": rows}
        if step_limit is not None:
            run["step_limit"] = max(0, int(step_limit))
        self.agent_runs.append(run)
        del self.agent_runs[:-AGENT_RUNS_KEPT]

    def note_tools(self, qualifieds) -> None:
        """Load `qualifieds` (or mark them used): they become the most recent, in the given order."""
        names = [q for q in (qualifieds or []) if q]
        if not names:
            return
        self.loaded_tools.update(names)
        fresh = set(names)
        self.loaded_order = [q for q in self.loaded_order if q not in fresh]
        for q in names:
            if q not in self.loaded_order:
                self.loaded_order.append(q)

    def add_llm_usage(self, entry: dict[str, Any]) -> None:
        """Store a per-model-call usage/cost estimate for this investigation."""
        if entry:
            self.llm_usage.append(entry)

    # ---- the usage journal ---------------------------------------------------------------
    # The project row is written at the end of a turn. A crash mid-turn, or a StaleWrite at its
    # end, used to lose the turn's usage rows, so after a restart the spend ceiling allowed the
    # same spend again. Every metered row (`llm_cost.MeteredCall`, keyed by `call_id`) is also
    # appended, fsynced, to `<state>/usage/<pid>.jsonl` when it is opened, settled or dropped.
    #
    # The journal is a trust input to the ceiling, so it lives in the state directory, which no
    # tool can write (the project workspace is: a tool given an output directory there could
    # plant lines), it is deleted with the project (`remove_project_mirror`), and replay
    # (`_replay_usage_journal`) never lowers what the stored row says: a `drop` only removes a row
    # the store does not hold or holds as provisional, a journal row never replaces a settled
    # one, and an appended row must pass `llm_cost.journal_row` (fixed keys, checked values). It
    # is read from its tail, at most `_JOURNAL_MAX_BYTES`. It is not truncated on a project write:
    # a write in a worker thread could race an append; it is two short lines per model call.
    USAGE_JOURNAL = "usage.jsonl"   # the file name; a file of that name in the workspace is ignored
    _JOURNAL_MAX_BYTES = 16 * 1024 * 1024
    _JOURNAL_MAX_LINE = 64 * 1024

    @staticmethod
    def usage_journal_path(pid: str):
        """`<state>/usage/<pid>.jsonl`, or None for an id outside the project-id grammar."""
        from pathlib import Path

        from . import workspace

        if not workspace.is_project_id(pid):
            return None
        return Path(config.STATE_ROOT) / "usage" / f"{pid}.jsonl"

    def journal_usage(self, op: str, row: dict[str, Any]) -> None:
        """Append one usage event (`open`, `settle`, `drop`) for the row's `call_id`. Never
        raises: accounting must not take a model call down."""
        if (not isinstance(row, dict) or not row.get("call_id")
                or op not in ("open", "settle", "drop")):
            return
        try:
            import os

            from . import workspace

            path = self.usage_journal_path(self.id)
            if path is None or workspace.is_deleted(self.id):
                return
            from . import state_perms

            state_perms.private_dir(path.parent)
            line = json.dumps({"op": op, "call_id": row["call_id"], "row": row},
                              ensure_ascii=False, default=str) + "\n"
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
        except Exception as exc:  # noqa: BLE001
            import logging

            logging.getLogger("reforge.session").warning(
                "usage journal write failed for project %s (%s)", self.id, type(exc).__name__)

    def _read_usage_journal(self) -> dict[str, dict[str, Any] | None]:
        """The last event per call id, from the journal's tail (bounded): a row, or None for a
        drop. Lines that are torn, oversized or not an event are skipped."""
        import logging

        path = self.usage_journal_path(self.id)
        latest: dict[str, dict[str, Any] | None] = {}
        if path is None or not path.is_file():
            return latest
        size = path.stat().st_size
        with open(path, "rb") as fh:
            if size > self._JOURNAL_MAX_BYTES:
                logging.getLogger("reforge.session").warning(
                    "usage journal of project %s is %d bytes; only its last %d are read",
                    self.id, size, self._JOURNAL_MAX_BYTES)
                fh.seek(size - self._JOURNAL_MAX_BYTES)
                fh.readline(self._JOURNAL_MAX_LINE + 1)      # a partial first line
            read = 0
            while read < self._JOURNAL_MAX_BYTES:
                raw = fh.readline(self._JOURNAL_MAX_LINE + 1)
                if not raw:
                    break
                read += len(raw)
                if len(raw) > self._JOURNAL_MAX_LINE:
                    while raw and not raw.endswith(b"\n") and read < self._JOURNAL_MAX_BYTES:
                        raw = fh.readline(self._JOURNAL_MAX_LINE + 1)     # skip the rest
                        read += len(raw)
                    continue
                try:
                    ev = json.loads(raw.decode("utf-8"))
                except ValueError:
                    continue                     # a line torn by the crash itself
                if not isinstance(ev, dict):
                    continue
                cid, op = ev.get("call_id"), ev.get("op")
                if not isinstance(cid, str) or op not in ("open", "settle", "drop"):
                    continue
                latest[cid] = None if op == "drop" else ev.get("row")
        return latest

    def _replay_usage_journal(self) -> int:
        """Bring `llm_usage` up to date with the journal; returns the rows added or changed."""
        from .llm_cost import journal_row

        try:
            latest = self._read_usage_journal()
        except Exception:  # noqa: BLE001 - a journal that cannot be read changes nothing
            return 0
        changed = 0
        by_id = {r.get("call_id"): r for r in self.llm_usage
                 if isinstance(r, dict) and r.get("call_id")}
        dropped = set()
        for cid, raw in latest.items():
            current = by_id.get(cid)
            if raw is None:
                # Only what the store does not hold as settled: a journal must not erase spend.
                if current is None or current.get("provisional"):
                    dropped.add(cid)
                continue
            row = journal_row(raw)
            if row is None or row["call_id"] != cid:
                continue
            if current is None:
                self.llm_usage.append(row)
                changed += 1
            elif current.get("provisional") and not row.get("provisional"):
                current.clear()                  # the call was settled after the last write
                current.update(row)
                changed += 1
        if dropped:
            before = len(self.llm_usage)
            self.llm_usage = [r for r in self.llm_usage
                              if not (isinstance(r, dict) and r.get("call_id") in dropped)]
            changed += before - len(self.llm_usage)
        return changed

    def usage_summary(self) -> dict[str, Any]:
        try:
            from .llm_cost import summarize
            return summarize(self.llm_usage)
        except Exception:
            return {"calls": len(getattr(self, "llm_usage", []) or [])}

    def add_finding(self, finding: dict[str, Any], *, origin: str = "human",
                    tool: str = "", tool_version: str = "") -> bool:
        """Admit a finding, or UPDATE an existing one with the same (title, location).

        Every write goes through `engine.intake.admit()`: structural validation, proof-field
        stripping, evidence-id resolution against this project's evidence store, ownership, the
        evidence gate, anti-false-positive rules, the status cap and risk scoring. Before this,
        those ran only when a report was rendered, so a finding could be *stored* claiming
        CONFIRMED with nothing behind it and only be corrected on the way out.

        `origin` decides how much of the candidate is trusted (ADR 0007). Raises
        `engine.intake.FindingRejected` for a structurally invalid candidate, and its subclass
        `EvidenceRequired` for a model's CONFIRMED claim with no cited tool evidence; in both
        cases nothing is stored and the caller is told why.

        Returns True if a brand-new finding was added, False if an existing one was updated.
        """
        return self.admit_finding(finding, origin=origin, tool=tool, tool_version=tool_version)[0]

    def admit_finding(self, finding: dict[str, Any], *, origin: str = "human",
                      tool: str = "", tool_version: str = "",
                      finding_id: str | None = None, model_role: str = "") -> tuple:
        """`add_finding`, returning `(added, record)`: the stored record itself.

        Intake normalises title and location (one line, control characters removed), so looking
        the record up again by the caller's raw strings can miss it; the agent reports the
        admission outcome to the model from this record.

        `finding_id` (batch 21): the stored finding to update, by its `id` (or an id it had
        before an update, `previous_ids`), so a model that rewords the title or refines the
        location updates the finding instead of forking a second one. An id no finding has falls
        back to (title, location), as without one.

        An update never makes a second record with another stored finding's (title, location)
        or id: such a write goes to that finding instead (admission decides what it may change
        there: a model's write on an analyst's finding is a dispute), and is refused if it would
        still collide.

        `model_role` (batch 31): the role of the model agent that wrote an `llm` candidate ("lead"
        for a team's lead, "single" for a single agent; "" when not known, the bridge). A write by
        another role on a role's finding that names another CWE family or another location
        (`intake.competes`) is a competing hypothesis: it is admitted as a new finding with
        `related_to` naming the one it competes with (or goes to the finding stored at its own
        title and location), instead of becoming a dispute on it.
        """
        from .engine import intake as _intake

        # Admission-owned: a candidate never says which ids a finding had.
        finding = {k: v for k, v in finding.items() if k != "previous_ids"}
        key = self._finding_key(finding)
        prior = self.finding_by_id(finding_id, key) if finding_id else None
        if prior is None:
            prior = next((f for f in self.findings if self._finding_key(f) == key), None)
        sha = (self.target_profile or {}).get("sha256", "") if self.target_profile else ""
        writer = _intake.model_writer(model_role) if origin == _intake.ORIGIN_LLM else ""
        related = ""
        if (prior is not None and _intake.cross_role(prior, origin, writer)
                and _intake.competes(prior, finding)):
            other = prior
            prior = next((f for f in self.findings
                          if f is not other and self._finding_key(f) == key), None)
            related = "" if prior is not None else str(other.get("id") or "")

        def admit(onto):
            return _intake.admit(finding, origin=origin, prior=onto, binary_sha256=sha, tool=tool,
                                 tool_version=tool_version, known_evidence=self.evidence,
                                 grounding=self.grounding_context(), writer=writer,
                                 related_to=related if onto is None else "")[0]
        admitted = admit(prior)
        if prior is not None:
            twin = self._twin(prior, admitted)
            if twin is not None:
                prior, admitted = twin, admit(twin)
                if self._twin(prior, admitted) is not None:
                    raise _intake.FindingRejected(
                        "this update would give the finding the title and location, or the id, "
                        "of another recorded finding", "finding_id")
        try:
            from . import findings as _fx
            _fx.enrich(admitted)          # legacy read-side fields the report still consumes
        except Exception:
            pass

        if prior is not None:
            old_id = str(prior.get("id") or "")
            previous = [str(x) for x in prior.get("previous_ids") or [] if isinstance(x, str)]
            prior.clear()
            prior.update(admitted)
            prior["validated"] = True     # touched by an explicit add (e.g. AI validation)
            if old_id and old_id != prior.get("id") and old_id not in previous:
                # The id follows the content: the id the model was given still finds it, after
                # a restart too (the record carries it).
                previous.append(old_id)
            if previous:
                prior["previous_ids"] = previous[-PREVIOUS_IDS_MAX:]
            return False, prior
        self.findings.append(admitted)
        return True, admitted

    def _twin(self, prior: dict[str, Any], admitted: dict[str, Any]) -> dict[str, Any] | None:
        """Another stored finding (not `prior`) that `admitted` would duplicate: the same
        (title, location), when the update changes them, or the same id. An update that keeps
        its (title, location) makes no new collision: a competing hypothesis (batch 31,
        `intake.competes`) can share them with the finding it competes with."""
        key, fid = self._finding_key(admitted), str(admitted.get("id") or "")
        moved = key != self._finding_key(prior)
        return next((f for f in self.findings
                     if isinstance(f, dict) and f is not prior
                     and ((moved and self._finding_key(f) == key)
                          or (fid and str(f.get("id")) == fid))),
                    None)

    def review_finding(self, record: dict[str, Any], *, decision: str, reason: str,
                       reviewer: str = "", reviewer_name: str = "",
                       evidence_ids: list[str] | None = None) -> dict[str, Any]:
        """An analyst's decision on a stored finding (W3-2), written through admission
        (`intake.review_finding`, or `intake.uncite_evidence` / `recite_evidence` for `uncite` /
        `recite`). `record` is the
        stored dict; it is updated in place. Returns the outcome (requested and stored status,
        and the gate's note when they differ). Raises `intake.FindingRejected` when the decision
        does not apply; nothing is changed then."""
        from .engine import intake as _intake

        if not any(f is record for f in self.findings):
            raise _intake.FindingRejected("the finding is not stored in this project", "finding")
        sha = (self.target_profile or {}).get("sha256", "") if self.target_profile else ""
        common = dict(known_evidence=self.evidence, binary_sha256=sha,
                      grounding=self.grounding_context())
        if decision in ("uncite", "recite"):
            act = _intake.uncite_evidence if decision == "uncite" else _intake.recite_evidence
            admitted, outcome = act(record, evidence_ids=evidence_ids or [], reason=reason,
                                    reviewer=reviewer, **common)
        else:
            admitted, outcome = _intake.review_finding(record, decision=decision, reason=reason,
                                                       reviewer=reviewer,
                                                       reviewer_name=reviewer_name, **common)
        try:
            from . import findings as _fx
            _fx.enrich(admitted)
        except Exception:
            pass
        record.clear()
        record.update(admitted)
        record["validated"] = True
        return outcome

    def grounding_context(self):
        """What the grounded review reads (W2-9): the target's image map, imports and attack
        surface. None when it cannot be built: the review is advice and never blocks a write."""
        try:
            from .engine import grounding as _grounding
            return _grounding.context_for_session(self)
        except Exception:  # noqa: BLE001
            return None

    @staticmethod
    def _finding_key(f: dict[str, Any]) -> tuple:
        # Normalised as intake stores them (one line, no control characters), so a candidate
        # whose title carries a newline updates the finding stored from it instead of adding a
        # second copy.
        from .engine.intake import _one_line
        return (_one_line(f.get("title") or "").lower(), _one_line(f.get("location") or "").lower())

    def finding_by_id(self, finding_id: Any, key: tuple | None = None) -> dict[str, Any] | None:
        """The stored finding whose `id` is `finding_id`, or None. Ids are derived from a
        finding's content, so two look-alikes can share one: the one with the (title, location)
        `key` then, else the latest. An id a finding had before an update (`previous_ids`, kept
        on the record by admission) finds it when no finding has that id now."""
        fid = str(finding_id or "")
        if not fid:
            return None
        found = [f for f in self.findings if isinstance(f, dict)]
        matches = [f for f in found if str(f.get("id")) == fid]
        if not matches:
            matches = [f for f in found if fid in (f.get("previous_ids") or [])]
        if not matches:
            return None
        if key is not None:
            same = [f for f in matches if self._finding_key(f) == key]
            if same:
                return same[-1]
        return matches[-1]

    def find_finding(self, title: str, location: str = "") -> dict[str, Any] | None:
        """The stored finding with this (title, location), as add_finding matches it."""
        key = self._finding_key({"title": title, "location": location})
        return next((f for f in self.findings if self._finding_key(f) == key), None)

    def record_upload(self, stored_name: str, original_name: Any) -> None:
        """Remember an upload's original file name under its stored name (W3-4)."""
        name = clean_name(original_name)
        if not stored_name or not name:
            return
        self.upload_names.pop(stored_name, None)
        self.upload_names[stored_name] = name
        while len(self.upload_names) > UPLOAD_NAMES_MAX:
            self.upload_names.pop(next(iter(self.upload_names)))

    def upload_name_for(self, path: Any, uploads_dir: Any) -> str | None:
        """The original name of `path` when it is one of this project's uploads (a file directly
        in `uploads_dir`), else None. One lookup for both ways in: a target uploaded through
        `/upload` (`upload_names`) and a file uploaded as an artifact (`artifacts`, whose record
        keeps `original_name`) and then set as the target."""
        try:
            p = Path(str(path))
            if p.parent.resolve() != Path(str(uploads_dir)).resolve():
                return None
        except (OSError, ValueError):
            return None
        name = self.upload_names.get(p.name)
        if name:
            return name
        for art in reversed(self.artifacts or []):
            if isinstance(art, dict) and art.get("name") == p.name:
                return clean_name(art.get("original_name")) or None
        return None

    SCHEMA = 1

    def to_dict(self) -> dict[str, Any]:
        self.updated = time.time()
        return {
            "schema": self.SCHEMA,
            "id": self.id, "name": self.name, "created": self.created, "updated": self.updated,
            "target_path": self.target_path, "static_done": self.static_done,
            "static_stopped": self.static_stopped,
            "target_name": self.target_name, "upload_names": dict(self.upload_names),
            "owner": self.owner, "members": dict(self.members),
            "target_profile": self.target_profile, "mode": self.mode,
            "phase": self.phase, "report_generated": self.report_generated,
            "static_strings": self.static_strings,
            "static_imports": self.static_imports,
            "attack_surface": self.attack_surface,
            "string_overrides": self.string_overrides,
            "messages": self.messages, "investigation_log": self.investigation_log,
            "findings": self.findings, "evidence": self.evidence, "ev_seq": self._ev_seq,
            "leads": self.leads, "ledger_outcomes": dict(self.ledger_outcomes or {}),
            "checklist_misses": self.checklist_misses,
            "library_usage": self.library_usage,
            "agent_mode": self.agent_mode,
            "model_settings": load_model_settings(self.model_settings),
            "role_reports": self.role_reports[-200:], "role_threads": self.role_threads,
            "pause_streak": load_pause_streak(self.pause_streak),
            "runtime_inputs": _runtime_inputs().load(self.runtime_inputs),
            "runtime_breakpoints": _runtime_inputs().load_breakpoints(self.runtime_breakpoints),
            "input_resets": _runtime_inputs().load_resets(self.input_resets),
            "agent_runs": self.agent_runs[-AGENT_RUNS_KEPT:],
            "llm_usage": self.llm_usage,
            "artifacts": self.artifacts,
            "loaded_tools": sorted(self.loaded_tools),
            "loaded_order": [q for q in self.loaded_order if q in self.loaded_tools],
            "meta_loaded": {str(k): sorted(str(n) for n in v)
                            for k, v in (self._meta_loaded or {}).items() if v},
        }

    def persist(self, *, check_version: bool = True) -> None:
        """Write the project. Raises db.StaleWrite when another writer got there first.

        `check_version=False` is for the caller that has decided to win - after showing the
        operator the conflict, or when reconciling. It is an argument rather than a separate
        method so the decision is visible at the call site.

        Refused for an id outside the project-id grammar (the mirror's file name is built from it),
        and skipped for a project this process has deleted: a turn, upload or job still holding
        the object must not write the row and the mirror back after the deletion.
        """
        from . import workspace

        if not workspace.is_project_id(self.id):
            raise ValueError(f"refusing to persist a project with an invalid id: {self.id!r}")
        if workspace.is_deleted(self.id):
            import logging

            logging.getLogger("reforge.session").warning(
                "not persisting project %s: it has been deleted", self.id)
            return
        payload = self.to_dict()
        try:
            from . import db

            expected = self._db_version if check_version and self._db_version is not None else None
            self._db_version = db.save_project(payload, expected_version=expected)
        except Exception as exc:
            # A stale write is a real answer and must reach the caller; anything else (a locked
            # database, a missing column) must not stop the JSON mirror from being written, which
            # is the copy that has always been the fallback.
            from . import db as _db

            if isinstance(exc, _db.StaleWrite):
                raise
        path = config.PROJECTS_DIR / f"{self.id}.json"
        # Atomic write: tmp file in the same dir, then os.replace (no partial/corrupt files).
        import os

        from . import state_perms

        tmp = path.with_suffix(".json.tmp")
        state_perms.write_private_text(tmp, json.dumps(payload, indent=2, default=str))   # 0600
        os.replace(tmp, path)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Session":
        s = cls(sid=d.get("id"), name=d.get("name"))
        s.created = d.get("created", s.created)
        s.updated = d.get("updated", s.created)
        s.target_path = d.get("target_path")
        s.static_done = d.get("static_done", False)
        stopped = d.get("static_stopped")
        s.static_stopped = stopped[:500] if isinstance(stopped, str) and stopped else None
        s.target_name = clean_name(d.get("target_name")) or None
        names = d.get("upload_names")
        s.upload_names = {str(k): clean_name(v) for k, v in names.items()
                          if isinstance(k, str) and clean_name(v)} \
            if isinstance(names, dict) else {}
        s.target_profile = d.get("target_profile")
        s.mode = _execution.normalise_mode(d.get("mode"))   # unknown or missing: static (W2-16)
        s.phase = d.get("phase")
        s.report_generated = d.get("report_generated", False)
        s.static_strings = d.get("static_strings", [])
        s.static_imports = d.get("static_imports", [])
        s.attack_surface = d.get("attack_surface", {})
        s.string_overrides = dict(d.get("string_overrides", {}) or {})
        s.messages = d.get("messages", [])
        s.investigation_log = d.get("investigation_log", [])
        # Projects written before write-time admission (slice P1-S1) hold findings in the legacy
        # shape. Bring them up to the canonical one on load so the rest of the application sees a
        # single model, rather than branching on "was this stored before or after the change".
        # Best-effort by design: a record that cannot be validated is kept and flagged, because
        # refusing to open an old project would be a worse failure than one visible marker.
        from .engine import intake as _intake
        sha = (s.target_profile or {}).get("sha256", "") if s.target_profile else ""
        s.owner = d.get("owner", "") or ""
        s.members = dict(d.get("members") or {})
        # The version as of this load. A save from this instance is then checked against it, so
        # two instances that loaded the same row cannot both write over each other.
        try:
            from . import db as _db

            s._db_version = _db.project_version(s.id)
        except Exception:
            s._db_version = None
        s.evidence = d.get("evidence", [])
        s.findings = [_intake.admit_legacy(f, binary_sha256=sha, known_evidence=s.evidence)
                      for f in d.get("findings", []) if isinstance(f, dict)]
        s.llm_usage = list(d.get("llm_usage", []) or [])   # replay must not touch the caller's list
        s._replay_usage_journal()          # rows the last project write did not carry
        s.artifacts = d.get("artifacts", [])
        s._ev_seq = d.get("ev_seq", len(s.evidence))
        s.loaded_tools = set(d.get("loaded_tools", []))
        # Deduplicated and limited to loaded tools. Names the current catalogue no longer has are
        # dropped when the agent next builds a tool list (agent.build_tools), not here: the
        # catalogue is not known at load time.
        s.loaded_order = list(dict.fromkeys(q for q in (d.get("loaded_order") or [])
                                            if isinstance(q, str) and q in s.loaded_tools))
        s.leads = list(d.get("leads", []) or [])
        # Only what `ledger.record` writes is kept (ids of the ledger's form, known outcomes and
        # deciders, bounded text): the stored row is not trusted to be in shape.
        from .engine import ledger as _ledger
        s.ledger_outcomes = _ledger.load_outcomes(d.get("ledger_outcomes"))
        from . import knowledge as _knowledge
        s.checklist_misses = _knowledge.load_misses(d.get("checklist_misses"))
        from . import library as _library
        s.library_usage = _library.load_usage(d.get("library_usage"))
        s.agent_mode = d.get("agent_mode")
        # The stored row is not trusted to be in shape: what cannot be read fails closed.
        s.model_settings = load_model_settings(d.get("model_settings"))
        s.role_reports = list(d.get("role_reports", []) or [])
        s.agent_runs = [r for r in (d.get("agent_runs") or []) if isinstance(r, dict)
                        ][-AGENT_RUNS_KEPT:]
        s.role_threads = dict(d.get("role_threads", {}) or {})
        s.pause_streak = load_pause_streak(d.get("pause_streak"))
        s.runtime_inputs = _runtime_inputs().load(d.get("runtime_inputs"))
        s.runtime_breakpoints = _runtime_inputs().load_breakpoints(d.get("runtime_breakpoints"))
        s.input_resets = _runtime_inputs().load_resets(d.get("input_resets"))
        # Names only: build_tools sends a loaded name only if this agent may use it.
        meta = d.get("meta_loaded")
        s._meta_loaded = ({str(k): {n for n in v if isinstance(n, str)}
                           for k, v in meta.items() if isinstance(v, list)}
                          if isinstance(meta, dict) else {})
        return s



MODEL_SETTINGS_KEYS = ("operating_profile", "role_models", "role_fallbacks")


def load_model_settings(raw: Any) -> dict[str, Any] | None:
    """A project's model settings override in shape, or None when there is none.

    Each of MODEL_SETTINGS_KEYS is None (not overridden) or a valid value. What is present and
    cannot be read fails closed, as the install's settings do (`settings.FAIL_CLOSED_VALUES`):
    an operating profile becomes `local_only`, a binding `{}` (every role inherits). Whether the
    binding holds under the profile is not decided here (the install may have changed since it
    was written): `GET /api/projects/{pid}/model_settings` reports it; at call time the model
    gateway refuses what the profile does not permit, a turn refuses a binding that mixes
    families outside hybrid, and a fallback of the other family is never used."""
    import logging

    from . import settings as _settings

    if not isinstance(raw, dict):
        return None
    out: dict[str, Any] = {k: None for k in MODEL_SETTINGS_KEYS}
    profile = raw.get("operating_profile")
    if profile is not None:
        if profile in _settings.OPERATING_PROFILES:
            out["operating_profile"] = profile
        else:
            logging.getLogger("reforge.session").warning(
                "a project's stored operating profile could not be read; it is local_only")
            out["operating_profile"] = _settings.FAIL_CLOSED_VALUES["operating_profile"]
    for key in ("role_models", "role_fallbacks"):
        value = raw.get(key)
        if value is None:
            continue
        if _settings.binding_problems(value, key):
            logging.getLogger("reforge.session").warning(
                "a project's stored %s could not be read; it binds nothing", key)
            out[key] = {}
        else:
            out[key] = _settings.normalise_binding(value)
    return out if any(v is not None for v in out.values()) else None


def install_model_settings() -> dict[str, Any]:
    """The install's model settings, in the shape of a project's override: the install's
    operating profile (`model_gateway.install_profile`, whatever project is bound now), the
    bindings as exported."""
    from . import model_gateway
    return {"operating_profile": model_gateway.install_profile(config).value,
            "role_models": dict(getattr(config, "ROLE_MODELS", None) or {}),
            "role_fallbacks": dict(getattr(config, "ROLE_FALLBACKS", None) or {})}


def effective_model_settings(session: Any) -> dict[str, Any]:
    """`role_models.effective(session)` (contract section 1): {"profile", "role_models",
    "role_fallbacks", "source": {"profile": "install"|"project", ...}}."""
    from . import role_models
    return role_models.effective(session)


def ownerless_projects_restricted() -> bool:
    """Whether a project with no owner is hidden from principals without `project:share`.

    Owner decision Q3 (2026-12-02). A project created before ownership existed has no owner. On
    the workstation profile there is one analyst, whose history it is: it stays visible to anyone
    who can read projects. On any other profile (`team`) it is visible only to a principal holding
    `project:share` until one of them assigns an owner (`POST /api/projects/{pid}/owner`): on a
    shared install "everyone who can read projects" is every analyst of every engagement. A profile
    this cannot read counts as shared."""
    return str(getattr(config, "DEPLOYMENT_PROFILE", "") or "") != "workstation"


def can_access(principal, session) -> bool:
    """Whether `principal` may see `session` at all.

    Access is granted by being the owner, by being named a member, or by holding a permission that
    is inherently cross-project (deleting or sharing any project implies seeing it). An ownerless
    project - created before ownership existed - is visible to anyone who can read projects on the
    workstation profile (the alternative is locking the analyst out of their own history on
    upgrade), and only to `project:share` holders on `team` (`ownerless_projects_restricted`).
    """
    from .identity import Permission

    if not principal.can(Permission.PROJECT_READ):
        return False
    owner = getattr(session, "owner", "") or ""
    if not owner:
        if ownerless_projects_restricted():
            return principal.can(Permission.PROJECT_SHARE)
        return True
    members = getattr(session, "members", {}) or {}
    if principal.subject == owner or principal.subject in members:
        return True
    # The harness works the local operator's projects on the operator's behalf (owner decision
    # Q1): it is its own subject in the audit trail, and sees what the operator sees.
    acts_for = getattr(principal, "acts_for", "") or ""
    if acts_for and (acts_for == owner or acts_for in members):
        return True
    return principal.can(Permission.PROJECT_DELETE) or principal.can(Permission.PROJECT_SHARE)

def remove_project_files(pid: str) -> dict[str, Any]:
    """Everything a deleted project keeps outside its database row, removed: run BEFORE the row.

    In order: the project is tombstoned (`workspace.mark_deleted`), so an upload, evidence write
    or persist still in flight cannot recreate anything; its jobs are cancelled and their persisted
    records removed; `workspace/<pid>/` and then its analyst library (`library.remove_project`)
    are removed, confined (`workspace.remove_project_dir`); and, when Neo4j sync is on, its graph
    nodes are deleted there.

    The caller deletes the row and the JSON mirror only when ``workspace_removed`` is true. When
    the files could not be removed the tombstone is lifted and the project is kept, whole, so the
    deletion can be retried; a row deleted first would have left the files with no project that
    could ever remove them. Used by the hard delete and `db.purge_expired`; never by the soft
    delete, which must keep all of it for `restore_project`.
    """
    from . import workspace
    from .job_manager import manager as _jobs

    out: dict[str, Any] = {"jobs_removed": 0, "workspace_removed": False, "files_removed": 0,
                           "bytes_removed": 0}
    if not workspace.is_project_id(pid):
        out["workspace_error"] = "not a project id; nothing removed"
        return out
    workspace.mark_deleted(pid)
    try:
        out["jobs_removed"] = _jobs.forget_project(pid)
    except Exception:                       # noqa: BLE001 - never block the file removal on jobs
        pass
    ws = workspace.remove_project_dir(pid)
    out.update(workspace_removed=ws["removed"], files_removed=ws["files_removed"],
               bytes_removed=ws["bytes_removed"])
    if ws.get("error"):
        out["workspace_error"] = ws["error"]
    if not ws["removed"]:
        workspace.unmark_deleted(pid)
        return out
    # The project's analyst library (batch 26, `library/project/<pid>/`), after the workspace:
    # the tombstone is still set, so no save can start (`library._project_guard`). If it cannot
    # go, the row is kept (`workspace_removed` false) and the deletion can be retried: removing
    # a workspace already gone succeeds.
    from . import library as _library
    lib = _library.remove_project(pid)
    if not lib["removed"]:
        out["workspace_removed"] = False
        out["workspace_error"] = f"the project's library could not be removed: {lib['error']}"
        workspace.unmark_deleted(pid)
        return out
    try:
        from . import neo4j_sync

        if neo4j_sync.is_enabled():
            out["graph_db"] = neo4j_sync.delete_project(pid)
    except Exception as exc:                # noqa: BLE001 - an external graph DB is best effort
        out["graph_db"] = {"ok": False, "error": str(exc)}
    return out


def remove_project_mirror(pid: str) -> None:
    """The JSON mirror, which `db.migrate_json_projects` would otherwise import back on the next
    start, resurrecting a deleted project."""
    from . import workspace

    if not workspace.is_project_id(pid):
        return
    # The usage journal (`Session.usage_journal_path`) goes with it.
    for path in (config.PROJECTS_DIR / f"{pid}.json", config.PROJECTS_DIR / f"{pid}.json.tmp",
                 Session.usage_journal_path(pid)):
        try:
            path.unlink()
        except OSError:
            pass


class SessionStore:
    def __init__(self):
        self._sessions: dict[str, Session] = {}
        try:
            from . import db
            db.init()
            db.migrate_json_projects(config.PROJECTS_DIR)
            bad = db.invalid_project_ids()
            if bad:
                import logging

                logging.getLogger("reforge.session").warning(
                    "%d stored project row(s) have an id that is not a valid project id and can "
                    "no longer be opened, deleted or purged through ReTrace: %s. Remove them by "
                    "hand (DELETE FROM projects WHERE id = ...) in %s, and the matching mirror "
                    "and workspace directory if any.",
                    len(bad), ", ".join(repr(b) for b in bad[:20]), db.db_file())
        except Exception:
            pass

    def create(self, name: str | None = None, owner: str = "") -> Session:
        s = Session(name=name)
        s.owner = owner or ""
        self._sessions[s.id] = s
        if name:                      # named projects exist on disk immediately
            s.persist()
        return s

    def list_projects_for(self, principal) -> list[dict[str, Any]]:
        """`list_projects()` filtered to what `principal` may see.

        A query against the `owner` column (migration 1), not a scan that loads and parses every
        project to find out who owns it. The filter lives here rather than in the route so no
        caller can forget it, and falls back to the scan when the column is not there yet.
        """
        from .identity import Permission

        if not principal.can(Permission.PROJECT_READ):
            return []
        restricted = ownerless_projects_restricted()
        # Someone who may delete or share ANY project sees all of them; that is what those
        # permissions mean, and filtering them out here would contradict the model. On `team`, an
        # ownerless project is the one exception: `project:share` only (`can_access`).
        if principal.can(Permission.PROJECT_SHARE) or (
                principal.can(Permission.PROJECT_DELETE) and not restricted):
            return self.list_projects()
        if not principal.can(Permission.PROJECT_DELETE):
            try:
                from . import db

                subjects = [s for s in (principal.subject,
                                        getattr(principal, "acts_for", "")) if s]
                return db.list_projects_owned_by(subjects, include_ownerless=not restricted)
            except Exception:
                # The query needs migration 1. If it is not applied - an old database, a failed
                # migration - fall back to the scan rather than showing the analyst nothing.
                pass
        # The scan, project by project: also the answer for `project:delete` without
        # `project:share` on `team`, which sees every owned project but no ownerless one.
        out = []
        for row in self.list_projects():
            session = self.get(row.get("id", ""))
            if session is None or can_access(principal, session):
                out.append(row)
        return out

    def get(self, sid: str) -> Session | None:
        """The live project `sid`, or None.

        None for an id outside the project-id grammar (an id is never a path: an absolute path,
        ``../projects/<pid>`` or an upper-case variant used to be read as a file and cached),
        for a project this process deleted, and for a soft-deleted project (`load`).
        """
        from . import workspace

        if not workspace.is_project_id(sid) or workspace.is_deleted(sid):
            return None
        if sid in self._sessions:
            try:
                from . import db

                if db.is_soft_deleted(sid):     # swept or marked while it was cached
                    return None
            except Exception:
                pass
            return self._sessions[sid]
        return self.load(sid)

    def load(self, sid: str) -> Session | None:
        """Load from the database, else from the JSON mirror. Never a soft-deleted project.

        The stored id must be `sid`: a payload naming another id is refused, never cached or saved
        under that other id (a forged mirror could otherwise take over another project's row).
        """
        from . import workspace

        if not workspace.is_project_id(sid) or workspace.is_deleted(sid):
            return None
        try:
            from . import db
            if db.is_soft_deleted(sid):
                return None                     # retention-swept: no uploads, no model calls
            d = db.load_project(sid)
            if isinstance(d, dict) and d:
                if d.get("id") != sid:
                    return None
                s = Session.from_dict(d)
                self._sessions[sid] = s
                return s
        except Exception:
            pass
        path = config.PROJECTS_DIR / f"{sid}.json"
        if not path.is_file():
            return None
        try:
            d = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(d, dict):
                raise ValueError("a project mirror is a JSON object")
        except Exception:
            # Corrupted/partial file: set it aside so it doesn't keep breaking, don't crash. Only
            # ever a file in PROJECTS_DIR, named by a well-formed id.
            try:
                path.rename(path.with_suffix(".json.corrupt"))
            except Exception:
                pass
            return None
        if d.get("id", sid) != sid:
            import logging

            logging.getLogger("reforge.session").warning(
                "ignoring the mirror %s: it names project %r", path.name, d.get("id"))
            return None
        d["id"] = sid
        s = Session.from_dict(d)
        self._sessions[sid] = s
        try:
            from . import db
            db.save_project(s.to_dict())
        except Exception:
            pass
        return s

    def list_projects(self) -> list[dict[str, Any]]:
        try:
            from . import db
            # The database answers even when it answers "none": the mirrors were imported at
            # start, and scanning them here would list soft-deleted projects the database hides.
            return db.list_projects()
        except Exception:
            pass
        out = []
        for path in config.PROJECTS_DIR.glob("*.json"):
            try:
                d = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            out.append({"id": d.get("id", path.stem), "name": d.get("name"),
                        "created": d.get("created"), "updated": d.get("updated"),
                        "findings": len(d.get("findings", [])),
                        "messages": len(d.get("messages", [])),
                        "usage": d.get("llm_usage", [])})
        out.sort(key=lambda p: p.get("updated") or 0, reverse=True)
        return out

    def override_profiles(self, skip=frozenset()) -> list[str]:
        """The operating profile each stored project's override sets
        (`role_models.project_profile`, a team install's `frontier` capped), projects without
        one left out, and those in `skip`. A project that cannot be read counts as `local_only`.
        Not a listing for any caller: what the harness gate needs to decide an answer that names
        no project under the narrowest profile in force (`server._harness_scope`)."""
        from . import role_models
        out: list[str] = []
        for row in self.list_projects():
            pid = str(row.get("id") or "") if isinstance(row, dict) else ""
            if not pid or pid in skip:
                continue
            try:
                session = self.get(pid)
                profile = role_models.project_profile(session) if session is not None else None
            except Exception:  # noqa: BLE001 - unreadable: the narrowest a project may be
                profile = "local_only"
            if profile:
                out.append(profile)
        return out

    def delete(self, sid: str) -> bool:
        return self.delete_with_report(sid)["deleted"]

    def delete_with_report(self, sid: str) -> dict[str, Any]:
        """Hard-delete a project: its workspace directory, jobs and graph-DB nodes first, then its
        row (and, by cascade, its fingerprint key) and its JSON mirror. Returns what was removed,
        for the audit record.

        This is the analyst's "delete this engagement", and at contract end an NDA usually means
        the client's binary and raw evidence must go with it, not only the database row. Nothing
        is removed for an id that is not a stored project, so a mistyped id can never remove a
        directory that is not a project's. When the files cannot be removed the project is kept
        (``deleted: false``) and the deletion can be retried. When the files were removed but the
        database row could not be deleted, the answer is ``deleted: false`` with a
        ``database_error`` reason (logged); the project stays listed and a retry deletes it. The
        reversible path is the retention sweep's soft delete (`db.sweep_expired`), which keeps everything for `db.restore_project`.
        """
        from . import db, workspace

        if not workspace.is_project_id(sid):
            return {"deleted": False}
        exists = (sid in self._sessions or (config.PROJECTS_DIR / f"{sid}.json").is_file())
        try:
            exists = exists or db.project_exists(sid)
        except Exception:
            pass
        if not exists:
            return {"deleted": False}
        report: dict[str, Any] = remove_project_files(sid)
        if not report["workspace_removed"]:
            report["deleted"] = False
            return report
        try:
            db.delete_project(sid)
        except Exception as exc:  # noqa: BLE001 - reported to the caller, never swallowed
            # The files are gone but the row is not: answering `deleted: true` would leave the
            # project's record (name, findings, evidence) in the database while the analyst was
            # told it was erased. The project is kept, without its files, and the tombstone is
            # lifted (like a failed file removal) so it can be opened and the deletion retried;
            # a retry finds no files and deletes the row.
            import logging

            logging.getLogger("reforge.session").error(
                "project %s: its files were removed but its database row could not be deleted "
                "(%s: %s); the deletion can be retried", sid, type(exc).__name__, exc)
            workspace.unmark_deleted(sid)
            report["deleted"] = False
            report["database_error"] = (f"the project's database record could not be deleted "
                                        f"({type(exc).__name__}); retry the deletion")
            return report
        self._sessions.pop(sid, None)
        remove_project_mirror(sid)
        try:
            from .engine import grounding as _grounding
            _grounding.clear_cache(sid)    # nothing parsed from the project's files is kept
        except Exception:  # noqa: BLE001
            pass
        try:
            from . import readiness as _readiness
            _readiness.forget(sid)         # nor its memoised report view (titles, evidence ids)
        except Exception:  # noqa: BLE001
            pass
        report["deleted"] = True
        # The deletion does not reach the pre-migration copies of the database (db.purge_expired).
        report["backups_not_purged"] = len(db.migration_backups())
        return report
