"""The call-site ledger and the runtime-check queue (batch 22, contract section 1).

In a real run the model looked at one benign call site again and again, refuted a real exec
lead as a "dead import", and never filed the overflow candidates it had named: nothing said
which call sites and leads were still open. The ledger is that list. Every dangerous sink call
site and every HIGH/CRITICAL lead is an entry, and every entry ends with an **outcome**
(`OUTCOMES`): still `open`, `needs_runtime`, `confirmed`, `refuted`, `blocked` (the check cannot
run, and why) or `not_applicable`.

Entries are computed from ReTrace's own data, never from a model's claim:

* **call sites** of the engine's sinks (`sinks.SINKS`): the host-produced Ghidra xref answers
  (`grounding.xref_answers`, the xref job's line reader), the CALL lines and decompiled calls in
  the other host Ghidra records (`rejection._line_sites`, the batch 21 reader), and the rows
  `llm_context.located_callsites` reads from the graph the xref job wrote;
* **leads**: a HIGH or CRITICAL finding that sits at no located call site, and a HIGH or
  CRITICAL pending lead of `session.leads`;
* the **findings** decide the engine's own outcome of the entry they cover.

Each entry's id is `C-` and 8 hex digits of a SHA-256 over (canonical sink or the lead's own
anchor, address or function): the same data gives the same id after a reload, and a finding
whose location names a call site the xref job locates later keeps the id the call site gets.

The engine's own outcome (`decided_by` "engine", or None for `open`):

* a finding at the entry decides it: CONFIRMED_DYNAMIC is `confirmed`, a rejection (not one the
  engine holds open, `rejection.FIELD`) is `refuted`, a HIGH/CRITICAL finding with static
  evidence only is `needs_runtime`; `decided_by` names who decided the finding's status (an
  analyst, the model, or the engine for an analyzer's);
* a call site no finding covers whose sink is a bounded copy (`BOUNDED_COPY`: the API takes the
  destination size and always terminates; antifp's overflow rule does not fire on it either) is
  `not_applicable`;
* everything else is `open`.

A recorded outcome (`record`, persisted in `session.ledger_outcomes`) replaces the engine's,
with two exceptions: an analyst's decision (recorded, or an analyst's decision on the finding)
is never replaced by the model's, and a runtime confirmation of the finding settles an entry the
model left `open` or `needs_runtime`.

The runtime queue (`runtime_queue`) is what the exploitability phase waits for: entries whose
outcome is `needs_runtime`, plus `open` entries linked to a HIGH/CRITICAL finding that is not
CONFIRMED_DYNAMIC and cites no runtime record ReTrace produced by running the target (batch 21:
such a record settles the lead). Each queued item says whether the whole project is blocked
(`runtime_block`: a static project, no runtime tool connected in the latest run, the operator's
denial of the latest runtime call, or ReTrace's target-state gate refusing it).

Bounded: at most MAX_CALLSITES call sites, MAX_LEADS pending leads and MAX_FINDINGS findings are
read, at most MAX_ENTRIES entries are listed (queued ones first), MAX_RECORDED outcomes are kept.
The derivation is memoised per project on a key of what it reads (evidence, findings, leads, the
xref graph), so the workflow can ask on every agent step. Nothing here calls a tool or a model.
"""
from __future__ import annotations

import hashlib
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Mapping
from typing import Any

from .. import evidence as _ev
from . import rejection as _rejection
from . import status as st

OUTCOMES = ("open", "needs_runtime", "confirmed", "refuted", "blocked", "not_applicable")
KINDS = ("callsite", "lead")
#: Who recorded an outcome, per `record` origin.
_DECIDER = {"llm": "llm", "human": "analyst"}

MAX_ENTRIES = 500
MAX_CALLSITES = 400
MAX_LEADS = 100
MAX_FINDINGS = 5000
MAX_RECORDED = 1000
MAX_RECORDS = 4000          # evidence records scanned for call sites
MAX_REASON = 300
MAX_REFS = 10
MAX_HISTORY = 10
MAX_FUNCTION = 128

#: Servers whose records are ReTrace running the target (batch 21): a debugger stop, a Frida
#: hook, a fuzz crash triage. An uploaded capture (procmon, tshark) is analysed, not run.
RUNTIME_SERVERS = ("x64dbg", "frida", "fuzz")
#: The bands whose leads the exploitability phase settles at runtime.
SETTLE_BANDS = ("CRITICAL", "HIGH")
#: `log_tool(refused=...)` of a debugger call the host's target-state gate refused (batch 21,
#: `agent._target_gate`; `report_pt.TARGET_STATE_REFUSED`).
TARGET_STATE_REFUSED = "target_state"
#: Copy APIs that bound the write by the destination size AND always terminate it. strncpy is
#: not one (it leaves the destination unterminated when the source fills it), strncat neither
#: (its count is what is appended, not the room left), memcpy/memmove/CopyMemory take the copy
#: length. antifp's overflow rule (`antifp.UNBOUNDED_COPY`) fires on none of these two.
BOUNDED_COPY = frozenset({"lstrcpyn", "strlcat"})

# --------------------------------------------------------------------------- fixed wording
#: Engine reasons (fixed wording; an E- id ReTrace issued is the only value in them).
R_CALLSITE_OPEN = "located call site: no finding covers it yet"
R_BOUNDED = ("bounded copy API: the call passes the destination size and the copy is always "
             "terminated (the size argument itself is not checked)")
R_PENDING_LEAD = "pending lead: not recorded as a finding yet"
R_CONFIRMED = "the finding is confirmed at runtime (CONFIRMED_DYNAMIC)"
R_REFUTED = "the finding is rejected"
R_REFUTED_ANALYST = "an analyst rejected the finding"
R_NEEDS_RUNTIME = "HIGH/CRITICAL finding with static evidence only: check it at runtime"
R_RUNTIME_CITED = "the finding cites {ref}, a runtime record ReTrace produced"
R_BELOW_HIGH = "the finding is below HIGH: no runtime check is queued for it"
R_RECORDED = {"llm": "recorded by the model", "analyst": "recorded by an analyst"}

#: Why no item of a project can be checked at runtime (`runtime_block`).
BLOCK_STATIC = "static project: ReTrace runs nothing"
BLOCK_NO_TOOL = "no runtime tool (x64dbg, Frida, fuzz) connected in the latest run"
BLOCK_DENIED = "the operator denied the latest runtime call"
BLOCK_TARGET_STATE = ("ReTrace's target-state gate refused the latest debugger call: the "
                      "debugger had no live debuggee of the project target")


class OutcomeRejected(ValueError):
    """`record` refused an outcome. The message is model-facing, fixed wording: ReTrace's ids,
    addresses and canonical sink names only, never the caller's or the target's text."""


NO_ENTRY = ("Not recorded: no ledger entry has this id. Use an id the ledger or the runtime "
            "queue lists (C- followed by 8 hex digits).")
BAD_OUTCOME = "Not recorded: the outcome must be one of " + ", ".join(OUTCOMES) + "."
BAD_ORIGIN = "Not recorded: an outcome is recorded by the model or by an analyst."
ANALYST_SETTLED = ("Not recorded: an analyst settled this entry, and only an analyst changes "
                   "it.")
BLOCKED_NEEDS_REASON = ("Not recorded: blocked needs a reason: why the check cannot run (no "
                        "debugger connected, the operator denied it, a static project).")
CONFIRMED_NEEDS_FINDING = ("Not recorded: confirmed needs a CONFIRMED_STATIC or "
                           "CONFIRMED_DYNAMIC finding at this entry. Record the finding with "
                           "add_finding first.")
CONFIRMED_NEEDS_RUNTIME = ("Not recorded: a HIGH or CRITICAL finding confirmed statically still "
                           "needs its runtime check. Confirm it at runtime (CONFIRMED_DYNAMIC, "
                           "citing the runtime record), or record blocked with the reason it "
                           "cannot run.")
REFUTED_NEEDS_EVIDENCE = ("Not recorded: refuted needs at least one cited evidence id of a "
                          "tool record ReTrace's host produced: the '— evidence E-…' marker on "
                          "a tool result.")
#: The batch 21 hold's rule applied to a refutation: the same check, the same fixed reason.
REFUTED_CONTRADICTED = ("Not recorded: stored call sites contradict this refutation ({reason}). "
                        "Settle it with what that call does: show why it does not matter, "
                        "citing the record.")
LEDGER_FULL = ("Not recorded: the ledger holds the most outcomes it keeps, all of them an "
               "analyst's.")

_ID = re.compile(r"C-[0-9a-f]{8}")
_EVIDENCE_ID = re.compile(r"E-\d{1,8}")
_FINDING_ID = re.compile(r"F-[0-9a-f]{12}")
_SINK_NAME = re.compile(r"[a-z0-9_]{1,40}")
_FUNC_TOKEN = re.compile(r"\b(?:thunk_)?(?:FUN|sub)_[0-9A-Fa-f]{4,16}\b")


# --------------------------------------------------------------------------- small helpers
def _one_line(text: Any) -> str:
    from .intake import _one_line as one
    return one(text or "")


def _digest(a: Any, b: Any) -> str:
    return "C-" + hashlib.sha256(f"{a}|{b}".encode()).hexdigest()[:8]


def _addr(value: Any) -> str | None:
    """An address as ReTrace writes it (`0x` and lower-case hex, no leading zeros), or None."""
    text = str(value or "").strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    if not text or len(text) > 16 or not re.fullmatch(r"[0-9a-f]+", text):
        return None
    return "0x%x" % int(text, 16)


def _canon_sink(sym: Any) -> str:
    """The canonical name of an engine sink (`sinks.SINKS`), or "" when `sym` names none."""
    from .. import sinks as _sinks
    from .. import xref_enrich as _xe
    canon = _xe.canonical(str(sym or "")[:200])
    return canon if canon in _sinks.SINKS and _SINK_NAME.fullmatch(canon) else ""


def _band(f: Mapping[str, Any]) -> str:
    return str(f.get("severity") or "").strip().upper()


def _function_name(value: Any) -> str | None:
    from .. import xref_enrich as _xe
    name = _xe.clean_name(str(value or ""))[:MAX_FUNCTION]
    return name or None


#: Sink classes a disassembly or decompiled line is read for. Not `alloc_int` (malloc),
#: `file` (fopen, CreateFile) and `format` (printf, mostly with a literal format): decompiled
#: code calls them everywhere, and each call would be an entry with nothing to say about it.
#: Their call sites still come from the xref answers, which someone asked for.
LINE_CLASSES = frozenset({"mem_copy", "unbounded", "exec", "load"})


def _line_sinks() -> frozenset[str]:
    from .. import sinks as _sinks
    return frozenset(k for k, klass in _sinks.SINKS.items() if klass in LINE_CLASSES)


def _sink_re() -> re.Pattern[str]:
    """Any LINE_CLASSES sink name in a line (a prefilter; the exact match is `rejection`'s)."""
    global _SINK_RE
    if _SINK_RE is None:
        names = sorted(_line_sinks(), key=lambda n: (-len(n), n))
        _SINK_RE = re.compile("|".join(re.escape(n) for n in names), re.I)
    return _SINK_RE


_SINK_RE: re.Pattern[str] | None = None


def _named_sinks(f: Mapping[str, Any]) -> list[str]:
    from . import grounding as _g
    out: list[str] = []
    for word in _g.named_sinks(f, ("title", "location", "evidence")):
        canon = _canon_sink(word)
        if canon and canon not in out:
            out.append(canon)
    return out


def _runtime_ref(f: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]]) -> str:
    """The first cited record that is ReTrace running the target (batch 21): host-produced, not
    pasted, flagged a runtime observation, from a runtime server. "" when none."""
    for ref in (f.get("evidence_refs") or [])[:200]:
        rec = known.get(str(ref))
        if (rec is not None and not rec.get("pasted") and _ev.is_host_produced(rec)
                and _ev.is_runtime_record(rec) and _ev.server_of(rec) in RUNTIME_SERVERS):
            return str(ref)
    return ""


def _host_tool_record(rec: Mapping[str, Any] | None) -> bool:
    return (isinstance(rec, Mapping) and not rec.get("pasted") and _ev.is_host_produced(rec)
            and _ev.is_tool_record(rec))


def _decider(f: Mapping[str, Any]) -> str:
    """Who decided a finding's status: an analyst, the model, or the engine (an analyzer's)."""
    from . import intake as _intake
    origin = str(f.get("origin") or "")
    if _intake.decided(f) or origin == _intake.ORIGIN_HUMAN:
        return "analyst"
    return "llm" if origin == _intake.ORIGIN_LLM else "engine"


def _is_rejection(f: Mapping[str, Any]) -> bool:
    from . import adapter
    return st.normalize(f.get("status")) == st.REJECTED and adapter.is_rejection(f)


def _context(session: Any) -> Any:
    try:
        from . import grounding as _g
        return _g.context_for_session(session)
    except Exception:  # noqa: BLE001 - a context only lets truncated answers be read whole
        return None


# --------------------------------------------------------------------------- call sites
#: (record id, hash) -> the call sites a host Ghidra record that is not an xref answer shows.
_SITE_CACHE: OrderedDict[Any, list[tuple[str, str, str]]] = OrderedDict()
_SITE_CACHE_MAX = 8192
_LOCK = threading.RLock()


def _line_sites(ref: str, rec: Mapping[str, Any]) -> list[tuple[str, str, str]]:
    """[(canonical sink, address or "", function or "")] of a disassembly or decompiled record:
    a CALL line or call-type reference naming an engine sink (its address read from the line's
    start), a decompiled call to one (the function the record decompiled). Literals and comments
    are not code (`rejection._code_only`). Cached per record content."""
    key = (ref, rec.get("hash"))
    if rec.get("hash"):
        with _LOCK:
            hit = _SITE_CACHE.get(key)
            if hit is not None:
                _SITE_CACHE.move_to_end(key)
                return hit
    text = str(rec.get("raw_excerpt") or "")
    pre = _sink_re()
    lines = [ln for ln in text.split("\n")[:_rejection.MAX_LINES * 4] if pre.search(ln)]
    out: list[tuple[str, str, str]] = []
    if lines:
        tool = _ev.tool_of(rec).lower()
        loc = rec.get("location") if isinstance(rec.get("location"), Mapping) else {}
        own = str(loc.get("function") or "")
        for site in _rejection._line_sites(ref, rec, set(_line_sinks()), "\n".join(lines),
                                           decompiled="decompil" in tool):
            api = _canon_sink(site.symbol)
            if api:
                out.append((api, _addr(site.address) or "", site.function or own))
    if rec.get("hash"):
        with _LOCK:
            _SITE_CACHE[key] = out
            while len(_SITE_CACHE) > _SITE_CACHE_MAX:
                _SITE_CACHE.popitem(last=False)
    return out


def _callsites(session: Any, known: Mapping[str, Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The located call sites of engine sinks, address-level first, at most MAX_CALLSITES."""
    from .. import xref_enrich as _xe
    from . import grounding as _g

    rows: dict[tuple[str, str], dict[str, Any]] = {}
    by_fn: dict[tuple[str, str], dict[str, Any]] = {}

    def add(api: str, addr: str | None, function: Any, ref: str) -> None:
        fn = _function_name(function)
        if addr:
            key = (api, addr)
            row = rows.get(key)
            if row is None:
                if len(rows) >= MAX_CALLSITES:
                    return
                row = rows[key] = {"api": api, "address": addr, "function": fn, "refs": []}
            if fn and not row["function"]:
                row["function"] = fn
        elif fn:
            key = (api, fn.lower())
            row = by_fn.get(key)
            if row is None:
                if len(by_fn) >= MAX_CALLSITES:
                    return
                row = by_fn[key] = {"api": api, "address": None, "function": fn, "refs": []}
        else:
            return
        if ref and _EVIDENCE_ID.fullmatch(ref) and ref not in row["refs"] \
                and len(row["refs"]) < MAX_REFS:
            row["refs"].append(ref)

    ctx = _context(session)
    if ctx is not None:
        for ans in _g.xref_answers(known, ctx):
            api = _canon_sink(ans.symbol)
            if not api or (known.get(ans.ref) or {}).get("pasted"):
                continue
            for site in ans.sites:
                add(api, _addr(site.get("callsite")), site.get("function"), ans.ref)
    for n, (ref, rec) in enumerate(known.items()):
        if n >= MAX_RECORDS:
            break
        if (not isinstance(rec, Mapping) or not _ev.is_host_produced(rec) or rec.get("pasted")
                or _ev.server_of(rec) != "ghidra"):
            continue
        tool = _ev.tool_of(rec)
        if tool and _xe.XREF_TOOL_RE.search(tool) and not _xe.NOT_REFS_TO_NAME_RE.search(tool):
            continue                                  # an xref answer: read above
        for api, addr, fn in _line_sites(str(ref), rec):
            add(api, addr or None, fn, str(ref))
    try:
        from .. import llm_context
        graph_rows, _more = llm_context.located_callsites(session)
    except Exception:  # noqa: BLE001 - the graph is a second reading of the same records
        graph_rows = []
    for label, function, callsite, refs in graph_rows or []:
        api = _canon_sink(label)
        if api:
            add(api, _addr(callsite), function, "")
            row = rows.get((api, _addr(callsite) or ""))
            for r in refs or []:
                if row is not None and isinstance(r, str) and _EVIDENCE_ID.fullmatch(r) \
                        and r not in row["refs"] and len(row["refs"]) < MAX_REFS:
                    row["refs"].append(r)
    out = list(rows.values())
    located_fns = {(r["api"], (r["function"] or "").lower()) for r in out if r["function"]}
    for key, row in by_fn.items():
        if key in located_fns:
            # An xref answer or a listing located this call by address: the function-level
            # entry is that call; an outcome recorded on it carries over (`aliases`).
            for r in out:
                if (r["api"], (r["function"] or "").lower()) == key:
                    r.setdefault("aliases", []).append(_digest(row["api"], "fn:" + key[1]))
                    break
            continue
        if len(out) >= MAX_CALLSITES:
            break
        out.append(row)
    return out


# --------------------------------------------------------------------------- derivation
def _finding_outcome(f: Mapping[str, Any], known: Mapping[str, Mapping[str, Any]]
                     ) -> tuple[str, str, str | None, bool]:
    """(outcome, reason, decided_by, queue-open) the engine gives an entry covered by `f`.
    `queue-open`: the entry, when `open`, is queued (HIGH/CRITICAL, not CONFIRMED_DYNAMIC, no
    runtime record cited)."""
    status = st.normalize(f.get("status"))
    high = _band(f) in SETTLE_BANDS
    if status == st.CONFIRMED_DYNAMIC:
        return "confirmed", R_CONFIRMED, _decider(f), False
    if _is_rejection(f):
        by = _decider(f)
        return "refuted", (R_REFUTED_ANALYST if by == "analyst" else R_REFUTED), by, False
    ran = _runtime_ref(f, known)
    if not high:
        return "open", R_BELOW_HIGH, None, False
    if ran:
        return "open", R_RUNTIME_CITED.format(ref=ran), None, False
    return "needs_runtime", R_NEEDS_RUNTIME, "engine", True


def _relevant(f: Mapping[str, Any]) -> bool:
    """A finding that can cover an entry: not a mitigation gap or an observation."""
    return (str(f.get("vuln_type") or "").strip().lower() != "hardening"
            and st.normalize(f.get("status")) != st.OBSERVATION)


def _rank(f: Mapping[str, Any], i: int) -> tuple[int, int, int]:
    order = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
    band = _band(f)
    return (0 if _is_rejection(f) else 1, order.index(band) if band in order else -1, i)


def _anchor(f: Mapping[str, Any]) -> str:
    """What identifies a finding across updates: its first admission time (kept by every
    update), else its id."""
    at = f.get("admitted_at")
    return f"F:{at!r}" if isinstance(at, (int, float)) else f"F:{f.get('id') or ''}"


def _location_function(location: str) -> str | None:
    m = _FUNC_TOKEN.search(location)
    if m:
        return m.group(0)
    head = location.split("@", 1)[0].strip()
    if not head or _addr(head) or head.lower() in ("import table", "imports", "iat"):
        return None
    return _function_name(head)


def _base(session: Any) -> list[dict[str, Any]]:
    """The entries with the engine's own outcomes (no recorded outcome applied), each with the
    private keys `_aliases`, `_queue_open`, `_finding` (index) and `_order`."""
    from .. import leads as _leads

    known = _ev.index(getattr(session, "evidence", None) or []) or {}
    entries: list[dict[str, Any]] = []
    by_addr: dict[int, list[dict[str, Any]]] = {}
    for row in _callsites(session, known):
        where = row["address"] or "fn:" + (row["function"] or "").lower()
        e = {"id": _digest(row["api"], where), "kind": "callsite", "api": row["api"],
             "address": row["address"], "function": row["function"], "finding_id": None,
             "severity": None, "outcome": "open", "reason": R_CALLSITE_OPEN,
             "evidence_refs": list(row["refs"]), "decided_by": None, "updated_at": None,
             "_aliases": list(row.get("aliases") or []), "_queue_open": False,
             "_finding": None, "_rank": None}
        if row["api"] in BOUNDED_COPY:
            e["outcome"], e["reason"], e["decided_by"] = "not_applicable", R_BOUNDED, "engine"
        entries.append(e)
        if row["address"]:
            by_addr.setdefault(int(row["address"], 16), []).append(e)

    findings = [f for f in (getattr(session, "findings", None) or [])[:MAX_FINDINGS]
                if isinstance(f, dict)]
    leads_of: list[tuple[dict[str, Any], int]] = []
    for i, f in enumerate(findings):
        if not _relevant(f):
            continue
        location = _one_line(f.get("location"))[:500]
        site = _leads.callsite_of(location)
        named = _named_sinks(f)
        target = None
        for e in by_addr.get(site, []) if site is not None else []:
            if not named or e["api"] in named:
                target = e
                break
        if target is not None:
            if target["_rank"] is None or _rank(f, i) > target["_rank"]:
                target["_rank"], target["_finding"] = _rank(f, i), i
            continue
        if _band(f) in SETTLE_BANDS:
            leads_of.append((f, i))
    for f, i in leads_of:
        location = _one_line(f.get("location"))[:500]
        site = _leads.callsite_of(location)
        named = _named_sinks(f)
        api = named[0] if named else None
        address = "0x%x" % site if site is not None else None
        anchor = _anchor(f)
        eid = _digest(api, address) if api and address else _digest(api or anchor,
                                                                     anchor if api else "")
        entries.append({"id": eid, "kind": "lead", "api": api, "address": address,
                        "function": _location_function(location), "finding_id": None,
                        "severity": None, "outcome": "open", "reason": "",
                        "evidence_refs": [], "decided_by": None, "updated_at": None,
                        "_aliases": [], "_queue_open": False, "_finding": i, "_rank": None})

    for e in entries:
        i = e["_finding"]
        if i is None:
            continue
        f = findings[i]
        e["finding_id"] = str(f.get("id") or "") or None
        e["severity"] = _band(f) or None
        e["outcome"], e["reason"], e["decided_by"], e["_queue_open"] = _finding_outcome(f, known)
        refs = [str(r) for r in f.get("evidence_refs") or [] if str(r) in known]
        e["evidence_refs"] = list(dict.fromkeys(e["evidence_refs"] + refs))[:MAX_REFS]

    stored_titles = {_leads.lead_id(f) for f in findings}
    for lead in (getattr(session, "leads", None) or [])[:MAX_LEADS * 4]:
        if not isinstance(lead, dict) or _band(lead) not in SETTLE_BANDS:
            continue
        lid = _leads.lead_id(lead)
        if lid in stored_titles:
            continue
        location = _one_line(lead.get("location"))[:500]
        site = _leads.callsite_of(location)
        named = _named_sinks(lead)
        address = "0x%x" % site if site is not None else None
        refs = [str(r) for r in lead.get("evidence_refs") or [] if str(r) in known][:MAX_REFS]
        entries.append({"id": _digest(lid, address or ""), "kind": "lead",
                        "api": named[0] if named else None, "address": address,
                        "function": _location_function(location), "finding_id": None,
                        "severity": _band(lead), "outcome": "open", "reason": R_PENDING_LEAD,
                        "evidence_refs": refs, "decided_by": None, "updated_at": None,
                        "_aliases": [], "_queue_open": False, "_finding": None, "_rank": None})
        if sum(1 for e in entries if e["reason"] == R_PENDING_LEAD) >= MAX_LEADS:
            break

    seen: set[str] = set()
    out = []
    for n, e in enumerate(entries):
        if e["id"] in seen:
            e["id"] = _digest(e["id"], n)             # two leads with one anchor: keep both
        seen.add(e["id"])
        e["_order"] = n
        out.append(e)
    return out


# --------------------------------------------------------------------------- the memo
_MEMO: OrderedDict[str, tuple[tuple, list[dict[str, Any]]]] = OrderedDict()
_MEMO_MAX = 16


def _graph_stamp(session: Any) -> Any:
    try:
        from .. import workspace
        pid = str(getattr(session, "id", "") or "")
        if not workspace.is_project_id(pid):
            return None
        stat = (workspace.workspace_dir() / pid / "graph.sqlite").stat()
        return (stat.st_mtime_ns, stat.st_size)
    except Exception:  # noqa: BLE001 - no graph
        return None


def _key(session: Any) -> tuple:
    """What `_base` reads, cheaply: equal keys give equal entries."""
    evidence = getattr(session, "evidence", None) or []
    last = evidence[-1] if evidence and isinstance(evidence[-1], dict) else {}
    findings = tuple(
        (f.get("id"), f.get("updated_at"), f.get("status"), f.get("severity"), f.get("title"),
         f.get("location"), len(f), len(f.get("evidence_refs") or ()),
         bool(f.get(_rejection.FIELD)), f.get("origin"),
         (f.get("analyst_review") or {}).get("decision")
         if isinstance(f.get("analyst_review"), dict) else None)
        for f in (getattr(session, "findings", None) or []) if isinstance(f, dict))
    leads = tuple((lead.get("title"), lead.get("location"), lead.get("severity"))
                  for lead in (getattr(session, "leads", None) or []) if isinstance(lead, dict))
    return (len(evidence), last.get("id"), last.get("hash"), findings, leads,
            _graph_stamp(session), getattr(session, "target_path", None))


def _base_memo(session: Any) -> list[dict[str, Any]]:
    pid = str(getattr(session, "id", "") or "")
    if not pid:
        return _base(session)
    key = _key(session)
    with _LOCK:
        hit = _MEMO.get(pid)
        if hit is not None and hit[0] == key:
            _MEMO.move_to_end(pid)
            return hit[1]
    base = _base(session)
    with _LOCK:
        _MEMO[pid] = (key, base)
        _MEMO.move_to_end(pid)
        while len(_MEMO) > _MEMO_MAX:
            _MEMO.popitem(last=False)
    return base


def forget(pid: str) -> None:
    """Drop a project's memoised entries (the project was deleted)."""
    with _LOCK:
        _MEMO.pop(str(pid or ""), None)


# --------------------------------------------------------------------------- recorded outcomes
def _outcomes(session: Any) -> dict[str, dict[str, Any]]:
    raw = getattr(session, "ledger_outcomes", None)
    return raw if isinstance(raw, dict) else {}


def load_outcomes(raw: Any) -> dict[str, dict[str, Any]]:
    """`session.ledger_outcomes` as stored, kept only in the shape `record` writes: an id of the
    ledger's form, an outcome of OUTCOMES, a decider of "llm" or "analyst", bounded text and
    evidence ids, at most MAX_RECORDED (the most recent)."""
    if not isinstance(raw, Mapping):
        return {}
    rows: list[tuple[float, str, dict[str, Any]]] = []
    for eid, rec in list(raw.items())[:MAX_RECORDED * 4]:
        if not (isinstance(eid, str) and _ID.fullmatch(eid) and isinstance(rec, Mapping)):
            continue
        outcome, by = rec.get("outcome"), rec.get("decided_by")
        if outcome not in OUTCOMES or by not in _DECIDER.values():
            continue
        at = rec.get("updated_at")
        at = float(at) if isinstance(at, (int, float)) and not isinstance(at, bool) else 0.0
        clean = {"outcome": outcome, "decided_by": by, "updated_at": at,
                 "reason": _one_line(rec.get("reason"))[:MAX_REASON],
                 "evidence_refs": [str(r) for r in rec.get("evidence_refs") or []
                                   if isinstance(r, str) and _EVIDENCE_ID.fullmatch(r)
                                   ][:MAX_REFS]}
        history = []
        for h in rec.get("history") or []:
            if isinstance(h, Mapping) and h.get("outcome") in OUTCOMES \
                    and h.get("decided_by") in (*_DECIDER.values(), "engine", None):
                ts = h.get("updated_at")
                history.append({"outcome": h["outcome"], "decided_by": h.get("decided_by"),
                                "updated_at": float(ts) if isinstance(ts, (int, float))
                                and not isinstance(ts, bool) else None})
        if history:
            clean["history"] = history[-MAX_HISTORY:]
        rows.append((at, eid, clean))
    rows.sort(key=lambda r: r[0])
    return {eid: clean for _at, eid, clean in rows[-MAX_RECORDED:]}


def _recorded_for(e: Mapping[str, Any], recorded: Mapping[str, Mapping[str, Any]]
                  ) -> Mapping[str, Any] | None:
    for eid in [e["id"], *e.get("_aliases", [])]:
        rec = recorded.get(eid)
        if isinstance(rec, Mapping):
            return rec
    return None


def _effective(base: list[dict[str, Any]], recorded: Mapping[str, Mapping[str, Any]]
               ) -> list[dict[str, Any]]:
    out = []
    for b in base:
        e = dict(b)
        rec = _recorded_for(b, recorded)
        if rec is not None and not (
                (b["decided_by"] == "analyst" and rec.get("decided_by") == "llm")
                or (b["outcome"] == "confirmed" and rec.get("outcome") in ("open",
                                                                           "needs_runtime"))):
            e["outcome"] = rec["outcome"]
            e["decided_by"] = rec["decided_by"]
            e["reason"] = rec.get("reason") or R_RECORDED.get(rec["decided_by"], "")
            e["evidence_refs"] = list(rec.get("evidence_refs") or [])
            e["updated_at"] = rec.get("updated_at")
        out.append(e)
    return out


def _queued(e: Mapping[str, Any]) -> bool:
    return e["outcome"] == "needs_runtime" or (e["outcome"] == "open" and e["_queue_open"])


_PUBLIC = ("id", "kind", "api", "address", "function", "finding_id", "severity", "outcome",
           "reason", "evidence_refs", "decided_by", "updated_at")


def _public(e: Mapping[str, Any]) -> dict[str, Any]:
    return {k: (list(e[k]) if k == "evidence_refs" else e[k]) for k in _PUBLIC}


def _ordered(session: Any) -> list[dict[str, Any]]:
    """Every effective entry, queued ones first, then those a finding covers, then leads, then
    call sites (each in derivation order). Private keys kept."""
    eff = _effective(_base_memo(session), _outcomes(session))
    return sorted(eff, key=lambda e: (not _queued(e), e["_finding"] is None,
                                      e["kind"] != "lead", e["_order"]))


# --------------------------------------------------------------------------- the block
def _runtime_tool(name: Any) -> bool:
    """Whether a logged tool name (`x64dbg__DebugRun`, `mcp__frida__trace_sinks`) is a runtime
    server's."""
    parts = [p for p in str(name or "").lower().split("__") if p]
    if parts and parts[0] == "mcp":
        parts = parts[1:]
    return bool(parts) and parts[0] in RUNTIME_SERVERS


def runtime_block(session: Any) -> str:
    """Why nothing of this project can be checked at runtime, in fixed wording, or "": a static
    project, no runtime tool connected in the latest single-agent run, the operator's denial of
    the latest runtime call, or the host's target-state gate refusing it (nothing ran after
    either)."""
    from .. import execution as _execution
    if _execution.normalise_mode(getattr(session, "mode", "auto")) == _execution.STATIC_MODE:
        return BLOCK_STATIC
    runs = [r for r in getattr(session, "agent_runs", None) or [] if isinstance(r, dict)]
    if runs:
        rows = [r for r in runs[-1].get("servers") or [] if isinstance(r, dict)]
        dyn = [r for r in rows if str(r.get("server") or "").lower() in RUNTIME_SERVERS]
        if rows and not any(r.get("state") == "connected" for r in dyn):
            return BLOCK_NO_TOOL
    calls = [e for e in getattr(session, "investigation_log", None) or []
             if isinstance(e, dict) and _runtime_tool(e.get("tool"))
             and (not e.get("refused") or e.get("refused") == TARGET_STATE_REFUSED)]
    if calls:
        last = calls[-1]
        if last.get("refused") == TARGET_STATE_REFUSED:
            return BLOCK_TARGET_STATE
        if last.get("approved") is False:
            return BLOCK_DENIED
    return ""


# --------------------------------------------------------------------------- public API
def entries(session: Any) -> list[dict[str, Any]]:
    """The ledger: at most MAX_ENTRIES entries (queued first), each in the contract's shape."""
    return [_public(e) for e in _ordered(session)[:MAX_ENTRIES]]


def queue_state(session: Any) -> dict[str, Any]:
    """The runtime queue and what the workflow judges on: {"items": the queue (at most
    MAX_ENTRIES, each with `blocked`), "total": its full length, "blocked": the project's block
    or "", "leads": queued items a HIGH/CRITICAL finding covers}."""
    queue = [e for e in _ordered(session) if _queued(e)]
    block = runtime_block(session) if queue else ""
    items = [{**_public(e), "blocked": block} for e in queue[:MAX_ENTRIES]]
    return {"items": items, "total": len(queue), "blocked": block,
            "leads": sum(1 for e in queue if e["_finding"] is not None
                         and (e["severity"] or "") in SETTLE_BANDS)}


def runtime_queue(session: Any) -> list[dict[str, Any]]:
    """Entries whose outcome is `needs_runtime`, plus `open` entries linked to a HIGH/CRITICAL
    finding that is not CONFIRMED_DYNAMIC and cites no runtime record ReTrace produced. Each item
    also carries `blocked`: the project's block (`runtime_block`), or ""."""
    return queue_state(session)["items"]


def summary(session: Any) -> dict[str, Any]:
    """{"total", "by_outcome", "runtime_queue"}, plus `omitted` (entries beyond MAX_ENTRIES) and
    `blocked` (the project's block when anything is queued)."""
    ordered = _ordered(session)
    by = {o: 0 for o in OUTCOMES}
    for e in ordered:
        by[e["outcome"]] += 1
    queue = sum(1 for e in ordered if _queued(e))
    return {"total": len(ordered), "by_outcome": by, "runtime_queue": queue,
            "omitted": max(0, len(ordered) - MAX_ENTRIES),
            "blocked": runtime_block(session) if queue else ""}


def _finding_at(session: Any, e: Mapping[str, Any]) -> dict[str, Any] | None:
    i = e.get("_finding")
    findings = [f for f in (getattr(session, "findings", None) or [])[:MAX_FINDINGS]
                if isinstance(f, dict)]
    return findings[i] if isinstance(i, int) and 0 <= i < len(findings) else None


def _subject(session: Any, e: Mapping[str, Any], reason: str) -> dict[str, Any]:
    """The rejection `rejection.objection` reads for a refutation: the entry's sink and place,
    or the finding it covers, with the refutation's reason as its text."""
    f = _finding_at(session, e)
    if f is not None:
        base = {k: f.get(k) for k in ("title", "location", "cwe")}
    else:
        where = " @ ".join(x for x in (e.get("function"), e.get("address")) if x)
        base = {"title": "call site", "location": where}
    # The reason leads the title: `rejection.subjects` keeps each sink as first written, and
    # the not-called claim is anchored on that spelling ("no xrefs to CreateProcessA").
    title = f"{reason[:MAX_REASON]} | {base.get('title') or ''}"
    if e.get("api") and e["api"] not in title.lower():
        title += f" ({e['api']})"
    return {**base, "title": title, "status": st.REJECTED, "description": reason,
            "evidence": reason}


def record(session: Any, entry_id: str, outcome: str, *, reason: str,
           evidence_refs: list[str], origin: str) -> dict[str, Any]:
    """Record an outcome on an entry (origin "llm" or "human"). Returns the updated entry.

    Rules: `blocked` needs a reason; `confirmed` needs a CONFIRMED_* finding at the entry (and,
    from the model, a HIGH/CRITICAL one confirmed at runtime or citing a runtime record ReTrace
    produced: a static confirmation does not settle its runtime check); `refuted` from the model
    needs at least one cited host tool record, and is refused when the project's stored call
    sites contradict it (`rejection.objection`: it says the sink is not called and a host Ghidra
    record shows a call); an analyst's outcome is never replaced by the model's. Raises
    OutcomeRejected (fixed wording). The caller persists the session."""
    if origin not in _DECIDER:
        raise OutcomeRejected(BAD_ORIGIN)
    if outcome not in OUTCOMES:
        raise OutcomeRejected(BAD_OUTCOME)
    eid = str(entry_id or "")
    entry = next((e for e in _ordered(session) if e["id"] == eid), None) \
        if _ID.fullmatch(eid) else None
    if entry is None:
        raise OutcomeRejected(NO_ENTRY)
    by = _DECIDER[origin]
    if by == "llm" and entry["decided_by"] == "analyst":
        raise OutcomeRejected(ANALYST_SETTLED)
    text = _one_line(reason)[:MAX_REASON]
    known = _ev.index(getattr(session, "evidence", None) or []) or {}
    refs = [r for r in dict.fromkeys(str(x) for x in (evidence_refs or [])[:50])
            if r in known][:MAX_REFS]
    if outcome == "blocked" and not text:
        raise OutcomeRejected(BLOCKED_NEEDS_REASON)
    if outcome == "confirmed":
        f = _finding_at(session, entry)
        if f is None or not st.is_confirmed(f.get("status")):
            raise OutcomeRejected(CONFIRMED_NEEDS_FINDING)
        if (by == "llm" and _band(f) in SETTLE_BANDS
                and st.normalize(f.get("status")) != st.CONFIRMED_DYNAMIC
                and not _runtime_ref(f, known)):
            raise OutcomeRejected(CONFIRMED_NEEDS_RUNTIME)
    if outcome == "refuted" and by == "llm":
        if not any(_host_tool_record(known.get(r)) for r in refs):
            raise OutcomeRejected(REFUTED_NEEDS_EVIDENCE)
        obj = _rejection.objection(_subject(session, entry, text), known,
                                   context=_context(session))
        if obj and obj.get("kind") == _rejection.CALL_EVIDENCE:
            raise OutcomeRejected(REFUTED_CONTRADICTED.format(reason=obj["reason"]))
    store = getattr(session, "ledger_outcomes", None)
    if not isinstance(store, dict):
        store = {}
        session.ledger_outcomes = store
    prior = store.get(eid)
    if prior is None:
        _make_room(session, store)
    history = list((prior or {}).get("history") or [])
    if prior is not None:
        history.append({k: prior.get(k) for k in ("outcome", "decided_by", "updated_at")})
    row: dict[str, Any] = {"outcome": outcome, "reason": text, "evidence_refs": refs,
                           "decided_by": by, "updated_at": time.time()}
    if history:
        row["history"] = history[-MAX_HISTORY:]
    store[eid] = row
    return next(_public(e) for e in _ordered(session) if e["id"] == eid)


def _make_room(session: Any, store: dict[str, Any]) -> None:
    """Keep at most MAX_RECORDED outcomes: drop the model's oldest, those about entries the
    ledger no longer lists first. Never an analyst's."""
    if len(store) < MAX_RECORDED:
        return
    current = {e["id"] for e in _ordered(session)}
    for gone in (True, False):
        llm = sorted(((r.get("updated_at") or 0.0, k) for k, r in store.items()
                      if r.get("decided_by") == "llm" and (k not in current or not gone)))
        while llm and len(store) >= MAX_RECORDED:
            store.pop(llm.pop(0)[1], None)
        if len(store) < MAX_RECORDED:
            return
    raise OutcomeRejected(LEDGER_FULL)


def describe(item: Mapping[str, Any]) -> str:
    """One queued item in ReTrace's own words: its id, the canonical sink and the address
    ReTrace formatted, the finding's id. Never a function name (the target's text)."""
    eid = str(item.get("id") or "")
    eid = eid if _ID.fullmatch(eid) else "an entry"
    parts = []
    api, addr = item.get("api"), item.get("address")
    if isinstance(api, str) and _SINK_NAME.fullmatch(api):
        parts.append(f"{api} at {addr}" if isinstance(addr, str) and _addr(addr) == addr
                     else api)
    fid = item.get("finding_id")
    if isinstance(fid, str) and _FINDING_ID.fullmatch(fid):
        parts.append(f"finding {fid}")
    return eid + (f" ({', '.join(parts)})" if parts else "")


