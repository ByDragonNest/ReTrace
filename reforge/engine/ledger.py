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

Each entry's id is `C-` and 8 hex digits of a SHA-256 over what the entry is: a call site's
canonical sink and address (or calling function), a finding's first id (`intake.first_id`, kept
by every update, content-derived: the same on a replay), a pending lead's id and address. The
same data gives the same id after a reload and on a replay; two entries never share one (twins
are told apart by their content, never by their position). An outcome recorded on a lead
carries over to the call site its finding is linked to later (`_aliases`).

The engine's own outcome (`decided_by` "engine", or None for `open`):

* a finding at the entry decides it: CONFIRMED_DYNAMIC is `confirmed`, a rejection (not one the
  engine holds open, `rejection.FIELD`) is `refuted`, a HIGH/CRITICAL finding with static
  evidence only is `needs_runtime`; `decided_by` names who decided the finding's status (an
  analyst, the model, or the engine for an analyzer's);
* everything else is `open` (a bounded copy API, `BOUNDED_COPY`, says so in its reason: its
  size argument is not checked, so the engine does not call it not applicable).

A recorded outcome (`record`, persisted in `session.ledger_outcomes`) replaces the engine's. An
analyst's wins over everything (until the analyst decides the finding again). The model's
counts only while nothing it was based on changed: never over a runtime confirmation
(`confirmed`), an analyst's decision or review of the finding, and not once the finding's
status, severity or `updated_at` moved after it was recorded (`finding_state`). The model
settles a queued entry only with ReTrace's own proof (`record`): `refuted` and
`not_applicable` cite a host record that shows the call site and that no stored call site
contradicts, and on a HIGH/CRITICAL finding only once the finding itself is REJECTED through
admission; `blocked` only when the project is blocked, a runtime call about the entry was
denied or refused by a host gate, or a break at its own address or function was never reached
(the target exited first or a long enough wait ran out: `debuggee_gate.MISSED_FIELD`, batch 28).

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

from .. import debuggee_gate as _gate
from .. import evidence as _ev
from .. import runtime_plan as _rplan
from ..session import PAUSE_CAP, pause_escalated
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
MAX_REASON = 300            # the model's reason
MAX_REASON_ANALYST = 2000   # an analyst's (the route and the UI accept 2000)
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
#: Host refusals of a runtime call that block its check: the target-state gate, the polling
#: guard on debugger waits (loop22, `refused="polling"`) and the repeat guard on a break already
#: missed twice with the same inputs (batch 30, `refused="same_inputs"`).
BLOCKING_REFUSALS = frozenset({TARGET_STATE_REFUSED, "polling", "same_inputs"})
#: Copy APIs that bound the write by the destination size AND always terminate it. strncpy is
#: not one (it leaves the destination unterminated when the source fills it), strncat neither
#: (its count is what is appended, not the room left), memcpy/memmove/CopyMemory take the copy
#: length. antifp's overflow rule (`antifp.UNBOUNDED_COPY`) fires on none of these two.
BOUNDED_COPY = frozenset({"lstrcpyn", "strlcat"})

# --------------------------------------------------------------------------- fixed wording
#: Engine reasons (fixed wording; an E- id ReTrace issued is the only value in them).
R_CALLSITE_OPEN = "located call site: no finding covers it yet"
R_BOUNDED = "bounded API; size argument not checked"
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
#: Batch 29 (owner Q1): one role asked the operator `PAUSE_CAP` times with no runtime progress in
#: between (`session.pause_escalated`). Holds until the operator retries (POST .../pause/retry),
#: runtime progress is made, or the analysis ends.
BLOCK_OPERATOR_UNREACHABLE = (f"operator_unreachable: one role asked the operator to act "
                              f"{PAUSE_CAP} times with no runtime progress in between")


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
REFUTED_NEEDS_EVIDENCE = ("Not recorded: refuted and not_applicable need at least one cited "
                          "evidence id of a tool record ReTrace's host produced that shows this "
                          "call site (its API, address or function): the '— evidence E-…' "
                          "marker on a tool result.")
REJECT_FINDING_FIRST = ("Not recorded: this entry's finding is HIGH or CRITICAL and not "
                        "rejected. Reject the finding with evidence first (status REJECTED, "
                        "citing the records that show why); the entry follows it.")
BLOCKED_NOT_SHOWN = ("Not recorded: blocked needs ReTrace's own record of the block: a static "
                     "project, no runtime tool connected, a runtime call about this entry "
                     "that the operator denied or a host gate refused, or a break at its own "
                     "address the target never reached. Try the check first.")
CONFIRMED_SETTLED = ("Not recorded: this entry's finding is confirmed at runtime; only an "
                     "analyst changes its outcome.")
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
    lines = ([ln for ln in text.split("\n")[:_rejection.MAX_LINES * 4] if pre.search(ln)]
             if pre.search(text) else [])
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
    """What identifies a finding across updates and replays: the id it was first admitted with
    (`intake.first_id`: `first_id`, else its first previous id, else its id)."""
    from . import intake as _intake
    return "F:" + _intake.first_id(f)


def _lead_entry_id(f: Mapping[str, Any], named: list[str]) -> str:
    """The id of the lead entry a finding at no located call site has."""
    return _digest("lead:" + (named[0] if named else ""), _anchor(f))


def _analyst_touched(f: Mapping[str, Any]) -> bool:
    """Whether an analyst decided or reviewed this finding, or wrote it."""
    from . import intake as _intake
    review = f.get(_intake.REVIEW_FIELD)
    return (_intake.decided(f) or str(f.get("origin") or "") == _intake.ORIGIN_HUMAN
            or (isinstance(review, Mapping) and bool(review.get("decision"))))


def _state(f: Mapping[str, Any]) -> list[Any]:
    """What a model's recorded outcome was based on: the finding's status, severity and
    `updated_at`."""
    at = f.get("updated_at")
    return [st.normalize(f.get("status")), _band(f) or None,
            float(at) if isinstance(at, (int, float)) and not isinstance(at, bool) else None]


def _location_function(location: str) -> str | None:
    m = _FUNC_TOKEN.search(location)
    if m:
        return m.group(0)
    head = location.split("@", 1)[0].strip()
    if not head or _addr(head) or head.lower() in ("import table", "imports", "iat"):
        return None
    return _function_name(head)


def _entry(eid: str, kind: str, content: str, **kw: Any) -> dict[str, Any]:
    e = {"id": eid, "kind": kind, "api": None, "address": None, "function": None,
         "finding_id": None, "severity": None, "outcome": "open", "reason": "",
         "evidence_refs": [], "decided_by": None, "updated_at": None,
         "_aliases": [], "_queue_open": False, "_finding": None, "_rank": None,
         "_content": content, "_analyst": False, "_state": None, "_high": False,
         "_rejected": False}
    e.update(kw)
    return e


def _base(session: Any) -> list[dict[str, Any]]:
    """The entries with the engine's own outcomes (no recorded outcome applied), each with the
    private keys `_aliases`, `_queue_open`, `_finding` (index), `_content` (what the id is
    derived from), `_analyst`, `_state`, `_high`, `_rejected` and `_order`."""
    from .. import leads as _leads

    known = _ev.index(getattr(session, "evidence", None) or []) or {}
    entries: list[dict[str, Any]] = []
    by_addr: dict[int, list[dict[str, Any]]] = {}
    for row in _callsites(session, known):
        where = row["address"] or "fn:" + (row["function"] or "").lower()
        e = _entry(_digest(row["api"], where), "callsite", f"callsite|{row['api']}|{where}",
                   api=row["api"], address=row["address"], function=row["function"],
                   reason=R_BOUNDED if row["api"] in BOUNDED_COPY else R_CALLSITE_OPEN,
                   evidence_refs=list(row["refs"]),
                   _aliases=list(row.get("aliases") or []))
        entries.append(e)
        if row["address"]:
            by_addr.setdefault(int(row["address"], 16), []).append(e)

    findings = [f for f in (getattr(session, "findings", None) or [])[:MAX_FINDINGS]
                if isinstance(f, dict)]
    leads_of: list[tuple[dict[str, Any], int, list[str], int | None, str]] = []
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
            # What was recorded while the finding sat at no located call site carries over.
            alias = _lead_entry_id(f, named)
            if alias not in target["_aliases"]:
                target["_aliases"].append(alias)
            if target["_rank"] is None or _rank(f, i) > target["_rank"]:
                target["_rank"], target["_finding"] = _rank(f, i), i
            continue
        if _band(f) in SETTLE_BANDS:
            leads_of.append((f, i, named, site, location))
    for f, i, named, site, location in leads_of:
        entries.append(_entry(_lead_entry_id(f, named), "lead", f"lead|{_anchor(f)}",
                              api=named[0] if named else None,
                              address="0x%x" % site if site is not None else None,
                              function=_location_function(location), _finding=i))

    for e in entries:
        i = e["_finding"]
        if i is None:
            continue
        f = findings[i]
        e["finding_id"] = str(f.get("id") or "") or None
        e["severity"] = _band(f) or None
        e["outcome"], e["reason"], e["decided_by"], e["_queue_open"] = _finding_outcome(f, known)
        e["_analyst"], e["_state"] = _analyst_touched(f), _state(f)
        e["_high"], e["_rejected"] = _band(f) in SETTLE_BANDS, _is_rejection(f)
        refs = [str(r) for r in f.get("evidence_refs") or [] if str(r) in known]
        e["evidence_refs"] = list(dict.fromkeys(e["evidence_refs"] + refs))[:MAX_REFS]
        # A pending lead's outcome carries over to the finding recorded from it.
        address = _leads.callsite_of(_one_line(f.get("location"))[:500])
        pending = _digest(_leads.lead_id(f), "0x%x" % address if address is not None else "")
        if pending not in e["_aliases"]:
            e["_aliases"].append(pending)

    stored_titles = {_leads.lead_id(f) for f in findings}
    pending_seen: set[str] = set()
    for lead in (getattr(session, "leads", None) or [])[:MAX_LEADS * 4]:
        if not isinstance(lead, dict) or _band(lead) not in SETTLE_BANDS:
            continue
        lid = _leads.lead_id(lead)
        if lid in stored_titles or lid in pending_seen:
            continue
        pending_seen.add(lid)
        location = _one_line(lead.get("location"))[:500]
        site = _leads.callsite_of(location)
        named = _named_sinks(lead)
        address = "0x%x" % site if site is not None else None
        refs = [str(r) for r in lead.get("evidence_refs") or [] if str(r) in known][:MAX_REFS]
        entries.append(_entry(_digest(lid, address or ""), "lead", f"pending|{lid}",
                              api=named[0] if named else None, address=address,
                              function=_location_function(location), severity=_band(lead),
                              reason=R_PENDING_LEAD, evidence_refs=refs))
        if len(pending_seen) >= MAX_LEADS:
            break

    # Ids are derived from distinct content, so a shared id is a digest collision: every entry
    # that shares it takes a digest of its own content instead, and none keeps the shared id
    # (a twin never inherits another entry's outcome, whichever of them goes away later).
    counts: dict[str, int] = {}
    for e in entries:
        counts[e["id"]] = counts.get(e["id"], 0) + 1
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for n, e in enumerate(entries):
        if counts[e["id"]] > 1:
            e["id"] = _digest(e["id"], e["_content"])
        if e["id"] in seen:
            continue                                  # the same content twice: one entry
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
                 "reason": _one_line(rec.get("reason"))[:_reason_cap(by)],
                 "finding_state": _clean_state(rec.get("finding_state")),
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


def _reason_cap(by: str) -> int:
    return MAX_REASON_ANALYST if by == "analyst" else MAX_REASON


def _clean_state(raw: Any) -> list[Any] | None:
    """A stored `finding_state` ([status, severity, updated_at]) in shape, else None."""
    if not (isinstance(raw, list) and len(raw) == 3):
        return None
    status, band, at = raw
    if not (status is None or (isinstance(status, str) and len(status) <= 40)):
        return None
    if not (band is None or (isinstance(band, str) and len(band) <= 20)):
        return None
    if not (at is None or (isinstance(at, (int, float)) and not isinstance(at, bool))):
        return None
    return [status, band, float(at) if at is not None else None]


def _recorded_for(e: Mapping[str, Any], recorded: Mapping[str, Mapping[str, Any]]
                  ) -> Mapping[str, Any] | None:
    for eid in [e["id"], *e.get("_aliases", [])]:
        rec = recorded.get(eid)
        if isinstance(rec, Mapping):
            return rec
    return None


def _applies(b: Mapping[str, Any], rec: Mapping[str, Any]) -> bool:
    """Whether a recorded outcome replaces the engine's. An analyst's does, unless the analyst
    decided the finding again after it (the latest analyst action wins). The model's does only
    while nothing it was based on changed: never over a runtime confirmation, an analyst's
    decision or review, and not once the finding's status, severity or `updated_at` moved."""
    same = _clean_state(rec.get("finding_state")) == b["_state"]
    if rec.get("decided_by") == "analyst":
        return b["decided_by"] != "analyst" or same
    return (b["outcome"] != "confirmed" and b["decided_by"] != "analyst" and not b["_analyst"]
            and same)


def _effective(base: list[dict[str, Any]], recorded: Mapping[str, Mapping[str, Any]]
               ) -> list[dict[str, Any]]:
    out = []
    for b in base:
        e = dict(b)
        rec = _recorded_for(b, recorded)
        if rec is not None and _applies(b, rec):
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
    project, the operator asked for the same pause too often with nothing changed (batch 29), no
    runtime tool connected in the latest single-agent run, the operator's denial of the latest
    runtime call, or the host's target-state gate refusing it (nothing ran after either)."""
    from .. import execution as _execution
    if _execution.normalise_mode(getattr(session, "mode", "auto")) == _execution.STATIC_MODE:
        return BLOCK_STATIC
    if pause_escalated(session):
        return BLOCK_OPERATOR_UNREACHABLE
    runs = [r for r in getattr(session, "agent_runs", None) or [] if isinstance(r, dict)]
    if runs:
        rows = [r for r in runs[-1].get("servers") or [] if isinstance(r, dict)]
        dyn = [r for r in rows if str(r.get("server") or "").lower() in RUNTIME_SERVERS]
        if rows and not any(r.get("state") == "connected" for r in dyn):
            return BLOCK_NO_TOOL
    calls = [e for e in getattr(session, "investigation_log", None) or []
             if isinstance(e, dict) and not _rplan.is_record(e) and _runtime_tool(e.get("tool"))
             and (not e.get("refused") or e.get("refused") == TARGET_STATE_REFUSED)]
    if calls:
        last = calls[-1]
        if last.get("refused") == TARGET_STATE_REFUSED:
            return BLOCK_TARGET_STATE
        if last.get("approved") is False:
            return BLOCK_DENIED
    return ""


# --------------------------------------------------------------------------- public API
def _shown(session: Any, e: Mapping[str, Any]) -> dict[str, Any]:
    """An entry in the contract's shape, with the input sets run for it (batch 30,
    `runtime_inputs.inputs_tried`: at most 5, newest first)."""
    from .. import runtime_inputs as _inputs
    return {**_public(e), "inputs_tried": _inputs.inputs_tried(session, e["id"])}


def entries(session: Any) -> list[dict[str, Any]]:
    """The ledger: at most MAX_ENTRIES entries (queued first), each in the contract's shape."""
    return [_shown(session, e) for e in _ordered(session)[:MAX_ENTRIES]]


def queue_state(session: Any) -> dict[str, Any]:
    """The runtime queue and what the workflow judges on: {"items": the queue (at most
    MAX_ENTRIES, each with `blocked`), "total": its full length, "blocked": the project's block
    or "", "leads": queued items a HIGH/CRITICAL finding covers}."""
    queue = [e for e in _ordered(session) if _queued(e)]
    block = runtime_block(session) if queue else ""
    items = [{**_shown(session, e), "blocked": block} for e in queue[:MAX_ENTRIES]]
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


def _hex_values(text: str) -> set[int]:
    return {int(m, 16) for m in re.findall(r"(?<![0-9A-Za-z_])(?:0x)?([0-9a-fA-F]{6,16})"
                                           r"(?![0-9A-Za-z_])", text)}


def _mentions(text: str, e: Mapping[str, Any], by_api: bool = True) -> bool:
    """Whether a text names an entry: its canonical sink (any spelling contains it; not when
    `by_api` is False), its function or its address (with or without 0x, any zero padding)."""
    low = text.lower()
    if by_api and e.get("api") and str(e["api"]) in low:
        return True
    fn = str(e.get("function") or "").lower()
    if fn and fn in low:
        return True
    addr = _addr(e.get("address"))
    return bool(addr) and int(addr, 16) in _hex_values(text)


def _shows(rec: Mapping[str, Any] | None, e: Mapping[str, Any]) -> bool:
    """A cited record that can settle an entry: a host tool record that names it."""
    if not _host_tool_record(rec):
        return False
    loc = rec.get("location") if isinstance(rec.get("location"), Mapping) else {}
    text = " ".join([str(rec.get("raw_excerpt") or "")[:_ev.EXCERPT_CAP],
                     str(rec.get("summary") or ""), *(str(v) for v in loc.values())])
    return _mentions(text, e)


def _refused_for(session: Any, e: Mapping[str, Any]) -> bool:
    """Whether the log holds a runtime call about this entry (its arguments name it) that the
    operator denied or a host gate refused (BLOCKING_REFUSALS), or a break whose breakpoint the
    target never reached (ReTrace's reading of the answer, `debuggee_gate.MISSED_FIELD`) whose
    arguments name the entry's own address or function: a break on an API is about every call
    of it, so it settles none (security review S2)."""
    import json
    for entry in (getattr(session, "investigation_log", None) or [])[-2000:]:
        if not (isinstance(entry, dict) and not _rplan.is_record(entry)
                and _runtime_tool(entry.get("tool"))):
            continue
        refused = entry.get("approved") is False or entry.get("refused") in BLOCKING_REFUSALS
        if not (refused or entry.get(_gate.MISSED_FIELD)):
            continue
        try:
            args = json.dumps(entry.get("args"), ensure_ascii=False, default=str)[:20000]
        except (TypeError, ValueError):
            continue
        if _mentions(args, e, by_api=refused):
            return True
    return False


def entries_named(session: Any, args: Any) -> list[str]:
    """The ids of the entries a runtime call's arguments name by their own address or function
    (batch 30): the mapping `_refused_for` uses for a missed break, which a break on an API
    settles none of. At most MAX_REFS * 2."""
    import json
    try:
        text = json.dumps(args, ensure_ascii=False, default=str)[:20000]
    except (TypeError, ValueError):
        return []
    return [e["id"] for e in _ordered(session) if _mentions(text, e, by_api=False)
            ][:MAX_REFS * 2]


def record(session: Any, entry_id: str, outcome: str, *, reason: str,
           evidence_refs: list[str], origin: str) -> dict[str, Any]:
    """Record an outcome on an entry (origin "llm" or "human"). Returns the updated entry.

    Every outcome: `blocked` needs a reason; `confirmed` needs a CONFIRMED_* finding at the
    entry. The model's outcome (origin "llm") also needs ReTrace's own proof:

    * never on an entry an analyst settled, decided or reviewed, nor over a runtime confirmation;
    * `confirmed` on a HIGH/CRITICAL finding: confirmed at runtime or citing a runtime record
      ReTrace produced (a static confirmation does not settle its runtime check);
    * `refuted` and `not_applicable`: a cited host tool record that names the entry (its API,
      function or address), no stored call site contradicting it (`rejection.objection`), and,
      on a HIGH/CRITICAL finding, the finding itself REJECTED through admission first;
    * `blocked`: the project is blocked (`runtime_block`), or the log holds a runtime call about
      the entry that the operator denied or a host gate refused (BLOCKING_REFUSALS), or a break
      at its own address or function that the target never reached
      (`debuggee_gate.MISSED_FIELD`).

    The model's outcome is stored with the finding's state (`finding_state`) and stops counting
    when that state changes. Raises OutcomeRejected (fixed wording). The caller persists the
    session."""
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
    llm = by == "llm"
    if llm and (entry["decided_by"] == "analyst" or entry["_analyst"]):
        raise OutcomeRejected(ANALYST_SETTLED)
    base = next((b for b in _base_memo(session) if b["id"] == eid), entry)
    if llm and base["outcome"] == "confirmed" and outcome != "confirmed":
        raise OutcomeRejected(CONFIRMED_SETTLED)
    text = _one_line(reason)[:_reason_cap(by)]
    known = _ev.index(getattr(session, "evidence", None) or []) or {}
    refs = [r for r in dict.fromkeys(str(x) for x in (evidence_refs or [])[:50])
            if r in known][:MAX_REFS]
    if outcome == "blocked":
        if not text:
            raise OutcomeRejected(BLOCKED_NEEDS_REASON)
        if llm and not runtime_block(session) and not _refused_for(session, entry):
            raise OutcomeRejected(BLOCKED_NOT_SHOWN)
    if outcome == "confirmed":
        f = _finding_at(session, entry)
        if f is None or not st.is_confirmed(f.get("status")):
            raise OutcomeRejected(CONFIRMED_NEEDS_FINDING)
        if (llm and _band(f) in SETTLE_BANDS
                and st.normalize(f.get("status")) != st.CONFIRMED_DYNAMIC
                and not _runtime_ref(f, known)):
            raise OutcomeRejected(CONFIRMED_NEEDS_RUNTIME)
    if outcome in ("refuted", "not_applicable") and llm:
        if entry["_high"] and not entry["_rejected"]:
            raise OutcomeRejected(REJECT_FINDING_FIRST)
        if not any(_shows(known.get(r), entry) for r in refs):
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
                           "decided_by": by, "updated_at": time.time(),
                           "finding_state": entry["_state"]}
    if history:
        row["history"] = history[-MAX_HISTORY:]
    store[eid] = row
    if origin == "human" and (prior or {}).get("outcome") != outcome:
        # The analyst changed a ledger outcome (batch 29): progress, so the pauses asked before
        # it no longer count, and the block they set lifts now. The new input sets counted since
        # start again (batch 30). A model's outcome change is not: it could flip an item to
        # reset the streak and the new-input cap at will (security review S3); for the model
        # only runtime evidence counts (`Session.add_evidence`).
        session.pause_streak = None
        session.input_resets = {}
    return next(_shown(session, e) for e in _ordered(session) if e["id"] == eid)


def _make_room(session: Any, store: dict[str, Any]) -> None:
    """Keep at most MAX_RECORDED outcomes: drop the model's oldest, those about entries the
    ledger no longer lists first. Never an analyst's."""
    if len(store) < MAX_RECORDED:
        return
    current = set()
    for e in _ordered(session):
        current.add(e["id"])
        current.update(e.get("_aliases") or ())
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


