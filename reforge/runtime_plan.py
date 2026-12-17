"""Plan-scoped approval for a runtime check (ADR 0008, batch 25).

Today an approval covers one call, and a runtime check of one static lead takes several: set a
breakpoint and run, read the arguments, read the buffer, maybe run again. One card per call made
the analyst judge each step without seeing the check it belongs to, and in the owner's real run
several HIGH leads never got a runtime check at all.

A runtime plan is one card for one bounded check. The model proposes it with
`propose_runtime_plan` (a host tool, `agent._propose_plan`); the operator approves, denies
or narrows it (`POST /api/projects/{pid}/plans/{plan_id}`); while it is active, an x64dbg call
runs without its own card only when everything it names is inside the plan
(`agent._plan_covers`, then `policy.requires_approval`). Anything else asks as before.

What this module owns:

* the plan object of the batch 25 contract, built from the model's fields by a grammar
  (`build`): nothing the model writes beyond those validated fields reaches the card, the bounds
  or the hash; `target_sha256`, `image_verified` and `image_name` come from the host;
* narrowing (`narrow`): it can only remove or lower, anything else raises `Widening` (a 422);
* coverage of one call (`covers`) and the run budget (`RUN_TOOLS`, counted by `note_call`);
* the plan's life: `request` waits for the operator, `decide` answers, `end` closes it (budget,
  expiry, revoke, another file or no debuggee, a name mismatch, the end of the turn) and writes
  the finished record to the investigation log, the one place it survives a restart.

Plans are in-process state (`Session.runtime_plans`) and are never persisted: a plan expires with
its turn, and a restart ends every one of them. A plan never confirms anything: a
CONFIRMED_DYNAMIC still needs a host runtime record that passes the success predicate (ADR 0007).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import secrets
import time
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger("reforge.runtime_plan")

#: The debugger server a plan covers (the first version: x64dbg only, ADR 0008).
PLAN_SERVER = "x64dbg"
#: The tools a plan may list, a closed allow-list (contract).
PLAN_TOOLS = ("BreakAtApiAndInspect", "BreakAndInspect", "ReadCallArguments", "ReadStringSmart",
              "MemoryRead", "DebugRun", "WaitForBreak", "GetCallStack")
MAX_BREAKPOINTS = 8
MAX_READS = 8
MAX_READ_BYTES = 4096
#: The default read size when the model gives none.
DEFAULT_READ_BYTES = 256
#: The run budget: default 3, at most 5 (owner decision 2, 2026-12-16).
MAX_RUNS_DEFAULT = 3
MAX_RUNS_CAP = 5
HYPOTHESIS_MAX = 300
#: Expiry: the end of the turn or this many minutes, whichever comes first (owner decision 5).
PLAN_MINUTES = 15
#: Plans of this process kept for the listing (the active one and the recent ones).
PLANS_KEPT = 20
#: The only safety mode with plans (owner decision 3).
PLAN_MODE = "assisted"

END_REASONS = ("budget", "expired", "revoked", "target_changed", "no_debuggee", "turn_end",
               "name_mismatch", "role_end", "mode_static", "unanswered", "wrap_up")
#: Endings that come from the plan's life running out rather than from an event. When the run
#: budget had been spent by then, the record says `budget` (the plan had done what it allowed).
_PASSIVE_ENDS = frozenset({"turn_end", "expired", "role_end"})

#: Shown on the card and in the report for a plan bound by file name (owner decision 4). The
#: single source: the card (`view`), the report and the export read it from here.
NAME_ONLY_NOTE = "file matched by name only, hash not verified"
#: What the card says the plan reads beyond its read list (`view`, `reads_note`).
READS_NOTE = ("Beyond the listed reads: ReadCallArguments, BreakAndInspect and "
              "BreakAtApiAndInspect read the call's arguments and the strings they point to, and "
              "GetCallStack reads the whole call stack, without a size bound.")

#: The argument names each plan tool may carry under a plan (the x64dbg bridge's own
#: parameters, `servers/x64dbg.py`). A call with any other key is not covered: it asks for its
#: own card. `keep_breakpoint` is left out: a breakpoint a plan set does not outlive its call.
ALLOWED_ARGS = {
    "BreakAndInspect": frozenset({"addr", "arg_count", "as_strings", "timeout_seconds"}),
    "BreakAtApiAndInspect": frozenset({"module", "api", "arg_count", "as_strings",
                                       "timeout_seconds"}),
    "ReadCallArguments": frozenset({"count", "as_strings", "at"}),
    "ReadStringSmart": frozenset({"addr", "max_len"}),
    "MemoryRead": frozenset({"addr", "size"}),
    "DebugRun": frozenset(),
    "WaitForBreak": frozenset({"timeout_seconds", "poll_interval_ms"}),
    "GetCallStack": frozenset(),
}

#: What each ending means, for the model, the event and the report. Fixed text.
END_WORDS = {
    "budget": "its run budget was spent",
    "expired": "its time ran out",
    "revoked": "the operator revoked it",
    "target_changed": "x64dbg was debugging another file than the one the plan was approved for",
    "no_debuggee": "x64dbg had no live debuggee",
    "turn_end": "the turn ended",
    "name_mismatch": ("the file x64dbg was debugging was not named as the plan's file (hash not "
                      "verified)"),
    "role_end": "the role that proposed it returned to the lead",
    "mode_static": "the project was switched to static analysis",
    "unanswered": "a call outside the plan was not answered by the operator in time",
    "wrap_up": "the operator ended the analysis",
}

_PLAN_ID = re.compile(r"P-[0-9a-f]{8}")
_ADDR = re.compile(r"(?:0[xX])?([0-9a-fA-F]{1,16})")
_HEX_ADDR = re.compile(r"0[xX]([0-9a-fA-F]{1,16})")
_API = re.compile(r"([A-Za-z0-9_.-]{1,64})!([A-Za-z_?@$][A-Za-z0-9_?@$]{0,127})")
_REGISTERS = frozenset(
    "rax rbx rcx rdx rsi rdi rbp rsp rip r8 r9 r10 r11 r12 r13 r14 r15 "
    "eax ebx ecx edx esi edi ebp esp eip cip csp".split())
#: A read's expression: an address, or a register with an optional hex offset, optionally
#: dereferenced once (`rcx`, `rsp+0x28`, `[esp+0x4]`).
_READ_EXPR = re.compile(r"(\[)?([a-z0-9]{2,3})(?:([+-])0x([0-9a-f]{1,8}))?(\])?")


class PlanError(ValueError):
    """A proposal that does not fit the grammar. The message is fixed text: it never repeats
    what the model wrote."""


class Widening(ValueError):
    """A narrowing request that would widen the plan, or names what is not in it (a 422)."""


def now() -> float:
    """The wall clock plans show (`created_at`, `expires_at`; a test replaces it)."""
    return time.time()


def mono() -> float:
    """The clock expiry is enforced on: monotonic, so a wall-clock change neither extends nor
    cuts a plan (a test replaces it)."""
    return time.monotonic()


def iso(ts: float) -> str:
    return datetime.fromtimestamp(float(ts), timezone.utc).isoformat(timespec="seconds")


def _derive_run_tools() -> frozenset:
    """The plan tools that run the target: those the bundled x64dbg manifest classes
    `dynamic_execution`. Only they spend the run budget."""
    fallback = frozenset({"BreakAtApiAndInspect", "BreakAndInspect", "DebugRun"})
    try:
        path = Path(__file__).resolve().parent / "manifests" / f"{PLAN_SERVER}.json"
        rows = json.loads(path.read_text(encoding="utf-8")).get("tools") or []
        classes = {str(t.get("name")): str(t.get("risk_class") or "") for t in rows
                   if isinstance(t, dict)}
        derived = frozenset(n for n in PLAN_TOOLS if classes.get(n) == "dynamic_execution")
        return derived or fallback
    except (OSError, ValueError, AttributeError):
        return fallback


RUN_TOOLS = _derive_run_tools()


# --------------------------------------------------------------------------- the grammar
def breakpoint_key(value: Any) -> str:
    """A breakpoint as compared and shown: `0x<hex>` (lower case, no leading zeros) or
    `module!api` (the module lower case, the API as written: export names are case-sensitive),
    "" when it is neither. A plan's breakpoint needs the `0x`; a call's address may omit it, as
    BreakAndInspect's schema allows."""
    text = str(value or "").strip()
    m = _HEX_ADDR.fullmatch(text)
    if m:
        return f"0x{int(m.group(1), 16):x}"
    m = _API.fullmatch(text)
    if m:
        return f"{m.group(1).lower()}!{m.group(2)}"
    return ""


def _call_address(value: Any) -> str:
    m = _ADDR.fullmatch(str(value or "").strip())
    return f"0x{int(m.group(1), 16):x}" if m else ""


def read_key(value: Any) -> str:
    """A read's expression as compared and shown, "" when it is not one: `0x<hex>`, or a
    register with an optional hex offset, optionally dereferenced (`[rsp+0x28]`). Spaces are
    dropped, letters lowered, the offset written without leading zeros."""
    text = "".join(str(value or "").split()).lower()
    m = _HEX_ADDR.fullmatch(text)
    if m:
        return f"0x{int(m.group(1), 16):x}"
    m = _READ_EXPR.fullmatch(text)
    if not m or m.group(2) not in _REGISTERS or bool(m.group(1)) != bool(m.group(5)):
        return ""
    off = f"{m.group(3)}0x{int(m.group(4), 16):x}" if m.group(3) else ""
    inner = m.group(2) + off
    return f"[{inner}]" if m.group(1) else inner


def _int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"\s*\d{1,9}\s*", value):
        return int(value)
    return None


def _plain(text: Any, limit: int) -> str:
    """Model text for display: control and format characters dropped, whitespace collapsed, cut."""
    s = "".join(" " if unicodedata.category(ch)[0] == "C" else ch for ch in str(text or ""))
    return " ".join(s.split())[:limit]


def _tool_name(value: Any) -> str:
    name = str(value or "").strip()
    if name.startswith(PLAN_SERVER + "__"):
        name = name[len(PLAN_SERVER) + 2:]
    return name if name in PLAN_TOOLS else ""


def parse_bounds(args: dict[str, Any]) -> dict[str, Any]:
    """The model's fields, grammar-checked: {finding_id, hypothesis, breakpoints, reads, tools,
    max_runs}. Raises PlanError with fixed text. Nothing else the model sent is read: a
    `target_sha256`, an `image_verified` or a longer budget in any other field is ignored."""
    if not isinstance(args, dict):
        raise PlanError("the plan's fields must be an object")
    fid = str(args.get("finding_id") or "").strip()
    if not re.fullmatch(r"F-[A-Za-z0-9-]{1,64}", fid):
        raise PlanError("finding_id must be the id (F-...) of a recorded finding")
    hypothesis = _plain(args.get("hypothesis"), HYPOTHESIS_MAX)
    if not hypothesis:
        raise PlanError("hypothesis is required: one line saying what the check should show")
    raw_bps = args.get("breakpoints") or []
    if not isinstance(raw_bps, list) or len(raw_bps) > MAX_BREAKPOINTS:
        raise PlanError(f"breakpoints must be a list of at most {MAX_BREAKPOINTS} entries")
    breakpoints: list[str] = []
    for bp in raw_bps:
        key = breakpoint_key(bp)
        if not key:
            raise PlanError("each breakpoint must be an address (0x...) or module!api "
                            "(e.g. kernel32.dll!CreateProcessA)")
        if key not in breakpoints:
            breakpoints.append(key)
    raw_reads = args.get("reads") or []
    if not isinstance(raw_reads, list) or len(raw_reads) > MAX_READS:
        raise PlanError(f"reads must be a list of at most {MAX_READS} entries")
    reads: list[dict[str, Any]] = []
    for r in raw_reads:
        if not isinstance(r, dict):
            raise PlanError("each read must be an object {expr, max_bytes}")
        expr = read_key(r.get("expr"))
        if not expr:
            raise PlanError("each read's expr must be an address (0x...) or a register with an "
                            "optional hex offset (rcx, rsp+0x28, [esp+0x4])")
        size = DEFAULT_READ_BYTES if r.get("max_bytes") is None else _int(r.get("max_bytes"))
        if size is None or not 1 <= size <= MAX_READ_BYTES:
            raise PlanError(f"each read's max_bytes must be a whole number from 1 to "
                            f"{MAX_READ_BYTES}")
        row = {"expr": expr, "max_bytes": size}
        if row not in reads:
            reads.append(row)
    raw_tools = args.get("tools")
    if not isinstance(raw_tools, list) or not raw_tools:
        raise PlanError("tools must list the x64dbg tools the check needs, from: "
                        + ", ".join(PLAN_TOOLS))
    tools: list[str] = []
    for t in raw_tools:
        name = _tool_name(t)
        if not name:
            raise PlanError("tools may only name: " + ", ".join(PLAN_TOOLS))
        if name not in tools:
            tools.append(name)
    runs = MAX_RUNS_DEFAULT if args.get("max_runs") is None else _int(args.get("max_runs"))
    if runs is None or not 1 <= runs <= MAX_RUNS_CAP:
        raise PlanError(f"max_runs must be a whole number from 1 to {MAX_RUNS_CAP}")
    return {"finding_id": fid, "hypothesis": hypothesis, "breakpoints": breakpoints,
            "reads": reads, "tools": tools, "max_runs": runs}


#: The fields the plan's hash covers: the bounds the operator approved, and what binds them.
_HASHED = ("plan_id", "finding_id", "target_sha256", "image_verified", "image_name",
           "image_size", "breakpoints", "reads", "tools", "max_runs", "expires_at")


def plan_hash(plan: dict[str, Any]) -> str:
    body = {k: plan.get(k) for k in _HASHED}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"))
                          .encode("utf-8")).hexdigest()


def build(bounds: dict[str, Any], *, target_sha256: str | None, image_verified: bool,
          image_name: str, hypothesis: str, inputs: dict[str, Any],
          turn_deadline: float | None = None,
          image_size: int | None = None, role: str = "", call_id: str = "") -> dict[str, Any]:
    """A proposed plan from validated bounds (`parse_bounds`) and the host's binding.
    `hypothesis` is the caller's redacted copy of the model's line. `turn_deadline`: the
    monotonic time (`mono`) the turn's own limit ends it, when it has one (the plan never
    outlives it). `image_size`: the debugged file's size when x64dbg reported one (a plan bound
    by name binds to it too). `role`, `call_id`: the team role that proposed it and the lead's
    delegation it runs under ("" for a single agent); the plan ends when that role returns.
    `inputs` (batch 30): the input set when it was proposed, {input_id, command_line: {args,
    verified} | None, staged: [{name, size, sha256}]}. Inputs do not bind the plan (they are not
    in its hash): each change asks on its own card."""
    created, started = now(), mono()
    left = PLAN_MINUTES * 60.0
    if turn_deadline is not None:
        left = max(0.0, min(left, float(turn_deadline) - started))
    plan = {
        "plan_id": "P-" + secrets.token_hex(4),
        "finding_id": bounds["finding_id"],
        "hypothesis": _plain(hypothesis, HYPOTHESIS_MAX),
        "target_sha256": target_sha256 or None,
        "image_verified": bool(image_verified),
        "image_name": str(image_name or ""),
        "image_size": image_size if isinstance(image_size, int) and image_size > 0 else None,
        "role": str(role or ""),
        "call_id": str(call_id or ""),
        "breakpoints": list(bounds["breakpoints"]),
        "reads": [dict(r) for r in bounds["reads"]],
        "tools": list(bounds["tools"]),
        "max_runs": int(bounds["max_runs"]),
        "runs_used": 0,
        "created_at": iso(created),
        "expires_at": iso(created + left),
        # Enforced on this, never on the wall-clock text above (kept out of views and records).
        "_expires_mono": started + left,
        "state": "proposed",
        "end_reason": None,
        "decision": None,
        "plan_sha256": "",
        "calls": [],
        "inputs": inputs,
    }
    plan["plan_sha256"] = plan_hash(plan)
    return plan


# --------------------------------------------------------------------------- narrowing
_NARROW_KEYS = frozenset({"max_runs", "drop_breakpoints", "drop_reads", "drop_tools"})


def narrow(plan: dict[str, Any], request: dict[str, Any] | None) -> dict[str, Any]:
    """Apply the operator's narrowing to a proposed plan, in place; returns what was removed or
    lowered ({} when nothing). Raises Widening for anything that would widen the plan or names
    what is not in it; the plan is unchanged then."""
    request = dict(request or {})
    unknown = set(request) - _NARROW_KEYS
    if unknown:
        raise Widening("narrowing takes only max_runs, drop_breakpoints, drop_reads and "
                       "drop_tools")
    changed: dict[str, Any] = {}
    runs = plan["max_runs"]
    if request.get("max_runs") is not None:
        value = _int(request["max_runs"])
        if value is None or value < 1:
            raise Widening("max_runs must be a whole number of at least 1")
        if value > plan["max_runs"]:
            raise Widening("max_runs can only be lowered")
        if value < plan["max_runs"]:
            runs = value
            changed["max_runs"] = {"from": plan["max_runs"], "to": value}
    bps = list(plan["breakpoints"])
    drop = request.get("drop_breakpoints") or []
    if not isinstance(drop, list):
        raise Widening("drop_breakpoints must be a list")
    dropped_bps = []
    for value in drop:
        key = breakpoint_key(value)
        if key not in bps:
            raise Widening("drop_breakpoints names a breakpoint that is not in the plan")
        bps.remove(key)
        dropped_bps.append(key)
    reads = [dict(r) for r in plan["reads"]]
    idx = request.get("drop_reads") or []
    if not isinstance(idx, list) or any(_int(i) is None or not 0 <= _int(i) < len(reads)
                                        for i in idx):
        raise Widening("drop_reads must list indexes of the plan's reads")
    drop_idx = sorted({_int(i) for i in idx})
    dropped_reads = [reads[i] for i in drop_idx]
    reads = [r for i, r in enumerate(reads) if i not in drop_idx]
    tools = list(plan["tools"])
    drop_tools = request.get("drop_tools") or []
    if not isinstance(drop_tools, list):
        raise Widening("drop_tools must be a list")
    dropped_tools = []
    for value in drop_tools:
        name = _tool_name(value)
        if name not in tools:
            raise Widening("drop_tools names a tool that is not in the plan")
        tools.remove(name)
        dropped_tools.append(name)
    if not tools:
        raise Widening("a plan keeps at least one tool: deny it instead")
    if dropped_bps:
        changed["breakpoints"] = dropped_bps
    if dropped_reads:
        changed["reads"] = dropped_reads
    if dropped_tools:
        changed["tools"] = dropped_tools
    plan.update(max_runs=runs, breakpoints=bps, reads=reads, tools=tools)
    return changed


# --------------------------------------------------------------------------- coverage
def call_bounds(bare: str, args: dict[str, Any]) -> tuple[list[str], list[tuple[str, int]]] | None:
    """(breakpoints, reads) one call of a plan tool names, None when an argument the plan bounds
    is missing or not in its grammar (the call is then not covered)."""
    args = args if isinstance(args, dict) else {}
    if bare == "BreakAndInspect":
        addr = _call_address(args.get("addr"))
        return ([addr], []) if addr else None
    if bare == "BreakAtApiAndInspect":
        key = breakpoint_key(f"{str(args.get('module') or '').strip()}!"
                             f"{str(args.get('api') or '').strip()}")
        return ([key], []) if key else None
    if bare in ("MemoryRead", "ReadStringSmart"):
        expr = read_key(args.get("addr"))
        size = _int(args.get("size")) if bare == "MemoryRead" else (
            DEFAULT_READ_BYTES if args.get("max_len") is None else _int(args.get("max_len")))
        if not expr or size is None or size < 1:
            return None
        return [], [(expr, size)]
    return [], []


def covers(plan: dict[str, Any], bare: str, args: dict[str, Any]) -> bool:
    """Whether the plan's bounds cover this call: the tool is listed, every breakpoint it names
    is in the plan, every read is within one of the plan's reads, and a run tool has budget
    left. The target binding and the expiry are checked by the caller."""
    if plan.get("state") != "active" or bare not in plan.get("tools", ()):
        return False
    if not isinstance(args, dict) or set(args) - ALLOWED_ARGS.get(bare, frozenset()):
        return False                         # an argument the plan does not know: a card
    named = call_bounds(bare, args)
    if named is None:
        return False
    bps, reads = named
    if any(b not in plan["breakpoints"] for b in bps):
        return False
    for expr, size in reads:
        if not any(r["expr"] == expr and size <= int(r["max_bytes"]) for r in plan["reads"]):
            return False
    if bare in RUN_TOOLS and int(plan.get("runs_used", 0)) >= int(plan["max_runs"]):
        return False
    return True


def canonical_args(bare: str, args: dict[str, Any]) -> dict[str, Any]:
    """A covered call's arguments with its bounded ones in the form the plan holds them, so what
    runs is exactly what was approved: `addr` as the breakpoint or read key (`0x401234`, `rcx`,
    `[rsp+0x28]`), `module` and `api` split from the `module!api` key. Call only after `covers`."""
    out = dict(args)
    if bare == "BreakAndInspect":
        out["addr"] = _call_address(args.get("addr"))
    elif bare == "BreakAtApiAndInspect":
        key = breakpoint_key(f"{str(args.get('module') or '').strip()}!"
                             f"{str(args.get('api') or '').strip()}")
        out["module"], _sep, out["api"] = key.partition("!")
    elif bare in ("MemoryRead", "ReadStringSmart"):
        out["addr"] = read_key(args.get("addr"))
        if bare == "MemoryRead":
            out["size"] = str(_int(args.get("size")))
    return out


def budget_spent_by(plan: dict[str, Any], bare: str) -> bool:
    """A run asked for with no run left in the budget: the plan ends ("budget")."""
    return (plan.get("state") == "active" and bare in RUN_TOOLS
            and bare in plan.get("tools", ())
            and int(plan.get("runs_used", 0)) >= int(plan["max_runs"]))


def seconds_left(plan: dict[str, Any]) -> float:
    """Seconds until the plan expires, on the monotonic clock (0 when it has)."""
    deadline = plan.get("_expires_mono")
    if not isinstance(deadline, (int, float)):
        return 0.0
    return max(0.0, float(deadline) - mono())


def expired(plan: dict[str, Any]) -> bool:
    return seconds_left(plan) <= 0


# --------------------------------------------------------------------------- session state
def plans(session: Any) -> dict[str, dict[str, Any]]:
    store = getattr(session, "runtime_plans", None)
    if not isinstance(store, dict):
        store = {}
        session.runtime_plans = store
    return store


def _waiters(session: Any) -> dict[str, asyncio.Future]:
    store = getattr(session, "plan_waiters", None)
    if not isinstance(store, dict):
        store = {}
        session.plan_waiters = store
    return store


def _queued(session: Any) -> list[dict[str, Any]]:
    store = getattr(session, "plan_events", None)
    if not isinstance(store, list):
        store = []
        session.plan_events = store
    return store


def valid_id(plan_id: Any) -> bool:
    return isinstance(plan_id, str) and bool(_PLAN_ID.fullmatch(plan_id))


def get(session: Any, plan_id: Any) -> dict[str, Any] | None:
    return plans(session).get(plan_id) if valid_id(plan_id) else None


def add(session: Any, plan: dict[str, Any]) -> None:
    store = plans(session)
    store[plan["plan_id"]] = plan
    for old in list(store)[:-PLANS_KEPT]:
        if store[old].get("state") not in ("proposed", "active"):
            del store[old]


def open_plan(session: Any) -> dict[str, Any] | None:
    """The plan that is proposed or active, if any (one at a time per project)."""
    for plan in reversed(list(plans(session).values())):
        if plan.get("state") in ("proposed", "active"):
            return plan
    return None


def active(session: Any) -> dict[str, Any] | None:
    """The active plan, after ending it if it has expired."""
    plan = open_plan(session)
    if plan is None or plan.get("state") != "active":
        return None
    if expired(plan):
        end(session, plan, "expired")
        return None
    return plan


def runs_target(plan: dict[str, Any]) -> bool:
    """Whether the plan lists a tool that runs the target (`RUN_TOOLS`)."""
    return any(t in RUN_TOOLS for t in plan.get("tools") or ())


def view(plan: dict[str, Any]) -> dict[str, Any]:
    """The plan as the API, the events and the UI show it: the contract's fields, the calls
    made under it, and what the card must say: the time left (`expires_in_s`, while proposed or
    active), whether it runs the target (`runs_target`) and, then only, that the target runs
    unisolated (`unisolated_reason`), what the tools read beyond the read list (`reads_note`),
    and for a plan bound by name `image_note`."""
    from . import execution, policy
    out = {k: (json.loads(json.dumps(v)) if isinstance(v, (dict, list)) else v)
           for k, v in plan.items() if not k.startswith("_")}
    if plan.get("state") in ("proposed", "active"):
        out["expires_in_s"] = int(seconds_left(plan))
    runs = runs_target(plan)
    out["runs_target"] = runs
    out["unisolated_reason"] = (policy.UNISOLATED_REASON
                                if runs and execution.unisolated("dynamic_execution") else None)
    out["reads_note"] = READS_NOTE
    if not plan.get("image_verified"):
        out["image_note"] = NAME_ONLY_NOTE
    return out


def record(plan: dict[str, Any]) -> dict[str, Any]:
    """What the investigation log keeps of a plan (and the report and the export read)."""
    keep = ("plan_id", "finding_id", "hypothesis", "target_sha256", "image_verified",
            "image_name", "image_size", "role", "call_id", "breakpoints", "reads", "tools", "max_runs", "runs_used",
            "created_at", "expires_at", "ended_at", "state", "end_reason", "decision",
            "plan_sha256", "calls", "inputs")
    return {k: json.loads(json.dumps(plan.get(k))) for k in keep if k in plan}


def is_record(entry: Any) -> bool:
    """A row of the investigation log that is not a tool call: a runtime plan's record, and since
    batch 31 a meta-tool row or a control event (`kind` "meta" or "control",
    `Session.log_meta`, `Session.log_control`). Every count or scan of tool calls skips it."""
    return isinstance(entry, dict) and bool(entry.get("kind"))


def _log(session: Any, plan: dict[str, Any], summary: str, note: str = "") -> None:
    log = getattr(session, "investigation_log", None)
    if not isinstance(log, list):
        return
    entry = {"ts": now(), "kind": "runtime_plan", "plan_id": plan["plan_id"],
             "summary": summary, "plan": record(plan)}
    if note:
        entry["operator_note"] = note
    log.append(entry)


def summary(plan: dict[str, Any]) -> str:
    """One line for the log: the plan, the lead, the decision, the runs and the end. Fixed text
    and validated fields only."""
    d = plan.get("decision") or {}
    who = str(d.get("by") or "the operator")
    text = f"Runtime plan {plan['plan_id']} for {plan['finding_id']}"
    if plan.get("state") == "denied":
        text += f": denied by {who} at {d.get('at') or '?'}"
    elif d:
        text += f": approved by {who} at {d.get('at') or '?'}"
    else:
        text += ": not answered"
    text += f"; {int(plan.get('runs_used') or 0)} of {plan.get('max_runs')} runs used"
    if plan.get("end_reason"):
        text += f"; ended: {plan['end_reason']}"
    if not plan.get("image_verified"):
        text += f"; {NAME_ONLY_NOTE}"
    return text


async def request(session: Any, plan: dict[str, Any], *, timeout: float | None,
                  event: dict[str, Any]) -> dict[str, Any] | None:
    """Show the plan's card (`status` with code `awaiting_plan`) and wait for the operator:
    their decision {"approve", "note"}, or None when nobody answered in time (the plan then
    ends, `expired`). The wait is the shorter of `timeout` (the approval timeout) and the plan's
    own time left; `expires_in_s` on the event is that wait."""
    fut: asyncio.Future = asyncio.get_running_loop().create_future()
    _waiters(session)[plan["plan_id"]] = fut
    limit = seconds_left(plan)
    if timeout and float(timeout) > 0:
        limit = min(limit, float(timeout))
    try:
        card = view(plan)
        card["expires_in_s"] = int(limit)
        await session.emit("status", code="awaiting_plan", plan=card, busy=True,
                           expires_in_s=int(limit), **event)
        try:
            return dict(await asyncio.wait_for(fut, max(limit, 0.001)))
        except asyncio.TimeoutError:
            if plan.get("state") == "proposed":
                end(session, plan, "expired")
            return None
    finally:
        _waiters(session).pop(plan["plan_id"], None)


def decide(session: Any, plan_id: str, approve: bool, *, note: str = "",
           narrowing: dict[str, Any] | None = None, by: str = "", note_hmac: str | None = None,
           ) -> bool:
    """The operator's answer to a proposed plan. Narrowing is applied first and raises Widening
    (nothing is decided then). Returns False when the plan is not waiting for a decision (late,
    withdrawn, already answered, or past its expiry: it ends then, `expired`)."""
    plan = get(session, plan_id)
    fut = _waiters(session).get(plan_id)
    if plan is None or plan.get("state") != "proposed" or fut is None or fut.done():
        return False
    if expired(plan):
        end(session, plan, "expired")
        return False
    changed = narrow(plan, narrowing) if approve else {}
    plan["state"] = "active" if approve else "denied"
    plan["decision"] = {"by": str(by or "operator"), "at": iso(now()),
                        "decision": "approve" if approve else "deny",
                        "note_hmac": note_hmac or None, "narrowed": changed}
    plan["plan_sha256"] = plan_hash(plan)
    if not approve:
        plan["ended_at"] = iso(now())
    _log(session, plan, summary(plan), note=_clean_note(session, note))
    fut.set_result({"approve": bool(approve), "note": str(note or "")})
    return True


def _clean_note(session: Any, note: Any) -> str:
    """The operator's note as the log keeps it: redacted like an approval's (`agent._logged_note`)."""
    try:
        from .agent import _logged_note
        return _logged_note(session, str(note or "")) if note else ""
    except Exception:  # noqa: BLE001 - a log entry never holds what could not be redacted
        return "<withheld: it could not be redacted>" if note else ""


def end(session: Any, plan: dict[str, Any], reason: str) -> bool:
    """End a proposed or active plan for `reason` (END_REASONS); its finished record goes to the
    investigation log and a `plan_ended` event is queued (`flush`). False when it had ended."""
    if plan.get("state") not in ("proposed", "active") or reason not in END_REASONS:
        return False
    if reason in _PASSIVE_ENDS and plan.get("state") == "active" and runs_target(plan) \
            and int(plan.get("runs_used") or 0) >= int(plan.get("max_runs") or 0):
        reason = "budget"
    was = plan["state"]
    plan["state"] = "ended"
    plan["end_reason"] = reason
    plan["ended_at"] = iso(now())
    fut = _waiters(session).get(plan["plan_id"])
    if was == "proposed" and fut is not None and not fut.done():
        # Answered, not cancelled: a cancelled future would surface in the waiting turn as if
        # the turn itself had been stopped.
        fut.set_result({"approve": False, "note": "", "ended": reason})
    _log(session, plan, summary(plan))
    _queued(session).append({"plan_id": plan["plan_id"], "end_reason": reason,
                             "text": f"Runtime plan {plan['plan_id']} ended: "
                                     f"{END_WORDS[reason]}.",
                             "plan": view(plan)})
    return True


def end_open(session: Any, reason: str) -> list[str]:
    """End every proposed or active plan (the turn ended, the project turned static)."""
    ended = []
    for plan in list(plans(session).values()):
        if end(session, plan, reason):
            ended.append(plan["plan_id"])
    return ended


def revoke(session: Any, plan_id: str, by: str = "") -> bool:
    plan = get(session, plan_id)
    if plan is None or plan.get("state") != "active":
        return False
    plan["revoked_by"] = str(by or "operator")
    return end(session, plan, "revoked")


def note_call(session: Any, plan: dict[str, Any], bare: str, *, executed: bool,
              evidence_id: str | None, is_error: bool, input_id: str) -> None:
    """A call made under the plan, with the input set it ran with (batch 30): kept on the plan,
    and a run spends the budget."""
    run = bare in RUN_TOOLS
    if executed and run:
        plan["runs_used"] = int(plan.get("runs_used", 0)) + 1
    plan.setdefault("calls", []).append({
        "at": iso(now()), "tool": f"{PLAN_SERVER}__{bare}", "run": run,
        "evidence_id": evidence_id or None, "is_error": bool(is_error),
        "executed": bool(executed), "input_id": input_id})


async def _emit_ended(session: Any, payload: dict[str, Any]) -> None:
    body = {k: v for k, v in payload.items() if not k.startswith("_")}
    try:
        await session.emit("status", code="plan_ended",
                           busy=bool(getattr(session, "busy", False)), **body)
    except Exception:  # noqa: BLE001 - the plan has ended whatever the stream does
        log.debug("plan_ended event for %s not sent", body.get("plan_id"), exc_info=True)


async def flush(session: Any) -> None:
    """The running turn's flush: emit the queued `plan_ended` events not emitted yet, and take
    them off the queue (the turn has told its model, `agent._plan_ended_note`)."""
    queued = _queued(session)
    while queued:
        payload = queued.pop(0)
        if not payload.get("_emitted"):
            await _emit_ended(session, payload)


async def announce(session: Any) -> None:
    """A route's flush (revoke, the listing, the static switch): emit the queued `plan_ended`
    events at once, but leave them queued, so the running turn still tells its model."""
    for payload in list(_queued(session)):
        if not payload.get("_emitted"):
            payload["_emitted"] = True
            await _emit_ended(session, payload)


def forget_ended(session: Any) -> None:
    """At a turn's start: endings queued outside any turn concern no model; drop them."""
    _queued(session).clear()


def listing(session: Any) -> dict[str, Any]:
    """GET /api/projects/{pid}/plans: this process's plans, newest first (never persisted)."""
    current = active(session)
    rows = [view(p) for p in reversed(list(plans(session).values()))]
    return {"plans": rows, "active": current["plan_id"] if current else None,
            "max_runs_cap": MAX_RUNS_CAP, "plan_minutes": PLAN_MINUTES,
            "plan_tools": list(PLAN_TOOLS)}


def logged_plans(session: Any) -> list[dict[str, Any]]:
    """Each plan's latest record in the investigation log (the report's and the export's
    "Runtime plans"), oldest first, with the calls made under it."""
    latest: dict[str, dict[str, Any]] = {}
    for e in getattr(session, "investigation_log", None) or []:
        if isinstance(e, dict) and e.get("kind") == "runtime_plan" \
                and isinstance(e.get("plan"), dict) and valid_id(e.get("plan_id")):
            latest.pop(e["plan_id"], None)
            latest[e["plan_id"]] = dict(e["plan"])
    return list(latest.values())
