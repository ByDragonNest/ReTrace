"""The target-state gate before a dynamic debugger call (batch 21).

In the owner's real run x64dbg kept answering with no debuggee loaded, and the file it had been
debugging was a copy on the Desktop, not the project's target: 23% of the run's evidence came from
a debugger whose state nobody had checked. The model could not tell, because nothing told it.

The rule: before a call that runs the debuggee (risk class `dynamic_execution`) or reads its
memory, registers or call arguments (`DEBUGGEE_READS`), the host holds an `x64dbg_state` reading
taken in this turn after the debugger last ran (`agent._target_gate`). That reading must show a
live debuggee (`paused` or `running`) whose image is on disk and, when the debugger reports its
SHA-256, is the project's target. Otherwise the call is refused with fixed text that sends the
model to `wait_for_reload(kind="operator_action")`, and the debugger's gated tools stay closed
until a state reading shows the target alive (`agent._note_state_reading`).

This module is pure: it reads the state tool's answer and decides. The agent does the calling,
the bookkeeping and the telling. Nothing a server or the target wrote is ever repeated in a
refusal: the reasons are fixed strings keyed by what was read.
"""
from __future__ import annotations

import json
import re
import unicodedata
from typing import Any

#: The `state` values of the server contract of batch 21: `x64dbg_state` answers paused, running,
#: no_debuggee or unknown; `terminated` comes only from the wait tools (`WaitForBreak`,
#: `x64dbg_wait_for_exit`), and `x64dbg_wait_for_exit` also answers `timeout` (never an exit).
#: The older name the same server used for an exit (`terminated_confirmed`) is mapped.
STATES = ("paused", "running", "no_debuggee", "terminated", "unknown")
ALIVE = ("paused", "running")
_LEGACY = {"terminated_confirmed": "terminated", "timeout": "unknown"}
#: What the server reports for an image hash it could not compute.
UNVERIFIED = "unverified"
#: The server's `image.verified`: `local` when the bridge read the file on its own machine (the
#: plugin runs there too), else `unverified` (batch 30 reads it for `runtime_inputs.reaches`).
VERIFIED = ("local", UNVERIFIED)
_SHA256 = re.compile(r"[0-9a-f]{64}")

#: Reads of the live debuggee (memory, registers, the call stack, a call's arguments, a wait for
#: the next break): their answer is about whatever process the debugger holds, so they are gated
#: like a run. Inventory reads (modules, threads, breakpoints, the memory map) and the state and
#: exit-wait tools themselves are not.
DEBUGGEE_READS = frozenset({
    "ReadCallArguments", "MemoryRead", "ReadStringSmart", "StringGetAt", "RegisterGet",
    "GetRegisterDump", "GetCallStack", "PatternFindMem", "WaitForBreak",
    "DisasmGetInstructionRange", "MemoryBase", "MemoryGetProtect", "GetBranchDestination",
})
#: Calls that set the debuggee's inputs or change what stops it (batch 30): the command line
#: (`SetDebuggeeCommandLine`) and disabling breakpoints kept from earlier sessions
#: (`DisableBreakpoints`). Their risk class is `write_or_patch`, but they act on whatever process
#: x64dbg holds, so the debuggee must be the project target, as for a run. They do not make the
#: last reading stale.
DEBUGGEE_INPUTS = frozenset({"SetDebuggeeCommandLine", "DisableBreakpoints"})
#: Calls after which an earlier state reading is stale: everything that runs the debuggee, and
#: the two controls the manifest classes as reads although they change the process's state.
STATE_CHANGERS = frozenset({"DebugStop", "DebugPause"})
#: The wait tools: an answer of theirs that says the debuggee is gone is a reading too.
WAIT_READERS = frozenset({"WaitForBreak", "x64dbg_wait_for_exit"})
#: Refusals that pause the debugger's gated tools until a reading shows the target alive. An
#: `unknown` state refuses only the call at hand: the next gated call asks the debugger again.
BLOCKING = frozenset({"no_debuggee", "terminated", "missing_file", "other_file"})

OK, WARN, REFUSE = "ok", "warn", "refuse"

#: The polling guard (batch 22, from the ARTEX study): wait answers in a row that say the debuggee
#: is still running (WaitForBreak's timeout, x64dbg_wait_for_exit's `timeout`) before the next
#: wait is refused. Waiting again changes nothing: a break that did not come needs a breakpoint
#: where the input is used, or the operator to give the program its input.
POLL_LIMIT = 3
POLL_INSTEAD = ("Stop polling. Instead, set a breakpoint where the input is used and run again, "
                "or call wait_for_reload with kind=\"operator_action\" and numbered steps if "
                "the operator must give the program input or act in its window.")
#: The next wait, refused.
POLL_REFUSAL = ("Not run: your last {n} waits on the debugger all timed out with the debuggee "
                "still running, and nothing has changed since. " + POLL_INSTEAD)
#: After the answer of the wait that reaches the limit.
POLL_NOTE = ("\n[ReTrace: {n} waits in a row timed out with no change; another wait will be "
             "refused. " + POLL_INSTEAD + "]")
#: Added when settle_callsite is offered. A wait that timed out is no reason to record the item
#: as blocked (the ledger takes blocked only after a runtime call for it was refused or denied).
POLL_SETTLE = (" If the runtime check cannot be done now, say so in the concerned finding's "
               "missing_validation_steps; settle_callsite only as its description allows.")

#: A break that did not come (batch 28). In the owner's run the target read its command line at
#: entry and exited before every breakpoint, and the dynamic role ran the same break again and
#: again. Read from the break tools' own top-level fields (`missed_break`); the agent marks the
#: call's log entry with MISSED_FIELD, which lets the ledger take `blocked` for the entry the
#: call names (`engine.ledger`), and adds MISSED_NOTE to the answer.
BREAK_TOOLS = frozenset({"BreakAndInspect", "BreakAtApiAndInspect"})
MISSED_FIELD = "break_missed"
#: The x64dbg server's break wait (`servers/x64dbg.py`, pinned by a test): the tool's default
#: `timeout_seconds`, and the most it waits, BREAK_MARGIN under the host's call timeout and at
#: most BREAK_WAIT_MAX (`break_wait_ceiling`).
BREAK_DEFAULT_WAIT, BREAK_WAIT_MAX, BREAK_MARGIN = 30, 90, 20
#: A timeout counts as "not reached" only after a wait of at least the default, or of this share
#: of the ceiling when the ceiling is lower (security review S2): a 1-second break would
#: otherwise let the model settle any item blocked on demand.
BREAK_FLOOR_SHARE = 0.8
MISSED_ENDED, MISSED_NOT_REACHED = "ended", "not_reached"
_MISSED_WHAT = {MISSED_ENDED: "the target exited before the breakpoint",
                MISSED_NOT_REACHED: "the breakpoint was not reached in time"}
MISSED_NOTE = ("\n[ReTrace: {what} with inputs {input_id} ({summary}). The same run with the same "
               "input will do the same. Find what the target gave up on or waits for before the "
               "sink: its command-line parser, a file it opens, a registry value, an environment "
               "variable, a GUI action. Build the smallest input that gets past it and run with "
               "it: SetDebuggeeCommandLine for the command line, stage_input_file for a file it "
               "opens, Frida spawn args, or the operator in numbered steps; change one input per "
               "run.{settle}]")
MISSED_SETTLE = (" If that input cannot be supplied now, a break at the item's own address that "
                 "is not reached either lets you settle_callsite it blocked; name the missing "
                 "input in the reason.")

#: Why a call was refused, by the key `decide` returns. Fixed text only.
WHY = {
    "no_debuggee": "x64dbg has no debuggee loaded",
    "terminated": "the debuggee has terminated",
    "unknown": "the debugger did not confirm a live debuggee (its state is unknown)",
    "missing_file": "the file x64dbg is debugging does not exist on disk",
    "other_file": ("x64dbg is debugging a different file from this project's target (its SHA-256 "
                   "differs)"),
}
#: The first refusal: what happened and the one thing to do.
REFUSAL = ("Not run: {why}. ReTrace runs no debugger call on a process it cannot confirm is this "
           "project's target, so the debugger's dynamic tools are paused until x64dbg_state "
           "reports the project target loaded and alive. Do not retry them. Call wait_for_reload "
           "with kind=\"operator_action\", reason \"Load the project target in x64dbg, then send "
           "a message\", and next_plan saying what you will check once it is loaded. A tool "
           "failure is not a finding: put what is left to check in the concerned finding's "
           "missing_validation_steps.")
#: A state the debugger did not confirm: this call only, nothing is paused.
UNKNOWN_REFUSAL = ("Not run: {why}. ReTrace runs no debugger call on a process it cannot confirm "
                   "is this project's target. Call x64dbg_state: paused or running with the "
                   "project target means go on; no_debuggee means call wait_for_reload with "
                   "kind=\"operator_action\" so the operator loads the project target in x64dbg. "
                   "A tool failure is not a finding.")
#: Every later call while the tools are paused.
BLOCKED = ("Not run: the debugger's dynamic tools are paused ({why}, from ReTrace's last "
           "x64dbg_state reading). Call wait_for_reload with kind=\"operator_action\" so the "
           "operator loads the project target in x64dbg; a later x64dbg_state reading that shows "
           "it alive reopens these tools.")
#: Said before a result when the reading could not tie the debuggee to the target, or when
#: there was no reading to check: ReTrace may not read the state itself (an install whose
#: manifest still gates x64dbg_state), and the model has not read it since the debugger last ran.
WARNINGS = {
    "unchecked": ("(ReTrace could not check the debugger before this call: it may not read "
                  "x64dbg_state itself here, and you have not read it since the debugger last "
                  "ran. Call x64dbg_state to confirm the project target is loaded.)\n"),
    "unverified": ("(ReTrace could not verify that x64dbg is debugging this project's target: the "
                   "debugger did not report the file's SHA-256. Check the module path before you "
                   "rely on this result.)\n"),
    "no_image": ("(ReTrace could not verify that x64dbg is debugging this project's target: the "
                 "debugger did not report which file it is debugging.)\n"),
    "no_project_hash": ("(ReTrace could not verify that x64dbg is debugging this project's "
                        "target: the project's own SHA-256 is not known.)\n"),
    # x64dbg in a VM (batch 22): no SHA-256, a guest path, and a file name that is not the
    # project's. A name is weak evidence either way (an 8.3 short name, a renamed copy): the
    # call runs, and the expected names follow in a frame (`agent._target_gate`).
    "other_name": ("(ReTrace could not verify that x64dbg is debugging this project's target: the "
                   "debugger did not report the file's SHA-256, and the file it debugs is not "
                   "named as expected (the expected name is in the block below). A short 8.3 "
                   "name or a renamed copy of the target is fine; if it is another program, call "
                   "wait_for_reload with kind=\"operator_action\" so the operator loads the "
                   "target before you rely on this result.)\n"),
    "host_process": ("(x64dbg's main image is not this project's target, which is a library: you "
                     "are debugging through a host process. Confirm the target module is loaded "
                     "(GetModuleList) before you rely on this result.)\n"),
}
#: A server's refusal ends with the state it saw: "<reason> (debuggee state: X)".
_REFUSAL_STATE = re.compile(r"\(debuggee state: ([a-z_]{1,20})\)\s*$")


def _as_obj(result: Any) -> dict[str, Any] | None:
    text = result.get("text") if isinstance(result, dict) else result
    try:
        obj = json.loads(str(text or ""))
    except (TypeError, ValueError):
        return None
    return obj if isinstance(obj, dict) else None


def read_target(result: Any) -> dict[str, Any]:
    """Read an `x64dbg_state` answer, or the `"debuggee"` block a runtime reply opens with:
    {state, alive, pid, image}.

    `state` is one of STATES (an older server's names are mapped; anything else, a failed call or
    output that is not the tool's JSON is `unknown`). `image` is {path, exists, sha256, size,
    verified} as reported, or None when the server reported none; `sha256` is a lower-case hex
    digest, UNVERIFIED (the server says `verified: "unverified"`, or the digest is not one), or
    None; `verified` is one of VERIFIED, or None.
    Only the tool's own top-level fields are read."""
    unknown = {"state": "unknown", "alive": None, "pid": None, "image": None}
    if isinstance(result, dict) and (result.get("is_error") or result.get("timeout")):
        return unknown
    obj = _as_obj(result)
    if obj is None:
        return unknown
    if "state" not in obj and isinstance(obj.get("debuggee"), dict):
        obj = obj["debuggee"]
    raw = obj.get("state")
    state = str(raw).strip().lower() if isinstance(raw, str) else ""
    state = _LEGACY.get(state, state)
    if state not in STATES:
        state = "unknown"
    alive = obj.get("is_alive") if isinstance(obj.get("is_alive"), bool) else None
    if state in ALIVE and alive is False:
        state = "unknown"                     # the two fields disagree: not a live debuggee
    pid = obj.get("pid")
    pid = pid if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0 else None
    image = None
    img = obj.get("image")
    if isinstance(img, dict):
        sha = img.get("sha256")
        sha = str(sha).strip().lower() if isinstance(sha, str) else None
        if sha is not None and not _SHA256.fullmatch(sha):
            sha = UNVERIFIED
        if img.get("verified") == UNVERIFIED:
            sha = UNVERIFIED
        size = img.get("size")
        image = {"path": str(img["path"]) if isinstance(img.get("path"), str) else None,
                 "exists": img.get("exists") if isinstance(img.get("exists"), bool) else None,
                 "sha256": sha,
                 "size": size if isinstance(size, int) and not isinstance(size, bool) else None,
                 "verified": img["verified"] if img.get("verified") in VERIFIED else None}
    return {"state": state, "alive": state in ALIVE, "pid": pid, "image": image}


def state_from_refusal(text: Any) -> dict[str, Any] | None:
    """The reading a server's refusal carries ("<reason> (debuggee state: X)"), or None."""
    m = _REFUSAL_STATE.search(str(text or ""))
    if not m:
        return None
    state = _LEGACY.get(m.group(1), m.group(1))
    state = state if state in STATES else "unknown"
    return {"state": state, "alive": state in ALIVE, "pid": None, "image": None}


def basename(path: Any) -> str:
    """The last component of a path as the debugger reports it: split on both separators, since
    x64dbg runs on Windows (often in a VM) whatever the host ReTrace runs on."""
    return re.split(r"[\\/]", str(path or "").strip())[-1].strip()


def _unhashed(image: Any) -> bool:
    return isinstance(image, dict) and (not image.get("sha256") or image["sha256"] == UNVERIFIED)


def name_key(name: Any) -> str:
    """A file name as compared (batch 22): `session.clean_name` (the last path component, NFC,
    no format or control characters, whitespace collapsed), then NFC again, format characters
    stripped, whitespace collapsed and casefolded, so the uploader's name and the name the
    debugger reports are normalised the same way. Windows file names are case-insensitive."""
    from .session import clean_name
    text = unicodedata.normalize("NFC", clean_name(str(name or "").strip()))
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    return " ".join(text.split()).casefold()


def name_differs(image: Any, names: tuple[str, ...] | list[str] = ()) -> bool:
    """The debugger reported a path but no SHA-256, and the path's file name is none of the
    project's file names (`names`: the original upload name, the run copy's), both normalised by
    `name_key`. Unknown either way (no path, no names) is not a difference."""
    if not _unhashed(image) or not isinstance(image.get("path"), str):
        return False
    shown = name_key(basename(image["path"]))
    known = {name_key(basename(n)) for n in names or ()} - {""}
    return bool(shown and known) and shown not in known


def why(key: str, reading: dict[str, Any] | None = None) -> str:
    """The fixed reason for a REFUSE key."""
    return WHY.get(key, WHY["unknown"])


def decide(reading: dict[str, Any], project_sha256: str = "",
           library: bool = False, names: tuple[str, ...] | list[str] = ()) -> tuple[str, str]:
    """(OK | WARN | REFUSE, key). REFUSE keys are in WHY, WARN keys in WARNINGS. For a library
    target (`library`), the debugger's main image is the host process that loads it: a hash that
    differs is a warning to check the module, not a refusal.

    `names`: the project target's file names (its original upload name and the run copy's).
    When the debugger reports the file's path but not its SHA-256 (x64dbg in a VM), a name that
    matches keeps the `unverified` warning (a name is not a hash), and one that does not is the
    `other_name` warning: the call runs (an owner's decision, batch 22: a short 8.3 name or a
    renamed copy in the guest is common, and a name never proves the file either way)."""
    state = reading.get("state")
    if state not in ALIVE:
        return REFUSE, state if state in WHY else "unknown"
    image = reading.get("image")
    if not isinstance(image, dict):
        return WARN, "no_image"
    if image.get("exists") is False:
        return REFUSE, "missing_file"
    sha = image.get("sha256")
    project = str(project_sha256 or "").strip().lower()
    if not sha or sha == UNVERIFIED:
        if name_differs(image, names):
            return WARN, ("host_process" if library else "other_name")
        return WARN, "unverified"
    if not _SHA256.fullmatch(project):
        return WARN, "no_project_hash"
    if sha != project:
        return (WARN, "host_process") if library else (REFUSE, "other_file")
    return OK, ""


def gated(bare: str, risk_class: str) -> bool:
    """Whether a debugger tool needs a fresh, good reading before it runs."""
    return risk_class == "dynamic_execution" or bare in DEBUGGEE_READS or bare in DEBUGGEE_INPUTS


def changes_state(bare: str, risk_class: str) -> bool:
    """Whether an executed call makes the last reading stale."""
    return risk_class == "dynamic_execution" or bare in STATE_CHANGERS


def gone(reading: dict[str, Any] | None) -> bool:
    """The reading says there is no debuggee to talk to."""
    return bool(reading) and reading.get("state") in ("no_debuggee", "terminated")


def idle_wait(bare: str, result: Any) -> bool:
    """A wait tool's answer that says nothing changed: WaitForBreak timed out without a break, or
    x64dbg_wait_for_exit timed out (never an exit). Read from the tool's own top-level fields."""
    if bare not in WAIT_READERS:
        return False
    if isinstance(result, dict) and result.get("is_error"):
        return False
    obj = _as_obj(result)
    if obj is None:
        return False
    if bare == "x64dbg_wait_for_exit":
        return str(obj.get("state") or "").strip().lower() == "timeout"
    return obj.get("timeout") is True and obj.get("paused") is not True


def waited_long_enough(asked: Any, host_timeout: float) -> bool:
    """Whether a break that asked `asked` seconds waited at least the floor: BREAK_DEFAULT_WAIT,
    or BREAK_FLOOR_SHARE of the ceiling when that is lower. The wait is the server's: `asked`
    between 1 s and its ceiling; a value it could not read as a number waited nothing."""
    try:
        asked = int(asked)
    except (TypeError, ValueError):
        return False
    ceiling = max(1, min(BREAK_WAIT_MAX, int(host_timeout) - BREAK_MARGIN))
    return max(1, min(asked, ceiling)) >= min(BREAK_DEFAULT_WAIT, BREAK_FLOOR_SHARE * ceiling)


def missed_break(bare: str, result: Any, waited_enough: bool) -> str:
    """MISSED_ENDED or MISSED_NOT_REACHED for a break tool's answer whose breakpoint was not hit
    because the debuggee exited first (`state` terminated) or the wait ran out (`timeout`); ""
    otherwise (a hit, a stop elsewhere, a refusal). A timeout counts only after a wait of the
    floor (`waited_enough`, `waited_long_enough`) and not when the server's deadline fell while
    it resumed past a startup stop (`deadline_during_resume`). Read from the tool's own
    top-level fields."""
    if bare not in BREAK_TOOLS or (isinstance(result, dict) and result.get("is_error")):
        return ""
    obj = _as_obj(result)
    if obj is None or obj.get("hit") is not False:
        return ""
    if obj.get("state") == "terminated":
        return MISSED_ENDED
    if (obj.get("timeout") is True and waited_enough
            and obj.get("deadline_during_resume") is not True):
        return MISSED_NOT_REACHED
    return ""


def missed_note(kind: str, settle: bool, input_id: str, summary: str) -> str:
    """What follows a missed break's answer: the input set it ran with (`runtime_inputs`), and
    what to do instead of the same run again."""
    return MISSED_NOTE.format(what=_MISSED_WHAT[kind], input_id=input_id, summary=summary,
                              settle=MISSED_SETTLE if settle else "")


# ---- Binding a runtime plan to the debuggee (ADR 0008, batch 25) -------------------------------
#: Why a plan cannot be proposed on what the debugger reports, by key. Fixed text.
PLAN_UNBOUND = {
    "no_reading": "ReTrace has no reading of x64dbg's state to bind the plan to",
    "not_alive": "x64dbg has no live debuggee",
    "missing_file": "the file x64dbg is debugging does not exist on disk",
    "other_file": "x64dbg is debugging a different file from this project's target",
    "no_image": "x64dbg did not report which file it is debugging",
    "no_project_hash": "the project's own SHA-256 is not known",
    "host_process": ("x64dbg's main image is a host process, not this project's target (a "
                     "library): a plan cannot bind to it"),
    "other_name": ("x64dbg did not report the file's SHA-256, and the file it debugs is not "
                   "named as this project's target"),
    "no_name": ("x64dbg did not report the file's SHA-256, and this project has no file name to "
                "match it against"),
}


def plan_name_key(name: Any) -> str:
    """A file name as a plan binds to it: NFC, then only the ASCII letters lowered (no case
    folding of other scripts, which can make two different names equal). "" for a name a plan
    cannot bind to: empty, or carrying a control or format character (a name that could look like
    another on the card)."""
    text = unicodedata.normalize("NFC", str(name or "").strip())
    if not text or any(unicodedata.category(ch)[0] == "C" for ch in text):
        return ""
    return "".join(chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in text)


def image_size_of(image: dict[str, Any] | None) -> int | None:
    size = (image or {}).get("size")
    return size if isinstance(size, int) and not isinstance(size, bool) and size > 0 else None


def plan_image(reading: dict[str, Any] | None, verdict: str, key: str,
               names: tuple[str, ...] | list[str] = ()) -> tuple[bool, str, str]:
    """(image_verified, image_name, "") a plan binds to, or (False, "", PLAN_UNBOUND key).

    The gate's own verdict on the reading decides (`decide`): a SHA-256 equal to the project's
    binds the plan to the hash. With the hash "unverified" (x64dbg in a VM) the plan binds to the
    file's name, and only when that name is one of the project's file names (owner decision 4,
    2026-12-16); `image_verified` is then False."""
    if not isinstance(reading, dict):
        return False, "", "no_reading"
    if verdict == REFUSE:
        return False, "", key if key in ("missing_file", "other_file") else "not_alive"
    image = reading.get("image") if isinstance(reading.get("image"), dict) else None
    name = basename((image or {}).get("path"))
    if verdict == OK:
        return True, name, ""
    if key in ("no_image", "no_project_hash", "host_process", "other_name"):
        return False, "", key
    if key != "unverified" or image is None:
        return False, "", "no_reading"
    known = {plan_name_key(basename(n)) for n in names or ()} - {""}
    if not known:
        return False, "", "no_name"
    if not plan_name_key(name) or plan_name_key(name) not in known:
        return False, "", "other_name"
    return False, name, ""


def plan_binding(reading: dict[str, Any] | None, verdict: str, key: str, *,
                 image_verified: bool, image_name: str, plan_sha256: str | None,
                 project_sha256: str, image_size: int | None = None) -> str:
    """Whether a debugger call may run under a plan, by what the gate read before it:

    * "ok": the debuggee is the plan's file (its SHA-256 equals the plan's, or, for a plan bound
      by name, the hash is unverified and the file name equals the plan's `image_name`);
    * "uncovered": the reading cannot tie the call to the plan (unknown state, no image, a host
      process): the call asks for its own card, and the plan stays;
    * an end reason: "no_debuggee", "target_changed" (another file, a missing one, a hash where
      the plan had a name and the other way round, or a project target changed since), or
      "name_mismatch" (unverified hash, another file name): the plan ends, and on a name
      mismatch the call is refused (batch 22 only warns; inside a plan it refuses).

    Names compare by `plan_name_key`. `image_size`: the size the plan was bound with, when x64dbg
    reported one; a different reported size is another file ("target_changed")."""
    project = str(project_sha256 or "").strip().lower()
    if plan_sha256 and project and plan_sha256 != project:
        return "target_changed"
    if not isinstance(reading, dict):
        return "uncovered"
    if verdict == REFUSE:
        if key in ("no_debuggee", "terminated"):
            return "no_debuggee"
        if key in ("other_file", "missing_file"):
            return "target_changed"
        return "uncovered"
    if key == "host_process":
        return "uncovered"
    image = reading.get("image") if isinstance(reading.get("image"), dict) else None
    if image is None:
        return "uncovered"
    sha = image.get("sha256")
    if sha and sha != UNVERIFIED:
        if not plan_sha256 or sha != plan_sha256:
            return "target_changed"
        return "ok"
    if image_verified:
        return "target_changed"
    name = basename(image.get("path"))
    if not name:
        return "uncovered"
    shown = plan_name_key(name)
    if not shown or shown != plan_name_key(image_name):
        return "name_mismatch"
    size = image_size_of(image)
    if image_size and size and size != image_size:
        return "target_changed"
    return "ok"


# ---- Whether x64dbg debugs the project target, said after the model's x64dbg_state (batch 30) --
#: The basis of `target_match` when the debuggee could not be tied to the target either way: a
#: fixed reason per gate key.
_MATCH_UNKNOWN = {
    "no_debuggee": WHY["no_debuggee"], "terminated": WHY["terminated"], "unknown": WHY["unknown"],
    "no_image": PLAN_UNBOUND["no_image"], "no_project_hash": PLAN_UNBOUND["no_project_hash"],
    "host_process": ("x64dbg's main image is a host process; the project target is a library it "
                     "loads"),
    "no_name": PLAN_UNBOUND["no_name"],
}
#: ReTrace's line after the model's own x64dbg_state answer, by (value, basis). The `false/name`
#: line is followed by the expected file's block (`agent.expected_file_block`).
MATCH_LINE = {
    (True, "sha256"): ("[ReTrace: matches_project_target=true (x64dbg's file has the project "
                       "target's SHA-256).]"),
    (True, "name"): ("[ReTrace: matches_project_target=true, by file name only (x64dbg reports no "
                     "SHA-256; owner rule for x64dbg in a VM).]"),
    (False, "sha256"): ("[ReTrace: matches_project_target=false (x64dbg is debugging a different "
                        "file: its SHA-256 differs). Ask the operator to load the project target "
                        "(wait_for_reload, kind=\"operator_action\").]"),
    (False, "name"): ("[ReTrace: matches_project_target=false (x64dbg reports no SHA-256 and the "
                      "file is not named as the project target; the expected name is in the "
                      "block below).]"),
    (False, "missing_file"): ("[ReTrace: matches_project_target=false (the file x64dbg is "
                              "debugging is not on disk).]"),
}
MATCH_UNKNOWN_LINE = "[ReTrace: matches_project_target=unknown ({why}).]"


def target_match(reading: dict[str, Any] | None, verdict: str, key: str,
                 names: tuple[str, ...] | list[str] = ()) -> tuple[bool | None, str]:
    """(matches_project_target, basis) for a reading the gate decided (`decide`): true or false
    with `sha256`, `name` or `missing_file`, or None with the gate's key. Computed by the host,
    never by the server, which has no project. A hash that matches is true; an unverified hash
    (x64dbg in a VM) is true by name only when a plan could bind to that name (`plan_image`,
    ADR 0008 decision 4) and false when the name is another."""
    if verdict == OK:
        return True, "sha256"
    if verdict == REFUSE:
        if key == "other_file":
            return False, "sha256"
        if key == "missing_file":
            return False, "missing_file"
        return None, key
    if key == "other_name":
        return False, "name"
    if key == "unverified":
        _verified, _name, why = plan_image(reading, verdict, key, names)
        if not why:
            return True, "name"
        return (False, "name") if why == "other_name" else (None, why)
    return None, key


def match_line(value: bool | None, basis: str) -> str:
    """The fixed line for a `target_match` result."""
    if value is None:
        return MATCH_UNKNOWN_LINE.format(why=_MATCH_UNKNOWN.get(basis, WHY["unknown"]))
    return MATCH_LINE[(value, basis)]
