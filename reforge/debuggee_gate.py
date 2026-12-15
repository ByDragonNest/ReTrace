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
from typing import Any

#: `x64dbg_state`'s `state` values (the server contract of batch 21), and the older names the
#: same server used before it (`terminated_confirmed`; `timeout` was never an exit).
STATES = ("paused", "running", "no_debuggee", "terminated", "unknown")
ALIVE = ("paused", "running")
_LEGACY = {"terminated_confirmed": "terminated", "timeout": "unknown"}
#: What the server reports for an image hash it could not compute.
UNVERIFIED = "unverified"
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
#: Calls after which an earlier state reading is stale: everything that runs the debuggee, and
#: the two controls the manifest classes as reads although they change the process's state.
STATE_CHANGERS = frozenset({"DebugStop", "DebugPause"})

OK, WARN, REFUSE = "ok", "warn", "refuse"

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
}


def _as_obj(result: Any) -> dict[str, Any] | None:
    text = result.get("text") if isinstance(result, dict) else result
    try:
        obj = json.loads(str(text or ""))
    except (TypeError, ValueError):
        return None
    return obj if isinstance(obj, dict) else None


def read_target(result: Any) -> dict[str, Any]:
    """Read an `x64dbg_state` answer: {state, alive, pid, image}.

    `state` is one of STATES (an older server's names are mapped; anything else, a failed call or
    output that is not the tool's JSON is `unknown`). `image` is {path, exists, sha256, size} as
    reported, or None when the server reported none; `sha256` is a lower-case hex digest,
    UNVERIFIED, or None. Only the tool's own top-level fields are read."""
    unknown = {"state": "unknown", "alive": None, "pid": None, "image": None}
    if isinstance(result, dict) and (result.get("is_error") or result.get("timeout")):
        return unknown
    obj = _as_obj(result)
    if obj is None:
        return unknown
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
        size = img.get("size")
        image = {"path": str(img["path"]) if isinstance(img.get("path"), str) else None,
                 "exists": img.get("exists") if isinstance(img.get("exists"), bool) else None,
                 "sha256": sha,
                 "size": size if isinstance(size, int) and not isinstance(size, bool) else None}
    return {"state": state, "alive": state in ALIVE, "pid": pid, "image": image}


def decide(reading: dict[str, Any], project_sha256: str = "") -> tuple[str, str]:
    """(OK | WARN | REFUSE, key). REFUSE keys are in WHY, WARN keys in WARNINGS."""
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
        return WARN, "unverified"
    if not _SHA256.fullmatch(project):
        return WARN, "no_project_hash"
    if sha != project:
        return REFUSE, "other_file"
    return OK, ""


def gated(bare: str, risk_class: str) -> bool:
    """Whether a debugger tool needs a fresh, good reading before it runs."""
    return risk_class == "dynamic_execution" or bare in DEBUGGEE_READS


def changes_state(bare: str, risk_class: str) -> bool:
    """Whether an executed call makes the last reading stale."""
    return risk_class == "dynamic_execution" or bare in STATE_CHANGERS


def gone(reading: dict[str, Any] | None) -> bool:
    """The reading says there is no debuggee to talk to."""
    return bool(reading) and reading.get("state") in ("no_debuggee", "terminated")
