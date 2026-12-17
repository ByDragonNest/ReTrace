"""Inputs at runtime (batch 30): the command line and the files the target reads.

In the owner's real run the target's argv parser wanted more than 8 arguments and a data file
beside the executable. Started with none, it exited before every sink, and the dynamic role ran
the same break again and again: ReTrace had no way to give the debuggee a command line or to put
a file where the target opens it, and nothing told the model that the run it was about to make
had already failed twice with the same inputs.

This module holds the project's record of those inputs (`Session.runtime_inputs`, persisted):

* `command_line`: what `x64dbg__SetDebuggeeCommandLine` set, in the process it set it in;
* `staged`: the files `stage_input_file` wrote into the run folder, beside the run copy
  (`<workspace>/<pid>/run/`, `artifacts.run_copy`); their content is never in this record, the
  audit or the investigation log, only in the file and its evidence record;
* `tried`: one row per run-class call (an x64dbg break, a Frida spawn), with the input set it
  ran with (`input_id`), the breakpoint and the outcome. The ledger shows them per item, and the
  repeat guard refuses a third miss of the same set at the same breakpoint.

It also holds `Session.runtime_breakpoints`, the breakpoints ReTrace set in this project, so a
breakpoint x64dbg kept from an earlier session can be named as foreign.

Pure helpers and the file writes; the agent does the calling, the approvals and the telling.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import unicodedata
from pathlib import Path
from typing import Any

# --------------------------------------------------------------------------- limits
STAGE_TEXT_MAX = 16384
STAGE_HEX_MAX = 16384
STAGE_COPY_MAX = 4 * 1024 * 1024
STAGE_FILES_MAX = 16
STAGE_TOTAL_MAX = 16 * 1024 * 1024
#: `tried` rows kept, the oldest dropped first.
TRIED_MAX = 200
#: Misses (`ended`, `not_reached`) of one input set at one breakpoint with one tool after which
#: the same break is refused (`repeat_refusal`).
INPUT_REPEAT_LIMIT = 2
#: New input sets per role that count as progress on a pause streak (owner Q2): a run with a set
#: not tried at that breakpoint resets the streak; after this many only runtime evidence does.
NEW_INPUTS_CAP = 6
#: Rows of `Session.runtime_breakpoints`.
BREAKPOINTS_MAX = 64
#: Per ledger entry (`inputs_tried`) and per runtime-queue item in the working memory.
INPUTS_TRIED_SHOWN = 5
QUEUE_SETS_SHOWN = 3
#: What an approval card previews of a staged file.
PREVIEW_TEXT_CHARS = 1024
PREVIEW_HEX_BYTES = 256

#: The run-class tools, by server: an x64dbg break, a Frida trace that spawns the target.
X64DBG_RUNS = ("BreakAndInspect", "BreakAtApiAndInspect")
FRIDA_RUNS = ("trace_sinks", "trace_custom_apis")
OUTCOMES = ("hit", "ended", "not_reached", "other")
MISSES = ("ended", "not_reached")
SOURCES = ("text", "hex", "artifact")

NAME_PATTERN = r"^[A-Za-z0-9_()-][A-Za-z0-9._() -]{0,63}$"
_NAME = re.compile(NAME_PATTERN)
_HEX = re.compile(r"(?:[0-9a-fA-F]{2})*")
_ARTIFACT = re.compile(r"A-[0-9a-f]{10}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_INPUT_ID = re.compile(r"I-[0-9a-f]{8}")
_ROLE = re.compile(r"[a-z0-9_-]{0,64}")
_ADDR = re.compile(r"\s*(?:0[xX])?([0-9a-fA-F]{1,16})\s*")
#: Extensions Windows loads, runs, opens in the shell or hands to an interpreter whatever the
#: file holds (security review S1: shell files such as .scf and .library-ms make Explorer, or a
#: File > Open dialog that lists the folder, reach a network share).
EXECUTABLE_EXTENSIONS = frozenset({
    ".exe", ".dll", ".sys", ".ocx", ".cpl", ".drv", ".scr", ".com", ".pif", ".bat", ".cmd",
    ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".msc", ".msi",
    ".lnk", ".url", ".scf", ".library-ms", ".searchconnector-ms", ".settingcontent-ms",
    "._pth", ".py", ".pyc", ".jar", ".wsc", ".sct", ".reg", ".inf", ".chm", ".appref-ms",
    ".theme", ".themepack", ".diagcab"})
#: Suffixes after the run copy's stem that change how the program loads (side-by-side
#: manifests and redirection, .NET configuration and dependency files, the Visual Studio host
#: process's forms). Any other `<stem>.<ext>`, such as `<stem>.ini`, is a data file.
STEM_LOADER_SUFFIXES = (".manifest", ".local", ".config", ".runtimeconfig.json",
                        ".deps.json", ".exe.config", ".dll.config", ".vshost.exe.config",
                        ".vshost.exe.manifest")
#: Files a framework, an interpreter or the shell reads by name from the program's folder.
LOADER_NAMES = frozenset({"qt.conf", "desktop.ini", "autorun.inf", "sitecustomize.py",
                          "usercustomize.py"})
#: Leading bytes of a native executable (`servers/fuzz_mcp._EXEC_MAGIC`): PE, ELF, Mach-O.
EXEC_MAGIC = (b"MZ", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
              b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")

# --------------------------------------------------------------------------- the meta tool
STAGE_INPUT_FILE = {
    "name": "stage_input_file",
    "description": (
        "Put an input file where the target reads it: beside the target's run copy, in the "
        "folder Frida starts it in. Use it when static analysis shows the target opens a file by "
        "name beside itself or in its working folder (data, config, license) and a run ended "
        "early without it. Give a plain file name and the content: text, hex bytes, or a copy of "
        "a project artifact; remove=true deletes a file you staged. Returns name, size, SHA-256, "
        "the new input_id, and whether the file reaches the program x64dbg runs; when x64dbg "
        "runs on another machine, the operator must copy it there."),
    "input_schema": {"type": "object", "properties": {
        "name": {"type": "string", "minLength": 1, "maxLength": 64, "pattern": NAME_PATTERN},
        "text": {"type": "string", "maxLength": STAGE_TEXT_MAX,
                 "description": "The content as text (UTF-8, no BOM)."},
        "line_endings": {"type": "string", "enum": ["crlf", "lf"], "default": "crlf"},
        "hex": {"type": "string", "maxLength": 2 * STAGE_HEX_MAX,
                "pattern": "^([0-9a-fA-F]{2})*$"},
        "artifact_id": {"type": "string", "pattern": "^A-[0-9a-f]{10}$"},
        "purpose": {"type": "string", "maxLength": 200,
                    "description": "One line: what check this file is for (shown to the "
                                   "operator)."},
        "remove": {"type": "boolean", "default": False}},
        "required": ["name"]},
}

#: Who may not stage (the static role, the validator, ...).
NOT_AVAILABLE = ("Not available to the {role} role: name the file and its content in your "
                 "result; the dynamic role stages it.")
#: Refusals: `Not staged (<code>): <fixed reason>. <what to do>`.
REFUSALS = {
    "static_project": ("this project is in static analysis mode, which never runs the target. "
                       "Name the file and its content in your result instead"),
    "bad_name": ("the name must be one plain file name: letters, digits, space, . _ - ( ), not "
                 "starting with a dot or a space, no '..', not ending in a dot or a space. Use "
                 "the name the target opens"),
    "reserved_name": ("{name} is a Windows device name (CON, PRN, AUX, NUL, COM1-9, LPT1-9), "
                      "which opens a device, not a file. The target cannot read it as a file"),
    "protected_name": ("{name} is the target's own file, a DLL it imports, a loader file named "
                       "after the run copy (.manifest, .local, .config, .runtimeconfig.json, "
                       ".deps.json, .vshost) or a file ReTrace did not stage. Stage only the "
                       "data files the target opens"),
    "loader_name": ("{name} is a file a framework, an interpreter or the Windows shell reads on "
                    "its own from the program's folder (qt.conf, desktop.ini, autorun.inf, "
                    "sitecustomize.py, usercustomize.py). ReTrace puts no such file beside the "
                    "target"),
    "executable_name": ("{name} has an extension Windows runs or loads. ReTrace puts no code "
                        "beside the target; stage data files only"),
    "executable_content": ("the content starts like a native executable. ReTrace puts no code "
                           "beside the target; stage data files only"),
    "one_source": "give exactly one of text, hex or artifact_id (none with remove=true)",
    "too_large": ("the content is larger than ReTrace stages ({limit} bytes for this source). "
                  "Stage the smallest file that gets the target past its check"),
    "unknown_artifact": "no artifact of this project has that id. list_artifacts lists them",
    "too_many": (f"the run folder would hold more than {STAGE_FILES_MAX} staged files or "
                 f"{STAGE_TOTAL_MAX // (1024 * 1024)} MiB. Remove one with remove=true first"),
    "not_staged": "ReTrace did not stage {name}, so it does not remove it",
    "no_run_folder": ("the target was set by its path and runs from the operator's own folder, "
                      "where ReTrace never writes. Ask the operator in numbered steps to put the "
                      "file beside the target (wait_for_reload, kind=\"operator_action\")"),
    "not_written": ("the file could not be written in the run folder; on Windows the target "
                    "may have the file open (stop it in x64dbg first). Nothing changed"),
}


def refusal(code: str, **values: Any) -> str:
    """A fixed refusal; a `name` (the model's text) is quoted and labelled as such."""
    if "name" in values:
        values["name"] = quoted([values["name"]])
    return f"Not staged ({code}): {REFUSALS[code].format(**values)}."


def quoted(names: list[Any]) -> str:
    """File names the model wrote, in ReTrace's own (unframed) lines: JSON-quoted and labelled,
    so a name cannot read as ReTrace's words (security review S4)."""
    label = "file name" if len(names) == 1 else "file names"
    return f"{json.dumps([str(n) for n in names], ensure_ascii=True)} ({label} written by the model)"


# --------------------------------------------------------------------------- the record
def empty(target_sha256: str = "") -> dict[str, Any]:
    """A record with nothing set; `target_sha256` is the project target it is about (a record
    about another target is cleared whole, `agent.ensure_inputs_target`)."""
    return {"command_line": None, "staged": [], "tried": [], "target_sha256": target_sha256}


def _num(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _strs(value: Any, limit: int) -> list[str] | None:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        return None
    return list(value)[:limit]


def load(raw: Any) -> dict[str, Any]:
    """A stored record in shape (the stored row is not trusted): what cannot be read is left
    out."""
    out = empty()
    if not isinstance(raw, dict):
        return out
    if _SHA256.fullmatch(str(raw.get("target_sha256") or "")):
        out["target_sha256"] = raw["target_sha256"]
    cl = raw.get("command_line")
    if isinstance(cl, dict):
        args = _strs(cl.get("args"), 32)
        pid = _int(cl.get("pid"))
        if args is not None and pid is not None and isinstance(cl.get("command_line"), str):
            out["command_line"] = {
                "args": args, "command_line": cl["command_line"][:2200], "pid": pid,
                "verified": cl.get("verified") if cl.get("verified") in (True, False) else None,
                "set_at": _num(cl.get("set_at")) or 0.0,
                "role": str(cl.get("role") or "")[:64]}
    for r in raw.get("staged") or []:
        if not isinstance(r, dict) or not isinstance(r.get("name"), str) \
                or not _NAME.fullmatch(r["name"]) or _int(r.get("size")) is None \
                or not _SHA256.fullmatch(str(r.get("sha256") or "")) \
                or r.get("source") not in SOURCES:
            continue
        out["staged"].append({
            "name": r["name"], "size": r["size"], "sha256": r["sha256"], "source": r["source"],
            "purpose": str(r.get("purpose") or "")[:200],
            "staged_at": _num(r.get("staged_at")) or 0.0, "role": str(r.get("role") or "")[:64]})
    out["staged"] = out["staged"][:STAGE_FILES_MAX]
    for r in raw.get("tried") or []:
        if not isinstance(r, dict) or not _INPUT_ID.fullmatch(str(r.get("input_id") or "")) \
                or r.get("via") not in ("x64dbg", "frida") or r.get("outcome") not in OUTCOMES:
            continue
        out["tried"].append({
            "input_id": r["input_id"], "via": r["via"], "tool": str(r.get("tool") or "")[:64],
            "breakpoint": str(r.get("breakpoint") or "")[:200], "outcome": r["outcome"],
            "evidence_id": r.get("evidence_id") if isinstance(r.get("evidence_id"), str)
            else None,
            "entry_ids": _strs(r.get("entry_ids"), 20) or [],
            "at": _num(r.get("at")) or 0.0, "summary": str(r.get("summary") or "")[:200]})
    out["tried"] = out["tried"][-TRIED_MAX:]
    return out


def state(session: Any) -> dict[str, Any]:
    """The project's record (`Session.runtime_inputs`)."""
    return session.runtime_inputs


def load_resets(raw: Any) -> dict[str, int]:
    """`Session.input_resets` in shape: {role: count}."""
    if not isinstance(raw, dict):
        return {}
    return {str(k): v for k, v in raw.items()
            if isinstance(k, str) and _ROLE.fullmatch(k) and _int(v) is not None and v > 0}


# --------------------------------------------------------------------------- input sets
def name_key(name: str) -> str:
    """A file name as compared: NFC, casefolded (Windows names are case-insensitive)."""
    return unicodedata.normalize("NFC", str(name)).casefold()


def input_id(args: list[str] | None, staged: list[dict[str, Any]]) -> str:
    """The id of an input set: the arguments (None: not set by ReTrace) and the staged files by
    name and hash, in any order or case."""
    files = sorted([name_key(r["name"]), r["sha256"]] for r in staged)
    body = json.dumps([list(args) if args is not None else None, files])
    return "I-" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:8]


def summary(args: list[str] | None, staged: list[dict[str, Any]]) -> str:
    """An input set in ReTrace's words: '9 arguments; files: ["data.cfg"] (file name written by
    the model)', "none set by ReTrace". The arguments are counted, never shown."""
    parts = []
    if args is not None:
        parts.append(f"{len(args)} argument{'' if len(args) == 1 else 's'}")
    if staged:
        parts.append("files: " + quoted([r["name"] for r in staged]))
    return "; ".join(parts) or "none set by ReTrace"


def x64dbg_args(session: Any, pid: int | None) -> list[str] | None:
    """The command line ReTrace set, while x64dbg debugs the process it set it in; else None
    (x64dbg's own)."""
    cl = state(session)["command_line"]
    return list(cl["args"]) if cl and pid is not None and cl["pid"] == pid else None


def current(session: Any, args: list[str] | None) -> tuple[str, str]:
    """(input_id, summary) of the set made of `args` and the files staged now."""
    staged = state(session)["staged"]
    return input_id(args, staged), summary(args, staged)


def quote_arg(arg: str) -> str:
    """One argument as CommandLineToArgvW reads it back: wrapped in quotes when it holds a space,
    with the backslashes before the closing quote doubled (the server refuses `"` and control
    characters, tabs included)."""
    if " " not in arg:
        return arg
    tail = len(arg) - len(arg.rstrip("\\"))
    return '"' + arg + "\\" * tail + '"'


def args_length(args: list[str]) -> int:
    """How long the arguments are on the command line, quoted, after the program's name."""
    return sum(1 + len(quote_arg(a)) for a in args)


# --------------------------------------------------------------------------- what was tried
def note_tried(session: Any, row: dict[str, Any]) -> bool:
    """Keep one run-class call's row; True when its set had not been tried at that breakpoint
    (the same breakpoint key, any tool) before."""
    tried = state(session)["tried"]
    new = not any(r["input_id"] == row["input_id"] and r["breakpoint"] == row["breakpoint"]
                  and r["via"] == row["via"] for r in tried)
    tried.append(row)
    del tried[:-TRIED_MAX]
    return new


def misses(session: Any, iid: str, tool: str, breakpoint: str) -> int:
    """How often this set was missed (`ended`, `not_reached`) with this tool at this breakpoint."""
    return sum(1 for r in state(session)["tried"]
               if r["input_id"] == iid and r["tool"] == tool and r["breakpoint"] == breakpoint
               and r["outcome"] in MISSES)


def ran_short(session: Any) -> bool:
    """Whether a run ended or missed its breakpoint, or a file is staged: when a compact-profile
    model is sent stage_input_file (its every tool costs context on every step)."""
    rec = state(session)
    return bool(rec["staged"]) or any(r["outcome"] in MISSES for r in rec["tried"])


def last_outcome(session: Any, iid: str) -> str | None:
    """The outcome of the latest run with this set, None when it was never run."""
    return next((r["outcome"] for r in reversed(state(session)["tried"])
                 if r["input_id"] == iid), None)


REPEAT_REFUSAL = (
    "Not run (same_inputs): this breakpoint was already missed {n} times with the same inputs "
    "({input_id}: {summary}); the same run will do the same. Change one input first: "
    "SetDebuggeeCommandLine for the command line, stage_input_file for a file the target opens. "
    "If the input it needs cannot be supplied, settle the ledger item blocked and name it.")


def inputs_tried(session: Any, entry_id: str, limit: int = INPUTS_TRIED_SHOWN
                 ) -> list[dict[str, Any]]:
    """The newest runs naming a ledger entry: {input_id, outcome, at, summary}, one per set."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for r in reversed(state(session)["tried"]):
        if entry_id in r["entry_ids"] and r["input_id"] not in seen:
            seen.add(r["input_id"])
            out.append({"input_id": r["input_id"], "outcome": r["outcome"], "at": r["at"],
                        "summary": r["summary"]})
            if len(out) >= limit:
                break
    return out


def queue_line(session: Any, entry_id: str) -> str:
    """The line under a runtime-queue item: the sets already run for it, "" when none."""
    rows = inputs_tried(session, entry_id, QUEUE_SETS_SHOWN)
    if not rows:
        return ""
    return "  inputs tried: " + "; ".join(
        f"{r['input_id']} ({r['summary']}) -> {r['outcome']}" for r in rows)


# --------------------------------------------------------------------------- the run folder
def run_folder(session: Any) -> Path | None:
    """The project's run folder when the target runs from its run copy there (a target set by
    path whose name is already right runs from the operator's folder: None)."""
    from . import artifacts
    folder, _copy = artifacts.run_paths(session)
    run = str(getattr(session, "run_target", "") or "")
    if not folder or not run or Path(run).parent != Path(folder):
        return None
    return Path(folder)


def _extension(name: str) -> str:
    stem, dot, ext = name.rpartition(".")
    return ("." + ext.casefold()) if dot and stem else ""


def name_refusal(name: Any) -> str:
    """The refusal code of a name on its own (pattern, device names, extensions, loader names),
    else ""."""
    from . import artifacts
    if not isinstance(name, str) or not _NAME.fullmatch(name) or ".." in name \
            or name.endswith((".", " ")):
        return "bad_name"
    if artifacts._device_name(name):
        return "reserved_name"
    if _extension(name) in EXECUTABLE_EXTENSIONS:
        return "executable_name"
    if name_key(name) in LOADER_NAMES:
        return "loader_name"
    return ""


def protected(session: Any, name: str, folder: Path) -> bool:
    """Whether `name` is the target's own file or one that changes how it loads: the run copy's
    name, the target's original or stored name, a DLL it imports, the run copy's name followed
    by a dot (.exe.manifest, .exe.local, .exe.config), its stem followed by a loader suffix
    (`STEM_LOADER_SUFFIXES`: .runtimeconfig.json, .deps.json, ...), or a file in the run folder
    ReTrace did not stage. `<stem>.ini` and `<stem>.dat` stay allowed: a program reading its own
    data file is the normal case."""
    from . import artifacts
    from .engine import grounding
    key = name_key(name)
    run = Path(str(getattr(session, "run_target", "") or ""))
    run_name = name_key(run.name)
    own = {run_name, name_key(artifacts.run_name(getattr(session, "target_name", "") or "")),
           name_key(Path(str(getattr(session, "target_path", "") or "")).name)} - {""}
    stem = name_key(run.stem)
    loader = {stem + sfx for sfx in STEM_LOADER_SUFFIXES} if stem else set()
    if key in own or key in loader or (run_name and key.startswith(run_name + ".")):
        return True
    img = grounding.image_map(str(getattr(session, "target_path", "") or ""),
                              str(getattr(session, "id", "") or ""))
    if img is not None and key in {name_key(d) for d in img.import_dlls}:
        return True
    staged = {name_key(r["name"]) for r in state(session)["staged"]}
    try:
        present = {name_key(p.name) for p in folder.iterdir()}
    except OSError:
        present = set()
    return key in present and key not in staged


def content(session: Any, args: dict[str, Any]) -> tuple[bytes, str, str] | str:
    """(bytes, source, artifact_id) the call gives, or a refusal code: one source, its limit,
    the artifact known. Text is UTF-8 with the asked line endings (crlf by default)."""
    from . import artifacts
    given = [k for k in ("text", "hex", "artifact_id") if args.get(k) not in (None, "")]
    if len(given) != 1:
        return "one_source"
    source = given[0]
    if source == "text":
        text = str(args["text"]).replace("\r\n", "\n").replace("\r", "\n")
        if args.get("line_endings", "crlf") != "lf":
            text = text.replace("\n", "\r\n")
        data = text.encode("utf-8")
        return ("too_large" if len(data) > STAGE_TEXT_MAX else (data, "text", ""))
    if source == "hex":
        raw = str(args["hex"])
        if not _HEX.fullmatch(raw):
            return "one_source"
        if len(raw) // 2 > STAGE_HEX_MAX:
            return "too_large"
        return bytes.fromhex(raw), "hex", ""
    aid = str(args["artifact_id"])
    if not _ARTIFACT.fullmatch(aid):
        return "unknown_artifact"
    try:
        path = artifacts.resolve_path(session, aid)
        size = os.path.getsize(path)
    except (KeyError, OSError, ValueError):
        return "unknown_artifact"
    if size > STAGE_COPY_MAX:
        return "too_large"
    with open(path, "rb") as fh:
        data = fh.read(STAGE_COPY_MAX + 1)
    # The file can grow between the size check and the read.
    return ("too_large" if len(data) > STAGE_COPY_MAX else (data, "artifact", aid))


def limit_of(source: str) -> int:
    return {"text": STAGE_TEXT_MAX, "hex": STAGE_HEX_MAX}.get(source, STAGE_COPY_MAX)


def too_many(session: Any, name: str, size: int) -> bool:
    """Whether the staged files would pass STAGE_FILES_MAX files or STAGE_TOTAL_MAX bytes with
    `name` (re)staged at `size`."""
    others = [r for r in state(session)["staged"] if name_key(r["name"]) != name_key(name)]
    return len(others) + 1 > STAGE_FILES_MAX or sum(r["size"] for r in others) + size \
        > STAGE_TOTAL_MAX


def write(folder: Path, name: str, data: bytes) -> None:
    """Write the file atomically: a private temp file in the folder (0600 from creation),
    fsynced, then renamed over `name` (a link there is replaced, never followed)."""
    from . import artifacts
    fd, tmp_name = artifacts._private_temp(folder)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, folder / name)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise


def unlink(folder: Path | None, name: str) -> None:
    """Remove a staged file (a link is removed, never followed); one already gone is fine."""
    if folder is not None:
        (folder / name).unlink(missing_ok=True)


def staged_row(session: Any, name: str) -> dict[str, Any] | None:
    return next((r for r in state(session)["staged"] if name_key(r["name"]) == name_key(name)),
                None)


def put_staged(session: Any, row: dict[str, Any]) -> dict[str, Any] | None:
    """Record a staged file, replacing the row of the same name; returns the row replaced."""
    staged = state(session)["staged"]
    old = staged_row(session, row["name"])
    if old is not None:
        staged.remove(old)
    staged.append(row)
    return old


def drop_staged(session: Any, name: str) -> dict[str, Any] | None:
    row = staged_row(session, name)
    if row is not None:
        state(session)["staged"].remove(row)
    return row


def kept_names(session: Any) -> set[str]:
    """The staged names the run folder's clean-up keeps."""
    return {r["name"] for r in state(session)["staged"]}


def hex_dump(data: bytes) -> str:
    """Bytes as a hex dump: offset, 16 bytes in hex per line."""
    return "\n".join(f"{i:08x}  " + " ".join(f"{b:02x}" for b in data[i:i + 16])
                     for i in range(0, len(data), 16))


def preview(data: bytes, source: str) -> dict[str, Any]:
    """What the approval card shows of the content: text for text, else hex, and whether cut."""
    if source == "text":
        text = data.decode("utf-8", "replace")
        return {"preview_text": text[:PREVIEW_TEXT_CHARS],
                "preview_cut": len(text) > PREVIEW_TEXT_CHARS}
    return {"preview_hex": data[:PREVIEW_HEX_BYTES].hex(),
            "preview_cut": len(data) > PREVIEW_HEX_BYTES}


# --------------------------------------------------------------------------- where it lands
REACH_LINES = {
    "yes_frida": "yes: Frida starts the run copy in this folder.",
    "yes_x64dbg": "yes: x64dbg runs the run copy from this folder.",
    "no": ("no: x64dbg runs the target from another folder on this machine; ask the operator to "
           "open the run copy in x64dbg (File > Open). Its full path is in the block below and "
           "in ReTrace's Runtime inputs panel."),
    "operator": ("operator: x64dbg runs on another machine (its file is not readable here), so "
                 "ReTrace cannot put the file there. Call wait_for_reload with "
                 "kind=\"operator_action\" and these steps: 1. Download {names} from ReTrace's "
                 "Runtime inputs panel. 2. Copy it into the folder that holds the target on the "
                 "debugger machine. 3. Restart the target in x64dbg (Ctrl+F2). Then set the "
                 "command line again."),
    "unknown": "unknown: no debugger reading yet; call x64dbg_state.",
}


def reaches(reading: dict[str, Any] | None, folder: Path | None, frida: bool) -> list[str]:
    """Where a staged file is read, from the gate's last x64dbg reading and Frida: `yes_x64dbg`
    (x64dbg on this machine runs the image from the run folder), `no` (on this machine, from
    another folder), `operator` (x64dbg on another machine: its path was not read here), and
    `yes_frida` (Frida is connected: it starts the run copy in its folder). ["unknown"] when
    none applies."""
    out = []
    image = (reading or {}).get("image")
    if isinstance(image, dict) and image.get("path"):
        if image.get("verified") == "local":
            try:
                same = folder is not None and os.path.samefile(
                    os.path.dirname(image["path"]), folder)
            except OSError:
                same = False
            out.append("yes_x64dbg" if same else "no")
        else:
            out.append("operator")
    if frida:
        out.append("yes_frida")
    return out or ["unknown"]


def view(session: Any, reading: dict[str, Any] | None, frida: bool) -> dict[str, Any]:
    """The record as the `runtime_inputs` event, its route and `pending` show it: the record,
    the current set's `input_id` (x64dbg's command line counts while x64dbg debugs the process
    it was set in), `reaches`, the run folder and run copy's full paths ("" when the target runs
    from the operator's own folder), and `debuggee_pid`, the process of the gate's last reading
    (an int or None), so a command line set in another process reads as stale."""
    rec = json.loads(json.dumps(state(session)))
    pid = (reading or {}).get("pid") if isinstance(reading, dict) else None
    iid, _summary = current(session, x64dbg_args(session, pid))
    return {**rec, "input_id": iid, **paths_and_reach(session, reading, frida),
            "debuggee_pid": pid}


def paths_and_reach(session: Any, reading: dict[str, Any] | None,
                    frida: bool) -> dict[str, Any]:
    """`reaches` (the x64dbg verdict when there is one), `reaches_all` (every verdict: x64dbg
    "no" with Frida connected is not a plain no), `run_folder` and `run_copy_path`, for the view
    and the staged-file card."""
    from . import artifacts
    folder, copy = artifacts.run_paths(session)
    every = reaches(reading, Path(folder) if folder else None, frida)
    return {"reaches": every[0], "reaches_all": every, "run_folder": folder,
            "run_copy_path": copy}


# --------------------------------------------------------------------------- breakpoints
def addr_key(value: Any) -> str:
    """An address as compared: `0x<hex>`, lower case, no leading zeros; "" when not one."""
    m = _ADDR.fullmatch(str(value or ""))
    return f"0x{int(m.group(1), 16):x}" if m else ""


def note_breakpoint(session: Any, addr: str, tool: str) -> None:
    """ReTrace set a breakpoint at `addr` (a successful call): kept, newest last."""
    key = addr_key(addr)
    if not key:
        return
    rows = [r for r in session.runtime_breakpoints if r["addr"] != key]
    rows.append({"addr": key, "tool": tool, "at": time.time()})
    session.runtime_breakpoints = rows[-BREAKPOINTS_MAX:]


def forget_breakpoint(session: Any, addr: str) -> None:
    key = addr_key(addr)
    session.runtime_breakpoints = [r for r in session.runtime_breakpoints if r["addr"] != key]


def foreign(session: Any, kept: list[dict[str, Any]]) -> list[str]:
    """The kept breakpoints (a reply's `breakpoints_kept`) ReTrace did not set in this project,
    by address only."""
    own = {r["addr"] for r in session.runtime_breakpoints}
    out = []
    for row in kept:
        key = addr_key(row.get("addr")) if isinstance(row, dict) else ""
        if key and key not in own and key not in out:
            out.append(key)
    return out


def load_breakpoints(raw: Any) -> list[dict[str, Any]]:
    """`Session.runtime_breakpoints` in shape."""
    out = []
    for r in raw if isinstance(raw, list) else []:
        if isinstance(r, dict) and addr_key(r.get("addr")) == r.get("addr") \
                and isinstance(r.get("tool"), str) and _num(r.get("at")) is not None:
            out.append({"addr": r["addr"], "tool": r["tool"][:64], "at": float(r["at"])})
    return out[-BREAKPOINTS_MAX:]


FOREIGN_LINE = (
    "\n[ReTrace: foreign_breakpoints={addrs}{more}. ReTrace did not set these in this project: "
    "x64dbg keeps breakpoints in its database and sets them again at every launch, so any of "
    "them can stop the target before the sink (their modules are in breakpoints_kept above). If "
    "they are not part of your check, disable them with x64dbg__DisableBreakpoints before you "
    "run.]")
FOREIGN_STOP = "\n[ReTrace: {addr} is a foreign breakpoint (not set by ReTrace in this project).]"


def foreign_line(addrs: list[str], more: int) -> str:
    return FOREIGN_LINE.format(addrs=json.dumps(addrs),
                               more=f" (and {more} more)" if more else "")
