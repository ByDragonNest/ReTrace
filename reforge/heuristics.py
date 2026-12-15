"""Offline heuristic vulnerability-research engine for uploaded trace artifacts.

WHY THIS EXISTS
---------------
ReTrace analyses **benign software to find vulnerabilities** — it is not a malware classifier.
The artifact *overview* (artifact_overview.py) gives counts; this module goes further with real,
deterministic, offline analysis that surfaces **vulnerability-relevant behaviours** observed in a
runtime/network trace of the program under audit, each mapped to a **CWE** with concrete evidence.

The lens is "where could this program be attacked / mishandle untrusted input or sensitive data",
NOT "is this malware". For a Procmon/PCAP trace of a benign target that means, for example:

  * DLL search-order hijack surface — a DLL loaded from, or probed for in, a user-writable
    directory or the process's current directory (CWE-427);
  * insecure file handling — executables written to shared writable locations (CWE-377);
  * sensitive data exposure — credentials/tokens/secrets written to disk (CWE-312);
  * external input reaching a command/exec or a registry/path used for control flow (CWE-78, CWE-15);
  * weak transport — the rule set in `transport_security` (CWE-319/523/757/494);
  * world/registry permission weaknesses, untrusted search path (CWE-426, CWE-732).

SCOPE AND LOCATION (W4-3)
-------------------------
* A Procmon capture without a filter records every process on the machine. Only the TARGET's
  events (by process name, plus the processes it started, followed by PID) can become findings;
  the rest is counted in `stats.out_of_scope`. With no target known, nothing is assessed and the
  result says so (`note`), instead of reporting Defender, Teams or Chrome as the target.
* Every evidence line starts with the event's ordinal or the frame number (`#4812 ...`), so the
  analyst and the model can go to the exact event.
* Scoped results become pending leads (`session.leads`, origin `heuristics`) through
  `leads.add_heuristic_leads`; they are never findings by themselves.

DESIGN PRINCIPLES
-----------------
* OFFLINE & DETERMINISTIC — pure Python, bounded reads, no network, no subprocess, no LLM, the file
  is never executed. Same trace -> same findings.
* EVIDENCE-BACKED — every finding carries the concrete events/frames that triggered it.
* TOLERANT — a malformed trace yields whatever is computable plus an `error`, never an exception.
* CWE-RANKED — findings carry a CWE id, a severity, and a confidence so the UI and the report
  pipeline can prioritise.

A finding:
    {
      "id": "procmon.dll_hijack.writable",
      "title": "DLL loaded from a user-writable directory",
      "severity": "high", "confidence": 0.8,
      "cwe": ["CWE-427", "CWE-426"],
      "summary": "...",
      "evidence": ["#4812 app.exe(1234) 10:41:07.123 Load Image C:\\Users\\v\\AppData\\Local\\Temp\\x.dll"],
      "count": 1
    }
"""
from __future__ import annotations

import ipaddress
import re
import struct
import xml.etree.ElementTree as ET  # noqa: F401  (kept for element APIs)
from collections import Counter
from collections.abc import Iterable
from typing import Any

from . import artifacts as A
from . import safe_xml
from . import transport_security as TS

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_EVIDENCE_CAP = 12


def _finding(fid, title, severity, confidence, cwe, summary, evidence, count=None) -> dict[str, Any]:
    ev = list(evidence)[:_EVIDENCE_CAP]
    return {
        "id": fid, "title": title, "severity": severity, "confidence": round(confidence, 2),
        "cwe": cwe, "summary": summary, "evidence": ev,
        "count": count if count is not None else len(evidence),
    }


def _rank(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(findings, key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0), -f["confidence"]))


# ============================================================================ PROCMON
_PM = {
    "process": ("Process_Name", "Process Name", "ProcessName", "Image_Name"),
    "operation": ("Operation", "Event_Class"),
    "path": ("Path", "Target_Path", "Object"),
    "result": ("Result", "Status"),
    "detail": ("Detail", "Details"),
    "pid": ("PID", "Pid", "Process_ID", "Process ID"),
    "time": ("Time_of_Day", "Time of Day", "Time", "Timestamp"),
    # Who the process ran as: the victim side of a planting (an elevated or another user's
    # process loading what an unprivileged user can write).
    "user": ("User", "User_Name", "User Name"),
    "integrity": ("Integrity", "Integrity_Level", "Integrity Level"),
}
#: Characters of a field read before any pattern runs on it (a Process Start detail carries the
#: whole command line and environment block; nothing needs more than this).
_FIELD_CAP = 4096
#: Characters of an event's detail shown in an evidence line.
_DETAIL_SHOWN = 300


def _norm_tag(tag: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (tag or "").split("}", 1)[-1].lower())


_PM_WANTED = {key: {_norm_tag(k) for k in keys} for key, keys in _PM.items()}


def _pm_fields(elem: ET.Element) -> dict[str, str]:
    """The event's fields this module reads, by canonical name (first matching child wins)."""
    out: dict[str, str] = {}
    for child in list(elem):
        tag = _norm_tag(child.tag)
        for key, wanted in _PM_WANTED.items():
            if key not in out and tag in wanted:
                out[key] = (child.text or "")[:_FIELD_CAP].strip()
    return out


_USER_WRITABLE_RX = re.compile(
    r"\\(temp|appdata\\local\\temp|appdata\\roaming|programdata|users\\public|downloads|"
    r"\$recycle\.bin)\\", re.I)
#: Directories only administrators (or TrustedInstaller) can write by default. A DLL probe there
#: is the loader's normal search, not a planting opportunity.
_PROTECTED_DIR_RX = re.compile(r"^[a-z]:\\(program files( \(x86\))?|windows)(\\|$)", re.I)
#: Directories under Windows that standard users can create files in by default.
_WINDOWS_WRITABLE_RX = re.compile(
    r"^[a-z]:\\windows\\(temp|tasks|tracing|system32\\spool\\drivers\\color)\\", re.I)
#: ProgramData subtrees an installer or the OS locks to administrators / SYSTEM: the
#: `programdata` rule does not apply there (Defender's platform directory is the common case).
_PROTECTED_PROGRAMDATA_RX = re.compile(
    r"^[a-z]:\\programdata\\(microsoft\\windows defender( advanced threat protection)?|"
    r"microsoft\\windows security health|microsoft\\crypto|package cache)\\", re.I)


def _user_writable(path: str) -> bool:
    """Whether `path` lies in a directory unprivileged users can write by default. Protected
    locations are checked first: a `\\Temp\\` under Program Files is the vendor's, not the
    user's, and Defender's platform directory under ProgramData is SYSTEM's."""
    p = str(path or "")[:_FIELD_CAP]
    if _WINDOWS_WRITABLE_RX.search(p):
        return True
    if _PROTECTED_DIR_RX.search(p) or _PROTECTED_PROGRAMDATA_RX.search(p):
        return False
    return bool(_USER_WRITABLE_RX.search(p))


def _protected(path: str) -> bool:
    p = str(path or "")[:_FIELD_CAP]
    if _WINDOWS_WRITABLE_RX.search(p):
        return False
    return bool(_PROTECTED_DIR_RX.search(p) or _PROTECTED_PROGRAMDATA_RX.search(p))


#: A directory every local account can write by default (not only the user's own profile): a
#: DLL loaded from there can be planted by another, unprivileged user.
_CROSS_USER_DIR_RX = re.compile(
    r"^[a-z]:\\(programdata|users\\public|windows\\temp|temp|tmp)\\", re.I)
_DLL_RX = re.compile(r"\.(dll|ocx|cpl|drv)$", re.I)
_EXEC_EXT_RX = re.compile(r"\.(exe|dll|scr|com|bat|cmd|ps1|vbs|js|hta|jar|lnk|msi)$", re.I)
_NOTFOUND_RX = re.compile(r"name not found|no such file|path not found", re.I)
_CONFIG_EXT_RX = re.compile(r"\.(ini|cfg|conf|config|json|xml|yaml|yml|properties|bat|cmd|ps1|lua|py)$", re.I)
_SECRET_PATH_RX = re.compile(
    r"(password|passwd|secret|token|apikey|api[_-]?key|credential|\.pem|\.pfx|\.key|id_rsa|"
    r"\.kdbx|wallet|private)", re.I)
_CMD_RX = re.compile(r"\\(cmd|powershell|pwsh|wscript|cscript|bash|sh)\.exe\b|/bin/(sh|bash)\b", re.I)
#: The program a command line starts, by its first token's file name (quoted or not, with or
#: without a directory and the .exe extension).
_CMD_FIRST_RX = re.compile(r'^\s*"?(?:[^"\s]*[\\/])?(cmd|powershell|pwsh|wscript|cscript|bash|sh)'
                           r'(?:\.exe)?"?(?=\s|$)', re.I)
_CMDLINE_MARK = "Command line:"
_RUN_CTRL_RX = re.compile(
    r"\\(currentversion\\run(once)?|winlogon\\(shell|userinit)|services\\[^\\]+\\imagepath|"
    r"image file execution options\\|app paths\\)", re.I)
#: `Process Create` detail: "PID: 4321, Command line: ...". `Process Start` detail:
#: "Parent PID: 1234, Command line: ..., Current directory: C:\...\, Environment: ...".
_CHILD_PID_RX = re.compile(r"(?:^|[\s,])PID:\s*(\d+)", re.I)
_PARENT_PID_RX = re.compile(r"Parent PID:\s*(\d+)", re.I)
#: CreateFile detail showing the program opened the file to write it, or created it.
_WRITE_INTENT_RX = re.compile(r"generic write|write data|append data|"
                              r"disposition:\s*(create|overwrite|overwriteif|supersede)\b",
                              re.I)
_CWD_MARK = ", Current directory: "
_ENV_MARK = ", Environment:"


def _without_environment(detail: str) -> str:
    """A Process Start detail without its environment block (every variable of the process,
    secrets included, and nothing a rule reads)."""
    return detail.split(_ENV_MARK, 1)[0]


def _cwd_from(detail: str) -> str:
    """The `Current directory:` of a Process Start detail, lower-case, or "". Plain string
    operations on a bounded detail, so no input can make it slow (a pattern did, W4-3 review).
    The directory is the last marker before the environment block: the command line comes
    first, so text in it cannot replace the real one. Whoever writes the command line and the
    environment also chose the real directory, so neither is a trust boundary here."""
    _, sep, cwd = _without_environment(detail[:_FIELD_CAP]).rpartition(_CWD_MARK)
    return cwd.strip().replace("/", "\\").rstrip("\\").lower() if sep else ""


def _command_line(detail: str) -> str:
    """The `Command line:` of a Process Create or Process Start detail, without what follows it
    (the current directory, the environment block), or "". Plain string operations on a bounded
    detail."""
    d = _without_environment(str(detail or "")[:_FIELD_CAP])
    head, sep, rest = d.partition(_CMDLINE_MARK)
    if not sep:
        return ""
    return rest.split(_CWD_MARK, 1)[0].strip()


def _spawns_interpreter(path: str, detail: str) -> bool:
    """Whether a Process Create event starts a command interpreter: its path (the child's image)
    or its command line names one. Only these two fields: a Process Start detail carries the
    process's environment, whose ComSpec names cmd.exe in every Windows process (batch 21: the
    target's own start read as a launch of cmd.exe)."""
    if _CMD_RX.search(str(path or "")[:_FIELD_CAP]):
        return True
    cmdline = _command_line(detail)
    if not cmdline and _CHILD_PID_RX.search(str(detail or "")[:_FIELD_CAP]) is None:
        # A detail without the "PID: n, Command line:" shape is the command line itself.
        cmdline = _without_environment(str(detail or "")[:_FIELD_CAP]).strip()
    return bool(cmdline) and bool(_CMD_RX.search(cmdline) or _CMD_FIRST_RX.match(cmdline))


def _shown_detail(detail: str) -> str:
    """An event detail as an evidence line shows it: no environment block, bounded."""
    d = _without_environment(str(detail or ""))
    return d if len(d) <= _DETAIL_SHOWN else d[:_DETAIL_SHOWN] + "…"
#: Sample of unverified probe directories kept in stats (their writability is unknown).
_PROBE_DIR_SAMPLE = 8


def _basename(path: str) -> str:
    """The file name of a Windows or POSIX path, lower-case (os.path splits only on the host's
    separator)."""
    return re.split(r"[\\/]", str(path or "").strip())[-1].lower()


def _dir_of(path: str) -> str:
    p = str(path or "").replace("/", "\\")
    return p.rsplit("\\", 1)[0].rstrip("\\").lower() if "\\" in p else ""


def scope_names(target_path: Any = "", override: Any = None) -> list[str]:
    """The process names a trace is scoped to: the per-artifact override (a name or a list of
    names, for a renamed binary) when set, else the project target's file name."""
    names: list[str] = []
    raw = override if override not in (None, "", []) else target_path
    for item in (raw if isinstance(raw, (list, tuple)) else [raw]):
        base = _basename(str(item or ""))
        if base and len(base) <= 260 and base not in names:
            names.append(base)
    return names


def _pid(text: str) -> int | None:
    try:
        return int(str(text).strip())
    except (TypeError, ValueError):
        return None


def analyze_procmon(path: str, max_events: int = 1000000,
                    target_names: Iterable[str] | None = None) -> dict[str, Any]:
    """Heuristic vulnerability analysis of a Procmon trace of the program under audit.

    Scoped to the target: only events of a process named in `target_names`, or of a process it
    started (followed by PID through `Process Create` / `Process Start`), can become findings.
    Everything else is counted in `stats.out_of_scope`. With no target name the trace is not
    assessed at all: the result is a `note` saying so, never findings about whatever else was
    running while Procmon captured (Defender, browsers, Teams).

    A child's PID leaves the scope when that process exits (`Process Exit`): Windows reuses
    PIDs, and a later, unrelated process with the same PID is not the target's.

    Every evidence line names its event: `#<ordinal> <process>(<pid>) <time> <operation> <path>
    [detail] (user <account>, integrity <level>)`, the last part when Procmon exported the User
    and Integrity columns. A detail is shown without the environment block and bounded.
    """
    targets = {n.lower() for n in (target_names or []) if n}
    dll_search: list[str] = []
    dll_from_writable: list[str] = []
    dll_cross_user = 0
    dll_accounts: list[str] = []
    writable_exec_write: list[str] = []
    config_from_writable: list[str] = []
    secret_writes: list[str] = []
    cmd_spawns: list[str] = []
    run_ctrl_writes: list[str] = []
    world_perm: list[str] = []
    probes_protected = 0
    probes_unverified = 0
    probe_dirs: list[str] = []
    scope_pids: set = set()
    cwd_of: dict[Any, str] = {}
    network_events = 0
    total = 0
    in_scope = 0
    procs: Counter = Counter()
    pids_seen = False
    pids_exited = 0

    def _ev(idx, pn, pid, tod, op, p, detail="", account=""):
        s = f"#{idx} {pn[:260] or '?'}({pid if pid is not None else '?'})"
        if tod:
            s += f" {tod[:40]}"
        s += f" {op[:60]} {p[:1024]}".rstrip()
        detail = _shown_detail(detail)
        if detail:
            s += f" [{detail}]"
        return s + (f" ({account})" if account else "")

    try:
        # Entity-bomb guard; this parser also runs automatically on upload (T-2).
        for _, elem in safe_xml.iterparse(path, events=("end",)):
            if _norm_tag(elem.tag) != "event":
                continue
            total += 1
            if total > max_events:
                elem.clear()
                continue
            f = _pm_fields(elem)
            elem.clear()
            op, p, pn = f.get("operation", ""), f.get("path", ""), f.get("process", "")
            res, detail, tod = f.get("result", ""), f.get("detail", ""), f.get("time", "")
            pid = _pid(f.get("pid", ""))
            pids_seen = pids_seen or pid is not None
            opl, resl = op.lower(), res.lower()
            procs[pn] += 1

            # ---- scope: the target by name, its descendants by PID
            mine = bool(targets) and pn.lower() in targets
            if not mine and pid is not None and pid in scope_pids:
                mine = True
            if not mine and opl == "process start" and pid is not None:
                parent = _PARENT_PID_RX.search(detail)
                if parent and int(parent.group(1)) in scope_pids:
                    mine = True
            if not mine:
                continue
            in_scope += 1
            if pid is not None:
                scope_pids.add(pid)
            if opl == "process create":
                child = _CHILD_PID_RX.search(detail)
                if child:
                    scope_pids.add(int(child.group(1)))
            if opl == "process start":
                cwd = _cwd_from(detail)
                if cwd:
                    cwd_of[pid] = cwd
            if opl == "process exit" and pid is not None:
                # The PID is free again: a later process given it is not this one.
                scope_pids.discard(pid)
                cwd_of.pop(pid, None)
                pids_exited += 1
                continue
            user, integrity = f.get("user", "")[:100], f.get("integrity", "")[:20]
            account = ", ".join(x for x in (f"user {user}" if user else "",
                                            f"integrity {integrity}" if integrity else "") if x)

            def ev(d: str = "") -> str:
                return _ev(total, pn, pid, tod, op, p, d, account)

            # ---- DLL search order (CWE-427): writable directories only
            if _DLL_RX.search(p) and ("load image" in opl or "createfile" in opl
                                      or "queryopen" in opl):
                if _NOTFOUND_RX.search(resl):
                    probe_dir = _dir_of(p)
                    cwd = cwd_of.get(pid, "")
                    if _user_writable(p):
                        dll_search.append(ev(res))
                    elif cwd and probe_dir == cwd and not _protected(cwd + "\\"):
                        dll_search.append(ev(f"{res}; the process's current directory"))
                    elif _protected(p):
                        probes_protected += 1
                    else:
                        probes_unverified += 1
                        if probe_dir and probe_dir not in probe_dirs \
                                and len(probe_dirs) < _PROBE_DIR_SAMPLE:
                            probe_dirs.append(probe_dir[:260])
                elif "load image" in opl and _user_writable(p):
                    if _CROSS_USER_DIR_RX.search(p):
                        # Loads from a directory other accounts can write lead the evidence.
                        dll_from_writable.insert(dll_cross_user, ev())
                        dll_cross_user += 1
                    else:
                        dll_from_writable.append(ev())
                    if account and account not in dll_accounts and len(dll_accounts) < 4:
                        dll_accounts.append(account)

            # A write: WriteFile, or a CreateFile that succeeded with write access or a creating
            # disposition. A failed CreateFile is an open attempt (the loader's NAME NOT FOUND
            # probe for a DLL is one), not a file the program wrote.
            writes = ("write" in opl and not _NOTFOUND_RX.search(resl)) or (
                "createfile" in opl and resl == "success" and _WRITE_INTENT_RX.search(detail))
            writable = _user_writable(p)
            if writes and writable:
                if _EXEC_EXT_RX.search(p):
                    writable_exec_write.append(ev())
                if _SECRET_PATH_RX.search(p):
                    secret_writes.append(ev())

            if ("read" in opl or "queryopen" in opl or "createfile" in opl) and \
                    _CONFIG_EXT_RX.search(p) and writable:
                config_from_writable.append(ev())

            if ("write" in opl) and _SECRET_PATH_RX.search(p) and not writable:
                secret_writes.append(ev())

            if opl == "process create" and _spawns_interpreter(p, detail):
                cmd_spawns.append(ev(detail))

            if "reg" in opl and ("setvalue" in opl or "createkey" in opl) and \
                    _RUN_CTRL_RX.search(p):
                run_ctrl_writes.append(ev(detail))

            if re.search(r"everyone|authenticated users.*write|world.*writ|generic_all", detail,
                         re.I):
                world_perm.append(ev(detail))

            if opl.startswith(("tcp", "udp")):
                network_events += 1
    except ET.ParseError as exc:
        return {"kind": "procmon", "error": f"invalid XML: {exc}", "findings": [], "stats": {}}
    except Exception as exc:  # noqa: BLE001
        return {"kind": "procmon", "error": str(exc), "findings": [], "stats": {}}

    stats = {
        "events": total, "processes": len([p for p in procs if p]),
        "top_processes": procs.most_common(8), "truncated": total > max_events,
        "scope": sorted(targets), "in_scope": in_scope, "out_of_scope": total - in_scope,
        "scope_pids": len(scope_pids), "children_followed": pids_seen,
        "scope_pids_exited": pids_exited,
        "dll_probes": {"protected_dirs": probes_protected, "unverified_dirs": probes_unverified,
                       "unverified_sample": probe_dirs},
        # A count only: the target's endpoints are not listed (an IOC-shaped listing proves no
        # weakness; the capture's transport-security audit does that job).
        "network_events": network_events,
    }
    if not targets:
        return {"kind": "procmon", "findings": [], "stats": stats, "scoped": False,
                "note": (f"Trace not scoped: no target process is known, so none of its {total} "
                         f"events from {stats['processes']} processes were assessed. Name the "
                         "target's process (such as app.exe) in 'Process name' on this "
                         "artifact's card and analyse it again (POST /api/projects/<project>/"
                         "artifacts/<artifact>/overview?process=<name>), or set the project "
                         "target and analyse it again.")}

    findings: list[dict[str, Any]] = []
    if dll_from_writable:
        dll = _finding(
            "procmon.dll_hijack.writable", "DLL loaded from a user-writable directory",
            "high", 0.8, ["CWE-427", "CWE-426"],
            "The target loaded a DLL from a directory unprivileged users can modify by default "
            "(Temp/AppData/ProgramData/Public): a local attacker who can write there replaces it "
            "and runs code in the target's context. Not yet shown: that this directory's ACL "
            "lets a non-administrative account write (an installer may have locked it), and that "
            "the loading process is privileged or another user's.", dll_from_writable)
        # Facts the lead's validation steps name: how many loads came from a directory every
        # local account can write, and the accounts Procmon recorded for the loading process.
        dll["cross_user_loads"] = dll_cross_user
        dll["accounts"] = list(dll_accounts)
        findings.append(dll)
    if dll_search:
        findings.append(_finding(
            "procmon.dll_hijack.search", "DLL search order reaches a user-writable directory",
            "medium", 0.6, ["CWE-427"],
            "The target probed for a DLL ('NAME NOT FOUND') in a user-writable directory or its "
            "current directory: a DLL planted there would be loaded. Probes of Program Files and "
            "Windows directories are the loader's normal search and are not reported.",
            dll_search))
    if writable_exec_write:
        findings.append(_finding(
            "procmon.insecure_file.exec_in_writable", "Executable/script written to a shared writable directory",
            "medium", 0.6, ["CWE-377", "CWE-379"],
            "The program creates executables or scripts in a directory writable by other users: "
            "possible tampering with the file before execution (TOCTOU) or planting.",
            writable_exec_write))
    if config_from_writable:
        findings.append(_finding(
            "procmon.untrusted_input.config", "Configuration/script read from a writable location",
            "medium", 0.6, ["CWE-15", "CWE-426"],
            "The program reads configuration files or scripts from a directory that unprivileged "
            "users can modify: the resulting input is untrusted and can alter the "
            "behavior (paths, commands, parameters).", config_from_writable))
    if secret_writes:
        findings.append(_finding(
            "procmon.sensitive.secret_on_disk", "Sensitive data written to disk",
            "high", 0.65, ["CWE-312", "CWE-256"],
            "File with a name suggesting credentials/keys/tokens written to disk: check "
            "encryption at rest and the file ACL.", secret_writes))
    if cmd_spawns:
        findings.append(_finding(
            "procmon.command.spawn", "Command interpreter launched (command-injection sink)",
            "medium", 0.55, ["CWE-78"],
            "The program launches cmd/powershell/shell: if the command line embeds unsanitized "
            "external input, this is a potential command injection. Trace the origin of the "
            "arguments.", cmd_spawns))
    if run_ctrl_writes:
        findings.append(_finding(
            "procmon.control.registry_write", "Write to registry keys that govern execution",
            "medium", 0.5, ["CWE-15"],
            "Write to keys that determine which code is executed (Run, services, IFEO, "
            "App Paths): if the values derive from external input, or if the key is writable by "
            "unprivileged users, this is a controlled-execution risk.", run_ctrl_writes))
    if world_perm:
        findings.append(_finding(
            "procmon.permissions.weak_acl", "Weak permissions (Everyone/world-writable)",
            "high", 0.6, ["CWE-732"],
            "Operations indicating weak ACLs (Everyone/Authenticated Users with write access): a "
            "critical object modifiable by unprivileged users.", world_perm))
    out = {"kind": "procmon", "findings": _rank(findings), "stats": stats, "scoped": True}
    if not in_scope:
        out["note"] = (f"No event of {', '.join(sorted(targets))} in this trace ({total} events "
                       "from other processes). Check the process name; if the binary was "
                       "renamed, name its process in 'Process name' on this artifact's card "
                       "and analyse it again.")
    return out


# ============================================================================ PCAP
_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", "microseconds"), b"\xa1\xb2\xc3\xd4": (">", "microseconds"),
    b"\x4d\x3c\xb2\xa1": ("<", "nanoseconds"), b"\xa1\xb2\x3c\x4d": (">", "nanoseconds"),
}
LINKTYPE_ETHERNET = 1


def _decode_tcp(frame_no: int, data: bytes,
                counters: dict[str, int] | None = None) -> TS.Packet | None:
    """One Ethernet frame (802.1Q tags skipped) carrying IPv4 or IPv6 TCP, as a `Packet` with its
    payload dissected; None for anything else. A non-first IPv4 fragment is not TCP at all (its
    bytes continue a datagram, they hold no TCP header): skipped and counted in `counters`.
    Silent on malformed input."""
    try:
        off = 12
        etype = struct.unpack(">H", data[off:off + 2])[0]
        while etype in (0x8100, 0x88A8) and len(data) >= off + 6:
            off += 4
            etype = struct.unpack(">H", data[off:off + 2])[0]
        off += 2
        if etype == 0x0800:
            if len(data) < off + 20:
                return None
            ihl = (data[off] & 0x0F) * 4
            total_len = struct.unpack(">H", data[off + 2:off + 4])[0]
            if data[off + 9] != 6 or ihl < 20:
                return None
            if struct.unpack(">H", data[off + 6:off + 8])[0] & 0x1FFF:
                if counters is not None:
                    counters["ipv4_fragments_skipped"] = counters.get(
                        "ipv4_fragments_skipped", 0) + 1
                return None
            src = ".".join(str(b) for b in data[off + 12:off + 16])
            dst = ".".join(str(b) for b in data[off + 16:off + 20])
            end = off + total_len if total_len >= ihl else len(data)
            off += ihl
        elif etype == 0x86DD:
            if len(data) < off + 40 or data[off + 6] != 6:
                return None             # extension headers are not followed: not decoded
            plen = struct.unpack(">H", data[off + 4:off + 6])[0]
            src = str(ipaddress.IPv6Address(data[off + 8:off + 24]))
            dst = str(ipaddress.IPv6Address(data[off + 24:off + 40]))
            off += 40
            end = off + plen
        else:
            return None
        if len(data) < off + 20:
            return None
        sport, dport = struct.unpack(">HH", data[off:off + 4])
        payload = data[off + ((data[off + 12] >> 4) * 4):min(end, len(data))]
        pkt = TS.Packet(frame=frame_no, src=src, dst=dst, sport=sport, dport=dport,
                        payload_len=len(payload))
        return TS.dissect(pkt, payload)
    except (struct.error, IndexError, ValueError):
        return None


def analyze_pcap(path: str, max_packets: int = 500000) -> dict[str, Any]:
    """Transport-security analysis of a classic pcap: the rule set in `transport_security`
    (cleartext application data, credentials and secrets in cleartext, weak TLS negotiation,
    executable downloads over HTTP), each finding citing frame numbers."""
    try:
        with open(path, "rb") as fh:
            header = fh.read(24)
        magic = header[:4]
        if magic == b"\x0a\x0d\x0d\x0a":
            return {"kind": "pcap", "format": "pcapng", "findings": [], "stats": {},
                    "note": "PCAPNG is not decoded offline: run the tshark server's "
                            "transport_security_audit, which applies the same rules."}
        if magic not in _PCAP_MAGIC:
            return {"kind": "pcap", "error": "unrecognized pcap magic", "findings": [], "stats": {}}
        endian, resolution = _PCAP_MAGIC[magic]
        if len(header) < 24:
            return {"kind": "pcap", "error": "truncated pcap header", "findings": [], "stats": {}}
        # The upper bits of the field carry FCS-length flags (pcap-ng.org, LINKTYPE_ values).
        linktype = struct.unpack(endian + "I", header[20:24])[0] & 0x0FFFFFFF
    except Exception as exc:  # noqa: BLE001
        return {"kind": "pcap", "error": str(exc), "findings": [], "stats": {}}
    if linktype != LINKTYPE_ETHERNET:
        return {"kind": "pcap", "findings": [], "stats": {"linktype": linktype},
                "note": (f"Link type {linktype} is not Ethernet (1): this capture is not decoded "
                         "offline, and nothing is concluded from it. Run the tshark server's "
                         "transport_security_audit, which dissects any link type with the same "
                         "rules.")}

    auditor = TS.Auditor()
    total = 0
    counters: dict[str, int] = {}
    last_record = ""
    try:
        with open(path, "rb") as fh:
            fh.read(24)
            while total < max_packets:
                rec = fh.read(16)
                if len(rec) < 16:
                    if rec:
                        last_record = "truncated record header"
                    break
                _s, _u, caplen, _o = struct.unpack(endian + "IIII", rec)
                if caplen <= 0 or caplen > 0x4000000:
                    last_record = f"invalid record length {caplen}"
                    break
                data = fh.read(caplen)
                if len(data) < caplen:
                    # A capture cut while it was written: the frames before it are read, and
                    # the stats say the file ends early rather than ending silently.
                    last_record = f"truncated record ({len(data)} of {caplen} bytes)"
                    break
                total += 1
                pkt = _decode_tcp(total, data, counters)
                if pkt is not None:
                    auditor.add(pkt)
    except Exception as exc:  # noqa: BLE001
        return {"kind": "pcap", "error": str(exc), "findings": [], "stats": {"packets": total}}

    findings = auditor.findings()
    stats = auditor.stats()
    stats["tcp_segments"] = stats.pop("packets")
    stats.update({"packets": total, "linktype": linktype, "timestamps": resolution,
                  "truncated": total >= max_packets, **counters})
    if last_record:
        stats["last_record"] = f"{last_record} after frame {total}"
    return {"kind": "pcap", "findings": _rank(findings), "stats": stats}


# ============================================================================ BINARY (PE/ELF)
def analyze_binary(path: str) -> dict[str, Any]:
    """Reuse the static-analysis findings (already vuln-oriented) as heuristic findings."""
    try:
        from . import static_analysis as sa
        res = sa.analyze_bounded(path)
    except Exception as exc:  # noqa: BLE001
        return {"kind": "binary", "error": str(exc), "findings": [], "stats": {}}
    if res.get("error"):
        return {"kind": "binary", "error": res["error"], "findings": [], "stats": {}}
    if res.get("stopped"):
        # Not analysed: no findings here is not "nothing found" (`static_analysis.stopped_note`).
        target = res.get("target", {})
        return {"kind": "binary", "error": sa.stopped_note(res), "stopped": res["stopped"],
                "findings": [], "stats": {"format": target.get("format")}}
    findings = []
    for f in res.get("findings", []):
        sev = (f.get("severity") or "info").lower()
        conf = f.get("confidence")
        try:
            conf = float(conf)
        except (TypeError, ValueError):
            conf = 0.6
        findings.append(_finding(
            "binary." + re.sub(r"[^a-z0-9]+", "_", (f.get("capability") or f.get("title") or "cap").lower()),
            f.get("title") or f.get("capability") or "Indicator",
            sev if sev in SEVERITY_ORDER else "info", conf,
            f.get("cwe") or [], f.get("description") or "",
            f.get("evidence") or [f.get("title", "")]))
    target = res.get("target", {})
    return {"kind": "binary", "findings": _rank(findings),
            "stats": {"format": target.get("format"), "arch": target.get("arch"),
                      "imports": target.get("import_count")}}


# ============================================================================ dispatcher
def analyze(rec: dict[str, Any], target_names: Iterable[str] | None = None) -> dict[str, Any]:
    """Run the offline vulnerability heuristic engine for the artifact type. Never raises.

    `target_names` scopes a Procmon trace to the target's process (and its children); without it
    the artifact's own override (`rec["scope_process"]`) is used, and with neither the trace is
    reported as not scoped rather than analysed.

    Returns {kind, findings:[...], stats:{...}, error?, note?} plus a `severity` rollup and
    `headline`. Findings are vulnerability-relevant (CWE-tagged) leads, never findings by
    themselves: `heuristic_leads` turns a scoped result into pending leads.
    """
    import os
    path = rec.get("path", "")
    atype = rec.get("type", "")
    if not path or not os.path.isfile(path):
        return {"kind": atype or "unknown", "error": "file not found", "findings": [], "stats": {}}
    try:
        if atype == A.TYPE_PROCMON_XML:
            names = (scope_names("", list(target_names)) if target_names
                     else scope_names("", rec.get("scope_process")))
            res = analyze_procmon(path, target_names=names)
        elif atype == A.TYPE_PCAP:
            res = analyze_pcap(path)
        elif atype in (A.TYPE_PE, A.TYPE_ELF):
            res = analyze_binary(path)
        else:
            return {"kind": atype or "unknown", "findings": [], "stats": {},
                    "note": "No heuristic engine for this type; use the overview or ask for analysis in chat."}
    except Exception as exc:  # noqa: BLE001
        return {"kind": atype or "unknown", "error": str(exc), "findings": [], "stats": {}}

    findings = res.get("findings", [])
    top = findings[0]["severity"] if findings else "info"
    res["severity"] = top
    sev_counts = Counter(f["severity"] for f in findings)
    res["severity_counts"] = dict(sev_counts)
    if findings:
        res["headline"] = (f"{len(findings)} potential weaknesses - "
                           + ", ".join(f"{n} {s}" for s, n in
                                       sorted(sev_counts.items(),
                                              key=lambda x: -SEVERITY_ORDER.get(x[0], 0))))
    elif res.get("note"):
        res["headline"] = res["note"]
    else:
        res["headline"] = "No relevant weakness detected offline in the trace."
    return res


# ============================================================================ leads
#: Every trace lead is a HYPOTHESIS (W4-3 review). A trace event shows the target DID something
#: (loaded a DLL from ProgramData); the vulnerability needs two facts a trace does not hold: a
#: non-administrative account can write that directory (its ACL, which an installer may have
#: locked, as Defender's platform directory is), and the loading process is privileged or
#: another user's. `missing_validation_steps` names both; `potential_severity` keeps the rule's
#: severity. A confirmation would need a cited host ACL record (winsec `install_dir_audit`) and an
#: elevated or other-user load, which no rule ties together yet (docs/adr/0007).
#: `engine.intake.admit` enforces the same for any heuristics-origin write, whatever it declares.
LEAD_STATUS = "HYPOTHESIS"
#: Heuristic results that become leads: trace kinds only (a binary's results are the static
#: analyzer's, which `agent._ensure_static` already hands over).
_LEAD_KINDS = ("procmon", "pcap")
_FIRST_REF = re.compile(r"^#(\d+)\b")
#: The `evidence_source` of a trace lead: never a runtime tool's name (`procmon`, `x64dbg`), which
#: the evidence gate would read as a runtime observation.
LEAD_EVIDENCE_SOURCE = "{kind} trace heuristic"


def _dll_steps(f: dict[str, Any]) -> list[str]:
    accounts = [str(a) for a in f.get("accounts") or []][:4]
    seen = ("; the trace recorded " + " / ".join(accounts)) if accounts else (
        "; the trace has no User/Integrity columns: export them from Procmon")
    steps = ["Show a non-administrative account can write the directory: its ACL (for example "
             "winsec install_dir_audit on it), not only its location.",
             "Show the victim is privileged or another user: the loading process runs elevated, "
             "as SYSTEM/a service, or as another account" + seen + "."]
    if not f.get("cross_user_loads"):
        steps.append("The directory is in the user's own profile: without an elevated or "
                     "other-user load, the user can only attack themself.")
    return steps


def heuristic_leads(res: dict[str, Any], rec: dict[str, Any]) -> list[dict[str, Any]]:
    """The pending leads a heuristic result yields for its artifact (part 6 of W4-3).

    Only a scoped Procmon result (`scoped: True`) or a pcap result yields leads; an unscoped or
    failed analysis yields none, and neither does an INFO result. Each lead names the artifact
    and its first event or frame in `location`, keeps every evidence line, and states what
    remains to be shown. Every lead is a HYPOTHESIS (`LEAD_STATUS`). The caller attaches the
    evidence record and redacts (`leads.add_heuristic_leads`).
    """
    kind = res.get("kind")
    if res.get("error") or kind not in _LEAD_KINDS:
        return []
    if kind == "procmon" and not res.get("scoped"):
        return []
    aid = str(rec.get("id") or "")
    name = str(rec.get("name") or "")[:120]
    unit = "event" if kind == "procmon" else "frame"
    out: list[dict[str, Any]] = []
    for f in res.get("findings") or []:
        if f.get("severity") == "info":
            continue
        fid = str(f.get("id") or "")
        evidence = [str(e) for e in f.get("evidence") or []]
        first = _FIRST_REF.match(evidence[0]) if evidence else None
        where = f"{unit} #{first.group(1)}" if first else unit
        if fid == "procmon.dll_hijack.writable":
            steps = _dll_steps(f)
        else:
            steps = ["Confirm the behaviour belongs to the target and is reachable by an attacker.",
                     "Show the weakness end to end (the input or position an attacker needs)."]
        if kind == "pcap":
            steps.insert(0, "A capture is not process-scoped: confirm the flow is the target's "
                            "(its configuration, or its connections in a Procmon trace).")
        sev = str(f.get("severity") or "info").upper()
        out.append({
            "title": str(f.get("title") or fid or "trace lead")[:200],
            "location": f"{aid} {name} {where}".strip()[:300],
            "severity": sev,
            "potential_severity": sev,
            "status": LEAD_STATUS,
            "cwe": list(f.get("cwe") or []),
            "vuln_type": fid.split(".")[1] if "." in fid else kind,
            "description": (str(f.get("summary") or "") + " Observed in " + (name or aid)
                            + ": " + "; ".join(evidence[:6]))[:3000],
            "evidence": evidence,
            "evidence_source": LEAD_EVIDENCE_SOURCE.format(kind=kind),
            "evidence_type": f"trace {unit}",
            "confidence": f.get("confidence"),
            "missing_validation_steps": steps,
        })
    return out
