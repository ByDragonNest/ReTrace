"""MCP server: Frida-based API tracing.

Complements x64dbg rather than replacing it. x64dbg is for stopping and looking closely at one
call; Frida is for watching hundreds of calls go by with their arguments while the program runs
normally. That is what you need to map "which input reaches which sink" instead of guessing.

Requires frida + frida-tools (`pip install frida frida-tools`).
"""
from __future__ import annotations

import atexit
import json
import os
import signal
import stat
import sys
import threading
from typing import Annotated, Any

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from pydantic import Field
from pydantic.fields import FieldInfo

# Where a spawned or attached target may live: the confinement W1-2 built for fuzz triage (the
# project workspace, ReTrace's external_roots or REFORGE_TARGET_ROOTS; native executables only;
# no interpreters or launchers), reused rather than copied so the two cannot drift apart.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _out  # noqa: E402
from _contract import NAME_CAP, local_path_problem, one_line  # noqa: E402
from fuzz_mcp import (  # noqa: E402
    check_args_template,
    confine_binary,
    confine_binary_stat,
    expected_sha256,
    file_key,
    hash_open_file,
    hash_regular_file,
    host_record,
    macho_signature,
    run_file_digest,
    run_identity_refusal,
    unchanged,
)


def _readiness() -> str | None:
    """Said once, at start, in the MCP `instructions`: whether frida is importable here. ReTrace's
    host reads only the `retrace-readiness:` line (mcp_host.readiness_gap) and reports the server
    as degraded; finding the module does not import it, so start-up stays fast."""
    import importlib.util

    if importlib.util.find_spec("frida") is not None:
        return _catalogue.readiness() or None
    return ("frida is not installed in this interpreter: "
            "the tracing tools answer with the install hint until it is.\n"
            "retrace-readiness: missing frida")


import _catalogue  # noqa: E402 - the sink catalogue, reforge.sinks or a marked fallback

mcp = FastMCP("frida", instructions=_readiness())
CAP = 14000

# What trace_sinks hooks: the exported spellings of the classes of ReTrace's sink catalogue
# (reforge.sinks, through `_catalogue`; W4-2) whose call arguments decide a lead, so a static
# lead's sink class - `exec`, `load`, `mem_copy` ... - is a valid `categories` value. The older
# group names (command_exec, library_load, file_ops, ...) still work: `_catalogue.CAT.ALIASES`
# maps them to classes, and the classes below are the ones hooked.
#
# An allow-list, not the whole catalogue: an allocation or a free is called thousands of times a
# second and its arguments say nothing on their own; page-protection, window-message, shared-
# memory, random and run-time resolution calls are context a hook adds nothing to. `file_manage`
# is here because it was part of `file` (DeleteFile, MoveFile, CopyFile) before the split.
PRESET_CLASSES = ("exec", "load", "file", "file_manage", "temp_file", "mem_copy", "unbounded",
                  "format", "registry_write", "deserialization", "privilege", "crypto_api",
                  "socket", "pipe", "http_client")

#: Hooked by no preset, though the catalogue lists them under a preset class. LdrLoadDll is the
#: native call under every LoadLibrary*: hooked too, one load would be logged three times, and
#: its UNICODE_STRING argument is not readable as a string anyway (trace_custom_apis can hook it).
#: IPersistStreamInit, BinaryFormatter and ReadObject are an interface, a .NET class and a method,
#: never an export (reforge/sinks.py says so): a hook on them could only report "not exported".
#:
#: The `file` preset keeps the C runtime's fopen family on every platform: Windows programs call
#: fopen, _wfopen, _open and fopen_s too (ucrtbase exports them), and where the CRT's open reaches
#: a hooked CreateFileW for the same path the agent folds it into the fopen event, so one open is
#: one event. A spelling the platform lacks (open64 on Windows) is reported as not traced.
_NOT_PRESET = frozenset({"LdrLoadDll", "IPersistStreamInit", "BinaryFormatter", "ReadObject"})

SINK_PRESETS: dict[str, list[str]] = {
    klass: [api for api in _catalogue.CAT.exports(klass) if api not in _NOT_PRESET]
    for klass in PRESET_CLASSES if klass in _catalogue.CAT.CLASSES}

#: Events one API may record in a trace (at the default max_events, a quarter of it), so a hot
#: API cannot use the whole budget before a rarer one is called. The answer says when it was hit.
def _per_api_cap(max_events: int) -> int:
    return max(100, max_events // 4)

# String-typed argument indices per API, so the agent knows what to dereference.
STR_ARGS: dict[str, dict[int, str]] = {
    "CreateProcessA": {0: "ansi", 1: "ansi"}, "CreateProcessW": {0: "utf16", 1: "utf16"},
    "WinExec": {0: "ansi"}, "system": {0: "ansi"}, "_wsystem": {0: "utf16"},
    "ShellExecuteA": {2: "ansi", 3: "ansi"}, "ShellExecuteW": {2: "utf16", 3: "utf16"},
    "LoadLibraryA": {0: "ansi"}, "LoadLibraryW": {0: "utf16"},
    "LoadLibraryExA": {0: "ansi"}, "LoadLibraryExW": {0: "utf16"},
    "CreateFileA": {0: "ansi"}, "CreateFileW": {0: "utf16"},
    "DeleteFileW": {0: "utf16"}, "MoveFileExW": {0: "utf16", 1: "utf16"},
    "CopyFileW": {0: "utf16", 1: "utf16"},
    "RegOpenKeyExA": {1: "ansi"}, "RegOpenKeyExW": {1: "utf16"},
    "RegQueryValueExA": {1: "ansi"}, "RegQueryValueExW": {1: "utf16"},
    "RegSetValueExW": {1: "utf16"},
    "strcpy": {0: "ptr", 1: "ansi"}, "strcat": {0: "ptr", 1: "ansi"},
    "sprintf": {0: "ptr", 1: "ansi"}, "wcscpy": {0: "ptr", 1: "utf16"},
    "lstrcpyW": {0: "ptr", 1: "utf16"}, "lstrcatW": {0: "ptr", 1: "utf16"},
    "InternetOpenUrlW": {1: "utf16"}, "HttpSendRequestW": {1: "utf16"},
    # W4-2: the commonest sinks the catalogue added to the presets.
    "CreateProcessAsUserA": {1: "ansi", 2: "ansi"}, "CreateProcessAsUserW": {1: "utf16", 2: "utf16"},
    "popen": {0: "ansi", 1: "ansi"}, "_popen": {0: "ansi", 1: "ansi"}, "_wpopen": {0: "utf16"},
    "execve": {0: "ansi"}, "execv": {0: "ansi"}, "execvp": {0: "ansi"}, "execl": {0: "ansi"},
    "dlopen": {0: "ansi"}, "fopen": {0: "ansi", 1: "ansi"}, "_wfopen": {0: "utf16", 1: "utf16"},
    "open": {0: "ansi"}, "_open": {0: "ansi"}, "DeleteFileA": {0: "ansi"},
    "printf": {0: "ansi"}, "fprintf": {1: "ansi"}, "syslog": {1: "ansi"},
    "CreateNamedPipeA": {0: "ansi"}, "CreateNamedPipeW": {0: "utf16"},
    # The command, not the credentials: arguments 0-2 of CreateProcessWithLogonW are the user,
    # domain and password, and a password is never read (a test keeps it so).
    "CreateProcessWithLogonW": {4: "utf16", 5: "utf16"},
    "CreateProcessWithTokenW": {2: "utf16", 3: "utf16"},
    "RegSetValueExA": {1: "ansi"}, "MoveFileExA": {0: "ansi", 1: "ansi"},
    "CopyFileA": {0: "ansi", 1: "ansi"}, "MoveFileW": {0: "utf16", 1: "utf16"},
    "MoveFileA": {0: "ansi", 1: "ansi"},
}

#: Arguments that hold a secret (a password): never read as a string, whatever STR_ARGS says.
SECRET_ARGS: dict[str, frozenset] = {
    "LogonUserA": frozenset({2}), "LogonUserW": frozenset({2}),
    "CreateProcessWithLogonW": frozenset({2}),
}

AGENT_JS = r"""
'use strict';
var CFG = %CONFIG%;
var count = 0;

function readArg(ptrVal, kind) {
    if (ptrVal === null || ptrVal.isNull()) return null;
    try {
        if (kind === 'ansi')  return Memory.readCString(ptrVal, 512);
        if (kind === 'utf16') return Memory.readUtf16String(ptrVal, 512);
        return ptrVal.toString();
    } catch (e) { return '<unreadable:' + ptrVal + '>'; }
}

var perApi = {};       // api -> events recorded
var capped = {};       // api -> true once its cap was announced
var totalCapped = false;
var folded = {};       // 'inner<outer' -> true once announced
var inside = {};       // thread id -> [{group, api, strs}] of the hooked calls it is inside

// A call made inside another hooked call of the same class, on the same thread, whose strings
// are all among the outer call's (LoadLibraryExW inside LoadLibraryW, CreateFileW inside fopen)
// is the same operation seen twice: folded into the outer one, not recorded again.
function outerOf(tid, group, strs) {
    var st = inside[tid];
    if (!st || strs.length === 0) return null;
    for (var j = st.length - 1; j >= 0; j--) {
        if (st[j].group !== group) continue;
        var all = true;
        for (var k = 0; k < strs.length; k++)
            if (st[j].strs.indexOf(strs[k]) < 0) { all = false; break; }
        if (all) return st[j].api;
    }
    return null;
}

CFG.hooks.forEach(function (h) {
    var addr = null;
    try {
        addr = h.module ? Module.getExportByName(h.module, h.name)
                        : Module.findExportByName(null, h.name);
    } catch (e) { addr = null; }
    if (addr === null) { send({ _meta: 'not_found', api: h.name }); return; }

    var callbacks = {
        onEnter: function (args) {
            var tid = this.threadId;
            var rec = { api: h.name, module: h.module || '?', args: [], tid: tid };
            var strs = [];
            for (var i = 0; i < CFG.arg_count; i++) {
                var kind = (h.strargs && h.strargs[String(i)]) || 'ptr';
                var value = readArg(args[i], kind);
                rec.args.push({ i: i, kind: kind, value: value });
                if (kind !== 'ptr' && value) strs.push(value);
            }
            if (h.group) {
                var outer = outerOf(tid, h.group, strs);
                var st = inside[tid] || (inside[tid] = []);
                if (st.length > 32) st.length = 0;   // a call that never returned (longjmp, SEH)
                st.push({ group: h.group, api: h.name, strs: strs });
                this.pushed = true;
                if (outer !== null) {
                    if (!folded[h.name + '<' + outer]) {
                        folded[h.name + '<' + outer] = true;
                        send({ _meta: 'folded', api: h.name, into: outer });
                    }
                    return;
                }
            }
            var n = perApi[h.name] || 0;
            if (n >= CFG.per_api) {
                if (!capped[h.name]) { capped[h.name] = true; send({ _meta: 'capped', scope: 'api', api: h.name }); }
                return;
            }
            if (count >= CFG.max_events) {
                if (!totalCapped) { totalCapped = true; send({ _meta: 'capped', scope: 'total', api: h.name }); }
                return;
            }
            perApi[h.name] = n + 1;
            count++;
            if (CFG.backtrace) {
                rec.stack = Thread.backtrace(this.context, Backtracer.FUZZY)
                                  .slice(0, 6)
                                  .map(DebugSymbol.fromAddress)
                                  .map(function (s) { return s.toString(); });
            }
            send(rec);
        }
    };
    if (h.group) {
        callbacks.onLeave = function () {
            if (this.pushed) { var st = inside[this.threadId]; if (st && st.length) st.pop(); }
        };
    }
    try {
        Interceptor.attach(addr, callbacks);
        send({ _meta: 'hooked', api: h.name });
    } catch (e) {
        send({ _meta: 'hook_failed', api: h.name, error: e.message });
    }
});
// The file of every loaded module, read by the server at the end of the window to tell whether
// the project's target (a library inside a host process) was loaded (`_target_modules`).
if (typeof rpc !== 'undefined') {
    rpc.exports = {
        modules: function () {
            return Process.enumerateModules().slice(0, %MODULES_MAX%).map(function (m) {
                return m.path;
            });
        }
    };
}
send({ _meta: 'ready' });
"""


#: At most: loaded modules the agent lists, and modules of the target's size hashed. Past
#: either, `checked` is "partial": a target not found was not ruled out.
MODULES_LISTED_MAX = 4096
MODULES_HASHED_MAX = 16
#: Seconds the server waits for the agent's module list (the target process answers it).
MODULES_RPC_TIMEOUT = 5.0
#: Characters of one API name in a `trace_custom_apis` title, and names shown there.
TITLE_API_CAP = 64
TITLE_APIS_SHOWN = 8
AGENT_JS = AGENT_JS.replace("%MODULES_MAX%", str(MODULES_LISTED_MAX))


#: A value from the target on one line (servers/_contract.py): readCString keeps a "\\n", so a
#: target string could otherwise forge a `## <api>` heading or a `called from:` line.
_one_line = one_line


def _subject(ident: dict[str, Any]) -> str:
    """What ran, in the title: the verified image's name, never what the model typed."""
    name = os.path.basename(str(ident.get("path") or "")) or str(ident.get("name") or "?")
    if ident.get("mode") == "attach":
        return f"{_subject_text(ident.get('name') or name)} (PID {ident.get('pid')})"
    return _subject_text(name)


def _subject_text(value: Any) -> str:
    """A process or file name in the title: one line, at most 200 characters once escaped, so
    the title keeps the shape `# Trace sink: <subject> (<classes>)` ReTrace reads it by
    (`evidence._FRIDA_TITLE`, a subject of at most 260 characters)."""
    text = _one_line(value, NAME_CAP)
    return text if len(text) <= 200 else text[:199] + "…"


def _cap(s: str) -> str:
    return s[:CAP] + "\n…(truncated)" if len(s) > CAP else s


def _frida():
    try:
        import frida
        return frida, None
    except ImportError:
        return None, ("frida is not installed. Install it with: pip install frida frida-tools\n"
                      "On Windows you may need to run as administrator to attach to "
                      "elevated processes.")


def _build_hooks(apis: list[str], groups: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """One hook per API (Frida searches every module for it). `groups`: api -> preset class, for
    folding a nested call of the same class into the call it is part of (trace_sinks only)."""
    hooks = []
    for api in apis:
        secret = SECRET_ARGS.get(api, frozenset())
        strargs = {str(k): v for k, v in STR_ARGS.get(api, {}).items() if k not in secret}
        hooks.append({"name": api, "module": None, "strargs": strargs,
                      "group": (groups or {}).get(api)})
    return hooks


def spawn_argv(target: str, args: str = "") -> tuple[list[str] | None, str, Any]:
    """(argv, "", file key of the checked stat) for a target Frida may spawn, else
    (None, why, None).

    Without this the model, or text planted in the target and echoed by the model, could pass
    `/bin/sh` or `cmd.exe` as `target` with an argument string and run any command on the
    analyst's machine under instrumentation. The RESOLVED path is the one spawned, and the key
    comes from the very stat the checks were made on.
    """
    real, refused, checked = confine_binary_stat(target, "frida")
    if refused:
        return None, refused, None
    digest, refused = run_file_digest(real, file_key(checked))
    if refused:
        return None, refused, None
    # Host-launched: the file must be the one the operator approved, by path and SHA-256, hashed
    # now through one descriptor whose stat is the checked one, before anything is spawned
    # (W25-4 follow-up 2). The hash is checked again on the suspended process's file before it is resumed.
    refused = run_identity_refusal(real, digest, "frida")
    if refused:
        return None, refused, None
    bad = check_args_template(args or "")
    if bad:
        return None, bad.replace("args_template", "args"), None
    return [real] + [a for a in (args or "").split() if a], "", file_key(checked)


def _enumerate(frida) -> list[Any]:
    """The process list with each process's executable path and start time. "metadata" has
    both; "full" also renders icons, which is slow while a spawned target sits suspended.

    The list is the local DEVICE's (`frida.get_local_device().enumerate_processes`): the frida
    module has no `enumerate_processes` of its own (it has spawn, attach, resume, kill and the
    device getters), and calling one failed every trace of the real run. A frida before 15
    takes no `scope`: it lists without one (and without the metadata, which the callers then
    refuse to guess)."""
    device = frida.get_local_device()
    try:
        return list(device.enumerate_processes(scope="metadata"))
    except TypeError:                        # older frida: no scope parameter
        return list(device.enumerate_processes())


def _image_of(frida, pid: int) -> tuple[str, str]:
    """(executable path, start time) frida reports for `pid`; ("", "") when it is not listed.
    The start time is "" on a frida that does not report one."""
    try:
        procs = _enumerate(frida)
    except Exception:  # noqa: BLE001 - "cannot tell" is a refusal, decided by the caller
        return "", ""
    for proc in procs:
        if int(proc.pid) == int(pid):
            params = getattr(proc, "parameters", None) or {}
            return str(params.get("path") or ""), str(params.get("started") or "")
    return "", ""


#: Linux names the file a process was started from here; stat() on it reaches that file even
#: after a rename or delete. Absent elsewhere (and in tests, which point it at nothing).
_PROC_EXE = "/proc/{pid}/exe"


def _proc_exe_is(pid: int, key) -> bool | None:
    """Whether the kernel's own record of `pid`'s executable is the checked file (device and
    inode); None when the platform has no such record or it cannot be read."""
    try:
        st = os.stat(_PROC_EXE.format(pid=int(pid)))
    except (OSError, ValueError):
        return None
    return key is not None and (st.st_dev, st.st_ino) == tuple(key[:2])


def _sha256(path: str, key=None) -> str:
    """SHA-256 of the regular file at `path` whose stat is `key`, through one descriptor (no
    final link followed, no FIFO blocking); raises OSError when it cannot be read as such."""
    digest, why = hash_regular_file(path, key)
    if why:
        raise OSError(why)
    return digest


def _identity(mode: str, path: str, key, pid: int, name: str = "",
              cwd: str = "") -> tuple[dict[str, Any], str]:
    """What was instrumented, from the file this server verified: ({mode, path, name, pid,
    sha256, device, inode, signing, cwd}, "") or ({}, why); `cwd`, the folder a spawned target
    started in. The hash is taken after the checks and the file is re-checked after hashing,
    so the hash is of the verified file."""
    try:
        digest = _sha256(path, key)
    except OSError as e:
        return {}, f"cannot read {path} to hash it: {e}"
    if not unchanged(path, key):
        return {}, f"{path} changed while it was being hashed."
    ident: dict[str, Any] = {"mode": mode, "path": path, "name": name or os.path.basename(path),
                             "pid": int(pid), "sha256": digest,
                             "device": key[0], "inode": key[1]}
    if cwd:
        ident["cwd"] = cwd
    signature = macho_signature(path)
    if signature:
        # Read from the file, not verified: anyone can sign with any identifier and team id
        # (ad hoc or with a stolen name). It tells which build this was, not who made it.
        ident["signing"] = {"identifier": signature.get("identifier", ""),
                            "team_id": signature.get("team_id", ""), "verified": False}
    return ident, ""


#: Said when a re-check after an attach fails (the process may have restarted, so a new call can
#: find it). Nothing of the target ran under instrumentation: an attach is detached before any
#: script is loaded.
_CHANGED = ("Run the call again; if this repeats, something is replacing files or processes in "
            "the target folder, and the target should be copied somewhere only you can write.")
#: Said when the file at the spawned path is not the one that was checked (another file, the
#: same file rewritten, or another hash). The checks compare the file as opened (fstat), so this
#: is a real swap, not a platform difference: a new call would meet the same swap. The process
#: is killed before it is resumed.
_SWAPPED = ("Something replaced or rewrote the target after it was checked; calling again will "
            "not help. Tell the operator: the target folder should be one only they can write.")


def _spawned_is_target(frida, pid: int, real: str, key) -> str:
    """"" when the suspended process `pid` runs the file that was checked, else why not.

    `confine_binary` checked a path; `frida.spawn` opens that path again. Between the two, the
    file (or a folder on its path) can be swapped for something else, and the swap undone after.
    So, with the process still suspended: the checked path must still be the same file (device,
    inode, size, mtime, ctime), it must still pass the confinement, and the image the process
    was started from must be that same file, by frida's report and, on Linux, by the kernel's
    (/proc/<pid>/exe). On a frida that cannot report the image, the spawn is refused: the same
    rule as an attach whose image is unknown. Spawning from an open file descriptor would close
    the window instead of checking it, but `frida.spawn` takes a path (frida's own helper opens
    it), so this re-check before resume is the closest the API allows.

    Residual on macOS and Windows: there is no /proc, so the image check trusts the path frida
    reports, which frida reads back from the kernel by path. Comparing the file actually mapped
    (proc_pidinfo PROC_PIDREGIONPATHINFO on the main image, or the Windows section object) by
    device and inode would not; that is future work."""
    if not unchanged(real, key):
        return (f"refused: {real} changed between the check and the spawn; the process was "
                f"killed before it was resumed. {_SWAPPED}")
    _again, refused = confine_binary(real, "frida")
    if refused:
        return (f"refused: {real} no longer passes the target checks after the spawn; the "
                f"process was killed before it was resumed. {refused}")
    image, _started = _image_of(frida, pid)
    if not image:
        return (f"refused: frida cannot tell which executable the spawned process {pid} runs, "
                "so it cannot be checked against the target; the process was killed before it "
                "was resumed. Update frida (frida-tools 12 or later reports it).")
    if not unchanged(image, key) or _proc_exe_is(pid, key) is False:
        return (f"refused: the spawned process {pid} runs {image}, not the checked target "
                f"{real}; it was killed before it was resumed. {_SWAPPED}")
    return ""


def _attach_candidate(frida, target: str) -> tuple[tuple[int, str, str, Any, str] | None, str]:
    """((pid, image, start time, image file key, name), "") for a running process Frida may
    attach to, else (None, why).

    Attaching injects code into a live process, so it is limited to processes running a target
    this server could have spawned itself: one whose executable passes the same confinement as a
    spawn (inside the project's target roots, a native executable, not an interpreter). A name
    must match exactly one process. The refusal names the PID and process so the analyst can see
    what was asked for.
    """
    try:
        procs = _enumerate(frida)
    except Exception as e:  # noqa: BLE001
        return None, f"frida: {e}"
    wanted = str(target or "").strip()
    if wanted.isdigit():
        matches = [p for p in procs if int(p.pid) == int(wanted)]
    else:
        matches = [p for p in procs if str(p.name).lower() == wanted.lower()]
    if not matches:
        return None, f"refused: no running process matches {_one_line(wanted)!r}."
    if len(matches) > 1:
        pids = ", ".join(str(p.pid) for p in matches[:10])
        return None, (f"refused: {len(matches)} processes are named {_one_line(wanted)!r} "
                      f"(PIDs {pids}); pass the PID of the one that runs the target.")
    proc = matches[0]
    params = getattr(proc, "parameters", None) or {}
    image = str(params.get("path") or "")
    who = f"PID {proc.pid} ({_one_line(proc.name)})"
    if not image:
        return None, (f"refused: cannot tell which executable {who} runs, so it cannot be "
                      "checked against the target roots. Spawn the target instead (spawn=true).")
    _real, refused, checked = confine_binary_stat(image, "frida")
    if refused:
        return None, (f"refused: {who} runs {image}, which is not a target this server may "
                      f"instrument. {refused}")
    return (int(proc.pid), image, str(params.get("started") or ""), file_key(checked),
            str(proc.name)), ""


def _attached_is_target(frida, pid: int, image: str, started: str, key) -> str:
    """"" when the process now attached as `pid` is still the one that was checked, else why.

    Between the check and `frida.attach` the checked process can exit and its PID be given to
    another program. So the process is listed again right before the attach (frida's agent goes
    into whatever holds the PID) and once more after it, when the PID can no longer change hands:
    it must report the same executable (the same file on disk, still inside the target roots;
    on Linux also by /proc/<pid>/exe) and, where frida reports it, the same start time. Our
    script is loaded only after both."""
    now, now_started = _image_of(frida, pid)
    if not now or os.path.realpath(now) != os.path.realpath(image):
        return (f"refused: PID {pid} no longer runs {image} (it now reports "
                f"{now or 'no executable'}); the process exited and its PID was reused, so "
                f"no script was loaded. {_CHANGED}")
    if started and now_started and started != now_started:
        return (f"refused: PID {pid} was restarted between the check and the attach (start time "
                f"{started} became {now_started}); no script was loaded. {_CHANGED}")
    if not unchanged(now, key):
        return (f"refused: {image} changed on disk between the check and the attach; no "
                f"script was loaded. {_CHANGED}")
    if _proc_exe_is(pid, key) is False:
        return (f"refused: PID {pid} was not started from {image} (the kernel names another "
                f"file); no script was loaded. {_CHANGED}")
    _again, refused = confine_binary(now, "frida")
    if refused:
        return (f"refused: PID {pid} runs {now}, which no longer passes the target checks; "
                f"no script was loaded. {refused}")
    return ""


def _detach(session) -> None:
    try:
        session.detach()
    except Exception:  # noqa: BLE001 - detaching a session that is gone is fine
        pass


# --------------------------------------------------------------------------- spawned processes
#: PIDs this server spawned and has not killed yet, with the frida module that can kill them. If
#: the server itself is stopped mid-trace (the host closes it, SIGTERM), they are killed on the
#: way out rather than left suspended or running uninstrumented.
_SPAWNED: dict[int, Any] = {}
#: Re-entrant: the SIGTERM handler runs on the main thread, which may be inside `_track` or
#: `_kill` at that moment; a plain Lock would deadlock the shutdown. The handler itself takes no
#: lock at all (`kill_spawned` copies the dict, an atomic operation under the GIL).
_SPAWNED_LOCK = threading.RLock()


def _track(frida, pid: int) -> None:
    with _SPAWNED_LOCK:
        _SPAWNED[int(pid)] = frida


def _kill(frida, pid: int) -> None:
    try:
        frida.kill(pid)
    except Exception:  # noqa: BLE001 - already gone
        pass
    with _SPAWNED_LOCK:
        _SPAWNED.pop(int(pid), None)


def kill_spawned() -> None:
    """Kill every process this server spawned and still holds (atexit, SIGTERM). Lock-free, so
    it can run from a signal handler whatever the interrupted code was holding."""
    for pid, frida in list(_SPAWNED.items()):
        try:
            frida.kill(pid)
        except Exception:  # noqa: BLE001 - already gone
            pass
        _SPAWNED.pop(pid, None)


atexit.register(kill_spawned)


def _on_terminate(signum, _frame) -> None:
    """Kill the spawned processes, then end at once. Not `raise SystemExit`: the signal can land
    inside code that catches SystemExit (the reforge import guard in fuzz_mcp does), and the
    server would keep running after it was told to stop."""
    kill_spawned()
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:  # noqa: BLE001 - closed pipes on the way out
        pass
    os._exit(128 + int(signum))


def install_signal_handlers() -> None:
    """SIGTERM (and SIGHUP where it exists) kill the spawned processes first. Called by
    `__main__` only: a test importing this module keeps its own handlers."""
    for name in ("SIGTERM", "SIGHUP"):
        sig = getattr(signal, name, None)
        if sig is not None:
            signal.signal(sig, _on_terminate)


#: What the refusal tells the model to pass instead of a bare name: the host replaces it with the
#: project target's path. The path itself is never written into a reply, which may go to a
#: cloud model.
PROJECT_TARGET = "<project target>"


def _bare_name_refusal(target: str) -> str:
    """Why a spawn `target` given as a bare file name is refused, or "".

    The model may know the project's target only by its file name ("app.exe"), and a bare name
    resolves against this server's working directory, outside every target root. When the
    host's per-call record names the project's target, either as stored (`target`, e.g.
    `A-....bin`) or as the run copy the host prepares (`run_target`, whose file name is the
    original upload's), and the name is either file's, the call is refused and the model is
    told to pass the placeholder `<project target>`, which the host fills with the path. No local
    path is written into the reply. The server never runs the record's target in place of the
    argument: the file that runs is the one the call names and the operator approved (M3)."""
    name = str(target or "").strip()
    if not name or "/" in name or "\\" in name:
        return ""
    record = host_record() or {}
    names = set()
    for key in ("target", "run_target"):
        full = record.get(key)
        if isinstance(full, str) and full:
            names.add(os.path.basename(full.replace("\\", "/")).casefold())
    if name.casefold() not in names:
        return ""
    return (f"refused: {one_line(name, 200)} is a file name, not a path, so it cannot be "
            "checked or run; nothing was run. It is the project's target: call again with "
            f"`target` set to {PROJECT_TARGET} (ReTrace fills in the target's path).")


def _instrument(frida, target: str, spawn: bool, args: str, script_src: str,
                duration: int) -> tuple[dict[str, Any] | None, dict[str, Any], str]:
    """Spawn (or attach to) a confined target, re-check it, run the script for `duration`,
    detach: (result, identity of what was instrumented, ""), or (None, {}, why). A spawned
    process is killed whatever happens."""
    if spawn:
        refused = _bare_name_refusal(target)
        if refused:
            return None, {}, refused
        argv, refused, key = spawn_argv(target, args)
        if refused:
            return None, {}, refused
        # It starts in the folder that holds it (inside the roots: argv[0] is the confined,
        # resolved path), where stage_input_file puts the files it opens by a relative name.
        cwd = os.path.dirname(argv[0])
        pid = frida.spawn(argv, cwd=cwd)
        _track(frida, pid)               # first thing: a stop from here on kills it
        try:
            refused = _spawned_is_target(frida, pid, argv[0], key)
            ident, why = ({}, "") if refused else _identity("spawn", argv[0], key, pid, cwd=cwd)
            if why:
                refused = (f"refused: {why} The process was killed before it was resumed. "
                           f"{_SWAPPED}")
            expected = expected_sha256()
            if not refused and expected and ident.get("sha256") != expected:
                refused = (f"refused: {argv[0]} is not the file the operator approved (its "
                           "SHA-256 changed between the check and the spawn); the process was "
                           f"killed before it was resumed. {_SWAPPED}")
            if refused:
                return None, {}, refused
            session = frida.attach(pid)
            try:
                result = _collect(session, script_src, duration,
                                  resume_fn=lambda: frida.resume(pid))
            finally:
                _detach(session)
        finally:
            _kill(frida, pid)
        return result, {**ident, **_target_modules(result.get("modules"),
                                                         bool(result.get("modules_whole")))}, ""
    found, refused = _attach_candidate(frida, target)
    if refused:
        return None, {}, refused
    pid, image, started, key, name = found
    refused = _attached_is_target(frida, pid, image, started, key)
    if refused:
        return None, {}, refused
    session = frida.attach(pid)
    try:
        refused = _attached_is_target(frida, pid, image, started, key)
        ident, why = ({}, "") if refused else _identity("attach", image, key, pid, name)
        if why:
            refused = f"refused: {why} No script was loaded. {_CHANGED}"
        if refused:
            return None, {}, refused
        result = _collect(session, script_src, duration)
    finally:
        _detach(session)
    return result, {**ident, **_target_modules(result.get("modules"),
                                                         bool(result.get("modules_whole")))}, ""


def _loaded_module_paths(script) -> tuple[list[str] | None, bool]:
    """(the file paths of the modules loaded in the instrumented process, whether the list is
    whole), from the agent's `modules` export, waited for at most MODULES_RPC_TIMEOUT seconds:
    the target process answers it. (None, False) when this frida cannot call it (no RPC, an
    older agent, a fake); (None, False) too when it does not answer in time (a thread is left
    behind on the call, as frida offers no cancellation)."""
    box: dict[str, Any] = {}

    def call() -> None:
        try:
            exports = getattr(script, "exports_sync", None) or script.exports
            box["paths"] = exports.modules()
        except Exception:  # noqa: BLE001 - no list: the trace says nothing about its modules
            box["paths"] = None

    worker = threading.Thread(target=call, name="frida-modules", daemon=True)
    worker.start()
    worker.join(MODULES_RPC_TIMEOUT)
    paths = box.get("paths")
    if worker.is_alive() or not isinstance(paths, list):
        return None, False
    listed = [p for p in paths if isinstance(p, str) and p]
    return listed[:MODULES_LISTED_MAX], len(listed) < MODULES_LISTED_MAX


def _target_modules(paths: list[str] | None, whole: bool = True) -> dict[str, Any]:
    """Whether the project's target is among the loaded modules, by SHA-256: `{"modules":
    {"target_sha256", "loaded", "listed", "checked"}}`, or {} when it cannot be told (no module
    list, no host record naming the target, a target that cannot be hashed).

    `target_sha256` is the hash this server read of the target the host's per-call record names
    (`host_record()["target"]`, never a tool argument); `loaded` counts the listed modules whose
    file has that hash; `checked` is "all" when every listed module was compared, else
    "partial". Fixed size: no path or name from the process is written (the list is the target
    process's own answer and unverified, so it can only take runtime proof away, never add it).

    A module of another size cannot be the target and is not hashed; one whose file is not on
    disk (a library inside the system's shared cache) is not the target's file. "partial" when
    the list was cut or late (`whole`), or a module was a network or device path (never opened:
    opening one sends the machine's credentials to another host), could not be read, or was not
    hashed (MODULES_HASHED_MAX). The files are hashed at the end of the window, after the process
    loaded them: a file replaced in between is the residual, as for the main image on macOS and
    Windows (`_spawned_is_target`)."""
    if paths is None:
        return {}
    record = host_record()
    target = record.get("target") if record else None
    if not isinstance(target, str) or not target or local_path_problem(target):
        return {}
    # The size and the digest of the open handle: a stat of the path is another look at it,
    # which on some systems keys the same file differently from the handle's fstat.
    try:
        want, tst, why = hash_open_file(target)
    except ValueError:
        return {}
    if why or not want or tst is None:
        return {}
    loaded = 0
    complete = bool(whole)
    hashed = 0
    for path in dict.fromkeys(paths):
        if local_path_problem(path):
            complete = False
            continue
        try:
            real = os.path.realpath(path)
            st = os.stat(real)
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            complete = False
            continue
        if not stat.S_ISREG(st.st_mode):
            if not stat.S_ISDIR(st.st_mode):
                complete = False             # a device or a pipe: not read
            continue
        if st.st_size != tst.st_size:
            continue
        if hashed >= MODULES_HASHED_MAX:
            complete = False
            break
        hashed += 1
        digest, hst, why = hash_open_file(real)
        if why or hst is None:
            complete = False
            continue
        loaded += hst.st_size == tst.st_size and digest == want
    return {"modules": {"target_sha256": want, "loaded": loaded, "listed": len(paths),
                        "checked": "all" if complete else "partial"}}


def _collect(session, script_src: str, duration: int, resume_fn=None) -> dict[str, Any]:
    events: list[dict[str, Any]] = []
    meta: list[dict[str, Any]] = []
    done = threading.Event()

    def on_message(message, data):
        if message.get("type") == "send":
            p = message.get("payload", {})
            if isinstance(p, dict) and "_meta" in p:
                meta.append(p)
                if p["_meta"] == "ready" and resume_fn:
                    try:
                        resume_fn()
                    except Exception:  # noqa: BLE001
                        pass
            else:
                events.append(p)
        elif message.get("type") == "error":
            meta.append({"_meta": "script_error",
                         "error": message.get("description", "?")})

    script = session.create_script(script_src)
    script.on("message", on_message)
    script.load()
    done.wait(timeout=duration)
    modules, whole = _loaded_module_paths(script)
    try:
        script.unload()
    except Exception:  # noqa: BLE001
        pass
    return {"events": events, "meta": meta, "modules": modules, "modules_whole": whole}


def _limits(meta: list[dict[str, Any]], events: list[dict[str, Any]],
            notes: list[str] | None = None) -> list[str]:
    """What the trace did not record, said: the event budget, the per-API caps, the folded
    nested calls, and the caller's notes (classes a group name stands for but no preset hooks)."""
    out = list(notes or [])
    used: dict[str, int] = {}
    for e in events:
        used[str(e.get("api", "?"))] = used.get(str(e.get("api", "?")), 0) + 1
    top = ", ".join(f"{_one_line(a)} {n}" for a, n in sorted(used.items(), key=lambda kv: -kv[1])[:5])
    if any(m.get("_meta") == "capped" and m.get("scope") == "total" for m in meta):
        out.append(f"⚠ max_events reached: calls after it were NOT recorded. Used by: {top}. "
                   "Trace fewer categories, or the one API, with trace_custom_apis.")
    per_api = sorted({_one_line(m.get("api", "?")) for m in meta
                      if m.get("_meta") == "capped" and m.get("scope") == "api"})
    if per_api:
        out.append(f"⚠ per-API cap reached (later calls NOT recorded): {', '.join(per_api[:15])}.")
    folds = sorted({f"{_one_line(m.get('api', '?'))} inside {_one_line(m.get('into', '?'))}"
                    for m in meta if m.get("_meta") == "folded"})
    if folds:
        out.append("Folded, not counted twice (same strings, same thread, inside the outer "
                   f"call): {', '.join(folds[:10])}.")
    return out


#: The identity fields of line 1 (`instrumented:`): numbers, a digest and fixed words only, so
#: the line has a fixed maximum size whatever the model or the target wrote.
_IDENTITY_KEYS = ("mode", "pid", "sha256", "device", "inode")
#: Fields of the `image:` line (line 3), for the reader: names, capped; never read by ReTrace.
_IMAGE_CAP = 1024


def _identity_line(ident: dict[str, Any]) -> str:
    """`instrumented: {json}`, at most a few hundred characters: the verified image's SHA-256,
    device, inode, pid and mode, and the module check (`_target_modules`), nothing else."""
    out: dict[str, Any] = {}
    for key in _IDENTITY_KEYS:
        value = ident.get(key)
        if key in ("pid", "device", "inode") and isinstance(value, int) \
                and not isinstance(value, bool):
            out[key] = value
        elif key == "mode" and value in ("spawn", "attach"):
            out[key] = value
        elif key == "sha256" and isinstance(value, str) and len(value) == 64:
            out[key] = value
    if ident.get("cwd"):
        out["started_in"] = "the folder that holds it (relative file names resolve there)"
    mods = ident.get("modules")
    if isinstance(mods, dict):
        out["modules"] = {"target_sha256": str(mods.get("target_sha256") or "")[:64],
                          "loaded": int(mods.get("loaded") or 0),
                          "listed": int(mods.get("listed") or 0),
                          "checked": "all" if mods.get("checked") == "all" else "partial"}
    return "instrumented: " + json.dumps(out, ensure_ascii=True, sort_keys=True)


def _image_line(ident: dict[str, Any]) -> str:
    """`image: {json}`: the verified image's name and path and the signing identity it carries
    (unverified), each one line and capped. For the reader; ReTrace reads only line 1."""
    shown: dict[str, Any] = {
        "name": _one_line(ident.get("name") or "", NAME_CAP),
        "path": _one_line(ident.get("path") or "", _IMAGE_CAP)}
    if ident.get("cwd"):
        shown["cwd"] = _one_line(ident["cwd"], _IMAGE_CAP)
    signing = ident.get("signing")
    if isinstance(signing, dict):
        shown["signing"] = {"identifier": _one_line(signing.get("identifier") or "", 120),
                            "team_id": _one_line(signing.get("team_id") or "", 40),
                            "verified": False}
    return "image: " + json.dumps(shown, ensure_ascii=False, sort_keys=True)


def _format(result: dict[str, Any], title: str, ident: dict[str, Any] | None = None,
            notes: list[str] | None = None, hint: str = "") -> str:
    """The trace as text. With an identity, line 1 is `instrumented: {json}` (`_identity_line`:
    the SHA-256, device, inode, pid and mode of the image this server verified and ran, and
    whether the project's target is among its loaded modules), line 2 the title and line 3
    `image: {json}` (name, path, signing identity marked unverified). ReTrace reads the identity
    only from line 1 (`evidence.runtime_identity`): it is written before anything the model
    (the title's API names) or the target wrote, and has a fixed maximum size, so neither can
    push it out of reach. Every value from the target is `_one_line`d. `hint`: cut with the
    shared truncation marker saying how to ask for less (servers/_out.py)."""
    events = result["events"]
    meta = result["meta"]
    hooked = [m["api"] for m in meta if m.get("_meta") == "hooked"]
    failed = [m for m in meta if m.get("_meta") == "hook_failed"]
    errors = [m for m in meta if m.get("_meta") == "script_error"]
    absent = sorted({_one_line(m.get("api", "?")) for m in meta if m.get("_meta") == "not_found"})

    lines = [f"# {_one_line(title)}"]
    if ident:
        lines = [_identity_line(ident), lines[0], _image_line(ident)]
    lines.append(f"hooks installed: {len(hooked)}  |  events captured: {len(events)}"
                 + (f"  |  not exported at hook time: {len(absent)}" if absent else ""))
    lines += _limits(meta, events, notes)
    if errors:
        lines.append(f"\n⚠ script errors: {_one_line(str(errors[0].get('error', ''))[:300])}")
    if not events:
        lines.append("\nNo call intercepted. Possible causes: the APIs were not "
                     "invoked during the observation window, the binary resolves them "
                     "dynamically through GetProcAddress, or it has anti-hooking protection.")
        if failed:
            lines.append("failed hooks: "
                         + ", ".join(_one_line(m.get("api", "?")) for m in failed[:15]))
        lines += _not_hooked(absent)
        return "\n".join(lines)

    by_api: dict[str, list[dict]] = {}
    for e in events:
        by_api.setdefault(str(e.get("api", "?")), []).append(e)

    lines.append("")
    for api, evs in sorted(by_api.items(), key=lambda kv: -len(kv[1])):
        lines.append(f"\n## {_one_line(api)} — {len(evs)} calls")
        seen = set()
        shown = 0
        for e in evs:
            strs = [a["value"] for a in e.get("args", [])
                    if a.get("kind") in ("ansi", "utf16") and a.get("value")]
            key = "|".join(strs)
            if key in seen:
                continue
            seen.add(key)
            shown += 1
            if shown > 12:
                break
            if strs:
                lines.append(f"  - {'  ||  '.join(_one_line(str(s)[:160]) for s in strs)}")
            else:
                ptrs = ", ".join(_one_line(a.get("value"), 64) for a in e.get("args", [])[:4])
                lines.append(f"  - (no string) args: {ptrs}")
            if e.get("stack"):
                # A symbol the target's modules export: the target names it, so it is capped.
                lines.append(f"      called from: {_one_line(e['stack'][0], 200)}")
        dupes = len(evs) - len(seen)
        if dupes > 0:
            lines.append(f"  _({dupes} calls with identical arguments omitted)_")
    if failed:
        lines.append(f"\n<details>hooks not installed ({len(failed)}): "
                     + ", ".join(_one_line(m.get("api", "?")) for m in failed[:20])
                     + "</details>")
    lines += _not_hooked(absent)
    return _out.cap("\n".join(lines), CAP, hint) if hint else _cap("\n".join(lines))


def _not_hooked(absent: list[str]) -> list[str]:
    """The APIs no loaded module exported when the hooks went in: NOT traced, which is not the
    same as not called. Usual for the other platform's spellings (`_popen` on Linux, `popen` on
    Windows); for a DLL the target loads later, trace again once it is loaded."""
    if not absent:
        return []
    more = f" …and {len(absent) - 25} more" if len(absent) > 25 else ""
    return [f"\nNot traced, no loaded module exported them at hook time ({len(absent)}): "
            + ", ".join(absent[:25]) + more
            + ". A call to one of these was not observed, not ruled out: usual for the other "
              "platform's spellings; for a library loaded later, attach again once it is loaded."]


@mcp.tool()
def frida_list_processes(filter_name: str = "") -> str:
    """List the running processes this server may attach to - those whose executable is a target
    in the project's target roots - with their PID, to pass to trace_sinks with spawn=false.
    Every other process on the machine is left out: the analyst's process list is not evidence
    and does not go to the model."""
    frida, err = _frida()
    if err:
        raise ToolError(err)
    try:
        procs = _enumerate(frida)
    except Exception as e:  # noqa: BLE001
        raise ToolError(f"frida: {e}") from None
    targets = []
    for proc in procs:
        image = str((getattr(proc, "parameters", None) or {}).get("path") or "")
        if image and confine_binary(image, "frida")[1] == "":
            targets.append((proc, image))
    if filter_name:
        targets = [(p, i) for p, i in targets if filter_name.lower() in str(p.name).lower()]
    if not targets:
        return ("No running process runs a target this server may attach to (an executable in "
                "the project's target roots). Spawn the target with trace_sinks(spawn=true).")
    # A process names itself (prctl, argv[0]) and its path is a file name in the target roots:
    # one line each, capped, so neither can forge a row of this listing.
    return _cap("\n".join(f"{p.pid:>8}  {_one_line(p.name, NAME_CAP)}  {_one_line(i, 400)}"
                          for p, i in sorted(targets, key=lambda t: str(t[0].name))))


#: How long a trace observes the target. It stays well below the host's default timeout
#: (config.TOOL_CALL_TIMEOUT, 120 s), which also covers spawning, attaching and detaching.
Duration = Annotated[int, Field(ge=0, le=90, description="Seconds to observe (0-90).")]


#: The most events one trace records; the per-API cap is a quarter of it (at least 100).
MaxEvents = Annotated[int, Field(ge=1, le=20000,
                                 description="Most events recorded (1-20000); each API may use "
                                             "a quarter of it, at least 100.")]


#: Every name trace_sinks(categories=...) accepts: a preset class, or an older group name that
#: stands for at least one preset class (W4-4: the closed set is in the schema).
TRACE_CATEGORY_NAMES = tuple(sorted(
    set(SINK_PRESETS) | {alias for alias, classes in _catalogue.CAT.ALIASES.items()
                         if any(c in SINK_PRESETS for c in classes)}))


#: The `args` of a spawned target, in trace_sinks and trace_custom_apis.
SPAWN_ARGS_DESCRIPTION = ("Command-line arguments for a spawned target, separated by spaces (no "
                          "shell, no quoting); ignored with spawn=false. The program starts in "
                          "its own folder, where stage_input_file puts input files.")


# The run file and the spawn flag of trace_sinks keep their names and plain `str` / `bool`
# annotations, the description given as a pydantic Field default: the manifest's `run_file_arg`
# and `spawn_flag_arg` name them, and the approval card reads this one argument (M3), so the run
# file gets no second, aliased name (W4-4).
@mcp.tool()
def trace_sinks(target: str = Field(
                    min_length=1, max_length=4096,
                    description="With spawn=true, the absolute path of the executable to start "
                                "(inside the project's target roots; native code only). With "
                                "spawn=false, the PID of a running process whose executable "
                                "is the target."),
                categories: Annotated[str, Field(
                    max_length=400, pattern=_out.names_pattern(TRACE_CATEGORY_NAMES),
                    description="Comma-separated sink classes to hook, as a static lead names "
                                "them: " + ", ".join(sorted(SINK_PRESETS)) + "; or an older "
                                "group name (command_exec, library_load, file_ops, registry, "
                                "memory_copy, network, crypto).")
                ] = "command_exec,library_load,file_ops",
                duration: Duration = 20,
                spawn: bool = Field(
                    True, description="true: start the target suspended and hook from its "
                                      "first instruction; false: attach to the running process "
                                      "whose PID is `target`."),
                args: Annotated[str, Field(
                    max_length=2000,
                    description=SPAWN_ARGS_DESCRIPTION)] = "",
                backtrace: Annotated[bool, Field(
                    description="Also record the calling stack of each event (slower).")] = False,
                max_events: MaxEvents = 3000) -> str:
    """Confirm or refute a sink hypothesis: record the arguments that reach the sinks you name
    (command lines, DLL names, file paths, registry keys, copy sizes) while the target runs.
    Use it when static analysis already gave a hypothesis about a sink and the runtime arguments
    decide it; not for general API tracing or behaviour profiling. The target RUNS.
    Returns: the verified image (path, sha256), hooks installed and events captured, then per
    API its distinct argument strings and callers; the hooked APIs no loaded module exported
    (not traced, not ruled out); and when max_events or a per-API cap stopped the recording.
    Next: decompile the caller of an event whose argument the attacker controls, and record the
    flow; trace_custom_apis for one API no preset covers."""
    if isinstance(spawn, FieldInfo):          # a direct Python call that left the default
        spawn = True
    frida, err = _frida()
    if err:
        raise ToolError(err)

    names = [n.strip() for n in categories.split(",") if n.strip()]
    direct = [n for n in names if n in _catalogue.CAT.CLASSES and n not in SINK_PRESETS]
    resolved, unknown = _catalogue.CAT.resolve_classes(names)
    if unknown or direct:
        raise ToolError(f"not a trace preset: {', '.join(unknown + direct)}. Presets: "
                        f"{', '.join(sorted(SINK_PRESETS))}; older group names: "
                        f"{', '.join(sorted(_presets_of_aliases()))}. list_sink_presets shows "
                        "what each one hooks; trace_custom_apis hooks one named API.")
    cats = [c for c in resolved if c in SINK_PRESETS]
    skipped = [c for c in resolved if c not in SINK_PRESETS]
    if not cats:
        raise ToolError("No trace preset in categories: name at least one, e.g. "
                        "categories='exec,load'. list_sink_presets shows them all.")
    groups: dict[str, str] = {}
    for c in cats:
        for api in SINK_PRESETS[c]:
            groups.setdefault(api, c)
    apis = sorted(groups)
    max_events = max(1, min(int(max_events), 20000))
    notes = ([f"Not hooked (no trace preset): {', '.join(skipped)}, which the group names "
              "given also stand for."] if skipped else [])

    cfg = {"hooks": _build_hooks(apis, groups), "arg_count": 6,
           "backtrace": bool(backtrace), "max_events": max_events,
           "per_api": _per_api_cap(max_events)}
    script_src = AGENT_JS.replace("%CONFIG%", json.dumps(cfg))

    duration = max(0, min(int(duration), 90))
    try:
        result, ident, refused = _instrument(frida, target, spawn, args, script_src, duration)
    except Exception as e:  # noqa: BLE001
        raise ToolError(f"frida: {e}\n"
                        "If the target is elevated, run this server as administrator. If the "
                        "process exits immediately, try spawn=false and attach to a running "
                        "process.") from None
    if refused:
        raise ToolError(refused)

    return _format(result, f"Trace sink: {_subject(ident)} ({', '.join(cats)})", ident, notes,
                   hint="trace fewer categories or a shorter duration")


@mcp.tool()
def trace_custom_apis(target: str, apis: str, duration: Duration = 20, spawn: bool = True,
                      args: Annotated[str, Field(max_length=2000,
                                                 description=SPAWN_ARGS_DESCRIPTION)] = "",
                      arg_count: int = 4, backtrace: bool = True) -> str:
    """Record the arguments of the API the decompiler pointed you at for a hypothesis (a
    comma-separated list of exported functions, the target's own exports included), to confirm
    or refute that hypothesis at runtime. Not for general API tracing.

    Arguments are dumped as pointers unless the API is in the known string-argument table; enable
    backtrace to see which of the target's own functions performed the call."""
    frida, err = _frida()
    if err:
        raise ToolError(err)
    api_list = [a.strip() for a in apis.split(",") if a.strip()]
    if not api_list:
        raise ToolError("No API specified: pass a comma-separated list, e.g. "
                        "apis='CreateFileW,ReadFile'.")
    duration = max(0, min(int(duration), 90))
    cfg = {"hooks": _build_hooks(api_list), "arg_count": max(1, min(int(arg_count), 8)),
           "backtrace": bool(backtrace), "max_events": 3000, "per_api": 3000}
    script_src = AGENT_JS.replace("%CONFIG%", json.dumps(cfg))
    try:
        result, ident, refused = _instrument(frida, target, spawn, args, script_src, duration)
    except Exception as e:  # noqa: BLE001
        raise ToolError(f"frida: {e}") from None
    if refused:
        raise ToolError(refused)
    shown = ", ".join(_one_line(a, TITLE_API_CAP) for a in api_list[:TITLE_APIS_SHOWN])
    more = (f" (+{len(api_list) - TITLE_APIS_SHOWN} more)"
            if len(api_list) > TITLE_APIS_SHOWN else "")
    return _format(result, f"Trace custom: {shown}{more} in {_subject(ident)}", ident)


@mcp.tool()
def list_sink_presets() -> str:
    """Show the categories trace_sinks accepts and which APIs each one hooks: the classes of
    ReTrace's sink catalogue (the class names static leads carry), with their CWE, and the older
    group names that stand for several classes."""
    cat = _catalogue.CAT
    lines = ["Categories available for trace_sinks (sink catalogue classes whose call arguments "
             "decide a lead):\n"]
    note = _catalogue.degraded_note()
    if note:
        lines.insert(0, note)
    for klass, apis in sorted(SINK_PRESETS.items()):
        info = cat.CLASSES[klass]
        what = info.cwe if info.role != "source" else "input source"
        lines.append(f"## {klass} — {what}\n  {', '.join(apis)}")
    lines.append("\nOlder group names: " + "; ".join(
        f"{a} = {', '.join(c)}" for a, c in sorted(_presets_of_aliases().items())))
    lines.append("The catalogue's other classes are not presets: their calls are too frequent to "
                 "trace, or their arguments do not decide anything. trace_custom_apis hooks one "
                 "named API.")
    lines.append(_catalogue.summary())
    return _cap("\n".join(lines))


def _presets_of_aliases() -> dict[str, list[str]]:
    """The older group names with the preset classes each one hooks (those with none left out)."""
    out: dict[str, list[str]] = {}
    for alias, classes in _catalogue.CAT.ALIASES.items():
        hooked = [c for c in classes if c in SINK_PRESETS]
        if hooked:
            out[alias] = hooked
    return out


if __name__ == "__main__":
    install_signal_handlers()
    mcp.run()
