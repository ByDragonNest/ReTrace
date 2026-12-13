"""Resolution of the external executables the MCP servers use.

Why this exists
---------------
`shutil.which()` only searches the PATH, and the PATH an MCP server sees is the one inherited
from the client at spawn time — not the one in your terminal. Adding a folder to the Windows PATH
has no effect on processes that are already running, so until the client is fully restarted the
server keeps failing to find the tool even though it works perfectly from a shell.

This module adds a deterministic way out: one environment variable per tool, settable in the
`env` block of the MCP config. With that, the PATH becomes irrelevant.

Search order, for the tool `syft`:
  1. the SYFT_PATH environment variable  (full path to the exe, or the folder containing it)
  2. the VA_TOOLS_DIR environment variable  (one folder shared by every tool)
  3. the PATH, one entry at a time
  4. a few usual locations on Windows

Which candidates are refused (hardening batch 8)
------------------------------------------------
A server runs the tool it resolves (gdb runs the target, tshark parses a capture), so a tool
someone else could have put there is a way to run their code with the analyst's rights:
  * any candidate inside a root that can hold uploaded or produced files (`tool_roots`): the
    host's roots (RETRACE_ALLOWED_ROOTS) when the host started the server, else the operator's
    REFORGE_TARGET_ROOTS, plus the roots a caller passes (the fuzz server's target roots). A
    file there called `gdb` is the assessed software's, not a debugger. A root that is a file
    system root, the home folder or above it, or a system or install folder (or inside one:
    /Applications, /Library, Program Files) is not such a root and refuses nothing: the analyst
    who lists /Applications/Wireshark.app as a root still gets the installed tshark. This
    applies to `<TOOL>_PATH` too;
  * a relative path, and a PATH entry that is empty or relative (`.`, `bin`, `::`): it means a
    different folder depending on the server's working directory (Windows' own search of the
    current folder is never used either; on Windows only the PATHEXT extensions a process can
    be started from are tried, never a bare extensionless file);
  * from VA_TOOLS_DIR, the PATH and the usual Windows locations: a tool another account could
    have put or changed there (`_others_write`, the same rule as the host's interpreter check):
    the tool file, or its own folder, writable by everyone or by a group that is neither
    privileged nor a private group of the owner (no sticky allowance for the tool's own folder),
    or a folder above it so writable without the sticky bit. Every link on the way is judged
    (each link's own folder, then the file it finally leads to: Homebrew's
    `/opt/homebrew/bin/gdb` leads into the Cellar), and the RESOLVED file is what is returned
    and started, so the link cannot be swapped between the check and the start. (A tool that
    picks its mode by the name it was started under, such as `afl-clang-fast` -> `afl-cc`, is
    only looked for, never started, by the bundled servers.)
An explicit `<TOOL>_PATH` is the operator's own choice of file and is only refused inside the
roots, as a relative path, or when it names nothing; then the search stops there (no silent
fallback to another `gdb`). A refused VA_TOOLS_DIR or PATH candidate is skipped and the search
goes on. Each refusal is written once to stderr and named in `missing_message`.

Windows' own tools are never searched for (hardening batch 9): `system32(name)` takes
`icacls`, `sc` and the like from the host's absolute `%SystemRoot%\\System32`, and
`powershell()` Windows PowerShell from its fixed folder there; a relative SystemRoot is
refused, a missing tool is said with its expected path.

Residuals: POSIX mode bits only. The owner of a tool or folder is not checked (a folder owned
by another ordinary account passes when its mode bits keep others out), and ACLs are not read
(macOS and Linux ACL entries, every Windows ACL: on Windows only the roots and the relative-path
rules apply).
"""
from __future__ import annotations

import ntpath
import os
import re
import stat
import sys
from typing import List, Optional, Sequence, Tuple

IS_WIN = sys.platform.startswith("win")

#: The host's roots for a bundled server (mcp_host.HOST_ROOTS_ENV); when present they are the
#: only ones read (as the fuzz server does), else the operator's target roots.
HOST_ROOTS_ENV = "RETRACE_ALLOWED_ROOTS"
TARGET_ROOTS_ENV = "REFORGE_TARGET_ROOTS"
ROOT_ENVS = (HOST_ROOTS_ENV, TARGET_ROOTS_ENV)

# Where people usually drop standalone binaries on Windows.
_COMMON_WIN_DIRS = [
    r"C:\tools",
    r"C:\ProgramData\chocolatey\bin",
    os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WinGet\Links"),
    os.path.expandvars(r"%USERPROFILE%\scoop\shims"),
    os.path.expandvars(r"%USERPROFILE%\tools"),
    os.path.expandvars(r"%USERPROFILE%\bin"),
]

#: Extensions CreateProcess can start (directly or through cmd.exe); PATHEXT may list more
#: (.JS, .VBS, ...) that only a shell association runs.
_STARTABLE_EXTS = (".COM", ".EXE", ".BAT", ".CMD")

#: Refusals already written to stderr (one line per tool and reason, not one per call).
_REPORTED: set = set()


# --------------------------------------------------------------------------- shared root rules
def _real(path: str) -> str:
    return os.path.realpath(os.path.expanduser(path))


def _within(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:              # different drives on Windows
        return False


def sealed_dirs() -> List[str]:
    """System folders: never a root, nor anything above or inside one."""
    return ["/bin", "/sbin", "/usr", "/etc", "/System", "/opt/homebrew",
            os.environ.get("SystemRoot", r"C:\Windows")]


def install_dirs() -> List[str]:
    """The home folder and install folders: never a root nor above one (a product folder
    inside an install folder may be a fuzz root: that is where an installed target lives)."""
    return [os.path.expanduser("~"), "/Applications", "/Library",
            os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]


def _absolute(dirs: Sequence[str]) -> List[str]:
    # Only names that are absolute on this platform: realpath would anchor `C:\Windows` to the
    # cwd on POSIX, and a root above the cwd would then be refused for no reason.
    return [_real(d) for d in dirs if d and os.path.isabs(d)]


def too_broad(root: str) -> bool:
    """A root that would let triage run a system program or anything in the user's home
    (shared with the fuzz server's `_too_broad`): a file-system root, the home folder or
    anything above it, a system folder or anything above or inside one, an install folder
    (Program Files, /Applications, /Library) itself or above it. `root` is resolved."""
    if os.path.dirname(root) == root:
        return True
    for d in _absolute(sealed_dirs()):
        if _within(root, d) or _within(d, root):
            return True
    return any(_within(d, root) for d in _absolute(install_dirs()))


def holds_no_uploads(root: str) -> bool:
    """A root that cannot hold uploaded or produced files, so it refuses no tool: `too_broad`,
    or inside an install folder (other than the home folder) where installed tools live."""
    if too_broad(root):
        return True
    home = _real("~")
    return any(_within(root, d) for d in _absolute(install_dirs()) if d != home)


def tool_roots(extra: Sequence[str] = ()) -> List[str]:
    """The resolved roots no tool may come from: HOST_ROOTS_ENV when the host started this
    server (present, even empty), else TARGET_ROOTS_ENV, plus `extra`; relative entries and
    roots that hold no uploads (`holds_no_uploads`) left out."""
    env = HOST_ROOTS_ENV if HOST_ROOTS_ENV in os.environ else TARGET_ROOTS_ENV
    out: List[str] = []
    for entry in [*os.environ.get(env, "").split(os.pathsep), *extra]:
        if not isinstance(entry, str):
            continue
        entry = os.path.expanduser(entry.strip())
        if entry and os.path.isabs(entry):
            real = os.path.realpath(entry)
            if real not in out and not holds_no_uploads(real):
                out.append(real)
    return out


# --------------------------------------------------------------------------- who may write
def _privileged_names() -> frozenset:
    """Groups whose members can already become root (kept in step with mcp_host's): `root`,
    `wheel`, `admin`, `sudo`, and `staff` except on macOS (Debian's `staff` owns /usr/local and
    is root-equivalent there; on macOS it is every account's primary group)."""
    names = {"root", "wheel", "admin", "sudo"}
    if sys.platform != "darwin":
        names.add("staff")
    return frozenset(names)


def _privileged_group(gid: int) -> bool:
    if gid == 0:
        return True
    try:
        import grp

        return grp.getgrgid(gid).gr_name in _privileged_names()
    except (ImportError, KeyError, OverflowError):
        return False


def _private_group(gid: int, owner_uid: int) -> bool:
    """Whether `gid` is the private group of the account `owner_uid` (kept in step with
    mcp_host's): named after the account, the account's primary group, no other member, and no
    other account (that the system lists) has it as its primary group."""
    try:
        import grp
        import pwd

        group = grp.getgrgid(gid)
        owner = pwd.getpwuid(owner_uid)
    except (ImportError, KeyError, OverflowError):
        return False
    if group.gr_name != owner.pw_name or group.gr_gid != owner.pw_gid:
        return False
    if not set(group.gr_mem) <= {owner.pw_name}:
        return False
    try:
        return not any(p.pw_gid == gid and p.pw_uid != owner_uid for p in pwd.getpwall())
    except Exception:  # noqa: BLE001 - no account list: the checks above stand
        return True


def _others_write(st, owner_uid: int) -> str:
    """Who besides the owner may write an entry with this stat, or "" (see mcp_host)."""
    if st.st_mode & stat.S_IWOTH:
        return "everyone"
    if st.st_mode & stat.S_IWGRP and not (_privileged_group(st.st_gid)
                                          or _private_group(st.st_gid, st.st_uid)
                                          or _private_group(st.st_gid, owner_uid)):
        try:
            import grp

            name = grp.getgrgid(st.st_gid).gr_name
        except (ImportError, KeyError, OverflowError):
            name = str(st.st_gid)
        return f"group {name}"
    return ""


def _shared_place(path: str, owner_uid: int) -> str:
    """Why the tool file `path` could have been put or changed there by another account, or ""
    (POSIX). The file itself and its own folder: no one else may write (no sticky allowance:
    anyone may create the name first). Folders above: no one else without the sticky bit."""
    if IS_WIN:
        return ""
    try:
        who = _others_write(os.stat(path), owner_uid)
    except OSError:
        return f"{path} cannot be read"
    if who:
        return f"{path} can be written by {who}"
    cur = os.path.dirname(path)
    depth = 0
    while True:
        try:
            st = os.stat(cur)
        except OSError:
            return f"{cur} cannot be read"
        who = _others_write(st, owner_uid)
        if who and (depth == 0 or not st.st_mode & stat.S_ISVTX):
            return f"it sits in {cur}, which {who} can write to"
        parent = os.path.dirname(cur)
        if parent == cur:
            return ""
        cur, depth = parent, depth + 1


# --------------------------------------------------------------------------- the lookup
def _exe_names(name: str) -> List[str]:
    """The file names `name` may have: itself on POSIX; on Windows `name` plus each startable
    PATHEXT extension (a name that already has one is tried as is), never the bare name."""
    if not IS_WIN:
        return [name]
    exts = [e.strip().upper() for e in os.environ.get("PATHEXT", "").split(";")]
    exts = [e for e in exts if e in _STARTABLE_EXTS] or list(_STARTABLE_EXTS)
    if name.upper().endswith(tuple(exts)):
        return [name]
    return [name + e.lower() for e in exts]


def _var(name: str) -> str:
    return f"{name.upper().replace('-', '_')}_PATH"


def _executable(path: str) -> bool:
    return os.path.isfile(path) and (IS_WIN or os.access(path, os.X_OK))


def _candidates(folder: str, name: str) -> List[str]:
    return [os.path.join(folder, exe) for exe in _exe_names(name)
            if _executable(os.path.join(folder, exe))]


def _check(candidate: str, name: str) -> Optional[str]:
    """The executable a value names: the file itself, or `name` in the folder it names; None
    when it names neither (no judging here: `resolve_detail` judges)."""
    if not candidate:
        return None
    candidate = os.path.expandvars(os.path.expanduser(candidate))
    if _executable(candidate):
        return candidate
    if os.path.isdir(candidate):
        found = _candidates(candidate, name)
        return found[0] if found else None
    return None


def _link_chain(path: str) -> List[str]:
    """`path`, every link it goes through (resolved one step at a time, at most 40), and the
    file it finally leads to."""
    hops = [os.path.abspath(path)]
    cur = hops[0]
    for _ in range(40):
        if not os.path.islink(cur):
            break
        try:
            target = os.readlink(cur)
        except OSError:
            break
        cur = os.path.normpath(os.path.join(os.path.dirname(cur), target))
        hops.append(cur)
    real = os.path.realpath(path)
    if real not in hops:
        hops.append(real)
    return hops


def _judge(path: str, explicit: bool, extra: Sequence[str] = ()) -> Tuple[str, str]:
    """(the resolved file to start, "") or ("", why it is refused): see the module docstring.
    `extra`: more roots, beside the environment's, a tool must not be inside."""
    try:
        chain = _link_chain(path)
        real = os.path.realpath(path)
    except (OSError, ValueError):
        return "", f"{path} cannot be resolved"
    roots = tool_roots(extra)
    for hop in chain:
        for root in roots:
            if _inside(hop, root):
                return "", (f"{hop} is inside {root}, one of the folders that hold the assessed "
                            "targets and their outputs: a file there is not a trusted tool")
    if not explicit:
        try:
            owner = os.stat(real).st_uid
        except OSError:
            return "", f"{real} cannot be read"
        for hop in chain:
            why = _shared_place(hop, owner)
            if why:
                return "", why
    return real, ""


def _fold(path: str) -> str:
    path = os.path.normcase(path)
    return path.casefold() if (IS_WIN or sys.platform == "darwin") else path


def _inside(path: str, root: str) -> bool:
    """`path` is `root` or under it, by case-folded spelling (macOS and Windows file systems
    ignore case) or by file identity of an existing ancestor."""
    try:
        if os.path.commonpath([_fold(path), _fold(root)]) == _fold(root):
            return True
    except ValueError:                       # different drives on Windows
        return False
    try:
        rst = os.stat(root)
    except OSError:
        return False
    cur = path
    while True:
        try:
            st = os.stat(cur)
            if (st.st_dev, st.st_ino) == (rst.st_dev, rst.st_ino):
                return True
        except OSError:
            pass
        parent = os.path.dirname(cur)
        if parent == cur:
            return False
        cur = parent


def resolve_detail(name: str, extra_roots: Sequence[str] = ()
                   ) -> Tuple[Optional[str], List[str]]:
    """(the resolved path of the executable `name` or None, the refusals met on the way).
    `extra_roots`: folders, beside the environment's roots, no tool may come from (the fuzz
    server passes its target roots, which include reforge's workspace when it runs
    standalone)."""
    refused: List[str] = []

    # 1. per-tool override: the operator's own file, refused only inside the roots, relative,
    # or naming nothing; a refusal stops the search.
    var = _var(name)
    raw = os.environ.get(var, "")
    if raw:
        value = os.path.expandvars(os.path.expanduser(raw))
        if not os.path.isabs(value):
            return None, [f"{var}={raw!r} is a relative path (it would depend on the server's "
                          f"working directory): give the absolute path of `{name}`"]
        hit = _check(value, name)
        if not hit:
            return None, [f"{var}={raw!r} names no `{name}` executable (no such file, or a "
                          "folder without it): fix the path or remove the variable"]
        real, why = _judge(hit, explicit=True, extra=extra_roots)
        return (real, []) if real else (None, [f"{var}: {why}"])

    # 2. one folder shared by every tool
    shared = os.environ.get("VA_TOOLS_DIR", "")
    if shared:
        value = os.path.expandvars(os.path.expanduser(shared))
        if not os.path.isabs(value):
            refused.append(f"VA_TOOLS_DIR={shared!r} is a relative path: give an absolute folder")
        else:
            hit = _check(value, name)
            if hit:
                real, why = _judge(hit, explicit=False, extra=extra_roots)
                if real:
                    return real, refused
                refused.append(f"VA_TOOLS_DIR: {why}")

    # 3. PATH, entry by entry: shutil.which would accept an empty or relative entry (the
    # current folder) and, on Windows, searches the current folder first.
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        stripped = entry.strip().strip('"') if IS_WIN else entry
        if not stripped or not os.path.isabs(stripped):
            if _candidates(stripped or os.curdir, name):
                refused.append(f"a `{name}` found through the PATH entry {entry!r}, which is "
                               "empty or relative (the server's working directory), was not "
                               "used")
            continue
        for hit in _candidates(stripped, name):
            real, why = _judge(hit, explicit=False, extra=extra_roots)
            if real:
                return real, refused
            refused.append(f"PATH: {why}")

    # 4. usual locations
    if IS_WIN:
        for d in _COMMON_WIN_DIRS:
            if not os.path.isabs(d):
                continue                     # an unset %VAR% left the name relative
            hit = _check(d, name)
            if hit:
                real, why = _judge(hit, explicit=False, extra=extra_roots)
                if real:
                    return real, refused
                refused.append(why)
    return None, refused


def _report(name: str, refused: List[str]) -> None:
    for why in refused:
        key = (name, why)
        if key in _REPORTED:
            continue
        _REPORTED.add(key)
        try:
            print(f"[toolpath] `{name}` candidate refused: {why}", file=sys.stderr)
        except (OSError, ValueError):
            pass


def resolve(name: str, extra_roots: Sequence[str] = ()) -> Optional[str]:
    """The resolved path of the executable `name`, or None if not found or every candidate was
    refused (each refusal is written once to stderr; `missing_message` names them)."""
    hit, refused = resolve_detail(name, extra_roots)
    if refused:
        _report(name, refused)
    return hit


def refusals(name: str, extra_roots: Sequence[str] = ()) -> List[str]:
    """The candidates of `name` that were refused, and why ([] when none)."""
    return resolve_detail(name, extra_roots)[1]


#: A Windows path that starts at a drive's root: `C:\\` or `C:/`. Anything else (`\\Windows`,
#: `C:Windows`, `\\\\host\\share`, and mixed spellings such as `/\\host\\share` or `\\/host/share`,
#: which Windows reads as UNC paths too) is not this machine's Windows folder.
_DRIVE_ROOT = re.compile(r"[A-Za-z]:[\\/]")


def system_root_problem(value: str, pathmod=None) -> str:
    """Why `value` cannot be used as SystemRoot, or "". `pathmod` is the path module of the
    platform judged (default `os.path`, which is `ntpath` on Windows; pass `ntpath` to test the
    Windows rule anywhere). With `ntpath` the value must start at a drive's root
    (`_DRIVE_ROOT`), which refuses relative, drive-relative and every network or
    object-manager spelling; elsewhere (tests) it must be absolute."""
    pathmod = pathmod or os.path
    if not value:
        return "SystemRoot is not set in the server's environment"
    if pathmod is ntpath:
        if value.replace("/", "\\").startswith("\\\\"):
            return f"SystemRoot={value!r} is a network path, not this machine's Windows folder"
        if not _DRIVE_ROOT.match(value):
            return (f"SystemRoot={value!r} is not an absolute path from a drive letter "
                    "(C:\\Windows): a relative one would depend on the server's working "
                    "directory")
        return ""
    if not pathmod.isabs(value):
        return (f"SystemRoot={value!r} is a relative path (it would depend on the server's "
                "working directory)")
    return ""


def _system_root() -> Tuple[str, str]:
    """(the host's %SystemRoot%, "") or ("", why it cannot be used). ReTrace's host passes its
    own SystemRoot to a bundled server, never the catalogue's (`system_root_problem`)."""
    raw = os.environ.get("SystemRoot", "")
    why = system_root_problem(raw)
    return ("", why) if why else (raw, "")


def system32(name: str) -> Tuple[Optional[str], str]:
    """(the absolute path of the Windows system tool `name` in the host's
    `%SystemRoot%\\System32`, "") or (None, why not, with what to do). `name` is a bare file
    name (`icacls`, `sc`; `.exe` is added when it has no extension).

    Why: started by bare name, CreateProcess looks in the application's folder and the CURRENT
    folder before System32, so an `icacls.exe` sitting in the server's working directory (an
    analysed program, say) would run instead. The PATH and `<TOOL>_PATH` are never read: these
    tools live in one place. Windows only; elsewhere the answer is (None, why)."""
    if not name or os.path.basename(name) != name or "/" in name or "\\" in name:
        return None, f"{name!r} is not a bare tool name"
    if not IS_WIN:
        return None, f"`{name}` is a Windows system tool (current platform: {sys.platform})"
    root, why = _system_root()
    if not root:
        return None, (f"`{name}` not started: {why}. Start the server from ReTrace (its host "
                      "passes the machine's own SystemRoot) or set SystemRoot to the absolute "
                      "Windows folder, for example C:\\Windows.")
    exe = name if os.path.splitext(name)[1] else name + ".exe"
    path = os.path.join(root, "System32", exe)
    if not os.path.isfile(path):
        return None, (f"`{name}` not found at {path}. It ships with Windows: check that "
                      "SystemRoot names the Windows folder of this machine.")
    return path, ""


def powershell(extra_roots: Sequence[str] = ()) -> Optional[str]:
    """The PowerShell to start, or None. On Windows: Windows PowerShell at its fixed place,
    `%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe` (SystemRoot is the host's:
    ReTrace's host passes its own to a bundled server, never the catalogue's; a relative one is
    not used), else PowerShell 7 (`pwsh`) through `resolve`. Elsewhere `pwsh` (or `powershell`)
    through `resolve`. Never `shutil.which`, which on Windows searches the current folder and
    relative PATH entries."""
    if IS_WIN:
        system_root, _why = _system_root()
        if system_root:
            exe = os.path.join(system_root, "System32", "WindowsPowerShell", "v1.0",
                               "powershell.exe")
            if os.path.isfile(exe):
                return exe
        return resolve("pwsh", extra_roots)
    return resolve("pwsh", extra_roots) or resolve("powershell", extra_roots)


def missing_message(name: str, install_hint: str = "", extra_roots: Sequence[str] = ()) -> str:
    """Message when a tool cannot be found, with the way out that does not depend on the PATH,
    and the candidates that were found but refused (`extra_roots` as for `resolve`)."""
    var = _var(name)
    lines = [f"`{name}` not found."]
    refused = refusals(name, extra_roots)
    if refused:
        lines += ["", "Candidates found but refused (a tool there could be someone else's "
                      "program):"]
        lines += [f"  - {why}" for why in refused[:5]]
        if len(refused) > 5:
            lines.append(f"  - (and {len(refused) - 5} more)")
        lines += ["Install the tool in a folder only administrators or you can write (for "
                  "example /usr/bin, /opt/homebrew/bin, C:\\Program Files), outside the project "
                  f"folders, and point {var} at it."]
    if install_hint:
        lines += ["", install_hint]
    lines += [
        "",
        "If `" + name + "` works from the terminal but not here, the problem is the PATH: an MCP",
        "server inherits the client's environment at spawn time, and changes to the Windows PATH",
        "do not reach processes that are already running. Two ways out:",
        "",
        f"  a) give the path in the MCP config, without touching the PATH:",
        f'       "env": {{ "{var}": "C:/tools/{name}.exe" }}',
        "     or one folder for every tool:",
        '       "env": { "VA_TOOLS_DIR": "C:/tools" }',
        "",
        "  b) add the folder to the user PATH and **fully restart the client**",
        "     (closing and reopening the window is not enough: the process has to end).",
    ]
    return "\n".join(lines)
