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
  * any candidate inside the roots the host gives the server (RETRACE_ALLOWED_ROOTS) or the
    operator's REFORGE_TARGET_ROOTS: that is where uploaded targets and tool outputs live, and
    a file there called `gdb` is the assessed software's, not a debugger. This applies to
    `<TOOL>_PATH` too;
  * a relative path, and a PATH entry that is empty or relative (`.`, `bin`, `::`): it means a
    different folder depending on the server's working directory (Windows' own search of the
    current folder is never used either);
  * from VA_TOOLS_DIR, the PATH and the usual Windows locations: a tool whose own folder is
    world-writable (sticky or not: anyone can put a `gdb` there first), a tool file that is
    world-writable, or a folder above that is world-writable without the sticky bit. Both the
    name found and the file its links lead to are judged (Homebrew's `/opt/homebrew/bin/gdb`
    leads into the Cellar). POSIX mode bits only: Windows ACLs are not read.
An explicit `<TOOL>_PATH` is the operator's own choice of file and is only refused inside the
roots or as a relative path; when it is refused the search stops there (no silent fallback to
another `gdb`). A refused VA_TOOLS_DIR or PATH candidate is skipped and the search goes on. Each
refusal is written once to stderr and named in `missing_message`.
"""
from __future__ import annotations

import os
import stat
import sys
from typing import List, Optional, Sequence, Tuple

IS_WIN = sys.platform.startswith("win")

#: The host's roots for a bundled server (mcp_host.HOST_ROOTS_ENV) and the operator's target
#: roots of a standalone fuzz server: a tool is never taken from inside either.
ROOT_ENVS = ("RETRACE_ALLOWED_ROOTS", "REFORGE_TARGET_ROOTS")

# Where people usually drop standalone binaries on Windows.
_COMMON_WIN_DIRS = [
    r"C:\tools",
    r"C:\ProgramData\chocolatey\bin",
    os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WinGet\Links"),
    os.path.expandvars(r"%USERPROFILE%\scoop\shims"),
    os.path.expandvars(r"%USERPROFILE%\tools"),
    os.path.expandvars(r"%USERPROFILE%\bin"),
]

#: Refusals already written to stderr (one line per tool and reason, not one per call).
_REPORTED: set = set()


def _exe_names(name: str) -> List[str]:
    if not IS_WIN:
        return [name]
    return [name + ".exe", name + ".cmd", name + ".bat", name]


def _var(name: str) -> str:
    return f"{name.upper().replace('-', '_')}_PATH"


def _roots(extra: Sequence[str] = ()) -> List[str]:
    """The resolved, absolute roots of ROOT_ENVS and `extra` (relative entries ignored)."""
    out: List[str] = []
    entries = [e for env in ROOT_ENVS for e in os.environ.get(env, "").split(os.pathsep)]
    for entry in [*entries, *extra]:
        if isinstance(entry, str):
            entry = os.path.expanduser(entry.strip())
            if entry and os.path.isabs(entry):
                real = os.path.realpath(entry)
                if real not in out:
                    out.append(real)
    return out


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


def _in_roots(paths: List[str], extra: Sequence[str] = ()) -> str:
    for root in _roots(extra):
        if any(_inside(p, root) for p in paths):
            return root
    return ""


def _world_writable_place(path: str) -> str:
    """Why `path` (a tool file) could have been put there by anyone, or "": the file itself or
    its own folder world-writable (no sticky allowance: anyone may create the name first), or a
    folder above it world-writable without the sticky bit. POSIX only."""
    if IS_WIN:
        return ""
    try:
        if os.stat(path).st_mode & stat.S_IWOTH:
            return f"{path} is world-writable"
    except OSError:
        return f"{path} cannot be read"
    cur = os.path.dirname(path)
    depth = 0
    while True:
        try:
            mode = os.stat(cur).st_mode
        except OSError:
            return f"{cur} cannot be read"
        if mode & stat.S_IWOTH and (depth == 0 or not mode & stat.S_ISVTX):
            return f"it sits in {cur}, which every account on the machine can write to"
        parent = os.path.dirname(cur)
        if parent == cur:
            return ""
        cur, depth = parent, depth + 1


def _judge(path: str, explicit: bool, extra: Sequence[str] = ()) -> str:
    """Why the tool file `path` is refused, or "" (see the module docstring). `extra`: more
    roots, beside ROOT_ENVS, a tool must not be inside."""
    try:
        real = os.path.realpath(path)
    except (OSError, ValueError):
        return f"{path} cannot be resolved"
    root = _in_roots([path, real], extra)
    if root:
        return (f"{path} is inside {root}, one of the folders that hold the assessed targets "
                "and their outputs: a file there is not a trusted tool")
    if explicit:
        return ""
    for candidate in dict.fromkeys((path, real)):
        why = _world_writable_place(candidate)
        if why:
            return why
    return ""


def _executable(path: str) -> bool:
    return os.path.isfile(path) and (IS_WIN or os.access(path, os.X_OK))


def _candidates(folder: str, name: str) -> List[str]:
    return [os.path.join(folder, exe) for exe in _exe_names(name)
            if _executable(os.path.join(folder, exe))]


def _check(candidate: str, name: str) -> Optional[str]:
    """Accepts either the executable's own path or the folder that contains it (no judging:
    `resolve_detail` judges). Kept for callers that only want the lookup."""
    if not candidate:
        return None
    candidate = os.path.expandvars(os.path.expanduser(candidate))
    if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
        return candidate
    if os.path.isdir(candidate):
        for exe in _exe_names(name):
            full = os.path.join(candidate, exe)
            if os.path.isfile(full):
                return full
    return None


def resolve_detail(name: str, extra_roots: Sequence[str] = ()
                   ) -> Tuple[Optional[str], List[str]]:
    """(full path of the executable `name` or None, the refusals met on the way). `extra_roots`:
    folders, beside ROOT_ENVS, no tool may come from (the fuzz server passes its target roots,
    which may include reforge's workspace when it runs standalone)."""
    refused: List[str] = []

    # 1. per-tool override: the operator's own file, refused only inside the roots or relative.
    var = _var(name)
    raw = os.environ.get(var, "")
    if raw:
        value = os.path.expandvars(os.path.expanduser(raw))
        if not os.path.isabs(value):
            return None, [f"{var}={raw!r} is a relative path (it would depend on the server's "
                          f"working directory): give the absolute path of `{name}`"]
        hit = _check(value, name)
        if hit:
            why = _judge(hit, explicit=True, extra=extra_roots)
            if why:
                return None, [f"{var}: {why}"]
            return hit, []

    # 2. one folder shared by every tool
    shared = os.environ.get("VA_TOOLS_DIR", "")
    if shared:
        value = os.path.expandvars(os.path.expanduser(shared))
        if not os.path.isabs(value):
            refused.append(f"VA_TOOLS_DIR={shared!r} is a relative path: give an absolute folder")
        else:
            hit = _check(value, name)
            if hit:
                why = _judge(hit, explicit=False, extra=extra_roots)
                if not why:
                    return hit, refused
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
            why = _judge(hit, explicit=False, extra=extra_roots)
            if not why:
                return hit, refused
            refused.append(f"PATH: {why}")

    # 4. usual locations
    if IS_WIN:
        for d in _COMMON_WIN_DIRS:
            if not os.path.isabs(d):
                continue                     # an unset %VAR% left the name relative
            hit = _check(d, name)
            if hit:
                why = _judge(hit, explicit=False, extra=extra_roots)
                if not why:
                    return hit, refused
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
    """Full path of the executable `name`, or None if not found or every candidate was refused
    (each refusal is written once to stderr; `missing_message` names them)."""
    hit, refused = resolve_detail(name, extra_roots)
    if refused:
        _report(name, refused)
    return hit


def refusals(name: str, extra_roots: Sequence[str] = ()) -> List[str]:
    """The candidates of `name` that were refused, and why ([] when none)."""
    return resolve_detail(name, extra_roots)[1]


def missing_message(name: str, install_hint: str = "") -> str:
    """Message when a tool cannot be found, with the way out that does not depend on the PATH,
    and the candidates that were found but refused."""
    var = _var(name)
    lines = [f"`{name}` not found."]
    refused = refusals(name)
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
