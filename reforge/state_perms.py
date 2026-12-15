"""Owner-only permissions for ReTrace's state, and the code-directory permission check.

The state directory holds a client's engagement: the project database (names, findings,
evidence excerpts), its WAL and pre-migration backups, the audit trail, the job, project and
session records. Created with the process umask (022 on most systems) all of it was readable by
every account on the machine. Everything ReTrace creates there is now owner-only: folders 0700,
files 0600, whatever the umask.

Existing installs: `tighten_state` runs once at start and narrows what an older version left
group- or world-accessible, for ReTrace's own entries of STATE_ROOT only (`OWNED_NAMES`), files
owned by this account, links never followed. A folder that is the source checkout itself is not
narrowed (it is the analyst's code, not ReTrace's state).

POSIX mode bits only. On Windows every function here does nothing: a per-user folder under
%LOCALAPPDATA% is already private by its ACL, and mode bits are not how Windows decides.

Imports nothing from ReTrace: `config` uses it while it is being imported.
"""
from __future__ import annotations

import logging
import os
import stat
from pathlib import Path
from typing import Dict, Iterable, List, Optional

log = logging.getLogger("reforge.state")

DIR_MODE = 0o700
FILE_MODE = 0o600

#: ReTrace's own entries directly under STATE_ROOT, tightened at start. The workspace is not in
#: the list: its folder is created 0700, but the samples an analyst put in it are left as they
#: are. `reforge.db*` (the database, -wal, -shm and the `.backup-*` copies) is matched by prefix.
OWNED_NAMES = ("projects", "sessions", "jobs", "audit", "usage", "cache", "settings.json",
               "servers_state.json")
OWNED_PREFIXES = ("reforge.db",)

#: Entries walked at most, per start: a state folder with an unbounded number of job records
#: must not hold start-up. What is past the bound is tightened at the next start.
MAX_ENTRIES = 50_000


def _posix() -> bool:
    return os.name == "posix" and hasattr(os, "getuid")


def chmod_quiet(path, mode: int) -> bool:
    """`chmod`, never raising, never following a link. True when the mode was changed."""
    if not _posix():
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or stat.S_IMODE(st.st_mode) == mode:
        return False
    try:
        os.chmod(path, mode)
        return True
    except OSError:
        return False


def private_dir(path, *, tighten: bool = True) -> Path:
    """Create `path` (and missing parents) with mode 0700 and return it.

    Folders this call creates are 0700 whatever the umask. With `tighten` (ReTrace's own
    folders) an existing folder is narrowed to 0700 too; without it (a folder the operator may
    have chosen, such as the workspace) an existing one is left as it is."""
    path = Path(path)
    missing: List[Path] = []
    for candidate in (path, *path.parents):
        if candidate.exists():
            break
        missing.append(candidate)
    path.mkdir(parents=True, exist_ok=True, mode=DIR_MODE)
    for created in missing:
        chmod_quiet(created, DIR_MODE)
    if tighten and not missing:
        chmod_quiet(path, DIR_MODE)
    return path


def ensure_private_file(path) -> None:
    """Create `path` empty with mode 0600 when it does not exist yet (so a library that then
    opens it, sqlite3, keeps the mode), or narrow an existing one to 0600. Never raises."""
    if not _posix():
        return
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), FILE_MODE)
    except FileExistsError:
        chmod_quiet(path, FILE_MODE)
        return
    except OSError:
        return
    try:
        os.fchmod(fd, FILE_MODE)
    except OSError:
        pass
    finally:
        os.close(fd)


def write_private_text(path, text: str) -> None:
    """Write `text` to `path` (UTF-8), the file created or left with mode 0600. Raises OSError
    like `Path.write_text`. Used for the temporary file of an atomic write, then renamed."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(path), flags, FILE_MODE)
    try:
        if _posix():
            os.fchmod(fd, FILE_MODE)
    except OSError:
        pass
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def open_private_append(path):
    """`open(path, "a", encoding="utf-8")`, the file created with (or narrowed to) mode 0600."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(path), flags, FILE_MODE)
    if _posix():
        try:
            if stat.S_IMODE(os.fstat(fd).st_mode) & 0o077:
                os.fchmod(fd, FILE_MODE)
        except OSError:
            pass
    return os.fdopen(fd, "a", encoding="utf-8")


def _owned_entries(state_root: Path) -> Iterable[Path]:
    try:
        names = os.listdir(state_root)
    except OSError:
        return []
    return [state_root / n for n in sorted(names)
            if n in OWNED_NAMES or any(n.startswith(p) for p in OWNED_PREFIXES)]


def tighten_state(state_root, *, code_root=None) -> Dict[str, int]:
    """Narrow ReTrace's own entries of `state_root` to owner-only: folders 0700, files 0600
    (a file's owner execute bit is kept). Only entries owned by this account; links are neither
    followed nor changed. `state_root` itself is narrowed to 0700 unless it is `code_root` (the
    source checkout doubles as the state folder there). Logs once, at WARNING, when anything was
    changed. Returns {"dirs": n, "files": n}."""
    changed = {"dirs": 0, "files": 0}
    if not _posix():
        return changed
    root = Path(state_root)
    me = os.getuid()
    try:
        same_as_code = code_root is not None and os.path.samefile(root, code_root)
    except OSError:
        same_as_code = False
    if not same_as_code:
        try:
            if os.lstat(root).st_uid == me and chmod_quiet(root, DIR_MODE):
                changed["dirs"] += 1
        except OSError:
            pass
    seen = 0

    def _one(path: Path) -> Optional[os.stat_result]:
        try:
            st = os.lstat(path)
        except OSError:
            return None
        if st.st_uid != me or stat.S_ISLNK(st.st_mode):
            return None
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISDIR(st.st_mode):
            if mode != DIR_MODE and chmod_quiet(path, DIR_MODE):
                changed["dirs"] += 1
        elif stat.S_ISREG(st.st_mode) and mode & 0o077:
            if chmod_quiet(path, mode & 0o700 | FILE_MODE):
                changed["files"] += 1
        return st

    for entry in _owned_entries(root):
        st = _one(entry)
        seen += 1
        if st is None or not stat.S_ISDIR(st.st_mode):
            continue
        for current, dirs, files in os.walk(entry, followlinks=False):
            for name in dirs + files:
                seen += 1
                if seen > MAX_ENTRIES:
                    break
                _one(Path(current) / name)
            if seen > MAX_ENTRIES:
                break
    if changed["dirs"] or changed["files"]:
        log.warning("State directory %s: narrowed %d folder(s) to 0700 and %d file(s) to 0600 "
                    "that an earlier version left readable by other accounts.",
                    root, changed["dirs"], changed["files"])
    return changed


def code_dir_problems(code_dirs: Iterable) -> List[str]:
    """Why another account could change ReTrace's code: one line per code folder (`reforge/`,
    `servers/`) that is, or sits under, a folder another account may write. [] when none.

    The rule is the MCP interpreter check's (`mcp_host._shared_folder`): world-writable, or
    group-writable by a group that is neither privileged nor a private group of the folder's
    owner, with the sticky-bit allowance above the first two levels. Whoever can write there can
    replace the code ReTrace runs with the analyst's rights. POSIX mode bits only."""
    if not _posix():
        return []
    from .mcp_host import _shared_folder

    problems = []
    for directory in code_dirs:
        directory = Path(directory)
        if not directory.is_dir():
            continue
        # `_shared_folder` starts at the folder holding the path it is given.
        where = _shared_folder(str(directory / "__init__.py"), owner_uid=_owner(directory))
        if where:
            problems.append(f"{directory} can be changed by another account: {where} is "
                            f"writable by others. Fix: `chmod -R go-w {directory}` (and the "
                            f"folder named, if it is a parent).")
    return problems


def _owner(path: Path) -> int:
    try:
        return os.stat(path).st_uid
    except OSError:
        return -1
