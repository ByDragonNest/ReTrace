"""Owner-only permissions for ReTrace's state, and the code-directory permission check.

The state directory holds a client's engagement: the project database (names, findings,
evidence excerpts), its WAL and pre-migration backups, the audit trail, the job, project and
session records. Created with the process umask (022 on most systems) all of it was readable by
every account on the machine. Everything ReTrace creates there is now owner-only: folders 0700,
files 0600, whatever the umask.

Existing installs: `tighten_state` runs once at start and narrows what an older version left
group- or world-accessible: only in a folder that is evidently ReTrace's (its marker or a
`reforge.db`, never the home folder), only ReTrace's own entries of it (`OWNED_NAMES`), only
entries owned by this account, through descriptors, links never followed. A folder that is the
source checkout itself is not narrowed (it is the analyst's code, not ReTrace's state).

POSIX mode bits only. On Windows every function here does nothing: a per-user folder under
%LOCALAPPDATA% is already private by its ACL, and mode bits are not how Windows decides.

Imports nothing from ReTrace at module level (`state_root`, stdlib-only, and `mcp_host` are
imported inside functions): `config` uses it while it is being imported.
"""
from __future__ import annotations

import logging
import os
import stat
from pathlib import Path
from typing import Dict, Iterable, List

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


def write_marker(state_root) -> None:
    """Mark `state_root` as a folder ReTrace created (`state_root.MARKER`, 0600). Never raises."""
    from .state_root import MARKER

    try:
        path = Path(state_root) / MARKER
        if not os.path.lexists(path):
            write_private_text(path, "This folder holds ReTrace's state. Do not delete it unless "
                                     "you mean to delete every ReTrace project.\n")
    except OSError:
        pass


def is_retrace_state(state_root) -> bool:
    """`state_root` is evidently ReTrace's: it carries the marker ReTrace writes in a folder it
    created, or a project database. Only such a folder is narrowed (`tighten_state`): a
    REFORGE_STATE_DIR pointed at a folder that also holds the analyst's own `projects/` or
    `cache/` must not have those changed. The home folder (or a folder above it) never is."""
    from .state_root import MARKER

    root = Path(state_root)
    try:
        home = Path.home().resolve()
        resolved = root.resolve()
        if resolved == home or resolved in home.parents:
            return False
    except (OSError, RuntimeError):
        return False
    return any(os.path.lexists(root / n) for n in (MARKER, "reforge.db"))


_OPEN_NOFOLLOW = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                  | getattr(os, "O_CLOEXEC", 0))


def _narrow_fd(fd: int, me: int, changed: Dict[str, int]) -> None:
    """Narrow the open file or folder `fd` (owned by `me`) through the descriptor: a link
    swapped in after it was opened changes nothing."""
    try:
        st = os.fstat(fd)
    except OSError:
        return
    if st.st_uid != me:
        return
    mode = stat.S_IMODE(st.st_mode)
    try:
        if stat.S_ISDIR(st.st_mode):
            if mode != DIR_MODE:
                os.fchmod(fd, DIR_MODE)
                changed["dirs"] += 1
        elif stat.S_ISREG(st.st_mode) and mode & 0o077:
            os.fchmod(fd, mode & 0o700 | FILE_MODE)
            changed["files"] += 1
    except OSError:
        pass


def _narrow_at(dir_fd: int, name: str, me: int, changed: Dict[str, int]) -> None:
    """Open `name` in `dir_fd` WITHOUT following a link (O_NOFOLLOW: a link fails to open) and
    narrow it through the descriptor."""
    try:
        fd = os.open(name, _OPEN_NOFOLLOW, dir_fd=dir_fd)
    except OSError:
        return                                  # a link, a socket, gone, or unreadable
    try:
        _narrow_fd(fd, me, changed)
    finally:
        os.close(fd)


def tighten_state(state_root, *, code_root=None, workspace_default: bool = False
                  ) -> Dict[str, int]:
    """Narrow ReTrace's own entries of `state_root` to owner-only: folders 0700, files 0600
    (a file's owner execute bit is kept). Returns {"dirs": n, "files": n}.

    * Only a folder that is evidently ReTrace's (`is_retrace_state`), and in it only ReTrace's
      own entries (`OWNED_NAMES`, `reforge.db*`), owned by this account.
    * Links are never followed: the walk is `os.fwalk(follow_symlinks=False)` (each folder
      opened relative to its parent's descriptor and checked to be the folder it listed), and
      every entry is opened with O_NOFOLLOW and changed with `fchmod` on that descriptor.
    * `state_root` itself is narrowed to 0700 unless it is `code_root` (the source checkout
      doubles as the state folder there); with `workspace_default` (the workspace is the default
      `STATE_ROOT/workspace`) the workspace folder too, never what is in it.
    Logs once, at WARNING, when anything was changed. At most `MAX_ENTRIES` entries per start."""
    changed = {"dirs": 0, "files": 0}
    if not _posix() or not hasattr(os, "fwalk") or not is_retrace_state(state_root):
        return changed
    root = Path(state_root)
    me = os.getuid()
    try:
        same_as_code = code_root is not None and os.path.samefile(root, code_root)
    except OSError:
        same_as_code = False
    try:
        root_fd = os.open(str(root), _OPEN_NOFOLLOW | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return changed
    try:
        if not same_as_code:
            _narrow_fd(root_fd, me, changed)
        try:
            names = sorted(os.listdir(root_fd))
        except OSError:
            names = []
        seen = 0
        for name in names:
            if name == "workspace" and workspace_default:
                _narrow_at(root_fd, name, me, changed)          # the folder, not the samples
                continue
            if not (name in OWNED_NAMES or any(name.startswith(p) for p in OWNED_PREFIXES)):
                continue
            try:
                st = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISDIR(st.st_mode):
                _narrow_at(root_fd, name, me, changed)
                seen += 1
                continue
            for _top, _dirs, files, dfd in os.fwalk(name, dir_fd=root_fd,
                                                    follow_symlinks=False):
                _narrow_fd(dfd, me, changed)
                seen += 1
                for fname in files:
                    _narrow_at(dfd, fname, me, changed)
                    seen += 1
                if seen > MAX_ENTRIES:
                    break
            if seen > MAX_ENTRIES:
                break
    finally:
        os.close(root_fd)
    if changed["dirs"] or changed["files"]:
        log.warning("State directory %s: narrowed %d folder(s) to 0700 and %d file(s) to 0600 "
                    "that an earlier version left readable by other accounts.",
                    root, changed["dirs"], changed["files"])
    return changed


#: Code entries checked at most per start (`code_dir_problems`).
MAX_CODE_ENTRIES = 20_000


def _protected_by_ancestor(directory: Path, me: int) -> str:
    """The closest folder above `directory` that keeps every other account out (owned by this
    account or root, no group or other search permission) and that nobody else can rename or
    replace (`mcp_host._shared_folder` finds no folder above it others may write); "" if none.
    Under such a folder (a 0700 ~/Downloads), what is inside cannot be reached by anyone else."""
    from .mcp_host import _shared_folder

    for ancestor in directory.parents:
        try:
            st = os.stat(ancestor)
        except OSError:
            return ""
        if st.st_uid in (me, 0) and not st.st_mode & 0o011:
            return "" if _shared_folder(str(ancestor / "_")) else str(ancestor)
    return ""


def code_dir_problems(code_dirs: Iterable) -> List[str]:
    """Why another account could change ReTrace's code: one line per code folder (`reforge/`,
    `servers/`) in which, or above which, something is writable by others. [] when none.

    * The whole tree is walked (bounded by `MAX_CODE_ENTRIES`, links not followed): every
      folder and file is checked with the MCP interpreter rule (`mcp_host._others_write`:
      world-writable, or group-writable by a group that is neither privileged nor a private
      group of the entry's owner).
    * The folders above the code are checked with `mcp_host._shared_folder` (the same rule,
      with the sticky-bit allowance above the first two levels).
    * Nothing is reported when a folder above the code keeps every other account out
      (`_protected_by_ancestor`): nobody else can reach the writable entry.
    Whoever can write there can replace the code ReTrace runs with the analyst's rights. POSIX
    mode bits only."""
    if not _posix():
        return []
    from .mcp_host import _others_write, _shared_folder

    me = os.getuid()
    problems = []
    for directory in code_dirs:
        directory = Path(directory)
        if not directory.is_dir():
            continue
        found: List[str] = []
        where = _shared_folder(str(directory / "__init__.py"), owner_uid=_owner(directory))
        if where:
            found.append(where)
        seen = 0
        for current, _dirs, files in os.walk(directory, followlinks=False):
            # A linked folder is listed in `_dirs` but never walked into (followlinks=False).
            for path in [Path(current)] + [Path(current) / f for f in files]:
                seen += 1
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                who = _others_write(st, st.st_uid)
                if who and len(found) < 5:
                    found.append(f"{path} ({who})")
            if seen > MAX_CODE_ENTRIES:
                break
        if not found:
            continue
        guard = _protected_by_ancestor(directory, me)
        if guard:
            log.info("%s has entries others could write (%s), but %s keeps every other account "
                     "out of it.", directory, found[0], guard)
            continue
        problems.append(f"{directory} can be changed by another account: "
                        f"{', '.join(found)} writable by others. Fix: `chmod -R go-w "
                        f"{directory}` (and `chmod go-w` on a folder above it, if one is named).")
    return problems


def _owner(path: Path) -> int:
    try:
        return os.stat(path).st_uid
    except OSError:
        return -1
