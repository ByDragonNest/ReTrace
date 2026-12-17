"""The config directory's guards: the one-time move into it, what was left behind, and the checks
that refuse a config directory ReTrace cannot trust.

Batch 27 (ADR 0001 amendment). Until then `settings.json`, the secrets store and the harness token
lived in the state directory, which for a source checkout is the checkout itself: a folder git
tracks, protected only by `.gitignore`. `config` calls, at import, before it reads any of them:

`move_into_config_dir` - only when the config directory is the DEFAULT one (neither
REFORGE_CONFIG_DIR nor REFORGE_STATE_DIR set). A directory the operator named explicitly is
theirs: nothing is moved into it, and whatever sits in the old places is reported instead
(`leftovers`). For each of `MOVED`:

* a file found in the old folder, when the config directory has none, is moved: copied into a
  temporary file in the config directory (O_EXCL, O_NOFOLLOW, 0600 whatever the umask, fsynced),
  linked into place without ever replacing a file that appeared meanwhile (`os.link` fails on an
  existing name), the folder fsynced, then the original removed. A crash leaves the old copy, the
  new one, or both, never half a file. One line is logged naming both paths; contents never;
* both copies present: the config directory's is kept. For the secrets store, the provider keys
  and `neo4j_password` the config directory's copy lacks are copied into it (never overwriting a
  key it has; its `auth_token` is kept), and the old store is removed once nothing in it is unique
  (its superseded `auth_token` does not count). Otherwise the old copy is left alone and named in
  a warning, and in `leftovers`. An empty file in the config directory counts as none;
* a symbolic link at the old path is not followed and not moved (its target could be anywhere,
  and a planted link could hand ReTrace a token or a key someone else chose): a warning says how
  to move the real file;
* a source that cannot be removed (a read-only folder) leaves a copy behind, said in a warning;
* a source that exists and cannot be read (or is not a regular file, or is implausibly large)
  stops the start (`MoveRefused`): starting without it would mint a new access token and drop
  the provider keys, as an unreadable store does (`config._load_secrets`).

Concurrent starts are serialised by the secrets store's lock in the config directory
(`auth.secrets_lock`: an in-process lock and an `flock`), and, when the old folder already has a
lock file, by an `flock` on that one too, so an older ReTrace writing the old store does not
interleave. No lock file is ever created in the old folder.

`leftovers` - at every start, whatever the environment says: the secrets store (and its lock),
`settings.json` and the harness token still present at ROOT (a source checkout) and at
STATE_ROOT, outside the config directory. Logged at start, printed by `retrace check`, listed in
`GET /api/settings/security`.

`check_config_dir` / `check_location` - refuse to start on a config directory, store or
settings file another account owns, a group- or other-writable config directory, or a config
directory inside a git work tree, the source checkout, the state directory or the workspace
(unless REFORGE_CONFIG_DIR_ALLOW_ANYWHERE=1, or the directory is REFORGE_STATE_DIR itself: the
test suite's and an ad-hoc run's single folder).
"""
from __future__ import annotations

import errno
import json
import logging
import os
import secrets
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .secret_store import NAMES as _PROVIDER_KEYS
from .secret_store import STORE_FILENAME
from .settings import SETTINGS_FILENAME

log = logging.getLogger("reforge.config")

#: The harness token's file (`harness.TOKEN_FILENAME`; a test keeps the two equal).
HARNESS_TOKEN_FILENAME = ".reforge_harness_token"  # noqa: S105 - a file name, not a secret
#: The secrets store's lock file (`auth.LOCK_FILENAME`; a test keeps the two equal).
LOCK_FILENAME = STORE_FILENAME + ".lock"
#: The files moved, in this order.
MOVED = (STORE_FILENAME, SETTINGS_FILENAME, HARNESS_TOKEN_FILENAME)
#: What `leftovers` looks for in the old places.
LEFTOVER_NAMES = (STORE_FILENAME, LOCK_FILENAME, SETTINGS_FILENAME, HARNESS_TOKEN_FILENAME)
#: The secrets copied from an old store into the config directory's when both exist.
MERGED_KEYS = (*_PROVIDER_KEYS, "neo4j_password")
#: Marks a config directory ReTrace created (only such a folder is narrowed to 0700).
CONFIG_MARKER = ".retrace-config"
#: Lets a config directory live anywhere (inside a git work tree, the workspace, the state dir).
ALLOW_ANYWHERE_ENV = "REFORGE_CONFIG_DIR_ALLOW_ANYWHERE"
#: Larger than any settings file or secrets store ReTrace writes, by far.
MAX_BYTES = 1 << 20


class MoveRefused(SystemExit):
    """ReTrace does not start: a file in the old location exists and cannot be read, or the
    config directory cannot be trusted. The message names the path and the reason, never the
    content."""

    def __init__(self, message: str):
        super().__init__(f"ReTrace refuses to start: {message}")


def _same(a, b) -> bool:
    try:
        return Path(a).resolve() == Path(b).resolve()
    except OSError:
        return False


def _inside(path, folder) -> bool:
    """`path` is `folder` or inside it (resolved)."""
    try:
        Path(path).resolve().relative_to(Path(folder).resolve())
        return True
    except (ValueError, OSError):
        return False


# --------------------------------------------------------------------------- the move
def move_into_config_dir(old_dir, config_dir) -> dict[str, str]:
    """Move `MOVED` from `old_dir` into `config_dir` (see the module docstring). Returns
    {file name: outcome}, outcome one of `absent`, `moved`, `copied` (source kept: it could not
    be removed), `merged` (both stores existed; what the old one held that the new one lacked was
    copied, and the old one removed), `kept` (both existed; the old copy is left), `link` (not
    followed). Does nothing when the two folders are the same. The caller moves only into the
    default config directory."""
    old_dir, config_dir = Path(old_dir), Path(config_dir)
    outcomes = {name: "absent" for name in MOVED}
    try:
        if old_dir.resolve() == config_dir.resolve():
            return outcomes
    except OSError:
        return outcomes
    if not any(os.path.lexists(old_dir / name) for name in MOVED):
        return outcomes
    from . import auth

    with auth.secrets_lock(config_dir), _old_lock(old_dir):
        for name in MOVED:
            outcomes[name] = _move_one(old_dir / name, config_dir / name)
    return outcomes


@contextmanager
def _old_lock(old_dir: Path) -> Iterator[None]:
    """`flock` the old folder's lock file when it already exists (never created there)."""
    try:
        import fcntl
    except ImportError:                                  # pragma: no cover - Windows
        yield
        return
    from . import auth

    path = old_dir / LOCK_FILENAME
    fd = None
    for flags in (os.O_RDWR, os.O_RDONLY):
        try:
            fd = os.open(str(path), flags | getattr(os, "O_NOFOLLOW", 0))
            break
        except OSError:
            continue
    try:
        if fd is not None:
            try:
                if stat.S_ISREG(os.fstat(fd).st_mode):
                    import time

                    deadline = time.monotonic() + auth.SECRETS_LOCK_TIMEOUT_S
                    while True:
                        try:
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                            break
                        except BlockingIOError:
                            if time.monotonic() >= deadline:
                                raise MoveRefused(
                                    f"the old secrets store in {old_dir} is locked by another "
                                    "process (an older ReTrace still running?); stop it, then "
                                    "start again") from None
                            time.sleep(0.05)
            except OSError:
                pass
        yield
    finally:
        if fd is not None:
            os.close(fd)


def _is_empty_regular(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_size == 0


def _move_one(src: Path, dst: Path) -> str:
    try:
        st = os.lstat(src)
    except FileNotFoundError:
        return "absent"
    except OSError as exc:
        raise MoveRefused(f"{src} cannot be checked ({exc.strerror or type(exc).__name__})"
                          ) from None
    if stat.S_ISLNK(st.st_mode):
        log.warning("Not moved: %s is a symbolic link, which ReTrace does not follow. Move the "
                    "file it points to into %s yourself (mode 0600), then remove the link.",
                    src, dst.parent)
        return "link"
    if not stat.S_ISREG(st.st_mode):
        raise MoveRefused(f"{src} is not a regular file; move it aside, then start again")
    if os.path.lexists(dst) and not _is_empty_regular(dst):
        if src.name == STORE_FILENAME:
            return _merge_store(src, st, dst)
        log.warning("Both %s and %s exist. ReTrace uses the one in the config directory (%s) "
                    "and ignores the other; remove %s once you have checked it holds nothing "
                    "you need.", src, dst, dst.parent, src)
        return "kept"
    data = _read_source(src, st)
    tmp = dst.with_name(f".{dst.name}.{secrets.token_hex(4)}.move")
    _write_private(tmp, data)
    del data
    try:
        if _is_empty_regular(dst):
            os.replace(tmp, dst)                         # "no store yet": under the lock
        else:
            try:
                os.link(tmp, dst)                        # never replaces a file that appeared
            except FileExistsError:
                log.warning("Both %s and %s exist (the second appeared while moving). ReTrace "
                            "uses %s; remove %s once checked.", src, dst, dst, src)
                return "kept"
            except OSError as exc:
                if exc.errno not in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV,
                                     errno.EMLINK):
                    raise
                if os.path.lexists(dst):                 # a file system without hard links
                    return "kept"
                os.replace(tmp, dst)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    _fsync_dir(dst.parent)
    if not _remove_source(src, dst):
        return "copied"
    log.warning("Moved %s to %s (the config directory, outside the source tree).", src, dst)
    return "moved"


def _remove_source(src: Path, dst: Path) -> bool:
    """Remove the moved original (and, for the store, its lock). False when it cannot be."""
    try:
        os.unlink(src)
    except OSError as exc:
        log.warning("Copied %s to %s, but the original could not be removed (%s). ReTrace uses "
                    "the copy in %s; remove the original yourself.", src, dst,
                    exc.strerror or type(exc).__name__, dst.parent)
        return False
    _fsync_dir(src.parent)
    if src.name == STORE_FILENAME:
        try:
            os.unlink(src.parent / LOCK_FILENAME)        # its lock moves with it
        except OSError:
            pass
    return True


def _merge_store(src: Path, st: os.stat_result, dst: Path) -> str:
    """Both stores exist (under both locks): copy into `dst` what it lacks of `MERGED_KEYS`,
    never overwriting a key it has, keeping its `auth_token`; remove `src` once nothing in it is
    unique. Names keys in the log, never values."""
    from . import auth

    try:
        old = json.loads(_read_source(src, st).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        old = None
    if not isinstance(old, dict):
        log.warning("Both %s and %s exist, and %s is not a readable secrets store: ReTrace uses "
                    "%s and leaves the other alone. Check it, then remove it.", src, dst, src, dst)
        return "kept"
    try:
        current = dict(auth.read_secrets_file(dst) or {})
    except auth.SecretsUnreadable as exc:
        raise MoveRefused(f"{exc}; it was not merged with {src}. Fix or move it") from None
    added = sorted(k for k in MERGED_KEYS
                   if isinstance(old.get(k), str) and old.get(k) and not current.get(k))
    if added:
        merged = {**current, **{k: old[k] for k in added}}
        try:
            auth.atomic_write_json(dst, merged)
        except OSError as exc:
            raise MoveRefused(f"{dst} could not be written ({exc.strerror or type(exc).__name__}) "
                              f"while merging {src}") from None
        current = merged
        log.warning("Copied %s from %s into %s (the config directory's store had none).",
                    ", ".join(added), src, dst)
    unique = sorted(str(k) for k, v in old.items()
                    if k != auth.TOKEN_KEY and current.get(k) != v)
    if unique:
        log.warning("Both %s and %s exist. ReTrace uses %s; %s still holds %s, which differ from "
                    "the config directory's. Check them, then remove %s.", src, dst, dst, src,
                    ", ".join(unique[:10]), src)
        return "kept"
    if not _remove_source(src, dst):
        return "kept"
    log.warning("Merged %s into %s and removed it (its access token, if any, is superseded by "
                "the config directory's).", src, dst)
    return "merged"


def _read_source(src: Path, st: os.stat_result) -> bytes:
    """The bytes of `src`, read from a descriptor opened without following a link and checked
    to be the file `lstat` saw."""
    try:
        fd = os.open(str(src), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                     | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        raise MoveRefused(f"{src} cannot be read ({exc.strerror or type(exc).__name__}); fix its "
                          "permissions or move it aside, then start again") from None
    try:
        fst = os.fstat(fd)
        if (not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino)):
            raise MoveRefused(f"{src} changed while it was being moved; start again")
        if fst.st_size > MAX_BYTES:
            raise MoveRefused(f"{src} is larger than {MAX_BYTES} bytes, which no ReTrace file "
                              "is; move it aside, then start again")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_BYTES:
                raise MoveRefused(f"{src} is larger than {MAX_BYTES} bytes; move it aside")
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise MoveRefused(f"{src} cannot be read ({exc.strerror or type(exc).__name__})"
                          ) from None
    finally:
        os.close(fd)


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    os.close(fd)


def _fsync_dir(directory: Path) -> None:
    if not hasattr(os, "O_DIRECTORY"):
        return
    try:
        dfd = os.open(str(directory), os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)


# --------------------------------------------------------------------------- leftovers
def leftovers(places, config_dir) -> list[str]:
    """The paths of `LEFTOVER_NAMES` present in `places` (folders), outside `config_dir`, in a
    stable order. Links are listed, never followed."""
    found: list[str] = []
    seen: set[str] = set()
    for place in places:
        if place is None:
            continue
        place = Path(place)
        try:
            key = str(place.resolve())
        except OSError:
            continue
        if key in seen or _same(place, config_dir):
            continue
        seen.add(key)
        for name in LEFTOVER_NAMES:
            path = place / name
            if os.path.lexists(path):
                found.append(str(path))
    return found


# --------------------------------------------------------------------------- the checks
def prepare_config_dir(config_dir, *, shared_with_state: bool) -> None:
    """Create the config directory (0700, marked) when it is missing. An existing one is
    narrowed to 0700 only when ReTrace created it (`CONFIG_MARKER`, or the state marker when it
    doubles as the state directory); otherwise a folder others can read is only warned about."""
    from . import state_perms
    from .state_root import MARKER

    path = Path(config_dir)
    if not path.exists():
        state_perms.private_dir(path, tighten=False)
        if not shared_with_state:
            try:
                state_perms.write_private_text(
                    path / CONFIG_MARKER, "This folder holds ReTrace's settings and keys.\n")
            except OSError:
                pass
        return
    marked = os.path.lexists(path / CONFIG_MARKER) or os.path.lexists(path / MARKER)
    if marked:
        state_perms.private_dir(path, tighten=True)
        return
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        return
    if mode & 0o077:
        log.warning("The config directory %s is readable by other accounts (mode %04o) and "
                    "ReTrace did not create it, so it is left as it is: run chmod 700 on it.",
                    path, mode)


def check_config_dir(config_dir) -> None:
    """Refuse (`MoveRefused`) a config directory, secrets store or settings file another account
    owns, a link where the store or the settings file should be, or a config directory others
    can write. Not on a system without POSIX owners."""
    if not hasattr(os, "geteuid"):                       # pragma: no cover - Windows
        return
    me = os.geteuid()
    path = Path(config_dir)
    try:
        st = os.stat(path)
    except OSError as exc:
        raise MoveRefused(f"the config directory {path} cannot be checked "
                          f"({exc.strerror or type(exc).__name__})") from None
    if st.st_uid != me:
        raise MoveRefused(f"the config directory {path} belongs to another account (uid "
                          f"{st.st_uid}); ReTrace keeps your keys only in a folder you own")
    if stat.S_IMODE(st.st_mode) & 0o022:
        raise MoveRefused(f"the config directory {path} can be written by other accounts (mode "
                          f"{stat.S_IMODE(st.st_mode):04o}); run chmod 700 on it")
    for name in (STORE_FILENAME, SETTINGS_FILENAME):
        file = path / name
        try:
            fst = os.lstat(file)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise MoveRefused(f"{file} cannot be checked ({exc.strerror or type(exc).__name__})"
                              ) from None
        if stat.S_ISLNK(fst.st_mode):
            raise MoveRefused(f"{file} is a symbolic link, which ReTrace does not follow; put the "
                              "real file there (mode 0600)")
        if fst.st_uid != me:
            raise MoveRefused(f"{file} belongs to another account (uid {fst.st_uid}); ReTrace "
                              "does not read settings or keys another account can control")


def _in_git_work_tree(path: Path) -> Path | None:
    try:
        current = path.resolve()
    except OSError:
        return None
    for folder in (current, *current.parents):
        if os.path.lexists(folder / ".git"):
            return folder
    return None


def check_location(config_dir, *, root, source_checkout: bool, state_root, state_env,
                   workspace=None, environ=None) -> None:
    """Refuse (`MoveRefused`) a config directory inside a git work tree, the source checkout,
    the state directory (equal is fine: an installed package's single per-user folder) or the
    workspace. REFORGE_CONFIG_DIR_ALLOW_ANYWHERE=1 lifts it; so does a config directory that is
    REFORGE_STATE_DIR itself (the test suite and ad-hoc runs keep one temporary folder)."""
    env = os.environ if environ is None else environ
    if str(env.get(ALLOW_ANYWHERE_ENV, "")).strip() == "1":
        return
    path = Path(config_dir)
    if state_env and str(state_env).strip() and _same(path, Path(str(state_env)).expanduser()):
        return
    hint = (f"Point REFORGE_CONFIG_DIR at a folder of its own, or set {ALLOW_ANYWHERE_ENV}=1 "
            "if you mean it")
    if source_checkout and _inside(path, root):
        raise MoveRefused(f"the config directory {path} is inside the source checkout {root}, "
                          f"one `git add` away from a commit. {hint}")
    repo = _in_git_work_tree(path)
    if repo is not None:
        raise MoveRefused(f"the config directory {path} is inside the git work tree {repo}, one "
                          f"`git add` away from a commit. {hint}")
    if _inside(path, state_root) and not _same(path, state_root):
        raise MoveRefused(f"the config directory {path} is inside the state directory "
                          f"{state_root}. {hint}")
    if workspace is not None and _inside(path, workspace):
        raise MoveRefused(f"the config directory {path} is inside the workspace {workspace}, "
                          f"where samples are analysed. {hint}")
