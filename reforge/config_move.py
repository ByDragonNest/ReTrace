"""The one-time move of `settings.json` and the secrets store into the config directory.

Batch 27 (ADR 0001 amendment). Until then both files lived in the state directory, which for a
source checkout is the checkout itself: a folder git tracks, protected only by `.gitignore`.
`config` calls `move_into_config_dir` once at import, before it reads either file:

* a file found in the old folder, when the config directory has none, is moved: copied into a
  temporary file in the config directory (O_EXCL, O_NOFOLLOW, 0600 whatever the umask, fsynced),
  linked into place without ever replacing a file that appeared meanwhile (`os.link` fails on an
  existing name), the folder fsynced, then the original removed. A crash leaves the old copy, the
  new one, or both, never half a file. One line is logged naming both paths; contents never;
* both copies present: the config directory's is kept, the old one is left alone and named in a
  warning (an empty file in the config directory counts as none: "no store yet");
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
"""
from __future__ import annotations

import errno
import logging
import os
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

log = logging.getLogger("reforge.config")

SECRETS_FILENAME = ".reforge_secrets.json"
SETTINGS_FILENAME = "settings.json"
#: The files moved, in this order.
MOVED = (SECRETS_FILENAME, SETTINGS_FILENAME)
#: Larger than any settings file or secrets store ReTrace writes, by far.
MAX_BYTES = 1 << 20


class MoveRefused(SystemExit):
    """A file in the old location exists and cannot be read: ReTrace does not start without it.
    The message names the path and the reason, never the content."""

    def __init__(self, message: str):
        super().__init__(f"ReTrace refuses to start: {message}")


def move_into_config_dir(old_dir, config_dir) -> dict[str, str]:
    """Move `MOVED` from `old_dir` into `config_dir` (see the module docstring). Returns
    {file name: outcome}, outcome one of `absent`, `moved`, `copied` (source kept: it could not
    be removed), `kept` (both existed; the config directory's copy is kept), `link` (not
    followed). Does nothing when the two folders are the same."""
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

    path = old_dir / auth.LOCK_FILENAME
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
                    "file it points to into %s yourself (mode 0600), or set REFORGE_CONFIG_DIR "
                    "to the folder that holds it, then remove the link.", src, dst.parent)
        return "link"
    if not stat.S_ISREG(st.st_mode):
        raise MoveRefused(f"{src} is not a regular file; move it aside, then start again")
    if os.path.lexists(dst) and not _is_empty_regular(dst):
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
    try:
        os.unlink(src)
    except OSError as exc:
        log.warning("Copied %s to %s, but the original could not be removed (%s). ReTrace uses "
                    "the copy in %s; remove the original yourself.", src, dst,
                    exc.strerror or type(exc).__name__, dst.parent)
        return "copied"
    _fsync_dir(src.parent)
    if src.name == SECRETS_FILENAME:
        from . import auth

        try:
            os.unlink(src.parent / auth.LOCK_FILENAME)  # its lock moves with it (one exists there)
        except OSError:
            pass
    log.warning("Moved %s to %s (the config directory, outside the source tree).", src, dst)
    return "moved"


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
