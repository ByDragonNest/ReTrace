"""The child process of `static_analysis.analyze_bounded` (threat-model T-2).

`static_analysis.analyze` reads every target, hostile or not, before any model or analyst looks
at it. Run in the server's own process it had no wall-clock limit: a reader that loops on a
crafted header held a worker thread, and its memory, until the server stopped. Here it runs in a
process the server kills at its deadline, and whose memory goes back to the system with it.

    python -I _static_worker.py        (the request arrives on standard input, one JSON line)

The request: {"path": the target, as the caller confined it; "budget": seconds; "memory_mb": the
memory cap, 0 for none; "sys_path": the server's absolute import path}. `-I` keeps the
environment's PYTHON* variables, the user site and this script's folder out of the import path;
the server's own import path is then used as is, with this package's folder first, so the child
reads the target with exactly the code and the libraries (pefile) the server would have used.

The answer is one JSON object on the original standard output: {"ok": the analysis} or
{"error": "memory" | "crash" | "import", "detail": a type name or an import error}. Nothing
derived from the target is sent back outside "ok": an exception raised on a hostile file is
named by its type only, as the guarded readers name theirs (`static_analysis._guarded`).

The child never imports `reforge.config`: it reads no settings, state directory or secrets store
and writes none (with an empty environment it would have used the package's folder). The
server masks the secrets it knows in the answer instead.

Bounds set here, on top of the server's kill at the deadline:
* CPU: RLIMIT_CPU at the budget plus CPU_GRACE seconds on POSIX (macOS enforces it), for a child
  whose server is gone before it could kill it.
* Memory: RLIMIT_AS at the cap on Linux. macOS accepts no address-space limit, so on Linux and
  macOS a watcher thread also reads this process's resident size every MEMORY_POLL_S and exits
  with OUT_OF_MEMORY once it passes the cap. A long call that holds the interpreter lock is seen
  when it returns: the watcher bounds a growing analysis, not one allocation. Windows has no
  `resource` module: there the deadline is the only bound (`docs/installation.md`).
* The server: it holds this process's standard input open; end of file there means the server
  exited, and this process exits too (ORPHANED).

Never imported by the server.
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from typing import Any

#: CPU seconds allowed beyond the wall-clock budget (RLIMIT_CPU): CPU time never runs ahead of
#: wall time, so this fires only when the server did not kill the analysis at its deadline.
CPU_GRACE = 30
#: Exit status when the server's end of standard input closed (the server is gone).
ORPHANED = 70
#: Exit status when the peak resident size passed the memory cap.
OUT_OF_MEMORY = 71
#: Exit status when the request line could not be read.
BAD_REQUEST = 72
#: The longest request line read (the server's import path is the only long part).
REQUEST_MAX = 1 << 20
#: Seconds between two reads of the peak resident size.
MEMORY_POLL_S = 0.05


def _limit(budget: int, memory_mb: int) -> str:
    """Apply the CPU and address-space limits this platform allows; say what the memory cap is."""
    try:
        import resource
    except ImportError:                                      # Windows
        return "not enforced on this platform"
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
        want = budget + CPU_GRACE
        if hard != resource.RLIM_INFINITY:
            want = min(want, hard)
        if soft == resource.RLIM_INFINITY or want < soft:
            resource.setrlimit(resource.RLIMIT_CPU, (want, hard))
    except (ValueError, OSError):
        pass
    if memory_mb <= 0:
        return "none"
    if sys.platform.startswith("linux"):
        try:
            _soft, hard = resource.getrlimit(resource.RLIMIT_AS)
            cap = memory_mb * 1024 * 1024
            if hard != resource.RLIM_INFINITY:
                cap = min(cap, hard)
            resource.setrlimit(resource.RLIMIT_AS, (cap, hard))
        except (ValueError, OSError):
            pass
    return f"{memory_mb} MB"


def _resident_bytes() -> int:
    """This process's resident size in bytes. Linux: the current size (/proc/self/statm; the
    peak, ru_maxrss, keeps the parent's across exec there). macOS: the peak (ru_maxrss, in bytes,
    fresh for a new process)."""
    if sys.platform.startswith("linux"):
        with open("/proc/self/statm", "rb") as fh:
            return int(fh.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    if sys.platform == "darwin":
        import resource
        return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    raise OSError("no resident size read on this platform")


def _watch_memory(cap_bytes: int) -> None:
    """Exit with OUT_OF_MEMORY once the resident size passes `cap_bytes`."""
    while True:
        try:
            if _resident_bytes() > cap_bytes:
                os._exit(OUT_OF_MEMORY)
        except Exception:  # noqa: BLE001 - no reading on this platform: RLIMIT_AS or nothing
            return
        time.sleep(MEMORY_POLL_S)


def _watch_server() -> None:
    """Exit when the server's end of standard input closes (it exited or was killed)."""
    try:
        while sys.stdin.buffer.read(4096):
            pass
    except (OSError, ValueError):
        pass
    os._exit(ORPHANED)


def _request(line: bytes) -> dict[str, Any] | None:
    """The request, or None when it is not one."""
    try:
        req = json.loads(line.decode("utf-8"))
    except ValueError:
        return None
    if not isinstance(req, dict):
        return None
    path, budget, memory_mb, sys_path = (req.get("path"), req.get("budget"),
                                         req.get("memory_mb"), req.get("sys_path"))
    if (not isinstance(path, str) or not path or type(budget) is not int or budget < 1
            or type(memory_mb) is not int or memory_mb < 0 or not isinstance(sys_path, list)
            or not all(isinstance(p, str) for p in sys_path)):
        return None
    return req


def _same_dir(a: str, b: str) -> bool:
    return os.path.normcase(os.path.normpath(a)) == os.path.normcase(os.path.normpath(b))


def _import_path(server_path: list[str]) -> list[str]:
    """The server's absolute import path entries in its order, with this package's folder where
    the server has it. Put first, the folder would come before the standard library and shadow
    any module of the same name in it (the folder is site-packages for an installed copy). When
    the server finds this package some other way (an editable install's finder), the folder
    goes just before the first entry holding another `reforge`, else last: this code is what
    runs, and nothing else moves."""
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out: list[str] = []
    for entry in server_path:
        if entry and os.path.isabs(entry) and entry not in out:
            out.append(entry)
    if any(_same_dir(entry, root) for entry in out):
        return out
    for i, entry in enumerate(out):
        if os.path.exists(os.path.join(entry, "reforge")):
            return out[:i] + [root] + out[i:]
    return out + [root]


def analyze(path: str) -> dict[str, Any]:
    """{"ok": the analysis} or {"error": kind, "detail": text}."""
    try:
        from reforge import static_analysis
    except MemoryError:
        return {"error": "memory", "detail": ""}
    except Exception as exc:  # noqa: BLE001 - a broken install, said in words (no target data)
        return {"error": "import", "detail": f"{type(exc).__name__}: {exc}"[:600]}
    try:
        return {"ok": static_analysis.analyze(path)}
    except MemoryError:
        return {"error": "memory", "detail": ""}
    except Exception as exc:  # noqa: BLE001 - its message may quote the target: the type only
        return {"error": "crash", "detail": type(exc).__name__}


def main() -> int:
    # The answer goes to the original standard output; anything a reader prints there goes to
    # stderr instead, so it cannot corrupt the JSON.
    result_fd = os.dup(1)
    os.dup2(2, 1)
    req = _request(sys.stdin.buffer.readline(REQUEST_MAX))
    if req is None:
        os._exit(BAD_REQUEST)
    threading.Thread(target=_watch_server, daemon=True).start()
    budget, memory_mb = req["budget"], req["memory_mb"]
    _limit(budget, memory_mb)
    if memory_mb > 0:
        threading.Thread(target=_watch_memory, args=(memory_mb * 1024 * 1024,),
                         daemon=True).start()
    sys.path[:] = _import_path(req["sys_path"])
    # The settings module reads the state directory and the secrets store, and mints an access
    # token where there is none: with no REFORGE_STATE_DIR here, in the package's own folder.
    # Nothing the readers need is in it (the redaction's known-secret lookup is its one user,
    # and it does without), so it cannot be imported in this process; the server masks its
    # known secrets in the answer (`static_analysis._mask_known_secrets`).
    sys.modules["reforge.config"] = None  # type: ignore[assignment]
    result = analyze(req["path"])
    try:
        data = json.dumps(result, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        data = json.dumps({"error": "crash", "detail": type(exc).__name__}).encode("utf-8")
    with os.fdopen(result_fd, "wb") as out:
        out.write(data)
        out.flush()
    # Skip tearing down the analysis' heap: the server has what it needs.
    os._exit(0)


if __name__ == "__main__":
    sys.exit(main())
