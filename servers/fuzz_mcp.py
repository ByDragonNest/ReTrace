"""MCP server: fuzzing campaign management and crash triage.

Fuzzers are good at producing crashes and terrible at telling you which ones matter. A campaign
routinely yields thousands of crash files that collapse into three or four actual bugs. This server
handles the unglamorous part: corpus hygiene, crash deduplication, and severity classification, so
the time goes into analysing distinct bugs instead of re-reading the same one.

Classification is deliberately triage-level (what kind of memory error, how likely it is to be
exploitable) — the goal is prioritising the report, not weaponising anything.
"""
from __future__ import annotations

import errno
import hashlib
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter, defaultdict
from typing import Annotated, Any

from pydantic import Field

# Resolve external tools without depending on the PATH the MCP client happened to inherit.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _out
from _contract import NAME_CAP, ToolError, offload, one_line, refuse_network_path, target_block
from _toolpath import refusals as _tool_refusals
from _toolpath import resolve as _resolve_tool
from _toolpath import too_broad as _shared_too_broad
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("fuzz")
CAP = 14000
IS_WIN = sys.platform.startswith("win")

#: The limits of the tools that run the target. Each stays below the host's `timeout_seconds`
#: for its tool (manifests/fuzz.json: triage_crash 330 s, dedup_crashes 660 s), so this server's
#: own report, not the host's timeout, says what happened.
MAX_RUN_TIMEOUT = 300
DEDUP_BUDGET = 600
RunTimeout = Annotated[int, Field(ge=1, le=MAX_RUN_TIMEOUT,
                                  description="Seconds one run of the target may take (1-300).")]
PerFileTimeout = Annotated[int, Field(ge=1, le=120,
                                      description="Seconds per crash file (1-120).")]
MaxFiles = Annotated[int, Field(ge=1, le=2000, description="Crash files to replay (1-2000).")]


def _cap(s: str) -> str:
    return s[:CAP] + "\n…(truncated)" if len(s) > CAP else s


def _tool_roots() -> list[str]:
    """The folders a tool must not come from beside the environment's (`_toolpath.tool_roots`):
    this server's target roots, which hold the uploaded targets and their outputs. Not the ones
    `target_roots` rejects as too broad (a $HOME root must not refuse ~/tools/afl-fuzz);
    `_toolpath` also leaves out a root inside an install folder."""
    try:
        return list(target_roots())
    except Exception:  # noqa: BLE001 - the environment's roots still apply
        return []


def _tool(name: str) -> str | None:
    """The external tool `name` (gdb, cdb, afl-fuzz, ...), resolved by `_toolpath` with its
    refusals (never from inside the target roots, a world-writable folder, or an empty or
    relative PATH entry), or None."""
    return _resolve_tool(name, _tool_roots())


#: What `_run` keeps of each output stream (stdout, stderr) of the program it starts: the first
#: and the last this many bytes. A target that prints gigabytes cannot exhaust the server's
#: memory; a sanitizer report or a backtrace (at the end) and the start of the run are kept, and
#: the bytes in between are counted, not kept.
CAPTURE_HEAD_BYTES = 1024 * 1024
CAPTURE_TAIL_BYTES = 1024 * 1024
#: Seconds `_run` waits, after the run ended and its process group was killed, for its output
#: pipes to close. Only a process that left the group (`setsid()`) can still hold them; past
#: this the output read so far is used, the report says so, and the reader closes its end.
CAPTURE_GRACE = 5.0
#: How often a reader or the stdin feeder wakes up to see whether it was abandoned (POSIX).
_POLL_SECONDS = 0.25
_CHUNK = 64 * 1024
#: POSIX: each run is the leader of its own session and process group, and the whole group is
#: killed when the run ends (normally or at its timeout). Windows: only the started process is
#: killed at the timeout (no job object yet), so a process it started can outlive the run.
_GROUPS = not IS_WIN


def _wait_readable(fd: int, writable: bool = False) -> bool:
    """Whether `fd` is ready within _POLL_SECONDS (POSIX; poll() has no FD_SETSIZE limit)."""
    import select

    if hasattr(select, "poll"):
        poller = select.poll()
        poller.register(fd, select.POLLOUT if writable else select.POLLIN)
        return bool(poller.poll(int(_POLL_SECONDS * 1000)))
    ready = select.select([] if writable else [fd], [fd] if writable else [], [], _POLL_SECONDS)
    return bool(ready[0] or ready[1])


class _Capture:
    """One output stream of a started program, drained by a daemon thread into a bounded buffer:
    the first `head` bytes and the last `tail` bytes, the bytes between counted in `dropped`.

    On POSIX the reader polls its pipe and checks `abandoned` every _POLL_SECONDS, so once
    abandoned it exits and closes its end even when the process holding the other end (one that
    escaped the run's process group) never writes or closes it. On Windows (no poll on pipes) it
    blocks in read until the writer closes or writes."""

    def __init__(self, fd: int, head: int, tail: int):
        self.fd, self.head_cap, self.tail_cap = fd, max(0, head), max(0, tail)
        self.head = bytearray()
        # One buffer, trimmed to `tail_cap` once it passes twice that: memory is bounded by the
        # bytes, not by the number of writes (a deque of 1-byte chunks cost ~30x their size).
        self.tail = bytearray()
        self.dropped = 0
        self.lock = threading.Lock()
        self.abandoned = False
        self.thread = threading.Thread(target=self._pump, name="fuzz-capture", daemon=True)

    def _pump(self) -> None:
        try:
            while not self.abandoned:
                if _GROUPS and not _wait_readable(self.fd):
                    continue
                chunk = os.read(self.fd, _CHUNK)
                if not chunk:
                    break
                with self.lock:
                    self._add(chunk)
        except (OSError, ValueError):
            pass
        finally:
            # Closed here, by the only thread that reads it. Once abandoned, a writer still
            # holding the pipe gets EPIPE at its next write instead of filling memory here.
            try:
                os.close(self.fd)
            except OSError:
                pass

    def _add(self, chunk: bytes) -> None:
        room = self.head_cap - len(self.head)
        if room > 0:
            self.head += chunk[:room]
            chunk = chunk[room:]
        if not chunk:
            return
        self.tail += chunk
        if len(self.tail) > 2 * self.tail_cap:
            cut = len(self.tail) - self.tail_cap
            del self.tail[:cut]
            self.dropped += cut

    def take(self) -> tuple[bytearray, bytearray, int]:
        """(head, tail, bytes dropped between them), as read so far. The buffers are handed
        over, not copied (a reader still running, abandoned, starts new ones)."""
        with self.lock:
            head, tail, dropped = self.head, self.tail, self.dropped
            self.head, self.tail, self.dropped = bytearray(), bytearray(), 0
            self.head_cap = 0                    # anything read later goes to the new tail
        if len(tail) > self.tail_cap:
            dropped += len(tail) - self.tail_cap
            del tail[:len(tail) - self.tail_cap]
        return head, tail, dropped


class _Feeder:
    """Writes the input bytes to the child's stdin from a daemon thread, then closes it. On POSIX
    the pipe is non-blocking and polled, so an abandoned feeder (the run ended or timed out with
    input unread) exits instead of blocking on a full pipe forever."""

    def __init__(self, pipe, data: bytes):
        self.pipe, self.data = pipe, data
        self.abandoned = False
        self.thread = threading.Thread(target=self._feed, name="fuzz-stdin", daemon=True)

    def _feed(self) -> None:
        try:
            fd = self.pipe.fileno()
            view = memoryview(self.data)
            if _GROUPS:
                os.set_blocking(fd, False)
            while view and not self.abandoned:
                if _GROUPS and not _wait_readable(fd, writable=True):
                    continue
                try:
                    view = view[os.write(fd, view[:_CHUNK]):]
                except BlockingIOError:
                    continue
        except (OSError, ValueError):
            pass                                 # EPIPE: the child stopped reading or ended
        finally:
            try:
                self.pipe.close()
            except (OSError, ValueError):
                pass


def _captured_text(head: bytearray, tail: bytearray, dropped: int) -> str:
    """One stream as text: head and tail, with the gap between them said where it was."""
    if not dropped:
        head += tail
        return head.decode("utf-8", "replace")
    return (head.decode("utf-8", "replace")
            + f"\n…[{dropped} bytes of output not kept here]…\n"
            + tail.decode("utf-8", "replace"))


def _await_exit(proc: subprocess.Popen, timeout: float) -> bool:
    """Whether the run's leader exited within `timeout` seconds. On POSIX it is NOT reaped
    (waitid WNOWAIT): its pid, which is also its process group's id, stays reserved until
    `_end_run` has signalled the group, so a reused pid is never signalled."""
    if not _GROUPS:
        try:
            proc.wait(timeout=timeout)
            return True
        except subprocess.TimeoutExpired:
            return False
    deadline = time.monotonic() + timeout
    pause = 0.005
    while True:
        try:
            if os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG) is not None:
                return True
        except ChildProcessError:
            return True                          # already reaped elsewhere: nothing to wait for
        left = deadline - time.monotonic()
        if left <= 0:
            return False
        time.sleep(min(pause, left))
        pause = min(pause * 2, 0.02)


def _end_run(proc: subprocess.Popen) -> None:
    """Kill what is left of the run, then reap the leader. POSIX: SIGKILL to the whole process
    group (the target, gdb's inferior, anything they forked that stayed in the group) while the
    leader is still unreaped, then wait. Windows: kill the started process if it still runs."""
    if _GROUPS:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    elif proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass                                     # unkillable (uninterruptible I/O): not waited


def _run(cmd: list[str], timeout: int = 120, stdin_data: bytes | None = None) -> dict[str, Any]:
    """Start `cmd`, wait at most `timeout` seconds, kill what is left of it, and return
    {"ok", "out", "err", "rc"} or {"ok": False, "err": why[, "timeout": True]}, plus "dropped"
    (output bytes not kept: past CAPTURE_HEAD_BYTES + CAPTURE_TAIL_BYTES of a stream) and
    "held_open" (a process that escaped the run's group still held its output past
    CAPTURE_GRACE).

    Its stdout and stderr go to pipes this server drains into bounded buffers (`_Capture`), never
    read whole: a target that prints gigabytes cannot exhaust the server's memory. On POSIX the
    run is a new session (`start_new_session`), and its whole process group is killed when it
    ends or times out (`_end_run`): a process it forked cannot keep the pipes, two threads and
    two descriptors per run alive, or outlive the run, unless it left the group itself."""
    streams: list[_Capture] = []
    pipes: list[tuple[int, int]] = []
    try:
        for _ in range(2):
            pipes.append(os.pipe())
            capture = _Capture(pipes[-1][0], CAPTURE_HEAD_BYTES, CAPTURE_TAIL_BYTES)
            capture.thread.start()
            streams.append(capture)
    except Exception as e:  # noqa: BLE001 - a thread or a pipe could not be made
        for index, (r, w) in enumerate(pipes):
            ends = (w,) if index < len(streams) else (r, w)  # a started reader closes its own
            for fd in ends:
                try:
                    os.close(fd)
                except OSError:
                    pass
        for capture in streams:
            capture.abandoned = True
        return {"ok": False, "err": f"cannot set up the output capture: {e}"}
    writers = [w for _r, w in pipes]
    # Without input bytes the child's stdin is the null device, never the server's own: on stdio
    # transport that is the host's JSON-RPC stream, which a target (or gdb) could read from.
    options: dict[str, Any] = {
        "stdin": subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
        "stdout": writers[0], "stderr": writers[1]}
    if _GROUPS:
        options["start_new_session"] = True
    result: dict[str, Any]
    proc = None
    try:
        try:
            proc = subprocess.Popen(cmd, **options)
        finally:
            # The child has its own copies (or none was made): the readers see the end of the
            # output when every process holding a copy is gone.
            for w in writers:
                try:
                    os.close(w)
                except OSError:
                    pass
    except FileNotFoundError:
        result = {"ok": False, "err": f"not found: {cmd[0]}"}
    except Exception as e:  # noqa: BLE001
        result = {"ok": False, "err": str(e)}
    if proc is not None:
        feeder = _Feeder(proc.stdin, stdin_data) if stdin_data is not None else None
        if feeder:
            feeder.thread.start()
        try:
            exited = _await_exit(proc, timeout)
        finally:
            _end_run(proc)
            if feeder:
                feeder.abandoned = True
        result = ({"ok": True, "rc": proc.returncode} if exited
                  else {"ok": False, "err": "timeout", "timeout": True})
    deadline = time.monotonic() + CAPTURE_GRACE
    held = False
    for capture in streams:
        capture.thread.join(max(0.0, deadline - time.monotonic()))
        if capture.thread.is_alive():
            capture.abandoned = True
            held = True
    texts, dropped = [], 0
    for capture in streams:                      # one stream's buffers at a time
        head, tail, gap = capture.take()
        texts.append(_captured_text(head, tail, gap))
        dropped += gap
        del head, tail
    out, err = texts
    if result["ok"]:
        result.update(out=out, err=err)
    else:
        result["out"] = out + err                  # "err" stays the reason it failed
    result["dropped"] = dropped
    result["held_open"] = held
    return result


# ---------------------------------------------------------------------------
# Where a binary that triage runs may live
# ---------------------------------------------------------------------------
#: Directories holding targets this server may execute, separated by os.pathsep, when the server
#: runs STANDALONE (from Claude Code, say): set it in the server's `env` block (.mcp.json). Under
#: ReTrace's host it is not read: HOST_ROOTS_ENV is.
TARGET_ROOTS_ENV = "REFORGE_TARGET_ROOTS"
#: Set by ReTrace's host when it starts this server (`mcp_host.server_env`): the workspace FIRST,
#: then `external_roots`, resolved, separated by os.pathsep. Its presence, even empty, makes the
#: server host-launched: these are then its only roots (narrowed per call to the roots the host's
#: record lists, so a root removed from the settings stops at once), a run needs the host's
#: record of the file, and without a record nothing inside the workspace (its first entry) is
#: used.
HOST_ROOTS_ENV = "RETRACE_ALLOWED_ROOTS"
#: The key of the host's per-call record in the request's `_meta` (`mcp_host.CALL_META_KEY`).
HOST_META_KEY = "retrace/call"
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def host_launched() -> bool:
    """Whether ReTrace's host started this server (HOST_ROOTS_ENV is in the environment)."""
    return HOST_ROOTS_ENV in os.environ


def host_record() -> dict[str, Any] | None:
    """The host's record for the call being served (its `_meta`), or None: no request in progress
    (a direct Python call), or a client that sent none. Only ReTrace's host sends one; a tool
    argument cannot stand in for it."""
    try:
        from mcp.server.lowlevel.server import request_ctx

        meta = request_ctx.get().meta
    except (LookupError, ImportError, AttributeError):
        return None
    extra = getattr(meta, "model_extra", None) or {}
    record = extra.get(HOST_META_KEY)
    return record if isinstance(record, dict) else None


def _retrace_roots() -> list[str]:
    """ReTrace's project workspace and its configured `external_roots`, when reforge is importable.

    The server also runs standalone (from Claude Code, say), where reforge may be absent; the
    environment variable is then the only source, and that is fine.
    """
    try:
        from _reforge_locator import ensure_reforge

        root, _tried = ensure_reforge(settings=True)       # the workspace is a setting
        if not root:
            return []
        from reforge import workspace
    except SystemExit:
        # Only around the import: ReTrace refuses to load an unreadable settings.json by raising
        # SystemExit there. Fail closed: only the roots in this server's environment remain.
        # (frida's SIGTERM handler ends the process with os._exit, which nothing can swallow.)
        return []
    except Exception:  # noqa: BLE001 - a broken reforge must not take the server down
        return []
    try:
        return [str(workspace.workspace_dir())] + [str(p) for p in workspace.allowed_roots()]
    except Exception:  # noqa: BLE001 - a broken reforge must not take the server down
        return []


def _real(path: str) -> str:
    return os.path.realpath(os.path.expanduser(path))


def _within(path: str, root: str) -> bool:
    try:
        return os.path.commonpath([path, root]) == root
    except ValueError:              # different drives on Windows
        return False


def _too_broad(root: str) -> bool:
    """A root that would let triage run a system program or anything in the user's home.

    A root may not be a filesystem root, the home directory or anything above it, or a system
    directory or anything above or inside one. Install folders (Program Files, /Applications,
    /Library) may not be roots themselves, but a product folder inside them may: that is where an
    installed target lives. The rule is `_toolpath.too_broad`, shared with the tool lookup.
    """
    return _shared_too_broad(root)


#: Shared temporary folders: anyone on the machine can place a file there.
_SHARED_TEMP = ["/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp", "/private/var",
                os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Temp")]


def _world_writable(root: str) -> bool:
    """A shared temp folder (or one above it), or a folder any user may write to."""
    for d in _SHARED_TEMP:
        if d and os.path.isabs(d) and _within(_real(d), root):
            return True
    if IS_WIN:
        return False
    try:
        return bool(os.stat(root).st_mode & stat.S_IWOTH)
    except OSError:
        return True


#: File systems that are case-insensitive by default: a spelling that differs only in case names
#: the same directory, so a check that DENIES compares case-folded spellings too.
_FOLD_CASE = sys.platform == "darwin" or IS_WIN


def _norm(path: str) -> str:
    path = os.path.normcase(path)
    return path.casefold() if _FOLD_CASE else path


def _same_dir(a: str, b: str) -> bool:
    """`a` and `b` are the same existing file or directory (device and inode)."""
    try:
        sa, sb = os.stat(a), os.stat(b)
    except (OSError, ValueError):
        return False
    return (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino)


def _inside(path: str, root: str) -> bool:
    """`path` is `root` or under it, by spelling or by file identity (an existing ancestor of
    `path` is `root`: a case variant on a case-insensitive file system). For allow decisions."""
    if _within(path, root):
        return True
    cur = path
    while True:
        if _same_dir(cur, root):
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            return False
        cur = parent


def _maybe_inside(path: str, root: str) -> bool:
    """`_inside`, or inside by a case-folded spelling: for deny decisions, where a case variant
    that may not exist yet (an output folder) must count as inside."""
    return _inside(path, root) or _within(_norm(path), _norm(root))


def _workspace() -> str:
    """The workspace this server's roots were built around, resolved, or "": the host's record,
    else the host's first root, else reforge's own workspace when it runs standalone."""
    record = host_record()
    if record and isinstance(record.get("workspace"), str) and record["workspace"]:
        return _real(record["workspace"])
    if host_launched():
        first = os.environ.get(HOST_ROOTS_ENV, "").split(os.pathsep)[0].strip()
        return _real(first) if first and os.path.isabs(first) else ""
    roots = _retrace_roots()
    return _real(roots[0]) if roots else ""


def target_roots(include_rejected: bool = False):
    """Resolved, absolute directories a target and its inputs must be inside.

    Relative entries are ignored: an allow-list that means something different depending on the
    server's cwd is no allow-list. Entries that are too broad (`_too_broad`) are dropped; with
    include_rejected=True the dropped ones are returned as well, for the refusal message."""
    current = None
    if host_launched():
        # The host's roots and nothing else: not the catalogue's REFORGE_TARGET_ROOTS, not this
        # server's own reading of reforge's settings (W25-4 follow-up 1). A record that lists the
        # host's roots now narrows them: a root removed since this server started is gone.
        raw = [p.strip() for p in os.environ.get(HOST_ROOTS_ENV, "").split(os.pathsep)]
        sources = [p for p in raw if p]
        record = host_record()
        if record and "roots" in record:
            listed = record["roots"] if isinstance(record["roots"], list) else []
            current = {_norm(_real(r)) for r in listed if isinstance(r, str) and r}
    else:
        raw = [p.strip() for p in os.environ.get(TARGET_ROOTS_ENV, "").split(os.pathsep)]
        sources = [os.path.expanduser(p) for p in raw if p] + _retrace_roots()
    ws = _workspace()
    out: list[str] = []
    rejected: list[str] = []
    for entry in sources:
        if not os.path.isabs(entry):
            continue
        real = os.path.realpath(entry)
        if not os.path.isdir(real) or real in out or real in rejected:
            continue
        if current is not None and _norm(real) not in current:
            continue
        # A root above the workspace would hold every project at once.
        holds_ws = bool(ws) and not _same_dir(real, ws) and _maybe_inside(ws, real)
        (rejected if holds_ws or _too_broad(real) or _world_writable(real) else out).append(real)
    return (out, rejected) if include_rejected else out


def _outside(path: str, what: str, purpose: str = "triage") -> str:
    roots, rejected = target_roots(include_rejected=True)
    where = ", ".join(roots) if roots else "none configured"
    ignored = (f" Ignored as too broad, shared, world-writable or holding the workspace: "
               f"{', '.join(rejected)}."
               if rejected else "")
    if purpose == "triage":
        why = ("Triage runs the target on its inputs, so the target, the crash files and any "
               "output folder must sit with the assessed target.")
    elif purpose == "corpus":
        why = ("Corpus tools read only the assessed target's own inputs, so the corpus folder "
               "must sit with the project.")
    else:
        why = (f"{purpose[:1].upper()}{purpose[1:]} runs only the assessed target, so it must "
               "sit with the project.")
    if host_launched():
        fix = ("Upload it to the ReTrace project, or add its folder to external_roots in "
               "ReTrace's settings and restart this server from the Servers panel.")
    else:
        fix = ("Upload it to the ReTrace project, add its folder to external_roots in ReTrace's "
               f"settings, or set {TARGET_ROOTS_ENV} in this server's env to the folder that "
               "holds it.")
    return (f"refused: {what} {path} is outside the directories this server may use ({where})."
            f"{ignored} {why} {fix}")


def _same_path(a: str, b: str) -> bool:
    """The same location: equal resolved spellings, or the same file (a case variant)."""
    try:
        ra, rb = _real(a), _real(b)
    except (TypeError, ValueError):
        return False
    return os.path.normcase(ra) == os.path.normcase(rb) or (
        os.path.dirname(ra) != ra and _same_dir(os.path.dirname(ra), os.path.dirname(rb))
        and _norm(os.path.basename(ra)) == _norm(os.path.basename(rb)) and _same_dir(ra, rb))


def _other_project(real: str, what: str) -> str:
    """"" unless `real` is inside the workspace and the call is not scoped to the project that
    holds it: outside the project directory the host's record names, and not the target the
    operator chose. Fail closed: host-launched, a call with no record, or a record with no
    project directory, uses nothing inside the workspace (the host's first root). Compared by
    file identity and, for the workspace, by case-folded spelling too (macOS, Windows)."""
    record = host_record()
    if not record and not host_launched():
        return ""                                # standalone, no record: the roots decide
    ws = _workspace()
    if not ws or not _maybe_inside(real, ws):
        return ""
    own = (record or {}).get("project_dir")
    if isinstance(own, str) and own and _inside(real, _real(own)):
        return ""
    target = (record or {}).get("target")
    if isinstance(target, str) and target and _same_path(real, target):
        return ""
    return (f"refused: {what} {real} is in another project's workspace directory, or is the "
            "workspace itself. A call may only use this project's own files (its target and its "
            "artifacts). Nothing was run.")


def confine_path(path: str, what: str, purpose: str = "triage") -> tuple[str | None, str]:
    """(resolved path, "") when `path` is inside a target root, else (None, why). The path need
    not exist yet (an output folder); links in the existing part are resolved first."""
    if not path:
        return None, f"{what} not given"
    # A network (UNC) or object-manager path is refused before anything touches it: resolving
    # or opening one sends this machine's Windows credentials to the host it names.
    try:
        refuse_network_path(path, what)
    except ToolError as e:
        return None, str(e)
    real = _real(path)
    if any(_inside(real, root) for root in target_roots()):
        foreign = _other_project(real, what)
        return (None, foreign) if foreign else (real, "")
    return None, _outside(path, what, purpose)


def run_identity_refusal(real: str, digest: str, purpose: str = "triage") -> str:
    """"" when the file about to run is the one the host's record names, else why not.

    Host-launched, a call that runs a file must carry the host's record of it (`run_file`: the
    path the host confined and the SHA-256 the operator approved). `digest` is the hash
    `run_file_digest` read through one descriptor whose stat is the checked one; any difference
    in path or hash refuses the run: the file changed between the approval and the run (TOCTOU),
    or the call did not come through the host's gate. Standalone, a record is checked when a
    client sends one, and not required."""
    record = host_record()
    expected = record.get("run_file") if record else None
    if not isinstance(expected, dict):
        if host_launched():
            return (f"refused: ReTrace's host did not send the identity of {real} with this call, "
                    "so the file the operator approved cannot be matched to the file that would "
                    f"run. Nothing was run. The host sends it only for a file it can read inside "
                    "this project's roots: pass the project's target (or a file in this "
                    "project's workspace or external_roots) by its absolute path.")
        return ""
    path, want = expected.get("path"), str(expected.get("sha256") or "").lower()
    if not isinstance(path, str) or not _SHA256_HEX.fullmatch(want):
        return ("refused: the host's record of the run file is malformed (no path or no SHA-256); "
                "nothing was run.")
    if not _same_path(real, path):
        return (f"refused: {real} is not the file the operator approved ({path}); nothing was "
                "run. Call the tool again with the approved path.")
    mine, digest = digest, want
    if not mine:
        return f"refused: the SHA-256 of {real} could not be read; nothing was run."
    if mine != digest:
        return (f"refused: {real} is not the file the operator approved: its SHA-256 is now "
                f"{mine[:16]}…, the approved file's was {digest[:16]}…. It changed after the "
                f"approval; nothing was run. Ask for {purpose} again so the operator sees the "
                "file as it is now.")
    return ""


def expected_sha256() -> str:
    """The SHA-256 the host's record expects of the run file, or ""."""
    record = host_record()
    expected = record.get("run_file") if record else None
    digest = str((expected or {}).get("sha256") or "").lower() if isinstance(expected, dict) \
        else ""
    return digest if _SHA256_HEX.fullmatch(digest) else ""


#: Leading bytes of a native executable: PE, ELF, Mach-O (both byte orders, 32/64-bit, fat).
_EXEC_MAGIC = (b"MZ", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf",
               b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
#: Extensions Windows hands to an interpreter whatever the file starts with.
_SCRIPT_EXT = {".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
               ".hta", ".msc", ".sh", ".py", ".pl", ".rb", ".lnk", ".url"}


def confine_binary(binary: str, purpose: str = "triage") -> tuple[str | None, str]:
    """(resolved path, "") when `binary` may be executed, else (None, why and what to do).
    See `confine_binary_stat`."""
    real, refused, _st = confine_binary_stat(binary, purpose)
    return real, refused


def run_file_digest(real: str, key) -> tuple[str, str]:
    """(SHA-256, "") of the checked run file when the call needs it (host-launched, or a record
    of the file was sent), ("", "") when it does not, ("", why) when it cannot be read as the
    checked file. Read through one descriptor (`hash_regular_file`: no final link followed, no
    FIFO blocking, a regular file whose stat equals `key`, the checked one, before and after the
    hash), so the hash is of the file that was checked, not of whatever the path names now."""
    record = host_record()
    if not host_launched() and not (record and isinstance(record.get("run_file"), dict)):
        return "", ""
    digest, why = hash_regular_file(real, key)
    if why:
        return "", (f"refused: {real} changed after it was checked, or cannot be read as the "
                    f"checked file ({why}); nothing was run. Run the call again; if this "
                    "repeats, something is replacing files in the target folder.")
    return digest, ""


def confine_binary_stat(binary: str, purpose: str = "triage"
                        ) -> tuple[str | None, str, os.stat_result | None]:
    """(resolved path, "", the stat the checks were made on) when `binary` may be executed, else
    (None, why and what to do, None). A caller that runs the file later compares `file_key` of
    that stat with the file at run time, so the file checked is the file run.

    Triage executes the binary it is given. Without this check the model, or text planted in the
    target and echoed by the model, could pass `/bin/sh` or `cmd.exe` with an argument template
    and run any command on the analyst's machine. Accepted only: a native executable (PE, ELF or
    Mach-O magic, no script extension) inside the project workspace or a configured target root.
    Symlinks are resolved first, and the RESOLVED path is the one executed, so a link inside a
    root cannot point the run elsewhere. `purpose` names the caller in the refusals ("triage",
    "frida"), so another server reusing this check does not explain itself as triage.
    """
    point = ("Point triage at the program that parses the input." if purpose == "triage"
             else f"Point {purpose} at the target program itself.")
    # Confined BEFORE anything says whether the file exists: a path outside the roots gets the
    # refusal and nothing else, never "not found" (an existence oracle).
    real, refused = confine_path(binary, "binary", purpose)
    if refused:
        return None, refused, None
    if not os.path.isfile(real):
        return None, f"binary not found: {one_line(binary)}", None
    if os.path.splitext(real)[1].lower() in _SCRIPT_EXT:
        return None, (f"refused: {binary} is a script; {purpose} runs native executables only "
                      f"(PE, ELF, Mach-O). {point}"), None
    for name in {os.path.basename(binary), os.path.basename(real)}:
        if _INTERPRETER.fullmatch(name.lower()):
            return None, (f"refused: {name} is an interpreter or launcher, which runs whatever "
                          f"its arguments say. {point} If this file IS the product under "
                          f"assessment (a vendor's own build of {name}, say), copy it under "
                          "another name inside the target root and point at the copy: the name "
                          "check guards against a model steered into running a system tool, "
                          "not against the target itself."), None
    # Every check below reads ONE open file: its fstat, its header, its signature, its hash. A
    # file swapped in at the path between two checks cannot pass half of them.
    try:
        fh = _open_binary(real)
    except OSError as e:
        return None, f"cannot open {binary}: {e}", None
    with fh:
        why, st = _judge_open_binary(binary, real, fh, point)
    return (None, why, None) if why else (real, "", st)


def _hash_open(fh) -> str:
    """SHA-256 of an open file, from its start."""
    fh.seek(0)
    h = hashlib.sha256()
    for chunk in iter(lambda: fh.read(1 << 20), b""):
        h.update(chunk)
    return h.hexdigest()


def hash_regular_file(path: str, key=None) -> tuple[str, str]:
    """(sha256, "") of the regular file at `path`, read through one descriptor (no final link
    followed, no FIFO blocking) whose stat equals `key` (when given) before the hash and is
    unchanged after it; else ("", why)."""
    digest, _st, why = hash_open_file(path, key)
    return digest, why


def hash_open_file(path: str, key=None) -> tuple[str, os.stat_result | None, str]:
    """`hash_regular_file`, with the stat of the descriptor that was hashed: (sha256, fstat,
    "") or ("", None, why). A caller that compares the file with another takes its size and
    identity from here, never from a stat of the path (another call, maybe another file)."""
    try:
        fh = _open_binary(path)
    except OSError as e:
        return "", None, f"cannot open {path}: {e}"
    with fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            return "", None, f"{path} is not a regular file."
        if key is not None and file_key(st) != tuple(key):
            return "", None, f"{path} is not the file that was checked."
        digest = _hash_open(fh)
        if file_key(os.fstat(fh.fileno())) != file_key(st):
            return "", None, f"{path} changed while it was being hashed."
    return digest, st, ""


def _open_binary(path: str):
    """The binary opened for the checks: read-only, never through a final symbolic link, never
    blocking on a FIFO swapped in at the path."""
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_BINARY", 0))
    return os.fdopen(os.open(path, flags), "rb")


def _judge_open_binary(binary: str, real: str, fh, point: str
                       ) -> tuple[str, os.stat_result | None]:
    """("", fstat) when the open file may run, else (why, None)."""
    st = os.fstat(fh.fileno())
    if not stat.S_ISREG(st.st_mode):
        return f"refused: {binary} is not a regular file.", None
    head = fh.read(4)
    if not head.startswith(_EXEC_MAGIC):
        return (f"refused: {binary} is not a native executable (no PE, ELF or Mach-O header). "
                "Scripts and data files are not run."), None
    signature, problem = macho_check(fh, st.st_size)
    if problem:
        return (f"refused: {binary} is a Mach-O file this server cannot judge: {problem}. A "
                "file whose architectures or code signature cannot be read is not run."), None
    if signature and signature.get("platform"):
        return (f"refused: {binary} is an Apple platform binary (its code signature, identifier "
                f"{signature.get('identifier') or '?'}, marks it part of macOS): a system "
                f"program, not the assessed target. {point}"), None
    twin = interpreter_twin(real, st.st_size, fh=fh)
    if twin:
        return (f"refused: {binary} has the same contents as the interpreter {twin} (SHA-256 "
                f"match): renamed, it still runs whatever its arguments say. {point}"), None
    if st.st_nlink > 1:
        return (f"refused: {binary} has {st.st_nlink} hard links, so it may be a system program "
                "linked into the folder. Copy the target in instead."), None
    if not IS_WIN and hasattr(os, "getuid") and st.st_uid != os.getuid():
        return (f"refused: {binary} is not owned by the current user. Copy the target into the "
                "project workspace (or a target root you own) and run that copy."), None
    return "", st


def file_key(st: os.stat_result) -> tuple[int, int, int, int, int]:
    """(device, inode, size, mtime, ctime) of a stat: a replaced file has another inode, a file
    rewritten in place another size, mtime or ctime (ctime cannot be set back by the writer).
    On Windows ctime is 0: there `st_ctime` is the creation time (deprecated since Python 3.12,
    and changing meaning), not a change time, so it adds nothing a writer could not also set."""
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, 0 if IS_WIN else st.st_ctime_ns)


def unchanged(path: str, key: tuple[int, int, int, int, int] | None) -> bool:
    """Whether `path` is still the file `key` was taken from. The path is opened as the checks
    opened it (`_open_binary`: no final link followed, no FIFO blocking) and its fstat compared,
    like with like: every key is taken from an fstat, and on Windows `os.stat` by path and
    `fstat` of a handle disagree, so a path stat refused every spawn there."""
    if key is None or not path:
        return False
    try:
        with _open_binary(path) as fh:
            return file_key(os.fstat(fh.fileno())) == tuple(key)
    except (OSError, ValueError):
        return False


def _still_the_checked_binary(binary: str, key) -> None:
    """Raise unless `binary` is still the file confine_binary_stat checked. Called right before
    each run: the window between the check and the run shrinks to the exec itself."""
    if not unchanged(binary, key):
        raise ToolError(f"refused: {binary} changed after it was checked (another file, or the "
                        "same file rewritten); nothing was run. Calling again will not help: "
                        "something is replacing files in the target folder. Tell the operator: "
                        "the target folder should be one only they can write.")


# --------------------------------------------------------------------------- code signatures
_LC_CODE_SIGNATURE = 0x1D
_CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
_CSMAGIC_CODEDIRECTORY = 0xFADE0C02
_CS_MAX = 4 * 1024 * 1024          # the most of a signature or load-command area read
#: The most architectures a fat file may declare. Real ones carry two or three; past this the
#: file is refused rather than partly read (a slice not read is a slice not judged).
_MAX_ARCHS = 64
_CPU_ARM64 = 0x0100000C
_THIN_MAGIC = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce")
#: Apple silicon runs no unsigned arm64 code, so on a Mac such a slice is not a target as built.
_IS_MAC = sys.platform == "darwin"


class _MachOProblem(Exception):
    """A Mach-O whose slices or signature cannot be read: refused, never taken as unsigned."""


def _macho_slices(fh, size: int) -> list[tuple[int, int]]:
    """(offset, size) of each Mach-O image in a thin or fat file; [] when it is neither. Raises
    _MachOProblem for a fat header this parser cannot account for in full."""
    fh.seek(0)
    head = fh.read(8)
    if len(head) < 8:
        return []
    magic = int.from_bytes(head[:4], "big")
    if magic in (0xCAFEBABE, 0xCAFEBABF):                 # fat (also a Java class's magic)
        count = int.from_bytes(head[4:8], "big")
        if not 0 < count <= _MAX_ARCHS:
            raise _MachOProblem(f"its fat header declares {count} architectures (1 to "
                                f"{_MAX_ARCHS} are read)")
        entry = 20 if magic == 0xCAFEBABE else 32
        table = fh.read(count * entry)
        if len(table) < count * entry:
            raise _MachOProblem("its fat header is truncated")
        slices = []
        for i in range(count):
            rec = table[i * entry:(i + 1) * entry]
            off = int.from_bytes(rec[8:12] if entry == 20 else rec[8:16], "big")
            length = int.from_bytes(rec[12:16] if entry == 20 else rec[16:24], "big")
            if off <= 0 or length <= 0 or off + length > size:
                raise _MachOProblem(f"architecture {i + 1} lies outside the file")
            fh.seek(off)
            if fh.read(4) not in _THIN_MAGIC:
                raise _MachOProblem(f"architecture {i + 1} is not a Mach-O image")
            slices.append((off, length))
        return slices
    if head[:4] in _THIN_MAGIC:
        return [(0, size)]
    return []


def _slice_signature(fh, base: int, size: int) -> dict[str, Any]:
    """{signed, cputype, platform, identifier, team_id} of one Mach-O image. Raises
    _MachOProblem when its load commands or its signature do not parse."""
    fh.seek(base)
    hdr = fh.read(32)
    if len(hdr) < 28:
        raise _MachOProblem("its Mach-O header is truncated")
    order = "little" if hdr[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") else "big"
    is64 = hdr[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    cputype = int.from_bytes(hdr[4:8], order)
    ncmds = int.from_bytes(hdr[16:20], order)
    sizeofcmds = int.from_bytes(hdr[20:24], order)
    if ncmds > 4096 or sizeofcmds > _CS_MAX:
        raise _MachOProblem("its load commands are larger than any real program's")
    fh.seek(base + (32 if is64 else 28))
    cmds = fh.read(sizeofcmds)
    if len(cmds) < sizeofcmds:
        raise _MachOProblem("its load commands are truncated")
    pos = 0
    for _ in range(ncmds):
        if pos + 8 > len(cmds):
            raise _MachOProblem("its load commands are truncated")
        cmd = int.from_bytes(cmds[pos:pos + 4], order)
        cmdsize = int.from_bytes(cmds[pos + 4:pos + 8], order)
        if cmdsize < 8 or pos + cmdsize > len(cmds):
            raise _MachOProblem("a load command has an impossible size")
        if cmd == _LC_CODE_SIGNATURE:
            if cmdsize < 16:
                raise _MachOProblem("its code-signature command is truncated")
            dataoff = int.from_bytes(cmds[pos + 8:pos + 12], order)
            datasize = int.from_bytes(cmds[pos + 12:pos + 16], order)
            if datasize > _CS_MAX or base + dataoff + datasize > size:
                raise _MachOProblem("its code signature lies outside the file")
            fh.seek(base + dataoff)
            parsed = _parse_superblob(fh.read(datasize))
            if parsed is None:
                raise _MachOProblem("its code signature does not parse")
            return {"signed": True, "cputype": cputype, **parsed}
        pos += cmdsize
    return {"signed": False, "cputype": cputype, "platform": 0, "identifier": "", "team_id": ""}


def _parse_superblob(blob: bytes) -> dict[str, Any] | None:
    def u32(off: int) -> int:
        return int.from_bytes(blob[off:off + 4], "big") if off + 4 <= len(blob) else -1

    if u32(0) != _CSMAGIC_EMBEDDED_SIGNATURE:
        return None
    count = u32(8)
    if not 0 <= count <= 64:
        return None
    for i in range(count):
        slot, off = u32(12 + 8 * i), u32(16 + 8 * i)
        if slot != 0 or off < 0 or u32(off) != _CSMAGIC_CODEDIRECTORY:
            continue          # slot 0 is the CodeDirectory
        cd = blob[off:]
        if len(cd) < 44:
            return None
        version = int.from_bytes(cd[8:12], "big")
        ident_off = int.from_bytes(cd[20:24], "big")
        team_off = int.from_bytes(cd[48:52], "big") if version >= 0x20200 and len(cd) >= 52 else 0
        return {"platform": cd[38], "identifier": _cstr(cd, ident_off),
                "team_id": _cstr(cd, team_off)}
    return None


def _cstr(data: bytes, offset: int) -> str:
    """The NUL-terminated ASCII string at `offset` (at most 256 bytes), "" when out of range."""
    if not 0 < offset < len(data):
        return ""
    end = data.find(b"\x00", offset, offset + 256)
    return data[offset:end if end > 0 else offset + 256].decode("ascii", "replace")


def macho_check(fh, size: int) -> tuple[dict[str, Any] | None, str]:
    """(signature, "") of an open Mach-O file, read in-process (nothing is executed, not even
    codesign); (None, "") for a file that is not Mach-O or carries no signature; (None, why) for
    one that must be refused because it cannot be judged: slices or a signature that do not
    parse, more than _MAX_ARCHS architectures, or on a Mac an unsigned arm64 slice. The
    signature is {"platform": the CodeDirectory platform byte (non-zero for Apple's own OS
    binaries), "identifier", "team_id"}; a platform slice wins over the others."""
    try:
        slices = _macho_slices(fh, size)
        found: dict[str, Any] | None = None
        for base, _length in slices:
            sig = _slice_signature(fh, base, size)
            if not sig["signed"]:
                if _IS_MAC and sig["cputype"] == _CPU_ARM64:
                    return None, ("it has an unsigned arm64 slice, which Apple silicon does not "
                                  "run; re-sign the target (`codesign -s - <file>`) if it is "
                                  "yours")
                continue
            if found is None or sig.get("platform"):
                found = sig
    except _MachOProblem as exc:
        return None, str(exc)
    except (OSError, ValueError) as exc:
        return None, f"it cannot be read ({exc})"
    if found is None:
        return None, ""
    return {k: found[k] for k in ("platform", "identifier", "team_id")}, ""


def macho_signature(path: str) -> dict[str, Any] | None:
    """The embedded code signature of a Mach-O file (see `macho_check`), or None for a file that
    is not Mach-O, is unsigned, or cannot be judged."""
    try:
        with open(path, "rb") as fh:
            signature, _problem = macho_check(fh, os.fstat(fh.fileno()).st_size)
            return signature
    except OSError:
        return None


#: Interpreters and launchers: native executables that run whatever their arguments name.
_INTERPRETER = re.compile(
    r"(python[\d.]*[tw]?(-\w+)?|pyw?|pypy[\d.]*|node(js)?|deno|bun|java\w*|jjs|jrunscript"
    r"|perl[\d.]*|wperl|ruby[\d.]*|rubyw|php[\d.]*|lua[\d.]*|tclsh[\d.]*t?|wish[\d.]*t?"
    r"|rscript|julia|dotnet|osascript|autoit3|env|bash|sh|ash|hush|zsh|dash|ksh|csh|tcsh|fish"
    r"|busybox[\w.-]*|toybox|awk|gawk|mawk|nawk|sed|git|ssh|gdb|lldb|sqlite3|wsl"
    r"|pwsh|powershell(_ise)?|cmd|wscript|cscript|mshta|rundll32|regsvr32|msiexec"
    # Launchers: they run the program their arguments name (POSIX, macOS).
    r"|arch|nohup|xargs|find|nice|renice|time|timeout|script|xcrun|expect|unbuffer|stdbuf"
    r"|setsid|taskset|ionice|chroot|flock|watch|parallel|caffeinate|open|launchctl|sudo|doas"
    r"|su|strace|ltrace|valgrind|make|gmake|vim?|nvim|ex|view|emacs|less|more|man|jsc"
    # Windows proxy-execution binaries (LOLBins).
    r"|forfiles|pcalua|msbuild|cmstp|installutil|regasm|regsvcs|mavinject|wmic|schtasks"
    r"|explorer|conhost|hh|control|odbcconf|msxsl|presentationhost|ieexec|runonce|scriptrunner"
    r"|syncappvpublishingserver|wt|bitsadmin|certutil|msdt|infdefaultinstall|appvlp|ftp"
    r"|runscripthelper|dnscmd|diskshadow|esentutl|extexport|register-cimprovider|msconfig"
    # Tools whose options run a command (tar --to-command, rsync -e, zip -TT, scp -S, ...).
    r"|g?tar|bsdtar|rsync|zip|scp|sftp|tmux|screen|systemd-run|pkexec|runuser|crontab|at"
    r"|batch|ed|busctl|dbus-send|nsenter|unshare|xdg-open|gio|run-parts|start-stop-daemon)"
    r"(\.exe)?", re.IGNORECASE)

#: Folders searched for interpreters besides PATH: the MCP SDK may start this server with a short
#: PATH, and a copy of /bin/sh is still /bin/sh whatever PATH says.
_SYSTEM_BIN = ["/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin", "/sbin", "/usr/sbin",
               os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32"),
               os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32",
                            "WindowsPowerShell", "v1.0"),
               os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                            "Microsoft.NET", "Framework64", "v4.0.30319")]
#: Interpreters that live off PATH (globs): the python.org and Command Line Tools frameworks and
#: their Python.app, Xcode's tools, JavaScriptCore's jsc, and the running interpreter's prefix.
_EXTRA_BIN_GLOBS = [
    "/Library/Frameworks/Python.framework/Versions/*/bin",
    "/Library/Frameworks/Python.framework/Versions/*/Resources/Python.app/Contents/MacOS",
    "/Library/Developer/CommandLineTools/usr/bin",
    "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/*/bin",
    "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/*/"
    "Resources/Python.app/Contents/MacOS",
    "/Applications/Xcode*.app/Contents/Developer/usr/bin",
    "/System/Library/Frameworks/JavaScriptCore.framework/Versions/*/Helpers",
    "/System/Library/Frameworks/JavaScriptCore.framework/Helpers",
    os.path.join(sys.base_prefix, "bin"),
    os.path.join(sys.base_prefix, "Resources", "Python.app", "Contents", "MacOS"),
]
#: (resolved path, size, mtime_ns) -> SHA-256 of an interpreter. An interpreter is hashed once per
#: version on disk, and only when a candidate has its exact size.
_INTERPRETER_SHA: dict[tuple[str, int, int], str] = {}
#: The last folder listing and when it was made: frida_list_processes confines every process it
#: sees, and one listing serves them all.
_INTERPRETER_LIST: list[Any] = [0.0, {}]
_INTERPRETER_LIST_TTL = 10.0


def _interpreters_by_size() -> dict[int, list[tuple[str, int]]]:
    """size -> [(resolved path, mtime_ns)] of every interpreter or launcher (by `_INTERPRETER`
    name) found on PATH, in the usual system folders, and the interpreter running this server.
    Listing a folder and stat-ing the few matching names is cheap; nothing is hashed here."""
    made, listing = _INTERPRETER_LIST
    if listing and time.monotonic() - made < _INTERPRETER_LIST_TTL:
        return listing
    listing = _list_interpreters()
    _INTERPRETER_LIST[:] = [time.monotonic(), listing]
    return listing


def _list_interpreters() -> dict[int, list[tuple[str, int]]]:
    import glob

    extra = [d for pattern in _EXTRA_BIN_GLOBS for d in sorted(glob.glob(pattern))[:16]]
    dirs = [d for d in os.environ.get("PATH", "").split(os.pathsep) if d] + _SYSTEM_BIN + extra
    paths = [sys.executable] if sys.executable else []
    seen_dirs = set()
    for d in dirs:
        if not os.path.isabs(d):
            continue
        real_dir = _real(d)
        if real_dir in seen_dirs:
            continue
        seen_dirs.add(real_dir)
        try:
            with os.scandir(real_dir) as entries:
                paths.extend(e.path for e in entries if _INTERPRETER.fullmatch(e.name.lower()))
        except OSError:
            continue
    out: dict[int, list[tuple[str, int]]] = defaultdict(list)
    seen = set()
    for p in paths:
        real = _real(p)
        if real in seen:
            continue
        seen.add(real)
        try:
            st = os.stat(real)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            out[st.st_size].append((real, st.st_mtime_ns))
    return out


def interpreter_twin(real: str, size: int, fh=None) -> str:
    """The interpreter whose contents equal the file `real` (of `size` bytes), else "".

    The name check above stops `python3` and `sh.exe`; a copy of /bin/sh renamed `parser` in the
    workspace has a native header, one link and the user as owner, and passed every check. Its
    bytes are still the interpreter's. Only interpreters of the same size are hashed, and their
    hashes are cached, so a target with no same-size interpreter is never read here. A modified
    copy (one byte patched) is not caught: the name check and the target roots remain the guard
    for that."""
    same = _interpreters_by_size().get(size) or []
    if not same:
        return ""
    try:
        if fh is not None:                     # the file the other checks read, not the path
            fh.seek(0)
            h = hashlib.sha256()
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
            mine = h.hexdigest()
        else:
            mine = _sha(real)
    except OSError:
        return ""
    for path, mtime in same:
        key = (path, size, mtime)
        theirs = _INTERPRETER_SHA.get(key)
        if theirs is None:
            try:
                theirs = _INTERPRETER_SHA[key] = _sha(path)
            except OSError:
                continue
        if theirs == mine:
            return path
    return ""


#: cmd.exe metacharacters. The argv is passed without a shell, but on Windows a program may hand
#: its command line to cmd, and none of these belong in a fuzzing argument template.
_WIN_METACHARS = set("&|<>^%")


def check_args_template(args_template: str) -> str:
    """"" when the template is acceptable, else why not."""
    if IS_WIN and _WIN_METACHARS & set(args_template or ""):
        return ("refused: args_template contains a cmd.exe metacharacter (& | < > ^ %). Use @@ "
                "for the input file and plain arguments only.")
    return ""


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Crash classification
# ---------------------------------------------------------------------------
# Heuristics adapted from the classic !exploitable / CERT triage rules.
SIGNALS = {
    "SIGSEGV": "invalid memory access",
    "SIGBUS": "misaligned access or invalid mapping",
    "SIGFPE": "arithmetic error",
    "SIGABRT": "abort (often an assert or internal corruption detection)",
    "SIGILL": "illegal instruction (often corrupted control flow)",
}

ASAN_CLASSES = {
    "heap-buffer-overflow": ("high", "CWE-122", "heap overflow: a write or read beyond "
                                                "the bounds of an allocation"),
    "stack-buffer-overflow": ("critical", "CWE-121", "stack overflow: potential control "
                                                     "of the execution flow"),
    "global-buffer-overflow": ("high", "CWE-120", "overflow on a global buffer"),
    "heap-use-after-free": ("critical", "CWE-416", "use-after-free: a powerful primitive, often "
                                                   "exploitable"),
    "double-free": ("high", "CWE-415", "double free: corruption of the allocator's metadata"),
    "stack-overflow": ("low", "CWE-674", "stack exhaustion through recursion: typically "
                                         "DoS only"),
    "attempting-free-on-address": ("high", "CWE-590", "free on an address that was not allocated"),
    "SEGV on unknown address": ("medium", "CWE-476", "invalid pointer dereference"),
    "use-after-poison": ("high", "CWE-416", "access to poisoned memory"),
    "alloc-dealloc-mismatch": ("medium", "CWE-762", "allocator/deallocator mismatch"),
    "memory leaks": ("info", "CWE-401", "memory leak: availability impact"),
    "int-divide-by-zero": ("low", "CWE-369", "division by zero"),
    "negative-size-param": ("high", "CWE-190", "negative size: probable integer overflow "
                                               "upstream"),
}


def _classify_output(text: str) -> dict[str, Any]:
    """Classify a crash from sanitizer / debugger output."""
    low = text.lower()
    for marker, (sev, cwe, desc) in ASAN_CLASSES.items():
        if marker.lower() in low:
            res = {"class": marker, "severity": sev, "cwe": cwe, "description": desc}
            # A write is materially worse than a read.
            if re.search(r"\bWRITE of size\b", text):
                res["access"] = "WRITE"
                if sev in ("medium", "high"):
                    res["severity"] = "critical" if sev == "high" else "high"
                res["note"] = "WRITE access: makes exploitability considerably worse"
            elif re.search(r"\bREAD of size\b", text):
                res["access"] = "READ"
                res["note"] = "READ access: more often an info leak or DoS than RCE"
            return res

    m = re.search(r"SIGSEGV|SIGBUS|SIGFPE|SIGABRT|SIGILL", text)
    if m:
        return {"class": m.group(0), "severity": "medium", "cwe": "CWE-119",
                "description": SIGNALS.get(m.group(0), "crash")}
    if re.search(r"0xc0000005|ACCESS_VIOLATION|Access violation", text, re.I):
        near_null = re.search(r"0x0{4,8}(?:\b|[^0-9a-f])", text)
        return {"class": "access_violation",
                "severity": "low" if near_null else "high",
                "cwe": "CWE-476" if near_null else "CWE-119",
                "description": ("null pointer dereference: typically DoS only"
                                if near_null else
                                "access violation at a non-null address: possible corruption")}
    if re.search(r"0xc0000409|STACK_BUFFER_OVERRUN|stack smashing", text, re.I):
        return {"class": "stack_cookie", "severity": "high", "cwe": "CWE-121",
                "description": "stack canary tripped: stack overflow confirmed"}
    if re.search(r"0xc0000374|heap corruption|HEAP_CORRUPTION", text, re.I):
        return {"class": "heap_corruption", "severity": "high", "cwe": "CWE-122",
                "description": "heap corruption detected by the allocator"}
    return {"class": "unknown", "severity": "info", "cwe": "",
            "description": "no recognised crash pattern in the output"}


def _stack_hash(text: str, frames: int = 5) -> str:
    """Dedup key from the top N stack frames, normalised to drop addresses and offsets.
    Two crashes with the same top frames are almost always the same bug."""
    found: list[str] = []
    for line in text.splitlines():
        m = re.search(r"#\d+\s+0x[0-9a-f]+\s+in\s+([^\s(]+)", line)          # ASAN / gdb
        if not m:
            m = re.search(r"^\s*[0-9a-f`]+\s+[0-9a-f`]+\s+(\S+!\S+)", line)  # cdb / windbg
        if m:
            fn = re.sub(r"\+0x[0-9a-f]+$", "", m.group(1))
            found.append(fn)
        if len(found) >= frames:
            break
    if not found:
        return ""
    return hashlib.sha256("|".join(found).encode()).hexdigest()[:16]


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------
#: The corpus tools read at most this many entries of the corpus folder, and hash at most this
#: many bytes in total: a folder of millions of files, or of a few huge ones, cannot hold the
#: server. Past either cap the answer says what was left out.
CORPUS_MAX_ENTRIES = 20000
CORPUS_MAX_HASH_BYTES = 256 * 1024 * 1024
#: The most bytes corpus_minimize copies to an output folder in one call (the kept files past
#: the hashing budget can be large); the files past it are named as not copied.
CORPUS_MAX_COPY_BYTES = 1024 * 1024 * 1024
#: Opens a corpus file: read-only, never through a symbolic link (the link is skipped instead),
#: never blocking on a FIFO.
_CORPUS_OPEN = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_BINARY", 0))
#: Opens (creates) a file in the output folder: never through a link, never truncating on open.
#: The open file is checked first (`_copy_corpus_file`), and truncated only then.
_OUTPUT_OPEN = (os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
_DIR_OPEN = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
#: Opens a folder on the way to a confined one (`_open_confined_dir`): never through a link,
#: and only to search it where the platform allows (Linux O_PATH: a folder the analyst may
#: cross but not list is still crossed).
_WALK_OPEN = (getattr(os, "O_PATH", os.O_RDONLY) | getattr(os, "O_DIRECTORY", 0)
              | getattr(os, "O_NOFOLLOW", 0))


def _fd_dirs_supported() -> bool:
    """Whether a folder can be listed, and files opened, created and removed, through a folder
    descriptor (POSIX; not Windows)."""
    return (os.scandir in os.supports_fd and os.open in os.supports_dir_fd
            and os.unlink in os.supports_dir_fd and os.mkdir in os.supports_dir_fd)


class _LinkOnPath(OSError):
    """A folder on the way to a confined folder is a link (or became one after the check)."""


def _walk_start(real: str) -> tuple[str, list[str]]:
    """Where `_open_confined_dir` starts and the names it then descends through: the deepest
    target root that holds `real` by spelling (its own ancestors are the operator's, and
    `confine_path` resolved it), else the file-system root."""
    best = ""
    for root in target_roots():
        if _within(real, root) and len(root) > len(best):
            best = root
    start = best or os.path.abspath(os.sep)
    rel = os.path.relpath(real, start)
    parts = [] if rel == os.curdir else [p for p in rel.split(os.sep) if p]
    if os.pardir in parts:                       # never: `real` is under `start`
        raise _LinkOnPath(f"{real} is not under {start}")
    return start, parts


def _open_confined_dir(real: str, create: bool = False) -> int:
    """A descriptor of the confined folder `real` (a resolved path `confine_path` accepted),
    opened one folder at a time from `_walk_start`, each relative to the last and never through
    a link (O_NOFOLLOW | O_DIRECTORY on every name). O_NOFOLLOW on the full path covers only its
    LAST name: a parent folder swapped for a link between the check and the open was followed
    and the descriptor pointed outside the roots. Here such a swap fails the open
    (`_LinkOnPath`), and a swap after a name was opened changes nothing (the walk holds that
    folder). `create`: missing folders are made on the way (`mkdir` relative to the parent's
    descriptor), so an output folder is never created through a link either. POSIX only."""
    start, parts = _walk_start(real)
    fd = os.open(start, _DIR_OPEN if not parts else _WALK_OPEN)
    try:
        for i, part in enumerate(parts):
            nxt = _open_step(fd, part, _DIR_OPEN if i == len(parts) - 1 else _WALK_OPEN, create)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


#: What opening a link with O_NOFOLLOW | O_DIRECTORY fails with: ELOOP (Linux, macOS), ENOTDIR
#: (O_DIRECTORY judged first), EMLINK (FreeBSD).
_LINK_ERRNOS = frozenset({errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", errno.ELOOP)})


def _open_step(fd: int, part: str, flags: int, create: bool) -> int:
    """One name of `_open_confined_dir`'s walk, opened relative to `fd`; made first when
    missing and `create`. A link (or a file) where a folder should be is `_LinkOnPath`."""
    try:
        try:
            return os.open(part, flags, dir_fd=fd)
        except FileNotFoundError:
            if not create:
                raise
            try:
                os.mkdir(part, 0o777, dir_fd=fd)
            except FileExistsError:
                pass                                 # made meanwhile: opened as any other
            return os.open(part, flags, dir_fd=fd)
    except OSError as e:
        if e.errno in _LINK_ERRNOS and not isinstance(e, _LinkOnPath):
            raise _LinkOnPath(e.errno, e.strerror, part) from e
        raise


class _LinkedFile(OSError):
    """A regular file with more than one name (a hard link): its other name may be outside the
    corpus, or outside the roots."""


class _Folder:
    """A confined folder held open by descriptor for a whole call (scan and apply), so every file
    is opened, created or removed relative to the folder that was checked, not by a path that
    could be swapped for a link in between. Where the platform has no folder descriptors
    (Windows) the resolved path is used.

    Residual (rename race): the descriptor follows the FOLDER, not its path. Someone who can
    write both inside the roots and somewhere outside them on the same file system can rename
    the open folder (or one above it) out of the roots after `_open_confined_dir` opened it;
    the rest of that call then lists, copies or removes files in the moved folder. No link is
    followed and nothing outside it is touched; the next call confines the path afresh."""

    def __init__(self, real: str, shown: str, what: str, create: bool = False):
        self.real, self.shown, self.what, self.create = real, shown, what, create
        self.fd: int | None = None

    def __enter__(self) -> _Folder:
        """Opens the folder by descriptor through `_open_confined_dir` (POSIX): one folder at a
        time from its root, never through a link, so the descriptor is the confined folder even
        when a parent folder is swapped for a link after `confine_path`. `create` makes the
        missing folders on the way (an output folder). Where the platform has no folder
        descriptors (Windows) the resolved path is used, after `os.makedirs` when `create`."""
        if not _fd_dirs_supported():
            if self.create:
                try:
                    os.makedirs(self.real, exist_ok=True)
                except OSError as e:
                    raise ToolError(f"cannot create the {self.what} {self.shown}: "
                                    f"{e.strerror or e}. Nothing was copied.") from e
            return self
        try:
            self.fd = _open_confined_dir(self.real, create=self.create)
        except _LinkOnPath as e:
            raise ToolError(f"refused: the {self.what} {self.shown} cannot be reached without "
                            "following a link: a name on its path is a link or a file, not a "
                            "folder, or was replaced by one after the path was checked. Nothing "
                            "was read or changed. Pass the folder's real path; if this repeats, "
                            "something is replacing folders in the target directory.") from e
        except OSError as e:
            doing = "create or open" if self.create else "open"
            raise ToolError(f"cannot {doing} the {self.what} {self.shown}: {e.strerror or e}. "
                            "Check that it is a folder (not a link to one) the analyst can "
                            "read." + (" Nothing was copied." if self.create else "")) from e
        return self

    def __exit__(self, *exc) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def identity(self) -> tuple[int, int]:
        st = os.fstat(self.fd) if self.fd is not None else os.stat(self.real)
        return st.st_dev, st.st_ino

    def open(self, name: str, flags: int, mode: int = 0o644) -> int:
        if self.fd is not None:
            return os.open(name, flags, mode, dir_fd=self.fd)
        return os.open(os.path.join(self.real, name), flags, mode)

    def lstat(self, name: str) -> os.stat_result:
        if self.fd is not None:
            return os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        return os.lstat(os.path.join(self.real, name))

    def unlink(self, name: str) -> None:
        if self.fd is not None:
            os.unlink(name, dir_fd=self.fd)
        else:
            os.remove(os.path.join(self.real, name))

    def entries(self):
        return os.scandir(self.fd if self.fd is not None else self.real)


def _corpus_file(folder: _Folder, name: str, budget: int
                 ) -> tuple[int, str, str | None, tuple[int, int]]:
    """(size, first four bytes as hex, SHA-256 or None, (device, inode)) of one corpus file, read
    through one descriptor that refuses a link. The hash is None when the file does not fit in
    `budget` bytes. Raises _LinkedFile for a file with other names (a hard link), OSError for a
    file that is not (or is no longer) a regular file."""
    with os.fdopen(folder.open(name, _CORPUS_OPEN), "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{name} is not a regular file")
        if st.st_nlink > 1:
            raise _LinkedFile(f"{name} has {st.st_nlink} names")
        ident = (st.st_dev, st.st_ino)
        head = fh.read(4)
        if st.st_size > budget:
            return st.st_size, head.hex(), None, ident
        h = hashlib.sha256(head)
        read = len(head)
        for chunk in iter(lambda: fh.read(65536), b""):
            read += len(chunk)
            if read > budget:                       # grew while being read: not hashed
                return st.st_size, head.hex(), None, ident
            h.update(chunk)
        return read, head.hex(), h.hexdigest(), ident


def _confine_folder(path: str, what: str) -> str:
    """The resolved folder, or ToolError. Confined BEFORE anything reads it or says whether it
    exists, so a path outside the roots gets the refusal and nothing else."""
    real, refused = confine_path(path, what, "corpus")
    if refused:
        raise ToolError(refused)
    if not os.path.isdir(real):
        raise ToolError(f"directory not found: {one_line(path)}. Pass the absolute path of the "
                        f"{what}.")
    return real


def _scan_corpus(folder: _Folder, max_size: int = 0) -> dict[str, Any]:
    """One bounded pass over the corpus folder's own entries (`_confine_folder` first).

    Returns {"files": [(name, size, magic, sha256 or None, (device, inode))], "links",
    "subdirs", "special", "unreadable", "truncated", "unhashed", "unhashed_bytes"}. Symbolic
    links (and junctions) and regular files with other names (hard links) are skipped, never
    read; subfolders are not walked; a file that is not regular when opened is skipped. Files
    above `max_size` bytes (when set) are measured, not hashed: they are being dropped anyway,
    and need not spend the hashing budget."""
    out: dict[str, Any] = {"files": [], "links": 0, "subdirs": 0, "special": 0,
                           "unreadable": 0, "truncated": False, "unhashed": 0,
                           "unhashed_bytes": 0}
    budget = CORPUS_MAX_HASH_BYTES
    try:
        with folder.entries() as entries:
            for seen, entry in enumerate(entries):
                if seen >= CORPUS_MAX_ENTRIES:
                    out["truncated"] = True
                    break
                try:
                    if entry.is_symlink() or getattr(entry, "is_junction", lambda: False)():
                        out["links"] += 1
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        out["subdirs" if entry.is_dir(follow_symlinks=False) else "special"] += 1
                        continue
                    over = bool(max_size) and entry.stat(follow_symlinks=False).st_size > max_size
                    size, magic, digest, ident = _corpus_file(folder, entry.name,
                                                              0 if over else budget)
                except _LinkedFile:
                    out["links"] += 1
                    continue
                except OSError:
                    out["unreadable"] += 1
                    continue
                if digest is None:
                    if not (max_size and size > max_size):
                        out["unhashed"] += 1
                        out["unhashed_bytes"] += size
                else:
                    budget -= size
                out["files"].append((entry.name, size, magic, digest, ident))
    except OSError as e:
        raise ToolError(f"cannot list the corpus folder {folder.shown}: {e.strerror or e}. "
                        "Check that the analyst can read it.") from e
    return out


def _scan_notes(scan: dict[str, Any]) -> list[str]:
    """What a scan skipped or left out, said aloud."""
    skipped = []
    if scan["links"]:
        skipped.append(f"{scan['links']} link(s), not followed (symbolic links, and files with "
                       "other names: a link may point outside the corpus)")
    if scan["subdirs"]:
        skipped.append(f"{scan['subdirs']} subfolder(s), not walked (only the folder's own "
                       "files count)")
    if scan["special"]:
        skipped.append(f"{scan['special']} special file(s) (FIFO, socket, device)")
    if scan["unreadable"]:
        skipped.append(f"{scan['unreadable']} file(s) that could not be opened")
    notes = []
    if scan["truncated"]:
        notes.append(f"⚠ stopped after {CORPUS_MAX_ENTRIES} entries: the counts cover those "
                     "only. Split the corpus into smaller folders to see the rest.")
    if skipped:
        notes.append("skipped: " + "; ".join(skipped) + ".")
    if scan["unhashed"]:
        notes.append(f"⚠ {scan['unhashed']} file(s) ({scan['unhashed_bytes'] / 1024 / 1024:.1f} "
                     f"MB) were not hashed: past the {CORPUS_MAX_HASH_BYTES // (1024 * 1024)} MB "
                     "hashing budget. Duplicates among them are not counted.")
    return notes


def _failures(verb: str, failed: list[tuple[str, str]]) -> list[str]:
    """The files an apply step could not handle, said aloud (the first few by name)."""
    if not failed:
        return []
    shown = "; ".join(f"{one_line(n, NAME_CAP)}: {why}" for n, why in failed[:5])
    more = f" (and {len(failed) - 5} more)" if len(failed) > 5 else ""
    return [f"⚠ {len(failed)} file(s) not {verb}: {shown}{more}."]


@mcp.tool()
@offload
def corpus_stats(corpus_dir: str) -> str:
    """Summarise a fuzzing corpus: file count, size distribution, exact duplicates, and the mix of
    file magics. A corpus full of duplicates or of a single size wastes fuzzing cycles.

    corpus_dir: absolute path of the corpus folder, inside the project workspace, a folder in
    ReTrace's external_roots, or REFORGE_TARGET_ROOTS (a folder elsewhere is refused). Only the
    folder's own files count: subfolders are not walked and links (symbolic, or a file with other
    names) are not followed (each is counted as skipped). At most 20000 entries are read and
    256 MB hashed; past either the answer says what it left out. Next: corpus_minimize to drop
    the duplicates."""
    real = _confine_folder(corpus_dir, "corpus folder")
    with _Folder(real, corpus_dir, "corpus folder") as folder:
        scan = _scan_corpus(folder)
    notes = _scan_notes(scan)
    files = scan["files"]
    if not files:
        return "\n".join([f"# Corpus: {one_line(corpus_dir)}", "Empty corpus: no regular files."]
                         + notes)
    hashes: dict[str, list[str]] = defaultdict(list)
    magics: Counter[str] = Counter()
    for name, _size, magic, digest, _ident in files:
        magics[magic] += 1
        if digest is not None:
            hashes[digest].append(name)
    sizes = sorted(f[1] for f in files)
    wasted = sum(len(v) - 1 for v in hashes.values() if len(v) > 1)
    unhashed = scan["unhashed"]
    lines = [f"# Corpus: {one_line(corpus_dir)}",
             f"files: {len(sizes)}  |  unique: {len(hashes)}"
             + (f" (of {len(sizes) - unhashed} hashed)" if unhashed else "")
             + f"  |  exact duplicates: {wasted}",
             f"sizes: min={sizes[0]}  median={sizes[len(sizes) // 2]}  "
             f"max={sizes[-1]}  total={sum(sizes) / 1024:.1f} KB"]
    lines += notes
    if wasted:
        lines.append(f"\n⚠ {wasted} duplicate files ({100 * wasted / len(sizes):.0f}%): "
                     "use `corpus_minimize` to remove them.")
    if sizes[-1] > 1024 * 1024:
        lines.append(f"\n⚠ largest file {sizes[-1] / 1024 / 1024:.1f} MB: large inputs "
                     "slow fuzzing down a lot. Consider trimming them.")
    lines.append("\n## Most common magic bytes")
    for magic, n in magics.most_common(8):
        lines.append(f"  {magic or '(empty)'}  ×{n}")
    if len(magics) == 1:
        lines.append("\n⚠ a single magic: the corpus covers one input type only. "
                     "More variety = more coverage.")
    return _cap("\n".join(lines))


def _copy_corpus_file(src: _Folder, dst: _Folder, name: str, ident: tuple[int, int],
                      allowance: int) -> int:
    """Copy one corpus file's contents into the output folder; returns the bytes copied. Raises
    OSError (with the reason) instead of writing when anything is off.

    The source is opened through the corpus folder, refusing a link, and must still be the file
    the scan hashed (device, inode) with one name. The destination is opened without following
    a link and WITHOUT truncating, then checked: a regular file, not the source itself, with no
    other name (a hard link would carry the write to its other name, possibly outside the
    roots); only then is it truncated and written. No permission bits are copied, and an
    existing destination loses its execute bits, so no executable is staged."""
    with os.fdopen(src.open(name, _CORPUS_OPEN), "rb") as fin:
        sst = os.fstat(fin.fileno())
        if not stat.S_ISREG(sst.st_mode) or (sst.st_dev, sst.st_ino) != tuple(ident):
            raise OSError("changed since it was read")
        if sst.st_nlink > 1:
            raise OSError("it has other names (a hard link)")
        if sst.st_size > allowance:
            raise OSError("past the copy cap for this call")
        out_fd = dst.open(name, _OUTPUT_OPEN, 0o644)
        with os.fdopen(out_fd, "wb") as fout:
            dstat = os.fstat(fout.fileno())
            if not stat.S_ISREG(dstat.st_mode):
                raise OSError("the destination is not a regular file")
            if (dstat.st_dev, dstat.st_ino) == (sst.st_dev, sst.st_ino):
                raise OSError("the destination is the source file itself")
            if dstat.st_nlink > 1:
                raise OSError("the destination has other names (a hard link)")
            if dstat.st_mode & 0o111 and hasattr(os, "fchmod"):
                os.fchmod(fout.fileno(), stat.S_IMODE(dstat.st_mode) & ~0o111)
            os.ftruncate(fout.fileno(), 0)
            copied = 0
            for chunk in iter(lambda: fin.read(1 << 20), b""):
                copied += len(chunk)
                if copied > sst.st_size:            # grew while being copied: stop at its size
                    chunk = chunk[:len(chunk) - (copied - sst.st_size)]
                    copied = sst.st_size
                fout.write(chunk)
                if copied >= sst.st_size:
                    break
            return copied


@mcp.tool()
@offload
def corpus_minimize(corpus_dir: str, output_dir: str = "", max_size_kb: int = 0,
                    dry_run: bool = True) -> str:
    """Remove exact duplicates from a corpus, and optionally drop files above a size threshold.
    Keeps the smallest file of each duplicate set, because smaller inputs run faster.

    dry_run=true (default) only reports what would change. Set output_dir to copy the minimized
    corpus to another folder instead of deleting in place (not the corpus folder itself). Both
    folders must be inside the project's roots; links (symbolic, or files with other names) and
    subfolders are left alone, and the same caps as corpus_stats apply (a file past the hashing
    budget is kept, never judged a duplicate); at most 1 GB is copied per call."""
    # Confined before ANY read, dry run included: listing and hashing a folder outside the
    # roots discloses it; changing files there copies /bin/sh into a target root for
    # triage_crash to run, or deletes files anywhere.
    real = _confine_folder(corpus_dir, "corpus folder")
    if output_dir and not dry_run:
        output_dir, refused = confine_path(output_dir, "output folder", "corpus")
        if refused:
            raise ToolError(refused)
    max_size = max(0, int(max_size_kb)) * 1024
    with _Folder(real, corpus_dir, "corpus folder") as folder:
        scan = _scan_corpus(folder, max_size)
        idents = {f[0]: f[4] for f in scan["files"]}
        groups: dict[str, list[tuple[str, int]]] = defaultdict(list)
        oversized, kept_unhashed = [], []
        for name, size, _magic, digest, _ident in scan["files"]:
            if max_size and size > max_size:
                oversized.append(name)
            elif digest is None:
                kept_unhashed.append(name)
            else:
                groups[digest].append((name, size))
        keep = [min(v, key=lambda e: (e[1], e[0]))[0] for v in groups.values()] + kept_unhashed
        kept = set(keep)
        drop = [n for v in groups.values() for n, _s in v if n not in kept] + oversized

        lines = [f"# Corpus minimisation: {one_line(corpus_dir)}",
                 f"original: {len(scan['files'])}  |  to keep: {len(keep)}  |  "
                 f"to discard: {len(drop)}"]
        if oversized:
            lines.append(f"  of which {len(oversized)} over {max_size_kb} KB")
        lines += _scan_notes(scan)
        if dry_run:
            lines.append("\n**dry_run=true**: nothing was changed. "
                         "Re-run with dry_run=false to apply.")
            return _cap("\n".join(lines))

        failed: list[tuple[str, str]] = []
        if output_dir:
            # Made (when missing) and opened one folder at a time, never through a link
            # (`_open_confined_dir`): a parent swapped for a link since `confine_path` is
            # refused, not followed out of the roots.
            with _Folder(output_dir, output_dir, "output folder", create=True) as out:
                # By file identity, after makedirs: a case variant, a link or another
                # spelling of the corpus folder is the corpus folder.
                if out.identity() == folder.identity():
                    raise ToolError(f"refused: the output folder {output_dir} is the corpus "
                                    "folder itself; copying into it would overwrite the files "
                                    "being read. Nothing was copied. Name another folder, or "
                                    "leave output_dir empty to delete the duplicates in place.")
                copied = copied_bytes = 0
                for name in keep:
                    try:
                        copied_bytes += _copy_corpus_file(
                            folder, out, name, idents[name],
                            CORPUS_MAX_COPY_BYTES - copied_bytes)
                        copied += 1
                    except OSError as e:
                        failed.append((name, e.strerror or str(e)))
            lines.append(f"\n✅ {copied} of {len(keep)} file(s) copied to {one_line(output_dir)} "
                         f"({copied_bytes / 1024 / 1024:.1f} MB). Originals untouched: the "
                         "output folder is not the corpus folder, and no destination was a "
                         "corpus file or a link to one.")
            lines += _failures("copied", failed)
        else:
            removed = 0
            for name in drop:
                try:
                    st = folder.lstat(name)
                    if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != idents[name]:
                        raise OSError("changed since it was read")
                    folder.unlink(name)
                    removed += 1
                except OSError as e:
                    failed.append((name, e.strerror or str(e)))
            lines.append(f"\n✅ {removed} of {len(drop)} file(s) removed from "
                         f"{one_line(corpus_dir)}.")
            lines += _failures("removed", failed)
    return _cap("\n".join(lines))


#: The most characters of the target's (and debugger's) output a triage report shows: its end,
#: where the sanitizer report and the backtrace are.
TRIAGE_TAIL_CHARS = 3000


def _capture_notes(r: dict[str, Any]) -> list[str]:
    """What `_run` did not keep of a run's output, said by the server (outside the fence)."""
    notes = []
    dropped = int(r.get("dropped") or 0)
    if dropped:
        notes.append(f"⚠ the run wrote {dropped} bytes more than this server keeps (the first "
                     f"{CAPTURE_HEAD_BYTES // 1024} KB and the last {CAPTURE_TAIL_BYTES // 1024} "
                     "KB of each of stdout and stderr): the classification and the stack hash "
                     "read what was kept, the end of the output included.")
    if r.get("held_open"):
        notes.append(f"⚠ a process the run started kept its output open {CAPTURE_GRACE:g}s after "
                     "it ended: the output read until then was used, the rest was not waited for.")
    return notes


# The run file of triage_crash keeps its name and plain `str` annotation, the description given
# as a pydantic Field default: the manifest's `run_file_arg` names it and the approval card reads
# this one argument (M3), so it gets no second, aliased name (W4-4).
@mcp.tool()
@offload
def triage_crash(binary: str = Field(
                     min_length=1, max_length=4096,
                     description="Absolute path of the target executable to run (inside the "
                                 "project workspace, external_roots or REFORGE_TARGET_ROOTS)."),
                 crash_file: str = Field(
                     min_length=1, max_length=4096,
                     description="Absolute path of one crash input (inside the same roots)."),
                 args_template: Annotated[str, Field(
                     max_length=1000,
                     description="The target's arguments, space-separated, with @@ where the "
                                 "crash file's path goes (AFL convention); '-' feeds the input "
                                 "on stdin instead.")] = "@@",
                 timeout: RunTimeout = 30) -> str:
    """Use on a crash a fuzzer found: run the input against the target under a debugger (gdb on
    Linux, cdb on Windows; sanitizer output otherwise) and classify the fault. The target RUNS.
    Returns: a verdict (crash type, estimated severity, CWE), the stack hash that deduplicates
    it, and the tail of the debugger output; a hang or a clean exit is said so.
    Next: dedup_crashes for a whole crash directory; read the faulting function in the
    decompiler to tell an exploitable write from a null dereference."""
    binary, refused, checked = confine_binary_stat(binary)
    if refused:
        raise ToolError(refused)
    key = file_key(checked)
    digest, refused = run_file_digest(binary, key)
    refused = refused or run_identity_refusal(binary, digest)
    if refused:
        raise ToolError(refused)
    # Confined BEFORE anything says whether the file exists: a path outside the roots gets the
    # refusal and nothing else, never "not found" (an existence oracle).
    shown = crash_file
    crash_real, refused = confine_path(crash_file, "crash file")
    if refused:
        raise ToolError(one_line(refused))       # it names the path: kept on one line
    refused = check_args_template(args_template)
    if refused:
        raise ToolError(refused)
    timeout = max(1, min(int(timeout), MAX_RUN_TIMEOUT))
    # Read once, as dedup_crashes reads each file: one descriptor that refuses a link, a regular
    # single-name file, at most DEDUP_MAX_FILE_BYTES. The target gets a private copy (or, with
    # '-', these bytes on stdin), never the path someone could swap after this read.
    name, data = _read_one_crash(shown, crash_real)

    note = ""
    # ignore_cleanup_errors: on Windows a target still holding its input open (or an antivirus
    # scan) must not turn a finished triage into an error.
    with tempfile.TemporaryDirectory(prefix="retrace-triage-",
                                     ignore_cleanup_errors=True) as stage:
        stdin_data = None
        if args_template.strip() == "-":
            argv = [binary]
            stdin_data = data
        else:
            try:
                staged = _stage_crash(stage, name, data)
            except OSError as e:
                raise ToolError(f"crash file {one_line(shown)}: "
                                f"{_stage_failure(e, os.path.join(stage, name))}. "
                                "Nothing was run.") from e
            argv = [binary] + [staged if a == "@@" else a for a in args_template.split()]

        _still_the_checked_binary(binary, key)
        if IS_WIN and _tool("cdb") and stdin_data is not None:
            # cdb reads its own commands from stdin: the input bytes would run as debugger
            # commands. The target runs directly on them instead, and the report says so.
            note = ("cdb cannot replay stdin input (it would read the bytes as debugger "
                    "commands): the target ran without a debugger. Use @@ for a debugger trace.")
            r = _run(argv, timeout, stdin_data)
        elif IS_WIN and _tool("cdb"):
            cmd = [_tool("cdb"), "-g", "-G", "-c", "g;.echo ---CRASH---;!analyze -v;q"] + argv
            r = _run(cmd, timeout)
        elif not IS_WIN and _tool("gdb"):
            script = "run\necho ---CRASH---\\n\nbt 15\ninfo registers rip rsp\nquit\n"
            # startup-with-shell off: gdb otherwise starts the program as `sh -c exec prog`, and
            # a file with a native header that is really a script would run under the shell.
            cmd = [_tool("gdb"), "-batch", "-nx", "-ex", "set confirm off",
                   "-ex", "set startup-with-shell off"]
            for line in script.strip().split("\n"):
                cmd += ["-ex", line]
            cmd += ["--args"] + argv
            r = _run(cmd, timeout, stdin_data)
        else:
            r = _run(argv, timeout, stdin_data)

    # The report names the file the analyst gave (each part on one line: a newline in its name
    # cannot forge a line of the answer), not the private copy the target read.
    title = f"# Triage: {one_line(name, NAME_CAP)}"
    if note:
        title += f"\n⚠ {note}"
    if r.get("timeout"):
        return (f"{title}\ncrash file: `{one_line(shown)}`\n\n"
                f"⏱ **Hang**, not a crash: no termination within {timeout}s.\n"
                "A hang is still an availability finding (CWE-834 Excessive Iteration "
                "or CWE-835 Infinite Loop), but it is classified separately from crashes.")

    if not r.get("ok", True):
        # Not started (missing, not executable for this platform, refused by the OS): a tool
        # failure, not a "no crash" result anyone could cite.
        raise ToolError(f"triage could not run {one_line(name, NAME_CAP)}: "
                        f"{one_line(r.get('err') or 'unknown error', 300)}. Nothing was "
                        "classified. Check that the target is an executable for this platform, "
                        "and with check_fuzzing_setup that gdb or cdb runs.")
    # The debugger's and the target's own words, bounded by `_run`. Only `_classify_output` and
    # `_stack_hash` read them; the report shows them in a fence they cannot close.
    debugger_out = (r.get("out") or "") + (r.get("err") or "")
    cls = _classify_output(debugger_out)
    shash = _stack_hash(debugger_out)
    rc = r.get("rc")

    # `sha256:` right after `target:`: the digest of the file that ran, read through the checked
    # descriptor and equal to the one the host's per-call record approved
    # (`run_identity_refusal`). ReTrace reads the identity of the image from this line, at this
    # position, ahead of any output of the target (`evidence.runtime_identity`). Absent when the
    # call carried no host record (standalone): nothing was compared then.
    lines = [title, f"target: `{one_line(binary)}`"]
    if digest:
        lines.append(f"sha256: {digest}")
    lines += [f"crash file: `{one_line(shown)}`", f"exit code: {rc}"]
    if cls["class"] == "unknown" and rc == 0:
        lines.append("\n✅ No crash: the target exited normally. "
                     "The input may no longer reproduce (state dependence, "
                     "ASLR, or a different build from the one fuzzed).")
        return "\n".join(lines)

    lines.append(f"\n## Classification\n"
                 f"- type: **{cls['class']}**\n"
                 f"- estimated severity: **{cls['severity']}**\n"
                 f"- CWE: {cls['cwe'] or 'n/d'}\n"
                 f"- {cls['description']}")
    if cls.get("access"):
        lines.append(f"- {cls.get('note', '')}")
    if shash:
        lines.append(f"\n**stack hash: `{shash}`** — use it to deduplicate: crashes with the same "
                     "hash are almost always the same bug.")
    else:
        lines.append("\n⚠ No extractable stack trace: without symbols deduplication is "
                     "unreliable. Build with symbols or use an ASAN build.")
    lines += _capture_notes(r)
    lines.append("\n" + target_block(debugger_out, "Target output", TRIAGE_TAIL_CHARS,
                                     verdict="the classification above"))
    lines.append("\nIf you confirm the finding, record it with `add_finding` (in ReTrace) or "
                 "`retrace_add_finding` (from an external harness), citing this output's "
                 "evidence id.")
    return _out.cap("\n".join(lines), CAP, "the classification is at the top")


#: The largest crash file dedup_crashes replays (fuzzer inputs are kilobytes; AFL++ caps them at
#: 1 MB by default) and the most bytes it reads in one call; past either it says what it left.
DEDUP_MAX_FILE_BYTES = 32 * 1024 * 1024
DEDUP_MAX_READ_BYTES = 1024 * 1024 * 1024


def _crash_names(folder: _Folder) -> dict[str, Any]:
    """One bounded pass over the crashes folder's own entries (at most CORPUS_MAX_ENTRIES):
    {"names": sorted regular-file names, "links", "subdirs", "special", "truncated"}. Names
    starting with "README" or "." (AFL++'s README.txt, editor files) are not crash files.
    Symbolic links and junctions are counted, never followed; subfolders are not walked."""
    out: dict[str, Any] = {"names": [], "links": 0, "subdirs": 0, "special": 0,
                           "truncated": False}
    try:
        with folder.entries() as entries:
            for seen, entry in enumerate(entries):
                if seen >= CORPUS_MAX_ENTRIES:
                    out["truncated"] = True
                    break
                if entry.name.startswith(("README", ".")):
                    continue
                try:
                    if entry.is_symlink() or getattr(entry, "is_junction", lambda: False)():
                        out["links"] += 1
                    elif entry.is_file(follow_symlinks=False):
                        out["names"].append(entry.name)
                    else:
                        out["subdirs" if entry.is_dir(follow_symlinks=False) else "special"] += 1
                except OSError:
                    out["special"] += 1
    except OSError as e:
        raise ToolError(f"cannot list the crashes folder {folder.shown}: {e.strerror or e}. "
                        "Check that the analyst can read it.") from e
    out["names"].sort()
    return out


def _read_crash(folder: _Folder, name: str) -> bytes:
    """The bytes of one crash file, read through one descriptor opened relative to the crashes
    folder that refuses a link (`_CORPUS_OPEN`). Raises _LinkedFile for a file with other names
    (a hard link may lead outside the roots), OSError (with the reason) for a file that is not
    (or no longer) a regular file or is above DEDUP_MAX_FILE_BYTES."""
    with os.fdopen(folder.open(name, _CORPUS_OPEN), "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        if st.st_nlink > 1:
            raise _LinkedFile(f"{name} has {st.st_nlink} names")
        if st.st_size > DEDUP_MAX_FILE_BYTES:
            raise OSError(f"larger than {DEDUP_MAX_FILE_BYTES // (1024 * 1024)} MB")
        data = fh.read(DEDUP_MAX_FILE_BYTES + 1)
        if len(data) > DEDUP_MAX_FILE_BYTES:
            raise OSError(f"grew past {DEDUP_MAX_FILE_BYTES // (1024 * 1024)} MB while read")
        return data


def _stage_crash(stage: str, name: str, data: bytes) -> str:
    """Write one crash input into this call's private folder (mode 0700, made by tempfile)
    under its own name, so a target that picks its parser by extension still does; returns the
    path the target is given. Created exclusively, never through a link."""
    path = os.path.join(stage, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return path


def _stage_failure(e: OSError, path: str) -> str:
    """Why a crash file could not be copied for the target, said so the analyst can act: a
    path too long for the platform (Windows' 260 characters, ERROR_FILENAME_EXCED_RANGE 206,
    ENAMETOOLONG) gets the length and the fix."""
    too_long = (e.errno == errno.ENAMETOOLONG or getattr(e, "winerror", None) in (206, 111)
                or (IS_WIN and len(path) >= 260))
    if too_long:
        return (f"its name is too long to copy into the temporary folder ({len(path)} "
                "characters with the folder): give the crash file a shorter name")
    return f"could not be copied for the target: {e.strerror or e}"


def _read_one_crash(shown: str, real: str) -> tuple[str, bytes]:
    """(file name, bytes) of the one crash file triage_crash replays; `real` is what
    `confine_path` accepted for `shown`. Read as dedup_crashes reads each file (`_read_crash`):
    the folder walked by descriptor from its root (`_Folder`), the file opened relative to it
    through one O_NOFOLLOW descriptor, a regular file with one name, at most
    DEDUP_MAX_FILE_BYTES. A crash file that is itself a link is refused, not followed: the link
    could be swapped for another between this read and the run. Raises ToolError saying what
    to do. Existence is only said for a path inside the roots."""
    name = os.path.basename(shown)
    parent = _real(os.path.dirname(shown) or os.curdir)
    if not name or name in (os.curdir, os.pardir):
        raise ToolError(f"crash file {one_line(shown)} names a folder, not a file. Pass the "
                        "absolute path of one crash input.")
    # Is the last name a link? Decided by what the name IS (lstat: a symbolic link, or on
    # Windows any reparse point, junctions included) and by file identity with what
    # confine_path resolved, never by comparing spellings: Windows' 8.3 short names and
    # trailing dots spell one file two ways.
    lexical = os.path.join(parent, name)
    try:
        lst: os.stat_result | None = os.lstat(lexical)
    except OSError:
        lst = None                               # missing: said below, inside the roots
    if lst is not None and (_is_link_stat(lst) or not _same_file(lst, real)):
        # Its own folder is judged first, so a link outside the roots gets the plain refusal
        # and nothing else.
        if not any(_inside(parent, root) for root in target_roots()):
            raise ToolError(one_line(_outside(shown, "crash file")))
        raise ToolError(_crash_link_refusal(shown))
    missing = (f"crash file not found: {one_line(shown)}. Pass the absolute path of one crash "
               "input.")
    # The folder and name confine_path accepted, the folder walked by descriptor (a parent
    # swapped for a link from here on fails the walk), not the spelling resolved again.
    folder_real, name = os.path.split(real)
    if not os.path.isdir(folder_real):
        raise ToolError(missing)
    try:
        with _Folder(folder_real, one_line(os.path.dirname(shown)),
                     "folder of the crash file") as folder:
            return name, _read_crash(folder, name)
    except FileNotFoundError as e:
        raise ToolError(missing) from e
    except _LinkedFile as e:
        raise ToolError(f"refused: crash file {one_line(shown)} has more than one name (a hard "
                        "link), and its other name may be outside the roots. Copy it to a "
                        "fresh file (`cp`, not `ln`) and pass the copy. Nothing was run.") from e
    except OSError as e:
        if e.errno in _LINK_ERRNOS:
            raise ToolError(_crash_link_refusal(shown)) from e
        why = e.strerror or str(e)
        fix = ("Minimise it first (afl-tmin), or pass a smaller reproducer: fuzzer inputs are "
               "kilobytes." if "MB" in why else "Pass the absolute path of one regular file.")
        raise ToolError(f"crash file {one_line(shown)} not read: {why}. {fix} "
                        "Nothing was run.") from e


def _is_link_stat(st: os.stat_result) -> bool:
    """A symbolic link, or (Windows) any reparse point: a junction or a mount point leads
    elsewhere just the same."""
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & reparse)


def _same_file(st: os.stat_result, path: str) -> bool:
    try:
        other = os.stat(path)
    except OSError:
        return False
    return (st.st_dev, st.st_ino) == (other.st_dev, other.st_ino)


def _crash_link_refusal(shown: str) -> str:
    return (f"refused: crash file {one_line(shown)} is a symbolic link (or became one while it "
            "was read). Links are not followed: one could be pointed elsewhere between the "
            "check and the run. Pass the path of the file itself. Nothing was run.")


@mcp.tool()
@offload
def dedup_crashes(binary: str, crashes_dir: str, args_template: str = "@@",
                  timeout: PerFileTimeout = 20, max_files: MaxFiles = 200) -> str:
    """Group a directory of crash files into distinct bugs by stack hash, and report one
    representative per group with its classification.

    This is the step that turns '3000 crashes' into 'four bugs, here they are, ranked'. Run it
    before doing any manual analysis. It replays files for at most 600 s in total and says how
    many it reached.

    The target RUNS once per file. binary must be inside the ReTrace project workspace, a folder
    listed in ReTrace's external_roots, or REFORGE_TARGET_ROOTS. Only the folder's own regular
    files are replayed (links, files with other names, subfolders and files above 32 MB are
    skipped and counted); each is read once and the target gets a private copy of it."""
    binary, refused, checked = confine_binary_stat(binary)
    if refused:
        raise ToolError(refused)
    key = file_key(checked)
    digest, refused = run_file_digest(binary, key)
    refused = refused or run_identity_refusal(binary, digest)
    if refused:
        raise ToolError(refused)
    # Confined before the existence check: a path outside the roots gets the refusal and
    # nothing else, not "directory not found" (an existence oracle).
    shown_dir = crashes_dir
    crashes_dir, refused = confine_path(crashes_dir, "crashes folder")
    if refused:
        raise ToolError(refused)
    if not os.path.isdir(crashes_dir):
        raise ToolError(f"directory not found: {one_line(shown_dir)}. Pass the absolute path of "
                        "the crashes folder.")
    refused = check_args_template(args_template)
    if refused:
        raise ToolError(refused)
    timeout = max(1, min(int(timeout), 120))
    max_files = max(1, min(int(max_files), 2000))
    stdin_mode = args_template.strip() == "-"
    gdb = None if IS_WIN else _tool("gdb")

    groups: dict[str, dict[str, Any]] = {}
    unclassified = replayed = read_bytes = dropped = held = 0
    skipped_links = 0
    failed: list[tuple[str, str]] = []
    stopped = ""
    # The crashes folder is held open by descriptor and walked name by name from its root
    # (`_Folder`), as the corpus tools do: a link on its path, or a crash file that is a link,
    # is never followed.
    with _Folder(crashes_dir, shown_dir, "crashes folder") as folder:
        listing = _crash_names(folder)
        names = listing["names"]
        if not names:
            notes = _dedup_notes(listing, 0, [])
            return "\n".join(["No crash files found."] + notes)
        truncated = len(names) > max_files
        names = names[:max_files]
        deadline = time.monotonic() + DEDUP_BUDGET
        # ignore_cleanup_errors: on Windows a target still holding its input open (or an
        # antivirus scan) must not turn a finished replay into an error.
        with tempfile.TemporaryDirectory(prefix="retrace-dedup-",
                                         ignore_cleanup_errors=True) as stage:
            for index, name in enumerate(names):
                remaining = deadline - time.monotonic()
                if remaining < 1:
                    stopped = (f"⚠ stopped after {DEDUP_BUDGET}s: {replayed} file(s) replayed, "
                               f"the rest from {one_line(name, NAME_CAP)} on were not. Lower "
                               "`timeout` per file, or move the replayed files out and run "
                               "again.")
                    break
                try:
                    data = _read_crash(folder, name)
                except _LinkedFile:
                    skipped_links += 1
                    continue
                except OSError as e:
                    failed.append((name, e.strerror or str(e)))
                    continue
                if read_bytes + len(data) > DEDUP_MAX_READ_BYTES:
                    stopped = (f"⚠ stopped after reading {DEDUP_MAX_READ_BYTES // (1024 ** 3)} "
                               f"GB: the rest from {one_line(name, NAME_CAP)} on were not "
                               "replayed. Move the replayed files out and run again.")
                    break
                read_bytes += len(data)
                per_file = max(1, int(min(timeout, remaining)))
                staged = ""
                stdin_data = None
                if stdin_mode:
                    argv = [binary]
                    stdin_data = data
                else:
                    try:
                        staged = _stage_crash(stage, name, data)
                    except OSError as e:
                        failed.append((name, _stage_failure(e, os.path.join(stage, name))))
                        continue
                    argv = [binary] + [staged if a == "@@" else a for a in args_template.split()]
                replayed += 1
                _still_the_checked_binary(binary, key)
                if gdb:
                    cmd = [gdb, "-batch", "-nx", "-ex", "set confirm off",
                           "-ex", "set startup-with-shell off", "-ex", "run",
                           "-ex", "bt 15", "-ex", "quit", "--args"] + argv
                    r = _run(cmd, per_file, stdin_data)
                else:
                    r = _run(argv, per_file, stdin_data)
                if staged:
                    try:
                        os.unlink(staged)
                    except OSError:
                        pass                     # the folder goes with the call anyway
                if not r.get("ok", True) and not r.get("timeout"):
                    # Not started: said as a failure, never grouped as an "unknown" crash.
                    replayed -= 1
                    failed.append((name, "the run could not start: "
                                   + one_line(r.get("err") or "unknown error", 200)))
                    continue
                dropped += int(r.get("dropped") or 0)
                held += bool(r.get("held_open"))
                # Read by the parser only, never shown: the report is built from its verdict. A
                # hang is classified as before, on nothing: its partial output is not a crash.
                out = "" if r.get("timeout") else (r.get("out") or "") + (r.get("err") or "")
                cls = _classify_output(out)
                h = _stack_hash(out) or f"nostack:{cls['class']}"
                group = groups.setdefault(h, {"representative": name, "count": 0,
                                              "class": cls, "size": len(data)})
                group["count"] += 1
                # Keep the smallest reproducer: easier to analyse and to hand to the developer.
                if len(data) < group["size"]:
                    group["representative"], group["size"] = name, len(data)
                if cls["class"] == "unknown":
                    unclassified += 1

    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    ranked = sorted(groups.items(), key=lambda kv: -order.get(kv[1]["class"]["severity"], 0))

    lines = [f"# Crash deduplication: {one_line(crashes_dir)}",
             f"{replayed} files → **{len(groups)} distinct bugs**"]
    if stopped:
        lines.append(stopped)
    if truncated:
        lines.append(f"⚠ only the first {max_files} files were analysed (raise max_files)")
    lines += _dedup_notes(listing, skipped_links, failed)
    if dropped:
        lines.append(f"⚠ the runs wrote {dropped} bytes more than this server keeps (the first "
                     f"{CAPTURE_HEAD_BYTES // 1024} KB and the last {CAPTURE_TAIL_BYTES // 1024} "
                     "KB of each stream per run); each file was classified on what was kept.")
    if held:
        lines.append(f"⚠ {held} run(s) left a process holding the output open past "
                     f"{CAPTURE_GRACE:g}s; their output was read until then.")
    if unclassified:
        lines.append(f"⚠ {unclassified} files with no recognisable crash pattern "
                     "(not reproducible?)")
    for h, g in ranked:
        cls = g["class"]
        lines.append(f"\n## [{cls['severity'].upper()}] {cls['class']}  ×{g['count']}")
        lines.append(f"- CWE: {cls['cwe'] or 'n/d'}")
        lines.append(f"- {cls['description']}")
        # The folder and the file name each on one line: a newline in a crash file's name
        # cannot forge a line of this answer.
        shown = os.path.join(one_line(crashes_dir), one_line(g["representative"], NAME_CAP))
        lines.append(f"- minimal reproducer: `{shown}` ({g['size']} bytes)")
        lines.append(f"- stack hash: `{h}`")
    lines.append("\nDig into each group with `triage_crash` on the reproducer, "
                 "then record the confirmed ones with `add_finding` (or `retrace_add_finding`).")
    return _cap("\n".join(lines))


def _dedup_notes(listing: dict[str, Any], linked: int,
                 failed: list[tuple[str, str]]) -> list[str]:
    """What dedup_crashes skipped, said aloud."""
    skipped = []
    links = listing["links"] + linked
    if links:
        skipped.append(f"{links} link(s), not followed (symbolic links, and files with other "
                       "names: a link may point outside the crashes folder)")
    if listing["subdirs"]:
        skipped.append(f"{listing['subdirs']} subfolder(s), not walked")
    if listing["special"]:
        skipped.append(f"{listing['special']} special file(s) (FIFO, socket, device)")
    notes = []
    if listing["truncated"]:
        notes.append(f"⚠ listing stopped after {CORPUS_MAX_ENTRIES} entries: split the "
                     "crashes into smaller folders to see the rest.")
    if skipped:
        notes.append("skipped: " + "; ".join(skipped) + ".")
    return notes + _failures("replayed", failed)


@mcp.tool()
def check_fuzzing_setup(binary: str = "") -> str:
    """Check which fuzzing and triage tooling is available, and suggest the right fuzzer for the
    situation. Run this before starting a campaign to avoid discovering a missing dependency
    three hours in."""
    tools = {
        "afl-fuzz": "AFL++ — sources available, compile-time instrumentation",
        "afl-clang-fast": "AFL++ compiler wrapper",
        "honggfuzz": "honggfuzz — a good alternative, also supports persistent mode",
        "radamsa": "radamsa — dumb mutator, useful for a quick first pass",
        "gdb": "gdb — crash triage on Linux",
        "cdb": "cdb — crash triage on Windows (Debugging Tools for Windows)",
        "valgrind": "valgrind — detects memory errors without recompiling (slow)",
        "syft": "syft — SBOM",
    }
    lines = ["# Available fuzzing tooling\n"]
    available = []
    roots = _tool_roots()
    for t, desc in tools.items():
        p = _tool(t)
        mark = "✅" if p else "—"
        lines.append(f"{mark} `{t}` — {desc}")
        if p:
            available.append(t)
        else:
            refused = _tool_refusals(t, roots)
            if refused:
                lines.append(f"    ⚠ found but refused: {one_line(refused[0], 300)}"
                             + (f" (and {len(refused) - 1} more)" if len(refused) > 1 else "")
                             + ". Install it where only administrators or you can write, "
                             f"outside the project folders, or set {t.upper().replace('-', '_')}"
                             "_PATH.")

    lines.append("\n## Choosing the fuzzer")
    lines.append("- **You have the sources**: AFL++ with `afl-clang-fast` and ASAN enabled. "
                 "Coverage-guided plus a sanitizer is the combination that finds the most bugs.")
    lines.append("- **Binary only, Windows**: WinAFL (DynamoRIO/TinyInst instrumentation) "
                 "or Jackalope. Neither installs onto the PATH; they have to be configured "
                 "by hand around a harness.")
    lines.append("- **Binary only, Linux**: AFL++ in QEMU mode (`-Q`), slower "
                 "but it needs no recompilation.")
    lines.append("\n## An often-overlooked prerequisite")
    lines.append("You need a **harness** that takes the input from the file to the parser as directly "
                 "as possible. Fuzzing the whole executable through its GUI yields "
                 "very few executions per second. Find the parsing function with the decompiler "
                 "and write a harness that calls only that.")

    # The binary is a hint: notes only for a file inside the roots, judged before anything
    # touches it (a network path would send this machine's credentials; a path elsewhere would
    # say whether it exists and what it is).
    real = confine_path(binary, "binary")[0] if binary else None
    if binary and not real:
        lines.append("\n(No notes on the binary: it is not a local file inside the directories "
                     "this server may use.)")
    if real and os.path.isfile(real):
        lines.append(f"\n## Notes on `{one_line(os.path.basename(real), NAME_CAP)}`")
        try:
            with open(real, "rb") as fh:
                magic = fh.read(4)
            if magic[:2] == b"MZ":
                lines.append("PE: on Windows consider WinAFL with TinyInst; first check with "
                             "`attack_surface_summary` which input format it parses.")
            elif magic == b"\x7fELF":
                lines.append("ELF: AFL++ QEMU mode is the fastest route without sources.")
        except OSError:
            pass
    return _cap("\n".join(lines))


#: The private folders triage_crash and dedup_crashes give their targets.
STAGE_PREFIXES = ("retrace-triage-", "retrace-dedup-")
STALE_STAGE_SECONDS = 3600


def sweep_stale_copies(max_age: int = STALE_STAGE_SECONDS) -> list[str]:
    """Remove this account's private crash copies left behind in the temporary folder: a
    `retrace-triage-*` or `retrace-dedup-*` folder (a real folder, not a link) older than
    `max_age` seconds, owned by this account (POSIX; on Windows the temporary folder is the
    account's own). A server killed mid-run, or a Windows target that kept its input open
    (`ignore_cleanup_errors`), leaves one. Called once at server start; returns what it
    removed. Links inside are removed, never followed (`shutil.rmtree`)."""
    removed: list[str] = []
    base = tempfile.gettempdir()
    cutoff = time.time() - max_age
    try:
        entries = list(os.scandir(base))
    except OSError:
        return removed
    for entry in entries:
        if not entry.name.startswith(STAGE_PREFIXES):
            continue
        try:
            st = entry.stat(follow_symlinks=False)
            if not stat.S_ISDIR(st.st_mode) or st.st_mtime > cutoff:
                continue
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                continue
            shutil.rmtree(entry.path)
            removed.append(entry.path)
        except OSError:
            continue
    return removed


if __name__ == "__main__":
    for _left in sweep_stale_copies():
        print(f"[fuzz] removed a stale crash copy folder: {_left}", file=sys.stderr)
    mcp.run()
