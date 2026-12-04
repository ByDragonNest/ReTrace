"""The tool contract shared by the bundled MCP servers (W2-5).

**Errors.** A tool that could not do the job (file missing, dependency missing, plugin
unreachable, refused, timed out) raises `ToolError` with a message that says what to do next.
The SDK turns it into an `isError` result, ReTrace's host reports it as `code: tool_error`, and
the agent never records it as evidence. A tool that did the job and found nothing returns text:
"no sink is reachable" is a result, "angr is not installed" is not.

**Long tools.** FastMCP runs a plain `def` tool on the server's event loop, so while it works the
server cannot read the next request, or the host's cancellation of this one. `offload` runs a
long tool in a worker thread instead: the server keeps answering, and when the host cancels, the
server stops waiting for the thread and replies at once.

Python cannot stop that thread: an abandoned call keeps running until its own work ends. Most
offloaded tools bound that work themselves (a subprocess timeout, a wall-clock budget); one that
cannot - an angr CFG build - is bounded only by the budget it enforces itself, if any. What
`offload` guarantees is that abandoned threads cannot pile up: each tool has a fixed number of
slots, a thread holds its slot until it really finishes, and a call that finds every slot taken
is refused at once with a ToolError instead of starting one more thread.

Only `mcp` is imported here, so a server that uses this module stays as standalone as before.
"""
from __future__ import annotations

import functools
import re
import threading
import unicodedata
from typing import Any, Callable, Optional

from mcp.server.fastmcp.exceptions import ToolError

__all__ = ["ToolError", "offload", "local_path_problem", "is_network_path", "refuse_network_path",
           "one_line", "NAME_CAP"]

#: Unicode categories `one_line` escapes: controls, format characters (bidi overrides, zero-width
#: marks), line and paragraph separators.
_HIDDEN = ("Cc", "Cf", "Zl", "Zp")
#: The most characters of one name (a symbol, an import, a function) a tool prints.
NAME_CAP = 128


def one_line(value: Any, cap: Optional[int] = None) -> str:
    """A value from the target (an argument string, a symbol, an import or function name, a
    process name) on one line: newlines, CR, tab, NEL, U+2028/U+2029, bidi and other control or
    format characters are written as escapes, so a target string cannot start a line of its own
    and forge a heading, a `called from:` line or a section of a tool's answer. `cap`: at most
    that many characters of the value, then `…` (escapes count after the cut)."""
    text = str(value)
    if cap is not None and len(text) > cap:
        text = text[:cap] + "…"
    if text.isascii() and text.isprintable():
        return text
    out = []
    for ch in text:
        if ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif unicodedata.category(ch) in _HIDDEN:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)

#: `X:` - a drive letter, mapped network drives included (the operator mapped them).
_DRIVE = re.compile(r"[A-Za-z]:(?:\\|$)")
#: A device name in `\\.\<name>`: one component, nothing that walks further.
_DEVICE_NAME = re.compile(r"[A-Za-z0-9_.$ {}-]{1,128}")
#: Device objects that are, or front, a network or remote file system. `\\.\GLOBALROOT\Device\X`
#: is accepted for one of these never, and their names are also matched loosely (any name with
#: one of these words), so a redirector this list does not know by name is still refused.
_REDIRECTOR_WORDS = ("mup", "redirector", "rdr", "rdpdr", "lanman", "webdav", "smb", "dfs",
                     "nfs", "hgfs", "prlfs", "9p", "csc", "mailslot", "tsclient", "vmsmb")


def _is_redirector(name: str) -> bool:
    low = name.lower()
    return any(word in low for word in _REDIRECTOR_WORDS)


def local_path_problem(path: str, *, device: bool = False) -> str:
    """Why `path` may NOT be opened on Windows, or "" when it may (W2-10, an allow-list).

    On Windows, opening a path that reaches the network redirector - even checking that it
    exists - sends the analyst's NTLM credentials to another host. The spellings that get there
    are many (`\\\\host`, `\\\\?\\UNC\\`, `\\??\\UNC\\`, `\\\\?\\GLOBAL\\UNC\\`, GLOBALROOT with
    `GLOBAL??`, `DosDevices`, `Device\\Mup`, `Device\\RdpDr`...), so a deny-list always misses
    one. Accepted, after turning `/` into `\\`:

    * a path that does not start with two separators or `\\??\\`: a drive path (`C:\\...`, a
      mapped drive included), a POSIX path, a relative path or an 8.3 name;
    * `\\\\?\\X:\\...` and `\\??\\X:\\...` (the same drive path in the NT namespace; service
      image paths are often written so);
    * with `device=True` (device_access_check only): `\\\\.\\<name>`, one component, and
      `\\\\.\\GLOBALROOT\\Device\\<name>`, one component that is not a redirector. Kernel drivers
      often create only `\\Device\\X`, with no `\\\\.\\X` link, and an unprivileged user reaches
      them through GLOBALROOT, which is exactly what this check must test.

    Everything else that starts with `\\\\`, `\\??\\` (or their `/` spellings) is refused.
    """
    raw = str(path or "").strip()
    p = raw.replace("/", "\\")
    if not (p.startswith("\\\\") or p.upper().startswith("\\??\\")):
        return ""
    for prefix in ("\\\\?\\", "\\??\\"):
        if p.startswith(prefix) and _DRIVE.match(p[len(prefix):]):
            return ""
    if device and p.startswith("\\\\.\\"):
        rest = p[4:]
        if _DEVICE_NAME.fullmatch(rest) and rest.upper() not in ("UNC", "GLOBALROOT", "GLOBAL") \
                and not _is_redirector(rest):
            return ""
        parts = rest.split("\\")
        if (len(parts) == 3 and parts[0].upper() == "GLOBALROOT" and parts[1].upper() == "DEVICE"
                and _DEVICE_NAME.fullmatch(parts[2]) and not _is_redirector(parts[2])):
            return ""
        return ("only \\\\.\\<device> or \\\\.\\GLOBALROOT\\Device\\<device> naming a local "
                "device is accepted")
    return "it is a network (UNC) or object-manager path, not a local drive path"


def is_network_path(path: str) -> bool:
    """Whether `path` may reach another machine (anything `local_path_problem` refuses)."""
    return bool(local_path_problem(path))


def refuse_network_path(path: str, what: str = "path", *, device: bool = False) -> None:
    """Raise ToolError when `path` is not a local path this server may open."""
    why = local_path_problem(path, device=device)
    if why:
        raise ToolError(f"{what} {path!r} was refused: {why}. Opening a network path would send "
                        "this machine's Windows credentials to another host. Copy the file to a "
                        "local drive and pass that path (C:\\...).")


#: Worker threads one offloaded tool may hold at a time, running or abandoned.
DEFAULT_SLOTS = 2


def offload(fn: Optional[Callable[..., Any]] = None, *, slots: int = DEFAULT_SLOTS,
            busy: str = "") -> Any:
    """Register a tool with FastMCP as an async tool that runs it in a worker thread.

    Put it under `@mcp.tool()`, bare (`@offload`) or with options
    (`@offload(slots=1, busy="...")`). FastMCP reads the signature through `__wrapped__`, so the
    tool's schema is the one the function declares. The plain function stays reachable as `.fn`
    for in-process callers and tests (it does not take a slot).

    The slot is taken INSIDE the worker thread, without blocking, and released when the function
    returns - including after the host gave up on the call - so `slots` bounds the threads this
    tool can ever have alive. A call with no free slot raises ToolError(`busy`).
    """
    def decorate(func: Callable[..., Any]) -> Callable[..., Any]:
        gate = threading.BoundedSemaphore(max(1, int(slots)))
        refusal = busy or (f"{func.__name__} is already running {max(1, int(slots))} time(s) on "
                           "this server, possibly for a call that timed out and is still "
                           "finishing. Wait for it and call again.")

        def guarded(**kwargs: Any) -> Any:
            if not gate.acquire(blocking=False):
                raise ToolError(refusal)
            try:
                return func(**kwargs)
            finally:
                gate.release()

        @functools.wraps(func)
        async def runner(**kwargs: Any) -> Any:
            import anyio.to_thread

            call = functools.partial(guarded, **kwargs)
            try:
                return await anyio.to_thread.run_sync(call, abandon_on_cancel=True)
            except TypeError as exc:                 # anyio < 4.1 names it `cancellable`
                if "abandon_on_cancel" not in str(exc):
                    raise
                return await anyio.to_thread.run_sync(call, cancellable=True)

        runner.fn = func  # type: ignore[attr-defined]
        runner.slots = gate  # type: ignore[attr-defined]
        return runner

    return decorate(fn) if fn is not None else decorate
