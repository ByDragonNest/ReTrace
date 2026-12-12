"""MCP host: one dedicated task per server owns its client session for the whole
app lifetime (open + serve + close all in the SAME task, so anyio cancel scopes
are never torn down across tasks). Connections are isolated: a server that is
offline or misbehaving records an error and never blocks startup or the others.

Tools are namespaced "<server>__<tool>".

**Requests run concurrently (W2-5).** The owning task starts one child task per request. The
MCP `ClientSession` multiplexes requests by JSON-RPC id, so a slow call (an angr CFG, a grype
scan) no longer holds every later call to the same server in a queue until they all time out and
open the circuit breaker. When the host gives up on a call, the child task is cancelled, which
drops the SDK's wait for the reply, and a `notifications/cancelled` for that request id tells a
well-behaved server to stop the work.

**Timeouts.** Per tool from its manifest (`timeout_seconds`), capped by the server's catalogue
`timeout` when the operator set one, else `config.TOOL_CALL_TIMEOUT` (`MCPHost.timeout_for`).
At most `MAX_INFLIGHT_PER_SERVER` calls run on one server at a time.

**Breaker.** A sliding window over the server's recent calls (`MCPHost._record`): failures of the
call itself (timeout, dead transport, non-conforming reply) count, a conforming success counts as
a success, and a tool error, a refusal, waiting for a slot or an operator stop are not counted.

**Stops.** When a connection ends (operator stop, reconnect, shutdown), every pending call -
running or still queued - is answered `server_stopped`, never cancelled: cancelling it would end
the caller's whole agent turn. A server whose process exits is marked with an error, so later
calls get `server_not_connected` and the Servers panel stops showing it as connected.

**The error contract.** `MCPHost.call` returns one dict shape. A failure always has
`is_error: True`, a `code`, and a `text` that says what to do next:

- `tool_error`: the server answered that it could not do the job. A bundled server raises
  `mcp.server.fastmcp.exceptions.ToolError`, which the SDK turns into an `isError` result. A
  bridge whose SHIPPED manifest sets `legacy_error_text` (ghidra, x64dbg) and that still answers
  a transport failure as ordinary text (`Request failed: ...`, `Error 503: ...`) is marked the
  same way, by `evidence.is_failed_reply`, the test evidence and harness submissions also use.
- `tool_timeout`, `tool_call_failed`, `server_stopped`, `server_busy`, `server_breaker_open`,
  `server_not_connected`, `unknown_tool`, `gateway_refused`, `bad_arguments`,
  `bad_tool_result`: the host's own refusals and failures.

An error result is never evidence: `agent._gated_mcp_call` records an evidence object only when
`is_error` is false, so a failed call cannot receive an id a finding could cite.
"""
import asyncio
import contextvars
import re
import sys
import shutil
import os
import logging
import time
from collections import deque
from contextlib import asynccontextmanager
from typing import Any, Deque, Dict, List, Optional, Tuple

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from . import config

logger = logging.getLogger("reforge.mcp_host")

NS_SEP = "__"
CONNECT_TIMEOUT = 8  # seconds to wait for a server before marking it offline


_PYTHON_NAMES = {"python", "python3", "py"}


class ServerSpecError(RuntimeError):
    """The catalogue entry cannot be spawned, and the reason is one the operator can act on."""


#: Servers ReTrace shipped and removed. An operator's own mcp.servers.json is git-ignored and
#: survives upgrades, so it can still list them; their manifests are gone, and an old copy of the
#: script would run unmanifested. They are refused by name, and by script name under another key.
RETIRED_SERVERS = {
    "findings": "a second findings store that bypassed admission; findings are recorded with "
                "add_finding, or retrace_add_finding from an external harness",
    "libs": "replaced by the sbom server (detect_components, then cve_lookup)",
    "floss": "obfuscated-string recovery is malware-analysis tooling, out of scope",
}


def check_not_retired(name: str, spec: Dict[str, Any]) -> None:
    """Raise ServerSpecError for a catalogue entry that names, or runs, a retired server."""
    scripts = {os.path.basename(str(a)).lower() for a in (spec.get("args") or [])}
    for server, why in RETIRED_SERVERS.items():
        if name == server or f"{server}_mcp.py" in scripts:
            raise ServerSpecError(
                f"the '{server}' server was retired in W1-9 ({why}). Remove the '{name}' entry "
                "from mcp.servers.json.")


#: Told to every stdio server: how many seconds the host waits for one of its calls when the
#: tool's manifest declares no timeout of its own (W4-4). A tool that waits on the target, such
#: as x64dbg's BreakAndInspect, keeps its own wait below it, so its answer arrives before the
#: host abandons the call.
TOOL_TIMEOUT_ENV = "RETRACE_TOOL_TIMEOUT"


#: Told to every BUNDLED stdio server (W25-4 follow-up): the directories, separated by
#: `os.pathsep`, a file the server runs or reads for a run may be in, as the host confines them:
#: the project workspace FIRST (the server reads it as the workspace), then the `external_roots`
#: of ReTrace's settings, resolved; an external root that holds the workspace is left out (it
#: would hold every project). A root added later needs a server restart; a root removed stops at
#: once, since each call's record lists the current roots (`host_roots_list`). Its presence
#: is what makes a server "host-launched": the fuzz and frida servers then take their roots from
#: it alone (never from REFORGE_TARGET_ROOTS or their own import of reforge) and refuse to run a
#: file whose identity the call does not carry (CALL_META_KEY). Empty when the host could not
#: compute them: the server then has no root and runs nothing (fail closed). Every stdio server
#: that is not a bundled script gets it empty too (`server_env`), so a bundled server started
#: through a wrapper is host-launched with no root. Set last, so a catalogue `env` cannot widen
#: it.
HOST_ROOTS_ENV = "RETRACE_ALLOWED_ROOTS"


def _holds(root: Any, inner: Any) -> bool:
    """`root` is `inner` or one of its parents, by spelling or by file identity (a case variant
    on a case-insensitive file system)."""
    from pathlib import Path

    try:
        inner_p = Path(inner)
        if inner_p == Path(root) or Path(root) in inner_p.parents:
            return True
        rst = os.stat(root)
        for candidate in (inner_p, *inner_p.parents):
            try:
                st = os.stat(candidate)
            except OSError:
                continue
            if (st.st_dev, st.st_ino) == (rst.st_dev, rst.st_ino):
                return True
    except (OSError, ValueError):
        return False
    return False


def host_roots_list(quiet: bool = False) -> List[str]:
    """The resolved workspace, then each `external_roots` entry that does not hold the
    workspace; [] when the workspace cannot be found. `quiet`: no warning logged (a check that
    runs on every call)."""
    try:
        from . import workspace

        ws = workspace.workspace_dir().resolve()
        external = list(workspace.allowed_roots())
    except Exception as exc:  # noqa: BLE001 - no roots: the server runs nothing
        logger.warning("could not compute the roots for %s: %s", HOST_ROOTS_ENV, exc)
        return []
    out: List[str] = [str(ws)]
    for root in external:
        text = str(root)
        if _holds(root, ws):
            if not quiet:
                logger.warning("external root %s holds the workspace (every project); it is "
                               "not given to the servers", text)
            continue
        if text and os.pathsep not in text and text not in out:
            out.append(text)
    return out


def host_roots() -> str:
    """HOST_ROOTS_ENV's value (`host_roots_list` joined); "" when the workspace cannot be
    found."""
    return os.pathsep.join(host_roots_list())


#: Catalogue variables a bundled server is started WITHOUT because they load code into the
#: process (the one that is told the roots and sent the per-call record), named explicitly:
#: the dynamic loaders' preload, audit and search-path variables (glibc/musl `ld.so`, macOS
#: `dyld`), glibc's iconv module path, and OpenSSL's config, engine and provider paths (a
#: config can load an engine; the bundled servers import `ssl` through the MCP SDK).
LOADER_INJECTION_ENV = frozenset({
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_ORIGIN_PATH",
    "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH", "DYLD_FALLBACK_FRAMEWORK_PATH",
    "DYLD_VERSIONED_LIBRARY_PATH", "DYLD_VERSIONED_FRAMEWORK_PATH", "DYLD_IMAGE_SUFFIX",
    "DYLD_ROOT_PATH", "DYLD_SHARED_CACHE_DIR", "DYLD_SHARED_REGION",
    "GCONV_PATH", "OPENSSL_CONF", "OPENSSL_ENGINES", "OPENSSL_MODULES",
})
#: Whole families stripped too, so a loader variable missing from the list above still goes:
#: every `LD_*` and `DYLD_*` name is the dynamic loader's (or the linker's, harmless to drop).
#: Windows has no loader variable of this kind (DLLs come from the application directory,
#: the system directories and PATH); PATH is kept: operators set it so a server finds its
#: tools.
LOADER_INJECTION_PREFIXES = ("LD_", "DYLD_")


def _code_loading_env(name: str) -> bool:
    """Whether a catalogue variable is one a bundled server loses: PYTHON*, or a loader or
    library-path variable (`LOADER_INJECTION_ENV`, `LOADER_INJECTION_PREFIXES`). Matched without
    regard to case: Windows reads names that way, and dropping a lower-case spelling a POSIX
    loader ignores costs nothing."""
    upper = name.upper()
    return (upper.startswith("PYTHON") or upper in LOADER_INJECTION_ENV
            or upper.startswith(LOADER_INJECTION_PREFIXES))


def server_env(spec: Dict[str, Any]) -> Dict[str, str]:
    """The environment a stdio server is started with: the catalogue's `env` (the SDK adds its
    default safe variables), plus TOOL_TIMEOUT_ENV, plus HOST_ROOTS_ENV.

    HOST_ROOTS_ENV is the host's roots for a bundled server script (`bundled_script`) and EMPTY
    for every other stdio server (fail closed, L1): a bundled fuzz or frida server started
    through something ReTrace does not recognise (`uv run ...`, `env python3 ...`) is then
    host-launched with no root and runs nothing, instead of falling back to its standalone
    rules. A third-party server ignores the variable. A bundled server also loses the
    catalogue's PYTHON* variables (PYTHONPATH, PYTHONSTARTUP, PYTHONHOME, ...) and its loader
    variables (LD_PRELOAD, DYLD_INSERT_LIBRARIES, ...: `_code_loading_env`): they would let the
    entry run other code inside the process that is told the roots. A third-party server keeps
    its whole `env` (it is told no root and sent no record)."""
    env = {str(k): str(v) for k, v in (spec.get("env") or {}).items()}
    env[TOOL_TIMEOUT_ENV] = str(int(spec.get("timeout") or getattr(config, "TOOL_CALL_TIMEOUT", 120)))
    # Windows reads environment names without regard to case: every spelling of the name goes,
    # so a catalogue's `retrace_allowed_roots` cannot stand beside (or for) the host's value.
    for key in [k for k in env if k.upper() == HOST_ROOTS_ENV]:
        del env[key]
    if bundled_script(spec):
        for key in [k for k in env if _code_loading_env(k)]:
            del env[key]
        env[HOST_ROOTS_ENV] = host_roots()
    else:
        env[HOST_ROOTS_ENV] = ""
    return env


#: Said when a server whose manifest declares a run file (fuzz, frida) is not a bundled script
#: given directly to a Python interpreter: it gets no per-call record and no roots, so it runs
#: nothing (logged at connect, in `health()` and as the Servers panel's reason).
WRAPPER_WARNING = ("started through a wrapper: ReTrace cannot send it the approved file's "
                   "identity; give the bundled script to a Python interpreter directly")


def wrapper_warning(name: str, spec: Dict[str, Any]) -> str:
    """WRAPPER_WARNING when the manifest of `name` declares a run file (`runs_files`) and `spec`
    is not a bundled server script (`bundled_script`); "" otherwise."""
    try:
        from . import mcp_manifest

        manifest = mcp_manifest.registry().get(name)
    except Exception:  # noqa: BLE001 - no manifest: nothing to warn about
        return ""
    if not (manifest and manifest.runs_files()):
        return ""
    return "" if bundled_script(spec or {}) else WRAPPER_WARNING


#: The key of ReTrace's own record in a tool call's MCP request `_meta` (W25-4 follow-up 2).
#: Sent only by the host: built by `agent.host_call_meta` and set in `CALL_META` by the gate
#: (`agent._gated_mcp_call`) for a server whose manifest declares a run file and that is a
#: bundled server script (`bundled_script`, by resolved path; the connection drops it for any
#: other server, `receives_call_record`): {"v": 1, "roots", "workspace", "project_dir",
#: "target", "run_file": {"path", "sha256"}}, each key but "v" and "roots" absent when unknown.
#: `_meta` is not a tool argument: the model cannot write it, no input schema shows it, and the
#: approval card, the log and the evidence never carry it. The fuzz and frida servers re-hash
#: the run file right before running it and refuse on any mismatch.
CALL_META_KEY = "retrace/call"
#: The `_meta` of the next call made in this context (`_Connection.call` reads it), or None.
CALL_META: "contextvars.ContextVar[Optional[Dict[str, Any]]]" = contextvars.ContextVar(
    "retrace_call_meta", default=None)


def _sdk_call_tool_takes_meta() -> bool:
    import inspect

    try:
        return "meta" in inspect.signature(ClientSession.call_tool).parameters
    except (TypeError, ValueError):
        return False


#: Decided once, from the installed SDK: whether `ClientSession.call_tool` takes `meta=`
#: (mcp >= 1.17). Older SDKs get the request built by hand (`_call_tool`).
CALL_TOOL_TAKES_META = _sdk_call_tool_takes_meta()


async def _call_tool(session: ClientSession, tool: str, args: Dict[str, Any],
                     meta: Optional[Dict[str, Any]]):
    """`session.call_tool`, with `meta` as the request's `_meta` when given. An SDK whose
    `call_tool` has no `meta` keyword (CALL_TOOL_TAKES_META) gets the same request built by
    hand."""
    if not meta:
        return await session.call_tool(tool, args)
    if CALL_TOOL_TAKES_META:
        return await session.call_tool(tool, args, meta=meta)
    from mcp import types as _types

    params = _types.CallToolRequestParams.model_validate(
        {"name": tool, "arguments": args, "_meta": meta})
    request = _types.ClientRequest(_types.CallToolRequest(method="tools/call", params=params))
    return await session.send_request(request, _types.CallToolResult)


def resolve_stdio_command(spec: Dict[str, Any]) -> Tuple[str, List[str]]:
    """Turn a catalogue entry's `command`/`args` into something that will actually spawn.

    The catalogue says `"command": "python"` for every bundled server, which is what a Windows
    install has and what a macOS or Linux box usually does not (`python3` only). The child then
    failed with a bare `FileNotFoundError: [Errno 2]` that named neither the command nor the
    fix, and every server showed as unavailable at once.

    * A bare interpreter name that is not on the PATH resolves to **the interpreter running
      ReTrace**. That is the right default anyway: the bundled servers need the same `mcp`
      package ReTrace imports, and `sys.executable` is the one place it is certain to be.
    * Any other bare command that is not on the PATH is refused with its name in the message.
    * A first argument that looks like a script path and does not exist is refused the same
      way - the placeholder `PATH/TO/GhidraMCP/...` in a fresh catalogue reads as itself
      instead of as a crash inside the child.
    * A RELATIVE script path is resolved against the code root (`config.ROOT`), never the
      working directory (W2-10). The shipped catalogue says `servers/reach_mcp.py`; started from
      any other directory, every bundled server used to be refused as "script not found".
    """
    command = str(spec.get("command") or "").strip()
    args = [str(a) for a in (spec.get("args") or [])]
    at = _script_index(command, args)
    if at is not None:
        args[at] = script_path(args[at])
    if not command:
        raise ServerSpecError("no `command` in the catalogue entry")
    bare = os.path.basename(command) == command
    if bare and shutil.which(command) is None:
        if command.lower() in _PYTHON_NAMES:
            logger.info("command %r is not on the PATH; using the interpreter running ReTrace (%s)",
                        command, sys.executable)
            command = sys.executable
        else:
            raise ServerSpecError(
                f"command {command!r} is not on the PATH. Give its absolute path in mcp.servers.json.")
    if at is not None and not os.path.isfile(args[at]):
        if "PATH/TO" in args[at]:
            why = " (it is still the placeholder)."
        elif _is_bundled(args[at]):
            why = (". The bundled servers ship with a ReTrace source checkout, not with the "
                   "installed package: run ReTrace from the checkout, or give this entry the "
                   "absolute path of the server script.")
        else:
            why = "."
        raise ServerSpecError(f"script not found: {args[at]}. Edit the path in mcp.servers.json"
                              + why)
    return command, args


#: The readiness line a bundled server may put in its MCP `instructions` at start
#: (`retrace-readiness: missing angr`). Only this exact shape is read, and the missing thing is a
#: short token, so a server cannot put free text in front of a model this way.
_READINESS = re.compile(r"^retrace-readiness: missing (?P<what>[a-z0-9_-]{1,32})$", re.MULTILINE)


#: A readiness token whose fix is not an install, and what the operator does instead.
_MISSING_REASON = {
    # servers/_catalogue.py (W4-2): reach, attack_surface, frida and the Ghidra bridge.
    "sink-catalogue": ("the sink catalogue (reforge.sinks) cannot be imported, so its sink checks "
                       "use a small fallback and say so; run it from the ReTrace project "
                       "(servers/ next to reforge/), set REFORGE_PATH to the folder that contains "
                       "reforge/, or pip install the project"),
}


def readiness_gap(instructions: Any) -> str:
    """The dependency a server says it is missing ('' when none, or no readiness line)."""
    m = _READINESS.search(instructions) if isinstance(instructions, str) else None
    return m.group("what") if m else ""


#: The GhidraMCP plugin a Ghidra bridge talks to when its entry does not say (`--ghidra-server`).
GHIDRA_PLUGIN_DEFAULT = "http://127.0.0.1:8080/"
#: How long the plugin probe waits for a TCP connection. On loopback an open port answers at once
#: and a closed one is refused at once; the bound only matters for a host that drops packets.
PLUGIN_PROBE_TIMEOUT = 0.25
#: Seconds a probe answer is reused: the Servers panel and every role report ask again.
PLUGIN_PROBE_TTL = 5.0
_PROBES: Dict[Tuple[str, int], Tuple[float, bool]] = {}
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _ghidra_plugin(name: str, spec: Dict[str, Any]) -> Optional[Tuple[str, int, bool]]:
    """(host, port, remote allowed) of the plugin behind a Ghidra bridge entry, else None.

    A bridge entry is one named `ghidra` or one whose script is `bridge_mcp_ghidra.py` (the
    bundled bridge and upstream's share the name and the `--ghidra-server` flag)."""
    from urllib.parse import urlsplit

    args = [str(a) for a in (spec.get("args") or [])]
    if name != "ghidra" and not any(os.path.basename(a) == "bridge_mcp_ghidra.py" for a in args):
        return None
    url = GHIDRA_PLUGIN_DEFAULT
    for i, arg in enumerate(args):
        if arg == "--ghidra-server" and i + 1 < len(args):
            url = args[i + 1]
        elif arg.startswith("--ghidra-server="):
            url = arg.split("=", 1)[1]
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    return host, port, "--allow-remote-ghidra" in args


def ghidra_plugin_address(name: str, spec: Dict[str, Any]) -> Optional[Tuple[str, int]]:
    """(host, port) of the GhidraMCP plugin behind a Ghidra bridge entry, when it is on this
    machine; else None. A remote plugin is not probed, so the report never waits on the
    network."""
    plugin = _ghidra_plugin(name, spec)
    return (plugin[0], plugin[1]) if plugin and plugin[0] in _LOOPBACK_HOSTS else None


def ghidra_remote_refused(name: str, spec: Dict[str, Any]) -> bool:
    """A Ghidra bridge pointed at a plugin on another machine without --allow-remote-ghidra:
    the bundled bridge refuses every call (`_check_target`)."""
    plugin = _ghidra_plugin(name, spec)
    return bool(plugin) and plugin[0] not in _LOOPBACK_HOSTS and not plugin[2]


def plugin_listening(host: str, port: int) -> bool:
    """Whether something accepts a TCP connection at host:port, bounded by PLUGIN_PROBE_TIMEOUT
    and cached for PLUGIN_PROBE_TTL. Loopback only (see `ghidra_plugin_address`)."""
    import socket

    now = time.monotonic()
    cached = _PROBES.get((host, port))
    if cached and now - cached[0] < PLUGIN_PROBE_TTL:
        return cached[1]
    try:
        with socket.create_connection((host, port), timeout=PLUGIN_PROBE_TIMEOUT):
            up = True
    except OSError:
        up = False
    _PROBES[(host, port)] = (now, up)
    return up


#: `sys.platform` prefixes per catalogue `platforms` value.
_PLATFORM_PREFIX = {"windows": "win", "macos": "darwin", "linux": "linux"}


def platform_supported(spec: Dict[str, Any], platform: Optional[str] = None) -> bool:
    """Whether a catalogue entry's `platforms` (e.g. ["windows"]) includes this host. An entry
    without `platforms` runs everywhere. Unknown values are ignored."""
    wanted = spec.get("platforms") if isinstance(spec, dict) else None
    if not isinstance(wanted, (list, tuple)) or not wanted:
        return True
    here = (platform or sys.platform).lower()
    prefixes = [_PLATFORM_PREFIX[w.lower()] for w in wanted
                if isinstance(w, str) and w.lower() in _PLATFORM_PREFIX]
    return not prefixes or any(here.startswith(pfx) for pfx in prefixes)


def script_path(path: str) -> str:
    """A catalogue script path made absolute: relative paths are relative to the code root
    (`config.ROOT`, the directory that holds `servers/`), whatever the working directory is."""
    expanded = os.path.expanduser(path)
    if os.path.isabs(expanded):
        return expanded
    return os.path.normpath(os.path.join(str(config.ROOT), expanded))


def _is_bundled(path: str) -> bool:
    try:
        return os.path.dirname(os.path.abspath(path)) == os.path.join(str(config.ROOT), "servers")
    except (TypeError, ValueError):
        return False


#: Interpreter options (Python's) whose value is the next argument when not attached.
_PY_VALUE_OPTS = frozenset("XW")
#: Options after which no script follows: the code (-c) or a module (-m) is run instead.
_PY_NO_SCRIPT_OPTS = frozenset("cm")
#: Long interpreter options that take the next argument as their value.
_PY_LONG_VALUE_OPTS = frozenset({"--check-hash-based-pycs"})


def script_arg_index(args: List[str]) -> Optional[int]:
    """The index in a stdio entry's `args` of the script the interpreter runs: the first
    argument after the interpreter's own options (`-u`, `-I`, `-X utf8`, `-W ignore`, `--`), when
    it is a `.py` path. None when there is none: only options, or `-c`/`-m` (code or a module,
    not a script file), or a first operand that is not a `.py` path."""
    i = 0
    while i < len(args):
        a = str(args[i])
        if a == "--":
            i += 1
            break
        if a == "-" or not a.startswith("-"):
            break
        if a.startswith("--"):
            i += 2 if a in _PY_LONG_VALUE_OPTS else 1
            continue
        skip = 1
        for j, ch in enumerate(a[1:], start=1):
            if ch in _PY_NO_SCRIPT_OPTS:
                return None
            if ch in _PY_VALUE_OPTS:
                if j == len(a) - 1:
                    skip = 2                     # `-X utf8`: the value is the next argument
                break                            # `-Xutf8`: the rest of the token is the value
        i += skip
    if i < len(args) and str(args[i]).lower().endswith(".py"):
        return i
    return None


#: A Python interpreter or launcher, by basename (case and `.exe` ignored): python, python3,
#: python3.12, pythonw, py, pyw. Only these have their arguments read as Python's.
_PYTHON_LAUNCHER = re.compile(r"(?:python(?:\d+(?:\.\d+)*)?w?|pyw?)")


def is_python_launcher(command: Any) -> bool:
    """Whether `command` is NAMED like a Python interpreter or launcher. Decides only how its
    arguments are read (`_script_index`); trust is `trusted_interpreter`'s, which also looks at
    the file the name resolves to."""
    name = re.split(r"[\\/]", str(command or "").strip())[-1].lower()
    if name.endswith(".exe"):
        name = name[:-4]
    return bool(_PYTHON_LAUNCHER.fullmatch(name))


def _resolve_command(spec: Dict[str, Any]) -> str:
    """The real path of the program a stdio entry's `command` starts, as `resolve_stdio_command`
    and the process launch find it, or "": a bare name through the PATH (a Python name that is
    not on it becomes `sys.executable`), a relative path against the entry's `cwd` (else the
    host's working directory), links resolved."""
    command = str(spec.get("command") or "").strip()
    if not command:
        return ""
    if os.path.basename(command) == command:
        found = shutil.which(command)
        if found is None:
            if command.lower() not in _PYTHON_NAMES:
                return ""
            found = sys.executable
        command = found
    elif not os.path.isabs(command):
        command = os.path.join(str(spec.get("cwd") or os.getcwd()), command)
    try:
        return os.path.realpath(command)
    except (OSError, ValueError):
        return ""


def _running_interpreters() -> List[str]:
    """The real paths of the interpreter running ReTrace (and its base, for a venv)."""
    out = []
    for exe in (sys.executable, getattr(sys, "_base_executable", "")):
        if exe:
            try:
                out.append(os.path.normcase(os.path.realpath(exe)))
            except (OSError, ValueError):
                continue
    return out


def trusted_interpreter(spec: Dict[str, Any]) -> bool:
    """Whether a stdio entry's `command` is a Python interpreter the host may hand a bundled
    script to, told the roots and sent the per-call record (`bundled_script`).

    A name is not enough (any program can be called `python3`). The command is resolved the way
    it will be started (`_resolve_command`) and is trusted when its real path is
    * the interpreter running ReTrace (`sys.executable`, or its venv's base interpreter); or
    * an existing executable file whose REAL name is a Python interpreter's or launcher's
      (python, python3.12, pythonw, py: `is_python_launcher`; a venv's `bin/python` link
      resolves to its base interpreter, a Homebrew `python3` to the framework's `python3.12`),
      outside every root the servers are given (`host_roots_list`: an uploaded target, or a file
      a server wrote, called `python3` does not qualify), and, on POSIX, not in a folder anyone
      may write to (`/tmp`).
    Cheap: one PATH lookup, one realpath, two stats. Anything else is simply not bundled: the
    server is told no root and sent no record (fail closed)."""
    real = _resolve_command(spec)
    if not real:
        return False
    if os.path.normcase(real) in _running_interpreters():
        return True
    if not is_python_launcher(real) or not os.path.isfile(real):
        return False
    if os.name != "nt":
        try:
            if not os.access(real, os.X_OK):
                return False
            if os.stat(os.path.dirname(real)).st_mode & 0o002:
                return False
        except OSError:
            return False
    return not any(_holds(root, real) for root in host_roots_list(quiet=True))


def _script_index(command: str, args: List[str]) -> Optional[int]:
    """The index of the script a stdio entry runs: Python's own options skipped
    (`script_arg_index`) for a Python launcher only. Any other command keeps the plain rule (a
    first argument that is a `.py` path): `wsl -e /home/u/srv.py` or `sh -e x.py` are not
    Python's options, and their paths are not resolved against the code root."""
    if is_python_launcher(command):
        return script_arg_index(args)
    return 0 if args and str(args[0]).lower().endswith(".py") else None


def _same_dir(a: str, b: str) -> bool:
    try:
        return os.path.samefile(a, b)
    except (OSError, ValueError, TypeError):
        return False


def bundled_script(spec: Dict[str, Any]) -> str:
    """The resolved path of the bundled server script a stdio catalogue entry runs, or "".

    Identified by the RESOLVED path of the script the interpreter runs (`script_arg_index`:
    whatever interpreter options come before it), never by the entry's name or by the first
    argument alone: a server configured under the name `fuzz` that runs some other script is
    not ReTrace's fuzz server, and a bundled script behind `-u` still is. A link to a bundled
    script counts (the bundled code runs); a link in `servers/` to a file elsewhere does not.
    Only such a server is told the host's roots (HOST_ROOTS_ENV) and sent the per-call record
    (CALL_META_KEY), which names the workspace, the project's directory and its target. The
    command must be named as a Python launcher (`is_python_launcher`, so its arguments are read
    as Python's) and resolve to a real interpreter outside the roots (`trusted_interpreter`: a
    program merely CALLED `python3` is not one); the folder is compared by file identity
    (`os.path.samefile`), so a case variant of the code root is still it."""
    if not isinstance(spec, dict) or str(spec.get("transport") or "stdio") != "stdio":
        return ""
    if not is_python_launcher(spec.get("command")):
        return ""
    args = [str(a) for a in (spec.get("args") or [])]
    at = script_arg_index(args)
    if at is None:
        return ""
    try:
        real = os.path.realpath(script_path(args[at]))
        servers_dir = os.path.join(str(config.ROOT), "servers")
    except (TypeError, ValueError, OSError):
        return ""
    if not os.path.isfile(real) or not _same_dir(os.path.dirname(real), servers_dir):
        return ""
    if not trusted_interpreter(spec):
        return ""
    return real


#: The catalogue ReTrace ships: what an operator's own entry is compared with to tell an
#: operator override (`tool_meta`) from the product's defaults.
_SHIPPED_CATALOGUE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                  "mcp.servers.default.json")
_shipped_cache: Optional[Dict[str, Any]] = None


def _shipped_entry(server: str) -> Dict[str, Any]:
    """The shipped catalogue's entry for `server`, or {} (not shipped, or unreadable)."""
    global _shipped_cache
    if _shipped_cache is None:
        try:
            import json as _json
            with open(_SHIPPED_CATALOGUE, encoding="utf-8") as fh:
                raw = _json.load(fh)
            _shipped_cache = dict(raw.get("mcpServers", raw) or {})
        except (OSError, ValueError, AttributeError):
            _shipped_cache = {}
    entry = _shipped_cache.get(server)
    return entry if isinstance(entry, dict) else {}


#: Slowest last: an operator's slower server cost wins over a manifest's faster tool cost.
_COST_ORDER = ("fast", "medium", "high", "slow")


def _slower(a: str, b: str) -> str:
    rank = {c: i for i, c in enumerate(_COST_ORDER)}
    return a if rank.get(a, 1) >= rank.get(b, 1) else b


def tool_meta(server: str, tool: str,
              server_meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The metadata the host gives one tool: its server's catalogue entry (`server_meta`, from
    mcp.servers.json), with the tool's own `tags` and `cost` from the server's manifest wherever
    the manifest declares them (`mcp_manifest.ToolDeclaration`). The one place that merge is
    made: `_Connection` builds every `ToolInfo` from it and `evals.catalog_sync` renders the eval
    catalogues from it, so a taped run ranks and describes tools as the product does.

    Precedence, per field:
      * `tags`: the manifest's tags for the tool, then every tag the operator's entry adds to the
        shipped catalogue's for that server (an operator's own topic still finds the tool);
        without manifest tags, the server entry's tags as they are.
      * `cost`: the manifest's cost for the tool, unless the operator's entry sets a server cost
        other than the shipped one: then the SLOWER of the two (`fast < medium < high < slow`),
        so an operator who marked a server `slow` for a huge binary keeps that penalty on every
        tool; without a manifest cost, the server entry's.
      * `risk_class`: always the server entry's catalogue hint. The manifest is already what the
        gateway enforces (`policy.resolve_risk` ignores the hint for a manifested server), and
        the hint is what an unmanifested server is judged from.
      * `server_tags`: the server entry's tags, whatever the tool's own are: what kind of server
        it is (a decompiler, a debugger), which the mode preload (`agent.resolve_mode_tools`)
        relies on.
    A manifest that cannot be read declares nothing: the server entry's values stand."""
    meta = dict(server_meta or {})
    server_tags = [str(t) for t in (meta.get("tags") or [])]
    meta["server_tags"] = server_tags
    try:
        from . import mcp_manifest

        manifest = mcp_manifest.registry().get(server)
        declared = manifest.tool(tool) if manifest is not None else None
    except Exception:  # noqa: BLE001 - an unreadable manifest declares nothing
        declared = None
    if declared is None:
        return meta
    shipped = _shipped_entry(server)
    if declared.tags:
        shipped_tags = {str(t) for t in (shipped.get("tags") or [])}
        added = [t for t in server_tags if t not in shipped_tags and t not in declared.tags]
        meta["tags"] = list(declared.tags) + list(dict.fromkeys(added))
    if declared.cost:
        server_cost = str(meta.get("cost") or "")
        overridden = bool(server_cost) and server_cost != str(shipped.get("cost") or "")
        meta["cost"] = _slower(declared.cost, server_cost) if overridden else declared.cost
    return meta


class ToolInfo:
    def __init__(self, server: str, name: str, description: str, schema: Dict[str, Any],
                 server_meta: Optional[Dict[str, Any]] = None):
        self.server = server
        self.name = name
        self.qualified = f"{server}{NS_SEP}{name}"
        self.description = description or ""
        self.schema = schema or {"type": "object", "properties": {}}
        #: Whether the server declared an input schema at all. Without one, the gateway cannot
        #: tell a declared argument from an undeclared one (`agent.path_arg_refusal` then walks
        #: every value instead).
        self.schema_declared = bool(schema)
        m = server_meta or {}
        # Topic tags: the tool's own from its manifest, else its server's from mcp.servers.json
        # (`tool_meta` makes that choice; a bare server entry here means the server's).
        self.tags: List[str] = list(m.get("tags") or [])
        # The server's catalogue tags, whatever the tool's own are: what kind of server it is.
        self.server_tags: List[str] = list(m.get("server_tags", m.get("tags")) or [])
        # The CATALOGUE HINT, one class for the whole server, from mcp.servers.json. It is an
        # input to `policy.resolve_risk`, never the class itself: what the gateway enforces is
        # the resolved class (the manifest, raised by the name heuristic; see tool_registry).
        self.risk_class: str = m.get("risk_class") or "safe_read"
        # fast | medium | high | slow: the tool's own from its manifest, else its server's.
        self.cost: str = m.get("cost") or "medium"


class ServerStopped(ConnectionError):
    """The connection ended (operator stop, reconnect, shutdown) while a call was pending."""


#: Concurrent requests per server. Past this a call waits for a slot, and a call that cannot get
#: one within its timeout comes back as `server_busy` (not counted by the breaker). Bounds what
#: one caller - or a model in a loop - can pile onto a single server process.
MAX_INFLIGHT_PER_SERVER = 4
#: A call that waited for a slot is sent only if at least this much of its timeout is left.
MIN_RUN_SECONDS = 1.0

# Seconds the current call spent waiting for a server slot (`MCPHost.call`), for the caller's
# per-tool timing: queueing behind other calls is not the tool's own time. A context variable, so
# concurrent calls in other tasks do not see each other's wait. The caller resets it before the
# call (`agent._gated_mcp_call`).
SLOT_WAIT_S: "contextvars.ContextVar[float]" = contextvars.ContextVar("retrace_slot_wait_s",
                                                                     default=0.0)


def _closed_transport(exc: BaseException) -> bool:
    """Whether `exc` says the server's transport is gone (process exited, stream closed)."""
    # anyio's stream errors, matched by name: the MCP SDK raises them, and naming them here keeps
    # anyio an indirect dependency (it arrives with `mcp`).
    if type(exc).__module__.startswith("anyio") and type(exc).__name__ in (
            "ClosedResourceError", "BrokenResourceError", "EndOfStream"):
        return True
    return "connection closed" in str(exc).lower()


class _Request:
    """One tool call on its way through a connection."""

    __slots__ = ("tool", "args", "fut", "task", "request_id", "meta")

    def __init__(self, tool: str, args: Dict[str, Any], fut: asyncio.Future,
                 meta: Optional[Dict[str, Any]] = None):
        self.tool = tool
        self.args = args
        self.meta = meta                          # the request's `_meta` (CALL_META), or None
        self.fut = fut
        self.task: Optional[asyncio.Task] = None
        self.request_id: Optional[Any] = None     # the JSON-RPC id, once the request is sent


class _Connection:
    """A single MCP server connection driven by its own long-lived task."""

    def __init__(self, name: str, spec: Dict[str, Any]):
        self.name = name
        self.spec = spec
        #: Whether this connection runs a bundled server script (`bundled_script`): only then
        #: is the per-call record (CALL_META) sent with its requests.
        self.receives_call_record = bool(bundled_script(spec))
        self.tools: Dict[str, ToolInfo] = {}
        self.error: Optional[str] = None
        self.missing: str = ""          # a dependency the server said at start it lacks
        self._requests: asyncio.Queue = asyncio.Queue()
        self._ready = asyncio.Event()
        self._task: Optional[asyncio.Task] = None
        self._session: Optional[ClientSession] = None
        self._inflight: Dict[asyncio.Task, _Request] = {}   # children of the owning task
        self._aux: set = set()          # cancellation notices being sent
        self.slots = asyncio.Semaphore(MAX_INFLIGHT_PER_SERVER)

    @asynccontextmanager
    async def _open(self):
        check_not_retired(self.name, self.spec)
        transport = self.spec.get("transport", "stdio")
        if transport == "stdio":
            command, args = resolve_stdio_command(self.spec)
            params = StdioServerParameters(
                command=command, args=args,
                env=server_env(self.spec), cwd=self.spec.get("cwd"))
            async with stdio_client(params) as (read, write):
                yield read, write
        elif transport in ("streamable-http", "http"):
            from mcp.client.streamable_http import streamablehttp_client
            async with streamablehttp_client(self.spec["url"]) as streams:
                yield streams[0], streams[1]
        elif transport == "sse":
            from mcp.client.sse import sse_client
            async with sse_client(self.spec["url"]) as (read, write):
                yield read, write
        else:
            raise ValueError(f"Unknown transport: {transport}")

    async def _run(self) -> None:
        try:
            async with self._open() as (read, write):
                async with ClientSession(read, write) as session:
                    init = await session.initialize()
                    self.missing = readiness_gap(getattr(init, "instructions", None))
                    listed = await session.list_tools()
                    for t in listed.tools:
                        schema = getattr(t, "inputSchema", None) or {"type": "object", "properties": {}}
                        info = ToolInfo(self.name, t.name, t.description or "", schema,
                                       server_meta=tool_meta(self.name, t.name, self.spec))
                        self.tools[info.qualified] = info
                    self._session = session
                    self._ready.set()
                    logger.info("Connected MCP server '%s' (%d tools)", self.name, len(self.tools))
                    try:
                        while True:
                            req = await self._requests.get()
                            if req is None:                   # shutdown sentinel
                                break
                            if req.fut.done():                # abandoned before it was sent
                                continue
                            # Each request is its own task: the session multiplexes by request
                            # id, so a slow call does not hold the ones behind it.
                            task = asyncio.create_task(self._serve(session, req))
                            req.task = task
                            self._inflight[task] = req
                            task.add_done_callback(self._forget)
                    finally:
                        # Requests still pending are children of this task: end them before the
                        # session they write to is closed. Their callers get an answer, not a
                        # cancellation of their own turn.
                        self._session = None
                        self.error = self.error or "stopped"
                        await self._end_pending(f"server '{self.name}' was stopped while the "
                                                "call was running")
        except BaseException as exc:  # noqa: BLE001 - includes Cancelled during failed connect
            if self.error in (None, "stopped"):
                self.error = ("cancelled" if isinstance(exc, asyncio.CancelledError)
                              else f"{type(exc).__name__}: {exc}")
            logger.warning("MCP server '%s' unavailable: %s", self.name, self.error)
        finally:
            self._ready.set()  # always unblock start()

    def _forget(self, task: asyncio.Task) -> None:
        self._inflight.pop(task, None)

    async def _serve(self, session: ClientSession, req: _Request) -> None:
        # The SDK numbers requests from a counter it reads at the start of `send_request`, with
        # no suspension point between here and there: reading it now gives the id this call
        # will carry, which is what a cancellation notice has to name. A test with overlapping
        # calls (tests/test_mcp_tool_failures.py) guards this against an SDK change.
        req.request_id = getattr(session, "_request_id", None)
        try:
            res = await _call_tool(session, req.tool, req.args or {}, req.meta)
        except asyncio.CancelledError:
            if not req.fut.done():
                req.fut.cancel()
            raise
        except Exception as exc:                              # one bad call mustn't kill the session
            if _closed_transport(exc) and self.error is None:
                # The server process is gone: say so, so the Servers panel and later calls stop
                # treating it as connected.
                self.error = f"the server exited or closed its connection ({str(exc) or type(exc).__name__})"
                logger.warning("MCP server '%s' disconnected: %s", self.name, self.error)
            if not req.fut.done():
                req.fut.set_exception(exc)
        else:
            if not req.fut.done():
                req.fut.set_result(res)

    async def _end_pending(self, why: str) -> None:
        """Answer every pending call with ServerStopped (queued ones too), then end the tasks."""
        while not self._requests.empty():
            queued = self._requests.get_nowait()
            if queued is not None and not queued.fut.done():
                queued.fut.set_exception(ServerStopped(why))
        for req in list(self._inflight.values()):
            if not req.fut.done():
                req.fut.set_exception(ServerStopped(why))
        tasks = [t for t in self._inflight if not t.done()]
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def _abandon(self, req: _Request) -> None:
        """The caller stopped waiting (its timeout): stop waiting here too, and ask the server to
        stop working on the request."""
        task = req.task
        if task is None or task.done():
            return                       # never sent (the loop skips it), or already answered
        task.cancel()                    # drops the SDK's wait for the reply
        session, rid = self._session, req.request_id
        if session is None or rid is None:
            return
        notice = asyncio.ensure_future(self._notify_cancelled(session, rid))
        self._aux.add(notice)
        notice.add_done_callback(self._aux.discard)

    async def _notify_cancelled(self, session: ClientSession, request_id: Any) -> None:
        try:
            from mcp import types as _types

            await session.send_notification(_types.ClientNotification(
                _types.CancelledNotification(
                    method="notifications/cancelled",
                    params=_types.CancelledNotificationParams(
                        requestId=request_id,
                        reason="the ReTrace host stopped waiting for this call"))))
            logger.info("sent notifications/cancelled for request %s to server '%s'",
                        request_id, self.name)
        except Exception as exc:  # noqa: BLE001 - best effort: the server may already be gone
            logger.debug("could not send a cancellation to '%s': %s", self.name, exc)

    async def start(self) -> None:
        warning = wrapper_warning(self.name, self.spec)
        if warning:
            logger.warning("server '%s' %s", self.name, warning)
        self._task = asyncio.create_task(self._run())
        try:
            await asyncio.wait_for(self._ready.wait(), CONNECT_TIMEOUT)
        except asyncio.TimeoutError:
            self.error = self.error or f"connect timeout after {CONNECT_TIMEOUT}s"
            self._task.cancel()

    @property
    def connected(self) -> bool:
        return bool(self.tools) and self.error is None

    async def call(self, tool_name: str, args: Dict[str, Any]):
        """Send one request and wait for its reply. Cancelling the wait (the host's timeout)
        cancels the request: see `_abandon`. A stop of the connection answers ServerStopped."""
        if not self.connected:
            raise ServerStopped(f"server '{self.name}' is not connected ({self.error or 'no tools'})")
        # The caller's CALL_META is read here, in the caller's context: the request is served
        # by a task of the connection, which does not see it. Never to a server that is not a
        # bundled script, whatever its name: the record names the workspace, the project's
        # directory and its target.
        req = _Request(tool_name, args, asyncio.get_running_loop().create_future(),
                       meta=CALL_META.get() if self.receives_call_record else None)
        await self._requests.put(req)
        try:
            return await req.fut
        except asyncio.CancelledError:
            self._abandon(req)
            raise

    async def stop(self) -> None:
        if not self._task:
            return
        await self._requests.put(None)
        try:
            await asyncio.wait_for(asyncio.shield(self._task), timeout=5)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            self._task.cancel()


class MCPHost:
    def __init__(self, servers: Dict[str, Dict[str, Any]]):
        self._servers = servers
        self._conns: Dict[str, _Connection] = {}
        self.tools: Dict[str, ToolInfo] = {}
        self.errors: Dict[str, str] = {}
        self._fail: Dict[str, int] = {}          # consecutive failures per server (status)
        self._window: Dict[str, Deque[bool]] = {}  # recent outcomes per server, True = failure
        self._open_until: Dict[str, float] = {}  # circuit-breaker: server disabled until ts

    def _record(self, server: str, *, failed: bool) -> None:
        """Record one call's outcome for the breaker.

        A sliding window, not a consecutive count: the breaker opens when THRESHOLD of the last
        2 x THRESHOLD counted calls failed (4 of 8 by default). A cheap success between timeouts
        no longer keeps a failing server's breaker closed forever: half the calls failing is
        enough. Counted: timeouts, dead or
        failing transport, non-conforming replies (failures) and conforming successes. Not
        counted: tool errors (the server answered), refusals before the call, waiting for a slot,
        and an operator stopping the server.
        """
        threshold = max(1, int(getattr(config, "TOOL_BREAKER_THRESHOLD", 4)))
        window = self._window.get(server)
        if window is None or window.maxlen != 2 * threshold:
            window = self._window[server] = deque(window or (), maxlen=2 * threshold)
        window.append(failed)
        self._fail[server] = self._fail.get(server, 0) + 1 if failed else 0
        if failed and sum(window) >= threshold:
            self._open_until[server] = time.monotonic() + getattr(config, "TOOL_BREAKER_COOLDOWN", 60)
            logger.warning("circuit breaker OPEN for server '%s' after %d of its last %d calls "
                           "failed", server, sum(window), len(window))
            window.clear()                       # after the cooldown it starts from a clean slate

    def receives_call_record(self, server: str) -> bool:
        """Whether `server` is a bundled server script (`bundled_script`), the only kind the
        per-call record (CALL_META) is sent to."""
        return bool(bundled_script(self._servers.get(server) or {}))

    def health(self) -> Dict[str, Dict[str, Any]]:
        """Per-server reliability view for the status endpoint."""
        now = time.monotonic()
        return {name: {"consecutive_failures": self._fail.get(name, 0),
                       "recent_failures": sum(self._window.get(name) or ()),
                       "breaker_open": self._open_until.get(name, 0) > now,
                       **({"warning": w} if (w := wrapper_warning(
                           name, self._servers.get(name) or {})) else {})}
                for name in self._servers}

    async def connect_all(self, enabled: Optional[set] = None) -> None:
        names = [n for n in self._servers if (enabled is None or n in enabled)]
        self._conns = {name: _Connection(name, self._servers[name]) for name in names}
        await asyncio.gather(*(c.start() for c in self._conns.values()), return_exceptions=True)
        for name, conn in self._conns.items():
            self.tools.update(conn.tools)
            if conn.error:
                self.errors[name] = conn.error

    async def connect_one(self, name: str) -> bool:
        """Start a single server at runtime. Returns True if it connected."""
        if name not in self._servers:
            return False
        old = self._conns.get(name)
        if old:
            await old.stop()
            for q in list(self.tools):
                if self.tools[q].server == name:
                    del self.tools[q]
        conn = _Connection(name, self._servers[name])
        self._conns[name] = conn
        self.errors.pop(name, None)
        await conn.start()
        self.tools.update(conn.tools)
        if conn.error:
            self.errors[name] = conn.error
        return conn.connected

    async def disconnect_one(self, name: str) -> None:
        """Stop a single server and drop its tools."""
        conn = self._conns.pop(name, None)
        for q in list(self.tools):
            if self.tools[q].server == name:
                del self.tools[q]
        self.errors.pop(name, None)
        if conn:
            await conn.stop()

    def server_names(self) -> List[str]:
        """Every server of the catalogue, enabled or not, sorted (a single-agent run's
        coverage record, `team.run_server_report`)."""
        return sorted(str(n) for n in self._servers)

    def server_state(self, name: str) -> Tuple[str, str]:
        """(state, reason) of one server, in ReTrace's words: `connected`, `degraded` (up, but
        a dependency it reported missing, or the Ghidra plugin behind a Ghidra bridge not
        answering on its loopback port), `offline` (it was started and failed, or stopped),
        `disabled` (in the catalogue, not started) or `not_configured`. The reason is a fixed
        phrase, never the error text: that can carry paths and a server's own words, and it goes
        to a model (team.server_report)."""
        if name not in self._servers:
            return "not_configured", "not in the server catalogue"
        conn = self._conns.get(name)
        if conn is None:
            if not platform_supported(self._servers.get(name) or {}):
                return "disabled", ("not started on this platform by default; enable it in the "
                                    "Servers panel to use it anyway")
            return "disabled", "not enabled in the Servers panel"
        if conn.connected:
            wrapped = wrapper_warning(name, self._servers.get(name) or {})
            if wrapped:
                return "degraded", wrapped
            missing = getattr(conn, "missing", "")
            if missing:
                return "degraded", _MISSING_REASON.get(
                    missing, f"{missing} is not installed; its tools answer an install hint")
            # The Ghidra bridge connects whether or not Ghidra runs, and the plugin may start
            # after it: ask the plugin's port each time (bounded, cached for a few seconds).
            spec = self._servers.get(name) or {}
            if ghidra_remote_refused(name, spec):
                return "degraded", ("its --ghidra-server is not on this machine and "
                                    "--allow-remote-ghidra is not set, so every call is refused")
            plugin = ghidra_plugin_address(name, spec)
            if plugin and not plugin_listening(*plugin):
                return "degraded", ("the GhidraMCP plugin is not answering; open the target in "
                                    "Ghidra with the plugin enabled")
            return "connected", ""
        error = (self.errors.get(name) or conn.error or "").lower()
        if not error:
            return "offline", "it offers no tools"
        for needle, reason in (("script not found", "its script is missing"),
                               ("not on the path", "its command is not installed"),
                               ("retired", "retired; remove it from mcp.servers.json"),
                               ("connect timeout", f"did not start within {CONNECT_TIMEOUT}s"),
                               ("exited", "its process exited"),
                               ("stopped", "stopped")):
            if needle in error:
                return "offline", reason
        return "offline", "failed to start (details in the Servers panel)"

    def server_status(self, configured: Dict[str, Dict[str, Any]], enabled: set) -> List[Dict[str, Any]]:
        """Per-server status for the UI: enabled/connected/error + its tools (name+description)."""
        out = []
        for name, spec in configured.items():
            conn = self._conns.get(name)
            tools = [{"name": t.name, "description": (t.description or "").strip().split("\n")[0][:160]}
                     for t in self.tools.values() if t.server == name]
            state, reason = self.server_state(name)
            out.append({"name": name, "enabled": name in enabled,
                        "connected": bool(conn and conn.connected),
                        "error": self.errors.get(name) or (conn.error if conn else None),
                        "transport": spec.get("transport", "stdio"),
                        "comment": spec.get("comment", ""), "tool_count": len(tools), "tools": tools,
                        # connected / degraded / offline / disabled, and why, in fixed words
                        "state": state, "state_reason": reason})
        return out

    def catalog(self) -> List[ToolInfo]:
        return list(self.tools.values())

    async def call(self, qualified: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        info = self.tools.get(qualified)
        if not info:
            return {"is_error": True, "code": "unknown_tool",
                    "text": f"Unknown tool: {qualified}. Use search_tools to find the right one."}
        conn = self._conns.get(info.server)
        if not conn or not getattr(conn, "connected", True):
            why = getattr(conn, "error", None) if conn else None
            return {"is_error": True, "code": "server_not_connected", "server": info.server,
                    "text": (f"Server '{info.server}' is not connected"
                             + (f" ({why})" if why else "") + ". Enable it from the Servers "
                             "panel, or use another server's tools.")}
        # Circuit breaker: a repeatedly-failing server is short-circuited for a cooldown window.
        if self._open_until.get(info.server, 0) > time.monotonic():
            return {"is_error": True, "breaker": True, "code": "server_breaker_open",
                    "server": info.server,
                    "text": (f"Server '{info.server}' is temporarily disabled after repeated "
                             "failures. It will be retried automatically, or re-enable it from "
                             "the Servers panel.")}
        # Gateway: a manifested server's manifest is an allow-list for its own tools. A server
        # that grows a capability after review does not get to use it silently (ADR 0003, T-4).
        from . import policy as _policy

        allowed, why = _policy.is_allowed(qualified, getattr(info, "risk_class", "") or "")
        if not allowed:
            logger.warning("tool %s refused by the MCP gateway: %s", qualified, why)
            return {"is_error": True, "gateway_refused": True, "code": "gateway_refused",
                    "text": f"Refused by the MCP gateway: {why}"}

        # Validate the arguments against the tool's declared schema before they reach the server.
        # The server validates too, but to protect itself; this protects the host, and catches a
        # model that invented an argument before that argument reaches a live debugger.
        from . import mcp_manifest as _manifest

        try:
            _manifest.validate_against(getattr(info, "schema", None), arguments or {},
                                       direction="arguments", tool=qualified)
        except _manifest.SchemaViolation as exc:
            # The violation quotes the offending values (model-written arguments): its text goes
            # to the content logger only (agent.CONTENT_LOGGER_ROOT), not the support bundle.
            logger.warning("tool %s refused: arguments do not match its schema", qualified)
            logging.getLogger("reforge.content.mcp_host").warning("tool %s refused: %s",
                                                                  qualified, exc)
            return {"is_error": True, "schema_violation": True, "code": "bad_arguments",
                    "text": str(exc)}

        _decision = _policy.resolve_risk(qualified, getattr(info, "risk_class", "") or "")
        timeout = self.timeout_for(qualified, _decision)
        t0 = time.monotonic()
        slots = getattr(conn, "slots", None)
        if slots is not None:
            # A bounded number of calls in flight per server. Waiting for a slot is queueing, not
            # a failure of the server: it is not counted by the breaker. A call that had to wait
            # and is left with less than MIN_RUN_SECONDS is not sent either: it would time out at
            # once and be counted against the server.
            busy = {"is_error": True, "code": "server_busy", "server": info.server,
                    "tool": qualified,
                    "text": (f"Server '{info.server}' already has {MAX_INFLIGHT_PER_SERVER} calls "
                             f"running and no slot freed in time within {timeout}s. Wait for "
                             "them, or use another server.")}
            had_to_wait = slots.locked()
            try:
                await asyncio.wait_for(slots.acquire(), timeout=timeout)
            except asyncio.TimeoutError:
                SLOT_WAIT_S.set(time.monotonic() - t0)
                return busy
            SLOT_WAIT_S.set(time.monotonic() - t0)
            if had_to_wait and timeout - (time.monotonic() - t0) < MIN_RUN_SECONDS:
                slots.release()
                return busy
        try:
            remaining = max(0.001, timeout - (time.monotonic() - t0))
            # On expiry `wait_for` cancels `conn.call`, which cancels the request and tells the
            # server to stop (`_Connection._abandon`). Later calls to the server are unaffected.
            result = await asyncio.wait_for(conn.call(info.name, arguments or {}),
                                            timeout=remaining)
        except asyncio.TimeoutError:
            self._record(info.server, failed=True)
            logger.warning("tool %s TIMEOUT after %ss (server=%s)", qualified, timeout, info.server)
            return {"is_error": True, "timeout": True, "code": "tool_timeout",
                    "tool": qualified, "timeout_seconds": timeout,
                    "text": (f"Tool '{qualified}' did not respond within {timeout}s and was "
                             "cancelled. Nothing it might have found is recorded. Retry with a "
                             "narrower request (one function, a smaller limit), or continue "
                             "with other tools.")}
        except ServerStopped as exc:
            # The operator stopped or reconnected the server: not the server failing, and not a
            # reason to end the caller's turn. The caller gets an answer it can act on.
            return {"is_error": True, "code": "server_stopped", "server": info.server,
                    "tool": qualified,
                    "text": (f"{exc}. Nothing it might have found is recorded. Continue with "
                             "other tools, or call it again once the server is enabled.")}
        except Exception as exc:  # noqa: BLE001
            self._record(info.server, failed=True)
            return {"is_error": True, "code": "tool_call_failed", "tool": qualified,
                    "text": (f"Tool call failed: {str(exc) or type(exc).__name__}. The "
                             f"'{info.server}' server may have stopped; its state is in the "
                             "Servers panel.")}
        finally:
            if slots is not None:
                slots.release()
        text = self._flatten(result)

        truncated = False
        shown = text
        # A per-tool ceiling, when the manifest sets one, below the global cap. A tool that should
        # return a verdict has no business returning a megabyte, and the global cap is too loose
        # to notice.
        per_tool = _decision.get("max_output_chars")
        if per_tool and len(shown) > int(per_tool):
            shown = shown[:int(per_tool)] + (
                f"\n…(truncated at this tool's declared {per_tool}-character ceiling; "
                f"{len(text)} total)")
            truncated = True
        cap = getattr(config, "TOOL_OUTPUT_MAX_CHARS", 0)
        if cap and len(shown) > cap:
            shown = shown[:cap] + f"\n…(output truncated to {cap} characters; {len(text)} total)"
            truncated = True

        # The contract: a server that could not do the job says so with `isError`. A bridge its
        # shipped manifest flags as reporting transport failures as plain text (`Request failed:
        # ...`) is read with the same test the evidence checks use, on the capped text.
        from . import evidence as _evidence

        is_error = (bool(getattr(result, "isError", False))
                    or _evidence.is_failed_reply(info.server, shown))

        # Validate the REPLY, not only the call. The arguments came from us; the reply came from
        # the server, and it is the reply that flows on into evidence, into the model's context
        # and into a report. A server that is wrong - or hostile - is wrong here (ADR 0003, T-4).
        # An error reply is not checked against the success shape: it never becomes evidence.
        _out_schema = None if is_error else _decision.get("output_schema")
        if _out_schema:
            import json as _json

            try:
                if text.strip().startswith(("{", "[")):
                    # A reply that opens like JSON but does not parse is not a plain-text reply
                    # the schema leaves alone: it is a structured reply that is broken, and it
                    # fails the contract like any other non-conforming one.
                    try:
                        parsed = _json.loads(text)
                    except ValueError as exc:
                        raise _manifest.SchemaViolation(
                            "result", qualified,
                            [f"(root): not valid JSON ({exc.__class__.__name__})"]) from None
                else:
                    parsed = text
                _manifest.validate_against(_out_schema, parsed,
                                           direction="result", tool=qualified)
            except _manifest.SchemaViolation as exc:
                self._record(info.server, failed=True)
                logger.warning("tool %s returned a non-conforming result: %s", qualified, exc)
                return {"is_error": True, "schema_violation": True, "code": "bad_tool_result",
                        "text": str(exc)}
        if not is_error:
            # Only a conforming success says the server works. An error answer neither counts
            # against the server nor clears its record.
            self._record(info.server, failed=False)
        text = shown
        dur = time.monotonic() - t0
        # The correlation id goes on the tool-call line too: without it, the one log entry that
        # says what a request actually DID cannot be tied back to the request that caused it.
        # This is not distributed tracing - the id does not cross into the server's own logs -
        # but it closes the gap on our side of the boundary.
        _ctx = __import__("reforge.observability", fromlist=["context"]).context()
        logger.info("tool %s server=%s dur=%.2fs status=%s len=%d trunc=%s cid=%s",
                    qualified, info.server, dur, "ERR" if is_error else "ok", len(text),
                    truncated, _ctx.get("correlation_id") or "-")
        # Carry the provenance back with the result so evidence can record WHICH build of which
        # tool produced it. Without this a finding cites a tool name and nothing else, and a
        # customer disputing it cannot be answered (threat T-11).
        decision = _decision
        from . import observability as _obs

        _obs.METRICS.increment(
            "retrace_tool_calls_total", help="MCP tool calls by server and outcome.",
            server=info.server, outcome="error" if is_error else "ok")
        _obs.METRICS.observe("retrace_tool_call_seconds", dur,
                             help="MCP tool call duration in seconds.", server=info.server)
        out = {"is_error": is_error, "text": text, "truncated": truncated, "duration": dur,
               "tool": qualified, "server": info.server,
               "server_version": decision.get("server_version", ""),
               "risk_class": decision.get("risk_class", ""),
               "risk_source": decision.get("source", "")}
        if is_error:
            out["code"] = "tool_error"
        return out

    def timeout_for(self, qualified: str, decision: Optional[Dict[str, Any]] = None) -> float:
        """Seconds the host waits for one call. A tool's manifest `timeout_seconds` is capped by
        the operator's catalogue `timeout` for its server (the lower wins: a manifest cannot lift
        a limit the operator set); without a manifest value the catalogue's applies, else
        `config.TOOL_CALL_TIMEOUT`."""
        if decision is None:
            from . import policy as _policy

            info = self.tools.get(qualified)
            decision = _policy.resolve_risk(qualified, getattr(info, "risk_class", "") or "")
        server = qualified.split(NS_SEP, 1)[0]
        declared = decision.get("timeout_seconds")
        operator = self._servers.get(server, {}).get("timeout")
        if declared and operator:
            return min(declared, operator)
        return declared or operator or getattr(config, "TOOL_CALL_TIMEOUT", 120)

    @staticmethod
    def _flatten(result: Any) -> str:
        parts: List[str] = []
        for block in getattr(result, "content", []) or []:
            if getattr(block, "type", None) == "text":
                parts.append(block.text)
            else:
                parts.append(str(getattr(block, "text", block)))
        return "\n".join(parts) if parts else "(no output)"

    async def aclose(self) -> None:
        await asyncio.gather(*(c.stop() for c in self._conns.values()), return_exceptions=True)
