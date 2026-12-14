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
from .evidence import NO_OUTPUT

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


#: Told to every BUNDLED stdio server (batch 11): "1", ReTrace frames each tool result itself
#: (`agent.frame_untrusted`, a nonce frame the result cannot close), so the server writes target
#: text in a bare code fence instead of its full labelled block (`servers/_contract.target_block`).
#: An external harness that starts a server itself does not set it and gets the full block. Set
#: last, like HOST_ROOTS_ENV; a catalogue spelling of it is dropped for every server, so a
#: third-party server is never told it and a catalogue cannot switch a bundled one off.
HOST_FRAMES_ENV = "RETRACE_HOST_FRAMES"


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


#: THE BUNDLED-SERVER ENVIRONMENT POLICY (hardening batch 7). A bundled server is told the roots
#: and sent the per-call record, so the catalogue must not be able to load other code into it.
#: The policy is a DENY-LIST of the families that load code or choose the program that runs,
#: not an allow-list: the servers and the tools they start read operator variables nobody can
#: list in advance (`<TOOL>_PATH`, `VA_TOOLS_DIR`, `X64DBG_URL`, API keys, proxies, CA
#: bundles), and an allow-list that dropped them would fail opaquely. What loads code into a
#: Python process at start is a bounded set, covered here together with the launch itself
#: (`bundled_launch`: the vetted interpreter by absolute path, `-s`, no catalogue interpreter
#: options but `-u`/`-B`). Each dropped name is logged (warning, names only, never values).
#: Exact names (compared upper-case):
BUNDLED_ENV_DENY = frozenset({
    # Dynamic loaders: preload, audit and search paths (glibc/musl ld.so, macOS dyld). The
    # LD_/DYLD_ families below drop the rest.
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_ORIGIN_PATH",
    "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH", "DYLD_FALLBACK_FRAMEWORK_PATH",
    "DYLD_VERSIONED_LIBRARY_PATH", "DYLD_VERSIONED_FRAMEWORK_PATH", "DYLD_IMAGE_SUFFIX",
    "DYLD_ROOT_PATH", "DYLD_SHARED_CACHE_DIR", "DYLD_SHARED_REGION",
    # glibc iconv modules; OpenSSL config, engines and providers (a config loads an engine; the
    # servers import `ssl` through the MCP SDK).
    "GCONV_PATH", "OPENSSL_CONF", "OPENSSL_ENGINES", "OPENSSL_MODULES",
    # The home folder moves the user site (a `.pth` there runs at start, if `-s` were lost) and
    # `~` (the fuzz server refuses a root above the home folder): the host's own value is
    # passed instead (the MCP SDK's default environment), never the catalogue's.
    "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HOMEDRIVE", "HOMEPATH",
    # macOS framework builds take sys.executable, and so the venv `site` reads, from it.
    "__PYVENV_LAUNCHER__",
    # xcrun shims (/usr/bin/python3) pick the developer folder, and so the interpreter, by these.
    "DEVELOPER_DIR", "TOOLCHAINS", "SDKROOT",
    # Startup files and options of a shell a server or a tool shim may start.
    "BASH_ENV", "ENV", "ZDOTDIR", "SHELLOPTS", "BASHOPTS", "PS4",
    # Other runtimes' code-loading options (hardening batch 8). No bundled server starts Java,
    # Node, Ruby, PHP or Tcl today (the Ghidra bridge talks HTTP to the plugin inside the
    # analyst's own Ghidra; it never starts `analyzeHeadless`), but every program a bundled
    # server starts inherits its environment: the fuzz server's target, gdb, tshark, syft,
    # grype, PowerShell. JAVA_TOOL_OPTIONS / _JAVA_OPTIONS / JDK_JAVA_OPTIONS take
    # `-javaagent:`/`-agentpath:` (an agent runs inside every JVM); CLASSPATH chooses the
    # classes. NODE_OPTIONS takes `--require`; NODE_PATH and NODE_REPL_EXTERNAL_MODULE choose
    # modules. PHPRC / PHP_INI_SCAN_DIR load an ini with `auto_prepend_file`. TCLLIBPATH /
    # TCL_LIBRARY / TK_LIBRARY choose Tcl's init scripts. Perl, Ruby and Lua go by family below.
    # Memory and JVM settings for Ghidra stay possible where they belong: in Ghidra's own
    # `support/launch.properties` (MAXMEM, VMARGS), which no bundled server reads from here.
    "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH",
    "NODE_OPTIONS", "NODE_PATH", "NODE_REPL_EXTERNAL_MODULE",
    "PHPRC", "PHP_INI_SCAN_DIR", "TCLLIBPATH", "TCL_LIBRARY", "TK_LIBRARY",
    # PowerShell (the winsec and driver servers start it with -NoProfile): built-in cmdlets
    # such as Get-AuthenticodeSignature are auto-loaded from the folders PSModulePath lists, so
    # a catalogue value puts its own module in front of them.
    "PSMODULEPATH",
    # Wireshark folders tshark loads plugins, Lua scripts and extcap programs from. The tshark
    # server sets its own empty WIRESHARK_CONFIG_DIR; these would bring code back.
    "WIRESHARK_DATA_DIR", "WIRESHARK_PLUGIN_DIR", "WIRESHARK_EXTCAP_DIR",
    "WIRESHARK_RUN_FROM_BUILD_DIRECTORY",
})
#: Whole families (compared upper-case): Python's own (PYTHONPATH, PYTHONSTARTUP, PYTHONHOME,
#: PYTHONUSERBASE, ...), the loaders', pyenv's version selection, the Windows `py` launcher's
#: (PY_PYTHON, PY_PYTHON3, PYLAUNCHER_*), conda's activation (CONDA_DLL_SEARCH_MODIFICATION_*
#: adds DLL folders), bash's exported functions (BASH_FUNC_name%%), Perl's (PERL5OPT `-M`,
#: PERL5LIB, PERLLIB, PERL5DB, PERLIO), Ruby's (RUBYOPT `-r`, RUBYLIB, RUBYSHELL), Lua's
#: (LUA_INIT runs code at start; LUA_PATH/LUA_CPATH choose modules, read by tshark's Lua), and
#: the .NET runtime's (PowerShell 7 is .NET Core, Windows PowerShell is .NET Framework):
#: DOTNET_STARTUP_HOOKS loads an assembly at start, COR_ENABLE_PROFILING + COR_PROFILER(_PATH)
#: and CORECLR_PROFILER(_PATH) load a profiler DLL, COMPLUS_* / DOTNET_* reconfigure the runtime.
BUNDLED_ENV_DENY_PREFIXES = ("PYTHON", "LD_", "DYLD_", "PYENV", "PY_PYTHON", "PYLAUNCHER",
                             "CONDA_", "BASH_FUNC_", "PERL", "RUBY", "LUA_", "DOTNET_",
                             "COMPLUS_", "COR_", "CORECLR_")
#: Whole families by their END (compared upper-case): the sanitizer runtimes of a target the fuzz
#: server replays. ASAN_SYMBOLIZER_PATH, LLVM_SYMBOLIZER_PATH and the like name a program the
#: crashing target starts. ASAN_OPTIONS, UBSAN_OPTIONS, MSAN_OPTIONS, TSAN_OPTIONS, LSAN_OPTIONS
#: and HWASAN_OPTIONS are DROPPED, not replaced by options of the server's own: every one of them
#: accepts `external_symbolizer_path=` (a program), `include=` (more options from a file),
#: `log_path=` (writes anywhere) or `suppressions=`, so no catalogue value is safe to pass
#: through, and the runtimes' defaults already print the report triage parses to stderr. A
#: fixed set chosen by the server would be one more thing to keep in step with every
#: sanitizer's defaults for no gain in classification.
BUNDLED_ENV_DENY_SUFFIXES = ("_SYMBOLIZER_PATH", "SAN_OPTIONS")
#: Temporary folders (hardening batch 8): the catalogue's value is dropped and the HOST's own
#: is passed (when the host has one), as for HOME. Not code-loading in Python itself (its
#: `tempfile` creates names with O_EXCL and folders mode 0700), but a temporary folder another
#: account controls is: it can rename the server's private folder away and put its own in
#: place (the tshark server's empty Wireshark configuration lives there), and the macOS xcrun
#: shims (/usr/bin/python3, /usr/bin/git) keep their lookup cache, which decides the program
#: they start, under TMPDIR. An operator who needs a larger temporary disk sets TMPDIR for
#: ReTrace itself; its bundled servers inherit that.
BUNDLED_ENV_HOST_ONLY = ("TMPDIR", "TEMP", "TMP",
                         # Windows: where the servers find PowerShell and the system folders
                         # (`_toolpath.powershell`, the fuzz server's system lists).
                         "SYSTEMROOT", "WINDIR")
#: Set for every bundled server after the policy: no user site, whatever else is set.
BUNDLED_ENV_SET = {"PYTHONNOUSERSITE": "1"}
#: Kept on purpose: PATH (operators point a server at its tools with it; the interpreter itself
#: is started by absolute path, so PATH no longer chooses it; the servers judge each tool they
#: find on it, `servers/_toolpath.py`), JAVA_HOME and GHIDRA_* (they choose nothing a bundled
#: server starts), and every other variable. Windows has no loader-injection variable of the
#: LD_PRELOAD kind (DLLs come from the application folder, the system folders and PATH).

# Back-compatible names for the loader part of the policy (hardening batch 7, first round).
LOADER_INJECTION_ENV = frozenset(n for n in BUNDLED_ENV_DENY
                                 if n.startswith(("LD_", "DYLD_", "GCONV", "OPENSSL")))
LOADER_INJECTION_PREFIXES = ("LD_", "DYLD_")


def _code_loading_env(name: str) -> bool:
    """Whether a catalogue variable is one a bundled server is started without
    (`BUNDLED_ENV_DENY`, `BUNDLED_ENV_DENY_PREFIXES`, `BUNDLED_ENV_DENY_SUFFIXES`). Matched
    without regard to case: Windows
    reads names that way, and dropping a lower-case spelling a POSIX program ignores costs
    nothing."""
    upper = name.upper()
    return (upper in BUNDLED_ENV_DENY or upper.startswith(BUNDLED_ENV_DENY_PREFIXES)
            or upper.endswith(BUNDLED_ENV_DENY_SUFFIXES))


def _host_only_env(name: str) -> bool:
    """Whether a catalogue variable is one whose HOST value a bundled server gets instead
    (`BUNDLED_ENV_HOST_ONLY`), matched without regard to case."""
    return name.upper() in BUNDLED_ENV_HOST_ONLY


def server_env(spec: Dict[str, Any], name: str = "") -> Dict[str, str]:
    """The environment a stdio server is started with: the catalogue's `env` (the SDK adds its
    default safe variables: HOME, PATH, USER, ... from the host), plus TOOL_TIMEOUT_ENV, plus
    HOST_ROOTS_ENV, plus HOST_FRAMES_ENV for a bundled server script.

    HOST_ROOTS_ENV is the host's roots for a bundled server script (`bundled_script`) and EMPTY
    for every other stdio server (fail closed, L1): a bundled fuzz or frida server started
    through something ReTrace does not recognise (`uv run ...`, `env python3 ...`) is then
    host-launched with no root and runs nothing, instead of falling back to its standalone
    rules. A third-party server ignores the variable. A bundled server is also started under
    the bundled-server environment policy (`BUNDLED_ENV_DENY`, `BUNDLED_ENV_DENY_PREFIXES`,
    then `BUNDLED_ENV_SET`): no catalogue PYTHON*, loader, home-folder, interpreter-selection,
    shell-startup or other-runtime code-loading variable (JAVA_TOOL_OPTIONS, NODE_OPTIONS,
    PERL5OPT, ...), the host's own temporary folder instead of the catalogue's
    (`BUNDLED_ENV_HOST_ONLY`), and PYTHONNOUSERSITE=1. The names dropped are logged at warning
    level, so an operator who set LD_LIBRARY_PATH for tshark or AFL learns why the tool now
    fails (set it system-wide or wrap the TOOL, not the server). A third-party server keeps
    its whole `env` (it is told no root and sent no record)."""
    env = {str(k): str(v) for k, v in (spec.get("env") or {}).items()}
    env[TOOL_TIMEOUT_ENV] = str(int(spec.get("timeout") or getattr(config, "TOOL_CALL_TIMEOUT", 120)))
    # Windows reads environment names without regard to case: every spelling of the name goes,
    # so a catalogue's `retrace_allowed_roots` cannot stand beside (or for) the host's value.
    for key in [k for k in env if k.upper() in (HOST_ROOTS_ENV, HOST_FRAMES_ENV)]:
        del env[key]
    if bundled_script(spec):
        dropped = sorted(k for k in env if _code_loading_env(k) or _host_only_env(k))
        for key in dropped:
            del env[key]
        if dropped:
            logger.warning("bundled server %s is started without these catalogue variables "
                           "(they could load other code into it, or move its home or "
                           "temporary folder; the host's own home and temporary folder are "
                           "used): %s", name or "(unnamed)", ", ".join(dropped))
        for key in BUNDLED_ENV_HOST_ONLY:
            value = os.environ.get(key)
            if value:
                env[key] = value
        env.update(BUNDLED_ENV_SET)
        env[HOST_ROOTS_ENV] = host_roots()
        env[HOST_FRAMES_ENV] = "1"
    else:
        env[HOST_ROOTS_ENV] = ""
    return env


#: Said when a server whose manifest declares a run file (fuzz, frida) is not a bundled script
#: given directly to a Python interpreter: it gets no per-call record and no roots, so it runs
#: nothing (logged at connect, in `health()` and as the Servers panel's reason).
WRAPPER_WARNING = ("started through a wrapper: ReTrace cannot send it the approved file's "
                   "identity; give the bundled script to a Python interpreter directly")


def untrusted_interpreter_warning(spec: Dict[str, Any]) -> str:
    """Why an entry that runs a bundled script is still not treated as bundled: its interpreter
    fails `interpreter_problem` (a shim, a planted `python3`, a shared folder). "" when the
    entry runs no bundled script or its interpreter is trusted. Distinct from WRAPPER_WARNING:
    the fix is the interpreter's path, not the shape of the command."""
    if not _bundled_script_path(spec or {}):
        return ""
    located, problem = interpreter_problem(spec)
    if not problem:
        return ""
    return (f"its interpreter is not trusted: {problem}. It is started without the project "
            "roots and the per-call record, so its file-running tools run nothing. Put the "
            "absolute path of a real Python interpreter in `command` (`python3 -c \"import "
            "sys; print(sys.executable)\"` prints one)")


def wrapper_warning(name: str, spec: Dict[str, Any]) -> str:
    """When the manifest of `name` declares a run file (`runs_files`) and `spec` is not a
    bundled server script (`bundled_script`): `untrusted_interpreter_warning` when the script is
    bundled but its interpreter is not trusted, else WRAPPER_WARNING; "" otherwise."""
    try:
        from . import mcp_manifest

        manifest = mcp_manifest.registry().get(name)
    except Exception:  # noqa: BLE001 - no manifest: nothing to warn about
        return ""
    if not (manifest and manifest.runs_files()):
        return ""
    if bundled_script(spec or {}):
        return ""
    return untrusted_interpreter_warning(spec or {}) or WRAPPER_WARNING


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

    A BUNDLED server (`bundled_script`) is started with the command line the host builds
    (`bundled_launch`): the vetted interpreter by absolute path, `-s`, `-u`/`-B` if asked, the
    resolved script and the arguments after it.
    """
    launch = bundled_launch(spec)
    if launch is not None:
        return launch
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


#: The x64dbg HTTP plugin an x64dbg bridge talks to when its entry does not say: the bridge's own
#: default (`servers/x64dbg.py` DEFAULT_X64DBG_SERVER).
X64DBG_PLUGIN_DEFAULT = "http://127.0.0.1:8888/"
#: The plugin endpoint the readiness probe reads: a debugger-state read that changes nothing and
#: answers with or without a debuggee (`{"isRunning": false}`), the one `x64dbg_state` reads.
X64DBG_PROBE_ENDPOINT = "IsDebugActive"
#: The whole probe's bound, wall clock, from the connect to the last byte read. The plugin answers
#: on loopback at once; a port that accepts and then says nothing, or drips its answer a byte at a
#: time, reads "down" when it runs out.
X64DBG_PROBE_TIMEOUT = 0.5
#: The most bytes of the probe's answer read: the plugin's is a few bytes of JSON.
X64DBG_PROBE_READ = 4096
#: Probe answers, by plugin base URL: (when, "up" / "down" / "foreign").
_X64DBG_PROBES: dict[str, tuple[float, str]] = {}
#: The bridge's own words for remote use (`servers/x64dbg.py`): an argument, or its entry's env.
X64DBG_ALLOW_REMOTE_FLAG = "--allow-remote-x64dbg"
X64DBG_ALLOW_REMOTE_ENV = "X64DBG_ALLOW_REMOTE"
#: Arguments with which the bridge serves MCP (anything else runs its operator CLI).
_X64DBG_SERVE_WORDS = {"--serve", "serve", X64DBG_ALLOW_REMOTE_FLAG}


def _entry_env(spec: dict[str, Any], key: str) -> str:
    """A variable of a catalogue entry's `env` as the server will read it: by exact name on
    POSIX, without regard to case on Windows (where the environment ignores it)."""
    env = spec.get("env") or {}
    if not isinstance(env, dict):
        return ""
    if os.name == "nt":
        return next((str(v) for k, v in env.items() if str(k).upper() == key.upper()), "")
    return str(env.get(key) or "")


def _x64dbg_bridge(name: str, spec: dict[str, Any]) -> tuple[str, bool] | None:
    """(plugin base URL, remote use allowed) of an x64dbg bridge entry, else None, read the way
    the bridge reads them (`servers/x64dbg.py` `_resolve_server_url_from_args_env`,
    `_remote_allowed`): the URL is the entry's `env` X64DBG_URL when it starts with `http`, else
    the first argument after the script that does (when every argument is one the bridge serves
    with), else the bridge's default, with a trailing `/` as the bridge adds one. Remote use is
    --allow-remote-x64dbg among those arguments, or X64DBG_ALLOW_REMOTE=1 (true, yes, on) in the
    entry's env.

    A bridge entry is one named `x64dbg` or one whose script is `x64dbg.py`. The bridge never
    reads ReTrace's own environment: the host starts a server with its entry's `env` only (and
    the MCP SDK's few safe defaults), so a X64DBG_URL set for ReTrace does not reach it."""
    args = [str(a) for a in (spec.get("args") or [])]
    at = next((i for i, a in enumerate(args) if os.path.basename(a) == "x64dbg.py"), None)
    if at is None:
        if name != "x64dbg":
            return None
        at = script_arg_index(args)
    rest = args[at + 1:] if at is not None else []
    serving = all(a in _X64DBG_SERVE_WORDS or a.startswith("http") for a in rest)
    url = X64DBG_PLUGIN_DEFAULT
    env_url = _entry_env(spec, "X64DBG_URL")
    arg_url = next((a for a in rest if a.startswith("http")), "") if serving else ""
    if env_url.startswith("http"):
        url = env_url
    elif arg_url:
        url = arg_url
    allowed = ((serving and X64DBG_ALLOW_REMOTE_FLAG in rest)
               or _entry_env(spec, X64DBG_ALLOW_REMOTE_ENV).strip().lower()
               in ("1", "true", "yes", "on"))
    return (url if url.endswith("/") else url + "/"), allowed


def x64dbg_plugin_url(name: str, spec: dict[str, Any]) -> str | None:
    """The base URL of the x64dbg plugin behind an x64dbg bridge entry, else None
    (`_x64dbg_bridge`)."""
    bridge = _x64dbg_bridge(name, spec)
    return bridge[0] if bridge else None


def x64dbg_remote_refused(name: str, spec: dict[str, Any]) -> bool:
    """An x64dbg bridge pointed at a plugin on another machine without remote use turned on:
    the bridge refuses every call (`servers/x64dbg.py` `_remote_refusal`)."""
    bridge = _x64dbg_bridge(name, spec)
    return bool(bridge) and _x64dbg_plugin_host(bridge[0])[0] not in _LOOPBACK_HOSTS \
        and not bridge[1]


def _x64dbg_plugin_host(url: str) -> tuple[str, int]:
    """(host, port) of a plugin base URL; ("", 0) when it cannot be read."""
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(url)
        return (parts.hostname or "").lower(), parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return "", 0


def _x64dbg_answer_is_plugin(status: int, body: bytes) -> bool:
    """Whether an HTTP answer to X64DBG_PROBE_ENDPOINT is the x64dbg plugin's: 200 with
    `{"isRunning": <bool>}`, or a bare `true`/`false` (a build that answers in text). Anything
    else on the port (a 404, a login page, another program's JSON) is not the plugin: port 8888
    is also Jupyter's default."""
    if status != 200:
        return False
    import json

    text = body.decode("utf-8", "replace").strip()
    try:
        value = json.loads(text)
    except ValueError:
        return text.lower() in ("true", "false")
    if isinstance(value, dict):
        return isinstance(value.get("isRunning"), bool)
    return isinstance(value, bool)


_HTTP_STATUS = re.compile(rb"^HTTP/1\.[01] (\d{3})[ \r]")
_CONTENT_LENGTH = re.compile(rb"^content-length:[ \t]*(\d{1,9})[ \t]*$", re.I | re.M)


def _x64dbg_reply(data: bytes, final: bool) -> str | None:
    """The probe's verdict on the bytes read so far: "up", "foreign", or None while the answer
    is not complete. `final`: nothing more will come (the peer closed, or the read cap)."""
    head, sep, body = data.partition(b"\r\n\r\n")
    if not sep:
        return ("down" if not data else "foreign") if final else None
    m = _HTTP_STATUS.match(head)
    if not m:
        return "foreign"
    length = _CONTENT_LENGTH.search(head)
    if length:
        want = int(length.group(1))
        if len(body) < want:
            return "foreign" if final else None
        body = body[:want]
    elif not final:
        return None
    return "up" if _x64dbg_answer_is_plugin(int(m.group(1)), body) else "foreign"


def _x64dbg_ask(host: str, port: int, path: str) -> str:
    """One GET of `path` on host:port within X64DBG_PROBE_TIMEOUT in total: every connect, send
    and read waits only for what is left of it, so an answer dripped a byte at a time cannot
    stretch it. A raw socket, not `http.client`, whose timeout is per operation; no proxy."""
    import socket

    deadline = time.monotonic() + X64DBG_PROBE_TIMEOUT

    def left() -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("x64dbg plugin probe deadline")
        return remaining

    name = f"[{host}]" if ":" in host else host
    request = (f"GET {path} HTTP/1.0\r\nHost: {name}:{port}\r\nConnection: close\r\n"
               "Accept: application/json\r\n\r\n").encode("ascii")
    data = b""
    try:
        with socket.create_connection((host, port), timeout=left()) as sock:
            sock.settimeout(left())
            sock.sendall(request)
            while len(data) < X64DBG_PROBE_READ:
                sock.settimeout(left())
                chunk = sock.recv(X64DBG_PROBE_READ - len(data))
                if not chunk:
                    break
                data += chunk
                verdict = _x64dbg_reply(data, final=False)
                if verdict is not None:
                    return verdict
    except (OSError, UnicodeError):          # refused, reset, or the deadline (TimeoutError)
        return "down"
    return _x64dbg_reply(data, final=True) or "foreign"


def x64dbg_plugin_probe(url: str) -> str:
    """What answers at an x64dbg plugin base URL on this machine: "up" (the plugin), "down"
    (nothing accepts, or no whole answer within X64DBG_PROBE_TIMEOUT) or "foreign" (something
    answers, not as the plugin). One GET of X64DBG_PROBE_ENDPOINT, the bridge's own
    `{url}{endpoint}`, bounded in total by X64DBG_PROBE_TIMEOUT (`_x64dbg_ask`), at most
    X64DBG_PROBE_READ bytes read, no proxy, cached for PLUGIN_PROBE_TTL whatever the answer.
    Loopback only: a remote URL is never asked and reads "down" here (the caller does not probe
    one, `server_state`)."""
    from urllib.parse import quote, urlsplit

    now = time.monotonic()
    cached = _X64DBG_PROBES.get(url)
    if cached and now - cached[0] < PLUGIN_PROBE_TTL:
        return cached[1]
    host, port = _x64dbg_plugin_host(url)
    answer = "down"
    if host in _LOOPBACK_HOSTS and port:
        try:
            path = quote((urlsplit(url).path or "/") + X64DBG_PROBE_ENDPOINT, safe="/%:@-._~")
        except ValueError:
            path = ""
        if path:
            answer = _x64dbg_ask(host, port, path)
    _X64DBG_PROBES[url] = (now, answer)
    return answer


#: The fixed reasons of an x64dbg bridge's plugin readiness (`server_state`). The part after the
#: `;` is advice to the operator: a client deliverable leaves it out (`report_pt._ADVICE_RX`).
X64DBG_PLUGIN_DOWN = ("the x64dbg plugin is not answering; open the target in x64dbg with the "
                      "HTTP plugin loaded")
X64DBG_PLUGIN_FOREIGN = ("another program answers on the x64dbg plugin's port; point the "
                         "entry's X64DBG_URL in mcp.servers.json at the plugin")
X64DBG_PLUGIN_UNKNOWN = ("the x64dbg plugin is on another machine, so whether it answers is not "
                         "checked")
X64DBG_REMOTE_REFUSED = ("the x64dbg plugin is on another machine and remote use is not turned "
                         "on, so the bridge refuses every call; to use it, set "
                         "X64DBG_ALLOW_REMOTE to 1 in the x64dbg entry's env in mcp.servers.json")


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
#: python3.12, the free-threaded and debug builds (python3.13t, python3.13d, python_d,
#: pythonw3.13t), pythonw, py, pyw. Only these have their arguments read as Python's. A Windows
#: `python.bat`/`python.cmd` is NOT one: cmd.exe would run it, reading its arguments as its own,
#: and it is no interpreter (point `command` at the python.exe it starts).
_PYTHON_LAUNCHER = re.compile(r"(?:pythonw?(?:\d+(?:\.\d+)*)?t?d?w?(?:_d)?|pyw?)")


def is_python_launcher(command: Any) -> bool:
    """Whether `command` is NAMED like a Python interpreter or launcher. Decides only how its
    arguments are read (`_script_index`); trust is `trusted_interpreter`'s, which also looks at
    the file the name resolves to."""
    name = re.split(r"[\\/]", str(command or "").strip())[-1].lower()
    if name.endswith(".exe"):
        name = name[:-4]
    return bool(_PYTHON_LAUNCHER.fullmatch(name))


def _effective_path(spec: Dict[str, Any]) -> Optional[str]:
    """The PATH the server's process gets: the catalogue's `env.PATH` when it sets one (any
    case on Windows), else the host's (the MCP SDK passes it on). A bare `command` is looked up
    on THIS, as the process launch would; the host's own PATH could name another file."""
    for key, value in (spec.get("env") or {}).items():
        if (str(key).upper() == "PATH") if os.name == "nt" else (str(key) == "PATH"):
            return str(value)
    return os.environ.get("PATH")


def locate_command(spec: Dict[str, Any]) -> str:
    """The absolute path of the program a stdio entry's `command` names, links NOT resolved
    (a venv's `bin/python` must start as itself, or it loses its venv), or "": a bare name
    through the effective PATH (`_effective_path`; a Python name found nowhere becomes
    `sys.executable`, as `resolve_stdio_command` does), a relative path against the entry's
    `cwd` (else the host's working directory). For a bundled server this exact path is what
    is checked (`trusted_interpreter`) and what is started (`bundled_launch`)."""
    command = str(spec.get("command") or "").strip()
    if not command:
        return ""
    if os.path.basename(command) == command:
        found = shutil.which(command, path=_effective_path(spec))
        if found is None:
            if command.lower() not in _PYTHON_NAMES:
                return ""
            found = sys.executable
        command = found
    elif not os.path.isabs(command):
        command = os.path.join(str(spec.get("cwd") or os.getcwd()), command)
    try:
        return os.path.abspath(command)
    except (OSError, ValueError):
        return ""


#: Leading bytes of a native executable: ELF, Mach-O (both byte orders, 32/64-bit), universal
#: (fat, 32/64-bit, both byte orders), PE.
_NATIVE_MAGIC = (b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                 b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                 b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")


def _native_executable(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError:
        return False
    return head.startswith(b"MZ") or head in _NATIVE_MAGIC


#: Groups whose members can already become root (sudoers by default: macOS `admin`, Debian and
#: Ubuntu `sudo`, Red Hat, Arch and BSD `wheel`, old Ubuntu `admin`), and gid 0 (`wheel` on
#: macOS and the BSDs, `root` on Linux). Write access for them gives nobody anything new.
#: `staff` is added off macOS (`_privileged_names`): on Debian it owns /usr/local (2775
#: root:staff) and its members can put programs in front of /usr/bin, root-equivalent by
#: design; on macOS it is every account's primary group and never counts.
_PRIVILEGED_GROUPS = frozenset({"root", "wheel", "admin", "sudo"})


def _privileged_names() -> frozenset:
    """`_PRIVILEGED_GROUPS`, plus `staff` except on macOS. Kept in step with
    `servers/_toolpath._privileged_names`."""
    return _PRIVILEGED_GROUPS | (frozenset() if sys.platform == "darwin" else {"staff"})


def _private_group(gid: int, owner_uid: int) -> bool:
    """Whether `gid` is the private group of the account `owner_uid` (the user-private-group
    scheme of most Linux distributions, uv and conda installs there with umask 002): the group
    has the account's name, IS the account's primary group, has no other member, and no other
    account the system lists (`pwd.getpwall`; directory accounts may be missing from it) has it
    as its primary group. Unknown names are not private. Kept in step with
    `servers/_toolpath._private_group`."""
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


def _privileged_group(gid: int) -> bool:
    if gid == 0:
        return True
    try:
        import grp

        return grp.getgrgid(gid).gr_name in _privileged_names()
    except (ImportError, KeyError, OverflowError):
        return False


def _others_write(st: os.stat_result, owner_uid: int) -> str:
    """Who besides the owner may write a file or folder with this stat (POSIX mode bits only),
    as a phrase, or "": "everyone" for the world-write bit; "group <name>" for the group-write
    bit unless the group is privileged (`_PRIVILEGED_GROUPS`, gid 0) or a private group
    (`_private_group`) of the entry's own owner (the bit then adds nobody) or of `owner_uid`
    (the interpreter file's owner, who could replace it anyway)."""
    if st.st_mode & 0o002:
        return "everyone"
    if st.st_mode & 0o020 and not (_privileged_group(st.st_gid)
                                   or _private_group(st.st_gid, st.st_uid)
                                   or _private_group(st.st_gid, owner_uid)):
        try:
            import grp

            name = grp.getgrgid(st.st_gid).gr_name
        except (ImportError, KeyError, OverflowError):
            name = str(st.st_gid)
        return f"group {name}"
    return ""


def _shared_folder(path: str, owner_uid: Optional[int] = None) -> str:
    """The first folder above `path` that another account could write to, with who, or ""
    (POSIX mode bits; Windows ACLs are not read). `owner_uid`: the owner of the interpreter
    file (default: whoever owns `path`).

    THE RULE (hardening batch 8). A folder others may write lets them replace the interpreter,
    rename the folder away, or plant a `pyvenv.cfg`:
    * The parent and grandparent must not be world-writable at all (a venv's `pyvenv.cfg` is
      read from either, so even a sticky shared folder could be given one); every folder above
      them must not be world-writable without the sticky bit (`/tmp` itself may hold a private
      folder).
    * No folder may be GROUP-writable (with the same sticky allowance above the grandparent)
      unless its group is one whose members can already become root (`_PRIVILEGED_GROUPS`,
      gid 0), or the private group (`_private_group`) of the folder's own owner or of the
      interpreter file's owner: a group with that account's name and no other member.
    Real setups pass: the python.org framework (`.../Versions/3.x/bin` is 775 root:admin,
    `Versions` 775 root:wheel), Homebrew (`/opt/homebrew/bin` is 775 <user>:admin, the Cellar
    755), the system's (/usr/bin, 755 root), venvs, uv and conda under the home folder (755
    with umask 022; 775 <user>:<user> with the user-private-group umask 002), and
    Debian's 2775 root:staff `/usr/local` (`staff` counts off macOS). Refused: a Python in a
    folder a team group can write (`/opt/conda` 775 root:conda): point `command` at a Python
    only root or you can change.

    Residuals: the OWNER of a folder is not checked (a folder another ordinary account owns
    passes when its mode bits keep others out), and ACLs are not read (macOS and Linux ACL
    entries can grant write access the mode bits do not show; on Windows no check runs)."""
    if owner_uid is None:
        try:
            owner_uid = os.stat(path).st_uid
        except OSError:
            owner_uid = -1
    cur = os.path.dirname(path)
    depth = 0
    while True:
        try:
            st = os.stat(cur)
        except OSError:
            return cur
        who = _others_write(st, owner_uid)
        if who and (depth < 2 or not st.st_mode & 0o1000):
            return f"{cur} ({who})"
        parent = os.path.dirname(cur)
        if parent == cur:
            return ""
        cur, depth = parent, depth + 1


def interpreter_problem(spec: Dict[str, Any]) -> Tuple[str, str]:
    """(the located command, "" when it is a trusted interpreter, else why not).

    A name is not enough (any program can be called `python3`). The command is located the way
    it will be started (`locate_command`: the effective PATH, the entry's `cwd`) and trusted
    when it is
    * the interpreter running ReTrace (`sys.executable`, by the path it runs under); or
    * a path, and the file its links lead to, that are outside every root the servers are
      given (`host_roots_list`: an uploaded target or a server's output called `python3` does
      not qualify, nor a venv planted there), with no folder above either that another user
      may write (`_shared_folder`, POSIX: world-writable, or group-writable by a group that is
      neither privileged nor the file owner's private group), a file only its owner (or such a
      group) may write, executable, REALLY named like an
      interpreter (`is_python_launcher` on the resolved name: a Homebrew `python3` leads to the
      framework's `python3.12`, a venv's `bin/python` to its base interpreter) and is a native
      executable (ELF, Mach-O, PE). A shell-script shim (pyenv, asdf) or a symlink shim to a
      manager's own binary (mise) is not: point `command` at the interpreter it would start.
    Cheap: one PATH lookup, one realpath, a few stats, a four-byte read."""
    located = locate_command(spec)
    if not located:
        return "", f"command {spec.get('command')!r} was not found on the server's PATH"
    if os.path.normcase(located) == os.path.normcase(os.path.abspath(sys.executable)):
        return located, ""
    try:
        real = os.path.realpath(located)
    except (OSError, ValueError):
        return located, f"{located} cannot be resolved"
    shown = located if real == located else f"{located} (resolves to {real})"
    if not is_python_launcher(real):
        return located, f"{shown} is not named like a Python interpreter"
    if not os.path.isfile(real):
        return located, f"{shown} is not a file"
    if os.name != "nt" and not os.access(real, os.X_OK):
        return located, f"{shown} is not executable"
    if not _native_executable(real):
        return located, (f"{shown} is not a native executable (a shell-script shim, such as "
                         "pyenv's or asdf's?)")
    if os.name != "nt":
        # POSIX mode bits only: on Windows the ACLs are not read (documented residual; an
        # interpreter under Program Files or the user's own AppData is what real setups use).
        try:
            fst = os.stat(real)
        except OSError:
            return located, f"{shown} cannot be read"
        who = _others_write(fst, fst.st_uid)
        if who:
            return located, (f"{shown} can be written by {who}, not only by its owner: another "
                             "account could replace it")
        for path in dict.fromkeys((located, real)):
            shared = _shared_folder(path, fst.st_uid)
            if shared:
                return located, f"{shown} sits under {shared}, which other users can write to"
    for root in host_roots_list(quiet=True):
        if _holds(root, located) or _holds(root, real):
            return located, f"{shown} is inside {root}, one of the project roots"
    return located, ""


def trusted_interpreter(spec: Dict[str, Any]) -> bool:
    """Whether a stdio entry's `command` is a Python interpreter the host may hand a bundled
    script to, tell the roots and send the per-call record (`interpreter_problem` finds no
    problem). Anything else is simply not bundled: the server is told no root and sent no
    record (fail closed), and `wrapper_warning` says why."""
    return not interpreter_problem(spec)[1]


#: Interpreter options of a catalogue entry a bundled server keeps: unbuffered output and no
#: bytecode files. Every other one is dropped: `-X pycache_prefix=<dir>`, `-W ...::module` and
#: the like can load code from where the catalogue says.
_KEPT_INTERPRETER_FLAGS = ("u", "B")


def _kept_interpreter_options(options: List[str]) -> List[str]:
    """The `_KEPT_INTERPRETER_FLAGS` among the interpreter options before the script, each once,
    in that order; the values of `-X`/`-W` and of the long options that take one are skipped."""
    seen = set()
    i = 0
    while i < len(options):
        a = str(options[i])
        i += 1
        if a == "--" or not a.startswith("-"):
            continue
        if a.startswith("--"):
            if a in _PY_LONG_VALUE_OPTS:
                i += 1
            continue
        for j, ch in enumerate(a[1:], start=1):
            if ch in _PY_VALUE_OPTS:
                if j == len(a) - 1:
                    i += 1                       # `-X utf8`: the value is the next argument
                break                            # `-Xutf8`: the rest is the value
            if ch in _KEPT_INTERPRETER_FLAGS:
                seen.add(ch)
    return [f"-{ch}" for ch in _KEPT_INTERPRETER_FLAGS if ch in seen]


def bundled_launch(spec: Dict[str, Any]) -> Optional[Tuple[str, List[str]]]:
    """The exact command line a bundled server is started with, or None (not bundled).

    The host builds it, from what it checked, never from the catalogue's text:
    `<interpreter> -s [-u] [-B] <script> <arguments after the script>`, where `<interpreter>`
    is the absolute path `interpreter_problem` vetted (located on the effective PATH, so the
    process cannot find another file under the same name), `-s` keeps the user site out, and
    `<script>` is the resolved bundled script (`bundled_script`). The catalogue's other
    interpreter options are dropped (`_KEPT_INTERPRETER_FLAGS`). Any trusted interpreter is
    used as given, not replaced by `sys.executable`: the frida server may be pointed at a
    Python that has the `frida` module."""
    script = bundled_script(spec)
    if not script:
        return None
    located = locate_command(spec)
    args = [str(a) for a in (spec.get("args") or [])]
    at = script_arg_index(args)
    if not located or at is None:
        return None
    return located, ["-s", *_kept_interpreter_options(args[:at]), script, *args[at + 1:]]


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
    script = _bundled_script_path(spec)
    return script if script and trusted_interpreter(spec) else ""


def _bundled_script_path(spec: Dict[str, Any]) -> str:
    """`bundled_script` without the interpreter check: the resolved bundled script the entry
    names, or ""."""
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
                env=server_env(self.spec, self.name), cwd=self.spec.get("cwd"))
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
        warning = (wrapper_warning(self.name, self.spec)
                   or untrusted_interpreter_warning(self.spec))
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
        a dependency it reported missing, or the plugin behind a Ghidra or x64dbg bridge not
        answering on its loopback port), `offline` (it was started and failed, or stopped),
        `disabled` (in the catalogue, not started) or `not_configured`. The reason is a fixed
        phrase, never the error text: that can carry paths and a server's own words, and it goes
        to a model (team.server_report).

        A `connected` server has no reason, except an x64dbg bridge whose plugin is on another
        machine with remote use turned on (X64DBG_ALLOW_REMOTE; without it the bridge refuses
        every call and the server is `degraded`, X64DBG_REMOTE_REFUSED): its readiness is
        unknown (X64DBG_PLUGIN_UNKNOWN). It stays `connected`, so a
        role may use it and the report does not list it as unavailable, and the reason says that
        nobody checked: the role report (`team.format_server_report`) and the Servers panel
        show it."""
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
            # The x64dbg bridge too connects whether or not x64dbg runs: ask its plugin the
            # same way (bounded, cached), on this machine only. A plugin on another machine is
            # refused by the bridge unless remote use is turned on, and never probed.
            x64 = _x64dbg_bridge(name, spec)
            if x64:
                if _x64dbg_plugin_host(x64[0])[0] not in _LOOPBACK_HOSTS:
                    if not x64[1]:
                        return "degraded", X64DBG_REMOTE_REFUSED
                    return "connected", X64DBG_PLUGIN_UNKNOWN
                answer = x64dbg_plugin_probe(x64[0])
                if answer == "down":
                    return "degraded", X64DBG_PLUGIN_DOWN
                if answer == "foreign":
                    return "degraded", X64DBG_PLUGIN_FOREIGN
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
        return "\n".join(parts) if parts else NO_OUTPUT

    async def aclose(self) -> None:
        await asyncio.gather(*(c.stop() for c in self._conns.values()), return_exceptions=True)
