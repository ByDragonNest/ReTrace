# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "requests>=2,<3",
#     "mcp>=1.2.0,<2",
# ]
# ///

import requests
import argparse
import logging
import time
from urllib.parse import urljoin

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

try:
    # Run the multi-call helpers in a worker thread, so a slow decompilation does not hold the
    # server's event loop (W2-5). Optional: a copy of this bridge outside servers/ still runs.
    import os as _os
    import sys as _sys

    _sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
    from _contract import offload
except ImportError:  # pragma: no cover - the bridge copied without servers/_contract.py
    def offload(fn=None, **_kwargs):
        return fn if fn is not None else (lambda f: f)

DEFAULT_GHIDRA_SERVER = "http://127.0.0.1:8080/"

# Seconds to wait for the Ghidra plugin. Decompiling or disassembling a large function takes far
# longer than a listing, and 5 s for everything turned a slow decompilation into
# "Request failed: Read timed out". Both stay below ReTrace's default tool timeout (120 s).
TIMEOUT = 15
SLOW_TIMEOUT = 60
_SLOW_ENDPOINTS = {"decompile", "decompile_function", "disassemble_function"}
# The composite helpers below make several plugin calls; they stop at this budget and say so.
COMPOSITE_BUDGET = 180   # below their timeout_seconds (240) in manifests/ghidra.json


def _timeout(endpoint: str) -> int:
    return SLOW_TIMEOUT if endpoint in _SLOW_ENDPOINTS else TIMEOUT


def _unreachable(endpoint: str, exc: Exception) -> ToolError:
    # The error contract (W2-5): a call that did not happen raises, so the MCP client sees
    # `isError` and ReTrace never records "Request failed" as evidence.
    if isinstance(exc, requests.exceptions.Timeout):
        return ToolError(f"Ghidra did not answer '{endpoint}' within {_timeout(endpoint)}s. "
                         "Retry once; for a very large function, read it in parts with "
                         "disassemble_function or the xrefs instead.")
    return ToolError(f"Ghidra is not reachable at {ghidra_server_url} ({exc}). Start Ghidra with "
                     "the GhidraMCP plugin enabled and the target program open, then retry.")


def _http_error(endpoint: str, response) -> ToolError:
    return ToolError(f"Ghidra answered '{endpoint}' with HTTP {response.status_code}: "
                     f"{response.text.strip()[:400]}")

logger = logging.getLogger(__name__)

mcp = FastMCP("ghidra-mcp")

# Initialize ghidra_server_url with default value
ghidra_server_url = DEFAULT_GHIDRA_SERVER

def safe_get(endpoint: str, params: dict = None) -> list:
    """
    Perform a GET request with optional query parameters.
    """
    if params is None:
        params = {}

    url = urljoin(ghidra_server_url, endpoint)

    try:
        response = requests.get(url, params=params, timeout=_timeout(endpoint))
    except requests.exceptions.RequestException as e:
        raise _unreachable(endpoint, e) from None
    response.encoding = 'utf-8'
    if not response.ok:
        raise _http_error(endpoint, response)
    return response.text.splitlines()

def safe_post(endpoint: str, data: dict | str) -> str:
    url = urljoin(ghidra_server_url, endpoint)
    body = data if isinstance(data, dict) else data.encode("utf-8")
    try:
        response = requests.post(url, data=body, timeout=_timeout(endpoint))
    except requests.exceptions.RequestException as e:
        raise _unreachable(endpoint, e) from None
    response.encoding = 'utf-8'
    if not response.ok:
        raise _http_error(endpoint, response)
    return response.text.strip()

@mcp.tool()
def list_methods(offset: int = 0, limit: int = 100) -> list:
    """
    List all function names in the program with pagination.
    """
    return safe_get("methods", {"offset": offset, "limit": limit})

@mcp.tool()
def list_classes(offset: int = 0, limit: int = 100) -> list:
    """
    List all namespace/class names in the program with pagination.
    """
    return safe_get("classes", {"offset": offset, "limit": limit})

@mcp.tool()
def decompile_function(name: str) -> str:
    """
    Decompile a specific function by name and return the decompiled C code.
    """
    return safe_post("decompile", name)

@mcp.tool()
def rename_function(old_name: str, new_name: str) -> str:
    """
    Rename a function by its current name to a new user-defined name.
    """
    return safe_post("renameFunction", {"oldName": old_name, "newName": new_name})

@mcp.tool()
def rename_data(address: str, new_name: str) -> str:
    """
    Rename a data label at the specified address.
    """
    return safe_post("renameData", {"address": address, "newName": new_name})

@mcp.tool()
def list_segments(offset: int = 0, limit: int = 100) -> list:
    """
    List all memory segments in the program with pagination.
    """
    return safe_get("segments", {"offset": offset, "limit": limit})

@mcp.tool()
def list_imports(offset: int = 0, limit: int = 100) -> list:
    """
    List imported symbols in the program with pagination.
    """
    return safe_get("imports", {"offset": offset, "limit": limit})

@mcp.tool()
def list_exports(offset: int = 0, limit: int = 100) -> list:
    """
    List exported functions/symbols with pagination.
    """
    return safe_get("exports", {"offset": offset, "limit": limit})

@mcp.tool()
def list_namespaces(offset: int = 0, limit: int = 100) -> list:
    """
    List all non-global namespaces in the program with pagination.
    """
    return safe_get("namespaces", {"offset": offset, "limit": limit})

@mcp.tool()
def list_data_items(offset: int = 0, limit: int = 100) -> list:
    """
    List defined data labels and their values with pagination.
    """
    return safe_get("data", {"offset": offset, "limit": limit})

@mcp.tool()
def search_functions_by_name(query: str, offset: int = 0, limit: int = 100) -> list:
    """
    Search for functions whose name contains the given substring.
    """
    if not query:
        return ["Error: query string is required"]
    return safe_get("searchFunctions", {"query": query, "offset": offset, "limit": limit})

@mcp.tool()
def rename_variable(function_name: str, old_name: str, new_name: str) -> str:
    """
    Rename a local variable within a function.
    """
    return safe_post("renameVariable", {
        "functionName": function_name,
        "oldName": old_name,
        "newName": new_name
    })

@mcp.tool()
def get_function_by_address(address: str) -> str:
    """
    Get a function by its address.
    """
    return "\n".join(safe_get("get_function_by_address", {"address": address}))

@mcp.tool()
def get_current_address() -> str:
    """
    Get the address currently selected by the user.
    """
    return "\n".join(safe_get("get_current_address"))

@mcp.tool()
def get_current_function() -> str:
    """
    Get the function currently selected by the user.
    """
    return "\n".join(safe_get("get_current_function"))

@mcp.tool()
def list_functions() -> list:
    """
    List all functions in the database.
    """
    return safe_get("list_functions")

@mcp.tool()
def decompile_function_by_address(address: str) -> str:
    """
    Decompile a function at the given address.
    """
    return "\n".join(safe_get("decompile_function", {"address": address}))

@mcp.tool()
def disassemble_function(address: str) -> list:
    """
    Get assembly code (address: instruction; comment) for a function.
    """
    return safe_get("disassemble_function", {"address": address})

@mcp.tool()
def set_decompiler_comment(address: str, comment: str) -> str:
    """
    Set a comment for a given address in the function pseudocode.
    """
    return safe_post("set_decompiler_comment", {"address": address, "comment": comment})

@mcp.tool()
def set_disassembly_comment(address: str, comment: str) -> str:
    """
    Set a comment for a given address in the function disassembly.
    """
    return safe_post("set_disassembly_comment", {"address": address, "comment": comment})

@mcp.tool()
def rename_function_by_address(function_address: str, new_name: str) -> str:
    """
    Rename a function by its address.
    """
    return safe_post("rename_function_by_address", {"function_address": function_address, "new_name": new_name})

@mcp.tool()
def set_function_prototype(function_address: str, prototype: str) -> str:
    """
    Set a function's prototype.
    """
    return safe_post("set_function_prototype", {"function_address": function_address, "prototype": prototype})

@mcp.tool()
def set_local_variable_type(function_address: str, variable_name: str, new_type: str) -> str:
    """
    Set a local variable's type.
    """
    return safe_post("set_local_variable_type", {"function_address": function_address, "variable_name": variable_name, "new_type": new_type})

@mcp.tool()
def get_xrefs_to(address: str, offset: int = 0, limit: int = 100) -> list:
    """
    Get all references to the specified address (xref to).
    
    Args:
        address: Target address in hex format (e.g. "0x1400010a0")
        offset: Pagination offset (default: 0)
        limit: Maximum number of references to return (default: 100)
        
    Returns:
        List of references to the specified address
    """
    return safe_get("xrefs_to", {"address": address, "offset": offset, "limit": limit})

@mcp.tool()
def get_xrefs_from(address: str, offset: int = 0, limit: int = 100) -> list:
    """
    Get all references from the specified address (xref from).
    
    Args:
        address: Source address in hex format (e.g. "0x1400010a0")
        offset: Pagination offset (default: 0)
        limit: Maximum number of references to return (default: 100)
        
    Returns:
        List of references from the specified address
    """
    return safe_get("xrefs_from", {"address": address, "offset": offset, "limit": limit})

@mcp.tool()
def get_function_xrefs(name: str, offset: int = 0, limit: int = 100) -> list:
    """
    Get all references to the specified function by name.
    
    Args:
        name: Function name to search for
        offset: Pagination offset (default: 0)
        limit: Maximum number of references to return (default: 100)
        
    Returns:
        List of references to the specified function
    """
    return safe_get("function_xrefs", {"name": name, "offset": offset, "limit": limit})

@mcp.tool()
def list_strings(offset: int = 0, limit: int = 2000, filter: str = None) -> list:
    """
    List all defined strings in the program with their addresses.
    
    Args:
        offset: Pagination offset (default: 0)
        limit: Maximum number of strings to return (default: 2000)
        filter: Optional filter to match within string content
        
    Returns:
        List of strings with their addresses
    """
    params = {"offset": offset, "limit": limit}
    if filter:
        params["filter"] = filter
    return safe_get("strings", params)


# ============================================================================
#  VULN-RESEARCH HELPERS (added) — composite tools built on existing endpoints.
#  No Ghidra-plugin (Java) changes required; purely client-side orchestration.
# ============================================================================
import re as _re

_DANGEROUS_APIS = (
    "createprocess", "winexec", "shellexecute", "system", "popen", "wsystem",
    "strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf", "memcpy",
    "lstrcpy", "lstrcat", "loadlibrary", "getprocaddress", "virtualalloc",
    "virtualprotect", "writeprocessmemory", "regsetvalue", "reggetvalue",
    "regqueryvalue", "fopen", "createfile", "wfopen", "_open", "_wfopen",
)


@mcp.tool()
def find_dangerous_imports() -> list:
    """Vuln-audit helper: list imported symbols filtered to a built-in set of dangerous APIs
    (command/exec, memory copy, library load, file/registry, allocation). Quickly maps the
    attack surface so you can go straight to the risky call sites."""
    imports = safe_get("imports", {"offset": 0, "limit": 2000})
    out = [line for line in imports if any(api in line.lower() for api in _DANGEROUS_APIS)]
    return out or ["(no known dangerous imports found)"]


@mcp.tool()
@offload
def decompile_callers(name: str, limit: int = 5) -> str:
    """Vuln-audit helper: find the call sites (xrefs) of a function/import `name` and decompile each
    CALLER. This is the sink->caller step: see how a dangerous sink is invoked and whether its
    arguments are attacker-controllable. Returns the concatenated decompiled callers."""
    refs = safe_get("function_xrefs", {"name": name, "offset": 0, "limit": limit * 4})
    addrs = []
    for line in refs:
        for m in _re.findall(r"0x[0-9a-fA-F]+", line):
            if m not in addrs:
                addrs.append(m)
    if not addrs:
        return f"No xrefs found to '{name}'."
    out = [f"# Call sites of '{name}': {', '.join(addrs[:limit])}", ""]
    deadline = time.monotonic() + COMPOSITE_BUDGET
    for i, a in enumerate(addrs[:limit]):
        if time.monotonic() + SLOW_TIMEOUT > deadline:     # would overrun the budget
            out.append(f"(stopped at the {COMPOSITE_BUDGET}s budget: callers {', '.join(addrs[i:limit])} "
                       "not decompiled; use decompile_function_by_address on them)")
            break
        try:
            code = "\n".join(safe_get("decompile_function", {"address": a}))
        except ToolError as e:
            code = f"(not decompiled: {e})"
        out.append(f"## Caller @ {a}\n{code}\n")
    return "\n".join(out)


@mcp.tool()
@offload
def string_uses(substring: str, limit: int = 20) -> str:
    """Vuln-audit helper: find defined strings containing `substring` and, for each, the code
    locations that reference it (xrefs to the string address). Useful to locate where a hardcoded
    path / command / format string is actually used in the code."""
    strings = safe_get("strings", {"offset": 0, "limit": 2000, "filter": substring})
    out = []
    deadline = time.monotonic() + COMPOSITE_BUDGET
    for line in strings[:limit]:
        if time.monotonic() + TIMEOUT > deadline:          # would overrun the budget
            out.append(f"(stopped at the {COMPOSITE_BUDGET}s budget: lower `limit` or refine `substring`)")
            break
        addrs = _re.findall(r"0x[0-9a-fA-F]+", line)
        if not addrs:
            out.append(line)
            continue
        try:
            refs = safe_get("xrefs_to", {"address": addrs[0], "offset": 0, "limit": 20})
        except ToolError as e:
            refs = [f"(xrefs unavailable: {e})"]
        out.append(f"{line}\n    used at: {', '.join(refs) if refs else '(no xref)'}")
    return "\n".join(out) if out else f"No strings containing '{substring}'."


def main():
    parser = argparse.ArgumentParser(description="MCP server for Ghidra")
    parser.add_argument("--ghidra-server", type=str, default=DEFAULT_GHIDRA_SERVER,
                        help=f"Ghidra server URL, default: {DEFAULT_GHIDRA_SERVER}")
    parser.add_argument("--mcp-host", type=str, default="127.0.0.1",
                        help="Host to run MCP server on (only used for sse), default: 127.0.0.1")
    parser.add_argument("--mcp-port", type=int,
                        help="Port to run MCP server on (only used for sse), default: 8081")
    parser.add_argument("--transport", type=str, default="stdio", choices=["stdio", "sse"],
                        help="Transport protocol for MCP, default: stdio")
    args = parser.parse_args()
    
    # Use the global variable to ensure it's properly updated
    global ghidra_server_url
    if args.ghidra_server:
        ghidra_server_url = args.ghidra_server
    
    if args.transport == "sse":
        try:
            # Set up logging
            log_level = logging.INFO
            logging.basicConfig(level=log_level)
            logging.getLogger().setLevel(log_level)

            # Configure MCP settings
            mcp.settings.log_level = "INFO"
            if args.mcp_host:
                mcp.settings.host = args.mcp_host
            else:
                mcp.settings.host = "127.0.0.1"

            if args.mcp_port:
                mcp.settings.port = args.mcp_port
            else:
                mcp.settings.port = 8081

            logger.info(f"Connecting to Ghidra server at {ghidra_server_url}")
            logger.info(f"Starting MCP server on http://{mcp.settings.host}:{mcp.settings.port}/sse")
            logger.info(f"Using transport: {args.transport}")

            mcp.run(transport="sse")
        except KeyboardInterrupt:
            logger.info("Server stopped by user")
    else:
        mcp.run()
        
if __name__ == "__main__":
    main()

