"""MCP server wrapping tshark — pcap analysis (protocols, HTTP, DNS, conversations).
Requires tshark on PATH (install Wireshark / tshark).
"""
import os
import subprocess
import sys
from typing import Annotated

from pydantic import Field

# Resolve external tools without depending on the PATH the MCP client happened to inherit.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _toolpath import resolve as _tool
from _contract import ToolError, offload

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("tshark")
CAP = 8000

#: tshark's own limit. It stays below the host's `timeout_seconds` for these tools
#: (manifests/tshark.json), so tshark's message, not the host's, says what happened.
MAX_TIMEOUT = 300
Timeout = Annotated[int, Field(ge=5, le=MAX_TIMEOUT,
                               description="Seconds tshark may run (5-300).")]


def _run(pcap, args, timeout):
    if not os.path.isfile(pcap):
        raise ToolError(f"capture file not found: {pcap}. Pass the absolute path of a .pcap or "
                        ".pcapng file, or load an uploaded capture with parse_artifact.")
    exe = _tool("tshark")
    if not exe:
        raise ToolError("tshark is not installed. Install Wireshark/tshark, or set TSHARK_PATH "
                        "in this server's env block of mcp.servers.json.")
    timeout = max(5, min(int(timeout), MAX_TIMEOUT))
    try:
        p = subprocess.run([exe, "-r", pcap] + args, capture_output=True, text=True,
                           timeout=timeout, errors="replace")
    except subprocess.TimeoutExpired:
        raise ToolError(f"tshark did not finish within {timeout}s. Retry with a larger `timeout` "
                        f"(up to {MAX_TIMEOUT}) or a smaller capture.") from None
    except OSError as e:
        raise ToolError(f"tshark could not be started: {e}") from None
    if p.returncode != 0 and not (p.stdout or "").strip():
        raise ToolError(f"tshark failed (exit {p.returncode}): {(p.stderr or '').strip()[:600]}. "
                        "Check that the file is a capture tshark can read.")
    return p.stdout or ""


def _cap(s):
    return s[:CAP] + ("\n…(truncated)" if len(s) > CAP else "")


@mcp.tool()
@offload
def tshark_protocols(pcap: str, timeout: Timeout = 120) -> str:
    """Protocol hierarchy of a capture file (which protocols and volumes are present)."""
    return _cap(_run(pcap, ["-q", "-z", "io,phs"], timeout))


@mcp.tool()
@offload
def tshark_http(pcap: str, timeout: Timeout = 120) -> str:
    """HTTP requests in a capture: destination IP, host, method, URI, user-agent."""
    out = _run(pcap, ["-Y", "http.request", "-T", "fields", "-e", "ip.dst",
                      "-e", "http.host", "-e", "http.request.method", "-e", "http.request.uri",
                      "-e", "http.user_agent", "-E", "separator=|"], timeout)
    return _cap(out or "No HTTP requests.")


@mcp.tool()
@offload
def tshark_dns(pcap: str, timeout: Timeout = 120) -> str:
    """DNS queries in a capture file."""
    out = _run(pcap, ["-Y", "dns.flags.response==0", "-T", "fields",
                      "-e", "dns.qry.name", "-E", "separator=|"], timeout)
    return _cap(out or "No DNS queries.")


@mcp.tool()
@offload
def tshark_conversations(pcap: str, timeout: Timeout = 120) -> str:
    """TCP conversations (endpoints, packets, bytes) in a capture file."""
    return _cap(_run(pcap, ["-q", "-z", "conv,tcp"], timeout))


if __name__ == "__main__":
    mcp.run()
