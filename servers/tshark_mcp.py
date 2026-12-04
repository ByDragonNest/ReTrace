"""MCP server wrapping tshark: transport-security findings from a capture file (W4-3).

One tool, `transport_security_audit(pcap)`. tshark dissects the capture (pcap or pcapng, any link
type, TCP reassembly); ReTrace's own rule set (`reforge.transport_security`, the one the offline
pcap heuristics apply too) turns the dissected fields into vulnerability evidence, each item with
its frame numbers and CWE: cleartext credentials (CWE-523), secrets in cleartext (CWE-319), weak
TLS negotiation (CWE-757), executables fetched over HTTP (CWE-494), cleartext application data
(CWE-319). OCSP/CRL traffic, OS connectivity probes, loopback and TLS-upgraded flows are excluded.

The four listing tools this server had (protocol hierarchy, HTTP requests, DNS queries, TCP
conversations) were removed: a list of hosts, names and conversations is the shape of IOC triage,
not evidence of a weakness in the software under audit.

Requires tshark on PATH (install Wireshark / tshark), or TSHARK_PATH.
"""
import os
import subprocess
import sys
import time
from typing import Annotated, Dict, List, Optional

from pydantic import Field

# Resolve external tools without depending on the PATH the MCP client happened to inherit.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _toolpath import resolve as _tool  # noqa: E402
from _contract import ToolError, offload, refuse_network_path  # noqa: E402
from _reforge_locator import ensure_reforge, missing_reforge_message  # noqa: E402

_REFORGE_ROOT, _TRIED = ensure_reforge()

from mcp.server.fastmcp import FastMCP  # noqa: E402

try:
    from reforge import transport_security as TS
    _IMPORT_ERROR = ""
except Exception as _e:  # noqa: BLE001
    TS = None
    _IMPORT_ERROR = str(_e)

mcp = FastMCP("tshark")
CAP = 8000

#: tshark's own limit. It stays below the host's `timeout_seconds` for this tool
#: (manifests/tshark.json), so tshark's message, not the host's, says what happened.
MAX_TIMEOUT = 300
Timeout = Annotated[int, Field(ge=5, le=MAX_TIMEOUT,
                               description="Seconds tshark may run (5-300).")]

#: The fields read per frame, in output order. Values that could carry a credential (the
#: Authorization header, the LDAP simple-bind password) are reduced to a scheme or a presence
#: flag as soon as they are read and never printed.
FIELDS: List[str] = [
    "frame.number", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst", "tcp.srcport", "tcp.dstport",
    "tcp.len", "tls.record.content_type", "tls.handshake.type", "tls.handshake.version",
    "tls.handshake.extensions.supported_version", "tls.handshake.ciphersuite",
    "http.request.method", "http.request.uri", "http.host", "http.content_type",
    "http.authorization", "http.proxy_authorization", "http.response.code",
    "ftp.request.command", "ftp.request.arg", "pop.request.command", "imap.request.command",
    "smtp.req.command", "smtp.req.parameter", "ldap.simple", "ldap.requestName",
]
#: Only frames a rule can read: TCP payload on a cleartext service port, or a dissected
#: application or TLS message. Bare SYN/ACK/FIN segments never match `tcp.len > 0`.
_PORTS = " ".join(str(p) for p in sorted(TS.CLEARTEXT_PORTS)) if TS else "21 23 25 80"
DISPLAY_FILTER = (f"tcp.len > 0 && (tcp.port in {{{_PORTS}}} || http || tls.handshake.type == 2 "
                  "|| ftp || pop || imap || smtp || ldap)")
#: tshark's message naming fields this version does not know ("Some fields aren't valid").
_INVALID_FIELDS_HINT = "aren't valid"
_LDAP_STARTTLS_OID = "1.3.6.1.4.1.1466.20037"


def _run(pcap: str, args: List[str], timeout: int) -> subprocess.CompletedProcess:
    exe = _tool("tshark")
    if not exe:
        raise ToolError("tshark is not installed. Install Wireshark/tshark, or set TSHARK_PATH "
                        "in this server's env block of mcp.servers.json.")
    try:
        return subprocess.run([exe, "-r", pcap] + args, capture_output=True, text=True,
                              timeout=timeout, errors="replace")
    except subprocess.TimeoutExpired:
        raise ToolError(f"tshark did not finish within {timeout}s. Retry with a larger `timeout` "
                        f"(up to {MAX_TIMEOUT}) or a smaller capture.") from None
    except OSError as e:
        raise ToolError(f"tshark could not be started: {e}") from None


def _field_args(fields: List[str]) -> List[str]:
    args = ["-n", "-Y", DISPLAY_FILTER, "-T", "fields", "-E", "header=n", "-E", "separator=/t",
            "-E", "occurrence=f", "-E", "quote=n"]
    for f in fields:
        args += ["-e", f]
    return args


def _invalid_fields(stderr: str, fields: List[str]) -> List[str]:
    """The requested fields an older tshark reports as unknown (it lists them one per line)."""
    if _INVALID_FIELDS_HINT not in (stderr or ""):
        return []
    named = {line.strip() for line in stderr.splitlines()}
    return [f for f in fields if f in named]


def _int(value: str, base: int = 10) -> Optional[int]:
    value = (value or "").strip()
    if not value:
        return None
    try:
        return int(value, 0) if value.lower().startswith("0x") else int(value, base)
    except ValueError:
        return None


def packet_from_fields(row: Dict[str, str]):
    """One tshark fields row as the rule set's `Packet`. Credential-bearing values are reduced
    to what a rule needs (a scheme, a presence flag) here, before anything else sees them."""
    frame = _int(row.get("frame.number", "")) or 0
    sport = _int(row.get("tcp.srcport", "")) or 0
    dport = _int(row.get("tcp.dstport", "")) or 0
    p = TS.Packet(frame=frame, src=row.get("ip.src") or row.get("ipv6.src") or "",
                  dst=row.get("ip.dst") or row.get("ipv6.dst") or "", sport=sport, dport=dport,
                  payload_len=_int(row.get("tcp.len", "")) or 0)
    if row.get("tls.record.content_type") or row.get("tls.handshake.type"):
        p.tls = True
    if _int(row.get("tls.handshake.type", "")) == 2:
        p.tls_server_hello = True
        p.tls_version = (_int(row.get("tls.handshake.extensions.supported_version", ""), 16)
                         or _int(row.get("tls.handshake.version", ""), 16))
        p.tls_cipher = _int(row.get("tls.handshake.ciphersuite", ""), 16)
    method = row.get("http.request.method") or ""
    if method:
        p.http_request, p.http_method = True, method
        p.http_uri = row.get("http.request.uri") or ""
    elif row.get("http.response.code"):
        p.http_response = True
    p.http_host = row.get("http.host") or ""
    p.http_content_type = row.get("http.content_type") or ""
    auth = row.get("http.authorization") or row.get("http.proxy_authorization") or ""
    if auth:
        p.http_auth_scheme = auth.strip().split(" ", 1)[0].lower()
    if p.http_auth_scheme != "basic" and p.http_uri:
        p.secret = TS._secret_name(p.http_uri)
    command = ""
    ftp = (row.get("ftp.request.command") or "").upper()
    if ftp:
        command = ftp if ftp != "AUTH" else f"AUTH {(row.get('ftp.request.arg') or '').upper()}"
        arg = (row.get("ftp.request.arg") or "").strip().lower()
        if ftp == "USER" and arg in ("anonymous", "ftp"):
            p.user_anonymous = True
    for key in ("pop.request.command", "imap.request.command"):
        if row.get(key):
            command = row[key].upper()
    smtp = (row.get("smtp.req.command") or "").upper()
    if smtp:
        mech = (row.get("smtp.req.parameter") or "").split(" ", 1)[0].upper()
        command = f"AUTH {mech}" if smtp == "AUTH" and mech else smtp
    if row.get("ldap.simple"):
        command = "LDAP SIMPLE BIND"
    elif (row.get("ldap.requestName") or "").strip() == _LDAP_STARTTLS_OID:
        command = "LDAP STARTTLS"
    p.command = command
    return p


def _render(name: str, findings: List[dict], stats: Dict[str, int]) -> str:
    excluded = (f"excluded: {stats.get('excluded_certificate_infrastructure', 0)} certificate-"
                f"infrastructure flow(s) (OCSP/CRL), {stats.get('excluded_connectivity_probes', 0)}"
                f" OS connectivity probe(s), {stats.get('excluded_upgraded_to_tls', 0)} flow(s) "
                f"upgraded to TLS, {stats.get('excluded_loopback', 0)} loopback flow(s)")
    read = (f"{stats.get('packets', 0)} frame(s) with TCP payload read, "
            f"{stats.get('flows_with_payload', 0)} flow(s), "
            f"{stats.get('tls_server_hellos', 0)} TLS ServerHello(s)")
    if not findings:
        return (f"No transport-security weakness observed in {name} ({read}; {excluded}).")
    lines = [f"# Transport-security audit: {len(findings)} item(s) in {name}",
             f"{read}; {excluded}. Frame numbers are tshark's (`#<frame>`); credentials and "
             "tokens are redacted.", ""]
    for f in findings:
        lines.append(f"## {f['id']}: {f['title']} ({f['severity'].upper()}, "
                     f"{', '.join(f['cwe'])}, {f['count']} occurrence(s))")
        lines.append(f["summary"])
        lines.extend(f"- {e}" for e in f["evidence"])
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


@mcp.tool()
@offload
def transport_security_audit(pcap: str, timeout: Timeout = 120) -> str:
    """Transport-security findings in a capture file, each with its frame numbers and CWE:
    credentials sent in cleartext (HTTP Basic, FTP/POP3/IMAP/SMTP logins, LDAP simple bind;
    CWE-523), secrets in cleartext payloads or URLs (CWE-319), TLS below 1.2 or a broken cipher
    suite negotiated (CWE-757), executables fetched over plain HTTP (CWE-494), and application
    data with no transport encryption (CWE-319). OCSP/CRL traffic, OS connectivity probes,
    loopback and STARTTLS-upgraded flows are excluded. Credentials are redacted. Reads the local
    capture only; contacts nothing."""
    if TS is None:
        raise ToolError(missing_reforge_message("transport_security_audit", _TRIED, _IMPORT_ERROR))
    refuse_network_path(pcap, "pcap")
    if not os.path.isfile(pcap):
        raise ToolError(f"capture file not found: {pcap}. Pass the absolute path of a .pcap or "
                        ".pcapng file, or load an uploaded capture with parse_artifact.")
    timeout = max(5, min(int(timeout), MAX_TIMEOUT))
    deadline = time.monotonic() + timeout
    fields = list(FIELDS)
    proc = _run(pcap, _field_args(fields), timeout)
    unknown = _invalid_fields(proc.stderr, fields)
    if unknown and proc.returncode != 0:
        # An older tshark lacks a dissector field: run again without it (that rule reads less),
        # within the same deadline, so the two runs together never exceed `timeout`.
        left = int(deadline - time.monotonic())
        if left < 1:
            raise ToolError(f"tshark did not finish within {timeout}s. Retry with a larger "
                            f"`timeout` (up to {MAX_TIMEOUT}) or a smaller capture.")
        fields = [f for f in fields if f not in unknown]
        proc = _run(pcap, _field_args(fields), left)
    if proc.returncode != 0 and not (proc.stdout or "").strip():
        raise ToolError(f"tshark failed (exit {proc.returncode}): "
                        f"{(proc.stderr or '').strip()[:600]}. Check that the file is a capture "
                        "tshark can read.")
    auditor = TS.Auditor()
    for line in (proc.stdout or "").splitlines():
        values = line.split("\t")
        if len(values) < 2:
            continue
        auditor.add(packet_from_fields(dict(zip(fields, values))))
    out = _render(os.path.basename(pcap), auditor.findings(), auditor.stats())
    if unknown:
        out += f"\n(This tshark does not know the fields {', '.join(unknown)}: rules reading them " \
               "saw nothing.)\n"
    return out[:CAP] + ("\n…(truncated)" if len(out) > CAP else "")


if __name__ == "__main__":
    mcp.run()
