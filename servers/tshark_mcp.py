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
import tempfile
import threading
import time
import unicodedata
from typing import Annotated, Dict, List, Optional

from pydantic import Field

# Resolve external tools without depending on the PATH the MCP client happened to inherit.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _toolpath import resolve as _tool  # noqa: E402
from _contract import ToolError, offload, one_line, refuse_network_path  # noqa: E402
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
#: Bounds on what is read from tshark's output: rows, bytes, one line. A capture can be any size,
#: and the output is streamed, never held whole; past a bound tshark is stopped and the result
#: says the audit covers the frames read until then.
MAX_ROWS = 500_000
MAX_OUTPUT_BYTES = 256 * 1024 * 1024
MAX_LINE = 64 * 1024
#: stderr kept for the error message and the unknown-field check.
_STDERR_KEPT = 16 * 1024

#: The fields read per frame, in output order. Values that could carry a credential (the
#: Authorization header, the LDAP simple-bind password, the TCP payload) are reduced to a scheme,
#: a presence flag or a marker name as soon as they are read and never printed.
FIELDS: List[str] = [
    "frame.number", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst", "tcp.srcport", "tcp.dstport",
    "tcp.len", "tls.record.content_type", "tls.handshake.type", "tls.handshake.version",
    "tls.handshake.extensions.supported_version", "tls.handshake.ciphersuite",
    "http.request.method", "http.request.uri", "http.host", "http.content_type",
    "http.authorization", "http.proxy_authorization", "http.response.code",
    "ftp.request.command", "ftp.request.arg", "pop.request.command", "imap.request.command",
    "smtp.req.command", "smtp.req.parameter", "ldap.simple", "ldap.requestName",
    # The segment's bytes, searched for a secret marker by the rule the raw decoder applies to
    # the same bytes (`transport_security.payload_secret`), so the two front-ends agree.
    "tcp.payload",
]
#: Characters kept of each field before anything reads it (a value is the sender's to make as
#: long as it likes). The payload is hex, possibly colon-separated: three characters a byte.
FIELD_CAP = 4096
_FIELD_CAPS = {"http.host": 255, "ip.src": 64, "ip.dst": 64, "ipv6.src": 64, "ipv6.dst": 64,
               "tcp.payload": 3 * (TS.PAYLOAD_SCAN if TS else 4096)}
#: Only frames a rule can read: TCP payload on a cleartext service port, or a dissected
#: application or TLS message. Bare SYN/ACK/FIN segments never match `tcp.len > 0`. Written as
#: `tcp.port == N || ...`, valid on every tshark version (a set literal's element separator
#: changed in Wireshark 4.0: whitespace before, commas after).
_PORTS = sorted(TS.CLEARTEXT_PORTS) if TS else [21, 23, 25, 80]
DISPLAY_FILTER = ("tcp.len > 0 && (" + " || ".join(f"tcp.port == {p}" for p in _PORTS)
                  + " || http || tls.handshake.type == 2 || ftp || pop || imap || smtp"
                  " || ldap)")
#: tshark's message naming fields this version does not know ("Some fields aren't valid").
_INVALID_FIELDS_HINT = "aren't valid"
_LDAP_STARTTLS_OID = "1.3.6.1.4.1.1466.20037"
#: The most characters of one evidence line shown (frame, endpoints, method, redacted path).
EVIDENCE_LINE_CAP = 400


class _Run:
    """One streamed tshark run: the return code, the head of stderr, and why reading stopped
    early (a bound, or the deadline), if it did."""

    def __init__(self) -> None:
        self.returncode = 0
        self.stderr = ""
        self.stopped = ""
        self.rows = 0
        self.malformed = 0


def _clean_env(confdir: str) -> Dict[str, str]:
    """tshark's environment with an empty personal configuration: no preferences, no personal
    Lua plugins or dissectors from the account that runs the server."""
    env = dict(os.environ)
    env["WIRESHARK_CONFIG_DIR"] = confdir
    env["XDG_CONFIG_HOME"] = confdir
    if os.name != "nt":
        env["HOME"] = confdir           # ~/.local/lib/wireshark/plugins (personal plugins)
    return env


def _stream(pcap: str, fields: List[str], timeout: float, row) -> _Run:
    """Run tshark on `pcap` and hand each well-formed fields row (exactly one value per field)
    to `row`. Bounded: `timeout` seconds, MAX_ROWS rows, MAX_OUTPUT_BYTES bytes, MAX_LINE per
    line; past a bound tshark is stopped and `_Run.stopped` says which."""
    exe = _tool("tshark")
    if not exe:
        raise ToolError("tshark is not installed. Install Wireshark/tshark, or set TSHARK_PATH "
                        "in this server's env block of mcp.servers.json.")
    out = _Run()
    with tempfile.TemporaryDirectory(prefix="retrace-tshark-") as confdir, \
            tempfile.TemporaryFile() as err:
        try:
            proc = subprocess.Popen([exe, "-r", pcap] + _field_args(fields),
                                    stdout=subprocess.PIPE, stderr=err, stdin=subprocess.DEVNULL,
                                    text=True, errors="replace", env=_clean_env(confdir))
        except OSError as e:
            raise ToolError(f"tshark could not be started: {e}") from None
        expired = threading.Event()

        def _expire() -> None:
            expired.set()
            proc.kill()

        timer = threading.Timer(max(0.0, timeout), _expire)
        timer.start()
        size = 0
        try:
            while True:
                line = proc.stdout.readline(MAX_LINE)
                if not line:
                    break
                size += len(line)
                if not line.endswith("\n"):
                    # Longer than MAX_LINE: not a row this audit reads; skip the rest of it.
                    out.malformed += 1
                    while line and not line.endswith("\n"):
                        line = proc.stdout.readline(MAX_LINE)
                        size += len(line)
                    continue
                values = line.rstrip("\r\n").split("\t")
                if len(values) != len(fields):
                    out.malformed += 1
                    continue
                out.rows += 1
                row(dict(zip(fields, values)))
                if out.rows >= MAX_ROWS or size >= MAX_OUTPUT_BYTES:
                    out.stopped = (f"stopped after {out.rows} frame(s) "
                                   f"({size // (1024 * 1024)} MiB of output)")
                    proc.kill()
                    break
        finally:
            timer.cancel()
            proc.stdout.close()
            proc.wait()
        out.returncode = proc.returncode
        err.seek(0)
        out.stderr = err.read(_STDERR_KEPT).decode("utf-8", "replace")
    if expired.is_set():
        if not out.rows:
            raise ToolError(f"tshark did not finish within {int(timeout)}s. Retry with a larger "
                            f"`timeout` (up to {MAX_TIMEOUT}) or a smaller capture.")
        out.stopped = out.stopped or f"stopped at the {int(timeout)}s limit after {out.rows} frame(s)"
    return out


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


def _capped(row: Dict[str, str]) -> Dict[str, str]:
    return {k: (v or "")[:_FIELD_CAPS.get(k, FIELD_CAP)] for k, v in row.items()}


def _payload_bytes(value: str) -> bytes:
    """`tcp.payload` as bytes: hex, with or without the colons older versions print."""
    text = (value or "").replace(":", "").strip()
    if len(text) % 2:
        text = text[:-1]
    try:
        return bytes.fromhex(text)
    except ValueError:
        return b""


def packet_from_fields(row: Dict[str, str]):
    """One tshark fields row as the rule set's `Packet`. Every field is capped first; values that
    can carry a credential are reduced to what a rule needs (a scheme, a presence flag, a marker
    name) here, before anything else sees them, and the payload bytes are dropped."""
    row = _capped(row)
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
        p.http_request, p.http_method = True, method[:16]
        p.http_uri = row.get("http.request.uri") or ""
    elif row.get("http.response.code"):
        p.http_response = True
    p.http_host = row.get("http.host") or ""
    p.http_content_type = (row.get("http.content_type") or "")[:200]
    auth = row.get("http.authorization") or row.get("http.proxy_authorization") or ""
    if auth:
        p.http_auth_scheme = auth.strip().split(" ", 1)[0].lower()[:20]
    command = ""
    ftp = (row.get("ftp.request.command") or "").upper()[:10]
    if ftp:
        command = ftp if ftp != "AUTH" else \
            f"AUTH {(row.get('ftp.request.arg') or '').upper()[:10]}"
        arg = (row.get("ftp.request.arg") or "").strip().lower()
        if ftp == "USER" and arg in ("anonymous", "ftp"):
            p.user_anonymous = True
    for key in ("pop.request.command", "imap.request.command"):
        if row.get(key):
            command = row[key].upper()[:20]
    smtp = (row.get("smtp.req.command") or "").upper()[:10]
    if smtp:
        mech = (row.get("smtp.req.parameter") or "").split(" ", 1)[0].upper()[:20]
        command = f"AUTH {mech}" if smtp == "AUTH" and mech else smtp
    if row.get("ldap.simple"):
        command = "LDAP SIMPLE BIND"
    elif (row.get("ldap.requestName") or "").strip() == _LDAP_STARTTLS_OID:
        command = "LDAP STARTTLS"
    p.command = command
    # The same marker rule the raw decoder applies to the same bytes; then the bytes are gone.
    p.secret = TS.payload_secret(p, _payload_bytes(row.get("tcp.payload", "")))
    return p


def _shown_name(path: str) -> str:
    """The capture's file name as the output's header shows it: no control or format characters
    (a line break or a bidi override in a file name must not shape the evidence), bounded."""
    name = os.path.basename(path)
    return "".join(ch for ch in name if not unicodedata.category(ch).startswith("C"))[:120] \
        or "capture"


def _render(name: str, findings: List[dict], stats: Dict[str, int]) -> str:
    excluded = (f"excluded: {stats.get('excluded_certificate_infrastructure', 0)} certificate-"
                f"infrastructure request(s) (OCSP/CRL), "
                f"{stats.get('excluded_connectivity_probes', 0)} OS connectivity probe(s), "
                f"{stats.get('excluded_upgraded_to_tls', 0)} flow(s) upgraded to TLS, "
                f"{stats.get('excluded_loopback', 0)} loopback flow(s)")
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
        # An evidence line carries the capture's words: a Host header, a request path, a
        # Content-Type, a server address. One line each, capped: a header value cannot start a
        # line of its own and forge an item or a heading.
        lines.extend(f"- {one_line(e, EVIDENCE_LINE_CAP)}" for e in f["evidence"])
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


@mcp.tool()
@offload
def transport_security_audit(pcap: str, timeout: Timeout = 120) -> str:
    """Transport-security findings in a capture file, each with its frame numbers and CWE:
    credentials sent in cleartext (HTTP Basic, FTP/POP3/IMAP/SMTP logins, LDAP simple bind;
    CWE-523), secrets in cleartext payloads or URLs (CWE-319), TLS below 1.2 or a broken cipher
    suite negotiated (CWE-757), executables fetched over plain HTTP (CWE-494), and application
    data with no transport encryption (CWE-319). OCSP/CRL requests, OS connectivity probes,
    loopback and STARTTLS-upgraded flows are excluded from the cleartext-transport item; a
    credential is reported wherever it travelled in clear. Credentials are redacted. Reads the
    local capture only; contacts nothing."""
    if TS is None:
        raise ToolError(missing_reforge_message("transport_security_audit", _TRIED, _IMPORT_ERROR))
    refuse_network_path(pcap, "pcap")
    if not os.path.isfile(pcap):
        raise ToolError(f"capture file not found: {pcap}. Pass the absolute path of a .pcap or "
                        ".pcapng file, or load an uploaded capture with parse_artifact.")
    timeout = max(5, min(int(timeout), MAX_TIMEOUT))
    deadline = time.monotonic() + timeout
    fields = list(FIELDS)
    auditor = TS.Auditor()

    def feed(row: Dict[str, str]) -> None:
        auditor.add(packet_from_fields(row))

    run = _stream(pcap, fields, timeout, feed)
    unknown = _invalid_fields(run.stderr, fields)
    if unknown and run.returncode != 0 and not run.rows:
        # An older tshark lacks a dissector field: run again without it (that rule reads less),
        # within the same deadline, so the two runs together never exceed `timeout`.
        left = deadline - time.monotonic()
        if left < 1:
            raise ToolError(f"tshark did not finish within {timeout}s. Retry with a larger "
                            f"`timeout` (up to {MAX_TIMEOUT}) or a smaller capture.")
        fields = [f for f in fields if f not in unknown]
        run = _stream(pcap, fields, left, feed)
    if run.returncode != 0 and not run.rows and not run.stopped:
        raise ToolError(f"tshark failed (exit {run.returncode}): "
                        f"{one_line((run.stderr or '').strip(), 600)}. Check that the file is a "
                        "capture tshark can read.")
    out = _render(_shown_name(pcap), auditor.findings(), auditor.stats())
    if run.stopped:
        out += (f"\n(Partial audit: tshark was {run.stopped}; the frames after that were not "
                "read.)\n")
    if run.malformed:
        out += f"\n({run.malformed} output line(s) were not well-formed rows and were skipped.)\n"
    if unknown:
        out += f"\n(This tshark does not know the fields {', '.join(unknown)}: rules reading them " \
               "saw nothing.)\n"
    return out[:CAP] + ("\n…(truncated)" if len(out) > CAP else "")


if __name__ == "__main__":
    mcp.run()
