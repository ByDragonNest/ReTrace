"""One transport-security rule set for network captures (W4-3).

Two front-ends read captures, and both apply THESE rules, so a capture answers the same way
whichever path read it:

* `heuristics.analyze_pcap` decodes a classic pcap itself (offline, pure Python, on upload) and
  dissects each TCP payload with `dissect()`;
* `servers/tshark_mcp.transport_security_audit` lets tshark dissect the capture (pcapng, any link
  type, TCP reassembly) and maps tshark's fields onto the same `Packet`.

What is reported is a vulnerability of the software that produced the traffic, each item with
the frame numbers that show it and a CWE:

=====================================  ========  ============================================
id                                     severity  CWE
=====================================  ========  ============================================
pcap.cleartext.http_auth               HIGH      CWE-523 (+319): HTTP Basic credentials
pcap.cleartext.credentials             HIGH      CWE-523 (+319): FTP/POP3/IMAP/SMTP/LDAP login
pcap.cleartext.secret_payload          HIGH      CWE-319: token/password/key in cleartext
pcap.tls.weak_negotiation              MEDIUM    CWE-757 (+326): TLS < 1.2 or a broken suite
pcap.cleartext.download                MEDIUM    CWE-494 (+319): executable fetched over HTTP
pcap.cleartext.transport               MEDIUM    CWE-319: application data with no encryption
=====================================  ========  ============================================

Precision rules (what is NOT a finding):

* Certificate-infrastructure requests: OCSP, CRL and AIA fetches over HTTP (`ocsp.*`, `crl*.*`,
  `application/ocsp-request`, `.crl`/`.crt` paths, the Windows CTL cabinets). Every TLS client
  makes them, the content is signed, and plain HTTP is how they are specified (RFC 6960, 5280).
* OS connectivity probes (Windows NCSI, Android, Apple, Firefox captive-portal checks): the
  operating system's traffic, not the target's.
  Both exclusions are decided per HTTP request (a response inherits its request's), never for a
  whole connection, and they never hide a credential or a secret: a Host or Content-Type header
  is the sender's to write, so `Host: ocsp.example` on a request carrying Basic credentials does
  not suppress the credential item, and does not hide the other requests on the connection.
* A connection with no application payload (a bare SYN, an ACK, a FIN): nothing travelled.
* A flow that upgraded to TLS (STARTTLS, STLS, AUTH TLS) or carried TLS records on a "cleartext"
  port is not reported as cleartext transport; a login sent in clear before (or despite) the
  upgrade is still reported, with the upgrade's frame.
* Loopback traffic: it never reaches a network an attacker can observe.
* Anonymous FTP logins (`USER anonymous`, then PASS): the "password" is an e-mail address by
  convention. Decided per login, so a later real login on the same connection is reported.
* A TLS record version in a ClientHello (0x0301 in every modern client's first record): only the
  version the SERVER selected (ServerHello, or its supported_versions extension) is negotiated.

Nothing here prints a credential: authorization values, passwords and command arguments are
never kept, a secret marker is reported by its key name only, and a request URI is shown through
`_redact_uri` (no user-info, no query values, no `;params`, token-shaped path segments masked).

Not IOC-shaped by construction: there is no listing of hosts, DNS names, conversations or
user-agents; an endpoint is printed only as part of the evidence for a weakness.
"""
from __future__ import annotations

import ipaddress
import re
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

#: Evidence lines per finding (the same cap `heuristics` uses).
EVIDENCE_CAP = 12
#: Frame numbers kept per flow (the evidence names the first few; `count` has the total).
_FRAMES_PER_FLOW = 6
#: Items of each kind kept while streaming (the finding's `count` keeps the true total).
_ITEMS_CAP = 64
#: Bounded flow table: a capture with more TCP flows than this is still read, and the excess is
#: counted in `stats.flows_untracked` (never silently dropped).
MAX_FLOWS = 50000

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

#: TCP service ports whose protocol carries application data with no transport encryption.
CLEARTEXT_PORTS: Dict[int, str] = {
    21: "FTP", 23: "Telnet", 25: "SMTP", 80: "HTTP", 110: "POP3", 143: "IMAP",
    389: "LDAP", 587: "SMTP", 1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
    11211: "memcached", 27017: "MongoDB", 9200: "Elasticsearch",
}
#: The encrypted alternative named in the evidence.
TLS_ALTERNATIVE: Dict[int, str] = {
    80: "443 (HTTPS)", 21: "FTPS/SFTP", 23: "SSH", 110: "995 (POP3S) or STLS",
    143: "993 (IMAPS) or STARTTLS", 389: "636 (LDAPS) or StartTLS", 25: "587 + STARTTLS",
    587: "STARTTLS",
}
#: Client-to-server ports whose first payload line is a command verb (FTP, SMTP, POP3, IMAP).
_COMMAND_PORTS = (21, 25, 110, 143, 587)
#: Ports that identify the server side of a flow when no dissected message says which it is.
_SERVICE_PORTS = set(CLEARTEXT_PORTS) | {443, 465, 563, 636, 853, 989, 990, 992, 993, 995,
                                         8000, 8080, 8443, 8888}

# --------------------------------------------------------------------------- TLS tables
TLS_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2",
                0x0304: "TLS 1.3"}
#: Below this a negotiated version is weak (RFC 8996 deprecates TLS 1.0 and 1.1).
MIN_GOOD_VERSION = 0x0303
#: Negotiated cipher suites that give no or broken confidentiality (IANA registry ids).
WEAK_SUITES: Dict[int, str] = {
    0x0000: "TLS_NULL_WITH_NULL_NULL", 0x0001: "TLS_RSA_WITH_NULL_MD5",
    0x0002: "TLS_RSA_WITH_NULL_SHA", 0x003B: "TLS_RSA_WITH_NULL_SHA256",
    0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5", 0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
    0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", 0x000B: "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA",
    0x000E: "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA", 0x0011: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
    0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", 0x0017: "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
    0x0019: "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
    0x0004: "TLS_RSA_WITH_RC4_128_MD5", 0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x0018: "TLS_DH_anon_WITH_RC4_128_MD5", 0xC002: "TLS_ECDH_ECDSA_WITH_RC4_128_SHA",
    0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", 0xC00C: "TLS_ECDH_RSA_WITH_RC4_128_SHA",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA", 0xC016: "TLS_ECDH_anon_WITH_RC4_128_SHA",
    0x0009: "TLS_RSA_WITH_DES_CBC_SHA", 0x000C: "TLS_DH_DSS_WITH_DES_CBC_SHA",
    0x000F: "TLS_DH_RSA_WITH_DES_CBC_SHA", 0x0012: "TLS_DHE_DSS_WITH_DES_CBC_SHA",
    0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA", 0x001A: "TLS_DH_anon_WITH_DES_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x0013: "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", 0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
    0x001B: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA", 0x0034: "TLS_DH_anon_WITH_AES_128_CBC_SHA",
    0x003A: "TLS_DH_anon_WITH_AES_256_CBC_SHA", 0xC018: "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
    0xC019: "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
}

# --------------------------------------------------------------------------- exclusions
_REVOCATION_HOST = re.compile(r"(^|\.)(ocsp\d*|[a-z0-9-]*ocsp[a-z0-9-]*)\.|^crl\d*\.", re.I)
_REVOCATION_TYPES = ("application/ocsp-request", "application/ocsp-response",
                     "application/pkix-crl", "application/pkix-cert", "application/x-x509-ca-cert",
                     "application/pkcs7-mime", "application/x-pkcs7-certificates",
                     "application/vnd.ms-cab-compressed+ctl")
_REVOCATION_PATH = re.compile(r"\.(crl|crt|cer|p7c|der)$|/(authrootstl|disallowedcertstl|"
                              r"pinrulesstl)\.cab$", re.I)
_CONNECTIVITY_HOSTS = ("msftconnecttest.com", "msftncsi.com", "connectivitycheck.gstatic.com",
                       "connectivitycheck.android.com", "clients3.google.com",
                       "captive.apple.com", "detectportal.firefox.com")

# --------------------------------------------------------------------------- payload markers
_SECRET_MARKER = re.compile(
    r"(password=|passwd=|pwd=|api[_-]?key=|apikey=|secret=|token=|access_token=|"
    r"client_secret=|authorization:\s*bearer\s|x-api-key:|aws_secret_access_key)", re.I)
_DOWNLOAD_PATH = re.compile(r"\.(exe|msi|msp|msu|msix|appx|dll|sys|scr|cab|jar|ps1|bat|cmd|vbs|"
                            r"dmg|pkg|deb|rpm|apk|sh|bin|zip|7z)$", re.I)
_DOWNLOAD_TYPES = ("application/x-msdownload", "application/x-msi", "application/x-ms-installer",
                   "application/vnd.microsoft.portable-executable", "application/x-dosexec",
                   "application/x-executable", "application/java-archive",
                   "application/vnd.android.package-archive", "application/x-apple-diskimage")
_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")
_CRED_COMMANDS = {"PASS", "LOGIN", "AUTH PLAIN", "AUTH LOGIN", "LDAP SIMPLE BIND"}
_UPGRADE_COMMANDS = {"STARTTLS", "STLS", "AUTH TLS", "AUTH SSL", "LDAP STARTTLS"}


@dataclass
class Packet:
    """One TCP segment with application payload, as either front-end sees it.

    The raw front-end fills the dissected fields from the payload bytes (`dissect`); the tshark
    front-end fills them from tshark's own fields. `secret` is a marker NAME (never a value).
    """
    frame: int
    src: str
    dst: str
    sport: int
    dport: int
    payload_len: int = 0
    tls: bool = False                       # a TLS record (any content type)
    tls_server_hello: bool = False
    tls_version: Optional[int] = None       # negotiated (ServerHello / supported_versions)
    tls_cipher: Optional[int] = None
    http_request: bool = False
    http_response: bool = False
    http_method: str = ""
    http_uri: str = ""
    http_host: str = ""
    http_content_type: str = ""
    http_auth_scheme: str = ""              # "basic", "bearer", ... (never the value)
    command: str = ""                       # PASS, LOGIN, AUTH PLAIN, STARTTLS, USER, ...
    user_anonymous: bool = False
    secret: str = ""


@dataclass
class _Flow:
    client: str
    cport: int
    server: str
    sport: int
    frames: List[int] = field(default_factory=list)   # frames of application data (not excluded)
    payload_packets: int = 0
    app_packets: int = 0                # payload segments outside an excluded HTTP message
    http: bool = False
    tls: bool = False
    upgrade_frame: Optional[int] = None  # the first STARTTLS / STLS / AUTH TLS command
    #: The exclusion of the HTTP message in progress ("" / "revocation" / "connectivity"). It
    #: is decided per request (a response and its continuation segments inherit it), never for
    #: the whole flow, so one request's Host header cannot hide another request's data.
    excluded: str = ""
    revocation: int = 0                 # excluded requests, counted
    connectivity: int = 0
    anonymous: bool = False             # the pending FTP login is anonymous (USER anonymous)
    anonymous_logins: int = 0
    creds: List[Tuple[int, str]] = field(default_factory=list)
    basic: List[Tuple[int, str]] = field(default_factory=list)
    secrets: List[Tuple[int, str]] = field(default_factory=list)
    downloads: List[Tuple[int, str]] = field(default_factory=list)


def _finding(fid, title, severity, confidence, cwe, summary, evidence, count=None
             ) -> Dict[str, Any]:
    ev = list(evidence)[:EVIDENCE_CAP]
    return {"id": fid, "title": title, "severity": severity, "confidence": round(confidence, 2),
            "cwe": cwe, "summary": summary, "evidence": ev,
            "count": count if count is not None else len(evidence)}


def _loopback(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_loopback
    except ValueError:
        return False


def _path_of(uri: str) -> str:
    """The path of a request URI without its query (an absolute-form URI loses scheme/host)."""
    u = uri.split("#", 1)[0].split("?", 1)[0]
    m = re.match(r"^[a-z][a-z0-9+.-]*://[^/]*(/.*)?$", u, re.I)
    if m:
        u = m.group(1) or "/"
    return u


#: A query parameter name printed as is; anything else is shown as `[param]`.
_PARAM_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
#: A path segment that looks like a token, a key or a signed id: long, from a token alphabet, and
#: carrying digits (a word such as `installers` or `documentation` is kept).
_TOKEN_SEGMENT = re.compile(r"^(?=.*\d)[A-Za-z0-9_\-+=.~%]{20,}$")
#: Longest host and path shown in an evidence line.
HOST_CAP = 255
_HOST_SHOWN = 100
_URI_SHOWN = 200


def _redact_uri(uri: str) -> str:
    """A request URI as evidence may show it: no user-info (`user:pass@`), no fragment, no
    `;params`, every query value replaced by `[REDACTED]`, a query key shown only when it is a
    plain name (`[param]` otherwise), and long token-shaped path segments masked as `[token]`.
    The evidence names where a secret travelled, never the secret."""
    uri = str(uri or "").split("#", 1)[0]
    prefix = ""
    m = re.match(r"^([a-z][a-z0-9+.-]*://)([^/?]*)(.*)$", uri, re.I)
    if m:
        authority = m.group(2).rsplit("@", 1)[-1][:_HOST_SHOWN]
        prefix, uri = m.group(1) + authority, m.group(3)
    path, _, query = uri.partition("?")
    segments = []
    for seg in path.split("/"):
        seg = seg.split(";", 1)[0]
        segments.append("[token]" if _TOKEN_SEGMENT.match(seg) else seg)
    out = prefix + "/".join(segments)
    if query:
        keys = []
        for part in query.split("&"):
            if not part:
                continue
            key = part.split("=", 1)[0]
            keys.append(f"{key if _PARAM_NAME.match(key) else '[param]'}=[REDACTED]")
        out += "?" + "&".join(keys)
    return out[:_URI_SHOWN]


def _secret_name(text: str) -> str:
    m = _SECRET_MARKER.search(text or "")
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1).strip()).rstrip(":= ").lower()


#: Bytes of a payload searched for a secret marker (both front-ends).
PAYLOAD_SCAN = 4096


def payload_secret(pkt: "Packet", payload: bytes) -> str:
    """The secret marker NAME in a cleartext TCP payload, by the same rule for both front-ends
    (the raw decoder passes the segment's bytes, tshark its `tcp.payload` field): an HTTP message
    is searched whole (request line, headers, body start) unless it carries Basic credentials,
    which have their own item; a login command is the credential rule's; any other payload on a
    cleartext service port is searched. A TLS record is never searched."""
    if pkt.tls or not payload:
        return ""
    head = payload[:PAYLOAD_SCAN].decode("latin-1", "replace")
    if pkt.http_request or pkt.http_response:
        return "" if pkt.http_auth_scheme == "basic" else _secret_name(head)
    if pkt.command or pkt.dport in _COMMAND_PORTS:
        return ""
    if pkt.sport in CLEARTEXT_PORTS or pkt.dport in CLEARTEXT_PORTS:
        return _secret_name(head)
    return ""


# --------------------------------------------------------------------------- raw dissection
def _tls_server_hello(payload: bytes) -> Tuple[Optional[int], Optional[int]]:
    """(negotiated version, cipher suite) of a ServerHello at the start of `payload`, else
    (None, None). The selected version is the supported_versions extension when present (TLS
    1.3 keeps 0x0303 in the legacy field)."""
    try:
        if len(payload) < 5 + 4 + 2 + 32 + 1 or payload[0] != 0x16 or payload[5] != 0x02:
            return None, None
        p = 9                                         # record header (5) + handshake header (4)
        version = struct.unpack(">H", payload[p:p + 2])[0]
        p += 2 + 32
        sid_len = payload[p]
        p += 1 + sid_len
        if len(payload) < p + 3:
            return None, None
        cipher = struct.unpack(">H", payload[p:p + 2])[0]
        p += 3                                        # cipher (2) + compression (1)
        if len(payload) >= p + 2:
            ext_end = p + 2 + struct.unpack(">H", payload[p:p + 2])[0]
            p += 2
            while p + 4 <= min(ext_end, len(payload)):
                etype, elen = struct.unpack(">HH", payload[p:p + 4])
                if etype == 0x002B and elen == 2 and p + 6 <= len(payload):
                    version = struct.unpack(">H", payload[p + 4:p + 6])[0]
                p += 4 + elen
        return version, cipher
    except (struct.error, IndexError):
        return None, None


def _looks_tls(payload: bytes) -> bool:
    return (len(payload) >= 5 and payload[0] in (0x14, 0x15, 0x16, 0x17) and payload[1] == 3
            and payload[2] <= 4)


def dissect(pkt: Packet, payload: bytes) -> Packet:
    """Fill `pkt`'s dissected fields from its TCP payload bytes (the raw front-end)."""
    if not payload:
        return pkt
    if _looks_tls(payload):
        pkt.tls = True
        version, cipher = _tls_server_hello(payload)
        if version is not None:
            pkt.tls_server_hello, pkt.tls_version, pkt.tls_cipher = True, version, cipher
        return pkt
    head = payload[:4096]
    if head.startswith(_HTTP_METHODS) or head.startswith(b"HTTP/1."):
        text = head.decode("latin-1", "replace")
        lines = text.split("\r\n")
        first = lines[0].split(" ")
        if head.startswith(b"HTTP/1."):
            pkt.http_response = True
        else:
            pkt.http_request = True
            pkt.http_method = first[0]
            pkt.http_uri = first[1] if len(first) > 1 else ""
        for line in lines[1:]:
            if not line:
                break
            name, _, value = line.partition(":")
            name, value = name.strip().lower(), value.strip()
            if name == "host":
                pkt.http_host = value[:HOST_CAP]
            elif name == "content-type":
                pkt.http_content_type = value[:200]
            elif name in ("authorization", "proxy-authorization") and value:
                pkt.http_auth_scheme = value.split(" ", 1)[0].lower()
        pkt.secret = payload_secret(pkt, payload)
        return pkt
    if pkt.dport in _COMMAND_PORTS:
        line = head.split(b"\r\n", 1)[0].decode("latin-1", "replace").strip()
        words = line.split()
        if pkt.dport == 143 and len(words) >= 2:
            words = words[1:]                         # IMAP: drop the tag
        verb = words[0].upper() if words else ""
        if verb == "AUTH" and len(words) >= 2:
            verb = f"AUTH {words[1].upper()}"
        pkt.command = verb
        if verb == "USER" and len(words) >= 2 and words[1].lower() in ("anonymous", "ftp"):
            pkt.user_anonymous = True
        return pkt
    pkt.secret = payload_secret(pkt, payload)
    return pkt


# --------------------------------------------------------------------------- the rule set
class Auditor:
    """Streams `Packet`s and yields the transport-security findings. Bounded memory: per flow a
    few frame numbers and capped item lists, never the payloads."""

    def __init__(self) -> None:
        self.flows: Dict[Tuple[str, int, str, int], _Flow] = {}
        self.tls_hellos: List[Tuple[int, str, int, int, Optional[int]]] = []
        self.tls_hello_total = 0
        self.weak_tls_total = 0
        self.packets = 0
        self.untracked = 0

    @staticmethod
    def _server_is_dst(p: Packet) -> bool:
        if p.http_request or p.command:
            return True
        if p.http_response or p.tls_server_hello:
            return False
        d, s = p.dport in _SERVICE_PORTS, p.sport in _SERVICE_PORTS
        if d != s:
            return d
        return p.dport <= p.sport

    @staticmethod
    def _exclusion(host: str, path: str, ctype: str) -> str:
        """Why one HTTP message is not the target's application data, or ""."""
        if (host and _REVOCATION_HOST.search(host)) or ctype in _REVOCATION_TYPES \
                or (path and _REVOCATION_PATH.search(path)):
            return "revocation"
        if host and any(host == h or host.endswith("." + h) for h in _CONNECTIVITY_HOSTS):
            return "connectivity"
        return ""

    def add(self, p: Packet) -> None:
        self.packets += 1
        if p.payload_len <= 0:
            return                                    # a bare SYN/ACK/FIN carries nothing
        if self._server_is_dst(p):
            key = (p.src, p.sport, p.dst, p.dport)
        else:
            key = (p.dst, p.dport, p.src, p.sport)
        fl = self.flows.get(key)
        if fl is None:
            if len(self.flows) >= MAX_FLOWS:
                self.untracked += 1
                return
            fl = self.flows[key] = _Flow(*key)
        fl.payload_packets += 1
        if p.tls:
            fl.tls = True
        if p.tls_server_hello:
            self.tls_hello_total += 1
            weak = ((p.tls_version is not None and p.tls_version < MIN_GOOD_VERSION)
                    or (p.tls_cipher is not None and p.tls_cipher in WEAK_SUITES))
            if weak:
                self.weak_tls_total += 1
                if len(self.tls_hellos) < _ITEMS_CAP:
                    self.tls_hellos.append((p.frame, fl.server, fl.sport, p.tls_version or 0,
                                            p.tls_cipher))
        where = ""
        if p.http_request or p.http_response:
            fl.http = True
            # Capped before any pattern runs: a header is the sender's to make as long as it likes.
            host = p.http_host[:HOST_CAP].lower().split(":", 1)[0]
            path = _path_of(p.http_uri[:4096])
            ctype = p.http_content_type[:200].lower().split(";", 1)[0].strip()
            excluded = self._exclusion(host, path, ctype)
            if p.http_request or excluded:
                # A request decides its own message; a response can only add an exclusion
                # (its certificate content type), never lift its request's.
                if excluded and not (p.http_response and fl.excluded):
                    setattr(fl, excluded, getattr(fl, excluded) + 1)
                fl.excluded = excluded or ("" if p.http_request else fl.excluded)
            shown = _redact_uri(p.http_uri)
            where = (f"{p.http_method} {shown}" if re.match(r"^[a-z]+://", shown, re.I)
                     else f"{p.http_method} {(host or fl.server)[:_HOST_SHOWN]}{shown}")
            # Credentials and secrets are reported whatever the message's exclusion: its Host
            # and Content-Type are the sender's words, and they must not hide a credential.
            if p.http_auth_scheme == "basic" and len(fl.basic) < _ITEMS_CAP:
                fl.basic.append((p.frame, f"{where}: Authorization: Basic [REDACTED]"))
            if not fl.excluded:
                if p.http_request and p.http_method in ("GET", "POST") and path and \
                        _DOWNLOAD_PATH.search(path) and len(fl.downloads) < _ITEMS_CAP:
                    fl.downloads.append((p.frame, where))
                elif p.http_response and ctype in _DOWNLOAD_TYPES and not fl.downloads:
                    # Only when no request on this flow already named the download (a URL
                    # without an executable extension, such as /download?id=3).
                    fl.downloads.append((p.frame, f"response with Content-Type {ctype}"))
            if p.http_auth_scheme == "bearer" and not p.secret:
                p.secret = "authorization: bearer"
            if not p.secret and p.http_uri:
                p.secret = _secret_name(p.http_uri[:4096])
        if not fl.excluded and not p.tls:
            fl.app_packets += 1
            if len(fl.frames) < _FRAMES_PER_FLOW:
                fl.frames.append(p.frame)
        if p.command:
            if p.command in _UPGRADE_COMMANDS:
                if fl.upgrade_frame is None:
                    fl.upgrade_frame = p.frame
            elif p.command == "USER":
                fl.anonymous = p.user_anonymous
            elif p.command in _CRED_COMMANDS:
                if p.command == "PASS" and fl.anonymous:
                    fl.anonymous_logins += 1
                elif len(fl.creds) < _ITEMS_CAP:
                    fl.creds.append((p.frame, f"{p.command} [REDACTED]"))
        if p.secret and len(fl.secrets) < _ITEMS_CAP:
            fl.secrets.append((p.frame, p.secret))

    # ----------------------------------------------------------------------- verdict
    def _proto(self, fl: _Flow) -> str:
        return CLEARTEXT_PORTS.get(fl.sport) or ("HTTP" if fl.http else f"tcp/{fl.sport}")

    @staticmethod
    def _loopback_flow(fl: _Flow) -> bool:
        return _loopback(fl.server) or _loopback(fl.client)

    def _cleartext(self, fl: _Flow) -> bool:
        """Application data travelled on this flow with no encryption, and it is the target's
        kind of traffic: payload outside certificate-infrastructure requests and OS probes, on a
        flow that never switched to TLS and does not stay on the host."""
        return ((fl.sport in CLEARTEXT_PORTS or fl.http) and fl.app_packets > 0
                and not fl.tls and fl.upgrade_frame is None and not self._loopback_flow(fl))

    def stats(self) -> Dict[str, Any]:
        flows = list(self.flows.values())
        return {
            "packets": self.packets,
            "flows_with_payload": len(flows),
            "flows_untracked": self.untracked,
            "excluded_certificate_infrastructure": sum(f.revocation for f in flows),
            "excluded_connectivity_probes": sum(f.connectivity for f in flows),
            "excluded_upgraded_to_tls": sum(1 for f in flows
                                            if (f.upgrade_frame is not None or f.tls)
                                            and (f.sport in CLEARTEXT_PORTS)),
            "excluded_loopback": sum(1 for f in flows if self._loopback_flow(f)),
            "anonymous_ftp_logins": sum(f.anonymous_logins for f in flows),
            "tls_server_hellos": self.tls_hello_total,
        }

    def findings(self) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        # Items (credentials, secrets, downloads) come from every flow that leaves the host;
        # the cleartext-transport item only from flows that carried application data in clear.
        live = [f for f in self.flows.values() if not self._loopback_flow(f)]
        live.sort(key=lambda f: f.frames[0] if f.frames else 0)
        clear = [f for f in live if self._cleartext(f)]

        def items(attr: str) -> List[Tuple[int, _Flow, str]]:
            rows = [(frame, fl, text) for fl in live for frame, text in getattr(fl, attr)]
            return sorted(rows, key=lambda r: r[0])

        def line(frame: int, fl: _Flow, text: str) -> str:
            return (f"#{frame} {fl.client} -> {fl.server}:{fl.sport} "
                    f"({self._proto(fl)}) {text}")

        basic = items("basic")
        if basic:
            out.append(_finding(
                "pcap.cleartext.http_auth", "Cleartext HTTP authentication (Basic credentials)",
                "high", 0.8, ["CWE-523", "CWE-319"],
                "An Authorization: Basic header travelled over unencrypted HTTP: the user name "
                "and password are base64, not encrypted, and anyone on the path reads them. "
                "Severity assumes an attacker positioned on the network path.",
                [line(*r) for r in basic], len(basic)))
        def cred_line(frame: int, fl: _Flow, text: str) -> str:
            up = fl.upgrade_frame
            if up is None:
                return line(frame, fl, text)
            when = "before" if frame < up else "after"
            return line(frame, fl, f"{text} ({when} the TLS upgrade command at #{up})")

        creds = items("creds")
        if creds:
            out.append(_finding(
                "pcap.cleartext.credentials", "Credentials sent over a cleartext protocol",
                "high", 0.75, ["CWE-523", "CWE-319"],
                "A login command (FTP/POP3 PASS, IMAP LOGIN, SMTP AUTH PLAIN/LOGIN, LDAP simple "
                "bind) travelled in cleartext, before any TLS upgrade took effect: the credential "
                "is readable on the path. Anonymous FTP logins are not reported.",
                [cred_line(*r) for r in creds], len(creds)))
        secrets = items("secrets")
        if secrets:
            out.append(_finding(
                "pcap.cleartext.secret_payload", "Secret sent in a cleartext payload",
                "high", 0.6, ["CWE-319"],
                "A token, password or API key marker appears in unencrypted application data "
                "(payload or request URI). Only the marker name is shown; check the frame for "
                "whether a live secret follows it.",
                [line(f, fl, f"marker: {t}") for f, fl, t in secrets], len(secrets)))
        if self.tls_hellos:
            ev = []
            for frame, server, port, version, cipher in self.tls_hellos:
                parts = []
                if version and version < MIN_GOOD_VERSION:
                    parts.append(TLS_VERSIONS.get(version, f"version 0x{version:04x}"))
                if cipher is not None and cipher in WEAK_SUITES:
                    parts.append(f"{WEAK_SUITES[cipher]} (0x{cipher:04x})")
                ev.append(f"#{frame} server {server}:{port} selected " + ", ".join(parts))
            out.append(_finding(
                "pcap.tls.weak_negotiation", "Weak TLS version or cipher suite negotiated",
                "medium", 0.7, ["CWE-757", "CWE-326"],
                "The server's ServerHello selected a TLS version below 1.2 (RFC 8996) or a "
                "suite with no, export-grade or broken encryption. Whichever side allowed it, the "
                "session's confidentiality rests on a broken parameter.",
                ev, self.weak_tls_total))
        downloads = items("downloads")
        if downloads:
            out.append(_finding(
                "pcap.cleartext.download", "Executable content fetched over cleartext HTTP",
                "medium", 0.55, ["CWE-494", "CWE-319"],
                "Code or an installer was downloaded over plain HTTP: an attacker on the path can "
                "replace it. It is a vulnerability unless the program verifies a signature or a "
                "pinned hash before using it; check the update code for that check.",
                [line(*r) for r in downloads], len(downloads)))
        by_server: Dict[Tuple[str, int], List[_Flow]] = {}
        for fl in clear:
            by_server.setdefault((fl.server, fl.sport), []).append(fl)
        if by_server:
            ev = []
            total = 0
            for (server, port), flows in sorted(by_server.items(),
                                                key=lambda kv: kv[1][0].frames[0]):
                n = sum(f.app_packets for f in flows)
                total += n
                frames = sorted(fr for f in flows for fr in f.frames)[:_FRAMES_PER_FLOW]
                alt = TLS_ALTERNATIVE.get(port)
                ev.append(f"#{frames[0]} {server}:{port} ({self._proto(flows[0])}) {n} payload "
                          f"segment(s) in {len(flows)} flow(s), frames "
                          + ", ".join(str(x) for x in frames)
                          + (f"; encrypted alternative: {alt}" if alt else ""))
            out.append(_finding(
                "pcap.cleartext.transport", "Application data transmitted in cleartext",
                "medium", 0.6, ["CWE-319"],
                "Application payload travelled over a protocol with no transport encryption, "
                "readable and modifiable on the network path. Certificate-infrastructure "
                "(OCSP/CRL), OS connectivity probes, loopback and TLS-upgraded flows are "
                "excluded.", ev, total))
        return sorted(out, key=lambda f: (-SEVERITY_ORDER.get(f["severity"], 0),
                                          -f["confidence"]))


def evaluate(packets: Iterable[Packet]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Apply the rule set to a sequence of packets: (findings, stats)."""
    aud = Auditor()
    for p in packets:
        aud.add(p)
    return aud.findings(), aud.stats()
