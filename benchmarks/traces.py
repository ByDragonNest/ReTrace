"""Synthetic trace builders for the benchmark corpus (W4-3): Procmon XML exports and classic pcaps.

Like `synth.py` for binaries, these write the formats the analyzers read from a declarative
description, so a fixture's ground truth follows from what it is. Nothing here is a capture of a
real system: addresses are documentation ranges (RFC 5737, RFC 3849), host names are under
`.example`, and no payload is anything but the few bytes a rule reads. Nothing is executed or sent.
"""
from __future__ import annotations

import struct
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from xml.sax.saxutils import escape

# --------------------------------------------------------------------------- Procmon XML


@dataclass
class Event:
    process: str
    pid: int
    operation: str
    path: str
    result: str = "SUCCESS"
    detail: str = ""
    user: str = ""                  # Procmon's User and Integrity columns, when exported
    integrity: str = ""


def procmon_xml(events: Sequence[Event], start_second: int = 7) -> bytes:
    """A Procmon "Save as XML" export of `events`, one per 10 ms from 10:41:0<start_second>."""
    rows = []
    for i, ev in enumerate(events):
        ms = i * 10
        tod = f"10:41:{start_second + ms // 1000:02d}.{ms % 1000:03d}0000 AM"
        rows.append(
            "<event>"
            f"<ProcessIndex>{i + 1}</ProcessIndex>"
            f"<Time_of_Day>{tod}</Time_of_Day>"
            f"<Process_Name>{escape(ev.process)}</Process_Name>"
            f"<PID>{ev.pid}</PID>"
            f"<Operation>{escape(ev.operation)}</Operation>"
            f"<Path>{escape(ev.path)}</Path>"
            f"<Result>{escape(ev.result)}</Result>"
            f"<Detail>{escape(ev.detail)}</Detail>"
            + (f"<User>{escape(ev.user)}</User>" if ev.user else "")
            + (f"<Integrity>{escape(ev.integrity)}</Integrity>" if ev.integrity else "")
            + "</event>")
    body = ('<?xml version="1.0" encoding="UTF-8"?>\n<procmon><eventlist>\n'
            + "\n".join(rows) + "\n</eventlist></procmon>\n")
    return body.encode("utf-8")


APP_DIR = "C:\\Program Files\\App"
APP = f"{APP_DIR}\\app.exe"


#: The environment block of a Process Start, as Procmon prints it.
ENVIRONMENT = ";\tALLUSERSPROFILE=C:\\ProgramData"
#: What every Windows process's environment holds (batch 21): ComSpec names cmd.exe.
FULL_ENVIRONMENT = (";\tALLUSERSPROFILE=C:\\ProgramData;\tComSpec=C:\\Windows\\system32\\cmd.exe;"
                    "\tPATHEXT=.COM;.EXE;.BAT;.CMD;\tPSModulePath=C:\\Program Files\\"
                    "WindowsPowerShell\\Modules;C:\\Windows\\system32\\WindowsPowerShell\\v1.0\\"
                    "Modules;\tSystemRoot=C:\\Windows")


def target_start(pid: int = 1234, cwd: str = APP_DIR + "\\", parent: int = 4000,
                 name: str = "app.exe", image: str = APP,
                 environment: str = ENVIRONMENT) -> list[Event]:
    """The target's own start as Procmon records it: explorer's Process Create, then the
    target's Process Start (with its current directory and environment) and its image load."""
    return [
        Event("explorer.exe", parent, "Process Create", image,
              detail=f'PID: {pid}, Command line: "{image}"'),
        Event(name, pid, "Process Start", "",
              detail=f'Parent PID: {parent}, Command line: "{image}", Current directory: {cwd}, '
                     f"Environment: {environment}"),
        Event(name, pid, "Load Image", image, detail="Image Base: 0x400000, Image Size: 0x52000"),
    ]


def loader_probes(pid: int = 1234, name: str = "app.exe", app_dir: str = APP_DIR) -> list[Event]:
    """The Windows loader's normal search: each DLL not found in the application directory and
    then loaded from System32."""
    out = []
    for dll in ("VERSION.dll", "WINHTTP.dll", "dwmapi.dll"):
        out.append(Event(name, pid, "CreateFile", f"{app_dir}\\{dll}", "NAME NOT FOUND",
                         "Desired Access: Read Attributes"))
        out.append(Event(name, pid, "Load Image", f"C:\\Windows\\System32\\{dll.lower()}",
                         detail="Image Base: 0x7ffb10000000, Image Size: 0x12000"))
    return out


def unrelated_processes() -> list[Event]:
    """What an unfiltered capture also records: Defender, Teams, explorer, Chrome and a service,
    each doing something a target-blind rule reports."""
    return [
        Event("MsMpEng.exe", 3100, "WriteFile",
              "C:\\ProgramData\\Microsoft\\Windows Defender\\Scans\\mpcache-token.bin"),
        Event("Teams.exe", 6400, "ReadFile",
              "C:\\Users\\v\\AppData\\Roaming\\Microsoft\\Teams\\settings.json"),
        Event("explorer.exe", 4000, "Process Create", "C:\\Windows\\System32\\cmd.exe",
              detail='PID: 5555, Command line: cmd.exe /c dir'),
        Event("cmd.exe", 5555, "Process Start", "",
              detail="Parent PID: 4000, Command line: cmd.exe /c dir, Current directory: "
                     "C:\\Users\\v\\, Environment: ;"),
        Event("chrome.exe", 7200, "TCP Connect", "192.0.2.10:50411 -> 198.51.100.7:https",
              detail="Length: 0"),
        Event("svchost.exe", 900, "Load Image", "C:\\ProgramData\\Vendor\\plugin.dll",
              detail="Image Base: 0x7ffb20000000, Image Size: 0x9000"),
    ]


# --------------------------------------------------------------------------- pcap
_MAC_C = b"\x02\x00\x00\x00\x00\x01"
_MAC_S = b"\x02\x00\x00\x00\x00\x02"
CLIENT = (192, 0, 2, 10)
SYN, ACK, PSH_ACK = 0x02, 0x10, 0x18


@dataclass
class Segment:
    src: tuple[int, int, int, int]
    dst: tuple[int, int, int, int]
    sport: int
    dport: int
    payload: bytes = b""
    flags: int = PSH_ACK


def _ipv4_tcp(seg: Segment) -> bytes:
    tcp = struct.pack(">HHIIBBHHH", seg.sport, seg.dport, 1, 1, 0x50, seg.flags, 64240, 0, 0)
    tcp += seg.payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
                     bytes(seg.src), bytes(seg.dst))
    return ip + tcp


def pcap(segments: Iterable[Segment], *, nanoseconds: bool = False, linktype: int = 1) -> bytes:
    """A little-endian classic pcap. Link type 1 wraps each segment in Ethernet II; link type
    101 (raw IP) writes the IP datagram alone."""
    magic = 0xA1B23C4D if nanoseconds else 0xA1B2C3D4
    out = [struct.pack("<IHHiIII", magic, 2, 4, 0, 0, 65535, linktype)]
    for i, seg in enumerate(segments):
        frame = _ipv4_tcp(seg)
        if linktype == 1:
            frame = _MAC_S + _MAC_C + b"\x08\x00" + frame
        out.append(struct.pack("<IIII", 1700000000 + i, 0, len(frame), len(frame)) + frame)
    return b"".join(out)


def tcp_open(server: tuple[int, int, int, int], port: int, cport: int = 50100) -> list[Segment]:
    """The handshake: no payload, so nothing a rule may report."""
    return [Segment(CLIENT, server, cport, port, flags=SYN),
            Segment(server, CLIENT, port, cport, flags=SYN | ACK),
            Segment(CLIENT, server, cport, port, flags=ACK)]


def http_request(method: str, uri: str, host: str, headers: Sequence[tuple[str, str]] = (),
                 body: bytes = b"") -> bytes:
    lines = [f"{method} {uri} HTTP/1.1", f"Host: {host}", "User-Agent: AppClient/2.1"]
    lines += [f"{k}: {v}" for k, v in headers]
    if body:
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def http_response(ctype: str, body: bytes = b"ok") -> bytes:
    return (f"HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n\r\n"
            .encode("latin-1") + body)


def tls_client_hello() -> bytes:
    """A ClientHello in a record whose version is 0x0301, as every modern client sends it."""
    hello = b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x04\x13\x01\xc0\x2f" + b"\x01\x00"
    hs = b"\x01" + len(hello).to_bytes(3, "big") + hello
    return b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs


def tls_server_hello(version: int, cipher: int, selected: int | None = None) -> bytes:
    """A ServerHello; `selected` adds a supported_versions extension (TLS 1.3)."""
    ext = b""
    if selected is not None:
        ext = struct.pack(">HHH", 0x002B, 2, selected)
    hello = (struct.pack(">H", version) + b"\x22" * 32 + b"\x00" + struct.pack(">H", cipher)
             + b"\x00" + struct.pack(">H", len(ext)) + ext)
    hs = b"\x02" + len(hello).to_bytes(3, "big") + hello
    return b"\x16\x03\x03" + struct.pack(">H", len(hs)) + hs


def tls_app_data(n: int = 48) -> bytes:
    return b"\x17\x03\x03" + struct.pack(">H", n) + b"\x5a" * n
