"""Trace evidence precision (W4-3): target-scoped Procmon, the writable-directory DLL rule, one
transport-security rule set shared by the offline pcap heuristics and tshark, and trace results
handed over as pending leads.

Every trace input here is built by `benchmarks/traces.py` (documentation addresses, `.example`
hosts); nothing is captured, sent or executed, and tshark itself is never run (its output is a
fixed string fed through a stub).
"""
from __future__ import annotations

import ast
import asyncio
import importlib.util
import io
import json
import os
import re
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from benchmarks import corpus  # noqa: E402
from benchmarks import traces as T
from reforge import artifacts as A  # noqa: E402
from reforge import evidence, leads  # noqa: E402
from reforge import heuristics as H
from reforge import transport_security as TS
from reforge.engine import intake  # noqa: E402
from reforge.session import Session  # noqa: E402

_REF = re.compile(r"^#\d+ ")


def _procmon(tmp_path, *groups, name="t.xml"):
    p = tmp_path / name
    p.write_bytes(T.procmon_xml([ev for g in groups for ev in g]))
    return {"path": str(p), "type": A.TYPE_PROCMON_XML, "name": name, "id": "A-1"}


def _pcap(tmp_path, segments, name="t.pcap", **kw):
    p = tmp_path / name
    p.write_bytes(T.pcap(segments, **kw))
    return {"path": str(p), "type": A.TYPE_PCAP, "name": name, "id": "A-2"}


def _ids(res):
    return {f["id"] for f in res["findings"]}


_WEB = (198, 51, 100, 7)
_FTP = (203, 0, 113, 5)
_TLS = (203, 0, 113, 9)
_SEG = T.Segment


# =========================================================================== Procmon scope
def test_an_unscoped_trace_is_not_assessed_and_says_so(tmp_path):
    rec = _procmon(tmp_path, T.target_start(), T.unrelated_processes())
    res = H.analyze(rec)
    assert res["findings"] == [] and res["scoped"] is False
    assert res["note"].startswith("Trace not scoped") and res["headline"] == res["note"]
    assert H.heuristic_leads(res, rec) == []


def test_other_processes_never_become_the_target_s_findings(tmp_path):
    """The proposal's measurement: before W4-3 this trace gave six findings (four HIGH), about
    Defender, Teams, explorer, Chrome and a service, plus the loader's normal probes."""
    rec = _procmon(tmp_path, T.target_start(), T.loader_probes(), T.unrelated_processes())
    res = H.analyze(rec, target_names=["app.exe"])
    assert res["findings"] == []
    assert res["stats"]["out_of_scope"] == len(T.unrelated_processes()) + 1   # + explorer's create
    assert res["stats"]["dll_probes"]["protected_dirs"] == 3
    # the same events with Defender as the "target" do fire: the rules still work, scoped
    res = H.analyze(rec, target_names=["MsMpEng.exe"])
    assert _ids(res) == {"procmon.sensitive.secret_on_disk"}


def test_the_artifact_override_scopes_a_renamed_binary(tmp_path):
    rec = _procmon(tmp_path, [T.Event("app_v2_renamed.exe", 77, "Load Image",
                                      "C:\\ProgramData\\Vendor\\x.dll")])
    assert H.analyze(rec, target_names=["app.exe"])["findings"] == []
    assert "No event of app.exe" in H.analyze(rec, target_names=["app.exe"])["note"]
    rec["scope_process"] = "APP_v2_renamed.exe"
    assert _ids(H.analyze(rec)) == {"procmon.dll_hijack.writable"}
    assert H.scope_names("C:\\Program Files\\App\\App.EXE") == ["app.exe"]
    assert H.scope_names("/opt/app/bin/app", "other.exe") == ["other.exe"]


def test_a_child_is_followed_by_pid_and_an_unrelated_namesake_is_not(tmp_path):
    rec = _procmon(tmp_path, T.target_start(), [
        T.Event("app.exe", 1234, "Process Create", "C:\\Windows\\System32\\cmd.exe",
                detail="PID: 2400, Command line: cmd.exe /c update.bat"),
        T.Event("cmd.exe", 2400, "Load Image", "C:\\Users\\Public\\x.dll"),
        T.Event("cmd.exe", 9100, "Load Image", "C:\\Users\\Public\\y.dll")])
    res = H.analyze(rec, target_names=["app.exe"])
    ev = next(f for f in res["findings"] if f["id"] == "procmon.dll_hijack.writable")["evidence"]
    assert len(ev) == 1 and "cmd.exe(2400)" in ev[0] and "x.dll" in ev[0]
    assert "procmon.command.spawn" in _ids(res)        # the target started cmd.exe


def test_evidence_lines_name_the_event_pid_and_time(tmp_path):
    rec = _procmon(tmp_path, T.target_start(), [
        T.Event("app.exe", 1234, "Load Image", "C:\\ProgramData\\Vendor\\plugin.dll")])
    (f,) = H.analyze(rec, target_names=["app.exe"])["findings"]
    assert f["evidence"] == ["#4 app.exe(1234) 10:41:07.0300000 AM Load Image "
                             "C:\\ProgramData\\Vendor\\plugin.dll"]


# =========================================================================== DLL rules
def test_a_probe_is_a_finding_only_in_a_writable_or_current_directory(tmp_path):
    protected = _procmon(tmp_path, T.target_start(), T.loader_probes(), name="p.xml")
    assert H.analyze(protected, target_names=["app.exe"])["findings"] == []
    cwd = _procmon(tmp_path, T.target_start(cwd="D:\\Shares\\Docs\\"),
                   [T.Event("app.exe", 1234, "CreateFile", "D:\\Shares\\Docs\\dwmapi.dll",
                            "NAME NOT FOUND")], name="c.xml")
    (f,) = H.analyze(cwd, target_names=["app.exe"])["findings"]
    assert f["id"] == "procmon.dll_hijack.search" and f["severity"] == "medium"
    assert "current directory" in f["evidence"][0]
    # A probe in a directory of unknown writability is context, never a finding.
    unknown = _procmon(tmp_path, T.target_start(),
                       [T.Event("app.exe", 1234, "CreateFile", "D:\\Apps\\Tool\\dwmapi.dll",
                                "NAME NOT FOUND")], name="u.xml")
    res = H.analyze(unknown, target_names=["app.exe"])
    assert res["findings"] == []
    assert res["stats"]["dll_probes"]["unverified_sample"] == ["d:\\apps\\tool"]


def test_the_unqualified_rule_and_the_endpoint_listing_are_gone(tmp_path):
    rec = _procmon(tmp_path, T.target_start(), [
        T.Event("app.exe", 1234, "Load Image", "config.dll"),
        T.Event("app.exe", 1234, "TCP Connect", "192.0.2.10:50411 -> 198.51.100.7:http")])
    res = H.analyze(rec, target_names=["app.exe"])
    assert res["findings"] == []
    assert res["stats"]["network_events"] == 1                  # a count, never a listing
    assert "198.51.100.7" not in json.dumps(res)
    assert not hasattr(H, "_UNQUALIFIED_RX") and not hasattr(H, "_NET_RX")


def test_a_failed_open_is_not_a_write_and_a_real_write_still_is(tmp_path):
    rec = _procmon(tmp_path, T.target_start(), [
        T.Event("app.exe", 1234, "CreateFile", "C:\\ProgramData\\App\\updater.exe",
                "NAME NOT FOUND", "Desired Access: Read Attributes"),
        T.Event("app.exe", 1234, "CreateFile", "C:\\ProgramData\\App\\api-token.bin",
                "SUCCESS", "Desired Access: Generic Read, Disposition: Open")])
    assert H.analyze(rec, target_names=["app.exe"])["findings"] == []
    rec = _procmon(tmp_path, T.target_start(), [
        T.Event("app.exe", 1234, "CreateFile", "C:\\ProgramData\\App\\updater.exe", "SUCCESS",
                "Desired Access: Generic Write, Disposition: OverwriteIf"),
        T.Event("app.exe", 1234, "WriteFile", "C:\\ProgramData\\App\\updater.exe")], name="w.xml")
    res = H.analyze(rec, target_names=["app.exe"])
    assert _ids(res) == {"procmon.insecure_file.exec_in_writable"}
    assert res["findings"][0]["count"] == 2


# =========================================================================== pcap rule set
def test_ocsp_crl_probes_and_bare_syns_are_not_cleartext_findings(tmp_path):
    fx = next(f for f in corpus.fixtures() if f.name == "pcap_ocsp_only.pcap")
    p = tmp_path / fx.name
    p.write_bytes(fx.build())
    res = H.analyze({"path": str(p), "type": A.TYPE_PCAP})
    assert res["findings"] == []
    assert res["stats"]["excluded_certificate_infrastructure"] == 2
    assert res["stats"]["excluded_connectivity_probes"] == 1


def test_the_nanosecond_magic_is_read_and_a_non_ethernet_link_is_declined(tmp_path):
    segs = T.tcp_open(_WEB, 80) + [_SEG(T.CLIENT, _WEB, 50100, 80, T.http_request(
        "GET", "/", "api.vendor.example"))]
    res = H.analyze(_pcap(tmp_path, segs, nanoseconds=True))
    assert _ids(res) == {"pcap.cleartext.transport"}
    assert res["stats"]["timestamps"] == "nanoseconds"
    res = H.analyze(_pcap(tmp_path, segs, name="raw.pcap", linktype=101))
    assert res["findings"] == [] and not res.get("error")
    assert "Link type 101 is not Ethernet" in res["note"]


def test_loopback_and_upgraded_flows_are_excluded(tmp_path):
    lo = (127, 0, 0, 1)
    segs = [_SEG(lo, lo, 50100, 80, T.http_request("GET", "/", "localhost")),
            _SEG(T.CLIENT, (198, 51, 100, 30), 50101, 25, b"EHLO client.example\r\n"),
            _SEG(T.CLIENT, (198, 51, 100, 30), 50101, 25, b"STARTTLS\r\n"),
            _SEG(T.CLIENT, (198, 51, 100, 30), 50101, 25, T.tls_client_hello())]
    res = H.analyze(_pcap(tmp_path, segs))
    assert res["findings"] == []
    assert res["stats"]["excluded_loopback"] == 1 and res["stats"]["excluded_upgraded_to_tls"] == 1


def test_anonymous_ftp_is_cleartext_but_not_a_credential(tmp_path):
    segs = [_SEG(T.CLIENT, _FTP, 50100, 21, b"USER anonymous\r\n"),
            _SEG(T.CLIENT, _FTP, 50100, 21, b"PASS guest@example.org\r\n")]
    assert _ids(H.analyze(_pcap(tmp_path, segs))) == {"pcap.cleartext.transport"}


def test_only_the_server_s_selection_is_the_negotiated_tls(tmp_path):
    def hello(version, cipher, selected=None):
        return [_SEG(T.CLIENT, _TLS, 50100, 443, T.tls_client_hello()),
                _SEG(_TLS, T.CLIENT, 443, 50100, T.tls_server_hello(version, cipher, selected))]
    assert H.analyze(_pcap(tmp_path, hello(0x0303, 0x1301, 0x0304)))["findings"] == []
    assert H.analyze(_pcap(tmp_path, hello(0x0303, 0xC02F), name="b.pcap"))["findings"] == []
    (f,) = H.analyze(_pcap(tmp_path, hello(0x0303, 0x0005), name="c.pcap"))["findings"]
    assert f["id"] == "pcap.tls.weak_negotiation" and f["cwe"][0] == "CWE-757"
    assert f["evidence"] == ["#2 server 203.0.113.9:443 selected TLS_RSA_WITH_RC4_128_SHA "
                             "(0x0005)"]


def test_no_credential_or_token_value_is_ever_printed(tmp_path):
    basic = "Basic " "c3ZjOmh1bnRlcjI="
    segs = [_SEG(T.CLIENT, _WEB, 50100, 80, T.http_request(
                "GET", "/s?access_token=" "Zq9vX2kLm", "api.vendor.example",
                [("Authorization", basic)])),
            _SEG(T.CLIENT, _WEB, 50101, 80, T.http_request(
                "POST", "/login", "api.vendor.example", body=b"user=a&password=" b"Pw-55-x")),
            _SEG(T.CLIENT, _FTP, 50102, 21, b"PASS " b"Bkp-2024!\r\n")]
    res = H.analyze(_pcap(tmp_path, segs))
    text = json.dumps(res)
    for value in ("c3ZjOmh1bnRlcjI=", "Zq9vX2kLm", "Pw-55-x", "Bkp-2024!"):
        assert value not in text
    assert {"pcap.cleartext.http_auth", "pcap.cleartext.credentials",
            "pcap.cleartext.secret_payload", "pcap.cleartext.transport"} <= _ids(res)


def test_ipv6_and_vlan_frames_are_decoded():
    v6 = bytes(range(16))
    payload = T.http_request("GET", "/", "api.vendor.example", [("Authorization",
                                                                 "Basic " "YTpi")])
    tcp = bytes([0xC3, 0x50, 0, 80]) + b"\0" * 8 + bytes([0x50, 0x18]) + b"\0" * 6 + payload
    ip6 = bytes([0x60, 0, 0, 0]) + len(tcp).to_bytes(2, "big") + bytes([6, 64]) + v6 + v6[::-1]
    frame = b"\x02" * 12 + b"\x81\x00\x00\x05" + b"\x86\xdd" + ip6 + tcp
    pkt = H._decode_tcp(1, frame)
    assert pkt is not None and pkt.dport == 80 and pkt.http_auth_scheme == "basic"
    assert pkt.src.startswith("1:203:405")


def test_every_trace_fixture_cites_its_event_or_frame(tmp_path):
    from benchmarks import run as runner
    seen = 0
    for fx in corpus.fixtures():
        if fx.kind == "binary":
            continue
        res = runner.analyze_fixture(fx, fx.write(tmp_path))
        for f in res["findings"]:
            seen += 1
            assert f["evidence"] and all(_REF.match(e) for e in f["evidence"]), (fx.name, f)
    assert seen >= 15


# =========================================================================== tshark front-end
class _FakeTshark:
    """Stands in for tshark: prints the given rows (dicts of tshark field -> value) for the
    fields it is asked for, in their order. tshark itself is never run."""

    def __init__(self, rows=(), invalid=(), extra_lines=(), stderr=""):
        self.rows, self.invalid, self.extra = list(rows), tuple(invalid), list(extra_lines)
        self.stderr, self.calls, self.envs, self.killed = stderr, [], [], 0

    def popen(self, argv, stdout=None, stderr=None, env=None, **kw):
        fake = self
        self.calls.append(argv)
        self.envs.append(dict(env or {}))
        asked = [argv[i + 1] for i, a in enumerate(argv) if a == "-e"]

        class Proc:
            returncode = None

            def __init__(self):
                if fake.invalid and any(f in asked for f in fake.invalid):
                    text, err, self._rc = "", ("tshark: Some fields aren't valid:\n" + "".join(
                        f"\t{f}\n" for f in fake.invalid)), 2
                else:
                    lines = ["\t".join(r.get(f, "") for f in asked) for r in fake.rows]
                    text, err, self._rc = "".join(x + "\n" for x in lines + fake.extra), \
                        fake.stderr, 0
                stderr.write(err.encode("utf-8"))
                self.stdout = io.StringIO(text)

            def kill(self):
                fake.killed += 1
                self._rc = -9

            def wait(self, timeout=None):
                self.returncode = self._rc
                return self._rc

        return Proc()


def _tshark(monkeypatch, fake: _FakeTshark):
    spec = importlib.util.spec_from_file_location("w43_tshark", ROOT / "servers" / "tshark_mcp.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "_tool", lambda name: "/opt/fake/tshark")
    monkeypatch.setattr(mod.subprocess, "Popen", fake.popen)
    return mod


def _cap(tmp_path, name="c.pcap"):
    cap = tmp_path / name
    cap.write_bytes(b"\xd4\xc3\xb2\xa1")
    return cap


_BASIC = "Basic " "c3ZjOmh1bnRlcjI="


def _http_row(frame, **kw):
    row = {"frame.number": str(frame), "ip.src": "192.0.2.10", "ip.dst": "198.51.100.7",
           "tcp.srcport": "50100", "tcp.dstport": "80", "tcp.len": "120",
           "http.request.method": "GET", "http.request.uri": "/api/v1/profile",
           "http.host": "api.vendor.example"}
    row.update(kw)
    return row


def test_the_display_filter_is_valid_on_every_tshark_version():
    """Wireshark 4.0 changed a set literal's separator (whitespace before, commas after), so
    `tcp.port in {21 23 ...}` is refused by one side or the other. Plain `==` alternatives parse
    on every version."""
    spec = importlib.util.spec_from_file_location("w43_tshark_f", ROOT / "servers" / "tshark_mcp.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.DISPLAY_FILTER == (
        "tcp.len > 0 && (tcp.port == 21 || tcp.port == 23 || tcp.port == 25 || tcp.port == 80 "
        "|| tcp.port == 110 || tcp.port == 143 || tcp.port == 389 || tcp.port == 587 "
        "|| tcp.port == 1433 || tcp.port == 3306 || tcp.port == 5432 || tcp.port == 6379 "
        "|| tcp.port == 9200 || tcp.port == 11211 || tcp.port == 27017 || http "
        "|| tls.handshake.type == 2 || ftp || pop || imap || smtp || ldap)")
    assert "{" not in mod.DISPLAY_FILTER and " in " not in mod.DISPLAY_FILTER


def test_tshark_applies_the_same_rules_to_dissected_fields(tmp_path, monkeypatch):
    fake = _FakeTshark([
        _http_row(4, **{"http.authorization": _BASIC}),
        _http_row(9, **{"ip.dst": "198.51.100.20", "tcp.srcport": "50200",
                        "http.request.method": "POST", "http.request.uri": "/",
                        "http.host": "ocsp.ca.example",
                        "http.content_type": "application/ocsp-request"}),
        {"frame.number": "12", "ip.src": "192.0.2.10", "ip.dst": "203.0.113.5",
         "tcp.srcport": "50300", "tcp.dstport": "21", "tcp.len": "15",
         "ftp.request.command": "PASS", "ftp.request.arg": "Bkp-2024!"},
        {"frame.number": "15", "ip.src": "203.0.113.9", "ip.dst": "192.0.2.10",
         "tcp.srcport": "443", "tcp.dstport": "50400", "tcp.len": "90",
         "tls.handshake.type": "2", "tls.handshake.version": "0x0301",
         "tls.handshake.ciphersuite": "0x002f"},
        {"frame.number": "18", "ip.src": "203.0.113.9", "ip.dst": "192.0.2.10",
         "tcp.srcport": "443", "tcp.dstport": "50500", "tcp.len": "90",
         "tls.handshake.type": "2", "tls.handshake.version": "0x0303",
         "tls.handshake.extensions.supported_version": "0x0304",
         "tls.handshake.ciphersuite": "0x1301"},
    ])
    mod = _tshark(monkeypatch, fake)
    cap = _cap(tmp_path, "c.pcapng")
    out = mod.transport_security_audit.fn(str(cap))
    assert out.startswith("# Transport-security audit: 4 item(s) in c.pcapng")
    for fid in ("pcap.cleartext.http_auth", "pcap.cleartext.credentials",
                "pcap.tls.weak_negotiation", "pcap.cleartext.transport"):
        assert f"## {fid}:" in out
    assert "- #4 192.0.2.10 -> 198.51.100.7:80" in out and "- #12 " in out and "- #15 " in out
    assert "#18" not in out and "ocsp.ca" not in out          # TLS 1.3 and OCSP excluded
    assert "c3ZjOmh1bnRlcjI=" not in out and "Bkp-2024!" not in out
    argv = fake.calls[0]
    assert argv[:3] == ["/opt/fake/tshark", "-r", str(cap)]
    assert argv[argv.index("-Y") + 1] == mod.DISPLAY_FILTER
    # No personal preferences or Lua plugins: an empty configuration directory of its own.
    env = fake.envs[0]
    assert env["WIRESHARK_CONFIG_DIR"] and env["WIRESHARK_CONFIG_DIR"] != os.environ.get(
        "WIRESHARK_CONFIG_DIR")
    assert not Path(env["WIRESHARK_CONFIG_DIR"]).exists()      # removed after the run
    # Its header is what the evidence layer recognises as an observation of the traffic.
    rec = evidence.make("tshark", "audit", out, tool_name="tshark__transport_security_audit")
    assert rec[evidence.RUNTIME_FLAG] is True


def test_tshark_says_nothing_was_observed_and_that_is_not_runtime_proof(tmp_path, monkeypatch):
    mod = _tshark(monkeypatch, _FakeTshark())
    out = mod.transport_security_audit.fn(str(_cap(tmp_path)))
    assert out.startswith("No transport-security weakness observed in c.pcap")
    rec = evidence.make("tshark", "audit", out, tool_name="tshark__transport_security_audit")
    assert rec[evidence.RUNTIME_FLAG] is False


def test_tshark_retries_without_fields_an_older_version_lacks(tmp_path, monkeypatch):
    fake = _FakeTshark([_http_row(4, **{"http.authorization": _BASIC})],
                       invalid=("imap.request.command",))
    mod = _tshark(monkeypatch, fake)
    out = mod.transport_security_audit.fn(str(_cap(tmp_path)))
    assert len(fake.calls) == 2 and "imap.request.command" not in fake.calls[1]
    assert "does not know the fields imap.request.command" in out
    assert "## pcap.cleartext.http_auth:" in out


def test_tshark_refuses_a_network_path_and_a_missing_file(monkeypatch):
    from mcp.server.fastmcp.exceptions import ToolError
    fake = _FakeTshark()
    mod = _tshark(monkeypatch, fake)
    for path in ("\\\\fileserver\\share\\c.pcap", "/nonexistent/c.pcap"):
        with pytest.raises(ToolError):
            mod.transport_security_audit.fn(path)
    assert fake.calls == []


def test_tshark_output_is_bounded_and_rows_must_be_whole(tmp_path, monkeypatch):
    """Rows with the wrong number of fields and over-long lines are skipped, each field is
    capped before a rule reads it, and past MAX_ROWS tshark is stopped and the audit says it is
    partial. The capture's name cannot shape the header."""
    long_host = "h" * 5000 + ".example"
    rows = [_http_row(4, **{"http.authorization": _BASIC, "http.host": long_host})]
    rows += [_http_row(10 + i, **{"tcp.srcport": str(51000 + i)}) for i in range(5)]
    fake = _FakeTshark(rows, extra_lines=["1\t2\t3", "x" * 200_000])
    mod = _tshark(monkeypatch, fake)
    monkeypatch.setattr(mod, "MAX_ROWS", 4)
    out = mod.transport_security_audit.fn(str(_cap(tmp_path, "c\u202eexe.pcap")))
    assert out.startswith("# Transport-security audit: ")
    assert out.splitlines()[0].endswith(" in cexe.pcap") and "\u202e" not in out
    assert "Partial audit: tshark was stopped after 4 frame(s)" in out and fake.killed
    assert "h" * 101 not in out                                   # host shown at most 100
    fake = _FakeTshark([_http_row(4)], extra_lines=["1\t2\t3", "y" * 200_000])
    mod = _tshark(monkeypatch, fake)
    out = mod.transport_security_audit.fn(str(_cap(tmp_path)))
    assert "2 output line(s) were not well-formed rows" in out
    assert "## pcap.cleartext.transport:" in out


def test_the_listing_tools_are_gone_from_the_server_and_its_manifest():
    from reforge import mcp_manifest
    source = (ROOT / "servers" / "tshark_mcp.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    tools = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)
             and any("mcp.tool" in ast.unparse(d) for d in n.decorator_list)}
    assert tools == {"transport_security_audit"}
    declared = {t.name for t in mcp_manifest.registry().get("tshark").tools}
    assert declared == {"transport_security_audit"}
    gone = ("tshark_protocols", "tshark_http", "tshark_dns", "tshark_conversations")
    for path in list((ROOT / "reforge" / "roles").glob("*.md")) + \
            list((ROOT / "reforge" / "playbooks").glob("*.yaml")) + \
            list((ROOT / "reforge" / "prompts").glob("*")) + \
            [ROOT / "reforge" / "agent.py", ROOT / "reforge" / "tool_registry.py",
             ROOT / "reforge" / "evidence.py", ROOT / "reforge" / "mcp.servers.default.json",
             ROOT / "reforge" / "intent.py", ROOT / "README.md"]:
        text = path.read_text(encoding="utf-8")
        assert not any(g in text for g in gone), path
    assert "http dns" not in (ROOT / "reforge" / "intent.py").read_text(encoding="utf-8")
    assert A.routing_for(A.TYPE_PCAP) == {"server": "tshark", "tool": "transport_security_audit",
                                          "path_arg": "pcap"}


# ------------------------------------------------------------------- one capture, two front-ends
def _as_tshark_rows(segments):
    """What tshark's fields output holds for these segments: a stand-in dissector for the few
    fields the audit reads (HTTP request line and headers, FTP commands, a TLS ServerHello),
    with the payload as colon-separated hex, the way older versions print it."""
    rows = []
    for n, seg in enumerate(segments, start=1):
        if not seg.payload:
            continue
        row = {"frame.number": str(n), "ip.src": ".".join(map(str, seg.src)),
               "ip.dst": ".".join(map(str, seg.dst)), "tcp.srcport": str(seg.sport),
               "tcp.dstport": str(seg.dport), "tcp.len": str(len(seg.payload)),
               "tcp.payload": ":".join(f"{b:02x}" for b in seg.payload)}
        pl = seg.payload
        if pl[:1] in (b"\x16", b"\x17"):
            row["tls.record.content_type"] = str(pl[0])
            version, cipher = TS._tls_server_hello(pl)
            if version is not None:
                row.update({"tls.handshake.type": "2", "tls.handshake.version": f"0x{version:04x}",
                            "tls.handshake.ciphersuite": f"0x{cipher:04x}"})
        elif pl.split(b" ", 1)[0] in (b"GET", b"POST"):
            head = pl.decode("latin-1").split("\r\n\r\n", 1)[0].split("\r\n")
            method, uri = head[0].split(" ")[:2]
            row.update({"http.request.method": method, "http.request.uri": uri})
            for line in head[1:]:
                name, _, value = line.partition(":")
                key = {"host": "http.host", "content-type": "http.content_type",
                       "authorization": "http.authorization"}.get(name.strip().lower())
                if key:
                    row[key] = value.strip()
        elif seg.dport == 21:
            verb, _, arg = pl.decode("latin-1").strip().partition(" ")
            row.update({"ftp.request.command": verb, "ftp.request.arg": arg})
        rows.append(row)
    return rows


def test_one_capture_gives_the_same_items_through_both_front_ends(tmp_path, monkeypatch):
    web, ftp, tls = (198, 51, 100, 7), (203, 0, 113, 5), (203, 0, 113, 9)
    segs = (T.tcp_open(web, 80)
            + [_SEG(T.CLIENT, web, 50100, 80, T.http_request(
                   "GET", "/", "api.vendor.example", [("Authorization", _BASIC)])),
               _SEG(T.CLIENT, web, 50101, 80, T.http_request(
                   "POST", "/login", "api.vendor.example", body=b"user=a&password=" b"Pw-55-x")),
               _SEG(T.CLIENT, web, 50102, 80, T.http_request("GET", "/dl/setup.exe",
                                                              "dl.vendor.example")),
               _SEG(T.CLIENT, (198, 51, 100, 20), 50103, 80, T.http_request(
                   "GET", "/MFEwTzBNMEswSTAJ", "ocsp.ca.example")),
               _SEG(T.CLIENT, ftp, 50104, 21, b"USER backup\r\n"),
               _SEG(T.CLIENT, ftp, 50104, 21, b"PASS " b"Bkp-2024!\r\n"),
               _SEG(T.CLIENT, (198, 51, 100, 30), 50105, 6379, b"SET token=" b"abc\r\n"),
               _SEG(T.CLIENT, tls, 50106, 443, T.tls_client_hello()),
               _SEG(tls, T.CLIENT, 443, 50106, T.tls_server_hello(0x0301, 0x0005))])
    raw = H.analyze(_pcap(tmp_path, segs))
    mod = _tshark(monkeypatch, _FakeTshark(_as_tshark_rows(segs)))
    out = mod.transport_security_audit.fn(str(_cap(tmp_path)))
    via_tshark = set(re.findall(r"^## (pcap\.[a-z_.]+):", out, re.M))
    assert _ids(raw) == via_tshark == {
        "pcap.cleartext.http_auth", "pcap.cleartext.credentials", "pcap.cleartext.secret_payload",
        "pcap.tls.weak_negotiation", "pcap.cleartext.download", "pcap.cleartext.transport"}
    for f in raw["findings"]:                 # and the same frames for each item
        for line in f["evidence"]:
            assert f"- {line.split(' ', 1)[0]} " in out, (f["id"], line)


# =========================================================================== leads (part 6)
def _lead_session(tmp_path, *events, target="C:\\Program Files\\App\\app.exe"):
    s = Session(name="w43")
    s.target_path = target
    rec = _procmon(tmp_path, T.target_start(), list(events))
    rec["heuristics"] = H.analyze(rec, target_names=H.scope_names(s.target_path))
    return s, rec


_DLL_LOAD = T.Event("app.exe", 1234, "Load Image", "C:\\ProgramData\\Vendor\\p.dll",
                    user="NT AUTHORITY\\SYSTEM", integrity="System")
_SPAWN = T.Event("app.exe", 1234, "Process Create", "C:\\Windows\\System32\\cmd.exe",
                 detail="PID: 2400, Command line: cmd.exe /c x")


def test_a_scoped_trace_becomes_pending_leads_citing_one_evidence_record(tmp_path):
    """Every trace lead is a HYPOTHESIS (W4-3 review): until the fix round a writable load from
    ProgramData was CONFIRMED_DYNAMIC, which this test asserted. That was the defect; the
    expectation changed deliberately."""
    s, rec = _lead_session(tmp_path, _DLL_LOAD, _SPAWN)
    assert leads.add_heuristic_leads(s, rec) == 2
    by_title = {lead["title"]: lead for lead in s.leads}
    dll = by_title["DLL loaded from a user-writable directory"]
    assert dll["status"] == "HYPOTHESIS" and dll["potential_severity"] == "HIGH"
    assert dll["evidence_source"] == "procmon trace heuristic"
    assert dll["location"] == "A-1 t.xml event #4"
    assert dll["origin"] == intake.ORIGIN_HEURISTIC and dll["artifact_id"] == "A-1"
    assert dll["evidence"] == ["#4 app.exe(1234) 10:41:07.0300000 AM Load Image "
                               "C:\\ProgramData\\Vendor\\p.dll "
                               "(user NT AUTHORITY\\SYSTEM, integrity System)"]
    steps = " ".join(dll["missing_validation_steps"])
    assert "ACL" in steps and "install_dir_audit" in steps
    assert "privileged or another user" in steps and "integrity System" in steps
    spawn = by_title["Command interpreter launched (command-injection sink)"]
    assert spawn["status"] == "HYPOTHESIS"
    (eid,) = {r for lead in s.leads for r in lead["evidence_refs"]}
    record = next(e for e in s.evidence if e["id"] == eid)
    assert evidence.server_of(record) == "heuristics" and evidence.is_tool_record(record)
    assert not record[evidence.RUNTIME_FLAG]
    assert "#4 app.exe(1234)" in record["raw_excerpt"]
    # Analysed again: the artifact's leads are replaced, not appended.
    assert leads.add_heuristic_leads(s, rec) == 2 and len(s.leads) == 2
    rec["heuristics"] = H.analyze(rec)                      # no scope: not assessed
    assert leads.add_heuristic_leads(s, rec) == 0 and s.leads == []


def test_a_load_from_the_user_s_own_profile_says_who_it_could_hurt(tmp_path):
    s, rec = _lead_session(tmp_path, T.Event(
        "app.exe", 1234, "Load Image", "C:\\Users\\v\\AppData\\Local\\Temp\\x.dll"))
    leads.add_heuristic_leads(s, rec)
    (lead,) = s.leads
    assert lead["status"] == "HYPOTHESIS"
    steps = " ".join(lead["missing_validation_steps"])
    assert "user's own profile" in steps and "no User/Integrity columns" in steps


def test_protected_directories_are_not_user_writable(tmp_path):
    """Defender's platform directory under ProgramData is SYSTEM's (the review's PoC: MpOav.dll
    became a CONFIRMED_DYNAMIC HIGH); a Temp folder inside Program Files is the vendor's;
    Windows\\Temp is writable by every user and stays in."""
    platform = "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.2\\"
    rec = _procmon(tmp_path, T.target_start(name="MsMpEng.exe"), [
        T.Event("MsMpEng.exe", 1234, "Load Image", platform + "MpOav.dll"),
        T.Event("MsMpEng.exe", 1234, "Load Image", platform + "mpclient.dll"),
        T.Event("MsMpEng.exe", 1234, "CreateFile", platform + "version.dll", "NAME NOT FOUND"),
        T.Event("MsMpEng.exe", 1234, "Load Image", "C:\\Program Files\\App\\Temp\\x.dll"),
        T.Event("MsMpEng.exe", 1234, "CreateFile", "C:\\Program Files (x86)\\App\\temp\\y.dll",
                "NAME NOT FOUND")])
    res = H.analyze(rec, target_names=["MsMpEng.exe"])
    assert res["findings"] == [] and res["stats"]["dll_probes"]["protected_dirs"] == 2
    rec = _procmon(tmp_path, T.target_start(), [
        T.Event("app.exe", 1234, "Load Image", "C:\\Windows\\Temp\\x.dll")], name="w.xml")
    assert _ids(H.analyze(rec, target_names=["app.exe"])) == {"procmon.dll_hijack.writable"}
    assert H._user_writable("C:\\ProgramData\\Vendor\\x.dll")
    assert not H._user_writable("C:\\Program Files\\App\\Temp\\x.dll")
    assert not H._user_writable("C:\\ProgramData\\Package Cache\\{id}\\x.dll")


def _forged_lead(s, status="CONFIRMED_DYNAMIC"):
    """A trace lead as a tampered project file, or a future rule, could store it."""
    lead = {"title": "DLL loaded from a user-writable directory", "location": "A-9 t.xml event #4",
            "severity": "HIGH", "status": status, "cwe": ["CWE-427"], "vuln_type": "dll_hijack",
            "description": "observed at runtime by procmon", "evidence": ["#4 app.exe(1) x.dll"],
            "evidence_source": "procmon", "evidence_type": "trace event",
            leads.LEAD_ORIGIN: intake.ORIGIN_HEURISTIC, leads.LEAD_ARTIFACT: "A-9",
            leads.LEAD_TRACE_KIND: "procmon"}
    s.leads = list(getattr(s, "leads", None) or []) + [lead]
    return lead


@pytest.mark.parametrize("authority", ["deterministic", "llm"])
def test_no_caller_can_admit_a_trace_lead_as_confirmed(tmp_path, monkeypatch, authority):
    from reforge import agent, config
    monkeypatch.setattr(config, "FINDING_AUTHORITY", authority)
    s = Session(name="w43")
    lead = _forged_lead(s)
    records, missing = leads.promote(s, lead_ids=[leads.lead_id(lead)])
    assert missing == [] and records[0]["status"] == "HYPOTHESIS"
    assert records[0]["origin"] == intake.ORIGIN_HEURISTIC
    s2 = Session(name="w43b")
    _forged_lead(s2, "CONFIRMED_STATIC")
    assert agent.promote_leads(s2, "no model configured") == 1
    assert s2.findings[0]["status"] == "HYPOTHESIS"
    # Admission itself, whatever the caller: a heuristics-origin confirmation is capped.
    added, stored = Session(name="w43c").admit_finding(
        leads.candidate(lead) | {"status": "CONFIRMED_DYNAMIC", "evidence_source": "procmon"},
        origin=intake.ORIGIN_HEURISTIC, tool="heuristics:promoted")
    assert stored["status"] == "HYPOTHESIS" and "capped to HYPOTHESIS" in \
        stored.get("status_capped_note", "")
    assert leads.candidate(lead)["evidence_source"] == "procmon trace heuristic"


def test_the_harness_principal_cannot_confirm_a_trace_lead(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge import config
    from reforge.server import app, store
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        s = store.create()
        _forged_lead(s)
        r = c.post(f"/api/projects/{s.id}/leads/promote")
        assert r.status_code == 200, r.text
        assert r.json()["promoted"] == 1
        (f,) = store.get(s.id).findings
        assert f["status"] == "HYPOTHESIS" and f["origin"] == intake.ORIGIN_HEURISTIC


def test_trace_leads_are_promoted_with_the_heuristics_origin(tmp_path):
    from reforge import agent
    s, rec = _lead_session(tmp_path, _DLL_LOAD, _SPAWN)
    leads.add_heuristic_leads(s, rec)
    dll = next(lead for lead in s.leads if "DLL" in lead["title"])
    records, missing = leads.promote(s, lead_ids=[leads.lead_id(dll)])
    assert missing == [] and len(records) == 1
    f = records[0]
    assert f["origin"] == intake.ORIGIN_HEURISTIC
    assert f["produced_by_tool"] == leads.PROMOTED_HEURISTIC_TOOL
    assert "artifact_id" not in f and "trace_kind" not in f
    assert f["status"] == "HYPOTHESIS", f.get("deterministic_review")
    assert agent.promote_leads(s, "no model configured") == 1
    spawn = next(x for x in s.findings if "Command interpreter" in x["title"])
    assert spawn["origin"] == intake.ORIGIN_HEURISTIC
    assert spawn["produced_by_tool"] == "heuristics:fallback"
    assert spawn["status"] == "HYPOTHESIS"
    assert s.leads == []
    # Analysed again: a lead a finding already records is not handed over a second time.
    assert leads.add_heuristic_leads(s, rec) == 0 and s.leads == []


def test_a_capture_s_leads_wait_for_the_analyst(tmp_path):
    from reforge import agent
    s = Session(name="w43")
    rec = _pcap(tmp_path, [_SEG(T.CLIENT, _WEB, 50100, 80, T.http_request(
        "GET", "/", "api.vendor.example", [("Authorization", _BASIC)]))])
    rec["heuristics"] = H.analyze(rec)
    assert leads.add_heuristic_leads(s, rec) == 2
    assert all(lead["trace_kind"] == "pcap" for lead in s.leads)
    assert agent.promote_leads(s, "no model configured") == 0 and len(s.leads) == 2
    assert agent.promote_leads(s, "requested by the operator", automatic=False) == 2
    assert {f["status"] for f in s.findings} == {"HYPOTHESIS"} and s.leads == []


def test_trace_leads_and_their_record_are_redacted(tmp_path):
    """A Procmon detail carries the command line and the environment block; both can hold a
    password or a token (security review S1)."""
    ghp = "ghp_" "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    aws = "wJalrXUtnFEMI/K7MDENG/" "bPxRfiCYEXAMPLEKEY"
    s, rec = _lead_session(tmp_path, T.Event(
        "app.exe", 1234, "Process Create", "C:\\Windows\\System32\\cmd.exe",
        detail=f"PID: 2400, Command line: cmd.exe /c deploy.bat --password Hunter2-Secret! "
               f"--token {ghp}, Current directory: C:\\x\\, Environment: ;\tAWS_SECRET_ACCESS_KEY="
               f"{aws}"))
    assert leads.add_heuristic_leads(s, rec) == 1
    stored = json.dumps({"leads": s.leads, "evidence": s.evidence})
    for secret in ("Hunter2-Secret!", ghp, aws, "Environment:"):
        assert secret not in stored, secret
    assert "[REDACTED" in stored and "--password" in stored


def test_review_leads_frames_trace_leads_as_trace_leads(tmp_path):
    from reforge import agent
    from reforge.llm import ToolCall
    s, rec = _lead_session(tmp_path, _DLL_LOAD)
    leads.add_heuristic_leads(s, rec)
    out = asyncio.run(agent._dispatch(s, None, None, ToolCall("c1", "review_leads", {})))
    assert "trace_heuristic_leads" in out["content"]
    assert "static_analysis_leads" not in out["content"]
    assert "HYPOTHESIS, potential HIGH" in out["content"] and "Missing:" in out["content"]
    view = leads.lead_view(s.leads[0])
    assert view["origin"] == "heuristics" and view["trace_kind"] == "procmon"
    assert view["status"] == "HYPOTHESIS"


def test_the_upload_route_scopes_to_the_project_target_and_hands_over_leads(tmp_path,
                                                                           monkeypatch):
    from fastapi.testclient import TestClient

    from reforge import config
    from reforge.server import app, store
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    data = T.procmon_xml(T.target_start() + T.unrelated_processes() + [
        T.Event("app.exe", 1234, "Load Image", "C:\\ProgramData\\Vendor\\p.dll")])
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        s = store.create()
        s.target_path = "C:\\Program Files\\App\\app.exe"
        r = c.post(f"/api/projects/{s.id}/artifacts",
                   files={"file": ("trace.xml", data, "text/xml")})
        assert r.status_code == 200, r.text
        he = r.json()["artifact"]["heuristics"]
        assert [f["id"] for f in he["findings"]] == ["procmon.dll_hijack.writable"]
        assert [lead["title"] for lead in store.get(s.id).leads] == \
            ["DLL loaded from a user-writable directory"]
        aid = r.json()["artifact"]["id"]
        # Rescoped by the analyst (a renamed binary): this artifact's leads follow the new scope.
        r = c.post(f"/api/projects/{s.id}/artifacts/{aid}/overview?process=MsMpEng.exe")
        assert r.status_code == 200, r.text
        assert [f["id"] for f in r.json()["heuristics"]["findings"]] == \
            ["procmon.sensitive.secret_on_disk"]
        assert [lead["title"] for lead in store.get(s.id).leads] == \
            ["Sensitive data written to disk"]
        for bad in ("..%5Cx.exe", "app%E2%80%AEexe.exe", "a%E2%80%8Bpp.exe", "..", "a%00.exe"):
            r = c.post(f"/api/projects/{s.id}/artifacts/{aid}/overview?process={bad}")
            assert r.status_code == 400, bad
        # Leaving the parameter out keeps the scope; an empty value clears it.
        r = c.post(f"/api/projects/{s.id}/artifacts/{aid}/overview")
        assert [f["id"] for f in r.json()["heuristics"]["findings"]] == \
            ["procmon.sensitive.secret_on_disk"]
        r = c.post(f"/api/projects/{s.id}/artifacts/{aid}/overview?process=")
        assert [f["id"] for f in r.json()["heuristics"]["findings"]] == \
            ["procmon.dll_hijack.writable"]
        assert "scope_process" not in next(a for a in store.get(s.id).artifacts
                                           if a["id"] == aid)


def test_the_rule_set_is_one_module_used_by_both_front_ends():
    heur = (ROOT / "reforge" / "heuristics.py").read_text(encoding="utf-8")
    tshark = (ROOT / "servers" / "tshark_mcp.py").read_text(encoding="utf-8")
    assert "transport_security as TS" in heur and "transport_security as TS" in tshark
    for name in ("_CLEARTEXT_PORTS", "_HTTP_BASIC_RX", "_PAYLOAD_SECRET_RX"):
        assert name not in heur
    assert asyncio.iscoroutinefunction(
        importlib.import_module("reforge.transport_security").evaluate) is False


# =========================================================================== fix round (W4-3)
def test_the_current_directory_is_read_in_linear_time(tmp_path):
    """A pattern used to read `Current directory:` and backtracked on a long detail (17 s in the
    security review's PoC). It is now plain string operations on a detail bounded to 4 KiB."""
    assert H._cwd_from('Parent PID: 1, Command line: "a.exe, Current directory: C:\\fake\\", '
                       "Current directory: D:\\Shares\\Docs\\, Environment: ;\tX=, Current "
                       "directory: C:\\Users\\Public\\") == "d:\\shares\\docs"
    # A run of spaces made the old lazy group retry `\s*` from every position: quadratic.
    hostile = "Parent PID: 4000, Command line: x, Current directory: a" + " " * 60_000 + "b"
    events = [T.Event("app.exe", 1234 + i, "Process Start", "", detail=hostile)
              for i in range(40)]
    rec = _procmon(tmp_path, events)
    started = time.perf_counter()
    res = H.analyze(rec, target_names=["app.exe"])
    assert time.perf_counter() - started < 5, "the detail is read in linear time"
    assert res["stats"]["in_scope"] == 40


def test_a_reused_pid_is_not_the_target_s_child(tmp_path):
    rec = _procmon(tmp_path, T.target_start(), [
        T.Event("app.exe", 1234, "Process Create", "C:\\Windows\\System32\\cmd.exe",
                detail="PID: 2400, Command line: cmd.exe /c x"),
        T.Event("cmd.exe", 2400, "Load Image", "C:\\Users\\Public\\x.dll"),
        T.Event("cmd.exe", 2400, "Process Exit", "", detail="Exit Status: 0"),
        # Windows hands 2400 to an unrelated process later in the capture.
        T.Event("updater.exe", 2400, "Load Image", "C:\\Users\\Public\\y.dll")])
    res = H.analyze(rec, target_names=["app.exe"])
    (dll,) = [f for f in res["findings"] if f["id"] == "procmon.dll_hijack.writable"]
    assert len(dll["evidence"]) == 1 and "x.dll" in dll["evidence"][0]
    assert res["stats"]["scope_pids_exited"] == 1


def test_evidence_lines_drop_the_environment_and_bound_the_detail(tmp_path):
    rec = _procmon(tmp_path, T.target_start(), [
        T.Event("app.exe", 1234, "Process Create", "C:\\Windows\\System32\\cmd.exe",
                detail="PID: 2400, Command line: cmd.exe /c " + "x" * 5000
                       + ", Environment: ;\tSECRET_ENV=1")])
    (f,) = H.analyze(rec, target_names=["app.exe"])["findings"]
    assert "Environment" not in f["evidence"][0] and len(f["evidence"][0]) < 600


def test_a_request_s_own_headers_cannot_hide_a_credential(tmp_path):
    """Security review S4: a Host or Content-Type header once excluded the whole connection,
    Basic credentials included. Exclusions are now per request and never hide a credential."""
    keep_alive = [
        _SEG(T.CLIENT, _WEB, 50100, 80, T.http_request("POST", "/", "ocsp.evil.example",
                                                      [("Content-Type",
                                                        "application/ocsp-request")])),
        _SEG(T.CLIENT, _WEB, 50100, 80, T.http_request("GET", "/admin", "api.vendor.example",
                                                      [("Authorization", _BASIC)]))]
    res = H.analyze(_pcap(tmp_path, keep_alive))
    assert _ids(res) == {"pcap.cleartext.http_auth", "pcap.cleartext.transport"}
    transport = next(f for f in res["findings"] if f["id"] == "pcap.cleartext.transport")
    assert transport["evidence"][0].startswith("#2 ")      # the OCSP request is not cited
    assert res["stats"]["excluded_certificate_infrastructure"] == 1
    same = [_SEG(T.CLIENT, _WEB, 50100, 80, T.http_request(
        "GET", "/admin", "ocsp.evil.example", [("Authorization", _BASIC)]))]
    assert "pcap.cleartext.http_auth" in _ids(H.analyze(_pcap(tmp_path, same, name="s.pcap")))


def test_credentials_sent_before_a_tls_upgrade_are_reported(tmp_path):
    """Code review S3: a STARTTLS/AUTH TLS after the login used to hide it."""
    segs = [_SEG(T.CLIENT, _FTP, 50100, 21, b"USER backup\r\n"),
            _SEG(T.CLIENT, _FTP, 50100, 21, b"PASS " b"Bkp-2024!\r\n"),
            _SEG(T.CLIENT, _FTP, 50100, 21, b"AUTH TLS\r\n"),
            _SEG(T.CLIENT, _FTP, 50100, 21, T.tls_client_hello())]
    res = H.analyze(_pcap(tmp_path, segs))
    assert _ids(res) == {"pcap.cleartext.credentials"}
    (f,) = res["findings"]
    assert f["evidence"] == ["#2 192.0.2.10 -> 203.0.113.5:21 (FTP) PASS [REDACTED] (before the "
                             "TLS upgrade command at #3)"]
    assert "Bkp-2024!" not in json.dumps(res)


def test_an_anonymous_login_does_not_hide_a_later_real_one(tmp_path):
    segs = [_SEG(T.CLIENT, _FTP, 50100, 21, b"USER anonymous\r\n"),
            _SEG(T.CLIENT, _FTP, 50100, 21, b"PASS guest@example.org\r\n"),
            _SEG(T.CLIENT, _FTP, 50100, 21, b"USER admin\r\n"),
            _SEG(T.CLIENT, _FTP, 50100, 21, b"PASS " b"Adm-77!\r\n")]
    res = H.analyze(_pcap(tmp_path, segs))
    cred = next(f for f in res["findings"] if f["id"] == "pcap.cleartext.credentials")
    assert [e.split(" ", 1)[0] for e in cred["evidence"]] == ["#4"]
    assert res["stats"]["anonymous_ftp_logins"] == 1


@pytest.mark.parametrize("uri,shown", [
    ("/a?access_token=" "Zq9vX2kLm&x=1", "/a?access_token=[REDACTED]&x=[REDACTED]"),
    ("http://svc:" "hunter2@api.vendor.example/a?k=v", "http://api.vendor.example/a?k=[REDACTED]"),
    ("/a;jsessionid=" "ABC123DEF456/b", "/a/b"),
    ("/reset/eyJhbGciOiJIUzI1NiJ9" "x1Yz/confirm", "/reset/[token]/confirm"),
    ("/installers/latest/setup.exe", "/installers/latest/setup.exe"),
    ("/x?pass%20word=" "s3cret&ok=1", "/x?[param]=[REDACTED]&ok=[REDACTED]"),
    ("/x#frag=" "secret", "/x"),
])
def test_a_request_uri_is_shown_without_its_secrets(uri, shown):
    assert TS._redact_uri(uri) == shown


def test_a_long_host_is_capped_before_any_pattern_and_in_the_evidence(tmp_path):
    host = "a" * 3000 + ".example"
    segs = [_SEG(T.CLIENT, _WEB, 50100, 80, T.http_request("GET", "/", host,
                                                          [("Authorization", _BASIC)]))]
    res = H.analyze(_pcap(tmp_path, segs))
    assert res["findings"]
    for f in res["findings"]:
        assert all(len(e) < 400 for e in f["evidence"])


def test_a_truncated_capture_and_ip_fragments_are_noted_not_misread(tmp_path):
    segs = [_SEG(T.CLIENT, _WEB, 50100, 80, T.http_request("GET", "/", "api.vendor.example"))]
    data = T.pcap(segs)
    p = tmp_path / "cut.pcap"
    p.write_bytes(data + data[24:24 + 16 + 30])            # a second record cut mid-frame
    res = H.analyze({"path": str(p), "type": A.TYPE_PCAP})
    assert res["stats"]["last_record"].startswith("truncated record (30 of ")
    assert res["stats"]["packets"] == 1
    # A non-first IPv4 fragment: its first bytes are data, not a TCP header for port 80.
    frame = bytearray(data[24 + 16:])
    frame[14 + 6:14 + 8] = (0x0010).to_bytes(2, "big")    # fragment offset 16 (x8 bytes)
    counters = {}
    assert H._decode_tcp(1, bytes(frame), counters) is None
    assert counters == {"ipv4_fragments_skipped": 1}
