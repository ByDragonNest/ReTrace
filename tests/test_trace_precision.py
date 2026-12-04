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
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from benchmarks import corpus, traces as T  # noqa: E402
from reforge import artifacts as A  # noqa: E402
from reforge import evidence, heuristics as H, leads, transport_security as TS  # noqa: E402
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
def _tshark(monkeypatch, stdout: str, stderr: str = "", rc: int = 0, invalid=()):
    spec = importlib.util.spec_from_file_location("w43_tshark", ROOT / "servers" / "tshark_mcp.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    calls = []

    def fake_run(argv, **kw):
        calls.append(argv)
        asked = [argv[i + 1] for i, a in enumerate(argv) if a == "-e"]
        if invalid and any(f in asked for f in invalid):
            return subprocess.CompletedProcess(argv, 2, "", "tshark: Some fields aren't valid:\n"
                                               + "\n".join(f"\t{f}" for f in invalid) + "\n")
        return subprocess.CompletedProcess(argv, rc, stdout, stderr)

    monkeypatch.setattr(mod, "_tool", lambda name: "/opt/fake/tshark")
    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    return mod, calls


def _row(mod, **values):
    return "\t".join(values.get(f.replace(".", "_"), "") for f in mod.FIELDS)


def test_tshark_applies_the_same_rules_to_dissected_fields(tmp_path, monkeypatch):
    cap = tmp_path / "c.pcapng"
    cap.write_bytes(b"\x0a\x0d\x0d\x0a")
    mod, _ = _tshark(monkeypatch, "")
    rows = [
        _row(mod, frame_number="4", ip_src="192.0.2.10", ip_dst="198.51.100.7",
             tcp_srcport="50100", tcp_dstport="80", tcp_len="120", http_request_method="GET",
             http_request_uri="/api/v1/profile", http_host="api.vendor.example",
             http_authorization="Basic " "c3ZjOmh1bnRlcjI="),
        _row(mod, frame_number="9", ip_src="192.0.2.10", ip_dst="198.51.100.20",
             tcp_srcport="50200", tcp_dstport="80", tcp_len="90", http_request_method="POST",
             http_request_uri="/", http_host="ocsp.ca.example",
             http_content_type="application/ocsp-request"),
        _row(mod, frame_number="12", ip_src="192.0.2.10", ip_dst="203.0.113.5",
             tcp_srcport="50300", tcp_dstport="21", tcp_len="15", ftp_request_command="PASS",
             ftp_request_arg="Bkp-2024!"),
        _row(mod, frame_number="15", ip_src="203.0.113.9", ip_dst="192.0.2.10",
             tcp_srcport="443", tcp_dstport="50400", tcp_len="90", tls_handshake_type="2",
             tls_handshake_version="0x0301", tls_handshake_ciphersuite="0x002f"),
        _row(mod, frame_number="18", ip_src="203.0.113.9", ip_dst="192.0.2.10",
             tcp_srcport="443", tcp_dstport="50500", tcp_len="90", tls_handshake_type="2",
             tls_handshake_version="0x0303",
             tls_handshake_extensions_supported_version="0x0304",
             tls_handshake_ciphersuite="0x1301"),
    ]
    mod, calls = _tshark(monkeypatch, "\n".join(rows) + "\n")
    out = mod.transport_security_audit.fn(str(cap))
    assert out.startswith("# Transport-security audit: 4 item(s) in c.pcapng")
    for fid in ("pcap.cleartext.http_auth", "pcap.cleartext.credentials",
                "pcap.tls.weak_negotiation", "pcap.cleartext.transport"):
        assert f"## {fid}:" in out
    assert "- #4 192.0.2.10 -> 198.51.100.7:80" in out and "- #12 " in out and "- #15 " in out
    assert "#18" not in out and "ocsp" not in out            # TLS 1.3 and OCSP excluded
    assert "c3ZjOmh1bnRlcjI=" not in out and "Bkp-2024!" not in out
    assert calls[0][:3] == ["/opt/fake/tshark", "-r", str(cap)] and "-Y" in calls[0]
    # Its header is what the evidence layer recognises as an observation of the traffic.
    rec = evidence.make("tshark", "audit", out, tool_name="tshark__transport_security_audit")
    assert rec[evidence.RUNTIME_FLAG] is True


def test_tshark_says_nothing_was_observed_and_that_is_not_runtime_proof(tmp_path, monkeypatch):
    cap = tmp_path / "c.pcap"
    cap.write_bytes(b"\xd4\xc3\xb2\xa1")
    mod, _ = _tshark(monkeypatch, "")
    out = mod.transport_security_audit.fn(str(cap))
    assert out.startswith("No transport-security weakness observed in c.pcap")
    rec = evidence.make("tshark", "audit", out, tool_name="tshark__transport_security_audit")
    assert rec[evidence.RUNTIME_FLAG] is False


def test_tshark_retries_without_fields_an_older_version_lacks(tmp_path, monkeypatch):
    cap = tmp_path / "c.pcap"
    cap.write_bytes(b"\xd4\xc3\xb2\xa1")
    mod, calls = _tshark(monkeypatch, "", invalid=("imap.request.command",))
    out = mod.transport_security_audit.fn(str(cap))
    assert len(calls) == 2 and "imap.request.command" not in calls[1]
    assert "does not know the fields imap.request.command" in out


def test_tshark_refuses_a_network_path_and_a_missing_file(monkeypatch):
    from mcp.server.fastmcp.exceptions import ToolError
    mod, calls = _tshark(monkeypatch, "")
    for path in ("\\\\fileserver\\share\\c.pcap", "/nonexistent/c.pcap"):
        with pytest.raises(ToolError):
            mod.transport_security_audit.fn(path)
    assert calls == []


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
             ROOT / "README.md"]:
        text = path.read_text(encoding="utf-8")
        assert not any(g in text for g in gone), path
    assert A.routing_for(A.TYPE_PCAP) == {"server": "tshark", "tool": "transport_security_audit",
                                          "path_arg": "pcap"}


# =========================================================================== leads (part 6)
def _lead_session(tmp_path, *events, target="C:\\Program Files\\App\\app.exe"):
    s = Session(name="w43")
    s.target_path = target
    rec = _procmon(tmp_path, T.target_start(), list(events))
    rec["heuristics"] = H.analyze(rec, target_names=H.scope_names(s.target_path))
    return s, rec


def test_a_scoped_trace_becomes_pending_leads_citing_one_evidence_record(tmp_path):
    s, rec = _lead_session(tmp_path,
                           T.Event("app.exe", 1234, "Load Image", "C:\\ProgramData\\Vendor\\p.dll"),
                           T.Event("app.exe", 1234, "Process Create",
                                   "C:\\Windows\\System32\\cmd.exe",
                                   detail="PID: 2400, Command line: cmd.exe /c x"))
    assert leads.add_heuristic_leads(s, rec) == 2
    by_title = {lead["title"]: lead for lead in s.leads}
    dll = by_title["DLL loaded from a user-writable directory"]
    assert dll["status"] == "CONFIRMED_DYNAMIC" and dll["evidence_source"] == "procmon"
    assert dll["location"] == "A-1 t.xml event #4"
    assert dll["origin"] == intake.ORIGIN_HEURISTIC and dll["artifact_id"] == "A-1"
    spawn = by_title["Command interpreter launched (command-injection sink)"]
    assert spawn["status"] == "HYPOTHESIS"
    (eid,) = {r for lead in s.leads for r in lead["evidence_refs"]}
    record = next(e for e in s.evidence if e["id"] == eid)
    assert evidence.server_of(record) == "heuristics" and evidence.is_tool_record(record)
    assert "#4 app.exe(1234)" in record["raw_excerpt"]
    # Analysed again: the artifact's leads are replaced, not appended.
    assert leads.add_heuristic_leads(s, rec) == 2 and len(s.leads) == 2
    rec["heuristics"] = H.analyze(rec)                      # no scope: not assessed
    assert leads.add_heuristic_leads(s, rec) == 0 and s.leads == []


def test_a_load_from_the_user_s_own_profile_stays_a_hypothesis(tmp_path):
    s, rec = _lead_session(tmp_path, T.Event(
        "app.exe", 1234, "Load Image", "C:\\Users\\v\\AppData\\Local\\Temp\\x.dll"))
    leads.add_heuristic_leads(s, rec)
    (lead,) = s.leads
    assert lead["status"] == "HYPOTHESIS"
    assert any("elevated" in step for step in lead["missing_validation_steps"])


def test_trace_leads_are_promoted_with_the_heuristics_origin(tmp_path):
    from reforge import agent
    s, rec = _lead_session(tmp_path,
                           T.Event("app.exe", 1234, "Load Image", "C:\\ProgramData\\Vendor\\p.dll"),
                           T.Event("app.exe", 1234, "Process Create",
                                   "C:\\Windows\\System32\\cmd.exe",
                                   detail="PID: 2400, Command line: cmd.exe /c x"))
    leads.add_heuristic_leads(s, rec)
    dll = next(lead for lead in s.leads if "DLL" in lead["title"])
    records, missing = leads.promote(s, lead_ids=[leads.lead_id(dll)])
    assert missing == [] and len(records) == 1
    f = records[0]
    assert f["origin"] == intake.ORIGIN_HEURISTIC
    assert f["produced_by_tool"] == leads.PROMOTED_HEURISTIC_TOOL
    assert "artifact_id" not in f
    # The load the analyzer read in the trace is the runtime observation itself.
    assert f["status"] == "CONFIRMED_DYNAMIC", f.get("deterministic_review")
    assert agent.promote_leads(s, "no model configured") == 1
    spawn = next(x for x in s.findings if "Command interpreter" in x["title"])
    assert spawn["origin"] == intake.ORIGIN_HEURISTIC
    assert spawn["produced_by_tool"] == "heuristics:fallback"
    assert spawn["status"] not in ("CONFIRMED_DYNAMIC", "CONFIRMED_STATIC")
    assert s.leads == []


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
        r = c.post(f"/api/projects/{s.id}/artifacts/{aid}/overview?process=..%5Cx.exe")
        assert r.status_code == 400


def test_the_rule_set_is_one_module_used_by_both_front_ends():
    heur = (ROOT / "reforge" / "heuristics.py").read_text(encoding="utf-8")
    tshark = (ROOT / "servers" / "tshark_mcp.py").read_text(encoding="utf-8")
    assert "transport_security as TS" in heur and "transport_security as TS" in tshark
    for name in ("_CLEARTEXT_PORTS", "_HTTP_BASIC_RX", "_PAYLOAD_SECRET_RX"):
        assert name not in heur
    assert asyncio.iscoroutinefunction(
        importlib.import_module("reforge.transport_security").evaluate) is False
