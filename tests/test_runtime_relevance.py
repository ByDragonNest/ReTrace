"""R1-01 (W25-5): a cited runtime record is tied to the claim (`grounding.runtime_relevant`).

The check is advice. It is `ok: True` when a cited host runtime record observed the target's
process, or an address, API or frame of the claim; `ok: False` only when the engine KNOWS every
cited host runtime record observed another program; `None` whenever function bounds or process
identity are unknown. A model's CONFIRMED_DYNAMIC loses its runtime proof only in the `False`
case (stored as CONFIRMED_STATIC under LLM authority, gated as before under deterministic
authority); an analyst's finding is annotated, never lowered; the strcpy/memcpy anti-FP rule is
not lifted by any runtime record.
"""
from __future__ import annotations

import json

import pytest

from benchmarks import synth
from reforge import evidence
from reforge.engine import adapter, grounding as g, intake, status as st

_CODE, _RDATA = 0x60000020, 0x40000040
IMPORTS = {"kernel32.dll": ["CreateFileW", "ReadFile", "CreateProcessW"],
           "msvcrt.dll": ["memcpy", "strcpy"]}
RUNTIME_BASE = 0x7FF6A0000000


def _pe_bytes(*, dll: bool = False, subsystem: int = synth.SUBSYSTEM_WINDOWS_CUI) -> bytes:
    data = bytearray(synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED, imports=IMPORTS, subsystem=subsystem,
        sections=[synth.Section(".text", b"\x90" * 0x600, _CODE),
                  synth.Section(".rdata", b"Ready\x00", _RDATA)])))
    if dll:
        import struct
        at = struct.unpack_from("<I", data, 0x3C)[0] + 4 + 18
        struct.pack_into("<H", data, at, struct.unpack_from("<H", data, at)[0] | 0x2000)
    return bytes(data)


@pytest.fixture()
def exe(tmp_path):
    path = tmp_path / "billing.exe"
    path.write_bytes(_pe_bytes())
    return path


def _rec(eid, source, tool, raw, *, produced_by="host", location=None):
    rec = evidence.make(source, f"{tool}: output", raw, tool_name=tool,
                        location=location or {}, produced_by=produced_by)
    return eid, {"id": eid, **rec}


def _procmon(eid, *processes, produced_by="host"):
    events = [{"Process_Name": p, "PID": "4242", "Operation": "CreateFile",
               "Path": "C:\\ProgramData\\app\\cfg.ini", "Result": "SUCCESS", "Detail": ""}
              for p in processes]
    return _rec(eid, "procmon", "procmon__procmon_query_events",
                json.dumps({"count": len(events), "events": events}, indent=2),
                produced_by=produced_by)


def _frida(eid, target, frame=""):
    return _rec(eid, "frida", "frida__trace_sinks",
                f"# Trace sink: {target} (command_exec)\n"
                "hooks installed: 8  |  events captured: 2\n\n"
                "\n## WinExec \u2014 2 calls\n  - cmd.exe /c dir\n"
                + (f"      called from: {frame}" if frame else ""))


def _x64(eid, tool, doc):
    return _rec(eid, "x64dbg", f"x64dbg__{tool}", json.dumps(doc, indent=2))


MODULES = _x64("E-0090", "GetModuleList", {"count": 1, "modules": [
    {"name": "billing.exe", "base": hex(RUNTIME_BASE), "size": "0x4000",
     "path": "C:\\target\\billing.exe"}]})


def _f(**kw):
    base = {"title": "Command injection via CreateProcessW", "severity": "HIGH",
            "status": "CONFIRMED_DYNAMIC", "cwe": "CWE-78",
            "location": "FUN_140001200 @ 0x140001220", "evidence_refs": ["E-0001"]}
    base.update(kw)
    return base


def _check(finding, known, ctx):
    return next(c for c in g.review(finding, known, ctx) if c["check"] == g.RUNTIME_RELEVANT)


def _ctx(path, **kw):
    return g.build_context(target_path=str(path), **kw)


# --------------------------------------------------------------------------- the check
def test_runtime_relevant_is_one_of_the_checks():
    assert g.RUNTIME_RELEVANT in g.CHECKS
    assert g.RUNTIME_RELEVANT not in g.CAPPING, "advice: it never caps at HYPOTHESIS"


def test_procmon_events_of_the_target_process_tie_the_record(exe):
    c = _check(_f(), dict([_procmon("E-0001", "svchost.exe", "BILLING.EXE")]), _ctx(exe))
    assert c["ok"] is True
    assert c["detail"] == "E-0001 observed the target's process (BILLING.EXE)"


def test_procmon_events_of_another_program_only_fail(exe):
    c = _check(_f(), dict([_procmon("E-0001", "svchost.exe", "explorer.exe")]), _ctx(exe))
    assert c["ok"] is False
    assert c["detail"] == ("every cited host runtime record observed another program: E-0001 "
                           "observed svchost.exe, explorer.exe, not the target")
    # The reason (what goes unframed to the model) carries ids and fixed wording only.
    assert c["reason"] == ("grounding runtime_relevant failed: every cited runtime record "
                           "(E-0001) observed another program, not the target")
    assert "svchost" not in c["reason"]


@pytest.mark.parametrize("why, build, name", [
    ("library", lambda: _pe_bytes(dll=True), "plugin.dll"),
    ("driver", lambda: _pe_bytes(subsystem=synth.SUBSYSTEM_NATIVE), "filter.sys"),
    ("generated", _pe_bytes, "A-0123456789.exe"),
])
def test_a_process_name_is_not_known_to_be_another_program(tmp_path, why, build, name):
    """A DLL runs in a host process, a driver's activity is the System process's, an upload is
    stored under a generated name: another name is not another program there."""
    path = tmp_path / name
    path.write_bytes(build())
    c = _check(_f(), dict([_procmon("E-0001", "host.exe")]), _ctx(path))
    assert c["ok"] is None and c["detail"].startswith("unverifiable: E-0001 (observed host.exe;")


def test_an_elf_target_never_fails_on_a_process_name(tmp_path):
    path = tmp_path / "daemon"
    path.write_bytes(synth.build_elf(synth.ELFSpec()))
    assert _check(_f(), dict([_procmon("E-0001", "other")]), _ctx(path))["ok"] is None


def test_an_uploads_original_name_ties_but_another_name_is_unknown(tmp_path):
    from reforge.session import Session

    path = tmp_path / "A-0123456789.exe"
    path.write_bytes(_pe_bytes())
    s = Session("rr-upload", "rr-upload")
    s.target_path = str(path)
    s.artifacts = [{"id": "A-0123456789", "path": str(path), "original_name": "Billing.exe"}]
    ctx = g.context_for_session(s)
    assert not ctx.target_name_reliable and "billing.exe" in ctx.target_aliases
    assert _check(_f(), dict([_procmon("E-0001", "billing.exe")]), ctx)["ok"] is True
    assert _check(_f(), dict([_procmon("E-0001", "svchost.exe")]), ctx)["ok"] is None


def test_a_child_process_start_is_not_known_to_be_another_program(exe):
    """The command an injection ran is a child of the target: its "Process Start" names the
    parent only by PID, so its events are not known to be unrelated to the target."""
    eid, rec = _procmon("E-0001", "cmd.exe")
    events = json.loads(rec["raw_excerpt"])["events"]
    events[0]["Operation"] = "Process Start"
    raw = json.dumps({"count": len(events), "events": events}, indent=2)
    known = dict([_rec("E-0001", "procmon", "procmon__procmon_query_events", raw)])
    assert _check(_f(), known, _ctx(exe))["ok"] is None


def test_an_event_without_a_process_name_leaves_identity_unknown(exe):
    c = _check(_f(), dict([_procmon("E-0001", "svchost.exe", "")]), _ctx(exe))
    assert c["ok"] is None


def test_a_behaviour_summary_is_a_sample_never_a_failure(exe):
    raw = json.dumps({"trace_id": "t", "events_considered": 40, "top_operations": [],
                      "process_start_events": [{"Process_Name": "svchost.exe"}],
                      "loaded_images_sample": []}, indent=2)
    known = dict([_rec("E-0001", "procmon", "procmon__procmon_behavior_summary", raw)])
    assert known["E-0001"][evidence.RUNTIME_FLAG] is True
    assert _check(_f(), known, _ctx(exe))["ok"] is None


def test_frida_trace_of_the_target_ties_and_of_another_program_fails(exe):
    assert _check(_f(), dict([_frida("E-0001", "billing.exe")]), _ctx(exe))["ok"] is True
    assert _check(_f(), dict([_frida("E-0001", "billing")]), _ctx(exe))["ok"] is True
    assert _check(_f(), dict([_frida("E-0001", "notepad.exe")]), _ctx(exe))["ok"] is False
    # A PID names no program; a caller frame in the claimed function still ties the trace.
    assert _check(_f(), dict([_frida("E-0001", "4242")]), _ctx(exe))["ok"] is None
    framed = _frida("E-0001", "4242", "0x7ff6a0001230 billing.exe!FUN_140001200+0x30")
    c = _check(_f(), dict([framed]), _ctx(exe))
    assert c["ok"] is True and "the claimed function" in c["detail"]
    # A hook on the sink the finding names ties it too.
    hooked = _rec("E-0001", "frida", "frida__trace_sinks",
                  "# Trace sink: 4242 (command_exec)\n"
                  "hooks installed: 8  |  events captured: 1\n\n"
                  "\n## CreateProcessW — 1 calls\n  - cmd.exe /c dir\n")
    c = _check(_f(), dict([hooked]), _ctx(exe))
    assert c["ok"] is True and "the sink the finding names" in c["detail"]


def test_a_breakpoint_at_the_claimed_address_ties_and_one_elsewhere_is_unknown(exe):
    hit = _x64("E-0001", "BreakAndInspect", {
        "breakpoint": hex(RUNTIME_BASE + 0x1220), "hit": True,
        "stopped_at": hex(RUNTIME_BASE + 0x1220), "arguments": [{"index": 1, "value": "0x1"}]})
    known = dict([hit, MODULES])
    c = _check(_f(evidence_refs=["E-0001", "E-0090"]), known, _ctx(exe))
    assert c["ok"] is True
    assert c["detail"] == ("E-0001 observed 0x7ff6a0001220, a form of the claimed address or "
                           "function entry")
    elsewhere = _x64("E-0001", "BreakAndInspect", {
        "breakpoint": hex(RUNTIME_BASE + 0x1500), "hit": True,
        "stopped_at": hex(RUNTIME_BASE + 0x1500), "arguments": [{"index": 1, "value": "0x1"}]})
    c = _check(_f(evidence_refs=["E-0001", "E-0090"]), dict([elsewhere, MODULES]), _ctx(exe))
    assert c["ok"] is None, "function bounds are not known: never a failure"


def test_a_breakpoint_on_the_claimed_sink_and_a_frame_of_the_claimed_function_tie(exe):
    api = _x64("E-0001", "BreakAtApiAndInspect", {
        "breakpoint": "0x7ffb10002000", "hit": True, "stopped_at": "0x7ffb10002000",
        "arguments": [{"index": 1, "value": "0x1"}], "api": "kernel32.dll!CreateProcessW",
        "api_address": "0x7ffb10002000"})
    assert _check(_f(), dict([api]), _ctx(exe))["ok"] is True
    other_api = _x64("E-0001", "BreakAtApiAndInspect", {
        "breakpoint": "0x7ffb10002000", "hit": True, "stopped_at": "0x7ffb10002000",
        "arguments": [{"index": 1, "value": "0x1"}], "api": "kernel32.dll!ReadFile"})
    assert _check(_f(), dict([other_api]), _ctx(exe))["ok"] is None
    stack = _x64("E-0001", "GetCallStack", {"total": 2, "entries": [
        {"addr": "0x7ffb10002000", "from": "0x7ff6a0009999", "to": "0x7ffb10002000",
         "comment": "billing.exe.parse_request+0x20"}]})
    named = _f(location="parse_request()", title="Overflow", cwe="CWE-121")
    assert _check(named, dict([stack]), _ctx(exe))["ok"] is True


def test_a_triage_of_the_target_ties(exe):
    raw = (f"# Triage: billing.exe\ntarget: `{exe}`\n- type: **heap-overflow**\n"
           "fault at 0x7ff6a2c41040\nexit code: -11")
    eid, rec = _rec("E-0001", "fuzz", "fuzz__triage_crash", raw)
    rec[evidence.RUNTIME_FLAG] = evidence.runtime_observation(rec, raw, target=str(exe))
    assert rec[evidence.RUNTIME_FLAG] is True
    c = _check(_f(), {eid: rec}, _ctx(exe))
    assert c["ok"] is True and "triaged binary is the project's target" in c["detail"]


def test_a_bridge_posted_runtime_record_never_grounds_a_claim_alone(exe):
    known = dict([_procmon("E-0001", "billing.exe", produced_by="bridge")])
    c = _check(_f(), known, _ctx(exe))
    assert c["ok"] is None and "never ground a claim alone" in c["detail"]


def test_no_runtime_record_is_not_applicable(exe):
    known = dict([_rec("E-0001", "ghidra", "ghidra__decompile_function", "void f(void) {}")])
    assert _check(_f(status="HYPOTHESIS"), known, _ctx(exe))["detail"] == \
        "not applicable: no cited host runtime record"


def test_one_unknown_record_beside_another_programs_keeps_it_unverifiable(exe):
    known = dict([_procmon("E-0001", "svchost.exe"),
                  _x64("E-0002", "WaitForBreak", {"paused": True, "cip": "0x7ffb10001000"})])
    c = _check(_f(evidence_refs=["E-0001", "E-0002"]), known, _ctx(exe))
    assert c["ok"] is None


# --------------------------------------------------------------------------- the lowering
def test_provenance_drops_only_records_known_to_be_about_another_program(exe):
    other, target, unknown = (_procmon("E-0001", "svchost.exe"),
                              _procmon("E-0002", "billing.exe"),
                              _x64("E-0003", "WaitForBreak", {"paused": True, "cip": "0x1000"}))
    known = dict([other, target, unknown])
    ctx = _ctx(exe)
    prov = intake.provenance(["E-0001"], known, ctx)
    assert not prov["host_runtime"] and prov["foreign_runtime_refs"] == ["E-0001"]
    assert intake.provenance(["E-0001"], known)["host_runtime"], "without a context: unchanged"
    assert intake.provenance(["E-0001", "E-0002"], known, ctx)["host_runtime_refs"] == ["E-0002"]
    assert intake.provenance(["E-0001", "E-0003"], known, ctx)["host_runtime_refs"] == ["E-0003"]


def _session(exe, sid):
    from reforge.session import Session

    s = Session(sid, sid)
    s.target_path = str(exe)
    return s


def _add(s, rec):
    eid, body = rec
    body = {k: v for k, v in body.items() if k != "id"}
    return s.add_evidence(evidence.EvidenceRecord(body))


@pytest.mark.parametrize("mode", ["llm", "deterministic"])
def test_a_models_dynamic_claim_on_another_programs_events_is_lowered(monkeypatch, exe, mode):
    from reforge import config

    monkeypatch.setattr(config, "FINDING_AUTHORITY", mode)
    s = _session(exe, f"rr-low-{mode}")
    eid = _add(s, _procmon("E-x", "svchost.exe"))
    s.add_finding(_f(evidence_refs=[eid]), origin=intake.ORIGIN_LLM, tool="llm")
    f = s.findings[0]
    assert f["status"] != st.CONFIRMED_DYNAMIC
    dr = f["deterministic_review"]
    assert dr["agrees"] is (mode != "llm")
    assert any(r.startswith("grounding runtime_relevant failed") for r in dr["reasons"])
    if mode == "llm":
        assert f["status"] == st.CONFIRMED_STATIC
        assert adapter.FOREIGN_RUNTIME in f["status_capped_note"] and eid in f["status_capped_note"]
    else:
        assert adapter.FOREIGN_RUNTIME in dr["reasons"]


@pytest.mark.parametrize("mode", ["llm", "deterministic"])
def test_a_models_dynamic_claim_with_unknown_identity_is_not_lowered(monkeypatch, tmp_path,
                                                                      mode):
    from reforge import config

    monkeypatch.setattr(config, "FINDING_AUTHORITY", mode)
    path = tmp_path / "A-0123456789.exe"
    path.write_bytes(_pe_bytes())
    s = _session(path, f"rr-keep-{mode}")
    eid = _add(s, _procmon("E-x", "billing.exe"))
    s.add_finding(_f(evidence_refs=[eid]), origin=intake.ORIGIN_LLM, tool="llm")
    assert s.findings[0]["status"] == st.CONFIRMED_DYNAMIC


def test_an_analysts_dynamic_finding_is_annotated_not_lowered(monkeypatch, exe):
    from reforge import config

    monkeypatch.setattr(config, "FINDING_AUTHORITY", "deterministic")
    s = _session(exe, "rr-human")
    eid = _add(s, _procmon("E-x", "svchost.exe"))
    s.add_finding(_f(evidence_refs=[eid], evidence="observed at runtime in procmon"),
                  origin=intake.ORIGIN_HUMAN, tool="analyst:a")
    f = s.findings[0]
    assert f["status"] == st.CONFIRMED_DYNAMIC
    assert any(c["check"] == g.RUNTIME_RELEVANT and c["ok"] is False
               for c in f["deterministic_review"]["grounding"])


def test_a_tied_runtime_record_does_not_lift_the_strcpy_rule(exe):
    hit = _x64("E-0001", "BreakAndInspect", {
        "breakpoint": hex(RUNTIME_BASE + 0x1040), "hit": True,
        "stopped_at": hex(RUNTIME_BASE + 0x1040), "arguments": [{"index": 1, "value": "0x1"}]})
    known = dict([hit, MODULES])
    finding = _f(title="Stack overflow via strcpy", cwe="CWE-121",
                 location="FUN_140001000 @ 0x140001040", evidence="strcpy at runtime",
                 evidence_refs=["E-0001", "E-0090"])
    ctx = _ctx(exe)
    out = adapter.review(dict(finding), provenance=intake.provenance(
        finding["evidence_refs"], known, ctx), known=known, grounding=ctx)
    check = next(c for c in out["deterministic_review"]["grounding"]
                 if c["check"] == g.RUNTIME_RELEVANT)
    assert check["ok"] is True
    assert "overflow_from_strcpy_import" in (out.get("antifp_fired") or [])
    assert out["status"] != st.CONFIRMED_DYNAMIC


def test_the_runtime_subject_parsers_are_bounded():
    """A huge Procmon answer is read once, its process list capped."""
    events = [{"Process_Name": f"p{i}.exe"} for i in range(5000)]
    eid, rec = _rec("E-0001", "procmon", "procmon__procmon_query_events",
                    json.dumps({"count": 5000, "events": events}))
    subj = evidence.runtime_subject(rec, json.dumps({"count": 5000, "events": events}))
    assert len(subj["processes"]) <= 256 and subj["complete"] is False
