"""R1-01 (W25-5): whether a cited runtime record is about the claim (`grounding.runtime_relevant`).

Advice only (fix round 1, lead's decision). `ok: True` ("tied") when a cited host runtime record
observed the target's process, or an address, API or frame of the claim; `ok: None`
("unverifiable") otherwise. It never fails and never lowers a status in either authority: a
process name other than the target's is not proof of another program (a query filtered to the
child an injection started, a relaunch under another name, an 8.3 or renamed file). The
strcpy/memcpy anti-FP rule is not lifted by a tied runtime record alone: only a stop bound to the
claimed call site lifts it (batch 19, tests/test_runtime_callsite_lift.py).
"""
from __future__ import annotations

import json
import unicodedata

import pytest

from benchmarks import synth
from reforge import evidence
from reforge.engine import adapter, intake
from reforge.engine import grounding as g
from reforge.engine import status as st

_CODE, _RDATA = 0x60000020, 0x40000040
IMPORTS = {"kernel32.dll": ["CreateFileW", "ReadFile", "CreateProcessW"],
           "msvcrt.dll": ["memcpy", "strcpy"]}
RUNTIME_BASE = 0x7FF6A0000000


def _pe_bytes(*, dll: bool = False) -> bytes:
    data = bytearray(synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED, imports=IMPORTS,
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


def _procmon(eid, *processes, produced_by="host", operation="CreateFile"):
    events = [{"Process_Name": p, "PID": "4242", "Operation": operation,
               "Path": "C:\\Users\\Public\\pwned.txt", "Result": "SUCCESS", "Detail": ""}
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


#: Batch 21: the server's runtime replies open with the debuggee it verified; a stop is runtime
#: proof only with it paused (`evidence.RUNTIME_SUCCESS`).
_PAUSED = {"debuggee": {"state": "paused", "pid": 4242, "image": None}}


def _x64(eid, tool, doc):
    if tool in ("BreakAndInspect", "BreakAtApiAndInspect", "ReadCallArguments"):
        doc = {**_PAUSED, **doc}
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
def test_runtime_relevant_is_advice_that_never_caps():
    assert g.RUNTIME_RELEVANT in g.CHECKS
    assert g.RUNTIME_RELEVANT not in g.CAPPING


def test_procmon_events_of_the_target_process_tie_the_record(exe):
    c = _check(_f(), dict([_procmon("E-0001", "svchost.exe", "BILLING.EXE")]), _ctx(exe))
    assert c["ok"] is True
    assert c["detail"] == "E-0001 observed a process named like the target (BILLING.EXE)"


def test_another_process_is_unverifiable_never_a_failure(exe):
    c = _check(_f(), dict([_procmon("E-0001", "svchost.exe", "explorer.exe")]), _ctx(exe))
    assert c["ok"] is None and "reason" not in c
    assert c["detail"] == ("unverifiable: E-0001 (observed svchost.exe, explorer.exe; no address, "
                           "API, frame or process of the claim)")


@pytest.mark.parametrize("target, seen, ok", [
    ("Contabilit\u00e0.exe", unicodedata.normalize("NFD", "Contabilit\u00e0.exe"), True),
    ("Vendor.Agent.exe", "Vendor.Agent", True),                 # .exe dropped on one side
    ("vendor.agent.exe", "VENDOR.AGENT.EXE", True),
    ("app.exe", "App.EXE", True),
    # Fix round 2 (N2): only an executable extension, only on one side, and lower(), not
    # casefold(). Each of these is unverifiable, never a tie and never a failure.
    ("billing.exe.bin", "billing.exe", None),                   # a renamed delivery
    ("setup.exe", "setup.tmp", None),                           # an installer's helper
    ("app.exe", "app.dll", None),
    ("Vendor.Agent.exe", "Vendor.Agent.Updater", None),
    ("STRASSE.exe", "stra\u00dfe.exe", None),
    ("application.exe", "APPLIC~1.EXE", None),                  # an 8.3 name
    ("billing_unpacked.exe", "billing.exe", None),              # renamed: proves nothing
    ("A-0123456789.exe", "billing.exe", None),                  # an upload's stored name
])
def test_name_matching_ties_or_is_unverifiable_never_fails(tmp_path, target, seen, ok):
    path = tmp_path / target
    path.write_bytes(_pe_bytes())
    assert _check(_f(), dict([_procmon("E-0001", seen)]), _ctx(path))["ok"] is ok
    assert _check(_f(), dict([_frida("E-0001", seen)]), _ctx(path))["ok"] is ok


def test_an_uploads_original_name_ties(tmp_path):
    from reforge.session import Session

    path = tmp_path / "A-0123456789.exe"
    path.write_bytes(_pe_bytes())
    s = Session("rr-upload", "rr-upload")
    s.target_path = str(path)
    s.artifacts = [{"id": "A-0123456789", "path": str(path), "original_name": "Billing.exe"}]
    ctx = g.context_for_session(s)
    assert "billing.exe" in ctx.target_aliases
    assert _check(_f(), dict([_procmon("E-0001", "billing.exe")]), ctx)["ok"] is True
    assert _check(_f(), dict([_procmon("E-0001", "svchost.exe")]), ctx)["ok"] is None


def test_a_dll_target_under_its_host_process_is_unverifiable(tmp_path):
    path = tmp_path / "plugin.dll"
    path.write_bytes(_pe_bytes(dll=True))
    assert _check(_f(), dict([_procmon("E-0001", "host.exe")]), _ctx(path))["ok"] is None


def test_a_frida_pid_is_unverifiable_and_a_frame_or_hook_ties(exe):
    assert _check(_f(), dict([_frida("E-0001", "4242")]), _ctx(exe))["ok"] is None
    framed = _frida("E-0001", "4242", "0x7ff6a0001230 billing.exe!FUN_140001200+0x30")
    c = _check(_f(), dict([framed]), _ctx(exe))
    assert c["ok"] is True and "names 'fun_140001200'" not in c["detail"]
    hooked = _rec("E-0001", "frida", "frida__trace_sinks",
                  "# Trace sink: 4242 (command_exec)\n"
                  "hooks installed: 8  |  events captured: 1\n\n"
                  "\n## CreateProcessW \u2014 1 calls\n  - cmd.exe /c dir\n")
    c = _check(_f(), dict([hooked]), _ctx(exe))
    assert c["ok"] is True and c["detail"] == ("E-0001 broke on or hooked CreateProcessW, a sink "
                                               "the finding names")


def test_a_breakpoint_at_the_claimed_address_ties_and_one_elsewhere_is_unknown(exe):
    hit = _x64("E-0001", "BreakAndInspect", {
        "breakpoint": hex(RUNTIME_BASE + 0x1220), "hit": True,
        "stopped_at": hex(RUNTIME_BASE + 0x1220), "arguments": [{"index": 1, "value": "0x1"}]})
    c = _check(_f(evidence_refs=["E-0001", "E-0090"]), dict([hit, MODULES]), _ctx(exe))
    assert c["ok"] is True
    assert c["detail"] == ("E-0001 observed 0x7ff6a0001220, a form of the claimed address or "
                           "function entry")
    elsewhere = _x64("E-0001", "BreakAndInspect", {
        "breakpoint": hex(RUNTIME_BASE + 0x1500), "hit": True,
        "stopped_at": hex(RUNTIME_BASE + 0x1500), "arguments": [{"index": 1, "value": "0x1"}]})
    c = _check(_f(evidence_refs=["E-0001", "E-0090"]), dict([elsewhere, MODULES]), _ctx(exe))
    assert c["ok"] is None, "function bounds are not known"


def test_a_frame_ties_only_by_a_name_that_says_where_the_bug_is(exe):
    def stack(comment):
        return _x64("E-0001", "GetCallStack", {"total": 1, "entries": [
            {"addr": "0x7ffb10002000", "from": "0x7ff6a0009999", "to": "0x7ffb10002000",
             "comment": comment}]})

    named = _f(location="parse_request()", title="Overflow", cwe="CWE-121")
    c = _check(named, dict([stack("billing.exe.parse_request+0x20")]), _ctx(exe))
    assert c["ok"] is True
    assert c["detail"] == "E-0001 has a frame that names parse_request, as the location does"
    # L3: an import, a sink or an entry point every program has is not a tie.
    for location, comment in (("CreateFileW()", "kernel32.CreateFileW+0x10"),
                              ("main()", "billing.exe.main+0x40"),
                              ("strcpy()", "msvcrt.strcpy+0x8")):
        c = _check(_f(location=location, title="Overflow", cwe="CWE-121"),
                   dict([stack(comment)]), _ctx(exe))
        assert c["ok"] is None, location


def _taped(scenario_id, tool, **where):
    """A taped x64dbg answer: the real server's, generated on the tape's plugin world (batch
    15, `evals.x64dbg_tapes`)."""
    from pathlib import Path

    from evals import scenario

    tape = scenario.load_tape(Path(__file__).resolve().parent.parent / "evals" / "scenarios"
                              / scenario_id)
    return next(e["text"] for e in tape["calls"] if e["tool"] == f"x64dbg__{tool}"
                and all(e.get(k) == v for k, v in where.items()))


def test_the_real_call_stack_answer_ties_by_the_frame_comment_x64dbg_writes(exe):
    """Batch 15: the subject is read from the keys the plugin sends (`addr`, `from`, `to`,
    `comment`), here on the real server's GetCallStack answer the packet-parser tape holds: the
    return addresses and x64dbg's "return to <module>.<function>+<off> from ..." comments. The
    batch-13 tape's hand-written entries (`address`/`module`/`symbol`) gave it nothing."""
    text = _taped("packet-parser", "GetCallStack")
    eid, rec = _rec("E-0001", "x64dbg", "x64dbg__GetCallStack", text)
    assert rec[evidence.RUNTIME_FLAG] is True
    subj = evidence.runtime_subject(rec, text)
    assert {0x14000126d, 0x1400011c5, 0x7ffb1a2c3e10} <= set(subj["addresses"])
    assert subj["words"][0] == "return to packetsvc.parse_packet+2D from msvcrt.strcpy"
    c = _check(_f(location="parse_packet()", title="Stack buffer overflow", cwe="CWE-121"),
               dict([(eid, rec)]), _ctx(exe))
    assert c["ok"] is True
    assert c["detail"] == "E-0001 has a frame that names parse_packet, as the location does"
    old = {"total": 1, "entries": [{"address": "0x140001268", "module": "PacketSvc.exe",
                                    "symbol": "parse_packet+0x28"}]}
    _eid, old_rec = _x64("E-0001", "GetCallStack", old)
    assert evidence.runtime_subject(old_rec) == {"processes": [], "addresses": [], "apis": [],
                                                 "words": []}


def test_the_real_breakpoint_answer_ties_by_the_api_it_broke_on(exe):
    """The real BreakAtApiAndInspect hit names the API (`api`: module!api) and the addresses
    (`breakpoint`, `stopped_at`, `api_address`); nothing in it names the caller."""
    text = _taped("debugger-pause", "BreakAtApiAndInspect", state="job_sent",
                  args={"module": "msvcrt.dll", "api": "strcpy", "arg_count": 2})
    eid, rec = _rec("E-0001", "x64dbg", "x64dbg__BreakAtApiAndInspect", text)
    assert rec[evidence.RUNTIME_FLAG] is True
    subj = evidence.runtime_subject(rec, text)
    assert subj["apis"] == ["strcpy"] and subj["addresses"] == [0x7ffb1a2c3e10]
    assert subj["words"] == [] and "caller" not in json.loads(text)
    c = _check(_f(location="handle_job()", title="Stack buffer overflow via strcpy",
                  cwe="CWE-121"), dict([(eid, rec)]), _ctx(exe))
    assert c["ok"] is True and c["detail"] == ("E-0001 broke on or hooked strcpy, a sink the "
                                               "finding names")


def test_a_breakpoint_on_another_api_is_unverifiable(exe):
    other_api = _x64("E-0001", "BreakAtApiAndInspect", {
        "breakpoint": "0x7ffb10002000", "hit": True, "stopped_at": "0x7ffb10002000",
        "arguments": [{"index": 1, "value": "0x1"}], "api": "kernel32.dll!ReadFile"})
    assert _check(_f(), dict([other_api]), _ctx(exe))["ok"] is None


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
    assert c["ok"] is None and c["detail"] == (
        "unverifiable: only bridge-posted or unlabelled runtime-tool records (E-0001); ReTrace "
        "did not observe them, so they never ground a claim alone")


def test_no_runtime_record_is_not_applicable(exe):
    known = dict([_rec("E-0001", "ghidra", "ghidra__decompile_function", "void f(void) {}")])
    assert _check(_f(status="HYPOTHESIS"), known, _ctx(exe))["detail"] == \
        "not applicable: no cited host runtime record"


def test_at_most_32_records_are_read_and_the_rest_is_unknown(exe):
    known = dict(_procmon(f"E-{i:04d}", "svchost.exe") for i in range(1, 41))
    known["E-0040"] = _procmon("E-0040", "billing.exe")[1]
    c = _check(_f(evidence_refs=sorted(known)), known, _ctx(exe))
    assert c["ok"] is None and "past the first 32 were not read" in c["detail"]


def test_the_subject_is_memoised_not_the_raw_text(exe):
    eid, rec = _procmon("E-0001", "svchost.exe")
    rec = dict(rec, truncated=True, raw_excerpt=rec["raw_excerpt"][:40])
    reads = []
    full = json.dumps({"count": 1, "events": [{"Process_Name": "billing.exe"}]})
    ctx = _ctx(exe, read_raw=lambda r: reads.append(1) or full)
    for _ in range(3):
        assert g.check_runtime_relevant(_f(), {eid: rec}, ctx)["ok"] is True
    assert len(reads) == 1 and not ctx._raw, "the subject is cached, the raw text is not"


# --------------------------------------------------------------------------- nothing is lowered
def _session(path, sid):
    from reforge.session import Session

    s = Session(sid, sid)
    s.target_path = str(path)
    return s


def _add(s, rec):
    _eid, body = rec
    return s.add_evidence(evidence.EvidenceRecord({k: v for k, v in body.items() if k != "id"}))


@pytest.mark.parametrize("mode", ["llm", "deterministic"])
def test_the_injected_commands_own_events_do_not_lower_a_dynamic_claim(monkeypatch, exe, mode):
    """Regression (code review B1, security M1): CWE-78 proved with
    procmon_query_events(process_name="cmd.exe"), cmd.exe writing pwned.txt. The events name only
    the child the injection started; that is not another program's evidence."""
    from reforge import config

    monkeypatch.setattr(config, "FINDING_AUTHORITY", mode)
    s = _session(exe, f"rr-cmd-{mode}")
    eid = _add(s, _procmon("E-x", "cmd.exe"))
    s.add_finding(_f(evidence_refs=[eid], evidence="cmd.exe wrote pwned.txt at runtime"),
                  origin=intake.ORIGIN_LLM, tool="llm")
    f = s.findings[0]
    assert f["status"] == st.CONFIRMED_DYNAMIC
    check = next(c for c in f["deterministic_review"]["grounding"]
                 if c["check"] == g.RUNTIME_RELEVANT)
    assert check["ok"] is None
    assert not any("runtime_relevant" in r for r in f["deterministic_review"]["reasons"])
    assert "status_capped_note" not in f


def test_provenance_no_longer_takes_a_grounding_context():
    import inspect
    assert list(inspect.signature(intake.provenance).parameters) == ["refs", "known"]
    assert not hasattr(adapter, "FOREIGN_RUNTIME")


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
        finding["evidence_refs"], known), known=known, grounding=ctx)
    check = next(c for c in out["deterministic_review"]["grounding"]
                 if c["check"] == g.RUNTIME_RELEVANT)
    assert check["ok"] is True
    assert "overflow_from_strcpy_import" in (out.get("antifp_fired") or [])
    assert out["status"] != st.CONFIRMED_DYNAMIC


def test_the_runtime_subject_parsers_are_bounded():
    events = [{"Process_Name": f"p{i}.exe"} for i in range(5000)]
    raw = json.dumps({"count": 5000, "events": events})
    _eid, rec = _rec("E-0001", "procmon", "procmon__procmon_query_events", raw)
    subj = evidence.runtime_subject(rec, raw)
    assert len(subj["processes"]) <= 256
    assert set(subj) == {"processes", "addresses", "apis", "words"}
