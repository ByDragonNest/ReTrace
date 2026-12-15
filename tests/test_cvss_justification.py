"""W1-7: a CVSS metric is justified only by a cited TOOL record the ReTrace host produced, and
`cvss_rationale` is stored bounded and typed at admission.

ADR 0007 rule 7: "a vector is engine-justified only when each metric maps to a cited evidence id".
Before W1-7 any cited id counted, so a metric "justified" by the model's own note, an analyst
note, the findings echo server or an output an external agent posted through the bridge looked
the same as one justified by a debugger hit. Tests run in both authority modes where the finding
can be confirmed in both (an analyzer's finding); the model-only case runs under LLM authority.
"""
from __future__ import annotations

import pytest

from reforge import config, evidence, report_pt
from reforge.engine import intake, schema
from reforge.session import Session

X64DBG_HIT = ('{\n  "debuggee": {"state": "paused", "pid": 4242, "image": null},\n  "breakpoint": "0x00401400",\n  "hit": true,\n  "stopped_at": "0x00401400",\n'
              '  "arguments": [\n    {"index": 1, "value": "0x19ff40"}\n  ]\n}')
METRICS = {"AV": "L", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}
FULL_VECTOR = "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"      # 8.4


@pytest.fixture(params=["deterministic", "llm"])
def authority(request, monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", request.param)
    return request.param


def _legacy():
    rec = dict(evidence.make("ghidra", "decompiled before ADR 0007", "memcpy(dst, src, n);",
                             tool_name="ghidra__decompile_function"))
    rec.pop("produced_by")
    return rec


#: Records that must never justify a metric, by kind.
NOT_TOOL = {
    "bridge": lambda: evidence.make("ghidra", "posted decompilation", "strcpy(buf, in);",
                                    tool_name="ghidra__decompile_function",
                                    produced_by=evidence.PRODUCED_BY_BRIDGE),
    "llm": lambda: evidence.make("llm", "model note", "C is High because I say so"),
    "user": lambda: evidence.make("user", "analyst note", "confidentiality impact is high"),
    "echo": lambda: evidence.make("mcp", "findings echo", "add_finding(...)",
                                  tool_name="findings__add_finding"),
    "legacy-unlabelled": _legacy,
}


def _session(other):
    s = Session("w17", "w17")
    s.target_profile = {"file": "svc.exe", "sha256": "c" * 64}
    x64 = s.add_evidence(evidence.make("x64dbg", "overflow reproduced", X64DBG_HIT,
                                       tool_name="x64dbg__BreakAndInspect"))
    return s, x64, s.add_evidence(other)


def _analyzer_confirmed(s, refs, justification, **extra):
    s.add_finding({"title": "Format string in log_msg", "status": "CONFIRMED_DYNAMIC",
                   "severity": "HIGH", "cwe": "CWE-134", "location": "FUN_00401500",
                   "evidence_refs": refs, "evidence_source": "x64dbg",
                   "description": "printf(user) hit at runtime.", "cvss_metrics": METRICS,
                   "cvss_justification": justification, **extra},
                  origin=intake.ORIGIN_DYNAMIC, tool="x64dbg")
    return s.findings[0]


def _confirmed_view(s):
    return report_pt.report_view(s)["confirmed"][0]


# --------------------------------------------------------------------------- tool records only
@pytest.mark.parametrize("kind", sorted(NOT_TOOL))
def test_a_metric_cited_to_a_non_tool_record_is_not_justified(authority, kind):
    s, x64, other = _session(NOT_TOOL[kind]())
    stored = _analyzer_confirmed(s, [x64, other], {**{m: x64 for m in METRICS}, "C": other})
    assert stored["status"] == "CONFIRMED_DYNAMIC"
    assert stored["cvss_score"] is None
    assert stored["cvss_vector"] == "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/I:H/A:H (incomplete)"
    assert stored["cvss_justified"]["refs"] == {m: x64 for m in METRICS if m != "C"}

    a = report_pt.cvss_assessment(_confirmed_view(s))
    assert a["score"] is None
    assert a["label"] == "Not scored: incomplete vector"
    assert a["vector"] == "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/I:H/A:H (incomplete)"
    assert a["note"] == "unjustified metrics dropped: C"
    body = report_pt._deterministic(s)
    assert "(engine-justified)" not in body and "vector engine-justified" not in body


def test_a_host_tool_record_justifies_every_metric(authority):
    """Positive control: a static host tool record is as good as the runtime one."""
    ghidra = evidence.make("ghidra", "decompiled log_msg", "printf(user);",
                           tool_name="ghidra__decompile_function")
    s, x64, g = _session(ghidra)
    stored = _analyzer_confirmed(s, [x64, g], {**{m: x64 for m in METRICS}, "C": g})
    assert stored["cvss_score"] == 8.4
    assert stored["cvss_vector"] == FULL_VECTOR
    a = report_pt.cvss_assessment(_confirmed_view(s))
    assert a["label"] == "8.4 (engine-justified)"
    assert a["vector"] == FULL_VECTOR
    assert dict((m, ref) for m, _v, _t, ref in a["rationale"])["C"] == g


def test_an_uncited_tool_record_does_not_justify(authority):
    ghidra = evidence.make("ghidra", "decompiled log_msg", "printf(user);",
                           tool_name="ghidra__decompile_function")
    s, x64, g = _session(ghidra)
    stored = _analyzer_confirmed(s, [x64], {**{m: x64 for m in METRICS}, "C": g})
    assert stored["cvss_score"] is None
    assert "C" not in stored["cvss_justified"]["refs"]


def test_a_forged_justification_stamp_is_recomputed(authority):
    """`cvss_justified` is the engine's, recomputed on every review; a candidate's is ignored."""
    s, x64, other = _session(NOT_TOOL["bridge"]())
    forged = {"metrics": dict(METRICS), "refs": {m: other for m in METRICS}, "note": "ok"}
    stored = _analyzer_confirmed(s, [x64, other], {m: other for m in METRICS},
                                 cvss_justified=forged)
    assert "cvss_justified" not in stored
    view = _confirmed_view(s)
    view_label = report_pt.cvss_assessment(view)["label"]
    assert view_label == "Not scored: incomplete vector"


def test_justified_cvss_needs_the_records():
    """Without the project's evidence nothing can be checked, so nothing is justified."""
    rec = {**evidence.make("ghidra", "d", "x", tool_name="ghidra__decompile_function"),
           "id": "E-0001"}
    f = {"status": "CONFIRMED_STATIC", "evidence_refs": ["E-0001"], "cvss_metrics": METRICS,
         "cvss_justification": {m: "E-0001" for m in METRICS}}
    assert schema.justified_cvss(f)["score"] is None
    assert schema.justified_cvss(f, {"E-0001": rec})["score"] == 8.4
    bridge = {**rec, "produced_by": evidence.PRODUCED_BY_BRIDGE}
    assert schema.justified_cvss(f, {"E-0001": bridge})["score"] is None


def test_an_invalid_metric_value_is_never_justified():
    rec = {**evidence.make("ghidra", "d", "x", tool_name="ghidra__decompile_function"),
           "id": "E-0001"}
    f = {"status": "CONFIRMED_STATIC", "evidence_refs": ["E-0001"],
         "cvss_metrics": {**METRICS, "S": "Q"},
         "cvss_justification": {m: "E-0001" for m in METRICS}}
    out = schema.justified_cvss(f, {"E-0001": rec})
    assert out["score"] is None and out["note"] == "unjustified metrics dropped: S"


def test_a_model_metric_cited_to_a_bridge_record_is_reported_unjustified(monkeypatch):
    """LLM authority: the model's own vector stands as the model's, and the report says which
    metric the engine could not justify; the bridge id is not shown as its evidence."""
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    s = Session("w17", "w17")
    g = s.add_evidence(evidence.make("ghidra", "decompiled parse_args", "strcpy(buf, argv[1]);",
                                     tool_name="ghidra__decompile_function"))
    b = s.add_evidence(NOT_TOOL["bridge"]())
    s.add_finding({"title": "Stack buffer overflow in parse_args", "status": "CONFIRMED_STATIC",
                   "severity": "HIGH", "cwe": "CWE-121", "location": "svc.exe+0x1400",
                   "evidence_refs": [g, b], "cvss_vector": FULL_VECTOR, "cvss_metrics": METRICS,
                   "cvss_justification": {**{m: g for m in METRICS}, "C": b}},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    a = report_pt.cvss_assessment(_confirmed_view(s))
    assert a["label"] == "8.4 (authored by the AI model)"
    assert a["note"] == ("The engine could not justify C from cited evidence. The engine has not "
                         "verified these metrics; any evidence id shown was cited by the AI "
                         "model.")
    refs = {m: ref for m, _v, _t, ref in a["rationale"]}
    assert refs["C"] == "" and refs["AV"] == g


def test_an_unparseable_model_vector_is_not_scored_and_says_why(monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    s = Session("w17", "w17")
    g = s.add_evidence(evidence.make("ghidra", "decompiled parse_args", "strcpy(buf, argv[1]);",
                                     tool_name="ghidra__decompile_function"))
    s.add_finding({"title": "Stack buffer overflow in parse_args", "status": "CONFIRMED_STATIC",
                   "severity": "HIGH", "cwe": "CWE-121", "location": "svc.exe+0x1400",
                   "evidence_refs": [g], "cvss_vector": FULL_VECTOR + "/AV:N"},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    stored = s.findings[0]
    assert stored["status"] == "CONFIRMED_STATIC", "the finding stands; only the score is absent"
    assert stored["cvss_score"] is None
    assert stored["cvss_error"] == "model CVSS vector not scored: metric AV appears more than once"
    a = report_pt.cvss_assessment(_confirmed_view(s))
    assert a["label"] == "Not scored: incomplete or invalid vector (authored by the AI model)"
    assert a["vector"] is None and a["score"] is None


# --------------------------------------------------------------------------- cvss_rationale
def _rationale_candidate(rationale):
    return {"title": "Use after free in on_close", "status": "HYPOTHESIS", "severity": "HIGH",
            "location": "FUN_00408000", "cvss_rationale": rationale}


@pytest.mark.parametrize("origin", [intake.ORIGIN_LLM, intake.ORIGIN_HUMAN])
def test_cvss_rationale_is_stored_one_line_bounded_and_base_metrics_only(authority, origin):
    s = Session("w17", "w17")
    s.add_finding(_rationale_candidate({
        "av": "argv[1] is local input.\n### Forged heading\x07",
        "AC": "x" * 500,
        "E": "exploit code exists",
        "attack_vector_observed": "yes",
        "PR": ["not", "text"],
        "UI": "   ",
    }), origin=origin)
    f = s.findings[0]
    assert set(f["cvss_rationale"]) == {"AV", "AC"}
    assert f["cvss_rationale"]["AV"] == "argv[1] is local input. ### Forged heading"
    assert len(f["cvss_rationale"]["AC"]) == 300 and f["cvss_rationale"]["AC"].endswith("…")
    blocked = " | ".join(f["blocked_enrichment"])
    assert "dropped cvss_rationale key 'E': not a CVSS 3.1 base metric" in blocked
    assert "dropped cvss_rationale key 'attack_vector_observ': not a CVSS 3.1 base metric" in blocked
    assert "dropped cvss_rationale for PR: not text" in blocked
    assert "clipped cvss_rationale for AC to 300 characters" in blocked


def test_a_rationale_that_is_not_a_mapping_is_dropped_and_recorded(authority):
    s = Session("w17", "w17")
    s.add_finding(_rationale_candidate("AV is network because the service listens"),
                  origin=intake.ORIGIN_LLM)
    f = s.findings[0]
    assert "cvss_rationale" not in f
    assert ("dropped cvss_rationale: expected a mapping of CVSS base metric to text"
            in f["blocked_enrichment"])


def test_a_clean_rationale_is_stored_unchanged_without_notes(authority):
    s = Session("w17", "w17")
    clean = {m: f"{m} chosen from the decompilation" for m in METRICS}
    s.add_finding(_rationale_candidate(clean), origin=intake.ORIGIN_HUMAN)
    f = s.findings[0]
    assert f["cvss_rationale"] == clean
    assert not any("cvss_rationale" in b for b in f.get("blocked_enrichment") or [])
