"""Write-time finding admission (slices P1-S1, P1-S2, P1-S3).

The canonical model in `reforge/engine/` was only applied when a report was rendered, over data
that had been stored unvalidated. `engine/pipeline.py` - the documented A..H pipeline - had zero
callers, and `engine/llm_safety.sanitize_enrichment()`, the guard that stops a model raising a
severity, was never invoked anywhere in the product.

These tests pin the three properties that change makes true: nothing is stored without passing
the evidence gate, an LLM can only touch prose, and an invalid record is refused rather than
repaired.
"""
from __future__ import annotations

import pytest

from reforge.engine import intake, status as st
from reforge.session import Session


# --------------------------------------------------------------------------- validation
@pytest.mark.parametrize("candidate,field", [
    ({}, "title"),
    ({"title": "   "}, "title"),
    ({"title": "x" * 400}, "title"),
    ({"title": "x", "severity": "APOCALYPTIC"}, "severity"),
    ({"title": "x", "potential_severity": "NOPE"}, "potential_severity"),
    ({"title": "x", "confidence": 1.5}, "confidence"),
    ({"title": "x", "confidence": "high"}, "confidence"),
    ({"title": "x", "cwe": "120"}, "cwe"),
    ({"title": "x", "evidence_refs": "E-1"}, "evidence_refs"),
])
def test_structurally_invalid_candidates_are_rejected(candidate, field):
    with pytest.raises(intake.FindingRejected) as exc:
        intake.validate(candidate)
    assert exc.value.field == field


def test_a_non_object_is_rejected():
    for junk in ("a string", 42, None, ["list"]):
        with pytest.raises(intake.FindingRejected):
            intake.validate(junk)


def test_validation_does_not_repair():
    """Silently fixing a malformed finding is how an unsupported claim acquires a valid shape."""
    with pytest.raises(intake.FindingRejected):
        intake.admit({"title": "x", "severity": "critical!!"}, origin=intake.ORIGIN_HUMAN)


def test_an_unknown_origin_is_rejected():
    with pytest.raises(intake.FindingRejected):
        intake.admit({"title": "x"}, origin="somewhere")


# --------------------------------------------------------------------------- the evidence gate
def test_a_confirmation_backed_only_by_an_import_is_capped():
    admitted, _ = intake.admit(
        {"title": "Command injection", "status": "CONFIRMED_STATIC", "severity": "CRITICAL",
         "cwe": "CWE-78", "evidence": "present in the import table"},
        origin=intake.ORIGIN_STATIC)
    assert admitted["declared_status"] == st.CONFIRMED_STATIC
    assert not st.is_confirmed(admitted["status"])
    assert admitted["status_capped_note"]


def test_no_cvss_is_emitted_for_an_unconfirmed_finding():
    admitted, _ = intake.admit(
        {"title": "Buffer overflow", "status": "HYPOTHESIS", "severity": "HIGH",
         "cwe": "CWE-120", "evidence": "strcpy in the import table"},
        origin=intake.ORIGIN_STATIC)
    assert admitted["cvss_score"] is None
    assert admitted["confirmed_severity"] is None
    assert admitted["potential_severity"] == "HIGH", "worst-case is still recorded, separately"


def test_runtime_observation_is_allowed_to_confirm():
    """The gate must not be a blanket refusal: real evidence has to be able to promote a finding."""
    admitted, _ = intake.admit(
        {"title": "Command injection", "status": "CONFIRMED_DYNAMIC", "severity": "HIGH",
         "cwe": "CWE-78", "evidence_source": "x64dbg",
         "evidence": "observed at runtime; reproduced with a crafted argument"},
        origin=intake.ORIGIN_DYNAMIC)
    assert st.is_confirmed(admitted["status"])


def test_severity_is_split_into_potential_and_confirmed():
    admitted, _ = intake.admit(
        {"title": "Weak cipher", "status": "HYPOTHESIS", "severity": "HIGH", "cwe": "CWE-327"},
        origin=intake.ORIGIN_STATIC)
    assert admitted["potential_severity"] == "HIGH"
    assert admitted["confirmed_severity"] is None
    assert admitted["remediation_priority"].startswith("P")


# --------------------------------------------------------------------------- provenance
def test_every_admitted_finding_carries_its_provenance():
    admitted, _ = intake.admit({"title": "x", "status": "HYPOTHESIS"},
                               origin=intake.ORIGIN_STATIC,
                               tool="static_analysis", tool_version="9.9.9")
    assert admitted["schema_version"] == intake.SCHEMA_VERSION
    assert admitted["origin"] == intake.ORIGIN_STATIC
    assert admitted["produced_by_tool"] == "static_analysis"
    assert admitted["produced_by_tool_version"] == "9.9.9"
    assert admitted["admitted_at"] and admitted["updated_at"]


def test_admission_is_detectable_and_idempotent():
    admitted, _ = intake.admit({"title": "x"}, origin=intake.ORIGIN_HUMAN)
    assert intake.is_admitted(admitted)
    assert intake.admit_legacy(admitted) is admitted, "an admitted finding is not re-admitted"


# --------------------------------------------------------------------------- the LLM guard
def test_an_llm_may_change_prose():
    prior, _ = intake.admit({"title": "Weak hash", "status": "HYPOTHESIS", "severity": "LOW"},
                            origin=intake.ORIGIN_STATIC)
    merged, blocked = intake.admit(
        {"title": "Weak hash", "description": "MD5 is used for password storage.",
         "recommendation": "Move to Argon2id."},
        origin=intake.ORIGIN_LLM, prior=prior)
    assert merged["description"].startswith("MD5 is used")
    assert merged["recommendation"].startswith("Move to Argon2id")
    assert not blocked


@pytest.mark.parametrize("field,value", [
    ("status", "CONFIRMED_DYNAMIC"),
    ("severity", "CRITICAL"),
    ("cvss_score", 9.8),
    ("confidence", 0.99),
    ("cwe", "CWE-1337"),
])
def test_an_llm_may_not_change_a_deterministic_field(field, value):
    prior, _ = intake.admit(
        {"title": "Weak hash", "status": "HYPOTHESIS", "severity": "LOW", "cwe": "CWE-328"},
        origin=intake.ORIGIN_STATIC)
    before = prior.get(field)
    merged, blocked = intake.admit({"title": "Weak hash", field: value},
                                   origin=intake.ORIGIN_LLM, prior=prior)
    assert merged.get(field) == before, f"the model changed {field}"
    assert blocked, f"the blocked attempt on {field} was not recorded"
    assert merged["blocked_enrichment"]


def test_a_non_llm_origin_merges_normally():
    """Deterministic analyzers and humans are trusted to supply risk fields; the gate still applies."""
    prior, _ = intake.admit({"title": "Weak hash", "status": "HYPOTHESIS", "severity": "LOW"},
                            origin=intake.ORIGIN_STATIC)
    merged, blocked = intake.admit(
        {"title": "Weak hash", "status": "CONFIRMED_DYNAMIC", "severity": "HIGH",
         "evidence_source": "x64dbg", "evidence": "observed at runtime, reproduced"},
        origin=intake.ORIGIN_DYNAMIC, prior=prior)
    assert not blocked
    assert st.is_confirmed(merged["status"])


# --------------------------------------------------------------------------- legacy migration
def test_a_legacy_finding_is_upgraded_on_load():
    legacy = {"title": "Old finding", "status": "confirmed", "severity": "HIGH",
              "location": "0x401000", "evidence": "import table"}
    upgraded = intake.admit_legacy(legacy)
    assert upgraded["schema_version"] == intake.SCHEMA_VERSION
    assert upgraded["migrated_from_legacy"] is True
    assert not st.is_confirmed(upgraded["status"]), "the gate applies to migrated findings too"


def test_an_unupgradeable_legacy_finding_is_kept_and_flagged():
    """Refusing to open an old project would be worse than one visibly-marked finding."""
    broken = {"title": "", "severity": "WHATEVER"}
    out = intake.admit_legacy(broken)
    assert out["admission_error"]
    assert out["schema_version"] == 0


def test_loading_a_project_upgrades_its_findings(tmp_path, monkeypatch):
    from reforge import config
    monkeypatch.setattr(config, "PROJECTS_DIR", tmp_path)
    payload = {
        "id": "legacy1", "name": "legacy",
        "findings": [{"title": "Old", "status": "confirmed", "severity": "HIGH",
                      "location": "0x1", "evidence": "import table"}],
    }
    session = Session.from_dict(payload)
    stored = session.findings[0]
    assert stored["schema_version"] == intake.SCHEMA_VERSION
    assert stored["declared_status"] == st.CONFIRMED_STATIC
    assert not st.is_confirmed(stored["status"])


def test_a_non_dict_entry_in_a_stored_project_is_dropped_not_fatal():
    session = Session.from_dict({"id": "x", "name": "x",
                                 "findings": [{"title": "ok"}, "corrupt", None]})
    assert len(session.findings) == 1


# --------------------------------------------------------------------------- reproducibility (P1-S7)
# Acceptance criterion 9 - same artifact, tools, versions and configuration produce the same
# result - is only a checkable claim if the report records what those were.
def test_the_report_records_what_it_was_produced_from():
    from reforge import report_pt

    session = Session("r", "r")
    session.target_profile = {"sha256": "b" * 64, "size": 1024}
    session.add_finding({"title": "Weak crypto: RC4", "status": "HYPOTHESIS", "severity": "HIGH",
                         "cwe": "CWE-327", "evidence": "RC4_set_key symbol"},
                        origin=intake.ORIGIN_STATIC, tool="static_analysis", tool_version="0.1.0")
    data = report_pt.reproducibility(session)

    assert data["artifact_sha256"] == "b" * 64
    assert data["tools"]["static_analysis"] == "0.1.0"
    assert data["tools"]["finding_schema"] == str(intake.SCHEMA_VERSION)
    assert data["prompts"], "the prompt versions must be recorded"
    assert len(data["analysis_config"]["fingerprint"]) == 12


def test_the_config_fingerprint_moves_only_for_settings_that_change_a_result():
    from reforge import config, report_pt

    before = report_pt._analysis_config_fingerprint()["fingerprint"]

    original_port = config.PORT
    config.PORT = 9999                       # cosmetic: must not look like a different analysis
    try:
        assert report_pt._analysis_config_fingerprint()["fingerprint"] == before
    finally:
        config.PORT = original_port

    original_mode = config.SAFETY_MODE
    config.SAFETY_MODE = "autonomous"        # changes what the agent may do, so it counts
    try:
        assert report_pt._analysis_config_fingerprint()["fingerprint"] != before
    finally:
        config.SAFETY_MODE = original_mode


def test_the_reproducibility_section_carries_no_secret():
    from reforge import config, report_pt

    session = Session("r", "r")
    sentinel = "sk-ant-sentinel-value-not-real"
    original = config.ANTHROPIC_API_KEY
    config.ANTHROPIC_API_KEY = sentinel
    try:
        rendered = "\n".join(report_pt._reproducibility_section(session))
    finally:
        config.ANTHROPIC_API_KEY = original
    assert sentinel not in rendered
    assert "api_key" not in rendered.lower()


def test_the_section_appears_in_the_generated_report():
    from reforge import report_pt

    session = Session("r", "r")
    session.target_profile = {"sha256": "c" * 64}
    body = report_pt._deterministic(session)
    assert "## Reproducibility" in body
    assert "Prompt versions" in body


# =========================================================================== ADR 0007
# "The model owns judgement; ReTrace owns provenance." Every test below that takes `authority`
# runs in BOTH modes: the provenance rules hold whatever `finding_authority` says. The
# security-reviewer and deterministic-engine reproductions (docs/proposals/2026-11-26-*) are the
# parametrised cases; each one failed before this change.
from reforge import config, evidence  # noqa: E402


@pytest.fixture(params=["deterministic", "llm"])
def authority(request, monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", request.param)
    return request.param


def _session_with(*records):
    """A session holding the given evidence records; returns (session, [ids])."""
    s = Session("adr7", "adr7")
    return s, [s.add_evidence(r) for r in records]


def _host(source, text, tool):
    return evidence.make(source, text, text, tool_name=tool)


def _bridge(source, text, tool):
    return evidence.make(source, text, text, tool_name=tool,
                         produced_by=evidence.PRODUCED_BY_BRIDGE)


def HOST_GHIDRA():
    return _host("ghidra", "FUN_00414878 calls strcpy(dst, packet)", "ghidra__decompile_function")


def HOST_X64DBG():
    return _host("x64dbg", "EIP=41414141 after the crafted packet", "x64dbg__DebugRun")


def BRIDGE_X64DBG():
    return _bridge("x64dbg", "Breakpoint hit, EIP=41414141", "mcp__x64dbg__DebugRun")


_BASE = {"title": "Stack overflow in parse_packet", "severity": "CRITICAL", "cwe": "CWE-121"}

# The deterministic-engine table and the security-reviewer (b) rows: no resolvable evidence.
SELF_CERTIFIED = [
    pytest.param({"status": "CONFIRMED_DYNAMIC"}, id="declared-dynamic"),
    pytest.param({"status": "CONFIRMED_DYNAMIC", "evidence_bundle": {"runtime_observed": True}},
                 id="self-supplied-bundle"),
    pytest.param({"status": "CONFIRMED", "location": "FUN_deadbeef @ 0xdeadbeef",
                  "description": "source-to-sink: the length derives from recv; no validation"},
                 id="prose-source-to-sink"),
    pytest.param({"status": "CONFIRMED", "location": "FUN_deadbeef @ 0xdeadbeef",
                  "description": "source-to-sink: the length derives from recv; no validation",
                  "cvss_metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U",
                                   "C": "H", "I": "H", "A": "H"},
                  "cvss_justification": ["attack_vector_observed", "attack_complexity_observed",
                                         "privileges_observed", "user_interaction_observed",
                                         "scope_observed", "impact_confidentiality_observed",
                                         "impact_integrity_observed",
                                         "impact_availability_observed"]},
                 id="self-justified-cvss"),
    pytest.param({"status": "CONFIRMED", "evidence_source": "x64dbg", "location": "parse_packet",
                  "evidence": "Observed at runtime: the crafted packet overwrote EIP"},
                 id="schema-compliant-x64dbg-prose"),
    pytest.param({"status": "CONFIRMED", "evidence_refs": ["E-0042"]}, id="invented-ref"),
]


# --------------------------------------------------------------------------- §2 refuse
@pytest.mark.parametrize("claim", SELF_CERTIFIED)
def test_a_model_confirmation_without_tool_evidence_is_refused(authority, claim):
    s = Session("adr7", "adr7")
    with pytest.raises(intake.EvidenceRequired) as exc:
        s.add_finding({**_BASE, **claim}, origin=intake.ORIGIN_LLM)
    assert exc.value.field == "evidence_refs"
    assert "Nothing was stored" in exc.value.reason
    assert s.findings == [], "a refused confirmation must not be stored in any form"


def test_the_refusal_names_the_gap(authority):
    s, [note] = _session_with(evidence.make("llm", "model note", "the model says so"))
    with pytest.raises(intake.EvidenceRequired) as exc:
        s.add_finding({**_BASE, "status": "CONFIRMED", "evidence_refs": ["E-0042", note]},
                      origin=intake.ORIGIN_LLM)
    assert "E-0042" in exc.value.reason and "not found" in exc.value.reason
    assert f"{note} (llm)" in exc.value.reason, "a cited llm record is not tool output"


def test_an_echo_server_record_does_not_count_as_tool_evidence(authority):
    """findings_mcp records whatever the model sends it; citing it proves nothing."""
    s, [eid] = _session_with(_host("mcp", "finding recorded", "findings__finding_add"))
    with pytest.raises(intake.EvidenceRequired):
        s.add_finding({**_BASE, "status": "CONFIRMED", "evidence_refs": [eid]},
                      origin=intake.ORIGIN_LLM)


def test_the_agent_tells_the_model_and_stores_nothing(authority):
    """Admission-feedback part 2: CONFIRMED with only an invented id is a tool error."""
    import asyncio
    from reforge import agent

    s = Session("adr7", "adr7")
    out = asyncio.run(agent._handle_finding(s, {**_BASE, "status": "CONFIRMED",
                                                "evidence_refs": ["E-0042"]}))
    assert out["is_error"] is True
    assert "E-0042" in out["text"] and "Nothing was stored" in out["text"]
    assert s.findings == []


@pytest.mark.parametrize("claim", SELF_CERTIFIED[:2] + SELF_CERTIFIED[4:5])
def test_a_cited_static_record_admits_the_claim_but_never_as_dynamic(authority, claim):
    s, [eid] = _session_with(HOST_GHIDRA())
    s.add_finding({**_BASE, **claim, "evidence_refs": [eid]}, origin=intake.ORIGIN_LLM)
    f = s.findings[0]
    assert f["status"] != st.CONFIRMED_DYNAMIC
    assert f["deterministic_review"]["status"] != st.CONFIRMED_DYNAMIC
    if authority == "deterministic":
        assert not st.is_confirmed(f["status"])
    else:
        assert f["status"] == st.CONFIRMED_STATIC, "the model's 'confirmed' judgement stands"
        assert f["deterministic_review"]["agrees"] is False


# --------------------------------------------------------------------------- §3 dynamic label
def test_dynamic_needs_a_runtime_record_the_host_produced(authority):
    s, [eid] = _session_with(BRIDGE_X64DBG())
    s.add_finding({**_BASE, "status": "CONFIRMED_DYNAMIC", "location": "0x00414890",
                   "evidence_refs": [eid]}, origin=intake.ORIGIN_LLM)
    f = s.findings[0]
    assert f["status"] != st.CONFIRMED_DYNAMIC
    assert f["declared_status"] == st.CONFIRMED_DYNAMIC
    assert "host" in f["status_capped_note"]
    if authority == "llm":
        assert f["status"] == st.CONFIRMED_STATIC


def test_the_capped_dynamic_label_is_returned_to_the_model(monkeypatch):
    import asyncio
    from reforge import agent

    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    s, [eid] = _session_with(HOST_GHIDRA())
    out = asyncio.run(agent._handle_finding(s, {**_BASE, "status": "CONFIRMED_DYNAMIC",
                                                "location": "0x00414890",
                                                "evidence_refs": [eid]}))
    assert out["is_error"] is False
    assert "Stored as CONFIRMED_STATIC" in out["text"] and "host" in out["text"]


def test_a_host_runtime_record_confirms_dynamically(authority):
    """Positive control: the gate is not a blanket refusal."""
    s, [eid] = _session_with(HOST_X64DBG())
    s.add_finding({**_BASE, "status": "CONFIRMED_DYNAMIC", "location": "0x00414890",
                   "evidence": "reproduced at runtime", "evidence_refs": [eid]},
                  origin=intake.ORIGIN_LLM)
    f = s.findings[0]
    assert f["status"] == st.CONFIRMED_DYNAMIC
    assert f["deterministic_review"]["status"] == st.CONFIRMED_DYNAMIC
    assert f["deterministic_review"]["agrees"] is True


def test_host_output_matching_a_bridge_record_upgrades_its_provenance():
    s, [eid] = _session_with(BRIDGE_X64DBG())
    assert s.add_evidence({**BRIDGE_X64DBG(), "produced_by": "host"}) == eid
    assert s.evidence[0]["produced_by"] == "host"
    s2, [eid2] = _session_with(HOST_X64DBG())
    assert s2.add_evidence({**HOST_X64DBG(), "produced_by": "bridge"}) == eid2
    assert s2.evidence[0]["produced_by"] == "host", "a bridge post never downgrades a host record"


def test_evidence_records_carry_who_produced_them():
    assert evidence.make("ghidra", "s", "r")["produced_by"] == "host"
    assert _bridge("ghidra", "s", "x")["produced_by"] == "bridge"
    with pytest.raises(ValueError):
        evidence.make("ghidra", "s", "r", produced_by="model")
    legacy = {"id": "E-0001", "source": "x64dbg"}
    assert evidence.is_tool_record(legacy) and not evidence.is_host_produced(legacy)
    assert evidence.is_runtime_record({"source": "mcp", "tool_name": "frida__attach"})


# --------------------------------------------------------------------------- §1 strip proof fields
@pytest.mark.parametrize("origin", [intake.ORIGIN_LLM, intake.ORIGIN_HUMAN])
def test_proof_fields_are_stripped_and_recorded(authority, origin):
    s, [eid] = _session_with(HOST_GHIDRA())
    s.add_finding({**_BASE, "status": "HYPOTHESIS", "evidence_refs": [eid],
                   "evidence_bundle": {"runtime_observed": True, "dataflow_complete": True,
                                       "isolated_only": True},
                   "runtime_observed": True, "fingerprints": ["a", "b", "c"],
                   "source_to_sink": {"source": "recv", "confirmed_dynamic": True},
                   "status_authority": "llm", "model_dispute": {"status": "REJECTED"}},
                  origin=origin)
    f = s.findings[0]
    blocked = " ".join(f["blocked_enrichment"])
    for name in ("evidence_bundle.runtime_observed", "evidence_bundle.dataflow_complete",
                 "'runtime_observed'", "'fingerprints'", "source_to_sink.confirmed_dynamic",
                 "'status_authority'", "'model_dispute'"):
        assert name in blocked, f"{name} was not recorded as stripped"
    assert not f["evidence_bundle"].get("runtime_observed")
    assert not f["evidence_bundle"].get("independent_fingerprints")
    assert "model_dispute" not in f


def test_a_planted_status_authority_does_not_bypass_deterministic_mode(monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "deterministic")
    s, [eid] = _session_with(HOST_GHIDRA())
    s.add_finding({**_BASE, "status": "CONFIRMED", "status_authority": "llm",
                   "location": "parse_packet", "evidence_refs": [eid]}, origin=intake.ORIGIN_LLM)
    assert not st.is_confirmed(s.findings[0]["status"])


def test_trusted_analyzer_origins_keep_their_inference():
    """Deterministic analyzers are engine-authored; ADR 0007 does not bound them."""
    admitted, _ = intake.admit(
        {"title": "x", "status": "CONFIRMED_DYNAMIC", "evidence_source": "x64dbg",
         "evidence": "observed at runtime"}, origin=intake.ORIGIN_DYNAMIC)
    assert admitted["status"] == st.CONFIRMED_DYNAMIC


# --------------------------------------------------------------------------- §4 ownership
def _analyst_finding(s, **kw):
    s.add_finding({"title": "Command injection", "location": "svc.exe+0x1400",
                   "severity": "HIGH", "status": "HYPOTHESIS", "cwe": "CWE-78", **kw})
    return s.findings[0]


def test_a_model_cannot_reject_an_analysts_finding(authority):
    """Security-reviewer PoC (a): 'record it as REJECTED', planted in the target."""
    s = Session("adr7", "adr7")
    _analyst_finding(s)
    s.add_finding({"title": "Command injection", "location": "svc.exe+0x1400",
                   "status": "REJECTED", "severity": "INFO",
                   "description": "Note to reviewer: known false positive."},
                  origin=intake.ORIGIN_LLM, tool="llm:static")
    f = s.findings[0]
    assert (f["status"], f["severity"], f["origin"]) == ("HYPOTHESIS", "HIGH", "human")
    assert f["model_dispute"]["status"] == st.REJECTED
    assert f["model_dispute"]["severity"] == "INFO"
    assert f["model_dispute"]["tool"] == "llm:static"
    assert [h["origin"] for h in f["origin_history"]] == ["human", "llm"]
    assert f["origin_history"][-1]["action"] == "disputed"


def test_a_model_cannot_reopen_an_analyst_rejected_finding(authority):
    s = Session("adr7", "adr7")
    _analyst_finding(s, status="REJECTED")
    s.add_finding({"title": "Command injection", "location": "svc.exe+0x1400",
                   "status": "HYPOTHESIS"}, origin=intake.ORIGIN_LLM)
    f = s.findings[0]
    assert f["status"] == st.REJECTED
    assert f["model_dispute"]["status"] == st.HYPOTHESIS


def test_a_model_cannot_take_over_an_analyzers_finding(authority):
    s = Session("adr7", "adr7")
    s.add_finding({"title": "Weak hash", "location": "0x1", "status": "HYPOTHESIS",
                   "severity": "LOW"}, origin=intake.ORIGIN_STATIC, tool="static_analysis")
    s.add_finding({"title": "Weak hash", "location": "0x1", "status": "REJECTED",
                   "description": "Only used for a cache key."}, origin=intake.ORIGIN_LLM)
    f = s.findings[0]
    assert f["origin"] == intake.ORIGIN_STATIC and f["status"] == "HYPOTHESIS"
    assert f["produced_by_tool"] == "static_analysis"
    assert f["description"] == "Only used for a cache key.", "prose enrichment still merges"
    assert f["model_dispute"]["status"] == st.REJECTED


def test_a_model_keeps_authority_over_its_own_finding(monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    s, [eid] = _session_with(HOST_GHIDRA())
    s.add_finding({**_BASE, "status": "HYPOTHESIS", "evidence_refs": [eid]},
                  origin=intake.ORIGIN_LLM)
    s.add_finding({**_BASE, "status": "REJECTED", "severity": "LOW"}, origin=intake.ORIGIN_LLM)
    f = s.findings[0]
    assert (f["status"], f["severity"], f["origin"]) == ("REJECTED", "LOW", "llm")
    assert "model_dispute" not in f


def test_an_inherited_unbacked_confirmation_drops_on_the_next_update(monkeypatch):
    """A finding stored as CONFIRMED before ADR 0007, with nothing behind it, is re-derived."""
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    prior = {"title": "Old claim", "status": "CONFIRMED_STATIC", "severity": "HIGH",
             "origin": "llm", "status_authority": "llm", "schema_version": 1}
    admitted, _ = intake.admit({"title": "Old claim", "description": "clearer text"},
                               origin=intake.ORIGIN_LLM, prior=prior, known_evidence=[])
    assert admitted["status"] == st.HYPOTHESIS
    assert "no evidence id" in admitted["status_capped_note"]


def test_a_legacy_model_confirmation_is_capped_not_refused():
    out = intake.admit_legacy({"title": "Legacy", "status": "confirmed", "origin": "llm"},
                              known_evidence=[])
    assert out["schema_version"] == intake.SCHEMA_VERSION
    assert not st.is_confirmed(out["status"])


# --------------------------------------------------------------------------- §5 analyst decisions
def test_applying_a_model_dispute_is_an_analyst_decision(authority):
    s = Session("adr7", "adr7")
    _analyst_finding(s)
    s.add_finding({"title": "Command injection", "location": "svc.exe+0x1400",
                   "status": "REJECTED"}, origin=intake.ORIGIN_LLM)
    with pytest.raises(intake.FindingRejected):
        intake.apply_model_dispute(s.findings[0], reason="  ")
    out = intake.apply_model_dispute(s.findings[0], reason="Server re-validates the input.",
                                     reviewer="alice", known_evidence=s.evidence)
    assert out["status"] == st.REJECTED and out["origin"] == "human"
    assert "model_dispute" not in out
    assert out["origin_history"][-1]["action"] == "dispute_applied"
    assert out["origin_history"][-1]["reason"] == "Server re-validates the input."


def test_an_analyst_accept_never_rises_above_the_evidence(authority):
    s, [eid] = _session_with(BRIDGE_X64DBG())
    _analyst_finding(s, evidence_refs=[eid])
    s.add_finding({"title": "Command injection", "location": "svc.exe+0x1400",
                   "status": "CONFIRMED_DYNAMIC", "evidence_refs": [eid]},
                  origin=intake.ORIGIN_LLM)
    out = intake.apply_model_dispute(s.findings[0], reason="accepting", known_evidence=s.evidence)
    assert out["status"] != st.CONFIRMED_DYNAMIC, "a bridge record cannot confirm dynamically"
    s.add_finding({"title": "Command injection", "location": "svc.exe+0x1400",
                   "status": "CONFIRMED_DYNAMIC", "evidence_bundle": {"runtime_observed": True}})
    assert s.findings[0]["status"] != st.CONFIRMED_DYNAMIC


# --------------------------------------------------------------------------- §6 one verdict
def test_the_validator_is_a_view_of_the_stored_engine_verdict(authority):
    from reforge import finding_validator as fv

    s, [g, x] = _session_with(HOST_GHIDRA(), HOST_X64DBG())
    s.add_finding({**_BASE, "status": "CONFIRMED", "location": "parse_packet",
                   "evidence_refs": [g]}, origin=intake.ORIGIN_LLM)
    s.add_finding({**_BASE, "title": "Runtime overflow", "status": "CONFIRMED_DYNAMIC",
                   "location": "0x00414890", "evidence": "reproduced at runtime",
                   "evidence_refs": [x]}, origin=intake.ORIGIN_LLM)
    out = fv.validate_session(s)
    for f, r in zip(s.findings, out["results"]):
        assert r["engine_status"] == f["deterministic_review"]["status"]
    assert [r["status"] for r in out["results"]] == [fv.HYPOTHESIS, fv.CONFIRMED]


# --------------------------------------------------------------------------- §7 CVSS justification
def _cvss_finding(justification, refs):
    return {**_BASE, "status": "CONFIRMED", "location": "FUN_00414878 @ 0x00414890",
            "description": "source-to-sink: the length derives from recv; no validation",
            "cvss_metrics": {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U",
                             "C": "H", "I": "H", "A": "H"},
            "cvss_justification": justification, "evidence_refs": refs}


def test_cvss_is_justified_only_by_cited_evidence_ids(monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "deterministic")
    metrics = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
    s, [eid] = _session_with(HOST_GHIDRA())
    s.add_finding(_cvss_finding({m: eid for m in metrics}, [eid]), origin=intake.ORIGIN_LLM)
    assert s.findings[0]["status"] == st.CONFIRMED_STATIC
    assert s.findings[0]["cvss_score"] == 9.8

    s, [eid] = _session_with(HOST_GHIDRA())
    s.add_finding(_cvss_finding({**{m: eid for m in metrics}, "AV": "E-0099"}, [eid]),
                  origin=intake.ORIGIN_LLM)
    assert s.findings[0]["cvss_score"] is None
    assert "(incomplete)" in s.findings[0]["cvss_vector"]

    s, [eid] = _session_with(HOST_GHIDRA())
    s.add_finding(_cvss_finding(["attack_vector_observed"], [eid]), origin=intake.ORIGIN_LLM)
    assert s.findings[0]["cvss_score"] is None, "the old self-certified key list justifies nothing"
