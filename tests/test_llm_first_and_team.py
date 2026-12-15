"""LLM-first findings, deterministic fallback, and team mode.

The product default is `finding_authority = "llm"`: the model creates the findings and decides
their status, severity and CVSS; the deterministic engine reviews and advises. The deterministic
path survives as the fallback (no model, model failed, or chosen in settings).
"""
from __future__ import annotations

import asyncio

import pytest

from reforge import agent, config, team
from reforge.engine import intake
from reforge.llm import ToolCall, TurnResult
from reforge.session import Session


@pytest.fixture()
def llm_first(monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")


def _finding(**kw):
    f = {"title": "Client-side password check", "severity": "HIGH", "status": "CONFIRMED",
         "cwe": "CWE-603", "location": "target.exe+0x2A0DFA3 (TFORM_LOGIN)",
         "plain": "The program decides locally whether the password is right.",
         "description": "The typed password never reaches the server; ddecrypt result compared locally."}
    f.update(kw)
    return f


# --------------------------------------------------------------------------- authority
def test_the_models_status_stands_and_the_engine_only_advises(llm_first):
    s = Session(name="t")
    eid = s.add_evidence({"source": "x64dbg", "summary": "OCI trace", "hash": "h1"})
    s.add_finding(_finding(evidence_refs=[eid]), origin=intake.ORIGIN_LLM, tool="llm:static")
    f = s.findings[0]
    assert str(f["status"]).upper().startswith("CONFIRMED")
    assert f["status_authority"] == "llm"
    assert "deterministic_review" in f          # the engine's verdict is kept, as advice


def test_the_model_can_score_a_potential_finding(llm_first):
    """The model's vector on an unconfirmed (potential) finding is stored on the finding, for the
    hand-off export; the client report withholds it until the finding is confirmed (W1-4)."""
    s = Session(name="t")
    s.add_finding(_finding(status="HYPOTHESIS", cvss_vector="AV:N/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H"),
                  origin=intake.ORIGIN_LLM)
    f = s.findings[0]
    # Stored canonically, as parsed and scored by engine/cvss.py; the model's own text is kept as
    # it sent it in llm_cvss_vector.
    assert f["cvss_vector"] == "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H"
    assert f["llm_cvss_vector"] == "AV:N/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H"
    assert f["cvss_score"] == pytest.approx(7.1, abs=0.05)


def _ghidra_evidence(s):
    """A static tool record the host produced: enough for CONFIRMED to be admitted (ADR 0007 §2)."""
    from reforge import evidence
    return s.add_evidence(evidence.make("ghidra", "decompiled TFORM_LOGIN", "if (ok) {...}",
                                        tool_name="ghidra__decompile_function"))


def test_an_invented_evidence_id_is_set_aside_not_trusted(llm_first):
    # HYPOTHESIS: since ADR 0007 a CONFIRMED claim resting only on an invented id is refused
    # outright (tests/test_finding_admission.py); a hypothesis is stored with the id set aside.
    s = Session(name="t")
    s.add_finding(_finding(status="HYPOTHESIS", evidence_refs=["E-9999"]),
                  origin=intake.ORIGIN_LLM)
    f = s.findings[0]
    assert "E-9999" not in (f.get("evidence_refs") or [])
    assert f["unresolved_evidence_refs"] == ["E-9999"]


def test_deterministic_mode_still_caps_the_model(monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "deterministic")
    s = Session(name="t")
    s.add_finding(_finding(evidence_refs=[_ghidra_evidence(s)]), origin=intake.ORIGIN_LLM)
    assert not str(s.findings[0]["status"]).upper().startswith("CONFIRMED")


def test_the_model_can_reject_its_own_finding(llm_first):
    s = Session(name="t")
    s.add_finding(_finding(evidence_refs=[_ghidra_evidence(s)]), origin=intake.ORIGIN_LLM)
    assert str(s.findings[0]["status"]).upper().startswith("CONFIRMED")
    s.add_finding(_finding(status="REJECTED", description="Server re-checks the password."),
                  origin=intake.ORIGIN_LLM)
    assert len(s.findings) == 1
    assert str(s.findings[0]["status"]).lower() in ("rejected", "false_positive")


# --------------------------------------------------------------------------- leads + fallback
def _fake_static(monkeypatch):
    monkeypatch.setattr(agent.static_analysis, "analyze_bounded", lambda path: {
        "findings": [{"title": "Missing ASLR", "severity": "LOW", "status": "CONFIRMED",
                      "cwe": "CWE-693", "location": "PE header", "plain": "p",
                      "description": "DllCharacteristics = 0", "evidence": "DllCharacteristics=0x0000"}],
        "target": {"file": "t.exe", "sha256": "ab" * 32}, "hardening": {}, "summary": "1 finding"})


def test_llm_first_turns_analyzer_output_into_leads(llm_first, monkeypatch, tmp_path):
    _fake_static(monkeypatch)
    monkeypatch.setattr(agent, "llm_first_active", lambda: True)
    s = Session(name="t")
    s.target_path = str(tmp_path / "t.exe")
    asyncio.run(agent._ensure_static(s))
    assert s.findings == []
    assert [l["title"] for l in s.leads] == ["Missing ASLR"]
    assert s.leads[0]["evidence_refs"]            # traceable even before the model looks at it


def test_fallback_promotes_leads_to_findings(llm_first, monkeypatch, tmp_path):
    _fake_static(monkeypatch)
    monkeypatch.setattr(agent, "llm_first_active", lambda: True)
    s = Session(name="t")
    s.target_path = str(tmp_path / "t.exe")
    asyncio.run(agent._ensure_static(s))
    n = agent.promote_leads(s, "test")
    assert n == 1 and s.leads == []
    assert s.findings[0]["origin"] == intake.ORIGIN_STATIC


# --------------------------------------------------------------------------- team mode
class _Registry:
    def always_on(self):
        return []

    def all_qualified(self):
        return ["ghidra__decompile_function", "x64dbg__DebugRun"]

    def search(self, *a, **k):
        return []

    def search_by_phase(self, *a, **k):
        return []

    def qualified_for(self, name):
        return name

    def spec(self, q):
        raise KeyError(q)

    def describe(self, qs):
        return ""


class _ScriptedLLM:
    """Lead delegates once to `static`; the role records a finding and reports back."""
    available = True

    def __init__(self):
        self.calls = []

    async def run(self, system, messages, tools, delta):
        names = [t["name"] for t in tools]
        self.calls.append(("role" if "## Your role:" in system else "lead", names))
        if "## Your role: static" in system:
            if not any(m.get("role") == "tool" for m in messages):
                return TurnResult(tool_calls=[ToolCall("r1", "add_finding", _finding(status="HYPOTHESIS"))])
            return TurnResult(text="Result: recorded 'Client-side password check' as HYPOTHESIS; "
                                   "needs a differential OCI trace.")
        if not any(m.get("role") == "tool" for m in messages):
            return TurnResult(tool_calls=[ToolCall("l1", "delegate", {
                "role": "static", "task": "Analyse TFORM_LOGIN: where is the password checked?"})])
        return TurnResult(text="Summary: one hypothesis recorded by the static role; next is a "
                               "dynamic trace of the login.")


def test_team_mode_lead_delegates_and_role_works_in_a_fresh_scoped_context(llm_first, monkeypatch):
    fake = _ScriptedLLM()
    monkeypatch.setattr(agent, "get_llm", lambda route=None: fake)
    s = Session(name="team")
    asyncio.run(agent.run_turn(s, host=None, registry=_Registry(), user_text="Assess the login",
                               agent_mode="team"))
    lead_tools = [names for who, names in fake.calls if who == "lead"][0]
    role_tools = [names for who, names in fake.calls if who == "role"][0]
    assert "delegate" in lead_tools and "search_tools" not in lead_tools
    assert "delegate" not in role_tools and "add_finding" in role_tools
    assert [f["title"] for f in s.findings] == ["Client-side password check"]
    assert s.findings[0]["produced_by_tool"] == "llm:static"
    assert s.role_reports and s.role_reports[0]["role"] == "static"
    # the role's tool chatter did not land in the lead's history
    assert not any(m.get("role") == "tool" and any("Finding" in str(r.get("content")) for r in m["results"])
                   for m in s.messages)


def test_a_role_cannot_call_another_servers_tools():
    s = Session(name="t")
    s.active_role = {"name": "static", "servers": ["ghidra", "reach"]}
    assert team.tool_allowed(s, "ghidra__decompile_function")
    assert not team.tool_allowed(s, "x64dbg__DebugRun")


def test_builtin_roles_load():
    roles = team.load_roles()
    assert {"recon", "deployment", "reconstruct", "static", "dynamic", "artifacts",
            "validator"} <= set(roles)
    assert "x64dbg" in roles["dynamic"]["servers"]
