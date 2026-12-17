"""Batch 31, section A: what the owner's third assessment run showed (host and engine).

* A1: the working memory names the placeholder as the target, and a `path` the model guessed for a
  tool that reads the target file is replaced by the project target, with one fixed line;
* A2: a different role's write on a model finding is a dispute (the author's text stays), a
  competing hypothesis gets its own id with `related_to`, unknown F- ids are replaced, and a
  record with no evidence and no CWE is an observation; the lead and the analyst decide;
* A3: meta tools and operator/control events are rows of the investigation log, never content;
  a resumed delegation's calls count on the row of the delegation that paused;
* A4: the target's version resource in the working memory, the repeated-delegation line, and the
  functions already decompiled in a re-delegated role's brief.

Scripted models, a fake MCP host; nothing is sent anywhere.
"""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from reforge import agent, config, evidence, llm_context, team
from reforge.engine import intake
from reforge.llm import ToolCall, TurnResult
from reforge.mcp_host import ToolInfo
from reforge.session import Session
from reforge.tool_registry import ToolRegistry

TOOL = "attack_surface__input_vectors"


# =========================================================================== A1: target path
def _project(monkeypatch, tmp_path, sid="b31a11112222"):
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(config, "WORKSPACE_DIR", ws)
    monkeypatch.setattr(config, "ALLOW_OUTSIDE_WORKSPACE", False)
    monkeypatch.setattr(config, "EXTERNAL_ROOTS", [])
    monkeypatch.setattr(config, "SAFETY_MODE", "assisted")
    s = Session(sid, "b31")
    own = ws / s.id
    (own / "artifacts").mkdir(parents=True)
    (own / "target.exe").write_bytes(b"MZ this project's binary")
    (own / "artifacts" / "helper.dll").write_bytes(b"MZ an uploaded artifact")
    s.target_path = str(own / "target.exe")
    return s


class _PathHost:
    def __init__(self):
        self.calls = []
        self.tools = {TOOL: SimpleNamespace(risk_class="", schema={
            "type": "object", "properties": {"path": {"type": "string"}},
            "required": ["path"]})}

    async def call(self, qualified, args):
        self.calls.append((qualified, dict(args)))
        return {"is_error": False, "text": "# Input vectors: none"}


class _PathRegistry:
    def __init__(self, host):
        self.host = host

    def qualified_for(self, name):
        return name

    def spec(self, q):
        return {"name": q, "description": q, "input_schema": self.host.tools[q].schema}


def _path_call(s, host, args, cid="c1"):
    return asyncio.run(agent._dispatch(s, host, _PathRegistry(host), ToolCall(cid, TOOL, args),
                                       offered={TOOL}))


@pytest.mark.parametrize("guessed", [r"C:\work\x.exe", "/retrace/project/target.bin",
                                     "target.exe", ""])
def test_a_guessed_path_becomes_the_project_target_with_one_line(monkeypatch, tmp_path,
                                                                 guessed):
    """The owner's run: 32 calls failed on a path the model made up from the stored name."""
    s = _project(monkeypatch, tmp_path)
    host = _PathHost()
    out = _path_call(s, host, {"path": guessed})
    assert host.calls == [(TOOL, {"path": s.target_path})]
    line = agent.PATH_REPLACED_NOTE.format(given=json.dumps(guessed),
                                           placeholder=llm_context.TARGET_PLACEHOLDER)
    assert out["content"].endswith(line) and out["content"].count("[ReTrace: path ") == 1
    row = [e for e in s.investigation_log if e.get("tool") == TOOL]
    assert len(row) == 1 and row[0]["path_replaced"] is True


def test_the_given_path_is_quoted_cut_and_redacted(monkeypatch, tmp_path):
    s = _project(monkeypatch, tmp_path)
    out = _path_call(s, _PathHost(), {"path": "C:\\" + "a" * 300 + "\n.exe"})
    shown = out["content"].rsplit("[ReTrace: path ", 1)[1]
    assert shown.startswith(json.dumps("C:\\" + "a" * 117)) and "\n" not in shown


def test_an_existing_project_file_and_a_placeholder_are_left_alone(monkeypatch, tmp_path):
    s = _project(monkeypatch, tmp_path)
    host = _PathHost()
    artifact = str(tmp_path / "ws" / s.id / "artifacts" / "helper.dll")
    out = _path_call(s, host, {"path": artifact})
    assert host.calls == [(TOOL, {"path": artifact})] and "[ReTrace: path" not in out["content"]
    assert not any(e.get("path_replaced") for e in s.investigation_log)
    host.calls.clear()
    out = _path_call(s, host, {"path": llm_context.TARGET_PLACEHOLDER}, cid="c2")
    assert host.calls == [(TOOL, {"path": s.target_path})]
    assert "[ReTrace: path" not in out["content"]


def test_no_replacement_without_path_is_target():
    """A tool whose manifest does not declare `path_is_target` (or an unmanifested one) gets
    the path the model wrote: only the analysed file is ever put in."""
    s = SimpleNamespace(id="b31a11112222", target_path="/proj/target.exe")
    schema = {"properties": {"path": {}}, "required": ["path"]}
    for qualified in ("sbom__generate_sbom", "thirdparty__scan_file"):
        default = agent._default_path_for(s, qualified)
        assert agent._replace_target_path(s, {"path": "/x/y.exe"}, schema, default) == \
            ({"path": "/x/y.exe"}, None)
    # A tool with no `path` property: nothing to replace, even with a default.
    assert agent._replace_target_path(s, {"name": "x"}, {"properties": {"name": {}}},
                                      "/proj/target.exe") == ({"name": "x"}, None)


def test_the_working_memory_names_the_placeholder_as_the_target():
    s = SimpleNamespace(id="b31", target_profile={
        "file": "a1b2c3_upload.exe", "format": "PE", "arch": "x86",
        "version_info": {"FileVersion": "2.4.1.0", "PDB": r"C:\lab\build\tool.pdb"}},
        findings=[], evidence=[], leads=[], attack_surface={}, target_path="/w/a1b2c3_upload.exe",
        run_target="", _model_local=False, active_role=None)
    view = llm_context.View(messages=[], budget=None)
    text = llm_context.working_memory(s, view)
    target = next(line for line in text.splitlines() if line.startswith("Target:"))
    assert target == (f'Target: pass "{llm_context.TARGET_PLACEHOLDER}" as the path for any tool '
                      "that reads the target file (PE x86) (file name: a1b2c3_upload.exe)")
    # A4: the version resource is a data line in the same frame.
    assert r"Version info: FileVersion=2.4.1.0; PDB=C:\lab\build\tool.pdb" in text
    head, _sep, framed = text.partition("[UNTRUSTED DATA")
    assert "Target:" not in head and "Version info" not in head and framed


# =========================================================================== A2: finding identity
def _team_session(authority, monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", authority)
    s = Session(name="b31-a2")
    s.target_profile = {"sha256": "0" * 64}
    for i in range(3):
        s.add_evidence(evidence.make(source="ghidra", tool_name="ghidra__decompile_function",
                                     summary=f"decompiled {i}", raw=f"int f{i}(void) {{}}",
                                     location={"function": f"FUN_0040{i}000"}))
    return s


def _static(s, **kw):
    f = {"title": "Stack overflow in the record parser", "severity": "HIGH",
         "status": "HYPOTHESIS", "cwe": "CWE-121", "location": "FUN_00415f18 @ 0x415f40",
         "description": "The static role's account.", "recommendation": "Bound the copy.",
         "evidence_refs": ["E-0001"], **kw}
    return s.admit_finding(f, origin=intake.ORIGIN_LLM, tool="llm:static", model_role="static")


@pytest.mark.parametrize("authority", ["llm", "deterministic"])
def test_a_cross_role_write_is_a_dispute_and_leaves_the_text(authority, monkeypatch):
    """The owner's run: a validator rewrote a static finding's text and severity."""
    s = _team_session(authority, monkeypatch)
    _added, f = _static(s)
    assert f[intake.MODEL_OWNER] == "llm:static"
    before = {k: f.get(k) for k in ("title", "description", "recommendation", "severity",
                                    "confidence", "status", "cvss_vector", "id")}
    added, after = s.admit_finding(
        {"title": f["title"], "location": f["location"], "severity": "LOW",
         "confidence": 0.1, "description": "The validator's account.",
         "dispute_reason": "the copy is bounded by the caller", "evidence_refs": ["E-0002"]},
        origin=intake.ORIGIN_LLM, tool="llm:validator", finding_id=f["id"],
        model_role="validator")
    assert added is False and after is f and len(s.findings) == 1
    assert {k: after.get(k) for k in before} == before
    d = after["model_dispute"]
    assert d["by_role"] == "validator" and d["severity"] == "LOW"
    assert d["reason"] == "the copy is bounded by the caller" and d["evidence_refs"] == ["E-0002"]
    assert d["text"] == {"description": "The validator's account."}
    assert "model_enrichment" not in after
    assert after["origin_history"][-1]["action"] == "disputed"
    assert after[intake.MODEL_OWNER] == "llm:static" and after["origin"] == intake.ORIGIN_LLM


def test_a_cross_role_status_and_evidence_still_apply(monkeypatch):
    """A runtime or validator role confirms a static role's hypothesis: its status (judged by the
    gate as the author's would be) and its evidence apply; its severity and text are the
    dispute's."""
    s = _team_session("llm", monkeypatch)
    _added, f = _static(s)
    _added, after = s.admit_finding(
        {"title": f["title"], "location": f["location"], "status": "CONFIRMED_STATIC",
         "severity": "CRITICAL", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
         "evidence_refs": ["E-0002"], "description": "Confirmed by the validator."},
        origin=intake.ORIGIN_LLM, tool="llm:validator", finding_id=f["id"],
        model_role="validator")
    assert after is f and after["status"] == "CONFIRMED_STATIC"
    assert after["evidence_refs"] == ["E-0001", "E-0002"]
    assert after["severity"] == "HIGH" and after["description"] == "The static role's account."
    assert "llm_cvss_vector" not in after and after["produced_by_tool"] == "llm:static"
    d = after["model_dispute"]
    assert d["severity"] == "CRITICAL" and "status" not in d and d["by_role"] == "validator"
    assert d["text"] == {"description": "Confirmed by the validator."}


def test_a_same_role_update_still_updates(monkeypatch):
    s = _team_session("llm", monkeypatch)
    _added, f = _static(s)
    _added, after = _static(s, severity="MEDIUM", description="Refined by its author.",
                            finding_id=None)
    assert after is f and after["severity"] == "MEDIUM"
    assert after["description"] == "Refined by its author." and "model_dispute" not in after
    assert after["origin_history"][-1]["action"] == "updated"


@pytest.mark.parametrize("change", [{"cwe": "CWE-134"},
                                    {"location": "FUN_00420010 @ 0x420044"}])
def test_a_competing_hypothesis_gets_its_own_id(change, monkeypatch):
    s = _team_session("llm", monkeypatch)
    _added, f = _static(s)
    text = {"title": f["title"], "location": f["location"], "cwe": "CWE-121", **change}
    added, new = s.admit_finding({**text, "severity": "MEDIUM", "status": "HYPOTHESIS",
                                  "evidence_refs": ["E-0003"], "description": "Another reading."},
                                 origin=intake.ORIGIN_LLM, tool="llm:dynamic",
                                 finding_id=f["id"], model_role="dynamic")
    assert added is True and len(s.findings) == 2 and new["id"] != f["id"]
    assert new[intake.RELATED_TO] == f["id"] and new[intake.MODEL_OWNER] == "llm:dynamic"
    assert f["description"] == "The static role's account." and "model_dispute" not in f
    # The same family is the same hypothesis: a dispute, not a new id.
    _a, same = s.admit_finding({"title": f["title"], "location": f["location"],
                                "cwe": "CWE-787", "severity": "LOW"},
                               origin=intake.ORIGIN_LLM, tool="llm:dynamic",
                               finding_id=f["id"], model_role="dynamic")
    assert same is f and f["model_dispute"]["by_role"] == "dynamic" and len(s.findings) == 2


def test_a_record_from_before_the_batch_keeps_todays_behaviour(monkeypatch):
    s = _team_session("llm", monkeypatch)
    _added, f = _static(s)
    f.pop(intake.MODEL_OWNER)                 # stored before batch 31: owner "llm", no role
    _added, after = s.admit_finding({"title": f["title"], "location": f["location"],
                                     "severity": "MEDIUM", "cwe": "CWE-134"},
                                    origin=intake.ORIGIN_LLM, tool="llm:validator",
                                    finding_id=f["id"], model_role="validator")
    assert after is f and after["severity"] == "MEDIUM" and "model_dispute" not in after
    assert intake.MODEL_OWNER not in after and len(s.findings) == 1


def test_the_lead_decides_a_roles_dispute_by_its_write(monkeypatch):
    s = _team_session("llm", monkeypatch)
    _added, f = _static(s)
    s.admit_finding({"title": f["title"], "location": f["location"], "severity": "LOW",
                     "dispute_reason": "bounded"}, origin=intake.ORIGIN_LLM,
                    tool="llm:validator", finding_id=f["id"], model_role="validator")
    assert f["model_dispute"]["by_role"] == "validator"
    _added, after = s.admit_finding({"title": f["title"], "location": f["location"],
                                     "severity": "MEDIUM"}, origin=intake.ORIGIN_LLM,
                                    tool="llm:add_finding", finding_id=f["id"],
                                    model_role="lead")
    assert after["severity"] == "MEDIUM" and "model_dispute" not in after
    closed = after["origin_history"][-1]
    assert closed["action"] == "dispute_closed" and closed["origin"] == intake.ORIGIN_LLM
    assert closed["dispute"]["by_role"] == "validator"
    assert after[intake.MODEL_OWNER] == "llm:static"


@pytest.mark.parametrize("decision", ["apply_dispute", "dismiss_dispute"])
def test_the_analyst_decides_a_roles_dispute_as_before(decision, monkeypatch):
    s = _team_session("llm", monkeypatch)
    _added, f = _static(s)
    s.admit_finding({"title": f["title"], "location": f["location"], "severity": "LOW",
                     "dispute_reason": "bounded"}, origin=intake.ORIGIN_LLM,
                    tool="llm:validator", finding_id=f["id"], model_role="validator")
    s.review_finding(f, decision=decision, reason="checked the caller", reviewer="analyst")
    assert "model_dispute" not in f and f["analyst_review"]["decision"] == decision
    assert f["severity"] == ("LOW" if decision == "apply_dispute" else "HIGH")
    assert f[intake.MODEL_OWNER] == "llm:static"
    # Decided: a role's later write is a dispute again, the lead's too (an analyst decided).
    s.admit_finding({"title": f["title"], "location": f["location"], "severity": "CRITICAL"},
                    origin=intake.ORIGIN_LLM, tool="llm:add_finding", finding_id=f["id"],
                    model_role="lead")
    assert f["model_dispute"]["severity"] == "CRITICAL"
    assert f["severity"] == ("LOW" if decision == "apply_dispute" else "HIGH")


def test_a_lead_with_no_evidence_and_no_cwe_is_an_observation(monkeypatch):
    s = _team_session("llm", monkeypatch)
    _added, obs = s.admit_finding({"title": "Possible use of an unchecked length",
                                   "severity": "HIGH", "status": "HYPOTHESIS",
                                   "location": "FUN_00401000"},
                                  origin=intake.ORIGIN_LLM, tool="llm:recon", model_role="recon")
    assert obs[intake.KIND] == intake.OBSERVATION
    _added, obs = s.admit_finding({"title": obs["title"], "location": obs["location"],
                                   "cwe": "CWE-787", "evidence_refs": ["E-0001"]},
                                  origin=intake.ORIGIN_LLM, tool="llm:recon", model_role="recon")
    assert intake.KIND not in obs
    # An analyzer's finding is never one: the deterministic result does not change.
    _added, det = s.admit_finding({"title": "ASLR disabled", "severity": "LOW",
                                   "status": "INDICATOR", "location": "PE headers"},
                                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    assert intake.KIND not in det and intake.MODEL_OWNER not in det


def test_a_candidate_cannot_set_the_admission_owned_fields(monkeypatch):
    s = _team_session("llm", monkeypatch)
    _added, f = _static(s, model_owner="llm:lead", related_to="F-000000000000",
                        kind="finding")
    assert f[intake.MODEL_OWNER] == "llm:static"
    assert intake.RELATED_TO not in f and intake.KIND not in f


def test_unknown_finding_ids_in_the_text_are_replaced(monkeypatch):
    s = _team_session("llm", monkeypatch)
    _added, f = _static(s)
    s.active_role = {"name": "static"}
    out = asyncio.run(agent._handle_finding(s, {
        "title": "Format string in the logger", "severity": "MEDIUM", "status": "HYPOTHESIS",
        "cwe": "CWE-134", "location": "FUN_00402000", "evidence_refs": ["E-0002"],
        "description": f"Same input as {f['id']}; see F-0007 and F-deadbeef0000.",
        "missing_validation_steps": ["re-check F-12"]}))
    stored = s.findings[-1]
    assert stored["description"] == (f"Same input as {f['id']}; see {agent.UNKNOWN_FINDING_ID} "
                                     f"and {agent.UNKNOWN_FINDING_ID}.")
    assert stored["missing_validation_steps"] == [f"re-check {agent.UNKNOWN_FINDING_ID}"]
    assert out["text"].endswith(agent.UNKNOWN_FINDING_IDS_NOTE.format(n=3))
    # Words that only start like an id are not ids.
    assert agent.replace_unknown_finding_ids("IF-ELSE, F-Secure, F-Droid", set()) == \
        ("IF-ELSE, F-Secure, F-Droid", 0)


def test_the_disputing_role_is_told_who_decides(monkeypatch):
    s = _team_session("llm", monkeypatch)
    _added, f = _static(s)
    s.active_role = {"name": "validator"}
    out = asyncio.run(agent._handle_finding(s, {"title": f["title"], "location": f["location"],
                                                "severity": "LOW", "finding_id": f["id"]}))
    assert ("This finding belongs to the static role: your status and evidence ids were "
            "applied as the engine allows; your text, severity and CVSS were stored as a "
            "dispute") in out["text"]
    assert "the lead or the analyst decides on it" in out["text"]
    assert out["summary"] == f"{f['id']} disputed"
    assert "a dispute by the validator role is pending: the lead decides it" \
        in agent.findings_review(s)


# =========================================================================== A3: the log
def test_meta_rows_hold_summaries_never_content(monkeypatch):
    s = _team_session("llm", monkeypatch)
    s._step = 4
    host = SimpleNamespace(tools={}, catalog=lambda: [])
    registry = ToolRegistry(host)
    asyncio.run(agent._dispatch(s, host, registry, ToolCall("m1", "add_finding", {
        "title": "SECRET-TITLE", "severity": "MEDIUM", "status": "HYPOTHESIS",
        "cwe": "CWE-134", "location": "FUN_00402000", "evidence_refs": ["E-0002"],
        "description": "SECRET-TEXT"})))
    asyncio.run(agent._dispatch(s, host, registry,
                                ToolCall("m2", "read_evidence", {"id": "E-0002"})))
    rows = [e for e in s.investigation_log if e.get("kind") == "meta"]
    assert [(r["tool"], r.get("role"), r["step"]) for r in rows] == [
        ("add_finding", None, 4), ("read_evidence", None, 4)]
    assert rows[0]["summary"] == f"{s.findings[-1]['id']} created"
    assert rows[1]["summary"].startswith("E-0002 read, ")
    assert "SECRET" not in json.dumps(s.investigation_log)
    # Not tool calls: the counts skip them.
    from reforge import assessment, runtime_plan
    assert all(runtime_plan.is_record(r) for r in rows)
    assert [a["tool"] for a in assessment.activity(s)] == []


def test_control_rows_keep_the_operator_text_out(monkeypatch):
    s = Session(name="b31-ctl")
    s.log_control("operator_message", "12 characters; an instruction", length=12,
                  resumes=False)
    s.log_control("pause", "relaunch with the file", role="dynamic", pause_kind="operator_action")
    with pytest.raises(ValueError):
        s.log_control("chat", "x")
    with pytest.raises(ValueError):
        s.log_control("operator_message", "x", length=True)       # a bool is not a length
    with pytest.raises(KeyError):
        s.log_control("stop", "x", text="the operator's words")    # no free-form field
    assert [(e["kind"], e["event"], e.get("role")) for e in s.investigation_log] == [
        ("control", "operator_message", None), ("control", "pause", "dynamic")]
    assert (s.investigation_log[0]["length"], s.investigation_log[0]["resumes"]) == (12, False)
    assert s.investigation_log[1]["pause_kind"] == "operator_action"


class _Quiet:
    available = True

    def __init__(self, text="Nothing new."):
        self.text = text

    async def run(self, system, messages, tools, delta):
        return TurnResult(text=self.text)


def _turn(s, llm, text, monkeypatch, **kw):
    monkeypatch.setattr(agent, "get_llm", lambda route=None: llm)
    host = SimpleNamespace(tools={}, catalog=lambda: [])
    asyncio.run(agent.run_turn(s, host=host, registry=ToolRegistry(host), user_text=text,
                               agent_mode="single", **kw))


def test_an_operator_message_is_logged_by_length_and_verdict(monkeypatch):
    s = Session(name="b31-msg")
    _turn(s, _Quiet(), "please look at the SECRET-WORD parser", monkeypatch)
    rows = [e for e in s.investigation_log if e.get("kind") == "control"]
    assert [(r["event"], r["detail"], r["length"], r["resumes"]) for r in rows] == [
        ("operator_message", "37 characters; an instruction", 37, False)]
    s.pending_reload = {"role": None, "pause_kind": "operator_action", "reason": "relaunch"}
    _turn(s, _Quiet(), "done", monkeypatch)
    rows = [e for e in s.investigation_log if e.get("kind") == "control"][1:]
    assert [(r["event"], r["detail"]) for r in rows] == [
        ("operator_message", "4 characters; resumes the pause"),
        ("resume", "a typed confirmation")]
    assert (rows[0]["length"], rows[0]["resumes"], rows[1]["pause_kind"]) == (
        4, True, "operator_action")
    assert "SECRET-WORD" not in json.dumps(s.investigation_log)


# =========================================================================== team: A2, A3, A4
class _TeamHost:
    def __init__(self):
        obj = {"type": "object", "properties": {"name": {"type": "string"}}}
        self.infos = [ToolInfo("ghidra", "decompile_function", "Decompile a function.", obj)]

    def catalog(self):
        return self.infos

    @property
    def tools(self):
        return {i.qualified: i for i in self.infos}

    async def call(self, qualified, args):
        return {"is_error": False, "text": f"int {args.get('name')}(void) {{ return 0; }}"}


class _Repeat:
    """The lead sends the static role 4 times; the role decompiles one function, finds nothing
    and names a finding id it made up."""
    available = True

    def __init__(self):
        self.briefs: list[str] = []
        self.lead_results: list[str] = []

    async def run(self, system, messages, tools, delta):
        if "## Your role: static" in system:
            if not any(m.get("role") == "tool" for m in messages):
                self.briefs.append(str(messages[-1].get("content")))
                return TurnResult(tool_calls=[ToolCall("r0", "ghidra__decompile_function",
                                                       {"name": "FUN_00415f18"})])
            return TurnResult(text="Nothing new in E-0001; see F-0042.")
        results = [r for m in messages if m.get("role") == "tool" for r in m["results"]]
        self.lead_results = [str(r.get("content")) for r in results]
        if len(results) < 4:
            # Only the step cap changes: not a change of approach.
            return TurnResult(tool_calls=[ToolCall(f"l{len(results)}", "delegate", {
                "role": "static",
                "task": f"Look at the parser again (max {10 * (len(results) + 1)} steps)"})])
        return TurnResult(text="Done.")


def test_a_role_sent_three_times_without_progress_gets_the_line(monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    monkeypatch.setattr(config, "LOOP_STALL_LIMIT", 10)       # the lead's own stall guard
    s = Session(name="b31-team")
    model = _Repeat()
    monkeypatch.setattr(agent, "get_llm", lambda route=None: model)
    host = _TeamHost()
    asyncio.run(agent.run_turn(s, host=host, registry=ToolRegistry(host), user_text="Assess",
                               agent_mode="team"))
    line = team.REPEAT_DELEGATION_LINE.format(role="static", n=3)
    assert [line in r for r in model.lead_results] == [False, False, False, True]
    assert "[ReTrace: the static role ran" not in "".join(model.lead_results[:3])
    # The first result cites the record its delegation stored; the repeats cite nothing new.
    assert [r["progress"] for r in s.role_reports] == [True, False, False, False]
    # A4: from the second delegation on, the brief lists what was already decompiled.
    assert team.ALREADY_READ_HEAD not in model.briefs[0]
    assert all(team.ALREADY_READ_HEAD in b and "already read: FUN_00415f18 -> E-0001" in b
               for b in model.briefs[1:])
    # A2: the made-up id in the role's result is replaced, and the lead is told once.
    assert all(agent.UNKNOWN_FINDING_ID in r["summary"] for r in s.role_reports)
    assert all(r.count(agent.UNKNOWN_FINDING_IDS_NOTE.format(n=1)) == 1
               for r in model.lead_results)
    # A3: every delegation is a meta row with the lead's step.
    rows = [e for e in s.investigation_log if e.get("kind") == "meta"
            and e["tool"] == "delegate"]
    assert [(r.get("role"), r["step"], r["summary"]) for r in rows] == [
        (None, i + 1, f"the static role: finished, {rep['tool_calls']} tool call(s), 0 new "
                      "finding(s)") for i, rep in enumerate(s.role_reports)]
    assert [rep["tool_calls"] for rep in s.role_reports][:3] == [1, 1, 1]


def test_already_read_keeps_the_latest_twelve_functions():
    recs = [{"id": f"E-{i:04d}", "tool_name": "ghidra__decompile_function",
             "location": {"function": f"FUN_{i:08x}"}, "raw_excerpt": "int f(void){}"}
            for i in range(1, 16)]
    recs.append({"id": "E-0099", "tool_name": "ghidra__list_strings", "location": {}})
    recs.append({"id": "E-0100", "tool_name": "ghidra__decompile_function_by_address",
                 "location": {"address": "0x401000"}, "raw_excerpt": "int g(void){}"})
    read = team.already_read(SimpleNamespace(evidence=recs))
    assert len(read) == 12 and read[-1] == ("0x401000", "E-0100")
    assert read[0] == ("FUN_00000005", "E-0005")


def test_calls_after_a_resume_count_on_the_paused_delegations_row():
    s = SimpleNamespace(role_reports=[
        {"role": "dynamic", "paused": True, "resume": False, "tool_calls": 3},
        {"role": "dynamic", "paused": True, "resume": True, "tool_calls": 2}])
    team._count_after_resume(s, "dynamic", {"tool_calls": 5, "findings_added": 1,
                                            "paused": False})
    assert s.role_reports[0]["after_resume"] == {"tool_calls": 5, "findings_added": 1,
                                                 "paused": False}
    assert s.role_reports[0]["resumes"] == 1
    assert "after_resume" not in s.role_reports[1]


# =========================================================================== A4: version info
def test_version_info_reads_the_resource_and_the_pdb_capped():
    from reforge import static_analysis

    table = SimpleNamespace(entries={b"FileVersion": b"1.2.3.4",
                                     b"CompanyName": "A" * 300,
                                     b"ProductName": b"Tool\x00\x07 Suite",
                                     b"Comments": b"not kept"})
    pe = SimpleNamespace(
        parse_data_directories=lambda directories: None,
        FileInfo=[[SimpleNamespace(Key=b"VarFileInfo"),
                   SimpleNamespace(Key=b"StringFileInfo", StringTable=[table])]],
        DIRECTORY_ENTRY_DEBUG=[SimpleNamespace(entry=None), SimpleNamespace(
            entry=SimpleNamespace(PdbFileName=b"C:\\lab\\out\\tool.pdb\x00"))])
    assert static_analysis.version_info(pe) == {
        "FileVersion": "1.2.3.4", "CompanyName": "A" * 120, "ProductName": "Tool Suite",
        "PDB": "C:\\lab\\out\\tool.pdb"}


def test_a_pause_and_its_escalation_are_control_rows():
    s = Session(name="b31-pause")
    s.mode = "dynamic"
    host = SimpleNamespace(tools={}, catalog=lambda: [])
    for k in range(agent.PAUSE_CAP):
        s.awaiting_reload = False
        asyncio.run(agent._dispatch(s, host, ToolRegistry(host), ToolCall(
            f"p{k}", "wait_for_reload", {"kind": "operator_action",
                                         "reason": f"Relaunch with input {k}"})))
    rows = [e for e in s.investigation_log if e.get("kind") == "control"]
    assert [r["event"] for r in rows] == ["pause"] * (agent.PAUSE_CAP - 1) + ["escalation"]
    assert (rows[0]["detail"], rows[0]["pause_kind"]) == ("Relaunch with input 0",
                                                          "operator_action")
    assert rows[-1]["pause_kind"] == "operator_action"
    meta = [e["summary"] for e in s.investigation_log if e.get("kind") == "meta"]
    assert meta == ["operator_action: paused"] * (agent.PAUSE_CAP - 1) \
        + ["operator_action: not paused"]


def test_the_wrap_up_row_names_the_summary_source_and_the_note_length():
    s = Session(name="b31-wrap")
    asyncio.run(agent._wrap_up_end(s, "", "ReTrace's digest", 17))
    assert [(e["event"], e["detail"], e["source"]) for e in s.investigation_log] == [
        ("wrap_up", "summary source: retrace; operator note: 17 characters", "retrace")]


def test_a_stop_that_cancels_a_turn_is_a_control_row(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge.server import app, store
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    with TestClient(app) as api:
        api.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        pid = api.post("/api/projects", json={"name": "stop"}).json()["id"]
        s = store.get(pid)
        cancelled = []
        s.task = SimpleNamespace(done=lambda: False, cancel=lambda: cancelled.append(1))
        assert api.post("/api/stop", json={"session_id": pid}).json() == {"stopped": True}
        s.task = None
    assert cancelled == [1]
    assert [(e["event"], e["detail"]) for e in s.investigation_log
            if e.get("kind") == "control"] == [("stop", "the operator stopped the turn")]


def test_meta_and_control_rows_change_no_count_outcome_or_grounding(monkeypatch):
    """Rows with a `kind` are not tool calls for any reader: counts, the workflow, readiness,
    the ledger's runtime block and refusals, the grounded review's call arguments."""
    from reforge import assessment, findings, readiness, workflow
    from reforge.engine import grounding, ledger

    s = _team_session("llm", monkeypatch)
    s.log_tool("x64dbg__DebugRun", {"addr": "0x401000 parse_record"}, "ran", False, True)
    s.log_tool("ghidra__decompile_function", {"name": "parse_record"}, "int f(){}",
               False, None)

    def readings():
        return (len(assessment.activity(s, limit=100)), workflow.guidance(s)["index"],
                [w["kind"] for w in findings.validate(s)], readiness._truncated(s),
                ledger.runtime_block(s), grounding.call_arg_texts(s.investigation_log))
    before = readings()
    for i in range(30):
        s._step = i
        s.log_meta("search_tools", "2 new tool(s) loaded")
        s.investigation_log.append({"ts": 0.0, "kind": "meta", "tool": "x64dbg__DebugRun",
                                    "step": i, "summary": "truncated", "truncated": True,
                                    "refused": "target_state"})
        s.log_control("pause", "relaunch the parse_record_header path", role="dynamic",
                      pause_kind="operator_action")
        s.log_control("operator_message", "5 characters; an instruction", length=5,
                      resumes=False)
    assert readings() == before
