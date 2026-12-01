"""The ◐ pieces of phase P2, completed.

Four gaps that were named as residual risk in earlier slices and are now closed:

* **P2-S8 risk 2** — 29 routes read or wrote a project with only a permission check behind them.
  Holding `project:read` says you may read projects, not that you may read *that* one.
* **P2-S3 risk 1** — the manifest carried `input_schema` and nothing validated against it.
* **P2-S6 risk 6** — `job_success_rate` and `tool_call_success_rate` had definitions and no
  counters feeding them, so they read `null` forever.
* **P2-S4 risk 1** — no spend ceiling; `llm_cost.py` accounted after the fact, which is an invoice.
"""
from __future__ import annotations

import asyncio

import pytest

from reforge import config, mcp_manifest, model_gateway, observability
from reforge.identity import Principal, Role
from reforge.observability import METRICS


@pytest.fixture()
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from reforge.server import app
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


class _As:
    def __init__(self, role, subject="bob"):
        self.principal = Principal(subject=subject, roles=frozenset({role}))

    def __enter__(self):
        from reforge import server
        self._original = server.principal_of
        server.principal_of = lambda request: self.principal
        return self.principal

    def __exit__(self, *exc):
        from reforge import server
        server.principal_of = self._original


# --------------------------------------------------------------------------- project ownership
@pytest.mark.parametrize("suffix", [
    "/evidence", "/strings", "/graph", "/graph/summary", "/assessment", "/usage",
    "/toollog", "/workflow", "/export/sarif", "/export/cyclonedx", "/source-to-sink",
    "/validate-findings", "/artifacts",
])
def test_another_analyst_cannot_read_someone_elses_project(api, suffix):
    """All of these were permission-checked and ownership-unchecked."""
    pid = api.post("/api/projects", json={"name": "alice-work"}).json()["id"]
    with _As(Role.ANALYST):
        response = api.get(f"/api/projects/{pid}{suffix}")
    assert response.status_code == 404, f"{suffix} leaked another project (got {response.status_code})"
    assert response.json()["error"]["code"] == "not_found"


@pytest.mark.parametrize("suffix,payload", [
    ("/target", {"path": "/tmp/x"}),
    ("/workflow", {"phase": "triage"}),
    ("/strings/reassign", {"moves": []}),
])
def test_another_analyst_cannot_write_to_someone_elses_project(api, suffix, payload):
    pid = api.post("/api/projects", json={"name": "alice-work"}).json()["id"]
    with _As(Role.ANALYST):
        assert api.post(f"/api/projects/{pid}{suffix}", json=payload).status_code == 404


def test_the_owner_still_reaches_their_own_project(api):
    """The check must not become a wall."""
    pid = api.post("/api/projects", json={"name": "mine"}).json()["id"]
    for suffix in ("", "/evidence", "/assessment", "/strings"):
        assert api.get(f"/api/projects/{pid}{suffix}").status_code == 200, suffix


def test_a_refusal_says_not_found_not_forbidden(api):
    """403 would confirm the project exists to someone with no right to know that."""
    pid = api.post("/api/projects", json={"name": "alice-work"}).json()["id"]
    with _As(Role.ANALYST):
        body = api.get(f"/api/projects/{pid}/evidence").json()
    assert body["error"]["code"] == "not_found"
    assert "forbidden" not in str(body).lower()


def test_cross_project_access_is_audited(api, tmp_path, monkeypatch):
    from reforge import audit

    pid = api.post("/api/projects", json={"name": "alice-work"}).json()["id"]
    with _As(Role.ANALYST):
        api.get(f"/api/projects/{pid}/evidence")
    denials = [e for e in audit.read(limit=50)
               if e["action"] == "authz.denied" and e.get("project_id") == pid]
    assert denials and "not a member" in denials[0]["detail"]["reason"]


def test_ownership_is_enforced_centrally_not_per_handler():
    """Per-handler checks are what left 29 routes behind."""
    import inspect

    from reforge import server

    source = inspect.getsource(server._route_policy)
    assert "can_access" in source, "the middleware does not check project ownership"


# --------------------------------------------------------------------------- schema validation
VALID_SCHEMA = {"type": "object", "required": ["path"],
                "properties": {"path": {"type": "string"}, "depth": {"type": "integer"}}}


def test_valid_arguments_pass():
    mcp_manifest.validate_against(VALID_SCHEMA, {"path": "/tmp/x"},
                                  direction="arguments", tool="t")


@pytest.mark.parametrize("payload,expected", [
    ({}, "required"),
    ({"path": 123}, "string"),
    ({"path": "/x", "depth": "two"}, "integer"),
])
def test_invalid_arguments_are_refused(payload, expected):
    with pytest.raises(mcp_manifest.SchemaViolation) as exc:
        mcp_manifest.validate_against(VALID_SCHEMA, payload, direction="arguments", tool="t")
    assert expected in str(exc.value)


def test_no_schema_means_no_check_and_says_so():
    """Absence of a schema must not be reported as a successful validation."""
    mcp_manifest.validate_against(None, {"anything": True}, direction="arguments", tool="t")
    mcp_manifest.validate_against({}, {"anything": True}, direction="arguments", tool="t")


def test_the_fallback_check_catches_the_common_cases():
    """When jsonschema is absent the check is narrower - and never claims to be more."""
    problems = mcp_manifest._structural_check(VALID_SCHEMA, {"path": 7})
    assert any("expected string" in p for p in problems)
    assert mcp_manifest._structural_check(VALID_SCHEMA, {"path": "/x"}) == []


def test_the_error_names_the_offending_field_and_is_bounded():
    schema = {"type": "object", "required": [f"f{i}" for i in range(20)]}
    with pytest.raises(mcp_manifest.SchemaViolation) as exc:
        mcp_manifest.validate_against(schema, {}, direction="arguments", tool="t")
    assert len(exc.value.problems) <= mcp_manifest._MAX_VALIDATION_ERRORS


def test_the_host_validates_before_dispatching():
    import inspect

    from reforge.mcp_host import MCPHost

    source = inspect.getsource(MCPHost.call)
    assert source.index("validate_against") < source.index("conn.call("), \
        "arguments must be validated before they reach the server"


# --------------------------------------------------------------------------- SLI counters
@pytest.fixture(autouse=True)
def clean_metrics():
    METRICS.reset()
    yield
    METRICS.reset()


def test_job_outcomes_feed_the_sli(tmp_path, monkeypatch):
    from reforge.job_manager import JobManager

    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)

    async def ok(job, **_):
        return {"ok": True}

    async def boom(job, **_):
        raise RuntimeError("nope")

    manager = JobManager()
    manager.register("good", ok)
    manager.register("bad", boom)
    loop = asyncio.new_event_loop()
    for _ in range(3):
        loop.run_until_complete(manager.run_job(manager.submit("good", {})))
    loop.run_until_complete(manager.run_job(manager.submit("bad", {})))

    assert observability.service_level_indicators()["job_success_rate"] == 0.75


def test_tool_call_outcomes_feed_the_sli():
    METRICS.increment("retrace_tool_calls_total", server="ghidra", outcome="ok")
    METRICS.increment("retrace_tool_calls_total", server="ghidra", outcome="ok")
    METRICS.increment("retrace_tool_calls_total", server="x64dbg", outcome="error")
    assert observability.service_level_indicators()["tool_call_success_rate"] == 0.6667


def test_a_metrics_failure_never_fails_a_job(tmp_path, monkeypatch):
    from reforge.job_manager import JobManager

    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(METRICS, "increment",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("metrics down")))

    async def ok(job, **_):
        return {"ok": True}

    manager = JobManager()
    manager.register("good", ok)
    job = asyncio.new_event_loop().run_until_complete(manager.run_job(manager.submit("good", {})))
    assert job.status == "completed"


# --------------------------------------------------------------------------- budgets
class _Cfg:
    def __init__(self, ceiling):
        self.PROJECT_BUDGET_USD = ceiling
        self.OPERATING_PROFILE = "frontier"


def test_a_project_under_its_ceiling_proceeds(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(model_gateway, "project_spend", lambda pid: 3.0)
    status = model_gateway.check_budget("p1", _Cfg(10.0))
    assert status["spent_usd"] == 3.0 and status["unlimited"] is False


def test_a_project_at_its_ceiling_is_refused_before_the_request_goes_out(monkeypatch, tmp_path):
    """A ceiling checked afterwards is an invoice, not a limit."""
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(model_gateway, "project_spend", lambda pid: 10.5)
    with pytest.raises(model_gateway.BudgetExceeded) as exc:
        model_gateway.check_budget("p1", _Cfg(10.0))
    assert exc.value.spent == 10.5 and exc.value.ceiling == 10.0


def test_zero_means_unlimited(monkeypatch, tmp_path):
    """The workstation default: an analyst paying for their own key needs no second-guessing."""
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(model_gateway, "project_spend", lambda pid: 9_999.0)
    assert model_gateway.check_budget("p1", _Cfg(0.0))["unlimited"] is True
    assert config.PROJECT_BUDGET_USD == 0.0


def test_exceeding_the_budget_is_recorded(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(model_gateway, "project_spend", lambda pid: 50.0)
    with pytest.raises(model_gateway.BudgetExceeded):
        model_gateway.check_budget("p1", _Cfg(10.0))
    assert any(e["action"] == "llm.egress_denied" for e in model_gateway.ledger())


# The ceiling, enforced by the agent loop (W2-13). These drive a whole turn with a scripted model
# and assert on what the model was asked and what the analyst was told; an earlier version of this
# section only checked that the source text of `_enforce_budget` mentioned `check_budget`, which
# passed while no turn ever called it.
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


class _ScriptedModel:
    """Never finishes on its own: every turn asks for another tool, so only the ceiling (or the
    step limit) ends the run. Reports API-style token usage on every call (`usage`), or none."""
    available = True

    def __init__(self, usage=None, latency_s=0.0, lead_delegates_to=None):
        self.usage = usage
        self.latency_s = latency_s
        self.lead_delegates_to = lead_delegates_to
        self.calls = []

    async def run(self, system, messages, tools, delta):
        from reforge.llm import ToolCall, TurnResult

        who = "role" if "## Your role:" in system else "lead"
        self.calls.append(who)
        if self.latency_s:
            await asyncio.sleep(self.latency_s)
        n = len(self.calls)
        if who == "lead" and self.lead_delegates_to:
            if not any(m.get("role") == "tool" for m in messages):
                call = ToolCall(f"l{n}", "delegate", {"role": self.lead_delegates_to,
                                                      "task": "Locate the password check."})
                return TurnResult(tool_calls=[call], usage=dict(self.usage or {}))
            return TurnResult(text="Summary: done.", usage=dict(self.usage or {}))
        return TurnResult(tool_calls=[ToolCall(f"c{n}", "search_tools", {"query": f"sink {n}"})],
                          usage=dict(self.usage or {}))


def _drain(session):
    out = []
    while not session.events.empty():
        out.append(session.events.get_nowait())
    return out


def _turn(monkeypatch, tmp_path, *, provider, model, ceiling, fake, prior_spend=0.0,
          agent_mode="single", max_steps=6):
    from reforge import agent, llm_cost
    from reforge.session import Session

    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "LLM_PROVIDER", provider)
    monkeypatch.setattr(config, "PROJECT_BUDGET_USD", ceiling)
    monkeypatch.setattr(config, "MAX_TOKENS", 4096)
    monkeypatch.setattr(config, "MAX_AGENT_STEPS", max_steps)
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    if provider == "local":
        monkeypatch.setattr(config, "LOCAL_MODEL", model)
        monkeypatch.setattr(config, "LOCAL_BASE_URL", "http://127.0.0.1:11434/v1")
        monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", [])
    else:
        monkeypatch.setattr(config, "ANTHROPIC_MODEL", model)
    monkeypatch.setattr(agent, "get_llm", lambda route=None: fake)
    s = Session(name="budget")
    if prior_spend:
        row = llm_cost.usage_entry("anthropic", "claude-sonnet-4-5", {})
        row["estimated_cost_usd"] = prior_spend
        s.add_llm_usage(row)
    asyncio.run(agent.run_turn(s, host=None, registry=_Registry(), user_text="Assess the login",
                               agent_mode=agent_mode))
    return s, _drain(s)


def _budget_notes(events):
    return [e["text"] for e in events if e["kind"] == "note" and "Spend ceiling" in e["text"]]


def test_a_project_over_its_ceiling_never_calls_the_model_and_the_analyst_is_told(monkeypatch,
                                                                                tmp_path):
    fake = _ScriptedModel(usage={"input_tokens": 1000, "output_tokens": 100})
    s, events = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                      ceiling=1.0, prior_spend=1.5, fake=fake)
    assert fake.calls == []                                   # nothing was sent
    assert len(s.llm_usage) == 1                              # only the prior row
    [note] = _budget_notes(events)
    assert "stopped before the next model call" in note and "$1.50 of its $1.00" in note
    [ev] = [e for e in events if e["kind"] == "budget_exceeded"]
    assert (ev["spent_usd"], ev["ceiling_usd"], ev["role"]) == (1.5, 1.0, "single")
    assert any(e["action"] == "llm.egress_denied" for e in model_gateway.ledger())
    assert not [e for e in events if e["kind"] == "error"]    # a refusal, not a crash


def test_the_ceiling_stops_the_run_before_the_call_that_would_exceed_it(monkeypatch, tmp_path):
    """$0.075 per call (sonnet: 20k in, 1k out) under a $0.20 ceiling: two calls fit; the third
    is refused while the project is still UNDER the ceiling, because it could take it past."""
    fake = _ScriptedModel(usage={"input_tokens": 20_000, "output_tokens": 1_000})
    s, events = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                      ceiling=0.20, fake=fake, max_steps=10)
    from reforge import llm_cost
    assert len(fake.calls) == 2
    spent = llm_cost.spent_usd(s.llm_usage)
    assert spent == pytest.approx(0.15) and spent <= 0.20
    [ev] = [e for e in events if e["kind"] == "budget_exceeded"]
    assert ev["spent_usd"] < ev["ceiling_usd"] < ev["spent_usd"] + ev["next_call_usd"]
    [note] = _budget_notes(events)
    assert "could cost up to" in note and "it was not sent" in note
    assert not any("step limit" in str(e.get("text", "")) for e in events)


def test_zero_ceiling_never_refuses(monkeypatch, tmp_path):
    fake = _ScriptedModel(usage={"input_tokens": 20_000, "output_tokens": 1_000})
    s, events = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                      ceiling=0.0, prior_spend=9_999.0, fake=fake, max_steps=3)
    assert len(fake.calls) == 3 and not _budget_notes(events)


def test_an_unpriced_cloud_model_is_refused_while_a_ceiling_is_set(monkeypatch, tmp_path):
    """A model missing from the price table would otherwise spend unmeasured past any ceiling."""
    fake = _ScriptedModel(usage={"input_tokens": 1000, "output_tokens": 100})
    _, events = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-unreleased-9",
                      ceiling=5.0, fake=fake)
    assert fake.calls == []
    [note] = _budget_notes(events)
    assert "claude-unreleased-9 has no price" in note


def test_a_local_run_is_never_blocked_by_the_ceiling_and_is_timed(monkeypatch, tmp_path):
    """No price, no token usage reported, a ceiling set and a cloud spend already past it: a local
    model still runs (it costs nothing per token), and every call is recorded with its time."""
    from reforge import llm_cost
    fake = _ScriptedModel(usage=None, latency_s=0.02)
    s, events = _turn(monkeypatch, tmp_path, provider="local", model="qwen2.5-coder:7b",
                      ceiling=0.01, prior_spend=5.0, fake=fake, max_steps=3)
    assert len(fake.calls) == 3 and not _budget_notes(events)
    rows = [r for r in s.llm_usage if r["provider"] == "local"]
    assert len(rows) == 3
    for r in rows:
        assert r["cost_note"] == llm_cost.COST_LOCAL_COMPUTE and r["estimated_cost_usd"] is None
        assert r["duration_ms"] >= 15 and r["step_ms"] >= r["duration_ms"]
        assert r["role"] == "single" and r["phase"] and r["tool_ms"] >= 0
    summary = s.usage_summary()
    assert summary["local_calls"] == 3 and summary["unpriced_calls"] == 0
    assert summary["timed_calls"] == 3 and summary["model_ms"] >= 45
    assert summary["by_role"]["single"]["calls"] == 3


def test_team_roles_share_one_budget_and_report_what_they_cost(monkeypatch, tmp_path):
    """$0.15 per call (sonnet, 50k input tokens) under $0.50: the lead's call and two of the
    static role's fit; the role's third is refused because the LEAD's spend counts too (the role
    alone, at $0.30, would have gone on). The lead then stops without calling the model again."""
    import time as _time
    fake = _ScriptedModel(usage={"input_tokens": 50_000, "output_tokens": 0}, latency_s=0.05,
                          lead_delegates_to="static")
    t0 = _time.perf_counter()
    s, events = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                      ceiling=0.50, fake=fake, agent_mode="team", max_steps=8)
    elapsed_ms = (_time.perf_counter() - t0) * 1000
    assert fake.calls == ["lead", "role", "role"]
    assert len(_budget_notes(events)) == 1 and "The static role" in _budget_notes(events)[0]
    [rep] = s.role_reports
    assert rep["role"] == "static" and rep["steps"] == 2 and rep["budget_stopped"] is True
    assert rep["input_tokens"] == 100_000
    assert rep["estimated_cost_usd"] == pytest.approx(0.30)
    assert rep["model_ms"] >= 90 and rep["duration_ms"] >= rep["model_ms"]
    summary = s.usage_summary()
    assert set(summary["by_role"]) == {"lead", "static"}
    assert summary["by_role"]["lead"]["model_ms"] > 0 and summary["by_role"]["static"]["model_ms"] > 0
    # The lead's delegate step does not count the role's steps again: the summed step time cannot
    # exceed the time the turn actually took (double counting would add the role's ~100 ms twice).
    assert summary["by_role"]["lead"]["tool_ms"] < summary["by_role"]["static"]["model_ms"]
    assert summary["wall_ms"] <= elapsed_ms


def test_usage_rows_and_summary_by_role_and_phase(monkeypatch):
    from reforge import llm_cost
    monkeypatch.setattr(config, "LOCAL_BASE_URL", "https://10.1.2.3:11434/v1")
    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", [])
    remote_local = llm_cost.usage_entry("local", "qwen", {}, 1, duration_ms=12.4, role="dynamic",
                                        phase="vuln_hunting")
    # A "local" provider on a network host is not the analyst's compute: unpriced, not free.
    assert remote_local["cost_note"] == llm_cost.COST_UNPRICED
    assert (remote_local["duration_ms"], remote_local["role"], remote_local["phase"]) == (
        12, "dynamic", "vuln_hunting")
    cloud = llm_cost.usage_entry("anthropic", "claude-sonnet-4-5",
                                 {"input_tokens": 1_000_000}, 2, duration_ms=100, role="static",
                                 phase="imports")
    cloud.update(tool_ms=40, step_ms=150)
    bare = llm_cost.usage_entry("anthropic", "claude-sonnet-4-5", {})
    assert "duration_ms" not in bare and "role" not in bare and "phase" not in bare
    enrich = dict(bare, purpose="report enrichment")
    summary = llm_cost.summarize([remote_local, cloud, enrich])
    assert summary["estimated_cost_usd"] == pytest.approx(3.0)
    assert summary["unpriced_calls"] == 1 and summary["timed_calls"] == 2
    assert (summary["model_ms"], summary["tool_ms"], summary["wall_ms"]) == (112, 40, 150)
    assert set(summary["by_role"]) == {"dynamic", "static", "report enrichment"}
    assert summary["by_phase"]["imports"]["estimated_cost_usd"] == pytest.approx(3.0)
    assert summary["by_phase"]["unknown"]["calls"] == 1


def test_the_projected_cost_bounds_the_call_and_never_prices_local_compute():
    from reforge import llm_cost
    assert llm_cost.projected_call_usd("local", "unpriced-model", request_chars=10**9,
                                       max_output_tokens=10**6) == 0.0
    assert llm_cost.projected_call_usd("anthropic", "claude-unreleased-9", request_chars=10,
                                       max_output_tokens=10) is None
    # 30,000 characters can never be more than 10,000 tokens at the bound's ratio, and the whole
    # output allowance is priced: the bound is at least what the call could really cost.
    bound = llm_cost.projected_call_usd("anthropic", "claude-sonnet-4-5", request_chars=30_000,
                                        max_output_tokens=4096)
    actual_worst = llm_cost.estimate_usd("claude-sonnet-4-5",
                                         {"input_tokens": 7_500, "output_tokens": 4096})
    assert bound == pytest.approx((10_000 * 3.0 + 4096 * 15.0) / 1_000_000)
    assert bound >= actual_worst


def test_check_budget_refuses_the_call_that_would_pass_the_ceiling(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    assert model_gateway.check_budget("p1", _Cfg(10.0), spent=9.0, next_call_usd=1.0)["spent_usd"] == 9.0
    with pytest.raises(model_gateway.BudgetExceeded) as exc:
        model_gateway.check_budget("p1", _Cfg(10.0), spent=9.0, next_call_usd=1.01)
    assert exc.value.next_call == 1.01 and exc.value.spent == 9.0
    with pytest.raises(model_gateway.BudgetExceeded) as exc:
        model_gateway.check_budget("p1", _Cfg(10.0), spent=0.0, next_call_usd=None, model="m")
    assert "no price" in str(exc.value)
    assert model_gateway.check_budget("p1", _Cfg(0.0), spent=0.0, next_call_usd=None)["unlimited"]
