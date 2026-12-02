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


_LOOPBACK = "http://127.0.0.1:11434/v1"
_PAID_HOST = "https://api.paid-inference.example/v1"


def _configure(monkeypatch, tmp_path, *, provider, model, ceiling, max_steps=6,
               local_url=_LOOPBACK, local_hosts=()):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "LLM_PROVIDER", provider)
    monkeypatch.setattr(config, "PROJECT_BUDGET_USD", ceiling)
    monkeypatch.setattr(config, "MAX_TOKENS", 4096)
    monkeypatch.setattr(config, "MAX_AGENT_STEPS", max_steps)
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    monkeypatch.setattr(config, "LOCAL_BASE_URL", local_url)
    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", list(local_hosts))
    if provider == "local":
        monkeypatch.setattr(config, "LOCAL_MODEL", model)
    else:
        monkeypatch.setattr(config, "ANTHROPIC_MODEL", model)


def _priced(session, usd):
    from reforge import llm_cost
    row = llm_cost.usage_entry("anthropic", "claude-sonnet-4-5", {})
    row["estimated_cost_usd"] = usd
    session.add_llm_usage(row)


def _turn(monkeypatch, tmp_path, *, provider, model, ceiling, fake, prior_spend=0.0,
          agent_mode="single", max_steps=6, local_url=_LOOPBACK, local_hosts=(), leads=()):
    from reforge import agent
    from reforge.session import Session

    _configure(monkeypatch, tmp_path, provider=provider, model=model, ceiling=ceiling,
               max_steps=max_steps, local_url=local_url, local_hosts=local_hosts)
    monkeypatch.setattr(agent, "get_llm", lambda route=None: fake)
    s = Session(name="budget")
    s.leads = [dict(lead) for lead in leads]
    if prior_spend:
        _priced(s, prior_spend)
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
    """$0.075 per call (sonnet: 20k in, 1k out) under a $0.25 ceiling. Each request is ~22 kB, so
    its bound is ~$0.13 (22k input tokens at most, plus the 4,096-token output allowance): two
    calls fit; the third is refused while the project is still UNDER the ceiling, because it
    could take it past."""
    fake = _ScriptedModel(usage={"input_tokens": 20_000, "output_tokens": 1_000})
    s, events = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                      ceiling=0.25, fake=fake, max_steps=10)
    from reforge import llm_cost
    assert len(fake.calls) == 2
    assert not any(r.get("provisional") for r in s.llm_usage)    # both calls settled
    spent = llm_cost.spent_usd(s.llm_usage)
    assert spent == pytest.approx(0.15) and spent <= 0.25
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


@pytest.mark.parametrize("url,hosts", [(_LOOPBACK, ()),
                                       ("https://10.1.2.3:11434/v1", ("10.1.2.3",))],
                         ids=["loopback", "declared-lab-host"])
def test_a_local_run_is_never_blocked_by_the_ceiling_and_is_timed(monkeypatch, tmp_path, url,
                                                                  hosts):
    """No price, no token usage reported, a ceiling set and a cloud spend already past it: a model
    on the analyst's own compute (loopback, or a lab host they declared) still runs, since it
    costs nothing per token, and every call is recorded with its time."""
    from reforge import llm_cost
    fake = _ScriptedModel(usage=None, latency_s=0.02)
    s, events = _turn(monkeypatch, tmp_path, provider="local", model="qwen2.5-coder:7b",
                      ceiling=0.01, prior_spend=5.0, fake=fake, max_steps=3, local_url=url,
                      local_hosts=hosts)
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
    assert llm_cost.projected_call_usd("local", "unpriced-model", request_bytes=10**9,
                                       max_output_tokens=10**6, own_compute=True) == 0.0
    # A `local` provider that is not on the analyst's compute is unpriced, not free.
    assert llm_cost.projected_call_usd("local", "unpriced-model", request_bytes=10,
                                       max_output_tokens=10) is None
    assert llm_cost.projected_call_usd("anthropic", "claude-unreleased-9", request_bytes=10,
                                       max_output_tokens=10) is None
    # Byte-level BPE: N bytes are at most N tokens. The bound prices every byte as a token, plus
    # the framing allowance, and the whole output allowance.
    bound = llm_cost.projected_call_usd("anthropic", "claude-sonnet-4-5", request_bytes=30_000,
                                        max_output_tokens=4096)
    worst = llm_cost.estimate_usd("claude-sonnet-4-5",
                                  {"input_tokens": 30_000, "output_tokens": 4096})
    assert bound == pytest.approx(((30_000 + llm_cost._FRAMING_TOKENS) * 3.0 + 4096 * 15.0) / 1e6)
    assert bound >= worst


def test_the_bound_counts_utf8_bytes_not_escaped_characters():
    """Non-ASCII text is counted at its UTF-8 length: 1,000 CJK characters are 3,000 bytes (and so
    up to 3,000 tokens), not 1,000 characters, and not 6,000 bytes of `\\uXXXX` escapes."""
    from reforge import llm_cost
    assert llm_cost.request_bytes("漢" * 1000) == 3000 + 2            # + the JSON quotes
    assert llm_cost.request_bytes(["é"]) == len('["é"]'.encode("utf-8"))
    nested = ["system", [{"role": "user", "content": "Ω" * 10}], [{"name": "t"}]]
    assert llm_cost.request_bytes(nested) >= 10 * 2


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


# --------------------------------------------------------------------------- W2-13 fix round 1
def test_a_local_provider_on_an_undeclared_remote_host_is_refused_under_a_ceiling(monkeypatch,
                                                                                 tmp_path):
    """Security M1. `local` names the client, not where it sends: pointed at a hosted service that
    nobody declared, it is a paid call with no price, and a set ceiling refuses it."""
    fake = _ScriptedModel(usage={"prompt_tokens": 90_000, "completion_tokens": 4000})
    s, events = _turn(monkeypatch, tmp_path, provider="local", model="vendor/frontier-405b",
                      ceiling=0.01, prior_spend=5.0, fake=fake, max_steps=5, local_url=_PAID_HOST)
    assert fake.calls == []
    [note] = _budget_notes(events)
    assert "vendor/frontier-405b has no price" in note


def test_own_compute_is_judged_from_the_clients_endpoint_not_the_configuration(monkeypatch,
                                                                              tmp_path):
    """The configuration says loopback, but the client in use was built for a hosted service: the
    client's endpoint decides."""
    from reforge import model_gateway as mg

    class _HostedClient(_ScriptedModel):
        provider_name = "local"
        _base_url = _PAID_HOST

    fake = _HostedClient(usage={})
    _, events = _turn(monkeypatch, tmp_path, provider="local", model="qwen", ceiling=1.0,
                      fake=fake, local_url=_LOOPBACK)
    assert fake.calls == [] and _budget_notes(events)
    assert mg.is_own_compute(fake, "local", config) is False
    fake._base_url = _LOOPBACK
    assert mg.is_own_compute(fake, "local", config) is True
    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", ["gpu.lab.internal"])
    fake._base_url = "https://gpu.lab.internal:11434/v1"
    assert mg.is_own_compute(fake, "local", config) is True
    # A cloud provider is never own compute, even behind a loopback proxy.
    fake.provider_name, fake._base_url = "anthropic", _LOOPBACK
    assert mg.is_own_compute(fake, "anthropic", config) is False


_LEAD = {"title": "Stack buffer overflow in parse", "severity": "HIGH", "cwe": "CWE-121",
         "status": "HYPOTHESIS", "location": "0x401000", "plain": "p",
         "description": "strcpy into a fixed buffer", "evidence_refs": []}


def test_a_run_stopped_by_the_ceiling_falls_back_to_the_deterministic_leads(monkeypatch,
                                                                           tmp_path):
    """LLM-first: the model never ran, so the leads become findings (as with no model, or a failed
    model) instead of the assessment ending empty."""
    from reforge.engine import intake
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    fake = _ScriptedModel(usage={"input_tokens": 1, "output_tokens": 1})
    s, events = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                      ceiling=1.0, prior_spend=1.5, fake=fake, leads=[_LEAD])
    assert fake.calls == []
    assert [f["title"] for f in s.findings] == [_LEAD["title"]]
    assert s.findings[0]["origin"] == intake.ORIGIN_STATIC and s.leads == []
    assert any(e["kind"] == "note" and e["text"].startswith("Deterministic fallback: 1 lead")
               for e in events)


def test_report_enrichment_is_held_to_the_ceiling(monkeypatch, tmp_path):
    from reforge import llm as llm_mod
    from reforge import report_pt
    from reforge.session import Session

    calls = []

    class _Writer:
        available = True
        last_usage = {"input_tokens": 10, "output_tokens": 10}

        async def complete(self, system, history, user):
            calls.append(user)
            return "Management summary."

    _configure(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
               ceiling=1.0)
    monkeypatch.setattr(config, "REPORT_USE_LLM_ENRICHMENT", True)
    monkeypatch.setattr(llm_mod, "get_llm", lambda *a, **k: _Writer())
    s = Session(name="report")
    s.persist = lambda: None
    s.add_finding(dict(_LEAD, title="strcpy in f", severity="LOW", location="f"),
                  origin="static_analysis")
    _priced(s, 1.5)
    md = asyncio.run(report_pt.generate(s))
    assert calls == []
    assert report_pt._CEILING_NOTE in md
    assert "Management summary." not in md
    # Under the ceiling the same report is enriched, and the call is recorded once.
    s.llm_usage.clear()
    md = asyncio.run(report_pt.generate(s))
    assert len(calls) == 1 and report_pt._CEILING_NOTE not in md
    [row] = s.llm_usage
    assert row["purpose"] == "report enrichment" and not row.get("provisional")


class _Failing(_ScriptedModel):
    async def run(self, system, messages, tools, delta):
        self.calls.append("lead")
        raise ConnectionError("stream dropped after the provider generated tokens")


def test_a_failed_call_is_still_counted_at_its_bound(monkeypatch, tmp_path):
    """PoC B: the provider may have billed a call that never came back."""
    from reforge import llm_cost
    fake = _Failing()
    s, _ = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                 ceiling=1.0, prior_spend=0.10, fake=fake, max_steps=3)
    assert len(fake.calls) == 1
    [row] = [r for r in s.llm_usage if r.get("provisional")]
    assert row["ended_by"] == "ConnectionError" and row["cost_note"] == llm_cost.COST_PROVISIONAL
    assert row["estimated_cost_usd"] > 0.06                   # at least the output allowance
    assert llm_cost.spent_usd(s.llm_usage) > 0.10
    assert s.usage_summary()["provisional_calls"] == 1


def test_a_cancelled_call_is_still_counted_at_its_bound(monkeypatch, tmp_path):
    """/api/stop cancels the turn while the model is answering: the row stays, provisional."""
    from reforge import agent, llm_cost
    from reforge.session import Session

    class _Slow(_ScriptedModel):
        async def run(self, system, messages, tools, delta):
            self.calls.append("lead")
            self.started.set()
            await asyncio.sleep(30)

    fake = _Slow()
    _configure(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
               ceiling=0.0)
    monkeypatch.setattr(agent, "get_llm", lambda route=None: fake)
    s = Session(name="cancel")

    async def scenario():
        fake.started = asyncio.Event()
        task = asyncio.create_task(agent.run_turn(s, host=None, registry=_Registry(),
                                                  user_text="go"))
        await fake.started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(scenario())
    [row] = s.llm_usage
    assert row["provisional"] is True and row["ended_by"] == "CancelledError"
    assert row["estimated_cost_usd"] > 0 and row["role"] == "single"
    assert llm_cost.spent_usd(s.llm_usage) == row["estimated_cost_usd"]


def test_a_failed_local_call_on_own_compute_writes_no_row(monkeypatch, tmp_path):
    fake = _Failing()
    s, _ = _turn(monkeypatch, tmp_path, provider="local", model="qwen", ceiling=1.0, fake=fake)
    assert len(fake.calls) == 1 and s.llm_usage == []


def test_a_second_turn_cannot_start_while_the_first_is_starting(monkeypatch):
    """PoC C. `busy` is claimed by the route before the task runs, so a request that arrives
    before the first turn's first step is refused; and a turn that cannot be created releases it."""
    from fastapi import HTTPException

    from reforge import server
    from reforge.session import Session

    s = Session(name="race")
    ran = []

    async def turn():
        ran.append(1)
        await asyncio.sleep(0.01)
        s.busy = False

    async def scenario():
        server._start_turn(s, turn)
        assert s.busy is True
        with pytest.raises(HTTPException) as exc:
            server._start_turn(s, turn)                   # same tick: the first has not run
        assert exc.value.status_code == 409
        await s.task

    asyncio.run(scenario())
    assert ran == [1] and s.busy is False

    def no_host():
        raise HTTPException(503, "MCP host not ready")

    async def failing_start():
        with pytest.raises(HTTPException):
            server._start_turn(s, no_host)

    asyncio.run(failing_start())
    assert s.busy is False

    async def cancelled_before_start():
        server._start_turn(s, turn)
        s.task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await s.task

    ran.clear()
    asyncio.run(cancelled_before_start())
    assert ran == [] and s.busy is False


def test_spend_figures_that_are_not_numbers_fail_closed(monkeypatch, tmp_path):
    from reforge import llm_cost
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    rows = [{"estimated_cost_usd": 3.0}, {"estimated_cost_usd": float("nan")},
            {"estimated_cost_usd": float("inf")}, {"estimated_cost_usd": -10},
            {"estimated_cost_usd": "x"}, {"estimated_cost_usd": True}]
    assert llm_cost.spent_usd(rows) == 3.0
    summary = llm_cost.totals(rows)
    assert summary["estimated_cost_usd"] == 3.0 and summary["unpriced_calls"] == 5
    for spent in (float("nan"), float("inf"), -1.0):
        with pytest.raises(model_gateway.BudgetExceeded) as exc:
            model_gateway.check_budget("p", _Cfg(10.0), spent=spent, next_call_usd=0.5)
        assert "not a valid figure" in str(exc.value)
    with pytest.raises(model_gateway.BudgetExceeded):
        model_gateway.check_budget("p", _Cfg(float("nan")), spent=0.0, next_call_usd=0.5)
    with pytest.raises(model_gateway.BudgetExceeded):               # a NaN bound bounds nothing
        model_gateway.check_budget("p", _Cfg(10.0), spent=0.0, next_call_usd=float("nan"))
    assert llm_cost._num(float("inf")) == 0 and llm_cost._num(float("nan")) == 0
    assert llm_cost.estimate_usd("claude-sonnet-4-5", {"input_tokens": float("inf")}) == 0.0


def test_project_spend_skips_figures_that_are_not_numbers(monkeypatch):
    from types import SimpleNamespace

    from reforge import session as session_mod

    fake = SimpleNamespace(llm_usage=[{"estimated_cost_usd": 2.0},
                                      {"estimated_cost_usd": float("nan")},
                                      {"estimated_cost_usd": -5.0}])
    monkeypatch.setattr(session_mod.SessionStore, "get", lambda self, pid: fake)
    assert model_gateway.project_spend("p") == 2.0


def test_unusable_token_counters_are_recorded_at_the_bound(monkeypatch, tmp_path, caplog):
    """A provider reporting `inf` tokens (or anything `usage_entry` cannot use) still leaves a
    row, priced at the call's bound, and a warning, not a debug line and a lost call."""
    import logging

    from reforge import llm_cost
    caplog.set_level(logging.WARNING, logger="reforge.llm_cost")
    fake = _ScriptedModel(usage={"input_tokens": float("inf"), "output_tokens": 1})
    s, _ = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                 ceiling=0.0, fake=fake, max_steps=1)
    [row] = s.llm_usage
    assert row["cost_note"] == llm_cost.COST_FALLBACK and row["estimated_cost_usd"] > 0.06
    assert row["usage_error"] == "ValueError" and "duration_ms" in row
    assert "recorded at its bound" in caplog.text

    def broken(*a, **k):
        raise RuntimeError("cannot build the row")

    monkeypatch.setattr(llm_cost, "usage_entry", broken)
    fake = _ScriptedModel(usage={"input_tokens": 10, "output_tokens": 1})
    s, _ = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                 ceiling=0.0, fake=fake, max_steps=1)
    [row] = s.llm_usage
    assert row["cost_note"] == llm_cost.COST_FALLBACK and row["usage_error"] == "RuntimeError"


@pytest.mark.parametrize("model,key", [
    ("claude-opus-4-5", "opus-4.5"), ("claude-opus-4-5-20251101", "opus-4.5"),
    ("claude-opus-4.5", "opus-4.5"), ("claude-opus-4-1-20250805", "opus-4.1"),
    ("claude-opus-4-1", "opus-4.1"), ("claude-opus-4-20250514", "opus-4"),
    ("claude-sonnet-4-5", "sonnet-4.5"), ("claude-sonnet-4-5-20250929", "sonnet-4.5"),
    ("claude-sonnet-4-20250514", "sonnet-4"), ("claude-sonnet-4-6", "sonnet-4.6"),
    ("claude-haiku-4-5", "haiku-4.5"), ("claude-haiku-4-5-20251001", "haiku-4.5"),
    ("claude-3-5-haiku-20241022", "haiku-3.5"), ("claude-opus-4-8", "opus-4.8"),
    ("claude-fable-5", "fable-5"),
])
def test_current_claude_ids_get_their_own_price(model, key):
    from reforge import llm_cost
    assert llm_cost.price_for_model(model) is llm_cost._MODEL_PRICES[key]


def test_an_unlisted_version_is_unpriced_not_priced_as_a_neighbour():
    from reforge import llm_cost
    assert llm_cost.price_for_model("claude-opus-4-9") is None
    assert llm_cost.price_for_model("claude-sonnet-9") is None
    assert llm_cost.price_for_model("gpt-4o") is None
    # opus-4.5 is a third of opus-4: the id must not fall through to the older row.
    assert llm_cost.price_for_model("claude-opus-4-5")["input"] == 5.00
    assert llm_cost.price_for_model("claude-opus-4-20250514")["input"] == 15.00


def test_each_tool_call_records_its_own_duration(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from reforge import agent
    from reforge.session import Session

    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "SAFETY_MODE", "assisted")
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "ALLOW_UNISOLATED_EXECUTION", True)

    class _Host:
        tools = {"ghidra__decompile_function": SimpleNamespace(risk_class="safe_read",
                                                               schema={"type": "object"})}

        async def call(self, qualified, args):
            await asyncio.sleep(0.03)
            return {"text": "int f(void) { return 0; }", "is_error": False}

    s = Session(name="tool-time")
    asyncio.run(agent._gated_mcp_call(s, _Host(), _Registry(), "ghidra__decompile_function",
                                      {"name": "f"}))
    [entry] = s.investigation_log
    assert entry["tool"] == "ghidra__decompile_function" and entry["duration_ms"] >= 25
    s.log_tool("bridge__x", {}, "ok", False, None)           # callers that do not measure
    assert "duration_ms" not in s.investigation_log[-1]


def test_a_tools_duration_excludes_the_wait_for_a_server_slot(monkeypatch, tmp_path):
    """W2-5 bounds the calls in flight per server. Queueing behind another call is not the
    tool's own time: a 50 ms tool that waited 300 ms for a slot records about 50 ms."""
    import mcp.types as mcp_types

    from reforge import agent
    from reforge.mcp_host import MCPHost, ToolInfo
    from reforge.session import Session

    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "SAFETY_MODE", "assisted")
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "ALLOW_UNISOLATED_EXECUTION", True)
    monkeypatch.setattr(config, "TOOL_CALL_TIMEOUT", 5.0)

    class _Conn:
        async def call(self, name, args):
            await asyncio.sleep(0.05)
            return mcp_types.CallToolResult(
                content=[mcp_types.TextContent(type="text", text="int f(void) { return 0; }")],
                isError=False)

    s = Session(name="slot-wait")

    async def scenario():
        host = MCPHost({"ghidra": {}})
        host.tools["ghidra__decompile_function"] = ToolInfo("ghidra", "decompile_function", "",
                                                            {})
        host._conns["ghidra"] = _Conn()
        slots = host._conns["ghidra"].slots = asyncio.Semaphore(1)
        await slots.acquire()                         # another call holds the only slot

        async def free_later():
            await asyncio.sleep(0.3)
            slots.release()

        freer = asyncio.ensure_future(free_later())
        t0 = asyncio.get_running_loop().time()
        await agent._gated_mcp_call(s, host, _Registry(), "ghidra__decompile_function",
                                    {"name": "f"})
        await freer
        return (asyncio.get_running_loop().time() - t0) * 1000

    elapsed_ms = asyncio.run(scenario())
    [entry] = s.investigation_log
    assert elapsed_ms >= 300
    assert 40 <= entry["duration_ms"] < 200, (entry["duration_ms"], elapsed_ms)


# --------------------------------------------------------------------------- W2-13 round 2
@pytest.mark.parametrize("value", [float("inf"), "inf", 1e309, "1e309", float("nan"), "nan",
                                   -1.0, "-0.5", True, "ten dollars", None])
def test_a_ceiling_that_is_not_a_finite_amount_is_rejected(value):
    from pydantic import ValidationError

    from reforge.settings import Settings
    with pytest.raises(ValidationError) as exc:
        Settings(project_budget_usd=value)
    assert "project_budget_usd must be a finite amount in US dollars, 0 or more" in str(exc.value)


@pytest.mark.parametrize("value", [0, 0.0, 2.5, "3"])
def test_a_finite_ceiling_is_accepted(value):
    from reforge.settings import Settings
    assert Settings(project_budget_usd=value).project_budget_usd == float(value)


_BAD_URLS = ["inf", "http://", "https://", "http://:11434/v1", "http://exa mple/v1",
             "http://gpu.lan:port/v1", "http://bad!host/v1", "http://gpu.lan\n/v1",
             "http://[::1/v1"]


@pytest.mark.parametrize("url", _BAD_URLS)
def test_a_local_base_url_that_is_not_a_usable_url_is_rejected(url):
    from pydantic import ValidationError

    from reforge.settings import Settings
    with pytest.raises(ValidationError) as exc:
        Settings(local_base_url=url)
    assert "local_base_url" in str(exc.value)


@pytest.mark.parametrize("url", ["", "http://127.0.0.1:11434/v1", "http://localhost:1234/v1",
                                 "https://gpu-box.lan:11434/v1", "http://[::1]:11434/v1",
                                 "http://ollama_host:11434/v1", "https://10.1.2.3/v1"])
def test_a_usable_local_base_url_is_accepted(url):
    from reforge.settings import Settings
    assert Settings(local_base_url=url).local_base_url == url


@pytest.mark.parametrize("url", ["inf", "http://:11434/v1"])
def test_the_settings_route_refuses_an_unusable_local_base_url(api, url):
    before = config.SETTINGS
    try:
        resp = api.post("/api/settings", json={"local_base_url": url})
        assert resp.status_code == 400, resp.text
        assert "local_base_url" in resp.text and "invalid settings" in resp.text
        assert config.SETTINGS.local_base_url == before.local_base_url
        assert config.LOCAL_BASE_URL == before.local_base_url
    finally:
        config.SETTINGS = before
        config._export()


@pytest.mark.parametrize("url", ["inf", "http://", "http://:11434/v1", "", None])
def test_an_unusable_endpoint_is_never_own_compute(monkeypatch, url):
    """However an unusable URL reaches the running process (an older settings file, a direct
    assignment), it has no host, so it is neither loopback nor declared: not own compute."""
    from reforge import model_gateway as mg

    class _Client:
        provider_name = "local"

    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", ["127.0.0.1", "inf"])
    monkeypatch.setattr(config, "LOCAL_BASE_URL", url)
    assert mg.is_own_compute(_Client(), "local", config) is False         # from the config
    client = _Client()
    client._base_url = url
    assert mg.is_own_compute(client, "local", config) is False             # from the client


def test_an_unusable_local_endpoint_falls_on_the_unpriced_path_and_is_refused(monkeypatch,
                                                                             tmp_path):
    fake = _ScriptedModel(usage={})
    _, events = _turn(monkeypatch, tmp_path, provider="local", model="qwen", ceiling=1.0,
                      fake=fake, local_url="inf")
    assert fake.calls == []
    [note] = _budget_notes(events)
    assert "qwen has no price" in note


# --------------------------------------------------------------------------- W2-13 round 3
def _write_settings(tmp_path, values):
    import json
    (tmp_path / "settings.json").write_text(json.dumps(values), encoding="utf-8")


def test_one_unreadable_setting_does_not_reset_the_others(tmp_path):
    """R1, the security PoC: a shared install with a hybrid profile, declared hosts and a ceiling
    in its file, and an environment ceiling of `inf`. Only the ceiling is lost."""
    from reforge import settings as settings_mod
    _write_settings(tmp_path, {"operating_profile": "hybrid", "local_model_hosts": ["gpu.lab"],
                               "project_budget_usd": 25.0, "local_model": "qwen"})
    s, notes, dropped = settings_mod.load_report(tmp_path, environ={
        "REFORGE_DEPLOYMENT_PROFILE": "team", "REFORGE_PROJECT_BUDGET_USD": "inf"})
    assert (s.deployment_profile, s.operating_profile) == ("team", "hybrid")
    assert s.local_model_hosts == ["gpu.lab"] and s.local_model == "qwen"
    assert dropped == ["project_budget_usd"]
    assert any("project_budget_usd could not be read" in n and "other settings are kept" in n
               for n in notes)
    assert settings_mod.budget_unreadable_message(dropped)
    # `load` (the two-value form every caller used) gives the same settings.
    assert settings_mod.load(tmp_path, environ={"REFORGE_DEPLOYMENT_PROFILE": "team",
                                                "REFORGE_PROJECT_BUDGET_USD": "inf"})[0] == s


def test_a_bad_local_base_url_alone_does_not_reset_the_other_fields(tmp_path):
    from reforge import settings as settings_mod
    _write_settings(tmp_path, {"local_base_url": "inf", "deployment_profile": "team",
                               "project_budget_usd": 5.0, "local_model_hosts": ["gpu.lab"],
                               "local_model": "m"})
    s, notes, dropped = settings_mod.load_report(tmp_path, environ={})
    assert dropped == ["local_base_url"]
    assert s.local_base_url == settings_mod.Settings().local_base_url
    assert (s.deployment_profile, s.project_budget_usd, s.local_model_hosts, s.local_model) == (
        "team", 5.0, ["gpu.lab"], "m")
    assert settings_mod.budget_unreadable_message(dropped) == ""


def test_a_partly_unreadable_configuration_keeps_tightening_and_drops_relaxing(tmp_path):
    """The existing rule (a rejected file must not leave a partial relaxation applied) still holds
    per field: `autonomous` goes back to the default; `safe`, a tightening, is kept."""
    from reforge import settings as settings_mod
    _write_settings(tmp_path, {"safety_mode": "safe", "port": 999999,
                               "allow_outside_workspace": False})
    s, _notes, dropped = settings_mod.load_report(tmp_path, environ={})
    assert s.safety_mode == "safe" and dropped == ["port"]
    _write_settings(tmp_path, {"safety_mode": "autonomous", "allow_outside_workspace": True,
                               "port": 999999, "local_model": "kept"})
    s, notes, _ = settings_mod.load_report(tmp_path, environ={})
    assert (s.safety_mode, s.allow_outside_workspace, s.local_model) == ("assisted", False, "kept")
    assert any("back at their fail-closed defaults" in n for n in notes)


@pytest.mark.parametrize("raw", ["ten dollars", "nan", "-3"])
def test_an_unconvertible_environment_ceiling_counts_as_unreadable(tmp_path, raw):
    from reforge import settings as settings_mod
    s, _notes, dropped = settings_mod.load_report(tmp_path,
                                                  environ={"REFORGE_PROJECT_BUDGET_USD": raw})
    assert "project_budget_usd" in dropped and s.project_budget_usd == 0.0


def test_settings_errors_never_quote_the_rejected_input(tmp_path, api):
    from reforge import settings as settings_mod
    secret_url = "http://analyst:s3cr3t-token@bad!host/v1"
    _write_settings(tmp_path, {"local_base_url": secret_url})
    _s, notes, _ = settings_mod.load_report(tmp_path, environ={})
    assert notes and not any("s3cr3t" in n for n in notes)
    before = config.SETTINGS
    try:
        resp = api.post("/api/settings", json={"local_base_url": secret_url})
        assert resp.status_code == 400 and "s3cr3t" not in resp.text
        assert "local_base_url" in resp.text
    finally:
        config.SETTINGS = before
        config._export()


_UNREADABLE = "the configured spend ceiling (project_budget_usd) could not be read; test"


def test_an_unreadable_ceiling_refuses_cloud_calls_and_spares_own_compute(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "PROJECT_BUDGET_UNREADABLE", _UNREADABLE, raising=False)
    fake = _ScriptedModel(usage={"input_tokens": 1, "output_tokens": 1})
    _, events = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                      ceiling=0.0, fake=fake)               # the field fell back to 0
    assert fake.calls == []
    [note] = _budget_notes(events)
    assert "could not be read" in note
    local = _ScriptedModel(usage=None)
    _turn(monkeypatch, tmp_path, provider="local", model="qwen", ceiling=0.0, fake=local,
          max_steps=2)
    assert len(local.calls) == 2


def test_an_unreadable_ceiling_is_shown_in_settings_and_status(monkeypatch, api):
    monkeypatch.setattr(config, "PROJECT_BUDGET_UNREADABLE", _UNREADABLE, raising=False)
    assert api.get("/api/settings").json()["project_budget_problem"] == _UNREADABLE
    assert api.get("/api/status").json()["settings_problem"] == _UNREADABLE
    monkeypatch.setattr(config, "PROJECT_BUDGET_UNREADABLE", "", raising=False)
    assert api.get("/api/status").json()["settings_problem"] == ""


class _Wire(_ScriptedModel):
    """A client that sends through the gateway's real HTTP client (`model_gateway.http_client`:
    `attempt_hook`, `response_hook`, the attempt transport) over a mock network. One request per
    outcome, like an SDK retrying: a status code is a response, "connect" a connection that never
    opened (refused, DNS), "timeout" a request that went out and got no answer. Then it raises
    `exc`, or returns `usage` as a successful call."""

    def __init__(self, outcomes, exc=None, usage=None):
        super().__init__()
        self.outcomes, self.exc, self.wire_usage = list(outcomes), exc, usage

    async def run(self, system, messages, tools, delta):
        import httpx

        from reforge import model_gateway as mg
        from reforge.llm import TurnResult
        self.calls.append("lead")
        pending = iter(self.outcomes)

        def network(request):
            outcome = next(pending)
            if outcome == "connect":
                raise httpx.ConnectError("connection refused", request=request)
            if outcome == "timeout":
                raise httpx.ReadTimeout("no answer", request=request)
            return httpx.Response(outcome)

        client = mg.http_client(timeout=5)
        client._transport._inner = httpx.MockTransport(network)
        mg.guard("payload", provider="anthropic", model="claude-sonnet-4-5",
                 purpose="agent_turn", cfg=config,
                 endpoint=mg.classify_endpoint("https://api.anthropic.com", provider="anthropic"))
        try:
            async with client:
                for _ in self.outcomes:
                    try:
                        await client.post("https://api.anthropic.com/v1/messages", content=b"x")
                    except httpx.HTTPError:
                        pass
        finally:
            mg.end_send()
        if self.exc is not None:
            raise self.exc
        return TurnResult(text="Done.", usage=dict(self.wire_usage or {}))


def test_a_call_refused_by_the_gateway_before_sending_costs_nothing(monkeypatch, tmp_path):
    """R2, PoC B2: the bound used to stay booked for a request that never left the machine."""
    from reforge import llm_cost

    class _Denied(_ScriptedModel):
        async def run(self, system, messages, tools, delta):
            self.calls.append("lead")
            raise model_gateway.EgressDenied(model_gateway.active_profile(config),
                                             model_gateway.DataClass.METADATA, "anthropic",
                                             "refused by profile")

    fake = _Denied()
    s, _ = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-opus-4-1",
                 ceiling=2.0, fake=fake, max_steps=3)
    assert len(fake.calls) == 1 and s.llm_usage == []
    assert llm_cost.spent_usd(s.llm_usage) == 0.0


@pytest.mark.parametrize("statuses,exc_name", [
    ([429, 429, 429], "rate_limited"),            # refused three times: nothing billed
    (["connect"], "connect"),                     # connection refused / DNS failure
    (["connect", "connect", "connect"], "connect"),
    ([400], "bad_request"),
    ([503, 503], "unavailable"),
])
def test_a_call_the_provider_never_accepted_costs_nothing(monkeypatch, tmp_path, statuses,
                                                          exc_name):
    import httpx
    exc = (httpx.ConnectError("connection refused") if exc_name == "connect"
           else RuntimeError(exc_name))
    fake = _Wire(statuses, exc)
    s, _ = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                 ceiling=0.0, fake=fake, max_steps=1)
    assert len(fake.calls) == 1 and s.llm_usage == []


def test_a_kept_row_is_scaled_by_the_attempts_that_may_have_been_billed(monkeypatch, tmp_path):
    """Two attempts answered 200 whose streams then dropped: two bounds. A third attempt that
    timed out while in flight may also have been generated: three."""
    import httpx

    from reforge import llm_cost
    fake = _Wire([200, 200], httpx.RemoteProtocolError("stream dropped"))
    s, _ = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                 ceiling=0.0, fake=fake, max_steps=1)
    [row] = s.llm_usage
    bound = llm_cost.projected_call_usd(  # same bound as the one the row was opened with
        "anthropic", "claude-sonnet-4-5", request_bytes=1, max_output_tokens=4096)
    assert row["attempts"] == 2 and row["billed_attempts"] == 2 and row["provisional"]
    assert row["estimated_cost_usd"] > 2 * bound * 0.99
    fake = _Wire([200, 503, "timeout"], httpx.ReadTimeout("no answer"))
    s, _ = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                 ceiling=0.0, fake=fake, max_steps=1)
    [row] = s.llm_usage
    assert (row["attempts"], row["billed_attempts"]) == (3, 2)


def _persisted(name="journal"):
    from reforge.session import Session
    s = Session(name=name)
    s.persist()
    return s


def _reload(pid):
    from reforge.session import SessionStore
    return SessionStore().load(pid)


class _Client:
    provider_name = "anthropic"


def test_usage_rows_survive_a_crash_between_open_and_settle(monkeypatch, tmp_path):
    """R3: the process dies while the model is answering. After a restart the provisional row is
    there, so the ceiling does not allow the same spend again."""
    from reforge import llm_cost
    _configure(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
               ceiling=0.0)
    s = _persisted()
    meter = llm_cost.MeteredCall(s, llm=_Client(), provider="anthropic",
                                 model="claude-sonnet-4-5", payload="x" * 1000, cfg=config)
    meter.open()                                          # ...and the process dies here
    fresh = _reload(s.id)
    [row] = fresh.llm_usage
    assert row["call_id"] == meter.call_id and row["provisional"] is True
    assert llm_cost.spent_usd(fresh.llm_usage) == pytest.approx(meter.bound)


def test_a_settled_or_dropped_row_survives_a_crash_and_a_stale_write(monkeypatch, tmp_path):
    from reforge import db, llm_cost
    _configure(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
               ceiling=0.0)
    s = _persisted("stale")
    with llm_cost.MeteredCall(s, llm=_Client(), provider="anthropic", model="claude-sonnet-4-5",
                              payload="y", cfg=config) as meter:
        meter.settle({"input_tokens": 1_000_000, "output_tokens": 0})
    other = _reload(s.id)                                 # another writer saves first
    other.name = "renamed"
    other.persist()
    with pytest.raises(db.StaleWrite):
        s.persist()                                       # the turn's end-of-turn write
    fresh = _reload(s.id)
    [row] = fresh.llm_usage
    assert row["call_id"] == meter.call_id and not row.get("provisional")
    assert row["estimated_cost_usd"] == pytest.approx(3.0)
    # A row dropped (never sent) after it was journalled as open is gone after a reload too.
    s2 = _persisted("dropped")
    m2 = llm_cost.MeteredCall(s2, llm=_Client(), provider="anthropic", model="claude-sonnet-4-5",
                              payload="z", cfg=config)
    with pytest.raises(model_gateway.EgressDenied):
        with m2:
            raise model_gateway.EgressDenied(model_gateway.active_profile(config),
                                             model_gateway.DataClass.METADATA, "anthropic", "no")
    assert _reload(s2.id).llm_usage == []


def test_a_turn_only_releases_its_own_claim_on_the_session(monkeypatch, tmp_path):
    """After /api/stop a newer turn may own the session: the old turn's end must not clear it."""
    from reforge import agent
    from reforge.session import Session
    _configure(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
               ceiling=0.0, max_steps=1)
    fake = _ScriptedModel(usage={})
    monkeypatch.setattr(agent, "get_llm", lambda route=None: fake)
    s = Session(name="owner")

    async def scenario():
        newer = asyncio.ensure_future(asyncio.sleep(10))
        s.task, s.busy = newer, True                     # the newer turn's claim
        await agent.run_turn(s, host=None, registry=_Registry(), user_text="old turn")
        newer.cancel()

    asyncio.run(scenario())
    assert s.busy is True
    s.task = None
    asyncio.run(agent.run_turn(s, host=None, registry=_Registry(), user_text="direct"))
    assert s.busy is False


def test_a_call_is_priced_by_the_model_the_client_sends(monkeypatch, tmp_path):
    from reforge import llm_cost
    _configure(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
               ceiling=0.0)
    from reforge.session import Session

    class _Haiku(_Client):
        _model = "claude-haiku-4-5"

    s = Session(name="sent-model")
    with llm_cost.MeteredCall(s, llm=_Haiku(), provider="anthropic", model="claude-sonnet-4-5",
                              payload="p", cfg=config) as meter:
        row = meter.settle({"input_tokens": 1_000_000})
    assert row["model"] == "claude-haiku-4-5" and row["estimated_cost_usd"] == pytest.approx(1.0)


@pytest.mark.parametrize("stream", [False, True], ids=["non-streaming", "streaming"])
def test_both_local_llm_paths_are_metered_and_timed(monkeypatch, tmp_path, stream):
    """After W2-3 (`salvage_split`, `dropped_calls`): the real `LocalLLM.run`, non-streaming and
    streaming, runs inside the loop's meter, so each call has a timed row priced as own compute."""
    from types import SimpleNamespace

    from reforge import agent, llm as llm_mod, llm_cost
    from reforge.session import Session

    _configure(monkeypatch, tmp_path, provider="local", model="qwen2.5-coder:7b", ceiling=0.01,
               max_steps=1)
    monkeypatch.setattr(config, "LOCAL_STREAM", stream)

    async def create(**kw):
        await asyncio.sleep(0.02)
        if not kw.get("stream"):
            msg = SimpleNamespace(content="Nothing to do.", tool_calls=None)
            return SimpleNamespace(choices=[SimpleNamespace(message=msg, finish_reason="stop")],
                                   usage={"prompt_tokens": 10, "completion_tokens": 3})

        async def chunks():
            yield SimpleNamespace(choices=[SimpleNamespace(
                delta=SimpleNamespace(content="Nothing to do.", tool_calls=None))])
        return chunks()

    client = llm_mod.LocalLLM.__new__(llm_mod.LocalLLM)
    client._base_url, client._model = _LOOPBACK, "qwen2.5-coder:7b"
    client._c = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    monkeypatch.setattr(agent, "get_llm", lambda route=None: client)
    s = Session(name=f"local-{stream}")
    _priced(s, 5.0)                               # past the ceiling: own compute still runs
    asyncio.run(agent.run_turn(s, host=None, registry=_Registry(), user_text="go"))
    rows = [r for r in s.llm_usage if r["provider"] == "local"]
    assert rows, "the local call was not metered"
    for r in rows:
        assert r["cost_note"] == llm_cost.COST_LOCAL_COMPUTE and r["duration_ms"] >= 15
        assert r["model"] == "qwen2.5-coder:7b" and r["role"] == "single"
        assert not r.get("provisional")


# --------------------------------------------------------------------------- W2-13 round 4
def test_a_timeout_then_a_success_counts_both_attempts(monkeypatch, tmp_path):
    """N4: the first attempt connected and got no answer (it may have been generated), the retry
    answered 200 with its usage. Real figure plus one bound."""
    from reforge import llm_cost
    usage = {"input_tokens": 1_000_000, "output_tokens": 0}          # $3.00
    fake = _Wire(["timeout", 200], usage=usage)
    s, _ = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                 ceiling=0.0, fake=fake, max_steps=1)
    [row] = s.llm_usage
    assert (row["attempts"], row["billed_attempts"]) == (2, 2) and not row.get("provisional")
    extra = row["estimated_cost_usd"] - 3.0
    assert 0.06 < extra < 1.0                                         # one bound on top
    assert row["cost_note"] == llm_cost.COST_FIRST_PARTY


def test_a_refused_connection_then_a_success_counts_one_attempt(monkeypatch, tmp_path):
    fake = _Wire(["connect", 200], usage={"input_tokens": 1_000_000, "output_tokens": 0})
    s, _ = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                 ceiling=0.0, fake=fake, max_steps=1)
    [row] = s.llm_usage
    assert (row["attempts"], row["billed_attempts"]) == (2, 1)
    assert row["estimated_cost_usd"] == pytest.approx(3.0)


def test_three_read_timeouts_count_three_attempts(monkeypatch, tmp_path):
    import httpx
    fake = _Wire(["timeout", "timeout", "timeout"], exc=httpx.ReadTimeout("no answer"))
    s, _ = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                 ceiling=0.0, fake=fake, max_steps=1)
    [row] = s.llm_usage
    assert (row["attempts"], row["billed_attempts"]) == (3, 3) and row["provisional"]
    assert row["estimated_cost_usd"] / 3 > 0.06                       # three bounds


def test_a_success_without_token_counters_is_settled_at_the_bound(monkeypatch, tmp_path):
    """N4: a priced provider answered 200 and reported no usage: the call is not free."""
    from reforge import llm_cost
    fake = _Wire([200], usage={})
    s, _ = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                 ceiling=0.0, fake=fake, max_steps=1)
    [row] = s.llm_usage
    assert row["cost_note"] == llm_cost.COST_FALLBACK and row["usage_error"] == "LookupError"
    assert row["estimated_cost_usd"] > 0.06


def test_the_attempt_transport_keeps_the_environment_proxies(monkeypatch):
    """The wrapper goes on after construction: a cloud client built with `trust_env` still has
    its proxy mounts, each wrapped."""
    from reforge import model_gateway as mg
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.lab:3128")
    client = mg.http_client(timeout=5, trust_env=True)
    try:
        assert client._mounts, "the environment proxy was dropped"
        assert all(type(t).__name__ == "_AttemptTransport" for t in client._mounts.values()
                   if t is not None)
        assert type(client._transport).__name__ == "_AttemptTransport"
    finally:
        asyncio.run(client.aclose())


# ---- the journal: out of the workspace, never lowering a settled row, validated, bounded
def _settled(pid_session, usd=40.0):
    from reforge import llm_cost
    row = llm_cost.usage_entry("anthropic", "claude-sonnet-4-5", {})
    row.update(call_id="a" * 32, estimated_cost_usd=usd)
    pid_session.llm_usage = [row]
    return row


def test_a_journal_planted_in_the_workspace_is_ignored(tmp_path, monkeypatch):
    """N3, the PoC: a tool that can write into workspace/<pid>/ plants a drop of a settled $40 row
    and a junk row. The workspace file is not the journal."""
    import json
    from pathlib import Path

    from reforge import llm_cost, workspace
    from reforge.session import Session
    s = Session(name="j")
    _settled(s)
    planted = workspace.project_dir(s.id) / Session.USAGE_JOURNAL
    planted.write_text(json.dumps({"op": "drop", "call_id": "a" * 32}) + "\n", encoding="utf-8")
    s2 = Session.from_dict(s.to_dict())
    assert llm_cost.spent_usd(s2.llm_usage) == 40.0
    assert Session.usage_journal_path(s.id).parent == Path(config.STATE_ROOT) / "usage"
    assert workspace.project_dir(s.id) not in Session.usage_journal_path(s.id).parents


def _journal(s, *events):
    import json
    path = s.usage_journal_path(s.id)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        for ev in events:
            fh.write((ev if isinstance(ev, str) else json.dumps(ev)) + "\n")
    return path


def test_the_journal_never_lowers_or_erases_a_settled_row(tmp_path):
    from reforge import llm_cost
    from reforge.session import Session
    s = Session(name="settled")
    row = _settled(s)
    cheaper = dict(row, estimated_cost_usd=0.01)
    _journal(s, {"op": "drop", "call_id": row["call_id"]},
             {"op": "settle", "call_id": row["call_id"], "row": cheaper})
    s2 = Session.from_dict(s.to_dict())
    assert llm_cost.spent_usd(s2.llm_usage) == 40.0
    # A drop still removes a row the store holds only as provisional (a call never sent).
    s3 = Session(name="provisional")
    prov = _settled(s3, usd=0.5)
    prov.update(provisional=True, cost_note=llm_cost.COST_PROVISIONAL)
    _journal(s3, {"op": "drop", "call_id": prov["call_id"]})
    assert Session.from_dict(s3.to_dict()).llm_usage == []


@pytest.mark.parametrize("bad", [
    {"model": "<img src=x onerror=alert(1)>"},
    {"estimated_cost_usd": -5},
    {"estimated_cost_usd": float("inf")},
    {"estimated_cost_usd": "40"},
    {"role": "x" * 65},
    {"role": "<script>"},
    {"purpose": "anything the planter likes"},
    {"provider": "openrouter"},
    {"cost_note": "free"},
    {"call_id": "not-an-id"},
    {"extra_key": 1},
    {"usage": {"input_tokens": -1}},
    {"duration_ms": "fast"},
    {"step": -1},
])
def test_a_journal_row_outside_the_known_shape_is_rejected(tmp_path, bad):
    from reforge import llm_cost
    from reforge.session import Session
    s = Session(name="junk")
    good = llm_cost.usage_entry("anthropic", "claude-sonnet-4-5", {"input_tokens": 10}, 1,
                                duration_ms=5, role="static", phase="imports")
    good["call_id"] = "b" * 32
    assert llm_cost.journal_row(good) is not None                  # the shape a real row has
    row = dict(good, **bad)
    _journal(s, {"op": "open", "call_id": row.get("call_id") if isinstance(
        row.get("call_id"), str) else "b" * 32, "row": row})
    assert Session.from_dict(s.to_dict()).llm_usage == []


def test_the_journal_is_read_within_a_bound(tmp_path, monkeypatch, caplog):
    """An oversized journal is read from its tail, at most `_JOURNAL_MAX_BYTES`, and a line
    longer than `_JOURNAL_MAX_LINE` is skipped, not parsed."""
    import logging

    from reforge import llm_cost
    from reforge.session import Session
    monkeypatch.setattr(Session, "_JOURNAL_MAX_BYTES", 64 * 1024)
    monkeypatch.setattr(Session, "_JOURNAL_MAX_LINE", 4 * 1024)
    s = Session(name="big")
    early = llm_cost.usage_entry("anthropic", "claude-sonnet-4-5", {"input_tokens": 1})
    early["call_id"] = "c" * 32
    late = dict(early, call_id="d" * 32)
    huge = "x" * (8 * 1024)
    path = _journal(s, {"op": "open", "call_id": early["call_id"], "row": early},
                    *([huge] * 20),                              # 160 KiB of oversized junk
                    {"op": "open", "call_id": late["call_id"], "row": late})
    assert path.stat().st_size > 64 * 1024
    caplog.set_level(logging.WARNING, logger="reforge.session")
    rows = Session.from_dict(s.to_dict()).llm_usage
    assert [r["call_id"] for r in rows] == [late["call_id"]]       # the tail, not the head
    assert "only its last" in caplog.text
    # Oversized lines inside the window are skipped, not parsed: a window of nothing but junk
    # yields nothing.
    path.write_text("\n".join([huge] * 20) + "\n", encoding="utf-8")
    assert Session.from_dict(s.to_dict()).llm_usage == []


def test_the_journal_goes_with_the_project_and_stays_out_of_exports(tmp_path, monkeypatch):
    from reforge import llm_cost, support_bundle
    from reforge.session import Session, remove_project_mirror
    s = Session(name="deleted")
    s.persist()
    meter = llm_cost.MeteredCall(s, llm=_Client(), provider="anthropic",
                                 model="claude-sonnet-4-5", payload="p", cfg=config)
    meter.open()
    path = Session.usage_journal_path(s.id)
    assert path.is_file()
    assert meter.call_id.encode() not in support_bundle.build(recent_logs=[])
    remove_project_mirror(s.id)
    assert not path.exists()


# ---- settings.json: atomic save, and an unreadable file refuses cloud calls
def test_settings_are_saved_atomically(tmp_path, monkeypatch):
    import os

    from reforge import settings as settings_mod
    path = settings_mod.Settings(local_model="first").save(tmp_path)
    before = path.read_text(encoding="utf-8")

    def crash(src, dst):
        raise OSError("disk full at the worst moment")

    monkeypatch.setattr(os, "replace", crash)
    with pytest.raises(OSError):
        settings_mod.Settings(local_model="second").save(tmp_path)
    assert path.read_text(encoding="utf-8") == before                 # intact, never truncated
    assert [p.name for p in tmp_path.iterdir()] == [settings_mod.SETTINGS_FILENAME]


@pytest.mark.parametrize("content", ['{"local_model": "m",}', "[1, 2]", '"text"', "{not json"])
def test_an_unreadable_settings_file_refuses_to_start(tmp_path, content):
    """N1: a trailing comma used to reset everything silently, the ceiling to unlimited. It then
    started on the defaults with every cloud call refused; since owner decision Q4 (2026-12-02)
    ReTrace refuses to start at all, naming the file and the parser position, never the content."""
    from reforge import settings as settings_mod
    (tmp_path / settings_mod.SETTINGS_FILENAME).write_text(content, encoding="utf-8")
    with pytest.raises(settings_mod.SettingsFileUnreadable) as info:
        settings_mod.load_report(tmp_path, environ={})
    message = str(info.value)
    assert message.startswith("ReTrace refuses to start: the settings file ")
    assert str(tmp_path / settings_mod.SETTINGS_FILENAME) in message
    assert content not in info.value.reason and "local_model" not in message  # no content echoed
    # A readable file sets nothing of the kind.
    (tmp_path / settings_mod.SETTINGS_FILENAME).write_text('{"local_model": "m"}', "utf-8")
    assert settings_mod.budget_unreadable_message(settings_mod.load_report(
        tmp_path, environ={})[2]) == ""


def test_an_unreadable_settings_file_is_shown_and_refuses(monkeypatch, tmp_path, api):
    from reforge import settings as settings_mod
    message = settings_mod.budget_unreadable_message([settings_mod.SETTINGS_FILENAME])
    monkeypatch.setattr(config, "PROJECT_BUDGET_UNREADABLE", message, raising=False)
    assert api.get("/api/status").json()["settings_problem"] == message
    fake = _ScriptedModel(usage={"input_tokens": 1, "output_tokens": 1})
    _, events = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                      ceiling=0.0, fake=fake)
    assert fake.calls == [] and _budget_notes(events)
