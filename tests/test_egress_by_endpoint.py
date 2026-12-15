"""Egress classified by endpoint (W1-11).

**The defect.** `LocalLLM` never passed through the model gateway, and "local" was whatever URL
`local_base_url` held. An Ollama on a GPU box across the LAN, or a hosted OpenAI-compatible
service, received every agent turn - decompiled code, strings, findings - unclassified and
unredacted, possibly in clear text, while `GET /api/egress` said nothing had left the host. The
external harness bridge (`servers/retrace_mcp.py`) likewise handed project data to a model client
with no redaction and no ledger entry.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

from reforge import config, llm
from reforge import model_gateway as mg
from reforge.model_gateway import EgressDenied
from reforge.settings import Settings


@pytest.fixture(autouse=True)
def _decided_under_the_install_profile():
    """These tests call the gateway or a provider directly, as a call site bound to no project
    would. Since batch 24's fix round such a request fails closed above metadata
    (`model_gateway.UNBOUND_REASON`, tested in test_batch24_fix_round): here the install's
    profile is bound on purpose, which is what every call site now does for its project."""
    with mg.session_scope(mg.INSTALL_SCOPE):
        yield

ROOT = Path(__file__).resolve().parent.parent
SECRET = "sk-a" "nt-api03-REDACTME0123456789"
DECOMPILED = """
undefined4 FUN_00401250(char *param_1)
{
  char local_108 [256];
  strcpy(local_108, param_1);
  return 0;
}
"""


@pytest.fixture()
def ledger(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    return tmp_path


class _FakeCompletions:
    """The OpenAI-compatible client's `chat.completions`: records requests, answers 'done'."""

    def __init__(self):
        self.requests = []

    async def create(self, **kw):
        self.requests.append(kw)
        msg = SimpleNamespace(content='{"ok": true}', tool_calls=None)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)


def _local(monkeypatch, url, hosts=(), profile="frontier"):
    monkeypatch.setattr(config, "OPERATING_PROFILE", profile)
    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", list(hosts))
    provider = llm.LocalLLM.__new__(llm.LocalLLM)
    provider._base_url = url
    provider._model = "qwen-test"
    fake = _FakeCompletions()
    provider._c = SimpleNamespace(chat=SimpleNamespace(completions=fake))
    return provider, fake


def _history(user=f"Check this config: {SECRET}"):
    """A secret in the operator turn, in the model's own call arguments and in a tool result.
    The tool is a metadata one: a decompiler's result is code by provenance (batch 20) and
    would be refused under `hybrid` whatever it says."""
    return [
        {"role": "user", "content": user},
        {"role": "assistant", "text": "", "tool_calls": [
            {"id": "c1", "name": "ghidra__list_data_items", "input": {"name": SECRET}}]},
        {"role": "tool", "results": [{"id": "c1", "content": f"token = {SECRET}"}]},
    ]


async def _noop(_t):
    return None


def _run(provider, history=None):
    return asyncio.run(provider.run("system prompt", history or _history(), [], _noop))


# --------------------------------------------------------------------------- classification
@pytest.mark.parametrize("url", [
    "http://127.0.0.1:11434/v1", "http://127.8.9.10:1234/v1", "http://localhost:11434/v1",
    "http://[::1]:11434/v1", "http://LOCALHOST/v1", "http://[0:0:0:0:0:0:0:1]/v1",
])
def test_loopback_endpoints_stay_on_the_host(url):
    ep = mg.classify_endpoint(url, [])
    assert ep.loopback and not ep.remote and not ep.off_host and not ep.refusal


@pytest.mark.parametrize("url", [
    # Names a resolver may map anywhere (security H1): only `localhost` and literal addresses.
    "http://ollama.localhost:11434/v1", "http://localhost.localdomain/v1",
    "http://ip6-localhost/v1", "http://ip6-loopback/v1", "http://localtest.me:11434/v1",
    "http://127.0.0.1.nip.io/v1", "http://127.1:11434/v1", "http://2130706433/v1",
    "http://0177.0.0.1/v1", "http://0.0.0.0:11434/v1", "http://evil.com@127.0.0.1.evil.com/v1",
])
def test_names_that_merely_look_local_are_not_loopback(url):
    """classify.py: every one of these is remote (and, over http, refused)."""
    ep = mg.classify_endpoint(url, [])
    assert not ep.loopback and ep.remote and ep.refusal


def test_any_other_host_is_remote_unless_declared():
    ep = mg.classify_endpoint("https://gpu-box.lan:11434/v1", [])
    assert ep.remote and ep.off_host and ep.destination == "gpu-box.lan:11434"
    assert not ep.refusal
    for hosts in (["gpu-box.lan"], ["GPU-BOX.LAN"]):
        ep = mg.classify_endpoint("http://gpu-box.lan:11434/v1", hosts)
        assert ep.declared and not ep.remote and ep.off_host
    ep = mg.classify_endpoint("http://10.20.0.5:11434/v1", ["10.20.0.0/24"])
    assert ep.declared and not ep.remote
    assert mg.classify_endpoint("http://10.20.1.5:11434/v1", ["10.20.0.0/24"]).remote


def test_names_are_never_resolved():
    """A name that resolves to 127.0.0.1 today is not loopback: DNS can change before the connect."""
    ep = mg.classify_endpoint("https://my-workstation.example/v1", [])
    assert ep.remote


def test_clear_text_to_an_undeclared_host_is_refused_by_every_profile():
    ep = mg.classify_endpoint("http://gpu-box.lan:11434/v1", [])
    assert ep.refusal and "local_model_hosts" in ep.refusal


def test_a_cloud_provider_is_remote_wherever_its_url_points():
    """A loopback proxy in front of a cloud API still forwards the payload to the cloud."""
    ep = mg.classify_endpoint("http://127.0.0.1:8080", [], provider="anthropic")
    assert ep.remote and ep.off_host


# --------------------------------------------------------------------------- settings
def test_local_model_hosts_defaults_to_loopback_only():
    assert Settings().local_model_hosts == []
    assert config.LOCAL_MODEL_HOSTS == list(config.SETTINGS.local_model_hosts)


@pytest.mark.parametrize("raw,host", [
    ("http://gpu-box.lan:11434/v1", "gpu-box.lan"), ("gpu-box.lan:11434", "gpu-box.lan"),
    ("[fe80::1]:11434", "fe80::1"), ("user@gpu-box.lan", "gpu-box.lan"), ("box/v1", "box"),
    ("GPU-BOX.LAN.", "gpu-box.lan"), ("10.20.0.0/24", "10.20.0.0/24"),
])
def test_local_model_hosts_reduces_urls_and_ports_to_the_host(raw, host):
    assert Settings(local_model_hosts=[raw]).local_model_hosts == [host]


@pytest.mark.parametrize("bad", ["10.0.0.0/33", "gpu box", "http://", "[::1"])
def test_an_unusable_host_entry_is_dropped_not_raised(bad):
    """A raise resets the whole configuration to its defaults (code review 1)."""
    assert Settings(local_model_hosts=[bad, "gpu-box.lan"]).local_model_hosts == ["gpu-box.lan"]


def test_a_bad_host_entry_does_not_turn_local_only_into_frontier(tmp_path):
    from reforge import settings as settings_mod

    (tmp_path / "settings.json").write_text(json.dumps({
        "operating_profile": "local_only", "local_model_hosts": ["gpu box", "gpu-box.lan"]}),
        encoding="utf-8")
    loaded, notes = settings_mod.load(tmp_path, environ={})
    assert loaded.operating_profile == "local_only"
    assert loaded.local_model_hosts == ["gpu-box.lan"]
    # A count in the notes (they are logged on a captured logger), never the entry itself.
    assert any("ignored 1 entry" in n for n in notes)
    assert not any("gpu box" in n for n in notes)
    loaded, notes = settings_mod.load(tmp_path, environ={
        "REFORGE_LOCAL_MODEL_HOSTS": '["http://lab1.lan:11434", "10.9.0.0/16"]'})
    assert loaded.local_model_hosts == ["lab1.lan", "10.9.0.0/16"]
    assert loaded.operating_profile == "local_only"


def test_local_model_hosts_from_the_environment():
    from reforge.settings import env_overrides

    values, problems = env_overrides({"REFORGE_LOCAL_MODEL_HOSTS": "gpu-box.lan, 10.20.0.0/24"})
    assert problems == []
    assert Settings(**values).local_model_hosts == ["gpu-box.lan", "10.20.0.0/24"]


def test_settings_report_a_remote_local_endpoint_under_local_only():
    """Reported, not raised: raising would make `load()` fall back to the defaults (frontier)."""
    s = Settings(operating_profile="local_only", local_base_url="https://example.com/v1")
    assert "local_model_hosts" in s.local_endpoint_problem()
    assert Settings(operating_profile="local_only").local_endpoint_problem() == ""
    declared = Settings(operating_profile="local_only", local_base_url="http://gpu-box.lan/v1",
                        local_model_hosts=["gpu-box.lan"])
    assert declared.local_endpoint_problem() == ""
    assert "clear text" in Settings(local_base_url="http://gpu-box.lan/v1").local_endpoint_problem()


# --------------------------------------------------------------------------- LocalLLM, end to end
def test_local_only_refuses_a_hosted_local_endpoint_and_records_it(ledger, monkeypatch):
    """The proposal's measurement: today the call is made and nothing is recorded."""
    provider, fake = _local(monkeypatch, "https://example.com/v1", profile="local_only")
    with pytest.raises(EgressDenied) as exc:
        _run(provider)
    assert fake.requests == []
    assert "local_model_hosts" in str(exc.value)
    entry = mg.ledger()[0]
    assert entry["action"] == "llm.egress_denied"
    detail = entry["detail"]
    assert detail["allowed"] is False and detail["provider"] == "local"
    assert detail["destination"] == "example.com" and detail["remote"] is True


def test_hybrid_to_an_undeclared_host_is_egress_redacted_and_counted(ledger, monkeypatch):
    provider, fake = _local(monkeypatch, "https://gpu.example.net/v1", profile="hybrid")
    _run(provider)
    sent = json.dumps(fake.requests[0]["messages"])
    assert "REDACTME" not in sent, "the payload left the host unredacted"
    # The redactions are counted on the payload actually sent: operator turn, call arguments,
    # tool result.
    detail = mg.ledger()[0]["detail"]
    assert detail["redactions"] == sent.count("[REDACTED]") == 3
    assert detail["destination"] == "gpu.example.net" and detail["remote"] is True
    assert detail["sent_chars"] > 0 and detail["payload_chars"] > 0
    summary = mg.summary()
    assert summary["nothing_has_left_this_host"] is False
    assert summary["requests_sent"] == 1
    assert summary["by_destination"] == {"gpu.example.net": 1}


def test_hybrid_keeps_decompiled_code_off_an_undeclared_local_endpoint(ledger, monkeypatch):
    provider, fake = _local(monkeypatch, "https://gpu.example.net/v1", profile="hybrid")
    history = [{"role": "user", "content": "Explain"},
               {"role": "tool", "results": [{"id": "c1", "content": DECOMPILED}]}]
    with pytest.raises(EgressDenied):
        _run(provider, history)
    assert fake.requests == []


def test_a_loopback_model_gets_the_real_text_and_nothing_has_left(ledger, monkeypatch):
    """Redaction is the price of leaving the host; a loopback model is not charged it."""
    provider, fake = _local(monkeypatch, "http://127.0.0.1:11434/v1", profile="local_only")
    _run(provider, [{"role": "user", "content": DECOMPILED + SECRET}])
    assert SECRET in json.dumps(fake.requests[0]["messages"])
    detail = mg.ledger()[0]["detail"]
    assert detail["remote"] is False and detail["off_host"] is False
    assert detail["redactions"] == 0 and detail["destination"] == "127.0.0.1:11434"
    assert mg.summary()["nothing_has_left_this_host"] is True


def test_a_declared_lab_host_is_permitted_but_redacted_and_shown(ledger, monkeypatch):
    provider, fake = _local(monkeypatch, "http://10.20.0.5:11434/v1", hosts=["10.20.0.0/24"],
                            profile="local_only")
    _run(provider, [{"role": "user", "content": DECOMPILED + SECRET}])
    assert "REDACTME" not in json.dumps(fake.requests[0]["messages"])
    detail = mg.ledger()[0]["detail"]
    assert detail["allowed"] is True and detail["declared_local"] is True
    assert detail["remote"] is False and detail["off_host"] is True
    summary = mg.summary()
    assert summary["requests_to_declared_hosts"] == 1 and summary["requests_sent"] == 0
    assert summary["nothing_has_left_this_host"] is False
    assert summary["nothing_reached_an_undeclared_endpoint"] is True


def test_clear_text_to_an_undeclared_host_is_refused_even_under_frontier(ledger, monkeypatch):
    provider, fake = _local(monkeypatch, "http://gpu-box.lan:11434/v1", profile="frontier")
    with pytest.raises(EgressDenied):
        _run(provider)
    assert fake.requests == []
    assert mg.ledger()[0]["detail"]["allowed"] is False


@pytest.mark.parametrize("method", ["complete", "complete_json"])
def test_every_local_entry_point_is_guarded(ledger, monkeypatch, method):
    provider, fake = _local(monkeypatch, "https://example.com/v1", profile="local_only")
    with pytest.raises(EgressDenied):
        if method == "complete":
            asyncio.run(provider.complete("s", [], "question"))
        else:
            asyncio.run(provider.complete_json("s", "question"))
    assert fake.requests == []


def test_the_local_provider_guards_every_method_that_reaches_the_network():
    """A method that calls the endpoint without `_guarded` would bypass the whole gate."""
    import inspect

    # The shared OpenAI-compatible base (`_run_sent`, `_json_sent`) follows each provider's own
    # methods, so the first SDK call after a method is the one its path reaches.
    base = inspect.getsource(llm._OpenAICompatLLM)
    for cls in (llm.LocalLLM, llm.OpenRouterLLM):
        source = inspect.getsource(cls) + base
        for method in ("async def run", "async def complete(", "async def complete_json"):
            start = source.index(method)
            create = source.index("chat.completions.create", start)
            assert "_guarded(" in source[start:create], (cls.__name__, method)


def test_the_cloud_provider_records_its_real_destination(ledger):
    provider = llm.AnthropicLLM.__new__(llm.AnthropicLLM)
    provider._model = "claude-x"
    provider._c = SimpleNamespace(base_url="https://api.anthropic.com")
    provider._guard("a finding about RC4", purpose="t")
    detail = mg.ledger()[0]["detail"]
    assert detail["destination"] == "api.anthropic.com" and detail["remote"] is True


# --------------------------------------------------------------------------- the external harness
def _load_bridge(monkeypatch, answer=None):
    import requests as real_requests

    spec = importlib.util.spec_from_file_location("retrace_mcp_w111",
                                                  ROOT / "servers" / "retrace_mcp.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    sent = []

    class _Resp:
        def __init__(self, payload):
            self._p, self.status_code, self.text = payload, 200, json.dumps(payload)

        def json(self):
            return self._p

    def request(method, url, json=None, **kw):
        sent.append((method, url, json))
        if url.endswith("/egress/harness"):
            return _Resp(answer if answer is not None else {"allowed": True, "reason": "ok"})
        return _Resp({"findings": [{"title": "Hardcoded key", "evidence": f"key {SECRET}",
                                    "marker": "W111SENTINEL"}]})

    monkeypatch.setattr(module, "requests", types.SimpleNamespace(
        request=request, ConnectionError=real_requests.ConnectionError,
        Timeout=real_requests.Timeout))
    monkeypatch.delenv("RETRACE_PROJECT", raising=False)
    return module, sent


def test_the_harness_gets_redacted_data_and_each_read_is_declared(monkeypatch):
    bridge, sent = _load_bridge(monkeypatch)
    out = bridge.retrace_findings(project="p0a1b2")
    assert "REDACTME" not in out and "W111SENTINEL" in out
    assert [s[1].rsplit("/api/v1", 1)[1] for s in sent] == ["/projects/p0a1b2/findings",
                                                            "/egress/harness"]
    declared = sent[1][2]
    assert declared["tool"] == "retrace_findings" and declared["project_id"] == "p0a1b2"
    assert declared["data_class"] == "findings" and declared["redactions"] == 1
    assert "W111SENTINEL" not in json.dumps(declared), "the declaration carries the payload"


def test_a_result_the_profile_refuses_is_withheld(monkeypatch):
    from mcp.server.fastmcp.exceptions import ToolError

    bridge, _sent = _load_bridge(monkeypatch, answer={"allowed": False,
                                                      "reason": "nothing may leave"})
    with pytest.raises(ToolError) as exc:          # nothing usable: isError (R2-13)
        bridge.retrace_findings(project="p0a1b2")
    out = str(exc.value)
    assert out.startswith("withheld:") and "nothing may leave" in out
    assert "W111SENTINEL" not in out and "Hardcoded key" not in out


def test_the_harness_result_is_redacted_before_it_is_cut(monkeypatch):
    bridge, _sent = _load_bridge(monkeypatch)
    text = "x" * (bridge.CAP - 25) + SECRET + " tail" * 30   # the cap falls inside the secret
    out = bridge._hand_over("t", "", text)
    assert "REDACTME" not in out and "truncated" in out


def test_a_message_the_bridge_writes_itself_is_not_declared(monkeypatch):
    from mcp.server.fastmcp.exceptions import ToolError

    bridge, sent = _load_bridge(monkeypatch)
    with pytest.raises(ToolError, match="invalid project id"):
        bridge.retrace_findings(project="../x")
    assert sent == []


@pytest.fixture()
def api(monkeypatch, ledger):
    from fastapi.testclient import TestClient

    from reforge import server

    # A declaration that names no project is decided under the narrowest profile of every stored
    # project (batch 24 fix round): only this test's projects count.
    earlier = frozenset(str(r.get("id")) for r in server.store.list_projects())
    real = server.store.override_profiles
    monkeypatch.setattr(server.store, "override_profiles", lambda: real(skip=earlier))
    with TestClient(server.app) as client:
        client.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield client


def _declare(api, data_class):
    return api.post("/api/v1/egress/harness", json={
        "tool": "retrace_findings", "data_class": data_class, "payload_chars": 120,
        "sent_chars": 110, "redactions": 1}).json()


def test_the_bridge_route_applies_the_profile_and_writes_the_ledger(api, monkeypatch):
    monkeypatch.setattr(config, "OPERATING_PROFILE", "hybrid")
    assert _declare(api, "findings")["allowed"] is True
    refused = _declare(api, "derived_analysis")
    assert refused["allowed"] is False and "may not leave" in refused["reason"]
    entries = mg.ledger()
    assert [e["action"] for e in entries[:2]] == ["llm.egress_denied", "llm.egress"]
    assert entries[1]["detail"]["provider"] == "external_harness"
    assert entries[1]["detail"]["redactions"] == 1
    assert mg.summary()["nothing_has_left_this_host"] is False


def test_under_local_only_nothing_reaches_the_harness(api, monkeypatch):
    monkeypatch.setattr(config, "OPERATING_PROFILE", "local_only")
    assert _declare(api, "metadata")["allowed"] is False
    assert mg.summary()["nothing_has_left_this_host"] is True


def test_the_bridge_route_rejects_an_unknown_data_class(api):
    resp = api.post("/api/v1/egress/harness", json={"tool": "t", "data_class": "whatever"})
    assert resp.status_code == 422
