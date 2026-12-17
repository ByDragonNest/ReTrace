"""Batch 23, "see who works": who answered each model call, what it cost, which role text ran,
which checklists the model missed, playbook fields that did nothing, and the system theme.

What has to hold:
- Per role (the lead, each delegation, a single agent, a call outside the loop): the provider and
  model, calls, input/output/cache tokens and the estimated cost, through `llm_cost.summarize` /
  `llm_cost.totals` only. A call with no price is counted and said, never shown as a cost of 0.
  Shown in the role's stored report, the SPA run block, the reproducibility section and the raw
  export.
- The cost badge names the provider that answered ("OpenRouter · anthropic/claude-sonnet-4.5",
  "local · <model>", "none"), never a default: provider "none" has no model name.
- Reproducibility lists every role a delegation ran: built-in, analyst override (a file in
  `$REFORGE_STATE_DIR/roles/`) or analyst-defined, with the SHA-256 of the role file used.
- vuln_checklist keys that do not exist are recorded per project, bounded, in a key's shape only,
  and listed in the raw export ("checklists requested but not available").
- Playbooks carry no safety_mode, expected_outputs or min_validation; stored ones that do still
  load (the fields ignored); "requires dynamic tools" is derived from the steps.
- The theme is light, dark or system; system follows prefers-color-scheme live.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from reforge import config, knowledge, llm_cost, playbook, raw_export, report_pt, team
from reforge.session import Session

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
APP = (WEB / "app.js").read_text(encoding="utf-8")
HTML = (WEB / "index.html").read_text(encoding="utf-8")
CSS = (WEB / "styles.css").read_text(encoding="utf-8")
PALETTE = (WEB / "palette.js").read_text(encoding="utf-8")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")

PAYLOAD = '"><img src=x onerror=alert(1)><script>alert(2)</script>'


def _row(provider, model, *, n_in=0, n_out=0, cw=0, cr=0, cost=None, note=None, role=None):
    row = {"ts": 1_765_000_000.0, "provider": provider, "model": model,
           "usage": {"input_tokens": n_in, "output_tokens": n_out,
                     "cache_creation_input_tokens": cw, "cache_read_input_tokens": cr},
           "estimated_cost_usd": cost,
           "cost_note": note or (llm_cost.COST_FIRST_PARTY if cost is not None
                                 else llm_cost.COST_UNPRICED)}
    if role:
        row["role"] = role
    return row


# =========================================================================== 1. accounting
def test_totals_name_who_answered_and_summarize_names_the_latest():
    rows = [_row("openrouter", "anthropic/claude-sonnet-4.5", n_in=100, cost=0.01, role="lead"),
            _row("openrouter", "anthropic/claude-sonnet-4.5", n_in=50, cost=0.02, role="lead"),
            _row("local", "qwen3:8b", n_in=10, note=llm_cost.COST_LOCAL_COMPUTE, role="static")]
    t = llm_cost.summarize(rows)
    assert t["models"] == [{"provider": "openrouter", "model": "anthropic/claude-sonnet-4.5",
                            "calls": 2}, {"provider": "local", "model": "qwen3:8b", "calls": 1}]
    assert t["latest"] == {"provider": "local", "model": "qwen3:8b"}
    assert t["by_role"]["lead"]["models"] == [{"provider": "openrouter",
                                               "model": "anthropic/claude-sonnet-4.5", "calls": 2}]
    assert t["by_role"]["static"]["local_calls"] == 1
    assert llm_cost.summarize([])["latest"] is None


def test_names_from_a_stored_row_are_cleaned():
    t = llm_cost.totals([_row("open router" + PAYLOAD, "m`|<b>x</b>\n")])
    [m] = t["models"]
    assert m["provider"] == "openrouterimgsrcxonerroralert1scriptalert2/script"
    assert "<" not in m["model"] and "|" not in m["model"] and "`" not in m["model"]


def test_model_labels_say_the_provider_and_never_a_default():
    assert llm_cost.model_label("openrouter", "anthropic/claude-sonnet-4.5") == \
        "OpenRouter · anthropic/claude-sonnet-4.5"
    assert llm_cost.model_label("local", "qwen3:8b") == "local · qwen3:8b"
    assert llm_cost.model_label("anthropic", "claude-sonnet-4-5") == "Anthropic · claude-sonnet-4-5"
    assert llm_cost.model_label("none", "claude-sonnet-4-5") == "none"
    assert llm_cost.model_label("acme", "m") == "unknown provider acme · m"
    assert llm_cost.model_label("", "") == "provider not recorded"
    assert llm_cost.models_text([]) == "not recorded"
    assert llm_cost.models_text([{"provider": "local", "model": "a", "calls": 1},
                                 {"provider": "anthropic", "model": "b", "calls": 2}]) == \
        "local · a (1 call); Anthropic · b (2 calls)"


def test_a_call_with_no_price_is_said_never_counted_as_zero():
    priced = llm_cost.totals([_row("anthropic", "claude-sonnet-4-5", cost=0.5)])
    assert llm_cost.cost_text(priced) == "USD 0.5000 (estimated)"
    mixed = llm_cost.totals([_row("anthropic", "claude-sonnet-4-5", cost=0.5),
                             _row("anthropic", "claude-unreleased-9"),
                             _row("local", "q", note=llm_cost.COST_LOCAL_COMPUTE)])
    assert llm_cost.cost_text(mixed) == ("USD 0.5000 (estimated; 1 call on the analyst's own "
                                         "compute; 1 call with no recorded price not included)")
    none = llm_cost.totals([_row("anthropic", "claude-unreleased-9"),
                            _row("anthropic", "claude-unreleased-9")])
    assert none["estimated_cost_usd"] is None
    assert llm_cost.cost_text(none) == "not priced (2 calls with no recorded price)"
    assert "0.0000" not in llm_cost.cost_text(none)


def test_no_provider_has_no_model_name(monkeypatch):
    """The health check said "none / claude-sonnet-4-5": the Anthropic default for no provider."""
    monkeypatch.setattr(config, "LLM_PROVIDER", "none")
    monkeypatch.setattr(config, "ANTHROPIC_MODEL", "claude-sonnet-4-5")
    assert config.active_model() == "" and config.model_for("none") == ""
    monkeypatch.setattr(config, "LLM_PROVIDER", "openrouter")
    monkeypatch.setattr(config, "OPENROUTER_MODEL", "anthropic/claude-sonnet-4.5")
    assert config.active_model() == "anthropic/claude-sonnet-4.5"


def test_the_status_route_says_none_without_a_model(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from reforge.server import app
    monkeypatch.setattr(config, "LLM_PROVIDER", "none")
    monkeypatch.setattr(config, "ANTHROPIC_MODEL", "claude-sonnet-4-5")
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        st = c.get("/api/status").json()
    assert st["provider"] == "none" and st["model"] == ""


# =========================================================================== 2. roles
def _static_sha() -> str:
    return hashlib.sha256((ROOT / "reforge" / "roles" / "static.md").read_bytes()).hexdigest()


def test_roles_carry_their_origin_and_hash(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    roles = team.load_roles()
    assert roles["static"]["origin"] == team.ORIGIN_BUILTIN
    assert roles["static"]["sha256"] == _static_sha()
    own = tmp_path / "roles"
    own.mkdir()
    text = ("---\nname: static\ndescription: my static\nservers: [ghidra]\n---\n"
            "Read the login routine first.\n")
    (own / "static.md").write_text(text, encoding="utf-8")
    (own / "triage.md").write_text("---\nname: triage\nservers: [ghidra]\n---\nTriage.\n",
                                   encoding="utf-8")
    roles = team.load_roles()
    assert roles["static"]["origin"] == team.ORIGIN_OVERRIDE
    assert roles["static"]["sha256"] == hashlib.sha256(text.encode()).hexdigest()
    assert roles["triage"]["origin"] == team.ORIGIN_ANALYST
    assert roles["recon"]["origin"] == team.ORIGIN_BUILTIN
    assert team.role_identity(roles["static"]) == {
        "role_origin": "analyst override", "role_sha256": roles["static"]["sha256"]}


def test_a_delegation_report_records_the_model_tokens_cost_and_role_text(monkeypatch, tmp_path):
    """A team turn: the lead delegates to static; the stored report carries who answered, the
    cache tokens, the calls not priced and which text of the role ran (an analyst override)."""
    from test_completions import _ScriptedModel, _turn
    own = tmp_path / "roles"
    own.mkdir()
    text = (ROOT / "reforge" / "roles" / "static.md").read_text(encoding="utf-8") + "\nMine.\n"
    (own / "static.md").write_text(text, encoding="utf-8")
    fake = _ScriptedModel(usage={"input_tokens": 1_000, "output_tokens": 10,
                                 "cache_read_input_tokens": 7}, lead_delegates_to="static")
    s, events = _turn(monkeypatch, tmp_path, provider="anthropic", model="claude-sonnet-4-5",
                      ceiling=0.0, fake=fake, agent_mode="team", max_steps=3)
    [rep] = s.role_reports
    assert rep["models"] == [{"provider": "anthropic", "model": "claude-sonnet-4-5",
                              "calls": rep["steps"]}] and rep["steps"] >= 1
    assert rep["cache_read_input_tokens"] == 7 * rep["steps"]
    assert rep["cache_creation_input_tokens"] == 0
    assert rep["unpriced_calls"] == 0 and rep["local_calls"] == 0
    assert rep["estimated_cost_usd"] > 0
    assert rep["role_origin"] == "analyst override"
    assert rep["role_sha256"] == hashlib.sha256(text.encode()).hexdigest()
    [end] = [e for e in events if e["kind"] == "role_end"]
    assert end["models"] == rep["models"] and end["role_sha256"] == rep["role_sha256"]
    lead = s.usage_summary()["by_role"]["lead"]
    assert lead["models"] == [{"provider": "anthropic", "model": "claude-sonnet-4-5",
                               "calls": lead["calls"]}]


def test_a_delegation_usage_out_of_shape_is_not_read():
    assert raw_export._delegation_usage({"models": 5, "input_tokens": 3}) == {}
    assert raw_export._delegation_usage({"models": "x"}) == {}
    out = raw_export._delegation_usage({"models": [{"provider": "local", "model": "q",
                                                    "calls": True},
                                                   {"provider": "local", "model": "r",
                                                    "calls": -2}, 7]})
    assert out["models"] == [{"provider": "local", "model": "q", "calls": 0},
                             {"provider": "local", "model": "r", "calls": 0}]
    s = Session("du23", "shape")
    s.role_reports = [{"role": "static", "task": "t", "ts": 1.0, "models": 5}]
    [ev] = [e for e in raw_export.timeline(s) if e["kind"] == "delegation"]
    assert "models" not in ev


def test_the_role_hash_is_the_files_own_sha256(monkeypatch, tmp_path):
    """Bytes, not decoded and re-encoded text: a CRLF file or one with a BOM hashes as
    `sha256sum` says."""
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    own = tmp_path / "roles"
    own.mkdir()
    data = b"---\r\nname: crlf\r\nservers: [ghidra]\r\n---\r\nRead it.\r\n"
    (own / "crlf.md").write_bytes(data)
    role = team.load_roles()["crlf"]
    assert role["sha256"] == hashlib.sha256(data).hexdigest()
    assert role["prompt"] == "Read it."


def test_the_restored_run_block_gets_the_usage_of_its_report():
    from reforge import server
    it = {}
    server._fill_from_report(it, {
        "role": "static", "task": "t", "summary": "s", "steps": 3,
        "models": [{"provider": "openrouter", "model": "x/y" + PAYLOAD, "calls": 3}],
        "input_tokens": 10, "output_tokens": 2, "cache_creation_input_tokens": 1,
        "cache_read_input_tokens": 4, "estimated_cost_usd": float("nan"), "unpriced_calls": 3,
        "local_calls": True}, Session("rb23", "rb"))
    assert it["steps"] == 3 and it["cache_read_input_tokens"] == 4 and it["unpriced_calls"] == 3
    assert "local_calls" not in it                      # a bool is not a count
    assert it["estimated_cost_usd"] is None             # NaN is no price
    [m] = it["models"]
    assert m["provider"] == "openrouter" and "<" not in m["model"] and m["calls"] == 3


# =========================================================================== 3. the report
def _team_session() -> Session:
    s = Session("rp23", "repro")
    s.llm_usage = [
        _row("openrouter", "anthropic/claude-sonnet-4.5", n_in=1200, n_out=300, cw=5, cr=9,
             cost=0.0125, note=llm_cost.COST_PROVIDER_REPORTED, role="lead"),
        _row("local", "qwen3:8b", n_in=800, n_out=200, note=llm_cost.COST_LOCAL_COMPUTE,
             role="static"),
        _row("anthropic", "claude-unreleased-9", n_in=5, n_out=1, role="validator"),
    ]
    s.role_reports = [
        {"role": "static", "task": "t", "summary": "s", "ts": 1_765_000_000.0, "steps": 1,
         "role_origin": "analyst override", "role_sha256": "a" * 64,
         "models": [{"provider": "local", "model": "qwen3:8b", "calls": 1}],
         "input_tokens": 800, "output_tokens": 200, "cache_creation_input_tokens": 0,
         "cache_read_input_tokens": 0, "estimated_cost_usd": None, "local_calls": 1,
         "unpriced_calls": 0},
        {"role": "static", "task": "t2", "summary": "s", "ts": 1_765_000_100.0,
         "role_origin": "analyst override", "role_sha256": "a" * 64},
        {"role": "validator", "task": "t", "summary": "s", "ts": 1_765_000_200.0,
         "role_origin": "built-in", "role_sha256": "b" * 64},
        # Written before batch 23, and one whose stored fields are not in shape.
        {"role": "recon", "task": "t", "summary": "s", "ts": 1_765_000_300.0},
        {"role": "dynamic", "task": "t", "summary": "s", "ts": 1_765_000_400.0,
         "role_origin": "trust me" + PAYLOAD, "role_sha256": "zz" + PAYLOAD},
    ]
    return s


def test_reproducibility_lists_model_use_by_role_and_the_roles_used():
    s = _team_session()
    data = report_pt.reproducibility(s)
    assert [r["role"] for r in data["model_use"]] == ["lead", "static", "validator"]
    lead = data["model_use"][0]
    assert lead["models"] == [{"provider": "openrouter", "model": "anthropic/claude-sonnet-4.5",
                               "calls": 1}]
    assert (lead["cache_creation_input_tokens"], lead["cache_read_input_tokens"]) == (5, 9)
    assert data["roles"] == [
        {"role": "static", "origin": "analyst override", "sha256": "a" * 64, "delegations": 2},
        {"role": "validator", "origin": "built-in", "sha256": "b" * 64, "delegations": 1},
        {"role": "recon", "origin": "not recorded", "sha256": "", "delegations": 1},
        {"role": "dynamic", "origin": "not recorded", "sha256": "", "delegations": 1}]
    md = "\n".join(report_pt._reproducibility_section(s))
    assert ("| lead | OpenRouter · anthropic/claude-sonnet-4.5 | 1 | 1200 | 300 | 5 / 9 "
            "| USD 0.0125 (estimated) |") in md
    assert ("| static | local · qwen3:8b | 1 | 800 | 200 | 0 / 0 "
            "| not priced (1 call on the analyst's own compute) |") in md
    assert ("| validator | Anthropic · claude-unreleased-9 | 1 | 5 | 1 | 0 / 0 "
            "| not priced (1 call with no recorded price) |") in md
    assert f"| static | analyst override | `{'a' * 64}` | 2 |" in md
    assert f"| validator | built-in | `{'b' * 64}` | 1 |" in md
    assert "| recon | not recorded | not recorded | 1 |" in md
    assert "<img" not in md and "trust me" not in md


def test_the_full_report_carries_the_tables_in_its_reproducibility_section():
    s = _team_session()
    md = report_pt._deterministic(s)
    repro = md[md.index("## Reproducibility"):]
    repro = repro[:repro.index("\n## ", 5)]
    assert "**Model use by role**" in repro and "**Team roles used**" in repro
    assert "USD 0.0000" not in repro


def test_a_project_without_model_calls_or_roles_adds_no_table():
    s = Session("rp23b", "none")
    md = "\n".join(report_pt._reproducibility_section(s))
    assert "Model use by role" not in md and "Team roles used" not in md


# =========================================================================== 4. raw export
def test_the_raw_export_says_who_answered_by_role_and_the_roles_used():
    s = _team_session()
    md = raw_export.build_markdown(s)
    usage = md[md.index("## 10. LLM usage"):]
    assert "- **Provider · model:** OpenRouter · anthropic/claude-sonnet-4.5 (1 call); local · " \
           "qwen3:8b (1 call); Anthropic · claude-unreleased-9 (1 call)" in usage
    assert ("| lead | OpenRouter · anthropic/claude-sonnet-4.5 | 1 | 1200 | 300 | 5 / 9 "
            "| USD 0.0125 (estimated) |") in usage
    assert usage.index("| lead |") < usage.index("| static |")
    assert f"| static | analyst override | {'a' * 64} | 2 |" in usage
    assert "- **Estimated cost:** USD 0.0125 (estimated; 1 call on the analyst's own compute; " \
           "1 call with no recorded price not included)" in usage
    log = md[md.index("## 9. Investigation log"):md.index("## 10. LLM usage")]
    assert "local · qwen3:8b, 800 input / 200 output tokens, cost not priced (1 call on the " \
           "analyst's own compute)" in log
    bundle = raw_export.build_bundle(s)
    assert bundle["reproducibility"]["roles"][0]["origin"] == "analyst override"
    assert bundle["reproducibility"]["model_use"][0]["role"] == "lead"
    assert bundle["llm_usage"]["models"][0]["provider"] == "openrouter"
    [first] = [e for e in bundle["timeline"] if e["kind"] == "delegation"][:1]
    assert first["models"] == [{"provider": "local", "model": "qwen3:8b", "calls": 1}]
    assert first["estimated_cost_usd"] is None and first["local_calls"] == 1
    assert "models" not in [e for e in bundle["timeline"] if e["kind"] == "delegation"][1]
    json.dumps(bundle)


# =========================================================================== 5. checklist misses
def test_a_missing_checklist_key_is_recorded_in_a_keys_shape_only():
    from reforge import agent
    s = Session("ck23", "misses")

    def run(v):
        return asyncio.run(agent._handle_vuln_checklist(s, {"vuln_class": v}))

    text = run("Heap Spray")
    assert "No checklist matches that class" in text
    run("heap-spray")
    run("buffer_overflow")                   # exists: not a miss
    run("CWE-121")                           # resolves: not a miss
    run("")                                  # the overview: not a miss
    run("the password is hunter2 in config.ini at offset 0x4000")   # a sentence: counted only
    run("x" * 49)                                                   # too long: counted only
    run("aaaaaaaaaaaaaaaaaaaaaaaaa")                                # a 25-character word
    assert s.checklist_misses == {"keys": {"heap_spray": 2}, "malformed": 3, "dropped": 0}
    back = Session.from_dict(s.to_dict())
    assert back.checklist_misses == s.checklist_misses


def test_the_misses_are_bounded_and_a_stored_record_is_not_trusted():
    rec = None
    for i in range(knowledge.MISSES_MAX + 3):
        rec = knowledge.note_miss(rec, f"class_{i}")
    assert len(rec["keys"]) == knowledge.MISSES_MAX and rec["dropped"] == 3
    rec = knowledge.note_miss(rec, "class_0")
    assert rec["keys"]["class_0"] == 2
    bad = knowledge.load_misses({"keys": {"ok_key": 3, "Bad Key": 1, "x" * 60: 1, "neg": -1,
                                          "flag": True, PAYLOAD: 2, "big": 10 ** 12},
                                 "malformed": "7", "dropped": 2})
    assert bad == {"keys": {"ok_key": 3, "big": knowledge.MISS_COUNT_MAX}, "malformed": 0,
                   "dropped": 2}
    assert knowledge.load_misses("junk") == {"keys": {}, "malformed": 0, "dropped": 0}


@pytest.mark.parametrize("asked", [
    "sk_l" "ive_4eC39HqLyjWDarjtT1zdp7dc", "ghp_" "16C7e42F292c6912E7710c838347Ae178B4a",
    "AKIA" "IOSFODNN7EXAMPLE", "password=hunter2", "password: hunter2"])
def test_a_secret_looking_request_is_counted_never_stored(asked):
    rec = knowledge.note_miss(None, asked)
    assert rec == {"keys": {}, "malformed": 1, "dropped": 0}
    assert knowledge.miss_key(asked) is None


def test_an_access_key_is_caught_before_lowercasing():
    """`AKIA...` passes the key shape (one 20-character word) and is a secret only in capitals:
    the redaction check runs on the request as written."""
    from reforge import redact
    low = "akiaiosfodnn7example"
    assert redact.redact(low, profile="ingest") == low            # lowercased, not caught
    assert knowledge.miss_key("AKIA" "IOSFODNN7EXAMPLE") is None
    assert knowledge.miss_key("Heap Spray") == "heap_spray"


def test_the_export_masks_a_stored_key_with_the_project_key(monkeypatch):
    """A record written before the check (or edited on disk) holding a secret-shaped key is
    masked on the way out, in the Markdown and the JSON, as the timeline is."""
    s = Session("ck23d", "mask")
    s.checklist_misses = {"keys": {"heap_spray": 1}, "malformed": 0, "dropped": 0}
    calls = []
    real = raw_export._masked

    def spy(value, key):
        calls.append((value, key))
        return "MASKED" if value == "heap_spray" else real(value, key)

    monkeypatch.setattr(raw_export, "_masked", spy)
    data = raw_export.build_bundle(s)["checklists_requested_not_available"]
    assert data["keys"] == [{"key": "MASKED", "requests": 1}]
    assert ("heap_spray", report_pt.project_fp_key(s)) in calls
    md = raw_export.build_markdown(s)
    assert "| `MASKED` | 1 |" in md and "heap_spray" not in md.split("## 11.")[1]


def test_no_miss_is_recorded_without_checklists(monkeypatch):
    from reforge import agent
    s = Session("ck23e", "damaged")
    monkeypatch.setattr(knowledge, "vuln_classes", lambda: {})
    text = asyncio.run(agent._handle_vuln_checklist(s, {"vuln_class": "heap_spray"}))
    assert "No checklists are installed" in text
    assert s.checklist_misses == {"keys": {}, "malformed": 0, "dropped": 0}


def test_the_raw_export_lists_checklists_requested_but_not_available():
    s = Session("ck23b", "misses")
    s.checklist_misses = {"keys": {"heap_spray": 1, "type_confusion": 4}, "malformed": 2,
                          "dropped": 0}
    md = raw_export.build_markdown(s)
    sec = md[md.index("## 11. Checklists requested but not available"):]
    assert sec.index("type_confusion") < sec.index("heap_spray")       # most asked first
    assert "| `type_confusion` | 4 |" in sec and "| `heap_spray` | 1 |" in sec
    assert "- **Requests not in a key's shape (counted, not recorded):** 2" in sec
    data = raw_export.build_bundle(s)["checklists_requested_not_available"]
    assert data == {"keys": [{"key": "type_confusion", "requests": 4},
                             {"key": "heap_spray", "requests": 1}],
                    "malformed_requests": 2, "requests_beyond_cap": 0}
    empty = Session("ck23c", "none")
    assert "Checklists requested but not available" not in raw_export.build_markdown(empty)
    assert raw_export.build_bundle(empty)["checklists_requested_not_available"]["keys"] == []


# =========================================================================== 6. playbooks
def test_no_shipped_playbook_carries_the_retired_fields():
    for p in (ROOT / "reforge" / "playbooks").glob("*.yaml"):
        text = p.read_text(encoding="utf-8")
        for field in playbook.RETIRED_FIELDS:
            assert not re.search(rf"(?m)^{field}:", text), (p.name, field)
    derived = {s["id"]: s["requires_dynamic"] for s in playbook.list_summaries()}
    assert derived["dynamic_confirmation"] is True and derived["x64dbg_state_validation"] is True
    assert derived["vuln_triage"] is False and derived["procmon_runtime_investigation"] is False
    for s in playbook.list_summaries():
        assert not {"safety_mode", "expected_outputs", "min_validation"} & set(s)


def test_a_stored_playbook_with_the_retired_fields_still_loads(tmp_path, monkeypatch):
    custom = tmp_path / "custom"
    custom.mkdir()
    monkeypatch.setattr(playbook, "CUSTOM_DIR", custom)
    (custom / "old_one.yaml").write_text(
        "id: old_one\nname: Old one\nsafety_mode: dangerous\nrequires_dynamic: true\n"
        "steps: [static_triage, report_generation]\nexpected_outputs: [report]\n"
        "min_validation:\n  require_evidence_id: true\nmodules: [findings]\n", encoding="utf-8")
    (custom / "old_json.json").write_text(json.dumps({
        "id": "old_json", "name": "J", "safety_mode": "nonsense", "steps": ["set_breakpoints"],
        "expected_outputs": "x", "min_validation": 3}), encoding="utf-8")
    loaded = playbook.load_all()
    assert "_errors" not in loaded
    old = loaded["old_one"]
    assert not set(playbook.RETIRED_FIELDS) & set(old)
    assert old["requires_dynamic"] is True, "a stored true stands (fail-safe), whatever the steps"
    assert loaded["old_json"]["requires_dynamic"] is True
    assert "old_one" in {s["id"] for s in playbook.for_module("findings")}


#: The flags the shipped playbooks declared before batch 23: the derivation must give the same.
_SHIPPED_DYNAMIC = {"artifact_intake_triage": False, "dynamic_confirmation": True,
                    "evidence_graph_review": False, "patch_diff": False,
                    "procmon_runtime_investigation": False, "report_only": False,
                    "source_to_sink_audit": False, "supply_chain_audit": False,
                    "vuln_triage": False, "vulnerability_audit": False,
                    "x64dbg_state_validation": True}


def test_the_derivation_gives_the_shipped_playbooks_their_old_flags():
    assert {s["id"]: s["requires_dynamic"]
            for s in playbook.list_summaries() if not s["custom"]} == _SHIPPED_DYNAMIC


@pytest.mark.parametrize("step", ["Attach the DEBUGGER", "set a Breakpoint on recv",
                                  "X64DBG__ReadMemory", "frida hook", "Fuzz the parser",
                                  "trace the input", "argument_capture"])
def test_a_dynamic_word_anywhere_in_a_step_marks_the_playbook(step):
    assert playbook.requires_dynamic(["static_triage", step]) is True


def test_a_static_playbook_stays_static():
    assert playbook.requires_dynamic(["static_triage", "source_to_sink_tracing",
                                      "report_generation"]) is False
    assert playbook.requires_dynamic("trace") is False                 # not a list


def test_the_stored_flag_is_one_way(tmp_path, monkeypatch):
    custom = tmp_path / "custom"
    custom.mkdir()
    monkeypatch.setattr(playbook, "CUSTOM_DIR", custom)
    (custom / "legacy.yaml").write_text(
        "id: legacy\nname: Legacy\nrequires_dynamic: true\nsafety_mode: assisted\n"
        "steps: [look at the live process, collect what it does]\n", encoding="utf-8")
    assert playbook.get("legacy")["requires_dynamic"] is True
    # Saved again with a false: the flag is written again, never cleared.
    rec = playbook.save_custom({"id": "legacy", "name": "Legacy", "requires_dynamic": False,
                                "steps": ["look at the live process"]})
    assert rec["requires_dynamic"] is True
    stored = (custom / "legacy.yaml").read_text(encoding="utf-8")
    assert "requires_dynamic: true" in stored and "safety_mode" not in stored
    assert playbook.get("legacy")["requires_dynamic"] is True
    # A new playbook with static steps and no flag stays static; a caller's true is kept.
    assert playbook.save_custom({"name": "Plain", "steps": ["static_triage"]})[
        "requires_dynamic"] is False
    assert playbook.save_custom({"name": "Flagged", "steps": ["static_triage"],
                                 "requires_dynamic": True})["requires_dynamic"] is True


def test_a_legacy_dynamic_playbook_is_refused_in_safe_mode(tmp_path, monkeypatch):
    """Free-text steps no rule recognises, and `requires_dynamic: true` as it was stored: the run
    route still refuses it in safe mode."""
    from fastapi.testclient import TestClient

    from reforge.server import app
    custom = tmp_path / "custom"
    custom.mkdir()
    monkeypatch.setattr(playbook, "CUSTOM_DIR", custom)
    (custom / "legacy_live.yaml").write_text(
        "id: legacy_live\nname: Legacy live\nrequires_dynamic: true\nsafety_mode: assisted\n"
        "steps: [start the program, watch what it opens]\n", encoding="utf-8")
    assert playbook.requires_dynamic(playbook.get("legacy_live")["steps"]) is False
    monkeypatch.setattr(config, "SAFETY_MODE", "safe")
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        pid = c.post("/api/projects", json={"name": "legacy23"}).json()["id"]
        r = c.post("/api/playbooks/run", json={"session_id": pid, "playbook_id": "legacy_live"})
        assert r.status_code == 400 and "requires dynamic actions" in r.text
        listed = {p["id"]: p for p in c.get("/api/playbooks").json()["playbooks"]}
        assert listed["legacy_live"]["requires_dynamic"] is True


def test_saving_drops_the_retired_fields(tmp_path, monkeypatch):
    monkeypatch.setattr(playbook, "CUSTOM_DIR", tmp_path / "custom")
    rec = playbook.save_custom({"name": "Mine", "steps": ["x64dbg__SetBreakpoint"],
                                "safety_mode": "dangerous", "requires_dynamic": False,
                                "expected_outputs": ["r"], "min_validation": {"a": 1}})
    stored = (tmp_path / "custom" / "mine.yaml").read_text(encoding="utf-8")
    for field in playbook.RETIRED_FIELDS:
        assert field not in stored
    assert rec["requires_dynamic"] is True


def test_the_api_ignores_the_retired_fields_and_run_uses_the_derived_flag(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge.server import app
    monkeypatch.setattr(playbook, "CUSTOM_DIR", tmp_path / "custom")
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        r = c.post("/api/playbooks/custom", json={
            "name": "Api one", "steps": ["static_triage"], "safety_mode": "dangerous",
            "requires_dynamic": True, "expected_outputs": ["x"], "min_validation": {"a": 1}})
        assert r.status_code == 200, r.text
        body = r.json()["playbook"]
        assert not {"safety_mode", "expected_outputs", "min_validation"} & set(body)
        assert body["requires_dynamic"] is False
        summaries = {p["id"]: p for p in c.get("/api/playbooks").json()["playbooks"]}
        assert summaries["api_one"]["requires_dynamic"] is False
        assert "safety_mode" not in summaries["api_one"]
        # The derived flag is what the run route reads: refused in safe mode, with no turn.
        monkeypatch.setattr(config, "SAFETY_MODE", "safe")
        pid = c.post("/api/projects", json={"name": "pb23"}).json()["id"]
        r = c.post("/api/playbooks/run", json={"session_id": pid,
                                                "playbook_id": "dynamic_confirmation"})
        assert r.status_code == 400 and "requires dynamic actions" in r.text


def test_the_editor_has_no_safety_selector_and_the_label_is_read_only():
    assert 'id="pbSafety"' not in HTML and '<option value="dangerous">' not in HTML
    assert 'id="pbDynamic"' not in HTML
    for gone in ("#pbSafety", "#pbDynamic", "safety_mode:$(", "expected_outputs", "safetyModeLabel",
                 "SAFETY_LBL", "pb-safe", "pb-out"):
        assert gone not in APP, gone
    assert ".pb-safe" not in CSS and ".safe-dangerous" not in CSS
    assert '"playbooks.dynamic":"requires dynamic tools"' in APP
    # One loader and one runner: the earlier, overwritten copies are gone.
    assert APP.count("async function loadPlaybooks(") == 1
    assert APP.count("async function runPlaybook(") == 1
    assert "loadPlaybooks = async" not in APP and "runPlaybook = async" not in APP


# =========================================================================== 7. the SPA (node)
def _block(start: str) -> str:
    i = APP.index(start)
    if start.startswith(("function", "async function", "class")):
        return APP[i:APP.index("\n}\n", i) + 3]
    return APP[i:APP.index(";\n", i) + 2]


_USAGE = "\n".join(_block(s) for s in (
    "const ESC_MAP", "const esc =", "function fmtUsd(", "const USAGE_PROVIDER",
    "function usageName(", "function usageWho(", "function usageNum(", "function usageCalls(",
    "function usageModelsText(", "function usageCostText(", "function costLabel(",
    "function costBadgeParts(", "function usagePanelHtml(", "function runUsageText(",
    "function runFromReport(", "function pbDynamicLabel(",
)) + '\nconst t = (k) => ({"playbooks.dynamic": "requires dynamic tools"})[k] || k;\n'


def _node(script: str, base: str = _USAGE):
    res = subprocess.run([NODE, "-e", base + script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


@needs_node
def test_the_cost_badge_names_the_provider_that_answered():
    out = _node(r"""
const or = {calls:3, input_tokens:1200, output_tokens:30, estimated_cost_usd:0.0123,
  models:[{provider:"openrouter", model:"anthropic/claude-sonnet-4.5", calls:3}],
  latest:{provider:"openrouter", model:"anthropic/claude-sonnet-4.5"}, local_calls:0, unpriced_calls:0};
const loc = {calls:2, estimated_cost_usd:null, local_calls:2, unpriced_calls:0,
  models:[{provider:"local", model:"qwen3:8b", calls:2}], latest:{provider:"local", model:"qwen3:8b"}};
const mix = {calls:4, estimated_cost_usd:0.5, local_calls:0, unpriced_calls:1,
  models:[{provider:"anthropic", model:"claude-sonnet-4-5", calls:3}, {provider:"anthropic", model:"claude-x", calls:1}],
  latest:{provider:"anthropic", model:"claude-x"}};
process.stdout.write(JSON.stringify({
  or: costBadgeParts(or, {provider:"none", model:""}),
  loc: costBadgeParts(loc, {provider:"anthropic", model:"claude-sonnet-4-5"}),
  mix: costBadgeParts(mix, {}),
  none: costBadgeParts({}, {provider:"none", model:""}),
  noCalls: costBadgeParts({calls:0}, {provider:"local", model:"qwen3:8b"}),
  unknown: costBadgeParts({}, {}),
  note: costLabel({provider:"openrouter", model:"m", cost_note:"provider_reported"}),
}));
""")
    assert out["or"]["text"] == "OpenRouter · anthropic/claude-sonnet-4.5"
    assert out["or"]["cost"] == "$0.0123" and "1,200 input tokens" in out["or"]["title"]
    assert out["loc"]["text"] == "local · qwen3:8b"
    assert out["loc"]["cost"] == "2 calls, not priced" and "$0" not in out["loc"]["cost"]
    assert "2 calls on your own compute" in out["loc"]["title"]
    assert out["mix"]["text"] == "Anthropic · claude-x +1"
    assert out["mix"]["cost"] == "$0.5000 + 1 not priced"
    assert out["none"] == {"hidden": False, "text": "none", "cost": "",
                           "title": "No model is configured: no model call is made."}
    assert out["noCalls"]["text"] == "local · qwen3:8b" and out["noCalls"]["cost"] == ""
    assert out["unknown"]["hidden"] is True
    assert out["note"]["who"] == "OpenRouter · m" and out["note"]["how"] == "as reported by OpenRouter"
    assert "Claude" not in APP[APP.index("function costBadgeParts("):APP.index("function renderCostBadge(")]


@needs_node
def test_the_usage_panel_lists_the_lead_first_and_escapes():
    out = _node(r"""
const PAY = '"><img src=x onerror=alert(1)>';
const s = {calls:3, estimated_cost_usd:0.02, local_calls:1, unpriced_calls:0, by_role:{
  static:{calls:1, input_tokens:5, output_tokens:1, cache_creation_input_tokens:0, cache_read_input_tokens:0,
    estimated_cost_usd:null, local_calls:1, unpriced_calls:0, models:[{provider:"local", model:"q"+PAY, calls:1}]},
  lead:{calls:2, input_tokens:1000, output_tokens:20, cache_creation_input_tokens:3, cache_read_input_tokens:4,
    estimated_cost_usd:0.02, local_calls:0, unpriced_calls:0, models:[{provider:"anthropic", model:"claude-sonnet-4-5", calls:2}]},
  [PAY]:{calls:0, models:[]}}};
process.stdout.write(JSON.stringify({html: usagePanelHtml(s), empty: usagePanelHtml({})}));
""")
    html = out["html"]
    assert html.index(">lead<") < html.index(">static<")
    assert "Anthropic · claude-sonnet-4-5" in html and "3 / 4" in html and "$0.0200 estimated" in html
    assert "not priced (1 call on your own compute)" in html
    assert "<img" not in html and "&lt;img" in html            # the role name, escaped
    assert "local · qimgsrcxonerroralert1" in html               # the model id, cleaned
    assert "No model call recorded" in out["empty"]


@needs_node
def test_a_role_block_shows_model_tokens_and_cost_of_its_delegation():
    out = _node(r"""
const run = {};
runFromReport(run, {steps:8, models:[{provider:"openrouter", model:"anthropic/claude-sonnet-4.5", calls:8}],
  input_tokens:12345, output_tokens:2100, cache_creation_input_tokens:0, cache_read_input_tokens:50,
  estimated_cost_usd:0.0451, local_calls:0, unpriced_calls:0, summary:"done"});
const unpriced = {};
runFromReport(unpriced, {steps:2, models:[{provider:"anthropic", model:"claude-unreleased-9", calls:2}],
  input_tokens:1, output_tokens:1, estimated_cost_usd:null, unpriced_calls:2});
const old = {};
runFromReport(old, {steps:3, input_tokens:5, estimated_cost_usd:0.1, summary:"x"});
const zero = {};
runFromReport(zero, {steps:0, models:[]});
process.stdout.write(JSON.stringify({run: runUsageText(run.usage), unpriced: runUsageText(unpriced.usage),
  old: old.usage, zero: runUsageText(zero.usage)}));
""")
    assert out["run"] == ("OpenRouter · anthropic/claude-sonnet-4.5 · 8 model calls · 12,345 in / "
                          "2,100 out / 0 written / 50 read cache tokens · $0.0451 estimated")
    assert out["unpriced"].endswith("not priced (2 calls with no recorded price)")
    assert out["old"] is None, "a report from before this batch shows no guessed model"
    assert out["zero"] == "No model call recorded for this delegation."


def test_the_run_block_and_badge_are_wired():
    create = _block("function runCreate(")
    assert '<p class="run-usage" hidden></p>' in create
    paint = _block("function runPaint(")
    assert "runUsageText(run.usage)" in paint and "usage.textContent" in paint
    assert '<button id="costBadge" class="cost-badge" type="button" hidden' in HTML
    assert 'aria-controls="usagePanel"' in HTML and 'id="usagePanel"' in HTML
    assert "Claude <b>$0.0000</b>" not in HTML and "Anthropic API for this project" not in HTML
    assert "usageSummaryFromRows" not in APP, "one accounting path: the server's summary"
    model = _block("function renderModel(")
    assert 'provider==="none" ? ""' in model
    assert ':r.provider_resolved==="anthropic"?r.anthropic_model:""' in APP
    assert ".usage-panel{" in CSS and ".run-usage{" in CSS
    # Batch 29: a priced call adds no note to the stream (about 300 of them buried one team run);
    # its cost, with who answered and how the figure was made, is the usage panel's "Last call:"
    # line. The only note renderUsage can add is the fallback's, when no role block is live.
    # tests/test_ui_batch29.py runs this path: no addNote for a priced call, the line in the panel.
    note = _block("function renderUsage(")
    assert "estimated_cost_usd" not in note and "costLabel" not in note and "fmtUsd" not in note
    assert note.count("addNote(") == 1 and "else if(fbFrom) addNote(`Fallback used:" in note
    assert "usageLastCallText(last)" in _block("function usagePanelHtml(")
    last_line = _block("function usageLastCallText(")
    assert "`Last call: ${" in last_line and "costLabel(last)" in last_line


@needs_node
def test_the_playbook_label_is_derived_and_escaped():
    out = _node(r"""
process.stdout.write(JSON.stringify({dyn: pbDynamicLabel({requires_dynamic:true}),
  stat: pbDynamicLabel({requires_dynamic:false}), none: pbDynamicLabel(null)}));
""")
    assert "requires dynamic tools" in out["dyn"] and 'class="pb-dyn"' in out["dyn"]
    assert out["stat"] == "" and out["none"] == ""


_THEME = APP[APP.index("/* ---------- theme ----------"):APP.index('const stream = $("#stream");')]


def _theme_run(stored: str | None, dark_now: bool, script: str):
    harness = r"""
const listeners = [];
const mq = {matches: %s, addEventListener(k, f){ listeners.push(f); }};
const window = {matchMedia(q){ if(q !== "(prefers-color-scheme: dark)") throw new Error(q); return mq; }};
const store = {%s};
const localStorage = {getItem(k){ return k in store ? store[k] : null; }, setItem(k, v){ store[k] = v; }};
const attrs = {};
const document = {documentElement: {setAttribute(k, v){ attrs[k] = v; }, getAttribute(k){ return attrs[k]; }}};
const btn = {innerHTML: "", title: "", a: {}, setAttribute(k, v){ this.a[k] = v; }, getAttribute(k){ return this.a[k]; }};
const $ = (s) => s === "#themeToggle" ? btn : null;
function icon(name){ return "<" + name + ">"; }
""" % ("true" if dark_now else "false",
       "" if stored is None else f'"reforge-theme": {json.dumps(stored)}')
    res = subprocess.run([NODE, "-e", harness + _THEME + script], capture_output=True, text=True,
                         timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


@needs_node
def test_the_system_theme_follows_the_computer_live():
    out = _theme_run("system", True, r"""
const seen = [attrs["data-theme"]];
applyTheme(themePref);
const label = btn.getAttribute("aria-label"), ic = btn.innerHTML;
mq.matches = false; listeners.forEach(f => f());
seen.push(attrs["data-theme"]);
mq.matches = true; listeners.forEach(f => f());
seen.push(attrs["data-theme"]);
process.stdout.write(JSON.stringify({seen, label, ic, pref: themePref, n: listeners.length}));
""")
    assert out["seen"] == ["dark", "light", "dark"]
    assert out["pref"] == "system" and out["n"] == 1
    assert out["label"].startswith("Theme: system") and out["ic"] == "<monitor>"


@needs_node
def test_a_chosen_theme_ignores_the_computer_and_the_toggle_cycles():
    out = _theme_run("light", True, r"""
const seen = [attrs["data-theme"]];
mq.matches = false; listeners.forEach(f => f());
mq.matches = true; listeners.forEach(f => f());
seen.push(attrs["data-theme"]);
const prefs = [];
for(let i = 0; i < 3; i++){ toggleTheme(); prefs.push([themePref, store["reforge-theme"], attrs["data-theme"]]); }
process.stdout.write(JSON.stringify({seen, prefs}));
""")
    assert out["seen"] == ["light", "light"]
    assert out["prefs"] == [["system", "system", "dark"], ["dark", "dark", "dark"],
                            ["light", "light", "light"]]
    fresh = _theme_run(None, False, 'process.stdout.write(JSON.stringify(attrs));')
    assert fresh == {"data-theme": "dark"}, "nothing stored: the dark working theme, as before"
    junk = _theme_run("pink", False, 'process.stdout.write(JSON.stringify([themePref, attrs]));')
    assert junk == ["dark", {"data-theme": "dark"}]


def test_the_theme_keeps_the_tokens_and_the_csp():
    assert 'id="i-monitor"' in HTML
    assert ":root[data-theme=\"system\"]" not in CSS, "system resolves to the two token sets"
    assert "matchMedia(\"(prefers-color-scheme: dark)\")" in _THEME
    assert "Change theme" in PALETTE and "Toggle theme" not in PALETTE
    assert "<script>" not in HTML.replace("<script src=", "") and " style=" not in HTML
    assert not re.search(r"\son[a-z]+=", HTML)
