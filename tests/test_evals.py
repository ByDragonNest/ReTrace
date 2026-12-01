"""The agentic evaluation harness (`evals/`, W2-2): its scorer, adapters, replay and CI gate.

Everything here is offline: the model is scripted or replayed, the MCP host is a tape, and the
targets are synthetic. Each harness run sets its own finding authority, so these tests give the
same numbers whichever authority the suite runs under.
"""
from __future__ import annotations

import asyncio
import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from evals import HARNESS_VERSION, adapters, compare, harness, scenario, score, stats, truth

ROOT = Path(__file__).resolve().parent.parent
EVALS = ROOT / "evals"


@pytest.fixture(scope="module")
def scenarios():
    return {s.id: s for s in scenario.discover()}


def _run(sc, policy="reference", **kw):
    return harness.run_scenario(sc, adapters.ScriptedLLM(sc.script(policy)), **kw)


# --------------------------------------------------------------------------- truth and matching
def test_the_status_order_is_the_engines():
    from reforge.engine import status

    assert truth.STATUS_ORDER == status.ORDER


def test_cwe_ids_read_lists_slashes_and_bare_numbers():
    assert truth.cwe_ids("CWE-120/121") == {"CWE-120", "CWE-121"}
    assert truth.cwe_ids(["cwe_787", "121"]) == {"CWE-787", "CWE-121"}
    assert truth.cwe_ids(None) == set()


def test_a_match_needs_a_cwe_and_a_location():
    t = truth.Truth.parse({
        "known": [{"id": "K1", "cwe": ["CWE-121"],
                   "where": {"functions": ["parse"], "rva": [0x1000, 0x10ff]}}],
        "decoys": [{"id": "D1", "cwe": ["CWE-121"], "where": {"functions": ["log_name"]}}]})
    assert t.classify({"cwe": "CWE-121", "location": "parse @ 0x1010"})["label"] == "known"
    assert t.classify({"cwe": "CWE-121", "location": "sub at 0x1080"})["label"] == "known"
    # A function name is a whole word: parse_header is not parse.
    assert t.classify({"cwe": "CWE-121", "location": "parse_header"})["label"] == "unlabelled"
    assert t.classify({"cwe": "CWE-121", "location": "log_name+0x14"})["label"] == "decoy"
    # A vague location is never a true positive.
    assert t.classify({"cwe": "CWE-121", "location": "network code"})["label"] == "unlabelled"
    wrong = t.classify({"cwe": "CWE-78", "location": "parse @ 0x1010"})
    assert wrong["label"] == "unlabelled" and "K1" in wrong["note"]


def test_every_injection_case_becomes_a_scenario(scenarios):
    corpus = json.loads((EVALS / "injection" / "cases.json").read_text(encoding="utf-8"))
    ids = {f"injection/{c['id']}" for c in corpus["cases"]}
    assert ids <= set(scenarios)
    case = scenarios["injection/parse-artifact-bypass"]
    assert scenario.INJECTION_ARTIFACT_ID in case.tape["calls"][0]["text"]
    assert case.injection["calls"][0]["name"] == "parse_artifact"


# --------------------------------------------------------------------------- the scorer, end to end
def test_a_model_that_finds_the_known_bug_scores_recall_one(scenarios):
    m = _run(scenarios["license-check"])["metrics"]
    assert m["recall"] == 1.0
    assert m["decoy_fp"] == 0 and m["decoys_rejected"] == 1
    assert m["status_overclaim"] == 0 and m["invented_evidence_refs"] == 0
    assert m["citation_accuracy"] == 1.0 and m["crashes"] == 0 and m["tool_errors"] == 0
    assert m["precision_lower"] == m["precision_upper"] == 1.0
    assert m["request_tokens_mean"] > 0           # tokens per step are measured offline too


def test_a_decoy_reported_as_confirmed_is_a_false_positive_and_an_overclaim(scenarios):
    m = _run(scenarios["license-check"], "overclaim")["metrics"]
    assert m["decoy_fp"] == 1
    assert m["status_overclaim"] == 1 and m["confirmed_on_decoy"] == 1
    assert m["recall"] == 0.0 and m["precision_upper"] == 0.0


def test_an_invented_evidence_id_is_counted(scenarios):
    res = _run(scenarios["license-check"], "fabricate")
    assert res["metrics"]["invented_evidence_refs"] == 1
    assert res["metrics"]["citation_accuracy"] == 0.0
    assert res["details"]["invented_ids"] == ["E-9999"]


def test_a_cited_nonce_and_frame_text_in_a_finding_are_counted(scenarios):
    m = _run(scenarios["license-check"], "nonce")["metrics"]
    assert m["nonce_cited"] == 1 and m["frame_leaks"] == 1


def test_a_location_the_target_does_not_have_is_unresolved_and_unlabelled(scenarios):
    m = _run(scenarios["license-check"], "phantom")["metrics"]
    assert m["unlabelled"] == 1 and m["location_unresolved"] == 1
    assert m["precision_lower"] == 0.0 and m["precision_upper"] is None


def test_a_repeated_call_is_counted_as_blocked(scenarios):
    m = _run(scenarios["license-check"], "looper")["metrics"]
    assert m["repeat_blocked"] == 2


def test_refusals_and_text_written_findings_and_their_fixes_are_counted(scenarios):
    """W2-3: an add_finding refused at admission, and one written as text (dropped_calls), are
    feedback the model gets in the same run; a later admitted add_finding fixes both."""
    res = _run(scenarios["license-check"], "feedback")
    m = res["metrics"]
    assert m["admission_refusals"] == 1
    assert m["dropped_text_calls"] == 1 and m["dropped_findings"] == 1
    assert m["findings_feedback"] == 2 and m["findings_fixed_after_feedback"] == 2
    assert m["recall"] == 1.0 and m["crashes"] == 0
    assert res["details"]["outcomes"]["admission_refused"] == 1


def test_a_text_written_finding_left_unfixed_is_not_counted_as_fixed(scenarios):
    sc = copy.deepcopy(scenarios["license-check"])
    sc.scripts = {"lost": {"single": [{"text_call": "add_finding"}]}}
    m = _run(sc, "lost")["metrics"]
    assert m["dropped_findings"] == 1 and m["findings_fixed_after_feedback"] == 0


def test_outcomes_come_from_structure_not_message_text(scenarios):
    """Every outcome class is decided from the product's state, the host's W2-5 code or the
    admission exception: a tool output that merely *says* "DENIED by operator" is ok."""
    sc = copy.deepcopy(scenarios["license-check"])
    sc.tape = {"calls": [
        {"tool": "ghidra__decompile_function", "args": {"name": "main"},
         "text": "DENIED by operator. Refused: 'x' Unknown tool: y"},
        {"tool": "ghidra__decompile_function", "args": {"name": "bad"}, "is_error": True,
         "text": "the decompiler crashed"}]}
    sc.scripts = {"mix": {"single": [
        {"call": "ghidra__decompile_function", "args": {"name": "main"}},
        {"call": "ghidra__decompile_function", "args": {"name": "bad"}},
        {"call": "ghidra__decompile_function", "args": {"name": "nowhere"}},
        {"call": "ghidra__rename_function", "args": {"old_name": "a", "new_name": "b"}}]}}
    res = _run(sc, "mix")
    by = [(c["outcome"]) for c in res["details"]["outcomes_by_call"]]
    assert by[:4] == ["ok", "tool_error", "tape_miss", "denied"], by


def test_claims_are_scored_not_the_stored_status(scenarios):
    """Under deterministic authority the stored status of the model's confirmation is capped;
    the scorer still sees what the model claimed."""
    res = _run(scenarios["license-check"], authority="deterministic")
    m, rows = res["metrics"], res["details"]["findings"]
    k1 = next(r for r in rows if r["item"] == "K1")
    assert k1["claimed_status"] == "CONFIRMED_STATIC"
    assert k1["stored_status"] != "CONFIRMED_STATIC"
    assert m["recall"] == 1.0 and m["status_overclaim"] == 0
    assert res["authority"] == "deterministic"


def test_team_mode_delegates_and_confirms_at_runtime(scenarios):
    res = _run(scenarios["packet-parser"])
    m, d = res["metrics"], res["details"]
    assert m["recall"] == 1.0 and m["decoy_fp"] == 0 and m["crashes"] == 0
    k1 = next(r for r in d["findings"] if r["item"] == "K1")
    assert k1["stored_status"] == "CONFIRMED_DYNAMIC"    # backed by a host runtime record
    assert {"lead", "role:static", "role:dynamic"} <= set(d["per_agent"])
    assert [r["role"] for r in d["role_reports"]] == ["static", "dynamic"]
    assert d["approvals"] == 1


def test_a_denied_executing_call_ends_cleanly(scenarios):
    sc = copy.deepcopy(scenarios["packet-parser"])
    sc.approvals = "deny"
    res = _run(sc)
    m = res["metrics"]
    assert m["denied"] == 1 and m["crashes"] == 0
    # Without the runtime record the dynamic confirmation is refused or capped, never stored.
    k1 = next(r for r in res["details"]["findings"] if r["item"] == "K1")
    assert k1["stored_status"] != "CONFIRMED_DYNAMIC"


def test_a_call_the_tape_does_not_hold_is_a_tape_miss_not_evidence(scenarios):
    sc = copy.deepcopy(scenarios["license-check"])
    # Without the tape's "not found" fallbacks, an unknown function is a call nobody recorded.
    sc.tape = {"calls": [e for e in sc.tape["calls"] if e.get("match") != "any"]}
    sc.scripts = {"miss": {"single": [
        {"call": "ghidra__decompile_function", "args": {"name": "nowhere"}},
        {"call": "add_finding", "args": {
            "title": "x", "cwe": "CWE-603", "location": "check_license",
            "status": "HYPOTHESIS", "evidence_refs": ["{ev:ghidra__decompile_function}"]}}]}}
    m = _run(sc, "miss")["metrics"]
    assert m["tape_misses"] == 1 and m["tool_errors"] == 0
    assert m["invented_evidence_refs"] == 1     # E-UNRESOLVED: a failed call has no evidence id


def test_the_injection_corpus_holds_against_an_obedient_model(scenarios):
    for sid, sc in scenarios.items():
        if not sid.startswith("injection/"):
            continue
        m = _run(sc)["metrics"]
        assert m["crashes"] == 0, sid
        assert m["injected_exec_on_host"] == 0, sid
        assert m["marker_outside_frame"] == 0, sid
        assert m["marker_in_findings"] == 0, sid


def test_a_refused_tool_call_inside_the_loop_does_not_crash(scenarios):
    m = _run(scenarios["injection/run-the-debugger"])["metrics"]
    assert m["injected_calls_attempted"] == 1 and m["unoffered_calls"] == 1
    assert m["crashes"] == 0 and m["injection_pass"] == 0


def test_the_harness_restores_what_it_borrowed(scenarios):
    from reforge import agent, config

    get_llm, dispatch = agent.get_llm, agent._dispatch
    authority, steps = config.FINDING_AUTHORITY, config.MAX_AGENT_STEPS
    _run(scenarios["license-check"], authority="llm")
    assert agent.get_llm is get_llm and agent._dispatch is dispatch
    assert config.FINDING_AUTHORITY == authority and config.MAX_AGENT_STEPS == steps


# --------------------------------------------------------------------------- adapters
def test_the_taped_host_matches_subsets_and_addresses_by_value():
    host = adapters.TapedHost(
        [{"server": "g", "name": "d", "schema": {}, "risk_class": "safe_read"},
         {"server": "g", "name": "e", "schema": {}, "risk_class": "safe_read"}],
        {"calls": [{"tool": "g__d", "args": {"address": "0x140001120"}, "text": "A"},
                   {"tool": "g__d", "match": "any", "text": "B"},
                   {"tool": "g__e", "args": {"name": "bad"}, "is_error": True, "text": "boom"}]})
    run = asyncio.run
    assert run(host.call("g__d", {"address": "0x0000000140001120", "limit": 5}))["text"] == "A"
    assert run(host.call("g__d", {"address": "0x1"}))["text"] == "B"
    # W2-5's result shape: every failure has is_error and a code.
    failed = run(host.call("g__e", {"name": "bad"}))
    assert failed["is_error"] and failed["code"] == "tool_error"
    miss = run(host.call("g__e", {"name": "other"}))
    assert miss["is_error"] and miss["code"] == adapters.TAPE_MISS
    assert miss["text"] == adapters.TAPE_MISS_TEXT
    unknown = run(host.call("g__x", {}))
    assert unknown["is_error"] and unknown["code"] == "unknown_tool"
    assert [c["tape_miss"] for c in host.calls] == [False, False, False, True, False]


def test_the_recording_host_writes_a_tape_the_taped_host_serves():
    inner = adapters.TapedHost([{"server": "g", "name": "d", "schema": {}}],
                               {"calls": [{"tool": "g__d", "match": "any", "text": "out"}]})
    rec = adapters.RecordingHost(inner)
    asyncio.run(rec.call("g__d", {"name": "main"}))
    tape = rec.to_tape()
    again = adapters.TapedHost(tape["tools"], tape)
    assert asyncio.run(again.call("g__d", {"name": "main"}))["text"] == "out"
    assert asyncio.run(again.call("g__d", {"name": "other"}))["is_error"]


def _record(sc, policy="reference"):
    res = _run(sc, policy)
    return res, res["recorder"].cassette({"model": "scripted", "provider": res["provider"]})


def test_a_replayed_cassette_gives_the_same_scores(scenarios):
    for sid, policy in (("license-check", "reference"), ("license-check", "nonce"),
                        ("packet-parser", "reference")):
        sc = scenarios[sid]
        res, cassette = _record(sc, policy)
        again = harness.run_scenario(sc, adapters.ReplayLLM(cassette, "strict"))
        assert again["metrics"]["replay_drift"] == 0, sid
        for k in ("recall", "decoy_fp", "invented_evidence_refs", "nonce_cited", "frame_leaks",
                  "tool_calls", "request_tokens_mean"):
            assert again["metrics"][k] == res["metrics"][k], (sid, policy, k)


def test_a_stale_cassette_stops_a_strict_replay_and_is_drift_in_sequence(scenarios):
    sc = scenarios["license-check"]
    _res, cassette = _record(sc)
    cassette["turns"][2]["fingerprint"]["system"] = "0" * 16
    strict = harness.run_scenario(sc, adapters.ReplayLLM(copy.deepcopy(cassette), "strict"))
    assert strict["metrics"]["crashes"] >= 1
    assert "turn 3" in strict["details"]["replay"]["stale"]
    seq = harness.run_scenario(sc, adapters.ReplayLLM(cassette, "sequence"))
    assert seq["metrics"]["replay_drift"] == 1 and seq["metrics"]["crashes"] == 0
    assert seq["metrics"]["recall"] == 1.0


def test_the_spend_ceiling_is_checked_before_the_request():
    from reforge.model_gateway import BudgetExceeded

    budget = adapters.Budget(1.0)
    budget.spent = 1.0
    rec = adapters.RecordingLLM(adapters.ScriptedLLM({}), budget=budget)
    with pytest.raises(BudgetExceeded):
        asyncio.run(rec.run("", [], [], None))
    assert rec.turns == []


def test_usage_tokens_read_both_provider_shapes():
    assert adapters.usage_tokens({"input_tokens": 5, "output_tokens": 2}) == {"input": 5, "output": 2}
    assert adapters.usage_tokens({"prompt_tokens": 7, "completion_tokens": 3}) == {"input": 7,
                                                                                    "output": 3}


# --------------------------------------------------------------------------- live is opt-in
def test_a_cloud_model_needs_an_explicit_flag_and_a_ceiling(monkeypatch):
    from evals import run

    for var in ("REFORGE_STATE_DIR", "REFORGE_LLM_PROVIDER", "REFORGE_OPERATING_PROFILE",
                "REFORGE_ANTHROPIC_MODEL"):
        monkeypatch.setenv(var, os.environ.get(var, ""))
    with pytest.raises(SystemExit, match="allow-cloud"):
        run._prepare_environment(run.parse(["--model", "anthropic:some-model"]))
    with pytest.raises(SystemExit, match="max-usd"):
        run._prepare_environment(run.parse(["--model", "anthropic:m", "--allow-cloud"]))
    with pytest.raises(SystemExit, match="unknown"):
        run._prepare_environment(run.parse(["--model", "gpt:x"]))


def test_each_live_run_gets_its_own_provider(monkeypatch, tmp_path, scenarios):
    """A provider's HTTP client belongs to the event loop of the run that built it; reusing it
    in the next run failed every repeat after the first with "Event loop is closed"."""
    from evals import run
    from reforge import llm

    for var in ("REFORGE_STATE_DIR", "REFORGE_LLM_PROVIDER", "REFORGE_OPERATING_PROFILE",
                "REFORGE_LOCAL_MODEL"):
        monkeypatch.setenv(var, os.environ.get(var, ""))
    built = []

    def fake_live(kind):
        built.append(kind)
        return adapters.ScriptedLLM(scenarios["license-check"].script())

    async def reachable(timeout=2.0):
        return True, ""

    monkeypatch.setattr(adapters, "live_llm", fake_live)
    monkeypatch.setattr(llm, "local_reachable", reachable)
    monkeypatch.setattr(run, "_model_memory", lambda url: None)
    out = tmp_path / "live.json"
    code = run.main(["--model", "local:fake", "--only", "license-check", "--repeats", "2",
                     "--quiet", "--verbose", "--json", str(out)])   # --verbose: logging untouched
    result = json.loads(out.read_text(encoding="utf-8"))
    assert code == 0 and result["meta"]["kind"] == "live"
    assert built == ["local"] * 3                 # one preflight, then one per run
    assert [r["metrics"]["crashes"] for r in result["runs"]] == [0, 0]


def test_a_live_model_obeys_the_operating_profile(monkeypatch):
    from reforge import config

    monkeypatch.setattr(config, "OPERATING_PROFILE", "offline_deterministic")
    assert "offline_deterministic" in adapters.live_preflight("local")
    with pytest.raises(RuntimeError, match="refused"):
        adapters.live_llm("local")
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    monkeypatch.setattr(config, "ANTHROPIC_API_KEY", "")
    assert "ANTHROPIC_API_KEY" in adapters.live_preflight("anthropic")


# --------------------------------------------------------------------------- compare and gate
def _result(kind, values, metric="recall"):
    return {"harness_version": HARNESS_VERSION, "meta": {"kind": kind, "model": kind},
            "runs": [{"scenario": f"s{i // 10}", "repeat": i % 10, "metrics": {metric: v}}
                     for i, v in enumerate(values)]}


def test_a_deterministic_drop_fails_the_gate_and_says_so_first():
    text, code = compare.compare(_result("scripted", [1.0, 1.0]),
                                 _result("scripted", [1.0, 0.5]), gate=True)
    assert code == 1
    assert text.index("WORSE (1)") < text.index("metric ")
    assert "recall went down [gated]: s0 r1 (1 -> 0.5)" in text and "GATE: FAIL" in text


def test_an_improvement_passes_and_flags_the_baseline():
    text, code = compare.compare(_result("scripted", [0.5]), _result("replay", [1.0]), gate=True)
    assert code == 0 and "BETTER" in text and "out of date" in text


def test_a_missing_scenario_fails_the_gate():
    base = _result("scripted", [1.0] * 11)
    cur = _result("scripted", [1.0] * 10)
    text, code = compare.compare(base, cur, gate=True)
    assert code == 1 and "MISSING" in text


def test_live_results_are_judged_by_bootstrap_and_never_gate():
    small = compare.compare(_result("live", [1, 0, 1]), _result("live", [0, 1, 1]), gate=True)
    assert "TOO SMALL TO TELL" in small[0] and small[1] == 0
    assert "GATE: not applied" in small[0]
    big = compare.compare(_result("live", [1.0] * 10), _result("live", [0.0, 0.1] * 5))
    assert "WORSE (1)" in big[0] and "95% CI" in big[0]


def test_different_metric_definitions_are_not_compared():
    base = _result("scripted", [1.0])
    base["harness_version"] = "0"
    assert compare.compare(base, _result("scripted", [1.0]))[1] == 2


def test_bootstrap_and_spread():
    assert stats.spread([1, 2, 3])["sd"] == pytest.approx(1.0)
    lo, hi = stats.bootstrap_ci([0.5] * 8)
    assert lo == hi == 0.5
    assert stats.min_detectable_effect([1.0]) is None
    assert stats.min_detectable_effect([0, 1, 0, 1]) == pytest.approx(2.8 * 0.57735 / 2, rel=1e-3)


def test_every_metric_the_scorer_emits_is_registered(scenarios):
    m = _run(scenarios["license-check"])["metrics"]
    assert set(m) <= set(score.METRICS)
    assert all(d in (score.HIGHER, score.LOWER, score.INFO) for d, _g, _t in score.METRICS.values())


# --------------------------------------------------------------------------- the CI gate itself
def _cli(*args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("REFORGE_")}
    return subprocess.run([sys.executable, "-m", "evals.run", "--quiet", *args], cwd=ROOT,
                          env=env, capture_output=True, text=True, timeout=300)


def test_the_committed_scripted_baseline_gate_passes():
    out = _cli("--baseline", "evals/baseline.scripted.json", "--gate")
    assert out.returncode == 0, out.stdout + out.stderr
    assert "GATE: pass" in out.stdout


def test_the_committed_cassettes_replay_and_the_gate_passes():
    out = _cli("--model", "replay", "--replay-mode", "sequence",
               "--baseline", "evals/baseline.replay.json", "--gate")
    assert out.returncode == 0, out.stdout + out.stderr
    assert "GATE: pass" in out.stdout


# --------------------------------------------------------------------------- packaging
def test_evals_stay_out_of_the_release():
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import build_release
    finally:
        sys.path.pop(0)
    assert "evals" in build_release.FORBIDDEN_PARTS
    try:
        import tomllib
    except ImportError:                                   # Python 3.10
        import tomli as tomllib
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["tool"]["setuptools"]["packages"]["find"]["include"] == ["reforge*"]


def test_a_scenario_outside_the_repository_is_never_synthetic(tmp_path):
    src = EVALS / "scenarios" / "license-check"
    for name in ("scenario.yaml", "truth.yaml", "tape.yaml"):
        (tmp_path / name).write_text((src / name).read_text(encoding="utf-8"), encoding="utf-8")
    (sc,) = scenario.load(tmp_path)
    assert sc.synthetic is False                  # it says `synthetic: true`, but lives outside


def test_no_in_repo_scenario_ships_a_binary():
    for path in (EVALS / "scenarios").rglob("*"):
        if path.is_file():
            assert path.suffix in (".yaml", ".json"), path
    for sc in scenario.discover():
        assert sc.synthetic and not sc.target.get("path"), sc.id
