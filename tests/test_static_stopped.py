"""Batch 19 review, MUST 1: a stopped static pass never reads as "analysed, nothing found".

`static_analysis.analyze_bounded` stops a pass at its deadline or memory cap and returns no
findings with a coverage gap. Before this fix the project then read as a clean result: the
agent set `static_done` either way, `assessment.risk` gave NONE ("Static analysis completed and
recorded no vulnerability"), the artifact overview and the binary heuristics showed 0 findings
with no error, and the report said nothing (review PoC: a 256 MB padded PE stopped by a lowered
cap had 0 findings; uncapped, the same file has 10). These tests pin each consumer: the session
records why (`static_stopped`, persisted), the risk is UNKNOWN, the report and readiness state
the coverage limit, and the overview, the heuristics and the static job say the file was not
analysed.
"""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from benchmarks import corpus
from reforge import agent, assessment, report_pt, static_analysis
from reforge.session import Session

ROOT = Path(__file__).resolve().parent.parent
STOPPED = "did not finish within 600 s and was stopped"


def _binary(tmp_path: Path, name: str = "pe_vulnerable_components.exe") -> str:
    fixture = next(f for f in corpus.fixtures() if f.name == name)
    return str(fixture.write(tmp_path))


def _hang_worker(tmp_path: Path) -> str:
    script = tmp_path / "hang_worker.py"
    script.write_text(
        "import sys, time\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        "from reforge import _static_worker, static_analysis\n"
        "def hang(path):\n"
        "    while True:\n"
        "        time.sleep(1)\n"
        "static_analysis.analyze = hang\n"
        "_static_worker.main()\n", encoding="utf-8")
    return str(script)


@pytest.fixture(autouse=True)
def _fresh_results():
    static_analysis._RESULTS.clear()
    yield
    static_analysis._RESULTS.clear()


@pytest.fixture
def stopped_pass(monkeypatch):
    """Every bounded pass is stopped at its deadline (the gap result the real one returns)."""
    monkeypatch.setattr(static_analysis, "analyze_bounded",
                        lambda path, **_: static_analysis._gap_result(path, "timeout", 600, 4096))


def _stopped_session(tmp_path) -> Session:
    s = Session(name="stopped")
    s.target_path = _binary(tmp_path)
    asyncio.run(agent._ensure_static(s))
    return s


# --------------------------------------------------------------------------- the session
def test_the_session_records_why_the_pass_did_not_complete_and_keeps_it(tmp_path, stopped_pass):
    s = _stopped_session(tmp_path)
    assert s.static_done
    assert s.static_stopped and STOPPED in s.static_stopped
    again = Session.from_dict(s.to_dict())
    assert again.static_stopped == s.static_stopped


def test_a_finished_pass_records_nothing_stopped(tmp_path, monkeypatch):
    res = static_analysis.analyze(_binary(tmp_path))
    monkeypatch.setattr(static_analysis, "analyze_bounded", lambda path, **_: res)
    s = Session(name="done")
    s.static_stopped = "left over from an earlier target"
    s.target_path = _binary(tmp_path)
    asyncio.run(agent._ensure_static(s))
    assert s.static_done and s.static_stopped is None


def test_a_failed_pass_is_incomplete_too_and_names_no_path(tmp_path):
    s = Session(name="failed")
    s.target_path = str(tmp_path / "gone.exe")
    asyncio.run(agent._ensure_static(s))
    assert s.static_done and s.static_stopped == "failed before reading the file"
    assert assessment.snapshot(s)["risk"]["band"] == "UNKNOWN"
    assert str(tmp_path) not in " ".join(report_pt.report_view(s)["coverage_limits"])


# --------------------------------------------------------------------------- the risk
def test_the_risk_of_a_stopped_pass_is_unknown_never_none():
    out = assessment.risk([], [], analyzed=True, incomplete=STOPPED)
    assert out["band"] == "UNKNOWN" and out["potential_band"] == "UNKNOWN"
    assert "did not complete" in out["basis"] and STOPPED in out["basis"]
    assert "recorded no vulnerability" not in out["basis"]
    # The control: a finished pass with nothing found is NONE, as before.
    assert assessment.risk([], [], analyzed=True)["band"] == "NONE"


def test_unconfirmed_candidates_with_a_stopped_pass_are_not_none_either():
    lead = {"title": "Stack overflow", "status": "TENTATIVE", "severity": "HIGH",
            "potential_severity": "HIGH"}
    plain = assessment.risk([lead], [])
    assert plain["band"] == "NONE"
    out = assessment.risk([lead], [], incomplete=STOPPED)
    assert out["band"] == "UNKNOWN" and out["potential_band"] == plain["potential_band"]
    assert out["basis"].startswith(plain["basis"]) and "did not complete" in out["basis"]


def test_the_dashboard_risk_of_a_stopped_pass_is_unknown(tmp_path, stopped_pass):
    snap = assessment.snapshot(_stopped_session(tmp_path))
    assert snap["risk"]["band"] == "UNKNOWN"
    assert "did not complete" in snap["risk"]["basis"]


def test_the_next_actions_ask_to_repeat_or_replace_a_stopped_pass(tmp_path, stopped_pass):
    actions = assessment.snapshot(_stopped_session(tmp_path))["next_actions"]
    first = next(a for a in actions if a["key"] == "static_incomplete")
    assert first["priority"] == "p0" and STOPPED in first["detail"]
    clean = Session(name="clean")
    clean.target_path, clean.static_done = "x.exe", True
    assert not any(a["key"] == "static_incomplete"
                   for a in assessment.snapshot(clean)["next_actions"])


# --------------------------------------------------------------------------- the report
def test_the_report_states_the_stopped_pass_as_a_coverage_limit(tmp_path, stopped_pass):
    s = _stopped_session(tmp_path)
    limits = report_pt.report_view(s)["coverage_limits"]
    assert limits and limits[0].startswith("the offline static pass did not complete")
    assert STOPPED in limits[0]
    body = report_pt._deterministic(s)
    assert "this is not a clean result" in body
    assert "The offline static pass did not complete" in body


def test_readiness_names_the_coverage_limit_of_a_stopped_pass(tmp_path, stopped_pass):
    from reforge import readiness

    s = _stopped_session(tmp_path)
    rv = report_pt.report_view(s)
    ready = readiness.compute(s, rv)
    assert ready["counts"]["by_kind"].get("coverage_limit") == 1, ready["counts"]
    assert ready["state"] != "ready"


def test_a_finished_pass_adds_no_static_coverage_limit(tmp_path):
    s = Session(name="clean")
    s.static_done = True
    assert report_pt.static_pass_limits(s) == []
    assert not report_pt.report_view(s)["coverage_limits"]


def test_the_memo_key_moves_when_the_pass_is_stopped():
    from reforge import readiness

    s = Session(name="memo")
    s.static_done = True
    before = readiness.view_key(s)
    s.static_stopped = STOPPED
    assert readiness.view_key(s) != before


# --------------------------------------------------------------------------- the other callers
def test_the_overview_and_the_heuristics_say_the_file_was_not_analysed(tmp_path, monkeypatch):
    """The review's PoC with a hang in place of the 256 MB file: a real child, killed at a 1 s
    deadline, and neither caller shows "0 findings"."""
    from reforge import artifact_overview, heuristics

    monkeypatch.setattr(static_analysis, "_WORKER", _hang_worker(tmp_path))
    monkeypatch.setattr(static_analysis, "limits", lambda: (1, 0))
    path = _binary(tmp_path)
    ov = artifact_overview.overview_binary(path)
    assert ov["stopped"] == "timeout"
    assert "did not finish within 1 s" in ov["error"] and "not a clean result" in ov["error"]
    assert "headline" not in ov
    he = heuristics.analyze_binary(path)
    assert he["stopped"] == "timeout" and he["findings"] == []
    assert "did not finish within 1 s" in he["error"]
    assert not static_analysis._CHILDREN


def test_a_finished_pass_gives_the_overview_and_heuristics_no_error(tmp_path):
    from reforge import artifact_overview, heuristics

    path = _binary(tmp_path)
    assert "error" not in artifact_overview.overview_binary(path)
    assert "error" not in heuristics.analyze_binary(path)


def test_the_static_job_says_its_pass_was_stopped(tmp_path, stopped_pass, monkeypatch):
    from reforge import jobs
    from reforge.job_manager import manager

    s = Session(name="job")
    s.target_path = _binary(tmp_path)

    class Store:
        def get(self, sid):
            return s

    monkeypatch.setattr(jobs, "_registered", False)
    monkeypatch.setattr(manager, "_handlers", dict(manager._handlers))
    jobs.ensure_registered(Store(), None, None)
    out = asyncio.run(manager._handlers["static_analysis"](None, session_id=s.id))
    assert out["findings"] == 0 and STOPPED in out["stopped"]


def test_stopped_note_is_empty_for_a_finished_pass():
    assert static_analysis.stopped_note({"findings": []}) == ""
    assert static_analysis.stopped_note(None) == ""  # type: ignore[arg-type]
