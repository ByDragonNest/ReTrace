"""P2-3 (batch 19): the offline static pass runs in a child process with a deadline (T-2).

`static_analysis.analyze_bounded` is the one entry point of the five callers. These tests pin:
the child's answer is the in-process result, byte for byte, on the benchmark corpus; a hang is
killed at the deadline; a crash, an oversize or a malformed answer, the memory cap and the CPU
limit each become a coverage gap rather than an exception or a stuck thread; the child has no
credential in its environment, runs isolated and exits when its parent goes away; and every
caller goes through the bounded entry point.

The hang, the crash and the bad answers come from a fake worker script that wraps the real one
(`static_analysis._WORKER` pointed at it): production code has no test hook.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from benchmarks import corpus
from reforge import _static_worker, static_analysis

ROOT = Path(__file__).resolve().parent.parent
POSIX = os.name == "posix"


def _binary(tmp_path: Path, name: str = "pe_vulnerable_components.exe") -> str:
    fixture = next(f for f in corpus.fixtures() if f.name == name)
    return str(fixture.write(tmp_path))


def _fake_worker(tmp_path: Path, body: str, name: str = "fake_worker.py") -> str:
    """A worker script that imports the real one, changes what `body` says, and runs it."""
    script = tmp_path / name
    script.write_text(
        "import os, sys, time\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        "from reforge import _static_worker, static_analysis\n"
        f"{body}\n"
        "_static_worker.main()\n", encoding="utf-8")
    return str(script)


def _raw_worker(tmp_path: Path, payload: bytes) -> str:
    """A worker script that answers `payload` whatever it is asked."""
    script = tmp_path / "raw_worker.py"
    script.write_text("import sys\n"
                      f"sys.stdout.buffer.write({payload!r})\n"
                      "sys.stdout.buffer.flush()\n", encoding="utf-8")
    return str(script)


def _no_child_left():
    assert not static_analysis._CHILDREN


@pytest.fixture(autouse=True)
def _no_reused_result():
    """Each test asks its own child: no result kept from another test's pass."""
    static_analysis._RESULTS.clear()
    yield
    static_analysis._RESULTS.clear()


# --------------------------------------------------------------------------- the same result
def test_the_bounded_pass_returns_the_in_process_result_on_every_benchmark_binary(tmp_path):
    binaries = [f for f in corpus.fixtures() if f.kind == "binary"]
    assert len(binaries) >= 40
    for fixture in binaries:
        path = str(fixture.write(tmp_path))
        expected = json.loads(json.dumps(static_analysis.analyze(path)))
        assert static_analysis.analyze_bounded(path) == expected, fixture.name
    _no_child_left()


def test_a_missing_file_is_answered_without_a_child(tmp_path, monkeypatch):
    def no_spawn(*a, **k):
        raise AssertionError("no child for a file that is not there")
    monkeypatch.setattr(static_analysis.subprocess, "Popen", no_spawn)
    missing = str(tmp_path / "gone.exe")
    assert static_analysis.analyze_bounded(missing) == static_analysis.analyze(missing)
    assert static_analysis.analyze_bounded(str(tmp_path)) == {"error": f"File not found: {tmp_path}"}


def test_the_child_receives_the_callers_path_as_is(tmp_path, monkeypatch):
    """The callers confine the path (`require_path_project`, the session's target); the child
    opens exactly that string, not a re-resolved one."""
    seen = tmp_path / "seen.txt"
    monkeypatch.setattr(static_analysis, "_WORKER", _fake_worker(tmp_path, (
        "real = static_analysis.analyze\n"
        "def spy(path):\n"
        f"    open({str(seen)!r}, 'w').write(path)\n"
        "    return real(path)\n"
        "static_analysis.analyze = spy")))
    sub = tmp_path / "a b"
    sub.mkdir()
    path = _binary(sub)
    assert static_analysis.analyze_bounded(path)["target"]["path"] == path
    assert seen.read_text() == path


# --------------------------------------------------------------------------- deadline
def test_a_hang_is_killed_at_the_deadline_and_becomes_a_coverage_gap(tmp_path, monkeypatch):
    pid_file = tmp_path / "pid"
    monkeypatch.setattr(static_analysis, "_WORKER", _fake_worker(tmp_path, (
        "def hang(path):\n"
        f"    open({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
        "    while True:\n"
        "        time.sleep(1)\n"
        "static_analysis.analyze = hang")))
    path = _binary(tmp_path)
    threads = threading.active_count()
    started = time.monotonic()
    res = static_analysis.analyze_bounded(path, deadline_s=2)
    elapsed = time.monotonic() - started
    assert 2 <= elapsed < 15
    assert res["stopped"] == "timeout"
    assert res["findings"] == [] and res["strings"] == []
    (gap,) = res["analysis_gaps"]
    assert gap.startswith("Static analysis did not finish within 2 s and was stopped")
    assert "static_analysis_timeout_s" in gap
    assert "## Coverage gaps" in res["report_markdown"] and gap in res["report_markdown"]
    # The file's identity is kept: the report's SHA-256 row and the runtime identity rule.
    import hashlib
    assert res["target"]["sha256"] == hashlib.sha256(Path(path).read_bytes()).hexdigest()
    assert res["target"]["format"] == "PE" and res["target"]["path"] == path
    # The child is gone and reaped, and no reader thread is left behind.
    pid = int(pid_file.read_text())
    if POSIX:
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
    _no_child_left()
    deadline = time.monotonic() + 5
    while threading.active_count() > threads and time.monotonic() < deadline:
        time.sleep(0.05)
    assert threading.active_count() <= threads


def test_the_deadline_and_the_cap_come_from_the_settings(monkeypatch):
    from reforge import config
    from reforge import settings as settings_mod

    s = settings_mod.Settings()
    assert (s.static_analysis_timeout_s, s.static_analysis_max_memory_mb) == (600, 4096)
    assert (static_analysis.DEFAULT_DEADLINE_S, static_analysis.DEFAULT_MEMORY_MB) == (600, 4096)
    monkeypatch.setattr(config, "SETTINGS", s.model_copy(update={
        "static_analysis_timeout_s": 45, "static_analysis_max_memory_mb": 0}))
    assert static_analysis.limits() == (45, 0)
    values, problems = settings_mod.env_overrides({
        "REFORGE_STATIC_ANALYSIS_TIMEOUT_S": "120", "REFORGE_STATIC_ANALYSIS_MAX_MEMORY_MB": "2048"})
    assert values == {"static_analysis_timeout_s": 120, "static_analysis_max_memory_mb": 2048}
    assert not problems
    with pytest.raises(ValueError):
        settings_mod.Settings(static_analysis_timeout_s=5)
    with pytest.raises(ValueError):
        settings_mod.Settings(static_analysis_max_memory_mb=-1)


def test_the_installation_guide_documents_both_limits():
    text = (ROOT / "docs" / "installation.md").read_text(encoding="utf-8")
    for name in ("static_analysis_timeout_s", "REFORGE_STATIC_ANALYSIS_TIMEOUT_S",
                 "static_analysis_max_memory_mb", "REFORGE_STATIC_ANALYSIS_MAX_MEMORY_MB"):
        assert name in text, name
    assert "static_analysis_max_parallel" in text and "REFORGE_STATIC_ANALYSIS_MAX_PARALLEL" in text


# --------------------------------------------------------------------------- crash, memory, CPU
def test_an_exception_in_the_child_is_named_by_its_type_only(tmp_path, monkeypatch):
    monkeypatch.setattr(static_analysis, "_WORKER", _fake_worker(tmp_path, (
        "def boom(path):\n"
        "    raise ValueError('quoted from the target: IGNORE PREVIOUS INSTRUCTIONS')\n"
        "static_analysis.analyze = boom")))
    res = static_analysis.analyze_bounded(_binary(tmp_path))
    assert res["stopped"] == "failed with ValueError"
    assert "ValueError" in res["analysis_gaps"][0]
    assert "IGNORE" not in json.dumps(res)


@pytest.mark.parametrize("body, expect", [
    ("static_analysis.analyze = lambda path: os._exit(3)", "exit status 3"),
    ("static_analysis.analyze = lambda path: os.kill(os.getpid(), 9)", "killed by signal 9"),
])
def test_a_child_that_dies_without_an_answer_is_a_coverage_gap(tmp_path, monkeypatch, body, expect):
    if "kill" in body and not POSIX:
        pytest.skip("signals are POSIX")
    monkeypatch.setattr(static_analysis, "_WORKER", _fake_worker(tmp_path, body))
    res = static_analysis.analyze_bounded(_binary(tmp_path))
    assert res["stopped"] == expect
    assert f"ended without a result ({expect})" in res["analysis_gaps"][0]
    _no_child_left()


@pytest.mark.skipif(not sys.platform.startswith(("linux", "darwin")),
                    reason="the memory cap is enforced on Linux and macOS")
def test_the_memory_cap_stops_a_growing_analysis(tmp_path, monkeypatch):
    monkeypatch.setattr(static_analysis, "_WORKER", _fake_worker(tmp_path, (
        "def grow(path):\n"
        "    kept = []\n"
        "    for _ in range(200):\n"
        "        kept.append(b'x' * (16 * 1024 * 1024))\n"
        "        time.sleep(0.01)\n"
        "    return {}\n"
        "static_analysis.analyze = grow")))
    res = static_analysis.analyze_bounded(_binary(tmp_path), deadline_s=60, memory_mb=128)
    assert res["stopped"] == "memory"
    assert "memory cap of 128 MB" in res["analysis_gaps"][0]


@pytest.mark.skipif(not POSIX, reason="RLIMIT_CPU is POSIX")
def test_the_cpu_limit_stops_a_child_its_parent_did_not_kill(tmp_path, monkeypatch):
    """RLIMIT_CPU is the budget plus CPU_GRACE: here one second, under a 30 s deadline."""
    monkeypatch.setattr(static_analysis, "_WORKER", _fake_worker(tmp_path, (
        "_static_worker.CPU_GRACE = 0\n"
        "real_limit = _static_worker._limit\n"
        "_static_worker._limit = lambda budget, memory_mb: real_limit(1, memory_mb)\n"
        "def spin(path):\n"
        "    while True:\n"
        "        pass\n"
        "static_analysis.analyze = spin")))
    started = time.monotonic()
    res = static_analysis.analyze_bounded(_binary(tmp_path), deadline_s=30)
    assert time.monotonic() - started < 20
    assert res["stopped"] in ("cpu", "killed by signal 9")
    if res["stopped"] == "cpu":
        assert "CPU-time limit" in res["analysis_gaps"][0]


# --------------------------------------------------------------------------- the answer
def test_an_oversize_answer_is_refused_and_the_child_killed(tmp_path, monkeypatch):
    monkeypatch.setattr(static_analysis, "MAX_RESULT_BYTES", 2048)
    res = static_analysis.analyze_bounded(_binary(tmp_path))
    assert res["stopped"] == "oversize"
    assert "produced a result larger than" in res["analysis_gaps"][0]
    assert "was not read" in res["analysis_gaps"][0]
    assert res["findings"] == []
    _no_child_left()


def _valid_result(tmp_path: Path) -> dict:
    return json.loads(json.dumps(static_analysis.analyze(_binary(tmp_path))))


@pytest.mark.parametrize("make", [
    lambda ok: b"not json",
    lambda ok: b"\xff\xfe",
    lambda ok: b"[1, 2]",
    lambda ok: json.dumps({"ok": ok, "also": 1}).encode(),
    lambda ok: json.dumps({"ok": {**ok, "extra": 1}}).encode(),
    lambda ok: json.dumps({"ok": {k: v for k, v in ok.items() if k != "strings"}}).encode(),
    lambda ok: json.dumps({"ok": {**ok, "findings": "none"}}).encode(),
    lambda ok: json.dumps({"ok": {**ok, "strings": [1, 2]}}).encode(),
    lambda ok: json.dumps({"ok": {**ok, "findings": ["x"]}}).encode(),
    lambda ok: json.dumps({"ok": {**ok, "report_markdown": None}}).encode(),
    lambda ok: json.dumps({"ok": {"error": 7}}).encode(),
    lambda ok: json.dumps({"error": "crash", "detail": "not an identifier; rm -rf"}).encode(),
    lambda ok: json.dumps({"error": "mystery"}).encode(),
])
def test_a_malformed_answer_is_refused(tmp_path, monkeypatch, make):
    payload = make(_valid_result(tmp_path))
    monkeypatch.setattr(static_analysis, "_WORKER", _raw_worker(tmp_path, payload))
    res = static_analysis.analyze_bounded(_binary(tmp_path))
    assert res["stopped"] == "malformed"
    assert "returned a malformed result, which was not used" in res["analysis_gaps"][0]
    assert res["findings"] == []


def test_a_well_formed_answer_from_the_child_is_used(tmp_path, monkeypatch):
    ok = _valid_result(tmp_path)
    monkeypatch.setattr(static_analysis, "_WORKER",
                        _raw_worker(tmp_path, json.dumps({"ok": ok}).encode()))
    assert static_analysis.analyze_bounded(_binary(tmp_path)) == ok


# --------------------------------------------------------------------------- the child itself
def test_the_child_has_no_credential_and_runs_isolated(tmp_path, monkeypatch):
    out = tmp_path / "env.json"
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-" "test-value")
    monkeypatch.setenv("REFORGE_TOKEN", "token-test-value")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path / "planted"))
    monkeypatch.setattr(static_analysis, "_WORKER", _fake_worker(tmp_path, (
        "real = static_analysis.analyze\n"
        "def spy(path):\n"
        "    result = real(path)\n"
        f"    open({str(out)!r}, 'w').write(__import__('json').dumps(\n"
        "        {'env': dict(os.environ), 'isolated': sys.flags.isolated,\n"
        "         'path': sys.path, 'reforge': static_analysis.__file__,\n"
        "         'config': sys.modules.get('reforge.config') is not None}))\n"
        "    return result\n"
        "static_analysis.analyze = spy")))
    # This fixture's weak-crypto context goes through the redaction, whose known-secret lookup
    # imported the settings module in the child (and so wrote a secrets store in the package's
    # folder) until the worker blocked it.
    assert "stopped" not in static_analysis.analyze_bounded(_binary(tmp_path))
    seen = json.loads(out.read_text())
    env = seen["env"]
    assert "ANTHROPIC_API_KEY" not in env and "REFORGE_TOKEN" not in env
    assert not any(k.startswith(("REFORGE_", "PYTHON")) for k in env), sorted(env)
    assert "sk-ant-" "test-value" not in json.dumps(env)
    assert seen["isolated"] == 1
    # This checkout's reforge, with the server's import path in the server's order.
    assert Path(seen["reforge"]).resolve() == ROOT / "reforge" / "static_analysis.py"
    assert seen["path"] == _static_worker._import_path(sys.path)
    assert seen["config"] is False                 # never the settings, state dir or secrets


def test_the_child_environment_is_built_from_nothing(monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "x")
    env = static_analysis._child_env()
    assert "AWS_SECRET_ACCESS_KEY" not in env
    if os.name != "nt":
        assert env == {"PATH": os.defpath}


def _start_worker(script: str) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-I", script], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env=static_analysis._child_env())


def test_the_child_exits_when_its_parent_closes_standard_input(tmp_path):
    script = _fake_worker(tmp_path, (
        "def hang(path):\n"
        "    while True:\n"
        "        time.sleep(1)\n"
        "static_analysis.analyze = hang"))
    proc = _start_worker(script)
    request = {"path": _binary(tmp_path), "budget": 600, "memory_mb": 0, "sys_path": sys.path}
    proc.stdin.write(json.dumps(request).encode() + b"\n")
    proc.stdin.flush()
    time.sleep(0.5)
    assert proc.poll() is None                     # still analysing
    proc.stdin.close()
    try:
        assert proc.wait(timeout=10) == _static_worker.ORPHANED
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.stdout.close()


@pytest.mark.parametrize("line", [
    b"", b"garbage\n", b"[]\n",
    json.dumps({"path": "", "budget": 1, "memory_mb": 0, "sys_path": []}).encode() + b"\n",
    json.dumps({"path": "/x", "budget": 0, "memory_mb": 0, "sys_path": []}).encode() + b"\n",
    json.dumps({"path": "/x", "budget": True, "memory_mb": 0, "sys_path": []}).encode() + b"\n",
    json.dumps({"path": "/x", "budget": 1, "memory_mb": -1, "sys_path": []}).encode() + b"\n",
    json.dumps({"path": "/x", "budget": 1, "memory_mb": 0, "sys_path": [3]}).encode() + b"\n",
])
def test_the_child_refuses_a_request_it_cannot_read(line):
    proc = subprocess.Popen([sys.executable, "-I", static_analysis._WORKER],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env=static_analysis._child_env())
    out, _ = proc.communicate(line, timeout=30)
    assert out == b""
    assert proc.returncode in (_static_worker.BAD_REQUEST, _static_worker.ORPHANED)
    if line:
        assert proc.returncode == _static_worker.BAD_REQUEST


def test_the_exit_statuses_agree_with_the_worker():
    assert (static_analysis._ORPHANED, static_analysis._OUT_OF_MEMORY,
            static_analysis._BAD_REQUEST) == (_static_worker.ORPHANED,
                                              _static_worker.OUT_OF_MEMORY,
                                              _static_worker.BAD_REQUEST)


def test_the_worker_is_shipped_in_the_package():
    assert Path(static_analysis._WORKER) == ROOT / "reforge" / "_static_worker.py"


# --------------------------------------------------------------------------- the five callers
_CALLERS = ("agent.py", "jobs.py", "server.py", "artifact_overview.py", "heuristics.py")


def test_no_module_calls_the_unbounded_analysis():
    """Only the bounded entry point is called in the product (the benchmark measures `analyze`
    itself, on its own synthetic corpus)."""
    unbounded = re.compile(r"\b(?:static_analysis|sa)\.analyze\b(?!_bounded)")
    offenders = []
    for path in sorted((ROOT / "reforge").rglob("*.py")):
        if path.name in ("static_analysis.py", "_static_worker.py"):
            continue
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if unbounded.search(line):
                offenders.append(f"{path.relative_to(ROOT)}:{n}")
    assert offenders == []
    for name in _CALLERS:
        assert "analyze_bounded" in (ROOT / "reforge" / name).read_text(encoding="utf-8"), name


@pytest.fixture()
def bounded_only(monkeypatch):
    """`analyze` must not run in this process; `analyze_bounded` records its calls."""
    calls = []

    def in_process(path):
        raise AssertionError("the unbounded analysis ran in the caller's process")

    def bounded(path):
        calls.append(path)
        return {"findings": [], "target": {"file": "t.exe", "format": "PE", "arch": "x64"},
                "hardening": {}, "attack_surface": {}, "summary": "bounded",
                "report_markdown": "# bounded"}

    monkeypatch.setattr(static_analysis, "analyze", in_process)
    monkeypatch.setattr(static_analysis, "analyze_bounded", bounded)
    return calls


def test_the_agent_baseline_goes_through_the_bounded_pass(bounded_only, tmp_path):
    from reforge import agent
    from reforge.session import Session

    s = Session(name="t")
    s.target_path = str(tmp_path / "t.exe")
    asyncio.run(agent._ensure_static(s))
    assert bounded_only == [s.target_path] and s.static_done


def test_the_static_job_goes_through_the_bounded_pass(bounded_only, tmp_path, monkeypatch):
    from types import SimpleNamespace

    from reforge import jobs
    from reforge.job_manager import manager

    class Store:
        def get(self, sid):
            return SimpleNamespace(target_path=str(tmp_path / "t.exe"))

    monkeypatch.setattr(jobs, "_registered", False)
    monkeypatch.setattr(manager, "_handlers", dict(manager._handlers))
    jobs.ensure_registered(Store(), None, None)
    asyncio.run(manager._handlers["static_analysis"](None, session_id="p"))
    assert bounded_only == [str(tmp_path / "t.exe")]


def test_the_analyze_route_goes_through_the_bounded_pass(bounded_only, tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge import config
    from reforge.server import app

    root = tmp_path / "state"
    (root / "projects").mkdir(parents=True)
    monkeypatch.setattr(config, "STATE_ROOT", root)
    monkeypatch.setattr(config, "WORKSPACE_DIR", root / "workspace")
    monkeypatch.setattr(config, "PROJECTS_DIR", root / "projects")
    monkeypatch.setattr(config, "PROJECTS_DB", root / "reforge.db")
    monkeypatch.setattr(config, "JOBS_DIR", root / "jobs")
    with TestClient(app) as api:
        api.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        pid = api.post("/api/projects", json={"name": "b"}).json()["id"]
        f = api.post(f"/api/projects/{pid}/artifacts",
                     files={"file": ("x.exe", b"MZ" + b"\0" * 100)}).json()["artifact"]["path"]
        before = len(bounded_only)            # the upload's overview and heuristics: bounded too
        response = api.post("/api/analyze", json={"file_path": f})
    assert response.status_code == 200 and response.json()["summary"] == "bounded"
    assert len(bounded_only) == before + 1 and Path(bounded_only[-1]).name == Path(f).name


def test_the_artifact_overview_goes_through_the_bounded_pass(bounded_only, tmp_path):
    from reforge import artifact_overview

    out = artifact_overview.overview_binary(str(tmp_path / "t.exe"))
    assert out["kind"] == "binary" and bounded_only == [str(tmp_path / "t.exe")]


def test_the_binary_heuristics_go_through_the_bounded_pass(bounded_only, tmp_path):
    from reforge import heuristics

    out = heuristics.analyze_binary(str(tmp_path / "t.exe"))
    assert out["kind"] == "binary" and bounded_only == [str(tmp_path / "t.exe")]


# --------------------------------------------------------------------------- the gap, end to end
def test_a_stopped_pass_reaches_the_model_as_a_coverage_gap_and_the_project_goes_on(
        tmp_path, monkeypatch):
    from reforge import agent
    from reforge.session import Session

    monkeypatch.setattr(static_analysis, "_WORKER", _fake_worker(tmp_path, (
        "def hang(path):\n"
        "    while True:\n"
        "        time.sleep(1)\n"
        "static_analysis.analyze = hang")))
    monkeypatch.setattr(static_analysis, "limits", lambda: (1, 0))
    s = Session(name="t")
    s.target_path = _binary(tmp_path)
    asyncio.run(agent._ensure_static(s))
    assert s.static_done
    assert s.target_profile.get("sha256")
    content = s.messages[-1]["content"]
    assert "Static analysis did not finish within 1 s and was stopped" in content
    _no_child_left()


def test_the_atexit_hook_kills_a_running_child(tmp_path):
    script = _fake_worker(tmp_path, (
        "def hang(path):\n"
        "    while True:\n"
        "        time.sleep(1)\n"
        "static_analysis.analyze = hang"))
    proc = _start_worker(script)
    try:
        with static_analysis._CHILDREN_LOCK:
            static_analysis._CHILDREN.add(proc)
        static_analysis._kill_running()
        assert proc.poll() is not None
        if POSIX:
            assert proc.returncode == -signal.SIGKILL
    finally:
        with static_analysis._CHILDREN_LOCK:
            static_analysis._CHILDREN.discard(proc)
        for pipe in (proc.stdin, proc.stdout):
            pipe.close()


def test_the_child_writes_no_state_into_the_package_folder(tmp_path):
    """With an empty environment the settings module would take the package's folder as the
    state directory and write a secrets store there (it did, before the worker blocked it)."""
    names = (".reforge_secrets.json", ".reforge_secrets.json.lock", "reforge.db", "projects",
             "jobs", "workspace")

    def state():
        return {n: (ROOT / n).stat().st_mtime_ns if (ROOT / n).exists() else None for n in names}

    before = state()
    for name in ("pe_vulnerable_components.exe", "pe_hardcoded_db_password.exe",
                 "elf_runpath_relative"):
        assert "stopped" not in static_analysis.analyze_bounded(_binary(tmp_path, name))
    assert state() == before


def test_the_server_masks_the_secrets_it_knows_in_the_answer(tmp_path, monkeypatch):
    """The child has no secret to mask; the server masks its known ones in every string of the
    answer (in this process the analysis masked them only in the text it redacted)."""
    from reforge import config

    secret = "kx" + "Q7vT2mW9pL4sR8nB3"
    monkeypatch.setattr(config, "ANTHROPIC_API_KEY", secret)
    path = tmp_path / "with_secret.exe"
    seed = next(f for f in corpus.fixtures() if f.name == "pe_hardcoded_db_password.exe").build()
    path.write_bytes(seed + b"\x00token " + secret.encode() + b"\x00password=" + secret.encode()
                     + b"\x00")
    assert secret in json.dumps(static_analysis.analyze(str(path))["strings"])
    res = static_analysis.analyze_bounded(str(path))
    assert "stopped" not in res
    text = json.dumps(res)
    assert secret not in text
    assert "token [REDACTED]" in res["strings"]
    # A secret the server does not know is the child's answer, unchanged.
    monkeypatch.setattr(config, "ANTHROPIC_API_KEY", "")
    assert static_analysis._mask_known_secrets({"a": ["x" + secret]}) == {"a": ["x" + secret]}


# --------------------------------------------------------------------------- slots and reuse
def test_the_parallel_limit_comes_from_the_settings(monkeypatch):
    from reforge import config
    from reforge import settings as settings_mod

    s = settings_mod.Settings()
    assert s.static_analysis_max_parallel == 1 == static_analysis.DEFAULT_MAX_PARALLEL
    monkeypatch.setattr(config, "SETTINGS", s.model_copy(update={"static_analysis_max_parallel": 3}))
    assert static_analysis.max_parallel() == 3
    values, problems = settings_mod.env_overrides({"REFORGE_STATIC_ANALYSIS_MAX_PARALLEL": "2"})
    assert values == {"static_analysis_max_parallel": 2} and not problems
    for bad in (0, 9):
        with pytest.raises(ValueError):
            settings_mod.Settings(static_analysis_max_parallel=bad)


@pytest.mark.parametrize("limit", [1, 2])
def test_no_more_children_run_at_once_than_the_limit(tmp_path, monkeypatch, limit):
    monkeypatch.setattr(static_analysis, "max_parallel", lambda: limit)
    lock = threading.Lock()
    running, peak = [0], [0]
    ok = _valid_result(tmp_path)

    def child(path, deadline, cap):
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
        time.sleep(0.3)
        with lock:
            running[0] -= 1
        return dict(ok), ""

    monkeypatch.setattr(static_analysis, "_run_child", child)
    paths = []
    for i in range(4):
        p = tmp_path / f"t{i}.bin"
        p.write_bytes(b"MZ" + bytes([i]) * 64)
        paths.append(str(p))
    threads = [threading.Thread(target=static_analysis.analyze_bounded, args=(p,)) for p in paths]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    assert peak[0] == limit
    assert static_analysis._SLOTS.running == 0


def test_one_pass_serves_every_caller_of_an_unchanged_file(tmp_path, monkeypatch):
    """The upload runs the overview and the heuristics, and the agent's baseline reads the same
    file: one child for all three. Each caller gets its own copy."""
    from reforge import artifact_overview, heuristics

    real, calls = static_analysis._run_child, []

    def counted(path, deadline, cap):
        calls.append(path)
        return real(path, deadline, cap)

    monkeypatch.setattr(static_analysis, "_run_child", counted)
    path = _binary(tmp_path)
    first = static_analysis.analyze_bounded(path)
    artifact_overview.overview_binary(path)
    heuristics.analyze_binary(path)
    second = static_analysis.analyze_bounded(path)
    assert len(calls) == 1 and first == second
    first["findings"].clear()
    assert static_analysis.analyze_bounded(path)["findings"] == second["findings"] != []
    # Changed: analysed again.
    with open(path, "ab") as fh:
        fh.write(b"\x00")
    static_analysis.analyze_bounded(path)
    assert len(calls) == 2


def test_a_stopped_pass_is_not_reused(tmp_path, monkeypatch):
    calls = []

    def stopped(path, deadline, cap):
        calls.append(path)
        return None, "timeout"

    monkeypatch.setattr(static_analysis, "_run_child", stopped)
    path = _binary(tmp_path)
    assert static_analysis.analyze_bounded(path)["stopped"] == "timeout"
    assert static_analysis.analyze_bounded(path)["stopped"] == "timeout"
    assert len(calls) == 2


def test_a_reused_result_is_masked_like_a_fresh_one(tmp_path, monkeypatch):
    from reforge import config

    secret = "kx" + "Q7vT2mW9pL4sR8nB3"
    path = tmp_path / "with_secret.exe"
    seed = next(f for f in corpus.fixtures() if f.name == "pe_hardcoded_db_password.exe").build()
    path.write_bytes(seed + b"\x00token " + secret.encode() + b"\x00")
    monkeypatch.setattr(config, "ANTHROPIC_API_KEY", "")
    assert secret in json.dumps(static_analysis.analyze_bounded(str(path)))
    monkeypatch.setattr(config, "ANTHROPIC_API_KEY", secret)
    assert secret not in json.dumps(static_analysis.analyze_bounded(str(path)))


def test_a_file_changed_during_the_pass_is_not_kept(tmp_path, monkeypatch):
    real, calls = static_analysis._run_child, []
    path = _binary(tmp_path)

    def changing(p, deadline, cap):
        calls.append(p)
        out = real(p, deadline, cap)
        if len(calls) == 1:
            with open(p, "ab") as fh:
                fh.write(b"\x00")
        return out

    monkeypatch.setattr(static_analysis, "_run_child", changing)
    static_analysis.analyze_bounded(path)
    static_analysis.analyze_bounded(path)
    assert len(calls) == 2


# --------------------------------------------------------------------------- the child's path
def test_the_child_keeps_the_servers_import_order(tmp_path):
    root = str(ROOT)
    stdlib, site = str(tmp_path / "stdlib"), str(tmp_path / "site")
    # The package's folder where the server has it, never moved in front of the stdlib.
    assert _static_worker._import_path([stdlib, site, root]) == [stdlib, site, root]
    assert _static_worker._import_path(["", "rel", stdlib, root + os.sep, site]) == [
        stdlib, root + os.sep, site]
    # Found another way (an editable finder): just before another copy of reforge, else last.
    other = tmp_path / "other"
    (other / "reforge").mkdir(parents=True)
    assert _static_worker._import_path([stdlib, str(other), site]) == [
        stdlib, root, str(other), site]
    assert _static_worker._import_path([stdlib, site]) == [stdlib, site, root]
