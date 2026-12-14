"""P2-2: the reach server's CFG build runs in a child process with a hard deadline.

A Python thread cannot be cancelled, so a hung angr build held its memory and reach's build slot
until angr gave up. The build now runs in `servers/_reach_worker.py`, killed at its deadline, and
only plain data comes back. These tests run the real child with a fake `angr` package put on its
PYTHONPATH; real angr is never imported (the real-angr check is the owner's, OWNER-14).
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SERVERS = ROOT / "servers"

pytest.importorskip("mcp.server.fastmcp")
from mcp.server.fastmcp.exceptions import ToolError  # noqa: E402

_FAKE_ANGR = '''
import os, sys, time, types

MODE = os.environ.get("FAKE_ANGR_MODE", "ok")
if os.environ.get("FAKE_ANGR_PIDFILE"):
    with open(os.environ["FAKE_ANGR_PIDFILE"], "w") as fh:
        fh.write(str(os.getpid()))


class _F:
    def __init__(self, name):
        self.name = name


class _Graph:
    def __init__(self, edges):
        self._edges = edges

    def edges(self):
        return list(self._edges)


def _limits():
    out = {}
    try:
        import resource
        out["cpu"] = resource.getrlimit(resource.RLIMIT_CPU)[0]
        out["as"] = resource.getrlimit(resource.RLIMIT_AS)[0]
    except ImportError:
        pass
    return out


class Project:
    def __init__(self, path, auto_load_libs=False):
        if MODE == "raise":
            raise RuntimeError("unsupported format: not a PE or ELF image")
        self.entry = 0x1000
        self.arch = types.SimpleNamespace(name="AMD64")
        self.loader = types.SimpleNamespace(
            main_object=types.SimpleNamespace(exports=[types.SimpleNamespace(rebased_addr=0x1200)]),
            extern_object=types.SimpleNamespace(min_addr=0x9000, max_addr=0x9FFF),
            kernel_object=None)
        self.analyses = types.SimpleNamespace(CFGFast=self._cfg)

    def _cfg(self, **kwargs):
        if MODE == "hang":
            time.sleep(600)
        if MODE == "crash":
            os._exit(3)
        if MODE == "memory":
            raise MemoryError()
        if MODE == "noisy":
            print("angr progress noise on stdout")
            sys.stdout.flush()
        if os.environ.get("FAKE_ANGR_LIMITS"):
            import json
            with open(os.environ["FAKE_ANGR_LIMITS"], "w") as fh:
                json.dump(_limits(), fh)
        funcs = {0x1000: "main", 0x1100: "parse_request", 0x1200: "exported_entry",
                 0x2000: "strcpy", 0x9000: "strcpy"}
        edges = [(0x1000, 0x1100), (0x1100, 0x2000), (0x1200, 0x2000), (0x1000, 0x9000),
                 (0x1000, 0x1100)]
        functions = types.SimpleNamespace(
            items=lambda: [(a, _F(n)) for a, n in funcs.items()], callgraph=_Graph(edges))
        return types.SimpleNamespace(functions=functions,
                                     graph=types.SimpleNamespace(number_of_nodes=lambda: 42))
'''


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, str(SERVERS / "reach_mcp.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def fake_angr(tmp_path, monkeypatch):
    """A fake `angr` package the child imports (PYTHONPATH) and the server finds without
    importing it (`_angr` only looks it up)."""
    root = tmp_path / "fake_site"
    (root / "angr").mkdir(parents=True)
    (root / "angr" / "__init__.py").write_text(_FAKE_ANGR, encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", str(root))
    monkeypatch.syspath_prepend(str(root))
    for name in ("FAKE_ANGR_MODE", "FAKE_ANGR_PIDFILE", "FAKE_ANGR_LIMITS",
                 "REACH_BUILD_BUDGET", "REACH_BUILD_MAX_MEMORY_MB"):
        monkeypatch.delenv(name, raising=False)
    return root


@pytest.fixture()
def reach(fake_angr):
    module = _load("p22_reach")
    yield module
    module._kill_running()


def _target(tmp_path) -> Path:
    target = tmp_path / "t.bin"
    target.write_bytes(b"\x7fELF synthetic")
    return target


def _angr_modules() -> set:
    return {m for m in sys.modules if m == "angr" or m.startswith("angr.")}


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


# --------------------------------------------------------------------------- a normal build
def test_a_build_returns_plain_data_and_every_tool_answers_from_it(reach, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_ANGR_MODE", "ok")
    target = _target(tmp_path)
    before = _angr_modules()
    out = reach.build_cfg.fn(path=str(target))
    assert _angr_modules() == before, "the server imported angr itself"
    assert "arch: AMD64  |  entry point: 0x1000" in out
    assert "functions recovered: 5 (5 of them named)" in out and "CFG nodes: 42" in out
    entry = reach._cached(str(target))
    # Only plain data is cached: no object from the child's angr.
    assert type(entry["cfg"].functions).__module__ == reach.__name__
    assert reach._CHILD is None
    # Chains through the call graph; angr's synthetic extern copy of strcpy is not a target.
    chains = reach.paths_to_sink(str(target), "strcpy")
    assert "main → parse_request → strcpy" in chains and "0x9000" not in chains
    assert "exported_entry → strcpy" in chains                 # an export is a root
    callers = reach.function_callers(str(target), "strcpy")
    assert "parse_request @ 0x1100" in callers and "exported_entry @ 0x1200" in callers
    # floor_func: an address inside a function names the function that holds it.
    with pytest.raises(ToolError, match="belongs to `parse_request` @ 0x1100"):
        reach.paths_to_address(str(target), "0x1150")
    assert "main → parse_request" in reach.paths_to_address(str(target), "0x1100")


def test_what_angr_prints_on_stdout_does_not_corrupt_the_answer(reach, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_ANGR_MODE", "noisy")
    assert "CFG nodes: 42" in reach.build_cfg.fn(path=str(_target(tmp_path)))


# --------------------------------------------------------------------------- failures
def test_a_hung_build_is_killed_at_the_deadline_from_config(reach, tmp_path, monkeypatch):
    pidfile = tmp_path / "child.pid"
    monkeypatch.setenv("FAKE_ANGR_MODE", "hang")
    monkeypatch.setenv("FAKE_ANGR_PIDFILE", str(pidfile))
    monkeypatch.setenv("REACH_BUILD_BUDGET", "2")
    started = time.monotonic()
    with pytest.raises(ToolError, match=r"did not finish the CFG within 2s .*killed"):
        reach._load(str(_target(tmp_path)))
    assert time.monotonic() - started < 30
    pid = int(pidfile.read_text())
    if os.name == "posix":
        assert not _alive(pid), "the hung build's process is still running"
    assert reach._CACHE == {} and reach._BUILDING == {} and reach._CHILD is None
    assert reach._BUILD_SLOT.acquire(blocking=False), "the build slot was not released"
    reach._BUILD_SLOT.release()


def test_a_crash_in_the_child_is_said_and_frees_the_slot(reach, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_ANGR_MODE", "crash")
    with pytest.raises(ToolError, match=r"ended without a result \(exit status 3\)"):
        reach._load(str(_target(tmp_path)))
    assert reach._CACHE == {}
    assert reach._BUILD_SLOT.acquire(blocking=False)
    reach._BUILD_SLOT.release()


def test_an_angr_error_comes_back_as_the_build_error(reach, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_ANGR_MODE", "raise")
    with pytest.raises(ToolError, match="could not build the CFG: unsupported format") as exc:
        reach._load(str(_target(tmp_path)))
    assert "Typical causes" in str(exc.value)


def test_running_out_of_memory_names_the_cap_setting(reach, tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_ANGR_MODE", "memory")
    monkeypatch.setenv("REACH_BUILD_MAX_MEMORY_MB", "0")
    with pytest.raises(ToolError, match="ran out of memory") as exc:
        reach._load(str(_target(tmp_path)))
    assert "REACH_BUILD_MAX_MEMORY_MB" in str(exc.value)


def test_without_angr_the_install_hint_comes_before_any_child(tmp_path, monkeypatch):
    module = _load("p22_reach_noangr")
    real_find_spec = importlib.util.find_spec
    monkeypatch.setattr(importlib.util, "find_spec",
                        lambda name, *a, **k: None if name == "angr"
                        else real_find_spec(name, *a, **k))
    monkeypatch.setattr(module, "_run_child",
                        lambda *a: pytest.fail("a child was started without angr"))
    with pytest.raises(ToolError, match="angr is not installed"):
        module._load(str(_target(tmp_path)))


def _fake_worker(tmp_path, body: str) -> str:
    """A stand-in for _reach_worker.py: the server runs it the same way."""
    path = tmp_path / "fake_worker.py"
    path.write_text(body, encoding="utf-8")
    return str(path)


@pytest.mark.parametrize("answer,expected", [
    ("not json at all", r"ended without a result \(exit status 0\)"),
    ('[1, 2]', r"ended without a result"),
    ('{"ok": {"functions": [1, 2]}}', r"malformed answer"),
    ('{"ok": {"functions": {"x": "main"}}}', r"malformed answer"),
    ('{"ok": {"functions": {}, "edges": [[1]]}}', r"malformed answer"),
    ('{"ok": {"functions": {}, "synthetic": [5]}}', r"malformed answer"),
    ('{"ok": {"functions": {}, "exports": ["x"]}}', r"malformed answer"),
    ('{"ok": "yes"}', r"answer without a CFG"),
])
def test_a_malformed_answer_from_the_child_is_a_tool_error(reach, tmp_path, monkeypatch,
                                                           answer, expected):
    worker = _fake_worker(tmp_path, f"import sys\nsys.stdout.write({answer!r})\n")
    monkeypatch.setattr(reach, "_WORKER", worker)
    with pytest.raises(ToolError, match=expected):
        reach._load(str(_target(tmp_path)))
    assert reach._CACHE == {}
    assert reach._BUILD_SLOT.acquire(blocking=False)
    reach._BUILD_SLOT.release()


def test_the_architecture_name_is_one_short_line(reach, tmp_path, monkeypatch):
    data = {"ok": {"arch": "AMD64\n## forged heading" + "A" * 500, "entry": 4096,
                   "functions": {"4096": "main"}, "edges": [], "nodes": 1}}
    worker = _fake_worker(tmp_path, "import sys, json\n"
                                    f"sys.stdout.write(json.dumps({data!r}))\n")
    monkeypatch.setattr(reach, "_WORKER", worker)
    target = str(_target(tmp_path))
    out = reach.build_cfg.fn(path=target)
    arch_line = next(line for line in out.splitlines() if line.startswith("arch: "))
    arch = reach._cached(target)["proj"].arch.name
    assert "\n" not in arch and len(arch) <= 40       # one_line: a newline is shown escaped
    assert not any(line.startswith("## forged") for line in out.splitlines())
    assert "entry point: 0x1000" in arch_line


def test_an_oversized_answer_is_refused_and_the_child_killed_at_once(reach, tmp_path,
                                                                     monkeypatch):
    pidfile = tmp_path / "big.pid"
    worker = _fake_worker(tmp_path, (
        "import os, sys, time\n"
        f"open({str(pidfile)!r}, 'w').write(str(os.getpid()))\n"
        "sys.stdout.buffer.write(b'x' * 300000); sys.stdout.flush()\n"
        "time.sleep(600)\n"))
    monkeypatch.setattr(reach, "_WORKER", worker)
    monkeypatch.setattr(reach, "MAX_RESULT_BYTES", 100000)
    monkeypatch.setenv("REACH_BUILD_BUDGET", "120")
    started = time.monotonic()
    with pytest.raises(ToolError, match="larger than 0 MB|larger than .* MB and was not read"):
        reach._load(str(_target(tmp_path)))
    assert time.monotonic() - started < 20, "the child ran on to the deadline"
    if os.name == "posix":
        assert not _alive(int(pidfile.read_text()))
    assert reach._CHILD is None


# --------------------------------------------------------------------------- configuration
@pytest.mark.parametrize("raw,expected", [
    (None, 840), ("30", 30), (" 120 ", 120), ("5000", 840), ("abc", 840), ("0", 1), ("-5", 1),
])
def test_the_deadline_is_read_from_the_entry_s_env_and_never_passes_the_ceiling(
        reach, monkeypatch, raw, expected):
    if raw is None:
        monkeypatch.delenv("REACH_BUILD_BUDGET", raising=False)
    else:
        monkeypatch.setenv("REACH_BUILD_BUDGET", raw)
    assert reach.BUILD_BUDGET == 840
    assert reach.build_budget() == expected


def test_the_memory_cap_is_read_from_the_env(reach, monkeypatch):
    monkeypatch.setenv("REACH_BUILD_MAX_MEMORY_MB", "2048")
    assert reach.memory_cap_mb() == 2048
    monkeypatch.setenv("REACH_BUILD_MAX_MEMORY_MB", "0")
    assert reach.memory_cap_mb() == 0
    monkeypatch.delenv("REACH_BUILD_MAX_MEMORY_MB")
    if hasattr(os, "sysconf"):
        assert reach.memory_cap_mb() > 0                 # three quarters of this machine's


def _run_worker(tmp_path, budget: int, memory_mb: int, env_extra: dict,
                close_stdin: bool = False) -> subprocess.CompletedProcess:
    env = dict(os.environ, **env_extra)
    proc = subprocess.Popen([sys.executable, "-s", str(SERVERS / "_reach_worker.py"),
                             str(_target(tmp_path)), str(budget), str(memory_mb)],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
    if close_stdin:
        proc.stdin.close()
    # Not communicate(): it closes stdin, which the child reads as "the server is gone".
    try:
        out = proc.stdout.read()
        proc.wait(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
        if not proc.stdin.closed:
            proc.stdin.close()
    return subprocess.CompletedProcess(proc.args, proc.returncode, out, None)


@pytest.mark.skipif(os.name != "posix", reason="POSIX resource limits")
def test_the_child_runs_under_the_cpu_and_memory_limits_this_platform_allows(fake_angr,
                                                                            tmp_path):
    limits = tmp_path / "limits.json"
    worker = importlib.util.spec_from_file_location("p22_worker", SERVERS / "_reach_worker.py")
    module = importlib.util.module_from_spec(worker)
    worker.loader.exec_module(module)
    done = _run_worker(tmp_path, 30, 2048, {"FAKE_ANGR_MODE": "ok",
                                            "FAKE_ANGR_LIMITS": str(limits)})
    result = json.loads(done.stdout)
    assert "ok" in result and done.returncode == 0
    seen = json.loads(limits.read_text())
    assert seen["cpu"] == 30 + module.CPU_GRACE
    if sys.platform.startswith("linux"):
        assert result["memory_cap"] == "2048 MB" and seen["as"] == 2048 * 1024 * 1024
    else:                                    # macOS: accepted, not enforced; said so
        assert result["memory_cap"] == "not enforced on this platform"


def test_the_child_exits_when_the_server_is_gone(fake_angr, tmp_path):
    """The server holds the child's stdin open: end of file there means the server exited."""
    started = time.monotonic()
    done = _run_worker(tmp_path, 600, 0, {"FAKE_ANGR_MODE": "hang"}, close_stdin=True)
    assert done.returncode == 70
    assert time.monotonic() - started < 30


def test_a_build_still_running_when_the_server_exits_is_killed(reach):
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"],
                            stdin=subprocess.PIPE)
    reach._CHILD = proc
    reach._kill_running()
    assert proc.poll() is not None
    proc.stdin.close()
    reach._CHILD = None


def test_the_tool_contract_is_unchanged(reach):
    """Same tools, same schema; manifests/reach.json still matches the server (also checked by
    tests/test_mcp_manifest.py)."""
    import asyncio

    tools = {t.name: t for t in asyncio.run(reach.mcp.list_tools())}
    assert set(tools) == {"build_cfg", "reachable_sinks", "paths_to_sink", "paths_to_address",
                          "function_callers", "find_input_to_sink_flow", "clear_cache"}
    manifest = json.loads((ROOT / "reforge" / "manifests" / "reach.json").read_text())
    declared = {t["name"]: t for t in manifest["tools"]}
    assert tools["build_cfg"].inputSchema == declared["build_cfg"]["input_schema"]
    assert declared["build_cfg"]["timeout_seconds"] > reach.BUILD_BUDGET


def test_the_smoke_test_skips_the_worker():
    spec = importlib.util.spec_from_file_location("p22_smoke", SERVERS / "smoke_test.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert "_reach_worker.py" not in module._servers()
