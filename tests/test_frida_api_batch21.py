"""Batch 21, part D: Frida calls frida's real API.

The real run's three Frida traces all failed: the server called `frida.enumerate_processes`,
which the frida module does not have (it has spawn, attach, resume, kill and the device getters;
the process list is a DEVICE's: `frida.get_local_device().enumerate_processes(pids=None,
scope=None)`, `scope` since frida 15). The test doubles modelled the wrong API, so nothing caught
it; they now model the device. Also: a spawn target passed as the target's bare file name is
refused with the absolute path the host's record names (the model may know only the name).
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("mcp.server.fastmcp")

ROOT = Path(__file__).resolve().parent.parent
PROCS = [SimpleNamespace(pid=10, name="app", parameters={"path": "/t/app", "started": "x"})]


def _frida_server():
    sys.path.insert(0, str(ROOT / "servers"))
    spec = importlib.util.spec_from_file_location("b21_frida", str(ROOT / "servers" / "frida_mcp.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RealFrida:
    """Only what frida's module really exposes for this (frida-python 15+): no module-level
    enumerate_processes."""

    def __init__(self, scoped=True):
        self.asked = []
        self.scoped = scoped

    def get_local_device(self):
        if self.scoped:
            def enumerate_processes(pids=None, scope=None):
                self.asked.append(scope)
                return list(PROCS)
        else:                                      # frida before 15: no scope
            def enumerate_processes():
                self.asked.append("no-scope")
                return list(PROCS)
        return SimpleNamespace(enumerate_processes=enumerate_processes)


def test_the_process_list_is_the_local_devices():
    srv = _frida_server()
    real = RealFrida()
    assert not hasattr(real, "enumerate_processes")
    assert srv._enumerate(real) == PROCS and real.asked == ["metadata"]
    assert srv._image_of(real, 10) == ("/t/app", "x")


def test_an_old_frida_without_scope_still_lists():
    srv = _frida_server()
    old = RealFrida(scoped=False)
    assert srv._enumerate(old) == PROCS and old.asked == ["no-scope"]


def test_the_wrong_module_level_api_is_not_called():
    """The double the old tests used: a module-level enumerate_processes and no device. The
    server must not depend on it (the real module raises AttributeError there)."""
    srv = _frida_server()
    wrong = SimpleNamespace(enumerate_processes=lambda scope=None: list(PROCS))
    with pytest.raises(AttributeError):
        srv._enumerate(wrong)
    # A caller that cannot list says it cannot tell, it does not guess.
    assert srv._image_of(wrong, 10) == ("", "")


def test_the_test_doubles_model_the_device():
    """Every frida double in the suite lists processes through get_local_device()."""
    import re
    for path in sorted((ROOT / "tests").glob("test_*.py")):
        if path.name == Path(__file__).name:
            continue
        text = path.read_text(encoding="utf-8")
        if "frida" not in text:
            continue
        assert not re.search(r"(?m)^\s+def enumerate_processes\(self", text), path.name
        assert not re.search(r"fake\s*=\s*(types\.)?SimpleNamespace\(enumerate_processes=",
                             text), path.name
        assert not re.search(r"fake\.enumerate_processes\s*=", text), path.name


@pytest.mark.parametrize("given,record,refused", [
    ("app.exe", {"target": "C:/work/proj/app.exe"}, True),
    ("APP.EXE", {"target": "C:\\work\\proj\\app.exe"}, True),
    # The stored target is the upload's id (`A-....bin`); the run copy carries the original
    # name (`run_target`, added to the host call record by loop21): the model knows that one.
    ("ledger.exe", {"target": "/state/uploads/A-1f2e.bin",
                    "run_target": "/state/runs/r1/ledger.exe"}, True),
    ("A-1f2e.bin", {"target": "/state/uploads/A-1f2e.bin",
                    "run_target": "/state/runs/r1/ledger.exe"}, True),
    ("ledger.exe", {"target": "/state/uploads/A-1f2e.bin"}, False),   # no run copy named
    ("app.exe", {"target": "/work/proj/other.exe"}, False),        # another file: not guessed
    ("/work/proj/app.exe", {"target": "/work/proj/app.exe"}, False),  # a path: checked as usual
    ("4242", {"target": "/work/proj/app.exe"}, False),
])
def test_a_bare_target_name_is_refused_with_the_placeholder(monkeypatch, given, record, refused):
    srv = _frida_server()
    monkeypatch.setattr(srv, "host_record", lambda: {"v": 1, **record})
    why = srv._bare_name_refusal(given)
    assert bool(why) == refused
    if refused:
        assert "nothing was run" in why and "`target` set to <project target>" in why
        # No local path reaches the reply (it may go to a cloud model): only the placeholder.
        for full in record.values():
            assert full not in why
        assert "/state" not in why and "\\work" not in why and "C:" not in why
    monkeypatch.setattr(srv, "host_record", lambda: None)
    assert srv._bare_name_refusal(given) == ""
