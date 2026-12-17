"""Batch 30 (B4): a target Frida spawns starts in the folder that holds it.

The target opens a data file beside itself by a relative name. `frida.spawn(argv)` without a
`cwd` started it in the frida server's own working folder, so the file was never found. Now
`frida.spawn(argv, cwd=os.path.dirname(argv[0]))`: argv[0] is the resolved, confined path that
`spawn_argv` checked, so the folder is inside the target roots (for the run copy,
`<workspace>/<pid>/run/`, where stage_input_file puts input files). The fakes are those of
test_mcp_spawn, which take `cwd=` as frida's `spawn(program, argv=None, envp=None, env=None,
cwd=None, stdio=None, **aux)` does.
"""
from __future__ import annotations

import asyncio
import json
import os

import pytest

from tests.test_mcp_spawn import _FakeFrida, _trace, frida_env  # noqa: F401 - the fixture

pytest.importorskip("mcp.server.fastmcp")

STARTED_IN = "the folder that holds it (relative file names resolve there)"


def test_a_spawn_starts_in_the_folder_of_the_checked_file(frida_env, monkeypatch):
    frida_srv, _root, target = frida_env
    fake = _FakeFrida([])
    out, why = _trace(frida_srv, fake, monkeypatch, target=str(target), spawn=True,
                      args="--data in.cfg")
    assert why == "", why
    real = os.path.realpath(target)
    assert fake.log[0] == ("spawn", [real, "--data", "in.cfg"])
    assert fake.cwds == [os.path.dirname(real)]
    header, _title, image = out.splitlines()[:3]
    assert json.loads(header.split(": ", 1)[1])["started_in"] == STARTED_IN
    assert json.loads(image.split(": ", 1)[1])["cwd"] == os.path.dirname(real)


def test_a_spawn_through_a_link_starts_in_the_resolved_folder(frida_env, monkeypatch):
    """The folder is the checked file's, never the folder of the path the model typed."""
    frida_srv, root, target = frida_env
    elsewhere = root / "sub"
    elsewhere.mkdir()
    link = elsewhere / "alias"
    link.symlink_to(target)
    fake = _FakeFrida([])
    _out, why = _trace(frida_srv, fake, monkeypatch, target=str(link), spawn=True)
    assert why == "" and fake.cwds == [os.path.dirname(os.path.realpath(target))]


def test_the_custom_trace_spawns_in_the_same_folder(frida_env, monkeypatch):
    frida_srv, _root, target = frida_env
    fake = _FakeFrida([])
    monkeypatch.setattr(frida_srv, "_frida", lambda: (fake, None))
    fn = getattr(frida_srv.trace_custom_apis, "fn", frida_srv.trace_custom_apis)
    fn(target=str(target), apis="CreateFileW", duration=0)
    assert fake.cwds == [os.path.dirname(os.path.realpath(target))]


def test_the_swap_guard_still_kills_a_spawn_started_in_the_folder(frida_env, monkeypatch,
                                                                  tmp_path):
    frida_srv, _root, target = frida_env
    swapped = tmp_path / "swapped"
    swapped.write_bytes(b"\x7fELF another program")

    def swap(argv):
        os.replace(swapped, argv[0])
        return argv[0]

    fake = _FakeFrida([], on_spawn=swap)
    out, why = _trace(frida_srv, fake, monkeypatch, target=str(target), spawn=True)
    assert out is None and "killed before it was resumed" in why
    assert [e[0] for e in fake.log] == ["spawn", "kill"]
    assert fake.cwds == [os.path.dirname(os.path.realpath(target))]


def test_an_attach_names_no_folder(frida_env, monkeypatch):
    import types

    frida_srv, _root, target = frida_env
    proc = types.SimpleNamespace(pid=100, name="parser", parameters={"path": str(target)})
    out, why = _trace(frida_srv, _FakeFrida([proc]), monkeypatch, target="100", spawn=False)
    assert why == ""
    header, _title, image = out.splitlines()[:3]
    assert "started_in" not in json.loads(header.split(": ", 1)[1])
    assert "cwd" not in json.loads(image.split(": ", 1)[1])


def test_both_tools_say_where_the_program_starts(frida_env):
    frida_srv, _root, _target = frida_env
    tools = {t.name: t for t in asyncio.run(frida_srv.mcp.list_tools())}
    for name in ("trace_sinks", "trace_custom_apis"):
        spec = tools[name].inputSchema["properties"]["args"]
        assert spec["description"].endswith("The program starts in its own folder, where "
                                             "stage_input_file puts input files.")
        assert spec["maxLength"] == 2000
