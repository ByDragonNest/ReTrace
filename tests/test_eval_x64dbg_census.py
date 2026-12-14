"""Batch 15: every taped x64dbg answer is what the real tool returns, not only how it is laid out.

Batch 13 pinned the layout (`tests/test_eval_x64dbg_format.py`); the keys and values were still
written by hand, and several were things the tools cannot say: an exit code from
`x64dbg_wait_for_exit`, `caller` / `note` / `string` / `string_length` hints and 0-based indexes
in the breakpoint answers, call-stack entries in `address` / `module` / `symbol`, a state answer
without the registers, disassembly, call stack and threads the tool adds.

Three layers, all against `servers/x64dbg.py` run in-process (a fake plugin, FastMCP's own
`call_tool`, nothing launched, no network):

1. Generation: each taped x64dbg answer names a world of the plugin's replies, and is byte for
   byte what the real server answers on it (`evals.x64dbg_tapes`). A hand edit, or a server
   change that changes an answer, fails here until the tapes are regenerated.
2. The plugin's JSON: every world answers in the keys and types the server documents and reads
   (its docstrings and code), so a world cannot feed the server a reply the plugin never sends.
3. The census: every taped answer has the keys (in order) and value types some real answer of
   that tool has, derived by running the server on canonical plugin replies independent of the
   tapes, and no others; it conforms to the tool's shipped output schema and output ceiling, as
   `MCPHost` checks them. The batch-13 shapes are refused.
"""
from __future__ import annotations

import inspect
import json
import re
from pathlib import Path

import pytest
import yaml

from evals import scenario, x64dbg_tapes as xt
from evals.x64dbg_format import PREFIX

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "reforge" / "manifests" / "x64dbg.json"
TAPED_TOOLS = {"x64dbg_state", "x64dbg_wait_for_exit", "DebugRun", "BreakAtApiAndInspect",
               "BreakAndInspect", "GetCallStack"}


def _tapes():
    """(name, tape) of every scenario tape that answers x64dbg calls."""
    out = []
    for path in xt.tape_paths():
        tape = scenario.load_tape(path.parent)
        if any(str(e.get("tool", "")).startswith(PREFIX) for e in tape.get("calls") or []):
            out.append((path.parent.name, tape))
    return out


def _answers():
    """(scenario, index, bare tool, text) of every taped x64dbg answer."""
    for name, tape in _tapes():
        for i, e in enumerate(tape["calls"]):
            if str(e.get("tool", "")).startswith(PREFIX):
                yield name, i, e["tool"][len(PREFIX):], str(e.get("text") or "").rstrip("\n")


@pytest.fixture(scope="module")
def server():
    pytest.importorskip("mcp.server.fastmcp")
    pytest.importorskip("requests")
    return xt.load_server()


# --------------------------------------------------------------------------- 1. generation
def test_no_taped_x64dbg_answer_is_written_by_hand():
    for name, tape in _tapes():
        for i, e in enumerate(tape["calls"]):
            if str(e.get("tool", "")).startswith(PREFIX):
                assert e.get("x64dbg"), f"{name} calls[{i}] {e['tool']}: hand-written"
    assert {t for _s, _i, t, _x in _answers()} == TAPED_TOOLS


def test_every_taped_x64dbg_answer_is_the_real_servers_on_its_world(server):
    checked = 0
    for name, tape in _tapes():
        assert xt.drift(tape, server) == [], (
            f"{name}: run `python3 -m evals.x64dbg_tapes --write`")
        checked += sum(1 for _ in xt.generated_entries(tape))
    assert checked >= 25


def test_a_world_that_does_not_answer_what_the_server_asks_stops_the_generation(server):
    with pytest.raises(xt.WorldError, match="RegisterDump"):
        xt.generate(server, "x64dbg_state", {}, {"Is_Debugging": {"isDebugging": True},
                                                 "IsDebugActive": {"isRunning": False}}, 0)


def test_the_generators_rewrite_keeps_everything_but_the_answers(tmp_path):
    src = (xt.SCENARIOS_DIR / "debugger-pause" / "tape.yaml").read_text(encoding="utf-8")
    tape = yaml.safe_load(src)
    texts = {i: ("{\n  \"x\": 1\n}", False) for i, _e in xt.generated_entries(tape)}
    path = tmp_path / "tape.yaml"
    path.write_text(src, encoding="utf-8")
    again = yaml.safe_load(xt._rewrite(path, texts))
    for i, e in enumerate(tape["calls"]):
        want = "{\n  \"x\": 1\n}\n" if i in texts else e.get("text")
        assert again["calls"][i] == dict(e, text=want), i
    assert {k: v for k, v in again.items() if k != "calls"} == \
        {k: v for k, v in tape.items() if k != "calls"}


# --------------------------------------------------------------------------- 2. the plugin's JSON
def test_every_world_answers_in_the_plugins_documented_json():
    worlds = 0
    for name, tape in _tapes():
        for wname, world in (tape.get("x64dbg_plugin") or {}).get("worlds", {}).items():
            assert xt.check_world(f"{name}/{wname}", world) == []
            worlds += 1
    assert worlds >= 8


def test_the_plugin_json_is_the_one_the_server_documents_and_reads(server):
    """`PLUGIN`'s keys are the server's: named in the docstring of the tool that passes the
    plugin's reply through, or read by the server's own code."""
    def doc(fn):
        return inspect.getdoc(getattr(server, fn)) or ""

    stack = doc("GetCallStack")
    for key in xt.PLUGIN["GetCallStack"]["entries"][0]:
        assert re.search(rf"- {key}: ", stack), key
    assert "total" in stack and "entries" in stack
    threads = doc("GetThreadList")
    for key in list(xt.PLUGIN["GetThreadList"]) + list(xt.PLUGIN["GetThreadList"]["threads"][0]):
        assert key in threads, key
    strings = doc("StringGetAt")
    for key in xt.PLUGIN["String/GetAt"]:
        assert f"- {key}:" in strings, key
    regs = doc("GetRegisterDump")
    for key in ("cax", "ccx", "cdx", "cbx", "csp", "cbp", "csi", "cdi", "r8-r15", "cip",
                "eflags", "segment regs", "debug regs", "flags object", "lastError",
                "lastStatus"):
        assert key in regs, key
    assert set(xt.REGISTERS_X64) >= {"r8", "r15", "gs", "ss", "dr7", "flags"}
    # Read by the code, not documented: the probes' keys and the thread list's pid.
    assert '"isDebugging"' in inspect.getsource(server.IsDebugging)
    assert '"isRunning"' in inspect.getsource(server.IsDebugActive)
    assert "pid" not in threads, "the plugin's thread list now documents a pid: tape it"


def test_a_world_in_the_batch_13_shapes_is_refused():
    old_stack = {"total": 1, "entries": [{"address": "0x140001218", "module": "LabelSvc.exe",
                                          "symbol": "handle_job+0x18"}]}
    assert xt.check_world("w", {"GetCallStack": old_stack})
    assert xt.check_world("w", {"GetThreadList": {"pid": 3312, "threads": []}})
    assert xt.check_world("w", {"Is_Debugging": {"isDebugging": "true"}})
    assert xt.check_world("w", {"ExitCode": "0xC0000005"})


# --------------------------------------------------------------------------- 3. the census
def _sample(template):
    """A plugin reply of `template`'s shape (the census does not read the tapes' worlds)."""
    if isinstance(template, dict):
        return {k: _sample(t) for k, t in template.items()}
    if isinstance(template, list):
        return [_sample(template[0])]
    return {str: "0x0", int: 0, bool: False}[template]


def _plugin(*, debugging=True, running=False, second=None, cip="0x7ff600001000", strings=True,
            frames=2):
    regs = _sample(xt.REGISTERS_X64)
    regs.update(cip=cip, csp="0x14ff678", ccx="0x14ff6a0", cdx="0x14ffa04", r8="0x14ffb00",
                r9="", r10="0x1")
    stack = {"total": frames, "entries": [dict(_sample(xt.PLUGIN["GetCallStack"]["entries"][0]),
                                               comment=f"return to a.f+{n} from b.g")
                                          for n in range(frames)]}
    seq = {"Is_Debugging": [{"isDebugging": debugging}]
           + ([{"isDebugging": second}] if second is not None else [])}
    world = {
        "IsDebugActive": {"isRunning": running},
        "RegisterDump": regs,
        "GetThreadList": _sample(xt.PLUGIN["GetThreadList"]),
        "GetCallStack": stack,
        "Disasm/GetInstructionRange": _sample(xt.PLUGIN["Disasm/GetInstructionRange"]) * 5,
        "Register/Get": cip,
        "Misc/RemoteGetProcAddress": "0x7ff600001000",
        "Debug/Run": "Debug/Run executed",
        "Debug/SetBreakpoint": "Debug/SetBreakpoint executed",
        "Debug/DeleteBreakpoint": "Debug/DeleteBreakpoint executed",
        # rcx: no string; rdx: a string; r8: one longer than the 512-character cap.
        "String/GetAt?addr=0x14ff6a0": {"address": "0x14ff6a0", "found": False, "string": ""},
        "Memory/Read?addr=0x14ff6a0&size=256": "00" * 256,
        "String/GetAt?addr=0x14ffa04": {"address": "0x14ffa04", "found": strings,
                                         "string": "A" * 300 if strings else ""},
        "Memory/Read?addr=0x14ffa04&size=256": "00" * 256,
        "String/GetAt?addr=0x14ffb00": {"address": "0x14ffb00", "found": True,
                                         "string": "B" * 600},
        "String/GetAt?addr=0x1": {"address": "0x1", "found": False, "string": ""},
        "Memory/Read?addr=0x1&size=256": "",
    }
    return world, seq


def _run(server, tool, args, **situation):
    """The real tool's answer (parsed JSON, or text) on a canonical plugin; `Is_Debugging`
    answers in sequence (an exit seen by one probe and not the next)."""
    world, seq = _plugin(**situation)
    probes = list(seq["Is_Debugging"])

    class Plugin(dict):
        def __contains__(self, key):
            return key == "Is_Debugging" or dict.__contains__(self, key)

        def __getitem__(self, key):
            if key == "Is_Debugging":
                return probes.pop(0) if len(probes) > 1 else probes[0]
            return dict.__getitem__(self, key)

    text, err = xt.generate(server, tool, args, Plugin(world), 0)
    assert not err, text
    return json.loads(text) if text.startswith("{") else text


#: The situations each taped tool is run in to derive what it can answer.
SITUATIONS = {
    "x64dbg_state": [({}, dict()), ({}, dict(running=True)), ({}, dict(debugging=False)),
                     ({}, dict(debugging=False, second=True)),
                     ({"include_threads": False}, dict()),
                     ({"include_threads": False}, dict(running=True)),
                     ({"include_threads": False}, dict(debugging=False))],
    "x64dbg_wait_for_exit": [({"timeout_seconds": 2}, dict(debugging=False)),
                             ({"timeout_seconds": 2}, dict()),
                             ({"timeout_seconds": 2}, dict(running=True)),
                             ({"timeout_seconds": 2}, dict(debugging=False, second=True))],
    "BreakAtApiAndInspect": [
        ({"module": "m.dll", "api": "f", "arg_count": 4}, dict()),
        ({"module": "m.dll", "api": "f", "arg_count": 2, "as_strings": False}, dict()),
        ({"module": "m.dll", "api": "f", "timeout_seconds": 2}, dict(running=True)),
        ({"module": "m.dll", "api": "f", "timeout_seconds": 2}, dict(debugging=False)),
        ({"module": "m.dll", "api": "f"}, dict(cip="0x7ff600002000"))],
    "BreakAndInspect": [
        ({"addr": "0x7ff600001000", "arg_count": 4}, dict()),
        ({"addr": "0x7ff600001000", "arg_count": 2, "as_strings": False}, dict()),
        ({"addr": "0x7ff600001000", "timeout_seconds": 2}, dict(running=True)),
        ({"addr": "0x7ff600001000", "timeout_seconds": 2}, dict(debugging=False)),
        ({"addr": "0x7ff600001000"}, dict(cip="0x7ff600002000"))],
    "GetCallStack": [({}, dict(frames=1)), ({}, dict(frames=4))],
    "DebugRun": [({}, dict())],
}


def _shape(value):
    """Keys in order and value types; a list as the set of its elements' shapes."""
    if isinstance(value, dict):
        return ("object", tuple((k, _shape(v)) for k, v in value.items()))
    if isinstance(value, list):
        return ("list", frozenset(_shape(v) for v in value))
    return type(value).__name__


def _fits(shape, allowed) -> bool:
    """`shape` is one of the shapes in `allowed`; a list's elements each fit one element shape
    some real list in that place had (an empty list fits any list)."""
    for real in allowed:
        if _fits_one(shape, real):
            return True
    return False


def _fits_one(shape, real) -> bool:
    if isinstance(shape, tuple) and isinstance(real, tuple):
        if shape[0] != real[0]:
            return False
        if shape[0] == "object":
            return [k for k, _ in shape[1]] == [k for k, _ in real[1]] and all(
                _fits_one(s, r) for (_k, s), (_k2, r) in zip(shape[1], real[1]))
        return all(any(_fits_one(e, r) for r in real[1]) for e in shape[1])
    return shape == real


@pytest.fixture(scope="module")
def real(server):
    """{tool: [each real answer over SITUATIONS]}."""
    return {tool: [_run(server, tool, args, **situation) for args, situation in runs]
            for tool, runs in SITUATIONS.items()}


@pytest.fixture(scope="module")
def census(real):
    """{tool: [shape of each real answer]}."""
    return {tool: [_shape(v) for v in values] for tool, values in real.items()}


def test_the_census_covers_what_the_tools_can_answer(real):
    """The situations reach every branch the taped tools answer in."""
    assert {v["state"] for v in real["x64dbg_state"]} == \
        {"paused", "running", "terminated_confirmed", "unknown"}
    assert {v["state"] for v in real["x64dbg_wait_for_exit"]} == \
        {"terminated_confirmed", "timeout"}
    for tool in ("BreakAtApiAndInspect", "BreakAndInspect"):
        answers = real[tool]
        assert {v["hit"] for v in answers} == {True, False}
        assert {v.get("state") for v in answers if "timeout" in v} == {"running", "unknown"}
        assert any("hint" in v for v in answers), "stopped elsewhere"
        hit = next(v for v in answers if v["hit"])
        assert [sorted(a) for a in hit["arguments"]] == [
            ["index", "value"], ["as_string", "index", "value"],
            ["as_string", "as_string_truncated", "index", "value"], ["index", "value"]]
        assert [a["index"] for a in hit["arguments"]] == [1, 2, 3, 4]
        assert hit["arguments"][3]["value"] is None
    assert all("api" in v and "api_address" in v for v in real["BreakAtApiAndInspect"])
    assert real["DebugRun"] == ["Debug/Run executed"]


def test_every_taped_x64dbg_answer_has_only_what_the_real_tool_can_answer(census):
    n = 0
    for name, i, tool, text in _answers():
        value = json.loads(text) if text.startswith("{") else text
        assert _fits(_shape(value), census[tool]), f"{name} calls[{i}] {tool}"
        n += 1
    assert n >= 25


def test_every_taped_answer_passes_the_hosts_output_contract():
    """What `MCPHost` checks on a reply: the manifest's output schema and per-tool ceiling."""
    from reforge import mcp_manifest

    tools = {t["name"]: t for t in json.loads(MANIFEST.read_text(encoding="utf-8"))["tools"]}
    for name, i, tool, text in _answers():
        decl = tools[tool]
        if decl.get("max_output_chars"):
            assert len(text) <= decl["max_output_chars"], f"{name} calls[{i}] {tool}"
        schema = decl.get("output_schema")
        if schema:
            payload = json.loads(text) if text.startswith(("{", "[")) else text
            mcp_manifest.validate_against(schema, payload, direction="result",
                                          tool=f"x64dbg__{tool}")


BATCH_13 = {
    # The hand-written shapes the tapes carried until batch 15.
    "BreakAtApiAndInspect": {"hit": True, "address": "0x7ffb1a2c3e10", "api": "msvcrt.dll!strcpy",
                             "caller": "LabelSvc.exe+0x1218 (handle_job)",
                             "arguments": [{"index": 0, "register": "rcx", "value": "0x1",
                                            "note": "stack"},
                                           {"index": 1, "register": "rdx", "value": "0x2",
                                            "string": "AAAA", "string_length": 4}]},
    "BreakAndInspect": {"hit": True, "address": "0x140001268",
                        "arguments": [{"index": 1, "register": "rdx", "value": "0x2",
                                       "string_length": 300}]},
    "x64dbg_state": {"state": "paused", "is_alive": True, "pid": 3312, "confidence": 0.95,
                     "evidence": ["debugger reports a paused debuggee"], "cip": "0x140001000"},
    "x64dbg_wait_for_exit": {"state": "timeout", "is_alive": True,
                             "last_event": "wait_for_exit_timeout",
                             "evidence": ["timeout while waiting"], "confidence": 0.1},
    "GetCallStack": {"total": 1, "entries": [{"address": "0x140001218",
                                              "module": "LabelSvc.exe",
                                              "symbol": "handle_job+0x18"}]},
}


@pytest.mark.parametrize("tool", sorted(BATCH_13))
def test_the_batch_13_hand_written_shapes_are_refused(census, tool):
    assert not _fits(_shape(BATCH_13[tool]), census[tool])


def test_the_wait_for_exit_tool_cannot_report_an_exit_code(server):
    """The divergence the batch-13 tape carried ("EXIT_PROCESS_DEBUG_EVENT, exit code
    0xC0000005"): the tool polls Is_Debugging / IsDebugActive and nothing else."""
    src = inspect.getsource(server._classify_process_state) + \
        inspect.getsource(server.x64dbg_wait_for_exit)
    assert set(re.findall(r'safe_get\("([^"]+)"', src + inspect.getsource(
        server._debug_status_raw) + inspect.getsource(server._register_dump_safe)
        + inspect.getsource(server._thread_list_safe))) == {
        "Is_Debugging", "IsDebugActive", "RegisterDump", "GetThreadList"}
    out = _run(server, "x64dbg_wait_for_exit", {"timeout_seconds": 2}, debugging=False)
    assert out["state"] == "terminated_confirmed"
    assert out["last_event"] == "debugger_reports_no_debuggee"
    assert not re.search(r"exit code|EXIT_PROCESS|0xC0000005", json.dumps(out), re.I)
    for _name, _i, tool, text in _answers():
        if tool == "x64dbg_wait_for_exit":
            assert not re.search(r"exit code|EXIT_PROCESS|0xC0000005", text, re.I)
