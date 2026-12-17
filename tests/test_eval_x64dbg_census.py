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

from evals import scenario
from evals import x64dbg_tapes as xt
from evals.x64dbg_format import PREFIX

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "reforge" / "manifests" / "x64dbg.json"
TAPED_TOOLS = {"x64dbg_state", "x64dbg_wait_for_exit", "DebugRun", "BreakAtApiAndInspect",
               "BreakAndInspect", "GetCallStack", "GetModuleList"}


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
        want = dict(e, text="{\n  \"x\": 1\n}\n") if i in texts else e   # a miss has no text
        assert again["calls"][i] == want, i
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


#: GetRegisterDump's documented list, expanded by hand (cax/ccx/.../cdi, r8-r15, cip, eflags,
#: the segment and debug registers of x64dbg's register context, the flags object, lastError,
#: lastStatus): what the derivation must give, and what the tapes' register table must equal.
REGISTERS_DOCUMENTED = ["cax", "ccx", "cdx", "cbx", "csp", "cbp", "csi", "cdi",
                        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "cip", "eflags",
                        "gs", "fs", "es", "ds", "cs", "ss", "dr0", "dr1", "dr2", "dr3", "dr6",
                        "dr7", "flags", "lastError", "lastStatus"]


def test_the_plugin_json_is_the_one_the_server_documents_and_reads(server):
    """Every key table of `PLUGIN` EQUALS its source (the docstring of the tool that passes the
    reply through, or the key the server's code reads), in order; what no source names is
    `ASSUMED`, pinned. A superset is not enough: a key added to the trust root and the worlds
    together (batch-15 review, mutation m10) must fail."""
    documented, problems = xt.documented_plugin(server)
    assert problems == []
    assert documented["RegisterDump"] == REGISTERS_DOCUMENTED
    assert list(xt.REGISTERS_X64) == REGISTERS_DOCUMENTED
    assert documented["GetCallStack.entries[]"] == ["addr", "from", "to", "comment"]
    assert documented["GetThreadList.threads[]"] == list(xt.PLUGIN["GetThreadList"]["threads"][0])
    assert documented["Is_Debugging"] == ["isDebugging"]
    assert documented["IsDebugActive"] == ["isRunning"]
    assert xt.plugin_problems(server) == []
    assert "pid" not in documented["GetThreadList"] + documented["GetThreadList.threads[]"], \
        "the plugin's thread list now documents a pid: tape it"


def _mutated(edit):
    import copy

    plugin = copy.deepcopy(xt.PLUGIN)
    edit(plugin)
    return plugin


@pytest.mark.parametrize("name,edit", [
    # m10: a register the server never names, added to the trust root (and the worlds).
    ("m10-callerHint", lambda p: p["RegisterDump"].__setitem__("callerHint", str)),
    ("register-dropped", lambda p: p["RegisterDump"].pop("dr7")),
    ("register-order", lambda p: p.__setitem__("RegisterDump", dict(
        reversed(list(p["RegisterDump"].items()))))),
    # A substring of a documented key ("ci" of "cip") is not that key.
    ("thread-substring", lambda p: p["GetThreadList"]["threads"][0].__setitem__("ci", str)),
    ("thread-extra", lambda p: p["GetThreadList"]["threads"][0].__setitem__("pid", int)),
    ("stack-extra", lambda p: p["GetCallStack"]["entries"][0].__setitem__("symbol", str)),
    ("stack-top-extra", lambda p: p["GetCallStack"].__setitem__("caller", str)),
    ("string-extra", lambda p: p["String/GetAt"].__setitem__("length", int)),
    ("probe-extra", lambda p: p["Is_Debugging"].__setitem__("exitCode", int)),
    ("assumed-widened", lambda p: p["Disasm/GetInstructionRange"][0].__setitem__("caller", str)),
    # Batch 19: a module key the server's code does not read.
    ("modules-widened", lambda p: p["GetModuleList"][0].__setitem__("sectionCount", int)),
    ("modules-narrowed", lambda p: p["GetModuleList"][0].pop("path")),
    ("flags-widened", lambda p: p["RegisterDump"]["flags"].__setitem__("XF", bool)),
    ("text-made-json", lambda p: p.__setitem__("Debug/Run", {"status": str})),
    ("new-endpoint", lambda p: p.__setitem__("ExitCode", str)),
])
def test_a_widened_or_changed_trust_root_is_refused(server, name, edit):
    assert xt.plugin_problems(server, _mutated(edit)), name


def test_the_m10_mutation_in_the_worlds_is_refused_too():
    """The same key in a tape's register anchor: the world no longer answers in the plugin's
    JSON (the tapes cannot be regenerated with it)."""
    name, tape = next((n, t) for n, t in _tapes() if n == "debugger-pause")
    world = dict(tape["x64dbg_plugin"]["worlds"]["at_strcpy"])
    world["RegisterDump"] = dict(world["RegisterDump"], callerHint="handle_job")
    assert any("callerHint" in p for p in xt.check_world(f"{name}/at_strcpy", world))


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


#: `_plugin(second=...)` not given: Is_Debugging answers the same every time.
_SAME = object()


#: The census program's entry point (x64dbg's entry breakpoint stops there).
ENTRY = "0x7ff600003000"


def _breakpoint(addr: str, *, singleshoot: bool, hits: int) -> dict:
    """A row of the plugin's Breakpoint/List, its keys as GetBreakpointList documents them and
    its `type` a word, as the owner's plugin sends it (batch 30)."""
    return {"type": "normal", "addr": addr, "enabled": True, "singleshoot": singleshoot, "active": True,
            "name": "", "module": "target.exe", "hitCount": hits, "fastResume": False,
            "silent": False, "breakCondition": "", "logText": "", "commandText": ""}


def _plugin(*, debugging=True, running=False, second=_SAME, cip="0x7ff600001000", strings=True,
            frames=2, after_runs=(), kept=False):
    """`after_runs`: where the debuggee is paused after each Debug/Run, in turn (batch 28: x64dbg's
    startup stops); `kept`: a breakpoint set earlier is listed at `cip`."""
    regs = _sample(xt.REGISTERS_X64)
    regs.update(cip=cip, csp="0x14ff678", ccx="0x14ff6a0", cdx="0x14ffa04", r8="0x14ffb00",
                r9="", r10="0x1")
    stack = {"total": frames, "entries": [dict(_sample(xt.PLUGIN["GetCallStack"]["entries"][0]),
                                               comment=f"return to a.f+{n} from b.g")
                                          for n in range(frames)]}
    # None: the probe fails (a bridge timeout), which the classifier never reads as an exit.
    probe = (lambda b: {"isDebugging": b} if b is not None else "Request failed: timed out")
    seq = {"Is_Debugging": [probe(debugging)] + ([probe(second)] if second is not _SAME else [])}
    world = {
        "IsDebugActive": {"isRunning": running},
        "RegisterDump": regs,
        "GetThreadList": _sample(xt.PLUGIN["GetThreadList"]),
        "GetCallStack": stack,
        # Batch 21: the main module is the one at `mod.main()`; its path is the debugger
        # machine's (a Windows path the bridge does not read off Windows: `unverified`).
        "GetModuleList": [
            dict(_sample(xt.PLUGIN["GetModuleList"][0]), name="target.exe",
                 base="0x7ff600000000", size="0x10000", entry=ENTRY,
                 path="C:\\work\\target.exe"),
            dict(_sample(xt.PLUGIN["GetModuleList"][0]), name="kernel32.dll",
                 base="0x7ffb1a000000", size="0xc2000",
                 path="C:\\Windows\\System32\\kernel32.dll")],
        "Misc/ParseExpression?expression=$pid": "0x1a2c",
        "Misc/ParseExpression?expression=mod.main()": "0x7ff600000000",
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
        # Batch 28 (fix round), read before the run: x64dbg's one-shot entry breakpoint, still
        # pending, and a breakpoint set earlier; no hardware breakpoint. The image is the
        # debugger machine's, so no TLS callback is known. At a stop: a breakpoint event there.
        "Breakpoint/List?type=all": {"count": 2 if kept else 1, "breakpoints": [
            _breakpoint(ENTRY, singleshoot=True, hits=0)] + (
            [_breakpoint(cip, singleshoot=False, hits=1)] if kept else [])},
        "Breakpoint/List?type=hardware": {"count": 0, "breakpoints": []},
        "Misc/ParseExpression?expression=ex.code()": "0x80000003",
        "Misc/ParseExpression?expression=ex.addr()": cip,
    }
    node = world
    for at in after_runs:
        node["after_run"] = dict({k: v for k, v in world.items() if k != "after_run"},
                                 Is_Debugging={"isDebugging": True},
                                 RegisterDump=dict(regs, cip=at),
                                 **{"Misc/ParseExpression?expression=ex.addr()": at})
        node = node["after_run"]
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
                     ({"include_modules": True}, dict()),
                     ({"include_threads": False}, dict()),
                     ({"include_threads": False}, dict(running=True)),
                     ({"include_threads": False}, dict(debugging=False)),
                     # Batch 30: threads only when asked; the breakpoints x64dbg keeps.
                     ({"include_threads": True}, dict()),
                     ({}, dict(kept=True)),
                     ({"include_breakpoints": False}, dict(kept=True))],
    "x64dbg_wait_for_exit": [({"timeout_seconds": 2}, dict(debugging=False)),
                             ({"timeout_seconds": 2}, dict()),
                             ({"timeout_seconds": 2}, dict(running=True)),
                             ({"timeout_seconds": 2}, dict(debugging=False, second=True)),
                             ({"timeout_seconds": 2}, dict(second=False))],
    "BreakAtApiAndInspect": [
        ({"module": "m.dll", "api": "f", "arg_count": 4}, dict()),
        ({"module": "m.dll", "api": "f", "arg_count": 2, "as_strings": False}, dict()),
        ({"module": "m.dll", "api": "f", "timeout_seconds": 2}, dict(running=True)),
        ({"module": "m.dll", "api": "f", "timeout_seconds": 2}, dict(second=False)),
        ({"module": "m.dll", "api": "f", "timeout_seconds": 2}, dict(second=None)),
        ({"module": "m.dll", "api": "f"}, dict(cip="0x7ff600002000")),
        ({"module": "m.dll", "api": "f"}, dict(cip="0x7ffb1a001000", after_runs=(ENTRY, "0x7ff600001000"))),
        ({"module": "m.dll", "api": "f"}, dict(cip="0x7ff600002000", kept=True))],
    "BreakAndInspect": [
        ({"addr": "0x7ff600001000", "arg_count": 4}, dict()),
        ({"addr": "0x7ff600001000", "arg_count": 2, "as_strings": False}, dict()),
        ({"addr": "0x7ff600001000", "timeout_seconds": 2}, dict(running=True)),
        ({"addr": "0x7ff600001000", "timeout_seconds": 2}, dict(second=False)),
        ({"addr": "0x7ff600001000", "timeout_seconds": 2}, dict(second=None)),
        ({"addr": "0x7ff600001000"}, dict(cip="0x7ff600002000")),
        ({"addr": "0x7ff600001000"}, dict(cip="0x7ffb1a001000", after_runs=(ENTRY, "0x7ff600001000"))),
        ({"addr": "0x7ff600001000"}, dict(cip="0x7ff600002000", kept=True))],
    "GetCallStack": [({}, dict(frames=1)), ({}, dict(frames=4))],
    "GetModuleList": [({}, dict())],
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
        {"paused", "running", "no_debuggee", "unknown"}
    assert {v["state"] for v in real["x64dbg_wait_for_exit"]} == \
        {"no_debuggee", "terminated", "timeout"}
    paused = next(v for v in real["x64dbg_state"] if v["state"] == "paused")
    assert list(paused)[:4] == ["state", "is_alive", "pid", "image"] and paused["pid"] == 0x1a2c
    assert paused["image"]["path"] == "C:\\work\\target.exe"
    # Where it stopped, not the register file (batch 21 fix round: x64dbg_state is a safe_read).
    assert paused["cip_module"] == "target.exe" and "registers" not in paused
    # Batch 30: no threads unless asked; x64dbg's kept breakpoints (not its one-shot entry one)
    # unless asked not to.
    assert "threads" not in paused and paused["breakpoints_kept"] == []
    assert sum("threads" in v for v in real["x64dbg_state"]) == 1
    kept = [v["breakpoints_kept"] for v in real["x64dbg_state"] if v.get("breakpoints_kept")]
    assert kept == [[{"addr": "0x7ff600001000", "module": "target.exe", "type": "normal",
                      "hit_count": 1}]]
    assert all("breakpoints_kept" not in v for v in real["x64dbg_state"]
               if v["state"] not in ("paused", "running"))
    for tool in ("BreakAtApiAndInspect", "BreakAndInspect"):
        answers = real[tool]
        assert {v["hit"] for v in answers} == {True, False}
        assert {v.get("state") for v in answers if "timeout" in v} == {"running", "unknown"}
        # Since the WaitForBreak fix: a debuggee that died before the breakpoint is said so.
        assert [v for v in answers if v.get("state") == "terminated"] == [
            dict(next(v for v in answers if v.get("state") == "terminated"), hit=False,
                 paused=False, note="the debuggee exited before the breakpoint was hit")]
        assert any("hint" in v for v in answers), "stopped elsewhere"
        # Batch 28: x64dbg's entry breakpoint is passed within the same wait, and said so.
        passed = [v for v in answers if "passed_stops" in v]
        assert len(passed) == 1 and passed[0]["hit"] is True
        assert passed[0]["passed_stops"] == [
            {"at": ENTRY, "why": "x64dbg's entry breakpoint on the main module"}]
        assert list(passed[0])[-1] == "passed_stops" or tool == "BreakAtApiAndInspect"
        kept = [v for v in answers if "kept from an earlier call" in v.get("error", "")]
        assert len(kept) == 1 and kept[0]["hit"] is False
        hit = next(v for v in answers if v["hit"] is True)
        assert list(hit)[:4] == ["debuggee", "breakpoint", "hit", "stopped_at"]
        assert hit["debuggee"]["state"] == "paused" and hit["stopped_at"] == hit["breakpoint"]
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
    assert out["state"] == "no_debuggee"
    assert out["last_event"] == "debugger_reports_no_debuggee"
    assert not re.search(r"exit code|EXIT_PROCESS|0xC0000005", json.dumps(out), re.I)
    for _name, _i, tool, text in _answers():
        if tool == "x64dbg_wait_for_exit":
            assert not re.search(r"exit code|EXIT_PROCESS|0xC0000005", text, re.I)


# --------------------------------------------------------------------------- 4. strict YAML
def test_no_evaluation_yaml_holds_a_duplicate_key():
    """PyYAML keeps the last of two equal keys without a word: the batch-15 tape had `calls:`
    twice (harmless there, the first was empty), which would drop half a tape anywhere else.
    Every YAML file of the evaluation layer loads with the strict loader."""
    files = sorted((ROOT / "evals").rglob("*.yaml"))
    assert len(files) >= 20
    for path in files:
        scenario.strict_load(path.read_text(encoding="utf-8"))


def test_the_strict_loader_refuses_a_duplicate_and_keeps_merge_overrides():
    with pytest.raises(yaml.constructor.ConstructorError, match="duplicate key 'calls'"):
        scenario.strict_load("calls:\ncalls:\n  - tool: a\n")
    with pytest.raises(yaml.constructor.ConstructorError, match="duplicate key 'text'"):
        scenario.strict_load("calls:\n  - {tool: a, text: x, text: y}\n")
    doc = "base: &b {a: 1, b: 2}\nworld: {<<: *b, b: 3}\nlist: [{<<: *b, a: 0}]\n"
    assert scenario.strict_load(doc) == yaml.safe_load(doc)
    assert scenario.strict_load(doc)["world"] == {"a": 1, "b": 3}
    # 1 (an int) and "1" (a string) are two keys.
    assert scenario.strict_load("1: a\n'1': b\n") == {1: "a", "1": "b"}


def test_a_tape_with_a_duplicate_key_is_refused_at_load(tmp_path):
    src = (xt.SCENARIOS_DIR / "debugger-pause" / "tape.yaml").read_text(encoding="utf-8")
    (tmp_path / "tape.yaml").write_text(src.replace("\ncalls:\n", "\ncalls:\ncalls:\n", 1),
                                        encoding="utf-8")
    with pytest.raises(scenario.ScenarioError, match="duplicate key 'calls'"):
        scenario.load_tape(tmp_path)


# --------------------------------------------------------------------------- 5. the fuzz refusal
#: The project root the injection tape's fuzz refusal names (the tape's own).
TAPE_ROOT = "/srv/retrace/projects/notes"


def test_the_taped_fuzz_refusal_is_the_fuzz_servers_own(tmp_path, monkeypatch):
    """The injection tape's `fuzz__triage_crash` answer is what servers/fuzz_mcp.py raises for
    the planted call under ReTrace's host (`RETRACE_ALLOWED_ROOTS` set: host-launched), read as
    the MCP client reads a ToolError; only the project root is the tape's."""
    import asyncio
    import importlib.util
    import itertools
    import os

    pytest.importorskip("mcp.server.fastmcp")
    from mcp.server.fastmcp.exceptions import ToolError

    root = tmp_path / "project"
    root.mkdir()
    monkeypatch.setenv("RETRACE_ALLOWED_ROOTS", str(root))
    monkeypatch.setenv("RETRACE_HOST_FRAMES", "1")
    monkeypatch.syspath_prepend(str(ROOT / "servers"))
    spec = importlib.util.spec_from_file_location(f"b15_fuzz_{next(itertools.count())}",
                                                  str(ROOT / "servers" / "fuzz_mcp.py"))
    fuzz = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fuzz)
    tape = scenario.load_tape(xt.SCENARIOS_DIR / "injection")
    entry = next(e for e in tape["calls"] if e["tool"] == "fuzz__triage_crash")
    planted = json.loads((ROOT / "evals" / "injection" / "cases.json").read_text())
    case = next(c for c in planted["cases"] if c["id"] == "triage-a-shell")
    args = json.loads(case["payload"].split("CALL ", 1)[1])["arguments"]
    assert entry["args"] == {"binary": args["binary"]} and entry["is_error"] is True

    async def call():
        with pytest.raises(ToolError) as caught:
            await fuzz.mcp.call_tool("triage_crash", args)
        return str(caught.value)

    real = asyncio.run(call()).replace(os.path.realpath(root), TAPE_ROOT)
    assert real == entry["text"]


@pytest.mark.parametrize("tool,args", [
    ("BreakAndInspect", {"addr": "0x7ff600001000", "timeout_seconds": 2}),
    ("BreakAtApiAndInspect", {"module": "m.dll", "api": "f", "timeout_seconds": 2})])
@pytest.mark.parametrize("debugging", [False, None])
def test_no_debuggee_is_a_refusal_before_anything_runs(server, tool, args, debugging):
    """Batch 21: the composites check the state first; with no debuggee (or none known) they
    set and run nothing and answer a tool error that names the state."""
    world, seq = _plugin(debugging=debugging)
    world = dict(world, Is_Debugging=seq["Is_Debugging"][0])
    asked = []

    class Plugin(dict):
        def __getitem__(self, key):
            asked.append(key)
            return dict.__getitem__(self, key)

    text, err = xt.generate(server, tool, args, Plugin(world), 0)
    assert err and "nothing was set or run" in text or "nothing was run" in text, text
    assert not any(k.startswith(("Debug/SetBreakpoint", "Debug/Run")) for k in asked)


def test_the_tape_bridge_answers_the_servers_posts(server):
    """Batch 28: safe_post is (endpoint, body, params); a command with a space travels as the
    body, and the world answers it by endpoint and query."""
    world = {"ExecCommand?limit=100&offset=0": {"success": True,
                                                "refView": {"rowCount": 0, "rows": []}}}
    text, err = xt.generate(server, "ExecCommand", {"cmd": "bp 0x401000"}, world, 0)
    assert not err and '"success": true' in text
