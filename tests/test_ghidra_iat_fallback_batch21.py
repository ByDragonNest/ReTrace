"""Batch 21, part C: an import called through the import table is not "unused".

In the real run the model refuted a real CreateProcessA call (an untrusted search path lead,
CWE-426/427) as a "dead import": `get_function_xrefs` and `decompile_callers` look a function up
by NAME, and the GhidraMCP 1.x plugin finds no reference to an import's name when the program
calls it through its import-table slot (`call dword ptr [IAT]`): Ghidra records that call
against the import's EXTERNAL address (a COMPUTED_CALL from the call site) and the slot (a DATA
reference from no function; a `mov reg, [slot]` before `call reg` READs it). The bridge answered
"No references found" / "No call sites found", which reads as "never called".

Now, when the name is an import and nothing is found by name, the bridge reads the references to
the import's address and its slots, and an empty answer never implies the import is unused. A fake
1.x plugin answers; nothing is launched.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from urllib.parse import urlparse

import pytest

pytest.importorskip("mcp")
pytest.importorskip("requests")

from evals import bridge_format as bf  # noqa: E402
from reforge import evidence  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
EXT = "EXTERNAL:00000002"
SLOT = "0040a0c0"
IMPORTS = "WriteFile -> EXTERNAL:00000001\nCreateProcessA -> EXTERNAL:00000002\n" \
          "GetProcAddress -> EXTERNAL:00000003"


def _bridge():
    spec = importlib.util.spec_from_file_location("b21_bridge",
                                                  str(ROOT / "servers" / "bridge_mcp_ghidra.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Resp:
    def __init__(self, status, text):
        self.status_code = status
        self._body = text.encode("utf-8")

    def iter_content(self, _size):
        yield self._body

    def close(self):
        pass


class Plugin:
    """A GhidraMCP 1.x plugin: `xrefs[address]` the references to an address; function_xrefs
    by name finds nothing (no function of that name: an import)."""

    def __init__(self, xrefs, imports=IMPORTS, by_name="", disasm=None):
        self.xrefs, self.imports, self.by_name = xrefs, imports, by_name
        self.disasm = DISASM if disasm is None else disasm
        self.calls = []

    def get(self, url, params=None, **_kw):
        path = urlparse(url).path.strip("/")
        params = dict(params or {})
        self.calls.append((path, params))
        if path == "health":
            return _Resp(404, "")
        if path == "imports":
            lines = self.imports.split("\n")
            return _Resp(200, "\n".join(lines[int(params["offset"]):
                                             int(params["offset"]) + int(params["limit"])]))
        if path == "disassemble_function":
            for _entry, rows in self.disasm.items():
                if any(r.startswith(params["address"] + ":") for r in rows):
                    return _Resp(200, "\n".join(rows))
            return _Resp(200, f"No function found at or containing address {params['address']}")
        if path == "function_xrefs":
            return _Resp(200, self.by_name or f"No references found to function: {params['name']}")
        if path == "xrefs_to":
            return _Resp(200, self.xrefs.get(params["address"], ""))
        if path == "decompile_function":
            return _Resp(200, f"void FUN_{params['address']}(void) {{ CreateProcessA(0, \"helper.exe\"); }}")
        return _Resp(404, "")

    def post(self, url, data=None, **_kw):
        return self.get(url, data)


@pytest.fixture()
def bridge(monkeypatch):
    monkeypatch.setenv("RETRACE_HOST_FRAMES", "1")
    return _bridge()


#: The two callers as Ghidra 1.x disassembles them: FUN_00401200 calls through the slot
#: (`call [slot]`); FUN_00402000 loads it into esi and calls esi two instructions later.
DISASM = {
    "00401200": ["00401200: PUSH EBP", "00401230: PUSH 0x0",
                 "00401234: CALL dword ptr [0x0040a0c0]", "0040123a: RET"],
    "00402000": ["00402000: PUSH ESI", "00402010: MOV ESI,dword ptr [0x0040a0c0] ; the IAT slot",
                 "00402016: PUSH 0x0", "00402018: CALL ESI", "0040201a: RET"],
}
THROUGH_IAT = {
    EXT: f"From 00401234 in FUN_00401200 [COMPUTED_CALL]\nFrom {SLOT} [DATA]",
    SLOT: "From 00401234 in FUN_00401200 [INDIRECTION]\nFrom 00402010 in FUN_00402000 [READ]",
}


def test_get_function_xrefs_falls_back_to_the_import_address(bridge, monkeypatch):
    plugin = Plugin(THROUGH_IAT)
    monkeypatch.setattr(bridge, "_SESSION", plugin)
    out = bridge.get_function_xrefs("CreateProcessA")
    assert out[0].startswith("(no references by name: 4 reference(s) to the import "
                             "'CreateProcessA' through its address EXTERNAL:00000002")
    assert "From 00401234 in FUN_00401200 [COMPUTED_CALL]" in out
    assert "From 00402010 in FUN_00402000 [READ]" in out          # mov reg, [slot]
    assert ("xrefs_to", {"address": EXT, "offset": 0, "limit": bridge.IMPORT_REF_CAP}) \
        in plugin.calls
    assert ("xrefs_to", {"address": SLOT, "offset": 0, "limit": bridge.IMPORT_REF_CAP}) \
        in plugin.calls


def test_decompile_callers_reaches_the_call_through_the_iat(bridge, monkeypatch):
    monkeypatch.setattr(bridge, "_SESSION", Plugin(THROUGH_IAT))
    out = bridge.decompile_callers.fn("CreateProcessA") if hasattr(
        bridge.decompile_callers, "fn") else bridge.decompile_callers("CreateProcessA")
    head = out.split("\n", 1)[0]
    assert head.startswith("# Callers of 'CreateProcessA' (through the import's address "
                           "EXTERNAL:00000002: none by name): ")
    assert "FUN_00401200 @ 00401234" in head and "FUN_00402000 @ 00402010" in head
    assert "helper.exe" in out
    assert "No call sites" not in out


def test_no_reference_anywhere_never_says_unused(bridge, monkeypatch):
    monkeypatch.setattr(bridge, "_SESSION", Plugin({}))
    xrefs = bridge.get_function_xrefs("CreateProcessA")
    callers = bridge.decompile_callers.fn("CreateProcessA") if hasattr(
        bridge.decompile_callers, "fn") else bridge.decompile_callers("CreateProcessA")
    for text in ("\n".join(xrefs), callers):
        assert "No references found" not in text and "No call sites found" not in text
        assert "may still be called through a thunk" in text and EXT in text
        # The batch-16 empty-answer table knows this answer: it grounds nothing about the name.
        for tool in ("get_function_xrefs", "decompile_callers"):
            assert evidence.is_empty_answer(text, server="ghidra", tool=tool,
                                            location={"function": "CreateProcessA"})


def test_a_function_that_is_not_an_import_keeps_the_plugins_answer(bridge, monkeypatch):
    monkeypatch.setattr(bridge, "_SESSION", Plugin(THROUGH_IAT))
    assert bridge.get_function_xrefs("parse_request") == \
        ["No references found to function: parse_request"]
    out = bridge.decompile_callers.fn("parse_request") if hasattr(
        bridge.decompile_callers, "fn") else bridge.decompile_callers("parse_request")
    assert out.startswith("No call sites found for 'parse_request'")


def test_references_by_name_are_used_as_before(bridge, monkeypatch):
    plugin = Plugin(THROUGH_IAT, by_name="From 00409000 in main [UNCONDITIONAL_CALL]")
    monkeypatch.setattr(bridge, "_SESSION", plugin)
    assert bridge.get_function_xrefs("CreateProcessA") == \
        ["From 00409000 in main [UNCONDITIONAL_CALL]"]
    assert not any(p == "imports" for p, _ in plugin.calls)


def test_an_unreadable_import_list_keeps_the_plugins_answer(bridge, monkeypatch):
    plugin = Plugin(THROUGH_IAT)
    plugin.imports = "No program loaded"
    monkeypatch.setattr(bridge, "_SESSION", plugin)
    assert bridge.get_function_xrefs("CreateProcessA") == \
        ["No references found to function: CreateProcessA"]


class _World:
    """The replica's world: imports and references by address (`bridge_format.listing_answer`)."""

    def __init__(self, xrefs):
        self.xrefs = xrefs

    def imports(self):
        return [(line.split(" -> ")[0], line.split(" -> ")[1]) for line in IMPORTS.split("\n")]

    def references_to_name(self, name):
        return []

    def references_to_address(self, address):
        lines = self.xrefs.get(address)
        if lines is None:
            return None
        return [bf.parse_ref_line(x) for x in lines.split("\n")]


@pytest.mark.parametrize("xrefs", [THROUGH_IAT, {}])
@pytest.mark.parametrize("args", [{"name": "CreateProcessA"}, {"name": "createprocessa"},
                                  {"name": "CreateProcessA", "offset": 1, "limit": 2},
                                  {"name": "parse_request"}])
def test_the_eval_replica_is_the_bridge(bridge, monkeypatch, xrefs, args):
    """evals/bridge_format.listing_answer gives what the real bridge answers."""
    monkeypatch.setattr(bridge, "_SESSION", Plugin(xrefs))
    real = bf.listing("\n".join(bridge.get_function_xrefs(**args)).split("\n"))
    assert bf.listing_answer("ghidra__get_function_xrefs", args, _World(xrefs)) == real


@pytest.mark.parametrize("rows,counted", [
    (["00402010: MOV ESI,dword ptr [0x0040a0c0]", "00402016: PUSH 0x0", "00402018: CALL ESI"],
     True),
    (["00402010: MOV RAX,qword ptr [0x0040a0c0]", "00402017: CALL RAX"], True),
    (["00402010: JMP dword ptr [0x0040a0c0]"], True),
    # A plain read of the slot: compared, stored, passed, or loaded and then overwritten.
    (["00402010: CMP EAX,dword ptr [0x0040a0c0]", "00402016: CALL EAX"], False),
    (["00402010: MOV EAX,dword ptr [0x0040a0c0]", "00402015: MOV dword ptr [0x0040b000],EAX",
      "0040201a: RET"], False),
    (["00402010: MOV EAX,dword ptr [0x0040a0c0]", "00402015: MOV EAX,0x1",
      "0040201a: CALL EAX"], False),
    (["00402010: PUSH dword ptr [0x0040a0c0]", "00402016: CALL 0x00401000"], False),
    (["00402010: MOV ESI,dword ptr [0x0040a0c0]", "00402016: CALL EDI"], False),
])
def test_a_slot_read_counts_only_when_the_code_calls_through_it(bridge, monkeypatch, rows,
                                                               counted):
    xrefs = {EXT: f"From {SLOT} [DATA]",
             SLOT: "From 00402010 in FUN_00402000 [READ]"}
    monkeypatch.setattr(bridge, "_SESSION", Plugin(xrefs, disasm={"00402000": rows}))
    out = bridge.decompile_callers.fn("CreateProcessA") if hasattr(
        bridge.decompile_callers, "fn") else bridge.decompile_callers("CreateProcessA")
    if counted:
        assert "FUN_00402000 @ 00402010" in out.split("\n", 1)[0]
    else:
        assert out.startswith("No references resolved for the import 'CreateProcessA'")


def test_the_import_table_is_read_in_full_once_per_program(bridge, monkeypatch):
    many = "\n".join([f"Imp{i} -> EXTERNAL:{i + 0x100:08x}" for i in range(40)]
                     + ["CreateProcessA -> EXTERNAL:00000002"])
    plugin = Plugin(THROUGH_IAT, imports=many)
    monkeypatch.setattr(bridge, "_SESSION", plugin)
    for _ in range(3):
        assert bridge.get_function_xrefs("CreateProcessA")[0].startswith("(no references by name")
        bridge.decompile_callers.fn("CreateProcessA") if hasattr(
            bridge.decompile_callers, "fn") else bridge.decompile_callers("CreateProcessA")
    full = [p for p, a in plugin.calls if p == "imports" and a["limit"] == bridge.IMPORT_SCAN_LIMIT]
    head = [p for p, a in plugin.calls if p == "imports" and a["limit"] == bridge.IMPORT_HEAD]
    assert len(full) == 1 and len(head) == 6
    # Another program (another import table): read again, and its own addresses are used.
    plugin.imports = "\n".join([f"Other{i} -> EXTERNAL:{i + 0x900:08x}" for i in range(40)]
                                + ["CreateProcessA -> EXTERNAL:00000777"])
    assert bridge.get_function_xrefs("CreateProcessA") == [
        bridge._import_unresolved("CreateProcessA", "EXTERNAL:00000777")]
    assert len([p for p, a in plugin.calls
                if p == "imports" and a["limit"] == bridge.IMPORT_SCAN_LIMIT]) == 2
    # The slot checks are bounded: at most SLOT_CHECKS functions disassembled per answer.
    assert bridge.SLOT_CHECKS <= 8 and bridge.IMPORT_REF_CAP == 500

