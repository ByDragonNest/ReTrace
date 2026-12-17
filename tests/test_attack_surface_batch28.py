"""Batch 28: attack_surface asks for the project target's path.

In the owner's run the model passed the path x64dbg reported (the debugger's machine, a Windows
path) to attack_surface on the analyst's machine and got "file not found" with nothing to say
which path was meant. The parameter and the refusal now name the project target's path.
"""
from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path

import pytest

pytest.importorskip("mcp.server.fastmcp")

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ("attack_surface_summary", "input_vectors", "list_exports", "find_sink_imports")


def _server():
    spec = importlib.util.spec_from_file_location("b28_attack_surface",
                                                  str(ROOT / "servers" / "attack_surface_mcp.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("tool", TOOLS)
def test_a_debuggers_path_is_refused_with_what_to_pass(tool):
    from mcp.server.fastmcp.exceptions import ToolError

    server = _server()
    with pytest.raises(ToolError) as exc:
        asyncio.run(server.mcp.call_tool(tool, {"path": "C:\\Users\\u1\\Desktop\\target.exe"}))
    text = str(exc.value)
    assert "file not found: C:\\Users\\u1\\Desktop\\target.exe." in text
    assert "project target's path" in text and "debugger's machine" in text


@pytest.mark.parametrize("tool", TOOLS)
def test_the_path_parameter_names_the_project_target(tool):
    server = _server()
    listed = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    description = listed[tool].inputSchema["properties"]["path"]["description"]
    assert "project target's path" in description
