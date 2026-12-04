"""W4-2: one sink and source catalogue (`reforge.sinks`) for the engine and the servers.

Before, reach, attack_surface, frida and the Ghidra bridge each kept a list of their own. reach
checked 30 of the engine's 64 sinks and said nothing about the rest, so a lead the engine raised
on CreateProcessAsUserW or fopen never got a reachability answer, and the silence read as "not
reachable". The bridge matched substrings (`system` flagged GetSystemTime). These tests hold the
one-catalogue contract:

* every entry has exactly one class, role and CWE, and the engine tier is the one the benchmarks
  were measured on;
* every server checks every engine sink, and none keeps a list of its own;
* a server that cannot import the catalogue says what it did not check;
* the servers find `reforge.sinks` as separate processes, from any working directory.
"""
from __future__ import annotations

import asyncio
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from reforge import sinks

ROOT = Path(__file__).resolve().parent.parent
SERVERS = ROOT / "servers"

#: The engine's sink keys as the deterministic benchmarks were measured on them (W4-2 moved them
#: into the catalogue without changing one). Promoting a catalogue entry to the engine is a
#: lead-volume change: measure it with `python3 -m benchmarks.run --baseline ...`, then update this.
ENGINE_SINKS = {
    "mem_copy": "strcpy strcpyn strcat strncat lstrcpy lstrcat lstrcpyn wcscpy wcscat stpcpy strlcat "
                "memcpy memmove copymemory rtlcopymemory sprintf vsprintf swprintf wsprintf strncpy",
    "format": "printf fprintf vprintf vfprintf snprintf vsnprintf syslog wprintf",
    "unbounded": "gets scanf sscanf fscanf",
    "exec": "system popen wsystem spawnv spawnve spawnl execl execv execve execvp winexec "
            "createprocess createprocessasuser shellexecute shellexecuteex",
    "load": "loadlibrary loadlibraryex loadmodule dlopen",
    "alloc_int": "malloc calloc realloc alloca heapalloc localalloc globalalloc virtualalloc",
    "file": "fopen wfopen open openfile createfile",
}
ENGINE_SOURCES = ("getcommandline getenvironmentvariable getenv recv recvfrom wsarecv wsarecvfrom "
                  "internetreadfile accept readfile fread read fgets readconsole regqueryvalueex "
                  "reggetvalue deviceiocontrol getwindowtext")


def _load(filename: str, name: str):
    spec = importlib.util.spec_from_file_location(name, str(SERVERS / filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --------------------------------------------------------------------------- the table itself
def test_every_entry_has_one_class_role_and_cwe():
    assert sinks._CONFLICTS == [], sinks._CONFLICTS
    for key, e in sinks.CATALOGUE.items():
        assert key == e.key and e.klass in sinks.CLASSES and e.role in sinks.ROLES, e
        info = sinks.CLASSES[e.klass]
        assert e.role == info.role and e.cwe == info.cwe, e
        if e.role == "source":
            assert e.cwe == "", e
        else:
            assert e.cwe.startswith("CWE-"), e
        assert e.exports and all(sinks.lookup(x) == e for x in e.exports), e
    for klass, info in sinks.CLASSES.items():
        assert info.label.strip(), klass


def test_no_key_shadows_another_through_the_a_w_rule():
    """`_candidates` drops a trailing a/w: a key ending in one must not reach another class."""
    for key, e in sinks.CATALOGUE.items():
        if key[-1] in "aw" and key[:-1] in sinks.CATALOGUE:
            assert sinks.CATALOGUE[key[:-1]].klass == e.klass, key


def test_the_engine_tier_is_unchanged():
    expected = {k: c for c, keys in ENGINE_SINKS.items() for k in keys.split()}
    assert sinks._SINKS == expected
    assert set(sinks._SOURCES) == set(ENGINE_SOURCES.split())
    assert set(sinks._CLASS) == set(ENGINE_SINKS)
    # The CWE disagreements the servers had (W4-2 proposal): one answer now.
    assert sinks.lookup("gets").cwe == "CWE-120" and sinks.lookup("alloca").cwe == "CWE-190"


def test_lookup_takes_the_spellings_tools_print():
    for spelling in ("CreateProcessAsUserW", "__imp_CreateProcessAsUserW", "_CreateProcessAsUserW@44",
                     "__imp__CreateProcessAsUserW@44", "KERNEL32.DLL::CreateProcessAsUserW",
                     "createprocessasusera"):
        assert sinks.lookup(spelling).klass == "exec", spelling
    assert sinks.lookup("strcpy@GLIBC_2.2.5").klass == "mem_copy"
    # Exact names, not substrings: the bridge used to flag all of these.
    for benign in ("GetSystemTime", "GetSystemDirectoryW", "GetStdHandle", "WinHttpOpenRequest",
                   "strcpy_s", "_open_osfhandle", "", "@", "__imp_"):
        assert sinks.lookup(benign) is None, benign
    assert sinks.lookup(None) is None


def test_categories_resolve_class_names_and_the_older_group_names():
    assert sinks.resolve_classes(["exec", "command_exec", " load "]) == (["exec", "load"], [])
    assert sinks.resolve_classes(["memory_copy", "nope"]) == (["mem_copy", "unbounded"], ["nope"])
    for alias, classes in sinks.ALIASES.items():
        assert alias not in sinks.CLASSES and classes and set(classes) <= set(sinks.CLASSES), alias
    assert sinks.CATALOGUE_VERSION.startswith("sinks-") and len(sinks.CATALOGUE_VERSION) == 16


def test_the_review_reads_its_extra_sink_names_from_the_catalogue():
    """grounding's exec/load extras and its dynamic-resolution set were lists of their own."""
    from reforge.engine import grounding

    assert grounding._EXEC_EXTRA == sinks.keys("exec", engine=False)
    assert grounding._LOAD_EXTRA == sinks.keys("load", engine=False)
    assert grounding._DYNAMIC_RESOLUTION == sinks.keys("dyn_resolve")
    before = ("createprocesswithlogon createprocesswithtoken posix_spawn posix_spawnp execlp execle "
              "execvpe wpopen wexecv wspawnv shellexecuteexw").split()
    for name in before:
        assert "exec" in grounding.sink_classes(name), name
    for name in ("ldrloaddll", "loadpackagedlibrary"):
        assert "load" in grounding.sink_classes(name), name
    assert {"getprocaddress", "ldrgetprocedureaddress", "dlsym", "dlvsym"} <= grounding._DYNAMIC_RESOLUTION


# --------------------------------------------------------------------------- every server
def test_no_server_keeps_a_sink_list_of_its_own():
    for filename, gone in (("reach_mcp.py", "DANGEROUS = {"), ("bridge_mcp_ghidra.py", "_DANGEROUS_APIS"),
                           ("attack_surface_mcp.py", "SINKS: Dict"),
                           ("frida_mcp.py", '"command_exec": ["CreateProcessA"')):
        src = (SERVERS / filename).read_text(encoding="utf-8")
        assert gone not in src and "_catalogue" in src, filename


def test_the_full_catalogue_count_the_degraded_note_quotes_is_right():
    helper = _load("_catalogue.py", "w42_catalogue")
    assert helper.DEGRADED == "" and helper.CAT is sinks
    assert helper.ENGINE_SINKS_IN_FULL_CATALOGUE == len(sinks._SINKS)
    assert helper.degraded_note() == ""


def test_every_server_checks_every_engine_sink():
    pytest.importorskip("mcp.server.fastmcp")
    reach = _load("reach_mcp.py", "w42_reach")
    surface = _load("attack_surface_mcp.py", "w42_surface")
    frida = _load("frida_mcp.py", "w42_frida")
    helper = reach._catalogue
    checked = {e.key for e in helper.checked_sinks()}
    hooked = {x for apis in frida.SINK_PRESETS.values() for x in apis}
    assert set(frida.SINK_PRESETS) == set(sinks.CLASSES)
    for e in sinks.entries(roles=("sink",), engine=True):
        assert e.key in checked, e                                     # reach, bridge
        assert surface._classify([e.exports[0]]) == {e.klass: [e.exports[0]]}, e
        assert set(e.exports) <= hooked, e                             # frida
        lines = helper.dangerous_import_lines([f"{e.exports[0]} -> EXTERNAL:00000001"], 2000)
        assert lines[0].endswith(f"[{e.klass}, {e.cwe}]"), lines


# --------------------------------------------------------------------------- reach
class _Func(SimpleNamespace):
    pass


def _fake_reach_ctx():
    """A CFG stand-in: main -> parse -> CreateProcessAsUserW and fopen; an orphan calls strcpy;
    recv is imported; GetSystemTime is not a sink."""
    funcs = {0x1000: "main", 0x1100: "parse", 0x1200: "orphan", 0x2000: "CreateProcessAsUserW",
             0x2010: "fopen", 0x2020: "strcpy", 0x2030: "recv", 0x2040: "GetSystemTime"}
    edges = [(0x1000, 0x1100), (0x1100, 0x2000), (0x1100, 0x2010), (0x1200, 0x2020),
             (0x1000, 0x2030), (0x1000, 0x2040)]
    graph = SimpleNamespace(edges=lambda: edges)
    functions = SimpleNamespace(items=lambda: [(a, _Func(name=n)) for a, n in funcs.items()],
                                callgraph=graph, get=lambda a: _Func(name=funcs.get(a)))
    proj = SimpleNamespace(entry=0x1000, loader=SimpleNamespace(main_object=SimpleNamespace(exports=[])),
                           kb=SimpleNamespace(functions=functions))
    return {"proj": proj, "cfg": SimpleNamespace(functions=functions), "path": "x"}


def test_reach_answers_for_the_sinks_it_used_to_skip(monkeypatch, tmp_path):
    pytest.importorskip("mcp.server.fastmcp")
    reach = _load("reach_mcp.py", "w42_reach2")
    target = tmp_path / "t.exe"
    target.write_bytes(b"MZ")
    monkeypatch.setattr(reach, "_cached", lambda path: _fake_reach_ctx())
    out = reach.reachable_sinks(str(target))
    assert "### CWE-78 (exec)" in out and "**CreateProcessAsUserW** @ 0x2000" in out
    assert "### CWE-22 (file)" in out and "**fopen** @ 0x2010" in out
    assert "Not reachable (1)" in out and "strcpy" in out.split("Not reachable")[1]
    assert "GetSystemTime" not in out
    assert "Input sources in the CFG (1), for find_input_to_sink_flow: recv" in out
    # What was checked, and what is absent (not the same as unreachable), is said.
    checked = len(reach._catalogue.checked_sinks())
    assert f"Checked: catalogue {sinks.CATALOGUE_VERSION}" in out
    assert f"Absent from this CFG: {checked - 3} of {checked} ({len(sinks._SINKS) - 3} of them " \
           "engine sinks)" in out
    assert "DEGRADED" not in out


def test_reach_says_so_when_no_catalogue_sink_is_called(monkeypatch, tmp_path):
    pytest.importorskip("mcp.server.fastmcp")
    reach = _load("reach_mcp.py", "w42_reach3")
    target = tmp_path / "t.exe"
    target.write_bytes(b"MZ")
    ctx = _fake_reach_ctx()
    only_main = SimpleNamespace(items=lambda: [(0x1000, _Func(name="main"))],
                                callgraph=SimpleNamespace(edges=lambda: []), get=lambda a: None)
    ctx["cfg"] = SimpleNamespace(functions=only_main)
    monkeypatch.setattr(reach, "_cached", lambda path: ctx)
    out = reach.reachable_sinks(str(target))
    assert "No catalogue sink is called in this CFG" in out
    assert "Absent from this CFG" in out and "find_sink_imports" in out


# --------------------------------------------------------------------------- attack_surface
def _pe(tmp_path, imports):
    from benchmarks import synth

    path = tmp_path / "fixture.exe"
    path.write_bytes(synth.build_pe(synth.PESpec(imports=imports,
                                                 sections=[synth.Section(".text", b"\x90" * 64,
                                                                         0x60000020)])))
    return str(path)


def test_attack_surface_classifies_with_the_engine_classes(tmp_path):
    pytest.importorskip("mcp.server.fastmcp")
    surface = _load("attack_surface_mcp.py", "w42_surface2")
    path = _pe(tmp_path, {"kernel32.dll": ["CreateProcessAsUserW", "CreateFileW", "GetSystemTime",
                                           "ReadFile", "CreateNamedPipeW"],
                          "msvcrt.dll": ["fscanf", "strcpy_s"]})
    summary = surface.attack_surface_summary(path)
    assert "### exec — CWE-78" in summary and "CreateProcessAsUserW" in summary
    assert "### unbounded — CWE-120" in summary and "### file — CWE-22" in summary
    assert "### pipe — input source" in summary
    assert "GetSystemTime" not in summary and "strcpy_s" not in summary
    assert f"catalogue {sinks.CATALOGUE_VERSION}" in summary
    vectors = surface.input_vectors(path)
    assert "## Named pipe / mailslot" in vectors and "## File / parsing" in vectors
    assert "evidence: CreateFileW, ReadFile" in vectors
    # A static lead's class works as the category, and so do the older group names.
    by_class = surface.find_sink_imports(path, "exec")
    assert by_class == surface.find_sink_imports(path, "command_exec")
    assert "## exec — CWE-78" in by_class and "CreateProcessAsUserW" in by_class
    named_absent = surface.find_sink_imports(path, "load")
    assert "## load — CWE-427" in named_absent and "(none)" in named_absent
    with pytest.raises(Exception, match="unknown category: nope"):
        surface.find_sink_imports(path, "nope")


def test_every_input_source_class_belongs_to_an_input_vector():
    pytest.importorskip("mcp.server.fastmcp")
    surface = _load("attack_surface_mcp.py", "w42_surface3")
    in_vectors = {c for _t, classes, _n in surface.VECTORS for c in classes}
    sources = {k for k, info in sinks.CLASSES.items() if info.role == "source"}
    assert sources <= in_vectors and in_vectors <= set(sinks.CLASSES)


# --------------------------------------------------------------------------- frida
def test_frida_accepts_a_leads_class_and_names_what_it_could_not_hook(monkeypatch):
    pytest.importorskip("mcp.server.fastmcp")
    frida = _load("frida_mcp.py", "w42_frida2")
    seen = {}

    def instrument(_frida, target, spawn, args, script_src, duration):
        seen["src"] = script_src
        return ({"events": [], "meta": [{"_meta": "hooked", "api": "CreateProcessW"},
                                        {"_meta": "not_found", "api": "execve"}]},
                {"path": target}, "")

    monkeypatch.setattr(frida, "_frida", lambda: (object(), ""))
    monkeypatch.setattr(frida, "_instrument", instrument)
    out = frida.trace_sinks("/x/target", categories="exec", duration=0)
    assert "CreateProcessAsUserW" in seen["src"] and "execve" in seen["src"]
    assert "not exported at hook time: 1" in out and "Not traced" in out and "execve" in out
    frida.trace_sinks("/x/target", categories="command_exec,library_load", duration=0)
    assert "LoadLibraryExW" in seen["src"]
    with pytest.raises(Exception, match="unknown categories: nope"):
        frida.trace_sinks("/x/target", categories="nope")
    presets = frida.list_sink_presets()
    assert "## exec — CWE-78" in presets and "command_exec = exec" in presets
    assert "not_found" in frida.AGENT_JS


# --------------------------------------------------------------------------- the Ghidra bridge
def test_the_bridge_matches_names_not_substrings(monkeypatch):
    pytest.importorskip("mcp.server.fastmcp")
    bridge = _load("bridge_mcp_ghidra.py", "w42_bridge")
    lines = ["GetSystemTime -> EXTERNAL:00000001", "CreateProcessAsUserW -> EXTERNAL:00000002",
             "strcpy_s -> EXTERNAL:00000003", "recv -> EXTERNAL:00000004",
             "fopen_s -> EXTERNAL:00000005", "GetStdHandle -> EXTERNAL:00000006"]
    monkeypatch.setattr(bridge, "safe_get", lambda endpoint, params: lines)
    out = bridge.find_dangerous_imports()
    assert out == ["CreateProcessAsUserW -> EXTERNAL:00000002  [exec, CWE-78]",
                   "fopen_s -> EXTERNAL:00000005  [file, CWE-22]",
                   "recv -> EXTERNAL:00000004  [input source: socket]",
                   "(checked 6 imports against ReTrace's sink catalogue; sinks: 2, input sources: 1."
                   " An import the catalogue does not list is not shown.)"]
    monkeypatch.setattr(bridge, "safe_get", lambda endpoint, params: ["foo -> EXTERNAL:1"] * 2000)
    out = bridge.find_dangerous_imports()
    assert out[0] == "(no known dangerous imports found)"
    assert "Only the first 2000 were read" in out[-1]


def test_the_eval_tapes_render_the_bridges_own_answer():
    """evals/corpus.py used to copy the bridge's substring filter; it now calls the same code."""
    from evals import corpus

    src = (ROOT / "evals" / "corpus.py").read_text(encoding="utf-8")
    assert "_DANGEROUS_APIS" not in src and "dangerous_import_lines" in src
    assert corpus._bridge_scan_limit() == 2000


# --------------------------------------------------------------------------- degraded and spawned
def test_without_reforge_the_servers_say_what_they_did_not_check(monkeypatch):
    monkeypatch.setitem(sys.modules, "reforge", None)
    helper = _load("_catalogue.py", "w42_degraded")
    assert "reforge" in helper.DEGRADED and helper.CAT.CATALOGUE_VERSION.startswith("fallback-")
    note = helper.degraded_note()
    assert "DEGRADED" in note and "NOT CHECKED" in note and "REFORGE_PATH" in note
    assert helper.CAT.lookup("CreateProcessW").klass == "exec"
    assert helper.CAT.lookup("_CreateProcessW@40").cwe == "CWE-78"
    assert helper.CAT.lookup("CreateProcessAsUserW") is None          # outside the fallback
    out = helper.dangerous_import_lines(["strcpy -> EXTERNAL:1", "fopen_s -> EXTERNAL:2"], 2000)
    assert out[0] == note and out[1] == "strcpy -> EXTERNAL:1  [mem_copy, CWE-120]"
    assert helper.CAT.resolve_classes(["command_exec", "nope"]) == (["exec"], ["nope"])
    assert all(helper.CAT.exports(k) for k in helper.CAT.CLASSES)
    # Every fallback entry agrees with the full catalogue.
    for key, e in helper.CAT.CATALOGUE.items():
        full = sinks.CATALOGUE[key]
        assert (e.klass, e.role, e.cwe) == (full.klass, full.role, full.cwe), key
        assert set(e.exports) <= set(full.exports), key


def test_an_older_installed_reforge_is_degraded_not_a_crash(monkeypatch):
    """A server can find an older ReTrace installed in its interpreter before the project's own
    reforge/: its sinks.py has no catalogue, and calling it would crash every tool."""
    old = SimpleNamespace(__file__="/site-packages/reforge/sinks.py", SINKS={}, match=None)
    monkeypatch.setitem(sys.modules, "reforge", SimpleNamespace(sinks=old, __path__=[]))
    monkeypatch.setitem(sys.modules, "reforge.sinks", old)
    helper = _load("_catalogue.py", "w42_stale")
    assert "predates the sink catalogue" in helper.DEGRADED
    assert helper.CAT.lookup("strcpy").klass == "mem_copy"


_PROBE = ("import sys; sys.path.insert(0, sys.argv[1]); import _catalogue as c; "
          "print(c.CAT.__name__ if not c.DEGRADED else 'DEGRADED', len(c.checked_sinks()))")


def _probe(servers_dir: Path, cwd: Path, env_extra=None) -> str:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "REFORGE_PATH")}
    env.update(env_extra or {})
    # -I: no cwd on sys.path, like the host spawning `python servers/x.py` from elsewhere; -S: no
    # site-packages, so an installed ReTrace cannot stand in for the one under test.
    p = subprocess.run([sys.executable, "-I", "-S", "-c", _PROBE, str(servers_dir)], cwd=str(cwd),
                       capture_output=True, text=True, timeout=60, env=env)
    assert p.returncode == 0, p.stderr
    return p.stdout.strip()


def test_a_server_process_finds_the_catalogue_from_any_directory(tmp_path):
    full = len(sinks.entries(roles=("sink", "privilege")))
    assert _probe(SERVERS, tmp_path) == f"reforge.sinks {full}"
    # Servers copied out of the project: degraded, and said, until REFORGE_PATH points back.
    copy = tmp_path / "copied"
    copy.mkdir()
    for name in ("_catalogue.py", "_reforge_locator.py"):
        shutil.copy(SERVERS / name, copy / name)
    assert _probe(copy, tmp_path).startswith("DEGRADED")
    assert _probe(copy, tmp_path, {"REFORGE_PATH": str(ROOT)}) == f"reforge.sinks {full}"


def test_reforge_sinks_needs_no_third_party_package():
    """reach runs in an angr venv that may lack ReTrace's dependencies."""
    import ast

    tree = ast.parse((ROOT / "reforge" / "sinks.py").read_text(encoding="utf-8"))
    imported = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import)
                for a in n.names}
    imported |= {n.module.split(".")[0] for n in ast.walk(tree)
                 if isinstance(n, ast.ImportFrom) and n.module and not n.level}
    assert imported <= set(sys.stdlib_module_names), imported
    assert (ROOT / "reforge" / "__init__.py").read_text(encoding="utf-8").count("import") == 0


def test_in_memory_round_trip_of_list_sink_presets():
    pytest.importorskip("mcp.server.fastmcp")
    from mcp.shared.memory import create_connected_server_and_client_session

    frida = _load("frida_mcp.py", "w42_frida3")

    async def call():
        async with create_connected_server_and_client_session(frida.mcp._mcp_server) as client:
            return await client.call_tool("list_sink_presets", {})

    res = asyncio.run(call())
    assert not res.isError and "## mem_copy — CWE-120" in res.content[0].text
