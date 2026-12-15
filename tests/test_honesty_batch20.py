"""Batch 20, "honesty": what the report, the dashboard and readiness say must be what happened.

1. A run that examined no code (no Ghidra, no model, no tool call: only the offline static pass
   read the headers, imports and strings) is not a clean result. Before this batch it read
   "Confirmed risk: NONE ... no lead remains open in this program", the dashboard "Static
   analysis completed and recorded no vulnerability", readiness "ready" with 0 blockers, and the
   dangerous sinks appeared nowhere. Now the risk reads NOT ASSESSED (report and exports) or
   UNKNOWN with `not_assessed` (dashboard), readiness blocks delivery with `not_examined`, and
   the report's "What was examined" section lists the tools, the model and the sinks traced
   n of m, naming the sinks nobody traced. "Examined" is derived from the stored records only.
2. "Status authority" and "LLM provider / model" print what was in force: no model, no model
   name, and no "the AI model decides" when no model wrote a finding.
3. The Overview's Findings card counts the static leads (LLM-first writes leads, not findings).
4. The Findings view reads the leads again when the static pass finishes.
5. The report preview prints the contents list's in-document links as text.
6. An executable uploaded as .exe/.dll/.so/.dylib is not flagged `type_mismatch`.

Every test reads rendered output (Markdown, the snapshot, the readiness list, the SPA's HTML).
Findings enter only through `Session.add_finding` -> `intake.admit()`. Nothing is executed:
the PE is synthetic and only parsed.
"""
from __future__ import annotations

import asyncio
import io
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from benchmarks import synth
from reforge import (
    agent,
    assessment,
    config,
    evidence,
    raw_export,
    readiness,
    report_export,
    report_pt,
    sbom_sarif,
    static_analysis,
)
from reforge import artifacts as A
from reforge.engine import intake
from reforge.session import Session

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
APP = (WEB / "app.js").read_text(encoding="utf-8")
ASSESS = (WEB / "assessment.js").read_text(encoding="utf-8")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")

IMPORTS = {"kernel32.dll": ["CreateProcessW", "CreateFileW", "ReadFile"],
           "msvcrt.dll": ["strcpy", "memcpy", "sprintf"]}
SINKS = ["CreateFileW", "CreateProcessW", "memcpy", "sprintf", "strcpy"]


def _block(src: str, start: str) -> str:
    """A top-level declaration: a function up to its closing brace, a multi-line object literal
    up to its `};`, or one line."""
    i = src.index(start)
    if start.startswith(("function", "async function")):
        return src[i:src.index("\n}\n", i) + 3]
    line = src[i:src.index("\n", i) + 1]
    if line.rstrip().endswith("{"):
        return src[i:src.index("\n};\n", i) + 4]
    return line


def _node(script: str) -> str:
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return res.stdout


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    static_analysis._RESULTS.clear()
    monkeypatch.setattr(config, "AGENT_MODE", "single")
    # The pass in-process (the bounded child is pinned by tests/test_static_bounded.py).
    monkeypatch.setattr(static_analysis, "analyze_bounded",
                        lambda path, **_: static_analysis.analyze(path))
    yield
    static_analysis._RESULTS.clear()


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setattr(config, "OPERATING_PROFILE", "offline_deterministic")


def _pe(tmp_path: Path) -> str:
    path = tmp_path / "svc.exe"
    path.write_bytes(synth.build_pe(synth.PESpec(
        dll_characteristics=synth.UNHARDENED, imports=IMPORTS,
        sections=[synth.Section(".text", b"\x90" * 0x600, 0x60000020)])))
    return str(path)


def _static_only(tmp_path: Path, name: str = "honesty") -> Session:
    """The audited run: a real PE, the offline static pass, no Ghidra, no model, no tool call."""
    s = Session(name=name)
    s.target_path = _pe(tmp_path)
    asyncio.run(agent._ensure_static(s))
    assert s.static_done and not s.static_stopped and not s.investigation_log
    return s


def _exec_summary(md: str) -> str:
    return md[md.index("## 3. Executive Summary"):md.index("## 4. Activity")]


def _examined(md: str) -> str:
    i = md.index("### What was examined")
    return md[i:md.index("\n## ", i)]


# =========================================================================== 1. not examined
def test_a_static_only_run_reads_not_assessed_in_the_report(tmp_path, offline):
    s = _static_only(tmp_path)
    md = report_pt._deterministic(s)
    summary = _exec_summary(md)
    assert ("> **Confirmed risk: NOT ASSESSED** — no code of this program was examined, so no "
            "vulnerability could be confirmed or ruled out (see \"What was examined\").") in summary
    assert "Confirmed risk: NONE" not in md
    assert "no lead remains open in this program" not in md
    assert ("No vulnerability was confirmed, but this is not a clean result: no code of this "
            "program was examined.") in summary
    assert "The confirmed risk-exposure profile of **svc.exe** is **NOT ASSESSED**." in md
    assert "so the absence of a confirmed vulnerability is not a clean result." in md


def test_what_was_examined_lists_tools_model_and_every_untraced_sink(tmp_path, offline):
    s = _static_only(tmp_path)
    sec = _examined(report_pt._deterministic(s))
    assert "**No code of this program was examined.**" in sec
    assert "- Static pass on the file: completed" in sec
    assert "- Code-level tools run: none." in sec
    assert "- AI model: none: the operating profile (offline_deterministic) calls no model." in sec
    assert f"- Dangerous sinks traced: **0 of {len(SINKS)}**" in sec
    untraced = next(ln for ln in sec.splitlines() if ln.startswith("- Dangerous sinks not traced:"))
    for name in SINKS:
        assert f"`{name}`" in untraced


def test_the_dashboard_says_not_assessed_and_why(tmp_path, offline):
    s = _static_only(tmp_path)
    snap = assessment.snapshot(s)
    r = snap["risk"]
    # One token in the snapshot: the band and the report's band are both NOT_ASSESSED.
    assert r["band"] == r["confirmed_band"] == r["potential_band"] == "NOT_ASSESSED"
    assert r["not_assessed"] is True
    assert "Static analysis completed and recorded no vulnerability" not in r["basis"]
    assert r["basis"].startswith("No code of this target was examined")
    assert snap["next_actions"][0]["key"] == "examine_code"
    exam = snap["examination"]
    assert exam["not_assessed"] and exam["untraced"] == SINKS and exam["code_tools"] == []
    # The control: the same risk with the code examined is the clean NONE.
    assert assessment.risk([], [], analyzed=True, examined=True)["band"] == "NONE"


def test_readiness_blocks_delivery_and_says_what_is_missing(tmp_path, offline):
    s = _static_only(tmp_path)
    r = readiness.compute(s)
    assert r["state"] == "blocked"
    assert r["counts"]["blocking"] == 1 and r["counts"]["project_blocking"] == 1
    assert r["counts"]["by_kind"]["not_examined"] == 1
    item = r["blocking"][0]
    assert item["finding_id"] is None and item["reasons"][0]["kind"] == "not_examined"
    msg = item["reasons"][0]["message"]
    assert msg.startswith("No code of this target was examined: no code-level tool")
    assert f"{len(SINKS)} dangerous sinks from the import table were not traced." in msg
    # No sink name in ReTrace's sentence: the names are the target's.
    assert "strcpy" not in msg
    warnings = readiness.warnings(r)
    assert any(w["level"] == "block" and w["msg"].startswith("Not examined: ") for w in warnings)


def test_the_exports_carry_not_assessed(tmp_path, offline):
    s = _static_only(tmp_path)
    bundle = raw_export.build_bundle(s)
    assert bundle["risk"]["confirmed"] == report_pt.NOT_ASSESSED
    assert bundle["examination"]["not_assessed"] is True
    assert bundle["examination"]["untraced"] == SINKS
    assert "Confirmed risk: NOT_ASSESSED" in raw_export.build_markdown(s)
    props = sbom_sarif.to_sarif(s)["runs"][0]["properties"]
    assert props["risk"]["confirmed"] == "NOT_ASSESSED"


def test_a_code_level_call_examines_the_code_and_traces_the_sink_it_names(tmp_path, offline):
    s = _static_only(tmp_path, "honesty-x")
    s.log_tool("ghidra__get_function_xrefs", {"name": "strcpy"},
               "From 140001040 in FUN_140001000 [UNCONDITIONAL_CALL]", False, True)
    md = report_pt._deterministic(s)
    assert "**Confirmed risk: NONE**" in md and report_pt.NOT_ASSESSED not in _exec_summary(md)
    sec = _examined(md)
    assert "**No code of this program was examined.**" not in sec
    assert "- Code-level tools run: `ghidra__get_function_xrefs` (1 call)." in sec
    assert f"- Dangerous sinks traced: **1 of {len(SINKS)}**" in sec
    untraced = next(ln for ln in sec.splitlines() if ln.startswith("- Dangerous sinks not traced:"))
    assert "`strcpy`" not in untraced and "`memcpy`" in untraced
    assert "- Code examined by: code-level tools." in sec
    r = readiness.compute(s)
    assert "not_examined" not in r["counts"]["by_kind"] and r["state"] != "blocked"
    assert assessment.snapshot(s)["risk"]["band"] == "NONE"


@pytest.mark.parametrize("kw", [
    {"is_error": True, "approved": True},                       # it failed
    {"is_error": True, "approved": False},                      # the operator denied it
    {"is_error": True, "approved": None, "refused": "static_mode"},   # a rule stopped it
], ids=["error", "denied", "refused"])
def test_a_code_level_call_that_did_not_run_examines_nothing(tmp_path, offline, kw):
    s = _static_only(tmp_path, "honesty-n")
    s.log_tool("ghidra__decompile_function", {"name": "FUN_140001000"}, "no", **kw)
    assert report_pt.not_assessed(s)
    assert "**Confirmed risk: NOT ASSESSED**" in report_pt._deterministic(s)


def test_listings_and_a_model_turn_that_only_read_them_examine_nothing(tmp_path):
    """Coordinator decision (batch 20 fix round): "the model investigated" is a model turn plus
    a code-level call that ran, or a finding the model wrote. A turn that read the project
    status and the import list is not an investigation of the code."""
    s = _static_only(tmp_path, "honesty-m")
    s.log_tool("ghidra__list_imports", {}, "strcpy, memcpy", False, True)
    s.log_tool("project_status", {}, "ok", False, True)
    s.messages.append({"role": "assistant", "content": "Reading the imports first."})
    s.llm_usage.append({"provider": "local", "model": "qwen3:8b", "egress": "loopback"})
    assert report_pt.not_assessed(s)
    exam = report_pt.examination(s)
    assert exam["other_calls"] == 2 and exam["traced"] == [] and exam["by"] == []
    assert exam["model"] == [("local", "qwen3:8b", 1)]
    sec = _examined(report_pt._deterministic(s))
    assert "- AI model: `local` / `qwen3:8b`: 1 call." in sec
    assert "**No code of this program was examined.**" in sec
    # A code-level call in that turn: the code was examined, by the tools and the model.
    s.log_tool("ghidra__decompile_function", {"name": "FUN_140001000"},
               "void FUN_140001000(char *p) { char b[16]; strcpy(b, p); }", False, True)
    assert not report_pt.not_assessed(s)
    assert report_pt.examination(s)["by"] == ["code_tools", "model"]


def test_a_model_finding_with_a_model_turn_is_an_investigation(tmp_path):
    s = _static_only(tmp_path, "honesty-mf")
    s.messages.append({"role": "assistant", "content": "Recording the overflow."})
    s.add_finding({"title": "Overflow in FUN_140001000", "status": "HYPOTHESIS",
                   "severity": "HIGH", "location": "FUN_140001000"},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    assert report_pt.examination(s)["by"] == ["model"]


def test_a_sink_named_only_in_the_stored_output_is_traced(tmp_path, offline):
    """The stored record keeps `raw_excerpt`; the log keeps 500 characters of preview."""
    s = _static_only(tmp_path, "honesty-raw")
    body = "x" * 600 + "\n  sprintf(buf, fmt, arg);\n"
    s.add_evidence(evidence.make("ghidra", "decompiled FUN_140001200", body,
                                 tool_name="ghidra__decompile_function"))
    s.log_tool("ghidra__decompile_function", {"name": "FUN_140001200"}, body, False, True)
    assert "sprintf" not in s.investigation_log[-1]["result_preview"]
    assert report_pt.examination(s)["traced"] == ["sprintf"]


def test_english_prose_traces_no_sink(tmp_path):
    s = _static_only(tmp_path, "honesty-prose")
    s.attack_surface = {"sinks": {"net": ["send"], "str": ["gets"], "exec": ["system"],
                                  "mem": ["free"]}}
    s.add_finding({"title": "Remote takeover", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "FUN_140001000",
                   "description": "an attacker can send a crafted packet, gets control of the "
                                  "system, use after free"},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    assert report_pt.examination(s)["traced"] == []
    # In code shape the same words name sinks: called, quoted as code, after code punctuation.
    s.add_finding({"title": "UAF in FUN_140001100", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "FUN_140001100",
                   "description": "ctx->free is reached twice; `gets` reads the line; "
                                  "system(cmd) runs it."},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    assert report_pt.examination(s)["traced"] == ["free", "gets", "system"]


def test_retraces_own_tools_never_examine_the_code(tmp_path):
    s = _static_only(tmp_path, "honesty-echo")
    s.add_evidence(evidence.make("mcp", "workflow", "phase: triage",
                                 tool_name="retrace__retrace_workflow"))
    s.log_tool("retrace__retrace_projects", {}, "[]", False, True)
    s.log_tool("retrace__retrace_source_to_sink", {"sink": "strcpy"}, "strcpy", False, True)
    s.log_tool("findings__decompile_function", {"name": "strcpy"}, "strcpy", False, True)
    assert report_pt.not_assessed(s)
    assert report_pt.examination(s)["code_tools"] == []


def test_a_failure_reported_as_text_did_not_run(tmp_path):
    s = _static_only(tmp_path, "honesty-fail")
    s.log_tool("ghidra__decompile_function", {"name": "strcpy"},
               "Request failed: Connection refused", False, True)
    s.add_evidence(evidence.make("ghidra", "decompile", "Request failed: Connection refused",
                                 tool_name="ghidra__decompile_function"))
    assert report_pt.not_assessed(s)
    assert report_pt.examination(s)["traced"] == []


@pytest.mark.parametrize("tool, counts", [
    ("ghidra__decompile_function", True), ("ghidra__get_xrefs_to", True),
    ("ghidra__get_function_calls", True), ("x64dbg__MemoryRead", True),
    ("gdb__read_memory", True), ("bindiff__binary_diff", True),
    ("reach__paths_to_sink", True), ("frida__trace_sinks", True),
    ("x64dbg__BreakAndInspect", True), ("mcp__x64dbg__GetCallStack", True),
    ("x64dbg__GetBreakpointList", False), ("x64dbg__DebugDeleteBreakpoint", False),
    ("x64dbg__DeleteHardwareBreakpoint", False), ("x64dbg__DebugSetBreakpoint", False),
    ("x64dbg__DebugRun", False), ("ghidra__set_decompiler_comment", False),
    ("ghidra__set_disassembly_comment", False), ("ghidra__rename_function", False),
    ("ghidra__list_imports", False), ("thirdparty__inspect_config", False),
    ("retrace__retrace_workflow", False), ("retrace__retrace_record_dataflow", False),
    ("record_dataflow", False), ("project_status", False),
])
def test_the_code_tool_set_is_explicit(tool, counts):
    assert report_pt.code_tool(tool) is counts


def test_a_report_enrichment_call_is_not_an_investigation(tmp_path):
    s = _static_only(tmp_path, "honesty-e")
    s.llm_usage.append({"provider": "local", "model": "qwen3:8b", "purpose": "report enrichment"})
    assert report_pt.not_assessed(s)
    assert report_pt.examination(s)["model"] == []


def test_an_analysts_finding_counts_as_examination(tmp_path, offline):
    s = _static_only(tmp_path, "honesty-a")
    s.add_finding({"title": "Overflow in parse via strcpy", "status": "HYPOTHESIS",
                   "severity": "HIGH", "location": "FUN_140001000",
                   "description": "Reviewed in IDA: strcpy(b, p) into a 16-byte stack buffer."},
                  origin=intake.ORIGIN_HUMAN, tool="analyst:ed")
    exam = report_pt.examination(s)
    assert not exam["not_assessed"] and exam["by"] == ["analyst"]
    assert exam["traced"] == ["strcpy"]


def test_no_target_no_blocker(tmp_path):
    """A project with no target has nothing to examine: readiness stays "empty"."""
    s = Session("honesty-empty", "honesty-empty")
    assert not report_pt.not_assessed(s)
    assert readiness.compute(s)["state"] == "empty"


def test_the_memoised_view_follows_the_first_code_level_call(tmp_path, offline):
    s = _static_only(tmp_path, "honesty-memo")
    assert readiness.view(s)["risk"]["confirmed"] == report_pt.NOT_ASSESSED
    s.log_tool("x64dbg__BreakAtApiAndInspect", {"api": "CreateProcessW"}, "hit", False, True)
    assert not readiness.fresh(s)
    assert readiness.view(s)["risk"]["confirmed"] == "NONE"


# =========================================================================== 2. in force
def test_status_authority_is_the_engine_when_no_model_is_in_force(tmp_path, offline,
                                                                   monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    s = _static_only(tmp_path, "honesty-auth")
    summary = _exec_summary(report_pt._deterministic(s))
    assert "Status authority: the AI model" not in summary
    assert ("**Status authority: the deterministic engine.** The settings give the AI model "
            "authority over the findings it writes, but the operating profile "
            "(offline_deterministic) calls no model, so every status in this report is the "
            "engine's verdict on the evidence ReTrace holds.") in summary


def test_status_authority_is_the_model_only_when_a_model_finding_is_reported(monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    monkeypatch.setattr(config, "OPERATING_PROFILE", "hybrid")
    s = Session("honesty-llm", "honesty-llm")
    s.target_profile = {"file": "svc.exe"}
    eid = s.add_evidence(evidence.make("ghidra", "decompiled parse", "strcpy(buf, argv[1]);",
                                       tool_name="ghidra__decompile_function"))
    s.add_finding({"title": "Lead in parse", "status": "HYPOTHESIS", "severity": "LOW",
                   "location": "FUN_00401000", "evidence_refs": [eid]},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    summary = _exec_summary(report_pt._deterministic(s))
    assert ("but no finding in this report was written by the AI model, so every status") \
        in summary
    s.add_finding({"title": "Overflow in parse", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "FUN_00401000", "evidence_refs": [eid]},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    assert "**Status authority: the AI model (LLM-first).**" in \
        _exec_summary(report_pt._deterministic(s))


@pytest.mark.parametrize("profile, provider, cell", [
    ("offline_deterministic", "anthropic",
     "none: the operating profile (offline_deterministic) calls no model"),
    ("hybrid", "none", "none: no model provider is configured"),
])
def test_no_model_in_force_prints_no_model_name(monkeypatch, profile, provider, cell):
    monkeypatch.setattr(config, "OPERATING_PROFILE", profile)
    monkeypatch.setattr(config, "LLM_PROVIDER", provider)
    monkeypatch.setattr(config, "ANTHROPIC_MODEL", "claude-sonnet-4-5")
    md = report_pt._reproducibility_section(Session("honesty-r", "honesty-r"))
    row = next(ln for ln in md if ln.startswith("| LLM provider / model"))
    assert row == f"| LLM provider / model | {cell} |"
    assert "claude-sonnet" not in "\n".join(md)
    assert "| LLM narrative enrichment | off: no model in force |" in md
    assert report_pt._analysis_config_fingerprint()["model"] == ""


def test_a_model_in_force_is_named(monkeypatch):
    monkeypatch.setattr(config, "OPERATING_PROFILE", "hybrid")
    monkeypatch.setattr(config, "LLM_PROVIDER", "anthropic")
    monkeypatch.setattr(config, "ANTHROPIC_MODEL", "claude-sonnet-4-5")
    md = report_pt._reproducibility_section(Session("honesty-r2", "honesty-r2"))
    assert "| LLM provider / model | anthropic / claude-sonnet-4-5 |" in md


# =========================================================================== 3. Overview card
_CARD_JS = "\n".join([
    _block(APP, "const ESC_MAP"), _block(APP, "const esc ="),
    "function icon(){ return ''; }",
    _block(ASSESS, "function titleCase("), _block(ASSESS, "function emptyState("),
    _block(ASSESS, "function findingsBreakdownHtml("),
])


def _card(snap) -> str:
    return _node(_CARD_JS + f"\nprocess.stdout.write(findingsBreakdownHtml({json.dumps(snap)}));")


@needs_node
def test_the_findings_card_counts_the_static_leads(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "llm_first_active", lambda: True)
    s = Session(name="honesty-leads")
    s.target_path = _pe(tmp_path)
    asyncio.run(agent._ensure_static(s))
    assert s.leads and not s.findings
    snap = assessment.snapshot(s)
    n = snap["counts"]["leads"]
    assert n == len(s.leads)
    html = _card(snap)
    assert "Static triage recorded nothing to report" not in html
    assert f"{n} leads awaiting review" in html
    assert 'data-empty-action="findings"' in html and "Open findings" in html


@needs_node
def test_the_findings_card_lists_leads_beside_findings_and_says_nothing_otherwise():
    html = _card({"counts": {"severity": {"HIGH": 1}, "vulnerabilities": 1, "leads": 3},
                  "coverage": {"static_done": True}})
    assert "Leads awaiting review" in html and '<span class="kind-n">3</span>' in html
    empty = _card({"counts": {"severity": {}}, "coverage": {"static_done": True}})
    assert "no lead waits for review" in empty and "awaiting review" not in empty
    pending = _card({"counts": {"severity": {}}, "coverage": {"static_done": False}})
    assert "has not completed" in pending and "recorded nothing" not in pending


# =========================================================================== 4. leads refresh
def test_the_static_done_event_reads_the_leads_again():
    handle = _block(APP, "function handle(")
    case = next(ln for ln in handle.splitlines() if 'case "static_done"' in ln)
    assert "refreshAfterStatic()" in case


@needs_node
def test_refresh_after_static_sets_the_leads_and_renders_them():
    script = "\n".join([
        "let sessionId = 'p1'; let leadsData = []; const findingsData = [];",
        "const findingKeyIdx = new Map(); const seen = [];",
        "async function api(url){ seen.push(url); return {findings: [], leads: "
        "[{title: 'Lead A'}, {title: 'Lead B'}]}; }",
        "function addFinding(){} function staleFindingAux(){}",
        "function renderFindings(){ seen.push('render:' + leadsData.length); }",
        _block(APP, "function refreshAfterStatic("),
        _block(APP, "async function refreshFindingsFromServer("),
        "refreshAfterStatic();",
        "setTimeout(() => process.stdout.write(JSON.stringify(seen)), 50);",
    ])
    assert json.loads(_node(script)) == ["/api/projects/p1", "render:2"]


# =========================================================================== 5. preview TOC
_MD_JS = "\n".join([
    _block(APP, "const ESC_MAP"), _block(APP, "const esc ="), _block(APP, "const UNESC_MAP"),
    _block(APP, "const unesc ="), _block(APP, "const HREF_OK"), _block(APP, "function safeHref("),
    _block(APP, "function md("),
])


@needs_node
def test_the_preview_prints_the_contents_list_as_text():
    toc = "\n".join(report_pt._toc())
    html = _node(_MD_JS + f"\nprocess.stdout.write(md({json.dumps(toc)}));")
    assert "](#" not in html and "[1. Definitions" not in html
    assert "<li>1. Definitions and acronyms</li>" in html
    assert "<li>7A Confirmed vulnerabilities</li>" in html
    assert 'href="#' not in html
    # An http(s) link is still a link.
    link = _node(_MD_JS + "\nprocess.stdout.write(md('[CWE-121](https://cwe.mitre.org/x)'));")
    assert '<a href="https://cwe.mitre.org/x"' in link


def test_the_html_export_links_the_contents_list_to_its_headings(tmp_path, offline):
    s = _static_only(tmp_path, "honesty-html")
    html = report_export.to_html(report_pt._deterministic(s))
    assert "](#" not in html
    for title in (report_pt.T["s1"], report_pt.T["s3"], report_pt.T["s7a"]):
        slug = report_export.slugify(title)
        assert f'<a href="#{slug}">' in html and f'id="{slug}"' in html


# =========================================================================== 6. type_mismatch
MZ = b"MZ\x90\x00" + b"\x00" * 200
ELF = b"\x7fELF" + b"\x00" * 200
MACHO = b"\xcf\xfa\xed\xfe" + b"\x00" * 200


@pytest.fixture
def project(tmp_path, monkeypatch):
    """An isolated project whose workspace is a throwaway directory."""
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    return Session(name="uploads")


@pytest.mark.parametrize("name, data", [
    ("t64.exe", MZ), ("helper.DLL", MZ), ("driver.sys", MZ), ("plugin.ocx", MZ),
    ("sample.bin", MZ), ("noextension", MZ),
    ("libfoo.so", ELF), ("libssl.so.3", ELF), ("a.out", ELF), ("tool", ELF),
    ("libbar.dylib", MACHO), ("libz.so.1.2", MACHO),
])
def test_an_executable_or_library_upload_is_not_a_type_mismatch(project, name, data):
    rec = A.store_stream(project.id, name, io.BytesIO(data))
    assert rec["type"] in (A.TYPE_PE, A.TYPE_ELF, A.TYPE_MACHO)
    assert rec["type_mismatch"] is False, name


@pytest.mark.parametrize("name, data", [
    ("notes.txt", MZ), ("trace.xml", MZ), ("libfoo.so", MZ), ("setup.exe", ELF),
    ("photo.jpg", MACHO), ("lib.dll", MACHO),
])
def test_a_declared_name_that_does_not_fit_is_still_flagged(project, name, data):
    assert A.store_stream(project.id, name, io.BytesIO(data))["type_mismatch"] is True


_READY_JS = "\n".join([
    _block(APP, "const ESC_MAP"), _block(APP, "const esc ="), "function icon(){ return ''; }",
    "function findingKey(o){ return ''; }",
    "function localizeFindingText(t){ return t == null ? '' : String(t); }",
    _block(ASSESS, "const READY_KIND"), _block(ASSESS, "const READY_BLOCK_ORDER"),
    _block(ASSESS, "function readinessKinds("), _block(ASSESS, "function readinessHeadline("),
    _block(ASSESS, "function readinessRowHtml("), _block(ASSESS, "function readinessHtml("),
    _block(ASSESS, "function readinessTileHtml("),
])


@needs_node
def test_the_reports_view_and_the_tile_say_the_assessment_itself_blocks(tmp_path, offline):
    r = readiness.compute(_static_only(tmp_path, "honesty-spa"))
    out = json.loads(_node(_READY_JS + f"""
const r = {json.dumps(r)};
process.stdout.write(JSON.stringify({{page: readinessHtml(r, 'page'),
  tile: readinessTileHtml(readinessSummary(r)), head: readinessHeadline(r, true)}}));
function readinessSummary(x) {{ return {{state: x.state, counts: x.counts}}; }}"""))
    page = out["page"]
    assert "The assessment itself blocks delivery: no code of the target was examined" in page
    assert "1 finding" not in page and "No findings recorded" not in page
    assert "Not examined" in page and "No code of this target was examined" in page
    assert "1 not examined" in out["tile"] and 'class="ready-ok"' not in out["tile"]
    assert out["head"].startswith("The assessment itself still blocks delivery")
