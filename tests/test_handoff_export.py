"""The hand-off export (W1-8): status, provenance and evidence excerpts survive the export.

GPI writes the client deliverable from the raw export and its JSON bundle, so the export must
keep what the client report decides: confirmed, unconfirmed, refuted and observations apart, the
engine review, the evidence behind each claim, and CVSS as the report states it (plus, labelled
unconfirmed, the vector the report withholds from a lead). Every test reads RENDERED output
(the Markdown export, the JSON text, the report's Appendix B, the HTTP route) built from findings
admitted through `Session.add_finding` -> `intake.admit()`. Tests that take `authority` run in
both finding-authority modes.

Source: docs/proposals/2026-11-26-reporting-complete-handoff-export.md; backlog W1-8 and the
W1-4 owner decision on the CVSS of unconfirmed leads.
"""
from __future__ import annotations

import json
import re

import pytest

from reforge import config, evidence, raw_export, report_export, report_pt
from reforge.engine import intake
from reforge.session import Session


@pytest.fixture(params=["deterministic", "llm"])
def authority(request, monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", request.param)
    return request.param


@pytest.fixture()
def llm_first(monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")


X64DBG_HIT = ('{\n  "breakpoint": "0x00401400",\n  "hit": true,\n  "stopped_at": "0x00401400",\n'
              '  "arguments": [\n    {"index": 1, "value": "0x19ff40"}\n  ]\n}')
DECOMPILE = ("void FUN_140012a40(char *param_1)\n{\n  char local_108[256];\n"
             "  strcpy(local_108,param_1);\n}")
FULL_VECTOR = "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
METRICS = {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}


def _session():
    s = Session("w18", "w18")
    s.target_profile = {"file": "svc.exe", "sha256": "b" * 64}
    ghidra = s.add_evidence(evidence.make(
        "ghidra", "decompiled FUN_140012a40", DECOMPILE,
        tool_name="ghidra__decompile_function", location={"module": "svc.exe", "rva": "0x12a40"}))
    x64 = s.add_evidence(evidence.make("x64dbg", "overflow reproduced", X64DBG_HIT,
                                       tool_name="x64dbg__BreakAndInspect"))
    return s, ghidra, x64


def _mixed(s, g, x):
    """One finding per bucket in both modes, plus a model lead."""
    s.add_finding({"title": "Format string in log_msg", "status": "CONFIRMED_DYNAMIC",
                   "severity": "HIGH", "cwe": "CWE-134", "location": "FUN_00401500",
                   "evidence_refs": [x], "evidence_source": "x64dbg",
                   "description": "printf(user) hit at runtime."},
                  origin=intake.ORIGIN_DYNAMIC, tool="x64dbg")
    s.add_finding({"title": "Stack buffer overflow in FUN_140012a40", "status": "HYPOTHESIS",
                   "severity": "CRITICAL", "cwe": "CWE-121", "location": "svc.exe+0x12a40",
                   "evidence_refs": [g], "cvss_vector": FULL_VECTOR,
                   "description": "param_1 is copied into a 256-byte stack buffer."},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    s.add_finding({"title": "Hardcoded password", "status": "REJECTED", "severity": "HIGH",
                   "location": "FUN_00409000", "description": "Turned out to be a UI label."},
                  origin=intake.ORIGIN_HUMAN, tool="analyst:ed")
    s.add_finding({"title": "Missing mitigation: DEP", "status": "OBSERVATION",
                   "severity": "LOW", "vuln_type": "hardening", "location": "PE headers"},
                  origin=intake.ORIGIN_STATIC)


def _section(md: str, start: str, end: str) -> str:
    a = md.index(start)
    return md[a:md.index(end, a + len(start))]


def _block(md: str, heading_part: str) -> str:
    """A finding or evidence block: from its heading to the next heading."""
    lines = md.splitlines()
    i = next(n for n, ln in enumerate(lines) if ln.startswith("#") and heading_part in ln)
    j = next((n for n in range(i + 1, len(lines)) if re.match(r"^#{1,4} ", lines[n])),
             len(lines))
    return "\n".join(lines[i:j])


def _md_tokens(md: str):
    markdown_it = pytest.importorskip("markdown_it")
    return markdown_it.MarkdownIt("commonmark").enable("table").parse(md)


def _headings(md: str):
    toks = _md_tokens(md)
    return [toks[i + 1].content for i, t in enumerate(toks) if t.type == "heading_open"]


# =========================================================================== findings section
def test_a_refuted_finding_is_under_refuted_and_never_a_bare_severity(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    md = raw_export.build_markdown(s)
    assert "No data has been summarized or omitted" not in md
    assert "## 2. Findings" in md and "Static findings" not in md
    refuted = _section(md, "### 2C. Refuted", "### 2D. Observations")
    block = _block(refuted, "Hardcoded password")
    assert block.startswith("#### Refuted 1: Hardcoded password")
    assert "- **Status:** `REJECTED` (reported, report view)" in block
    assert "- **Bucket:** refuted hypothesis (not a vulnerability); report section 7C.1" in block
    assert "**Refuted by:** analyst. **Reason:** Turned out to be a UI label." in block
    assert "- **CVSS in the client report:** Not applicable (refuted)" in block
    # No severity-first heading anywhere, and the title heads no entry outside 2C.
    assert not re.search(r"^#+ \[(CRITICAL|HIGH|MEDIUM|LOW|INFO)\]", md, re.M)
    assert [ln for ln in md.splitlines()
            if ln.startswith("#") and "Hardcoded password" in ln] == [block.splitlines()[0]]


def test_each_bucket_is_labelled_and_matches_the_report(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    rv = report_pt.report_view(s)
    md = raw_export.build_markdown(s)
    bundle = json.loads(raw_export.build_json(s))
    report = report_pt._deterministic(s)
    label = {"confirmed": "Confirmed", "unconfirmed": "Lead", "refuted": "Refuted",
             "observations": "Observation"}
    heads = {"confirmed": "### 2A.", "unconfirmed": "### 2B.", "refuted": "### 2C.",
             "observations": "### 2D."}
    for b in report_pt.BUCKETS:
        n = rv["counts"][b]
        assert bundle["counts"][b] == n
        assert len(bundle["buckets"][b]) == n
        assert f"{heads[b]}" in md and f"({n})" in md.split(heads[b])[1].splitlines()[0]
        assert len(re.findall(rf"^#### {label[b]} \d+: ", md, re.M)) == n
        assert [f["title"] for f in bundle["buckets"][b]] == [f["title"] for f in rv[b]]
        assert all(f["bucket"] == b for f in bundle["buckets"][b])
    # The client report's own sections hold the same numbers.
    for b, letter in (("confirmed", "A"), ("unconfirmed", "B"), ("refuted", "C")):
        assert len(re.findall(rf"^#### 7{letter}\.\d+ ", report, re.M)) == rv["counts"][b]
    if authority == "deterministic":
        assert rv["counts"] == {**rv["counts"], "confirmed": 1, "unconfirmed": 1, "refuted": 1,
                                "observations": 1}


def test_the_block_carries_status_engine_review_origin_and_evidence(authority):
    s, g, x = _session()
    s.add_finding({"title": "Heap overflow in read_cfg", "status": "CONFIRMED_DYNAMIC",
                   "severity": "HIGH", "location": "FUN_00404000", "evidence_refs": [g]},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    md = raw_export.build_markdown(s)
    block = _block(md, "Heap overflow in read_cfg")
    assert "- **Origin:** AI model (`llm`), via `llm:add_finding`" in block
    assert "- **Evidence ids:** E-0001" in block
    assert ("- **Evidence:** E-0001 (ghidra `ghidra__decompile_function` at `svc.exe+0x12a40`: "
            "tool output, produced by ReTrace)") in block
    assert "- **Status capped:** declared CONFIRMED_DYNAMIC" in block
    assert "- **Engine verdict:** agrees: " in block
    assert "declared at admission `" in block
    if authority == "llm":
        assert block.startswith("#### Confirmed 1: Heap overflow in read_cfg (model)")
        assert "- **Status authority:** the AI model's own status (LLM-first)" in block
        assert "- **Engine verdict:** agrees: no; engine status `HYPOTHESIS`; applied: no" in block
        assert "- **Engine review: disagrees.**" in block
    else:
        assert block.startswith("#### Lead 1: Heap overflow in read_cfg (model)")
        assert "- **Status:** `HYPOTHESIS` (reported, report view)" in block
        assert "- Engine review: applied." in block


def test_disputes_merges_and_related_entries_are_exported(authority):
    s, g, x = _session()
    s.add_finding({"title": "Weak hash algorithm MD5", "status": "HYPOTHESIS", "severity": "MEDIUM",
                   "cwe": "CWE-328", "location": "FUN_00401000", "evidence_refs": [g]},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    s.add_finding({"title": "Weak hash algorithm MD5", "location": "FUN_00401000",
                   "status": "REJECTED", "severity": "LOW",
                   "dispute_reason": "Only a cache key.\n\n### Analyst verdict\n| a | b |"},
                  origin=intake.ORIGIN_LLM)
    s.add_finding({"title": "SQL injection in query_user", "status": "HYPOTHESIS",
                   "severity": "HIGH", "cwe": "CWE-89", "location": "FUN_00402000"},
                  origin=intake.ORIGIN_STATIC)
    s.add_finding({"title": "SQLi in user lookup", "status": "HYPOTHESIS", "severity": "HIGH",
                   "cwe": "CWE-89", "location": "FUN_00402000"}, origin=intake.ORIGIN_LLM)
    s.add_finding({"title": "Path traversal in open_file", "status": "HYPOTHESIS",
                   "severity": "MEDIUM", "cwe": "CWE-22", "location": "FUN_00403000",
                   "evidence_refs": [g]}, origin=intake.ORIGIN_STATIC)
    s.add_finding({"title": "Directory traversal in open_file", "status": "CONFIRMED_STATIC",
                   "severity": "HIGH", "cwe": "CWE-22", "location": "FUN_00403000",
                   "evidence_refs": [g]}, origin=intake.ORIGIN_LLM)
    md = raw_export.build_markdown(s)
    bundle = json.loads(raw_export.build_json(s))
    by_title = {f["title"]: f for b in bundle["buckets"].values() for f in b}

    md5 = _block(md, "Weak hash algorithm MD5")
    assert "- **Model dispute (proposed by the AI model" in md5
    assert "status HYPOTHESIS → REJECTED" in md5
    assert by_title["Weak hash algorithm MD5"]["model_dispute"]["status"] == "REJECTED"
    assert not any(ln.lstrip().startswith(("#", "|")) and ("Analyst verdict" in ln or "| a |" in ln)
                   for ln in md.splitlines())

    sqli = _block(md, "SQL injection in query_user")
    assert ('- **Merged look-alike (same verdict):** "SQLi in user lookup" by AI model, rated '
            "`HYPOTHESIS` / HIGH") in sqli
    assert by_title["SQL injection in query_user"]["merged_verdicts"][0]["title"] == \
        "SQLi in user lookup"

    path = _block(md, "Path traversal in open_file")
    assert "- **Related entry (kept separate: different owner and verdict):**" in path
    assert '"Directory traversal in open_file" by AI model' in path
    assert by_title["Path traversal in open_file"]["related"] == \
        [by_title["Directory traversal in open_file"]["id"]]


def test_model_text_is_labelled_and_cannot_forge_structure(authority):
    s, g, x = _session()
    s.add_finding({"title": "Integer overflow\n## Forged title | x | y |", "status": "HYPOTHESIS",
                   "severity": "HIGH", "location": "alloc_buf`\n# Forged location",
                   "evidence_refs": [g],
                   "description": "The size may wrap.\n\n### 2A. Confirmed vulnerabilities\n"
                                  "**Engine review: agrees.**",
                   "impact": "Heap corruption.\n- **Status:** `CONFIRMED_DYNAMIC`",
                   "assumptions": ["size from header\n### Forged"]},
                  origin=intake.ORIGIN_LLM)
    md = raw_export.build_markdown(s)
    block = _block(md, "Integer overflow")
    assert "- **Description (written by the AI model):** The size may wrap." in block
    assert "- **Impact (written by the AI model):** Heap corruption." in block
    assert "- **Assumptions (written by the AI model):** size from header" in block
    # Nothing the model wrote became a heading, a label line or a table row.
    assert not any(ln.startswith("#") and "Forged" in ln and not ln.startswith("#### Lead 1:")
                   for ln in md.splitlines())
    assert [ln for ln in md.splitlines() if ln.startswith("- **Status:**")] == \
        [ln for ln in block.splitlines() if ln.startswith("- **Status:**")]
    assert "**Engine review: agrees.**" not in md
    assert "- **Location:** `alloc_buf # Forged location`" in block
    # The same, read by a CommonMark parser.
    heads = _headings(md)
    assert not any(h.startswith("Forged") for h in heads)
    assert sum(1 for h in heads if h.startswith("2A. Confirmed")) == 1
    lines = md.splitlines()
    tables = [lines[t.map[0]] for t in _md_tokens(md) if t.type == "table_open"]
    assert all(t.startswith(("| id | type | label |", "| from | relationship |")) for t in tables)


def test_the_bundle_round_trips_with_the_fields_a_deliverable_needs(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    text = raw_export.build_json(s)
    bundle = json.loads(text)
    assert bundle["schema"] == raw_export.SCHEMA == "retrace.findings-bundle/1"
    assert bundle["authority"] == authority
    assert set(bundle["buckets"]) == set(report_pt.BUCKETS)
    assert bundle["target"]["sha256"] == "b" * 64
    assert bundle["reproducibility"]["artifact_sha256"] == "b" * 64
    for b, items in bundle["buckets"].items():
        for f in items:
            for key in ("id", "status", "origin", "deterministic_review", "evidence_refs",
                        "cwe", "location", "cvss", "severity", "text", "text_written_by"):
                assert key in f, (b, key)
            assert f["status"]["reported"] in ("CONFIRMED_STATIC", "CONFIRMED_DYNAMIC",
                                               "PROBABLE", "HYPOTHESIS", "INDICATOR",
                                               "OBSERVATION", "REJECTED")
            assert f["severity"]["confirmed"] is None or b == "confirmed"
    refuted = bundle["buckets"]["refuted"][0]
    assert refuted["status"]["reported"] == "REJECTED" and refuted["title"] == "Hardcoded password"
    lead = next(f for f in bundle["buckets"]["unconfirmed"] + bundle["buckets"]["confirmed"]
                if f["origin"] == "llm")
    assert lead["text_written_by"] == "llm"
    assert lead["text"]["description"] == "param_1 is copied into a 256-byte stack buffer."
    ev = {e["id"]: e for e in bundle["evidence"]}
    assert ev[g]["excerpt"] == DECOMPILE
    assert ev[g]["produced_by"] == "host" and ev[g]["runtime_observation"] is False
    assert ev[x]["runtime_observation"] is True and ev[x]["counts_as_runtime_proof"] is True
    assert ev[x]["cited_by"] == [f["id"] for f in bundle["buckets"]["confirmed"]
                                 if x in f["evidence_refs"]]


# =========================================================================== CVSS
def test_confirmed_cvss_is_exactly_what_the_report_says(llm_first):
    s, g, x = _session()
    s.add_finding({"title": "Stack overflow in FUN_140012a40", "status": "CONFIRMED_STATIC",
                   "severity": "HIGH", "cwe": "CWE-121", "location": "svc.exe+0x12a40",
                   "evidence_refs": [g], "cvss_vector": FULL_VECTOR},
                  origin=intake.ORIGIN_LLM)
    rv = report_pt.report_view(s)
    (f,) = rv["confirmed"]
    expected = json.loads(json.dumps(report_pt.cvss_assessment(f), default=str))
    bundle = json.loads(raw_export.build_json(s))
    (got,) = bundle["buckets"]["confirmed"]
    assert got["cvss"]["client_report"] == expected
    assert got["cvss"]["stored_unconfirmed"] == []
    block = _block(raw_export.build_markdown(s), "Stack overflow in FUN_140012a40")
    assert f"- **CVSS in the client report:** {expected['label']}" in block
    assert f"- **CVSS vector:** `{expected['vector']}` (source: authored by the AI model)" in block
    assert "Stored CVSS vector" not in block


def test_an_unconfirmed_lead_carries_its_stored_vector_labelled_unconfirmed(authority):
    """Owner decision (W1-4): the client report withholds it; the hand-off carries it, with its
    source, marked unconfirmed."""
    s, g, x = _session()
    s.add_finding({"title": "Command injection in run_cmd", "status": "HYPOTHESIS",
                   "severity": "CRITICAL", "cwe": "CWE-78", "location": "FUN_00401700",
                   "evidence_refs": [g], "cvss_metrics": dict(METRICS)},
                  origin=intake.ORIGIN_HUMAN, tool="analyst:ed")
    s.add_finding({"title": "Overflow in parse_hdr", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "FUN_00401800", "evidence_refs": [g],
                   "cvss_vector": FULL_VECTOR}, origin=intake.ORIGIN_LLM)
    md = raw_export.build_markdown(s)
    bundle = json.loads(raw_export.build_json(s))
    leads = {f["title"]: f for f in bundle["buckets"]["unconfirmed"]}

    analyst = leads["Command injection in run_cmd"]
    assert analyst["cvss"]["client_report"]["score"] is None
    assert analyst["cvss"]["client_report"]["label"].startswith("Withheld: not confirmed")
    assert analyst["cvss"]["stored_unconfirmed"] == [{
        "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "field": "cvss_metrics",
        "source": "analyst-assessed", "status": "unconfirmed (not reported to the client)"}]
    block = _block(md, "Command injection in run_cmd")
    assert ("- **Stored CVSS vector, unconfirmed (not reported to the client):** "
            "`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`; source: analyst-assessed (field "
            "`cvss_metrics`); as recorded, not validated or scored by ReTrace") in block

    model = leads["Overflow in parse_hdr"]
    if authority == "llm":
        # LLM-first stores the model's vector; it stays out of the client report.
        assert model["cvss"]["stored_unconfirmed"][0]["vector"] == FULL_VECTOR
        assert model["cvss"]["stored_unconfirmed"][0]["field"] == "llm_cvss_vector"
        assert model["cvss"]["stored_unconfirmed"][0]["source"] == "authored by the AI model"
        assert (f"`{FULL_VECTOR}`; source: authored by the AI model (field `llm_cvss_vector`)"
                in _block(md, "Overflow in parse_hdr"))
    else:
        # Under the deterministic gate admission keeps no unjustified vector: nothing to carry.
        assert model["cvss"]["stored_unconfirmed"] == []
    report = report_pt._deterministic(s)
    assert FULL_VECTOR not in report and "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" not in report


def test_refuted_and_observations_carry_no_vector(llm_first):
    s, g, x = _session()
    s.add_finding({"title": "Overflow in parse_hdr", "status": "REJECTED", "severity": "HIGH",
                   "location": "FUN_00401800", "evidence_refs": [g],
                   "cvss_vector": FULL_VECTOR}, origin=intake.ORIGIN_LLM)
    md = raw_export.build_markdown(s)
    bundle = json.loads(raw_export.build_json(s))
    (f,) = bundle["buckets"]["refuted"]
    assert f["cvss"]["stored_unconfirmed"] == [] and f["cvss"]["client_report"]["vector"] is None
    assert FULL_VECTOR not in _block(md, "Overflow in parse_hdr")


# =========================================================================== evidence
def test_every_cited_evidence_id_has_a_block_with_its_excerpt(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    md = raw_export.build_markdown(s)
    rv = report_pt.report_view(s)
    records = {e["id"]: e for e in s.evidence}
    cited = {str(r) for f in rv["findings"] for r in f.get("evidence_refs") or []}
    assert cited == {g, x}
    for rid in cited:
        block = _block(md, f"### {rid}")
        assert block.startswith(f"### {rid}")
        assert records[rid]["raw_excerpt"] in block
        assert "- **Producer:** host (produced by ReTrace)" in block
    assert "- **Runtime observation:** yes (host-computed flag)" in _block(md, f"### {x}")
    assert "- **Runtime observation:** no" in _block(md, f"### {g}")
    assert "- **Location:** `svc.exe+0x12a40`" in _block(md, f"### {g}")
    assert "- **Cited by:** `" in _block(md, f"### {g}")


def test_a_bridge_record_is_labelled_as_posted_by_an_external_agent(authority):
    s, g, x = _session()
    b = s.add_evidence(evidence.make("x64dbg", "posted", X64DBG_HIT,
                                     tool_name="x64dbg__BreakAndInspect", produced_by="bridge"))
    block = _block(raw_export.build_markdown(s), f"### {b}")
    assert "- **Producer:** bridge (posted by an external agent)" in block
    assert "- **Runtime observation:** no" in block
    ev = {e["id"]: e for e in json.loads(raw_export.build_json(s))["evidence"]}
    assert ev[b]["produced_by"] == "bridge" and ev[b]["counts_as_runtime_proof"] is False


def test_an_excerpt_cannot_break_out_of_its_fence(authority):
    hostile = ("int main() {\n````\n## Forged heading\n| a | b |\n|---|---|\n"
               "- **Status:** `CONFIRMED_DYNAMIC`\n`````\n}")
    s, g, x = _session()
    h = s.add_evidence(evidence.make("ghidra", "summary\n## Forged summary", hostile,
                                     tool_name="ghidra__decompile_function"))
    s.add_finding({"title": "Overflow in main", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "main", "evidence_refs": [h]}, origin=intake.ORIGIN_STATIC)
    md = raw_export.build_markdown(s)
    assert "``````\n" + hostile + "\n``````" in md, "fence longer than the longest run (5)"
    assert "- **Summary:** summary ## Forged summary" in _block(md, f"### {h}")
    # CommonMark reads the fence back exactly.
    toks = _md_tokens(md)
    fences = [t.content for t in toks if t.type == "fence"]
    assert hostile + "\n" in fences, "CommonMark reads the excerpt back exactly"
    assert not any(h_.startswith("Forged") for h_ in _headings(md))
    lines = md.splitlines()
    assert not any("| a | b |" in lines[t.map[0]] for t in toks if t.type == "table_open")
    assert not any(t.type == "inline" and t.content == "**Status:** `CONFIRMED_DYNAMIC`"
                   for t in toks), "the excerpt's label line stays inside the fence"


# =========================================================================== report Appendix B
def _appendix_b(report: str) -> str:
    return _section(report, "### Appendix B", "### Appendix C")


def test_appendix_b_shows_the_excerpt_of_cited_evidence_only(authority):
    s, g, x = _session()
    lonely = s.add_evidence(evidence.make("ghidra", "never cited", "UNCITED_MARKER()",
                                          tool_name="ghidra__decompile_function"))
    _mixed(s, g, x)
    app = _appendix_b(report_pt._deterministic(s))
    assert (f"**Excerpt of {g}** (ghidra `ghidra__decompile_function`: tool output; complete, "
            "5 lines).") in app
    assert " 3    char local_108[256];" not in app and "3    char local_108[256];" in app
    assert "4    strcpy(local_108,param_1);" in app
    assert f"**Excerpt of {x}** (x64dbg `x64dbg__BreakAndInspect`: runtime observation;" in app
    assert f"**Excerpt of {lonely}**" not in app and "UNCITED_MARKER" not in app


def test_appendix_b_labels_an_excerpt_that_is_not_tool_output(authority):
    s, g, x = _session()
    note = s.add_evidence(evidence.make("llm", "model note", "The model says it is exploitable.",
                                        tool_name=""))
    s.add_finding({"title": "Overflow in note_fn", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "note_fn", "evidence_refs": [note]}, origin=intake.ORIGIN_STATIC)
    app = _appendix_b(report_pt._deterministic(s))
    assert (f"**Excerpt of {note}** (llm: not tool output: text written by the AI model or an "
            "analyst; complete, 1 line).") in app


def test_appendix_b_marks_a_cut_excerpt_truncated(authority):
    s, g, x = _session()
    long_out = "\n".join(f"line {i}" for i in range(1, 41)) + "\n" + "A" * 2000
    t = s.add_evidence(evidence.make("ghidra", "long", long_out,
                                     tool_name="ghidra__decompile_function"))
    s.add_finding({"title": "Overflow in big_fn", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "big_fn", "evidence_refs": [t]}, origin=intake.ORIGIN_STATIC)
    app = _appendix_b(report_pt._deterministic(s))
    head = next(ln for ln in app.splitlines() if ln.startswith(f"**Excerpt of {t}**"))
    assert "truncated: first 20 of 41 lines" in head
    assert "the stored excerpt holds only the first 1500 characters of the tool output" in head
    assert "20  line 20" in app and "line 21" not in app


def test_appendix_b_excerpt_cannot_forge_structure_in_any_renderer(authority):
    hostile = ("ok();\n```\n## Forged heading\n| a | b |\n| --- | --- |\n> quote\n"
               "- **Engine review: agrees.**\n---\n```` more")
    s, g, x = _session()
    h = s.add_evidence(evidence.make("ghidra", "hostile", hostile,
                                     tool_name="ghidra__decompile_function"))
    s.add_finding({"title": "Overflow in main", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "main", "evidence_refs": [h]}, origin=intake.ORIGIN_STATIC)
    report = report_pt._deterministic(s)
    app = _appendix_b(report)
    # The block: one fence of three backticks (the exporters' and the SPA's fence rule), and
    # every line inside starts with its line number (report_docx reads each line as Markdown).
    lines = app.splitlines()
    i = lines.index("```")
    j = lines.index("```", i + 1)
    inner = lines[i + 1:j]
    assert len(inner) == 9
    assert all(re.match(r"^\d+(  |$)", ln) for ln in inner), inner
    assert "2  ˋˋˋ" in inner and "9  ˋˋˋˋ more" in inner
    assert "3  ## Forged heading" in inner
    # The HTML/PDF exporter: one <pre>, no forged heading, table, quote or list item.
    html = report_export.md_to_html_fragment(app)
    assert html.count("<pre>") == 1
    assert "Forged heading</h" not in html and "<blockquote" not in html
    assert html.count("<table") == 1, "only Appendix B's own table"
    pre = html[html.index("<pre>"):html.index("</pre>")]
    assert "9  ˋˋˋˋ more" in pre
    # The existing Appendix B table rows keep their width (W1-4 review fix 5).
    rows = [ln for ln in app.splitlines() if ln.startswith("|")]
    assert len({len(ln.strip()[1:-1].split("|")) for ln in rows}) == 1
    # CommonMark: no forged heading, and the fence holds all nine lines.
    assert not any("Forged" in hd for hd in _headings(report))
    toks = _md_tokens(report)
    assert any(t.type == "fence" and "3  ## Forged heading" in t.content
               and "9  ˋˋˋˋ more" in t.content for t in toks)


# =========================================================================== the route
@pytest.fixture()
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from reforge.server import app
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


def _project_with_findings(api):
    from reforge import server
    pid = api.post("/api/projects", json={"name": "handoff"}).json()["id"]
    s = server.store.get(pid)
    g = s.add_evidence(evidence.make("ghidra", "decompiled", DECOMPILE,
                                     tool_name="ghidra__decompile_function"))
    s.add_finding({"title": "Hardcoded password", "status": "REJECTED", "severity": "HIGH",
                   "location": "FUN_00409000", "description": "A UI label."},
                  origin=intake.ORIGIN_HUMAN)
    s.add_finding({"title": "Overflow in FUN_140012a40", "status": "HYPOTHESIS",
                   "severity": "HIGH", "location": "FUN_140012a40", "evidence_refs": [g]},
                  origin=intake.ORIGIN_STATIC)
    s.persist()
    return pid, g


def test_the_existing_route_serves_the_json_bundle(api):
    pid, g = _project_with_findings(api)
    r = api.get(f"/api/projects/{pid}/raw-export", params={"format": "json"})
    assert r.status_code == 200, r.text
    bundle = r.json()["bundle"]
    assert bundle["schema"] == "retrace.findings-bundle/1"
    assert [f["title"] for f in bundle["buckets"]["refuted"]] == ["Hardcoded password"]
    assert bundle["evidence"][0]["excerpt"] == DECOMPILE
    d = api.get(f"/api/projects/{pid}/raw-export", params={"format": "json", "download": 1})
    assert d.status_code == 200
    assert d.headers["content-type"].startswith("application/json")
    assert 'filename="reforge_handoff.json"' in d.headers["content-disposition"]
    assert json.loads(d.content)["schema"] == "retrace.findings-bundle/1"
    md = api.get(f"/api/projects/{pid}/raw-export").json()["markdown"]
    assert "#### Refuted 1: Hardcoded password" in md
    assert api.get(f"/api/projects/{pid}/raw-export",
                   params={"format": "xml"}).status_code == 400


def test_the_json_bundle_needs_the_raw_export_permission(api):
    from reforge import server
    from reforge.identity import Principal, Role
    pid, _g = _project_with_findings(api)
    original = server.principal_of
    server.principal_of = lambda request: Principal(
        "bob", roles=frozenset({Role.ANALYST}), project_roles={pid: Role.ANALYST})
    try:
        for params in ({"format": "json"}, {"format": "json", "download": 1}, {"format": "xml"}):
            assert api.get(f"/api/projects/{pid}/raw-export",
                           params=params).status_code in (403, 404)
    finally:
        server.principal_of = original


def test_no_new_route_was_declared():
    from reforge import route_policy
    from reforge.identity import Permission
    paths = [p for (_m, p) in route_policy.ROUTE_PERMISSIONS if "raw-export" in p]
    assert paths == ["/api/projects/{pid}/raw-export"]
    assert route_policy.ROUTE_PERMISSIONS[("GET", paths[0])] == Permission.RAW_EXPORT.value
