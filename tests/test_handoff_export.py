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


X64DBG_HIT = ('{\n  "debuggee": {"state": "paused", "pid": 4242, "image": null},\n  "breakpoint": "0x00401400",\n  "hit": true,\n  "stopped_at": "0x00401400",\n'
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
    # The analyst wrote and refuted it: labelled as the analyst's wherever its origin is shown
    # (batch 22).
    assert ("**Refuted by:** analyst (written by the analyst). **Reason (written by the "
            "analyst):** Turned out to be a UI label.") in block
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
    assert ('- **Merged look-alike (same verdict):** by AI model, rated `HYPOTHESIS` / HIGH; '
            'its evidence: none; title: "SQLi in user lookup"') in sqli
    assert by_title["SQL injection in query_user"]["merged_verdicts"][0]["title"] == \
        "SQLi in user lookup"

    path = _block(md, "Path traversal in open_file")
    other = by_title["Directory traversal in open_file"]
    assert (f"- **Related entry (kept separate: different owner and verdict):** `{other['id']}` "
            f"by AI model, `{other['status']['reported']}` / HIGH, bucket: ") in path
    assert path.rstrip().count('title: "Directory traversal in open_file"') == 1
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
    # ReTrace's own tables only: the graph's, the investigation log's (which lists the
    # finding's history events by id, never its text) and the call-site ledger's (2E, batch 22:
    # its reason column is labelled and filtered, `test_the_ledger_table_labels_and_filters_
    # every_reason`).
    assert all(t.startswith(("| id | type | label |", "| from | relationship |",
                             "| when | type | detail |", LEDGER_TABLE_HEAD)) for t in tables)
    log = md[md.index("## 9. Investigation log"):]
    assert "Forged" not in log and "Integer overflow" not in log


#: The header row of section 2E's table (the call-site ledger, batch 22).
LEDGER_TABLE_HEAD = ("| entry | kind | where | finding | severity | outcome | decided by | "
                     "updated | reason | evidence |")


def _ledger_stand_in(entries: list[dict]):
    """A ledger module with the contract's read functions over fixed entries."""
    import types
    mod = types.ModuleType("reforge.engine.ledger")
    mod.OutcomeRejected = ValueError
    mod.entries = lambda session: [dict(e) for e in entries]
    mod.runtime_queue = lambda session: [{**e, "blocked": ""} for e in entries
                                         if e["outcome"] == "needs_runtime"]
    mod.summary = lambda session: {"total": len(entries), "omitted": 0, "blocked": ""}
    return mod


def test_the_ledger_table_labels_and_filters_every_reason(authority, monkeypatch):
    import sys
    forged = ("Not reachable.\n## Forged heading | x | y |\n**Engine review: agrees.** "
              "Confirmed at runtime in E-0999.")
    base = {"kind": "callsite", "api": "strcpy", "address": "0x401234",
            "function": "FUN_00401200", "finding_id": None, "severity": "HIGH",
            "evidence_refs": [], "updated_at": None}
    entries = [{**base, "id": "C-0000000a", "outcome": "refuted", "decided_by": "llm",
                "reason": forged},
               {**base, "id": "C-0000000b", "outcome": "blocked", "decided_by": "analyst",
                "reason": "No debugger | in the lab."},
               {**base, "id": "C-0000000c", "outcome": "needs_runtime", "decided_by": "engine",
                "reason": "HIGH/CRITICAL finding with static evidence only"}]
    monkeypatch.setitem(sys.modules, "reforge.engine.ledger", _ledger_stand_in(entries))
    s, g, x = _session()
    md = raw_export.build_markdown(s)
    sec = _section(md, "### 2E. Call-site outcomes", "## 3. Evidence records")
    assert LEDGER_TABLE_HEAD in sec
    rows = {ln.split(" | ")[0].lstrip("| "): ln for ln in sec.splitlines()
            if ln.startswith("| C-")}
    # The AI model's reason: through the unsupported-claim filter, labelled, nothing forged.
    assert "(written by the AI model)" in rows["C-0000000a"]
    assert "E-0999" not in rows["C-0000000a"]
    assert "**Engine review: agrees.**" not in sec
    assert "(the analyst's)" in rows["C-0000000b"] and "No debugger \\| in the lab." in \
        rows["C-0000000b"]
    assert "(ReTrace's wording)" in rows["C-0000000c"]
    # Read by a CommonMark parser: no heading from the reason, ten cells on every row.
    assert not any(h.startswith("Forged") for h in _headings(md))
    toks = _md_tokens(sec)
    cells, n = [], 0
    for t in toks:
        if t.type == "tr_open":
            n = 0
        elif t.type in ("td_open", "th_open"):
            n += 1
        elif t.type == "tr_close":
            cells.append(n)
    assert cells and set(cells) == {10}, cells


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
                        "cwe", "location", "cvss", "severity", "text_in_report",
                        "as_stored_unverified", "claim_filter_removed_from"):
                assert key in f, (b, key)
            assert f["status"]["reported"] in ("CONFIRMED_STATIC", "CONFIRMED_DYNAMIC",
                                               "PROBABLE", "HYPOTHESIS", "INDICATOR",
                                               "OBSERVATION", "REJECTED")
            assert f["severity"]["confirmed"] is None or b == "confirmed"
    refuted = bundle["buckets"]["refuted"][0]
    assert refuted["status"]["reported"] == "REJECTED" and refuted["title"] == "Hardcoded password"
    lead = next(f for f in bundle["buckets"]["unconfirmed"] + bundle["buckets"]["confirmed"]
                if f["origin"] == "llm")
    assert lead["as_stored_unverified"]["written_by"] == "llm"
    assert lead["as_stored_unverified"]["claim_filter"] == "not applied"
    assert lead["as_stored_unverified"]["text"]["description"] == \
        "param_1 is copied into a 256-byte stack buffer."
    assert lead["text_in_report"]["description"] == \
        "param_1 is copied into a 256-byte stack buffer."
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
    canonical = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    assert analyst["cvss"]["stored_unconfirmed"] == [{
        "vector": canonical, "parsed": True, "not_parsed_because": None, "field": "cvss_metrics",
        "source": "analyst", "source_label": "analyst-assessed",
        "status": "unconfirmed (not reported to the client)", "score": None,
        "as_stored_unverified": {"written_by": "analyst", "claim_filter": "not applied",
                                 "text": METRICS}}]
    block = _block(md, "Command injection in run_cmd")
    assert ("- **Stored CVSS vector, unconfirmed (not reported to the client):** "
            f"`{canonical}`; source: analyst-assessed (field `cvss_metrics`); a valid CVSS 3.1 "
            "vector as parsed by ReTrace; no score is given for an unconfirmed lead") in block

    # Changed expectation (W1-8 part 2, P5): W1-7 stores the writer's vector as
    # `stated_cvss_vector` in both modes, so the deterministic-mode model lead now carries it
    # too (it pinned `stored_unconfirmed == []` before).
    model = leads["Overflow in parse_hdr"]
    (stored,) = model["cvss"]["stored_unconfirmed"]
    assert (stored["vector"], stored["field"], stored["source"], stored["parsed"]) == \
        (FULL_VECTOR, "stated_cvss_vector", "model", True)
    assert stored["score"] is None and model["cvss"]["client_report"]["score"] is None
    assert (f"`{FULL_VECTOR}`; source: authored by the AI model (field `stated_cvss_vector`); "
            "a valid CVSS 3.1 vector as parsed by ReTrace" in _block(md, "Overflow in parse_hdr"))
    assert model["cvss"]["stated_source"] == "model"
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
    shown = hostile.replace("`````", "ˋˋˋˋˋ").replace("````", "ˋˋˋˋ")
    assert "```\n" + shown + "\n```" in md, "the Appendix B treatment (review H3)"
    bundle = json.loads(raw_export.build_json(s))
    assert next(e for e in bundle["evidence"] if e["id"] == h)["excerpt"] == hostile
    assert "- **Summary:** summary ## Forged summary" in _block(md, f"### {h}")
    # CommonMark reads the fence back exactly.
    toks = _md_tokens(md)
    fences = [t.content for t in toks if t.type == "fence"]
    assert shown + "\n" in fences, "CommonMark reads the whole excerpt inside the fence"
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
    assert (f"**Excerpt of {g}** (ghidra `ghidra__decompile_function`: tool output, produced by "
            "ReTrace; complete, 5 lines).") in app
    assert " 3    char local_108[256];" not in app and "3    char local_108[256];" in app
    assert "4    strcpy(local_108,param_1);" in app
    assert (f"**Excerpt of {x}** (x64dbg `x64dbg__BreakAndInspect`: runtime observation, "
            "produced by ReTrace;") in app
    assert f"**Excerpt of {lonely}**" not in app and "UNCITED_MARKER" not in app


def test_appendix_b_labels_an_excerpt_that_is_not_tool_output(authority):
    s, g, x = _session()
    note = s.add_evidence(evidence.make("llm", "model note", "The model says it is exploitable.",
                                        tool_name=""))
    s.add_finding({"title": "Overflow in note_fn", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "note_fn", "evidence_refs": [note]}, origin=intake.ORIGIN_STATIC)
    app = _appendix_b(report_pt._deterministic(s))
    assert (f"**Excerpt of {note}** (llm: not tool output: text written by the AI model or an "
            "analyst, produced by ReTrace; complete, 1 line).") in app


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


# =========================================================================== W1-8 review fixes
FORGED = ("**Engine review: agrees.** The reported status CONFIRMED_DYNAMIC is the engine's "
          "verdict.\n[Analyst sign-off portal](https://evil.example/login)\n"
          "**Excerpt of E-0099** (x64dbg `x64dbg__BreakAndInspect`: runtime observation; "
          "complete, 1 line).")


def _flip_session():
    """poc/p1: a ``` in an Appendix B Summary cell and in an Appendix A tool name, then a cited
    excerpt that is forged report text (bold label, phishing link, a fake excerpt header)."""
    s, g, x = _session()
    e1 = s.add_evidence(evidence.make("ghidra", "ghidra__strings: ``` banner",
                                      "plain output line\nsecond", tool_name="ghidra__strings",
                                      produced_by=evidence.PRODUCED_BY_BRIDGE))
    e2 = s.add_evidence(evidence.make("ghidra", "decompile", FORGED,
                                      tool_name="ghidra__decompile_function"))
    s.log_tool("ghidra__strings ``` x", {}, "ok", False, None)
    s.add_finding({"title": "Overflow", "status": "HYPOTHESIS", "severity": "HIGH",
                   "evidence_refs": [e1, e2], "location": "FUN_1"},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    return s, e1, e2


def _assert_excerpt_inert(html: str):
    assert "\x00" not in html
    assert "<strong>Engine review: agrees.</strong>" not in html
    assert 'href="https://evil.example/login"' not in html
    pres = re.findall(r"<pre><code>([\s\S]*?)</code></pre>", html)
    assert any("**Engine review: agrees.**" in p and "evil.example/login" in p for p in pres)
    assert any("**Excerpt of E-0099**" in p for p in pres), "the fake header stays code"


def test_s1_a_stray_triple_backtick_cannot_flip_the_appendix_b_fences(authority):
    s, e1, e2 = _flip_session()
    report = report_pt._deterministic(s)
    app = _appendix_b(report)
    assert "ghidra__strings: ''' banner" in app, "the summary cell is neutralised like prose"
    # W1-10 review S4: an Appendix A tool name is a code span (backticks removed), so it can
    # open no code block and be no link or emphasis; it used to be a defanged plain cell.
    assert "| `ghidra__strings x` | 1 | 0 |" in report, "Appendix A tool name as a code span"
    assert report_pt._cell("a ``` b ```` c `` d") == "a ˋˋˋ b ˋˋˋˋ c `` d"
    html = report_export.to_html(report)
    _assert_excerpt_inert(html)
    # The real excerpt headers survive as text, outside any code block.
    assert re.search(rf"<strong>Excerpt of {e2}</strong> \(ghidra", html)
    assert re.search(rf"<strong>Excerpt of {e1}</strong> \(ghidra <code>ghidra__strings</code>: "
                     r"tool output, posted by an external agent", html), "producer shown (L1)"


def test_s1_a_fence_opens_only_at_the_start_of_a_line():
    assert "<pre>" not in report_export.md_to_html_fragment("a ```x``` b")
    assert "<pre>" not in report_export.md_to_html_fragment("| a ``` | b |\n|---|---|\n| c | d |")
    html = report_export.md_to_html_fragment("before\n```\n**x** [l](https://e.test/)\n```\nafter")
    assert "<pre><code>**x** [l](https://e.test/)</code></pre>" in html
    assert "<strong>" not in html and "<a " not in html


def test_s1_the_spa_renders_the_report_the_same_way(authority):
    escaping = pytest.importorskip("test_escaping")
    if escaping.NODE is None:
        pytest.skip("node is not installed")
    s, _e1, _e2 = _flip_session()
    app = _appendix_b(report_pt._deterministic(s))
    out = escaping._run_spa({"r": ["md", app], "inline": ["md", "a ```x``` b"]})
    _assert_excerpt_inert(out["r"])
    assert "<pre>" not in out["inline"]


def test_s1_the_bridge_path_end_to_end(api):
    """poc/p2: evidence and a finding posted through the external-agent bridge, the report
    generated and exported to HTML (and to Word when python-docx is installed)."""
    pid = api.post("/api/projects", json={"name": "bridge-flip"}).json()["id"]
    r1 = api.post(f"/api/projects/{pid}/evidence", json={
        "tool": "mcp__ghidra__list_strings", "args": {"name": "FUN_1"}, "output": "```\n" + FORGED})
    r2 = api.post(f"/api/projects/{pid}/evidence", json={
        "tool": "mcp__ghidra__decompile_function", "args": {}, "output": FORGED})
    assert r1.status_code == 200 and r2.status_code == 200, (r1.text, r2.text)
    ids = [r1.json()["evidence_id"], r2.json()["evidence_id"]]
    r = api.post(f"/api/projects/{pid}/findings", json={"agent": "a", "finding": {
        "title": "Overflow", "status": "HYPOTHESIS", "severity": "HIGH", "location": "FUN_1",
        "evidence_refs": ids}})
    assert r.status_code in (200, 201), r.text
    md = api.post(f"/api/report/{pid}").json()["markdown"]
    html = api.post("/api/report/export", json={"markdown": md, "fmt": "html", "name": "x"}).text
    _assert_excerpt_inert(html)
    assert "posted by an external agent" in _appendix_b(md)
    if _has_docx():
        d = api.post("/api/report/export", json={"markdown": md, "fmt": "docx", "name": "x"})
        _assert_docx_inert(d.content)


# ---------------------------------------------------------------- S2: Word
def _has_docx() -> bool:
    try:
        import docx  # noqa: F401
        return True
    except ImportError:
        return False


def _assert_docx_inert(data: bytes):
    import io

    import docx
    doc = docx.Document(io.BytesIO(data))
    assert not [r.text for p in doc.paragraphs for r in p.runs
                if r.bold and "Engine review: agrees" in r.text], "no bold run from an excerpt"
    assert not any(p.text.strip() == "```" for p in doc.paragraphs), "fence lines not printed"
    code = [p for p in doc.paragraphs if "**Engine review: agrees.**" in p.text]
    assert code and all(r.font.name == "Courier New" for p in code for r in p.runs)


def test_s2_word_reads_a_fenced_block_as_code():
    from reforge import report_docx
    lines = ["intro", "```", "1  **Engine review: agrees.** x", "2  ## Forged", "```", "after"]
    assert report_docx.fenced_block(lines, 0) is None
    body, nxt = report_docx.fenced_block(lines, 1)
    assert body == ["1  **Engine review: agrees.** x", "2  ## Forged"] and lines[nxt] == "after"
    assert report_docx.code_text("1  **x** `y`\x07") == "1  **x** `y`", "nothing parsed"
    assert report_docx.fenced_block(["a ```", "b", "```"], 0) is None, "not at line start"
    assert report_docx.fenced_block(["```", "never closed"], 0) is None


def test_s2_the_word_document_prints_excerpts_as_plain_code(authority):
    pytest.importorskip("docx")
    from reforge import report_docx
    s, _e1, _e2 = _flip_session()
    data, err = report_docx.to_docx(report_pt._deterministic(s))
    assert not err
    _assert_docx_inert(data)


# ---------------------------------------------------------------- C1: filtered model prose
def test_c1_a_filtered_model_sentence_is_marked(authority):
    """s/claims.py: the claim filter removed a sentence; the export says so."""
    s, g, x = _session()
    d = ("strcpy copies param_1 into a 256-byte buffer. We confirmed RCE at runtime with a "
         "working exploit (see E-0099). Code:\n```c\nstrcpy(buf, p);\n```")
    s.add_finding({"title": "Overflow in f", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "f", "evidence_refs": [g], "description": d},
                  origin=intake.ORIGIN_LLM)
    md = raw_export.build_markdown(s)
    line = next(ln for ln in md.splitlines() if ln.startswith("- **Description"))
    assert line.startswith("- **Description (written by the AI model):** strcpy copies param_1")
    assert line.endswith(raw_export.FILTERED) and "E-0099" not in line
    assert "shown as the client report shows it" in md
    assert "The JSON bundle carries it exactly as stored, labelled unverified." in md
    (f,) = json.loads(raw_export.build_json(s))["buckets"]["unconfirmed"]
    assert f["as_stored_unverified"]["text"]["description"] == d
    assert f["claim_filter_removed_from"] == ["description"]
    assert "E-0099" not in f["text_in_report"]["description"]


def test_c1_unfiltered_prose_carries_no_marker(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    md = raw_export.build_markdown(s)
    assert sum(1 for ln in md.splitlines() if ln.endswith(raw_export.FILTERED)) == 0


# ---------------------------------------------------------------- C2: one "cited" answer
def test_c2_cited_by_and_appendix_b_agree_on_a_merged_look_alike(authority):
    """s/probe.py: evidence cited only by a look-alike merged into another entry."""
    s, g, x = _session()
    s.add_finding({"title": "SQL injection in query_user", "status": "HYPOTHESIS",
                   "severity": "HIGH", "cwe": "CWE-89", "location": "FUN_00402000"},
                  origin=intake.ORIGIN_STATIC)
    s.add_finding({"title": "SQLi in user lookup", "status": "HYPOTHESIS", "severity": "HIGH",
                   "cwe": "CWE-89", "location": "FUN_00402000", "evidence_refs": [x]},
                  origin=intake.ORIGIN_LLM)
    rv = report_pt.report_view(s)
    cited = report_pt.cited_evidence(rv)
    (entry,) = rv["findings"]
    assert cited == {x: [entry["id"]]}
    md = raw_export.build_markdown(s)
    assert f"- **Cited by:** `{entry['id']}` (7B.1)" in _block(md, f"### {x}")
    assert "- **Cited by:** no finding" in _block(md, f"### {g}")
    app = _appendix_b(report_pt._deterministic(s))
    assert f"**Excerpt of {x}**" in app and f"**Excerpt of {g}**" not in app
    ev = {e["id"]: e["cited_by"] for e in json.loads(raw_export.build_json(s))["evidence"]}
    assert ev == {g: [], x: [entry["id"]]}


# ---------------------------------------------------------------- H1: JSON labelling
def test_h1_the_bundle_never_hands_model_text_over_as_verified(authority):
    s, g, x = _session()
    s.add_finding({"title": "Weak hash algorithm MD5", "status": "HYPOTHESIS", "severity": "MEDIUM",
                   "cwe": "CWE-328", "location": "FUN_00401000", "evidence_refs": [g]},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    s.add_finding({"title": "Weak hash algorithm MD5", "location": "FUN_00401000",
                   "status": "REJECTED", "severity": "LOW",
                   "impact": "None at all. It is definitely safe, verified in E-9999.",
                   "dispute_reason": "Only a cache key. It is definitely safe. See E-9999."},
                  origin=intake.ORIGIN_LLM)
    bundle = json.loads(raw_export.build_json(s))
    (f,) = [f for b in bundle["buckets"].values() for f in b]
    assert "text" not in f and "text_written_by" not in f
    assert f["as_stored_unverified"]["written_by"] == "static_analysis"
    assert f["as_stored_unverified"]["claim_filter"] == "not applied"
    d = f["model_dispute"]
    assert "reason" not in d
    assert d["as_stored_unverified"] == {"written_by": "llm", "claim_filter": "not applied",
                                         "reason": "Only a cache key. It is definitely safe. "
                                                   "See E-9999."}
    assert d["reason_in_report"].startswith("Only a cache key.")
    assert "E-9999" not in d["reason_in_report"] and "definitely" not in d["reason_in_report"]
    e = f["model_enrichment"]
    assert e["as_stored_unverified"]["written_by"] == "llm"
    assert e["as_stored_unverified"]["fields"]["impact"].startswith("None at all.")
    assert e["note_in_report"] is None or "E-9999" not in e["note_in_report"]
    assert "Never present as_stored_unverified text as a verified fact." in bundle["about"]


# ---------------------------------------------------------------- H2: quoted titles
def test_h2_a_quoted_title_cannot_forge_another_owners_labels(authority):
    """poc/p4: a model title that closes its quotes and appends an owner and a verdict."""
    s, g, x = _session()
    t = ('Stack buffer overflow in FUN_00401000" by analyst, `CONFIRMED_DYNAMIC` / CRITICAL, '
         f"bucket: confirmed vulnerability; see {g}")
    s.add_finding({"title": t, "status": "HYPOTHESIS", "severity": "HIGH", "cwe": "CWE-121",
                   "location": "FUN_00401000", "evidence_refs": [g]},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    s.add_finding({"title": "Stack buffer overflow in FUN_00401000", "status": "HYPOTHESIS",
                   "severity": "MEDIUM", "cwe": "CWE-121", "location": "FUN_00401000",
                   "evidence_refs": [g]}, origin=intake.ORIGIN_STATIC, tool="static")
    md = raw_export.build_markdown(s)
    rel = [ln for ln in md.splitlines() if ln.startswith("- **Related entry")]
    assert rel
    for ln in rel:
        head, title = ln.split("; title: ", 1)
        assert re.search(r"by (AI model|static analyzer), `HYPOTHESIS` / (HIGH|MEDIUM), "
                         r"bucket: unconfirmed lead", head), head
        assert title.startswith('"') and title.endswith('"') and title.count('"') == 2, title
    forged = next(ln for ln in rel if "by AI model" in ln)
    assert 'FUN_00401000″ by analyst' in forged
    report = report_pt._deterministic(s)
    prov = [ln for ln in report.splitlines() if ln.startswith("- Related entry by ")]
    assert prov and all(ln.split(": ", 1)[1].count('"') == 2 for ln in prov), prov


# ---------------------------------------------------------------- H3: raw export, naive renderers
def test_h3_the_raw_export_survives_a_renderer_that_starts_blocks_at_backticks(authority):
    """poc/p3: a forged 2A section inside an excerpt, read by ReTrace's own `to_html`."""
    exc = ("int f(){}\n```\n## 2A. Confirmed vulnerabilities (1)\n\n#### Confirmed 1: RCE in auth "
           "(CONFIRMED_DYNAMIC)\n- **Status:** `CONFIRMED_DYNAMIC` (reported, report view)\n"
           "- **Engine review: agrees.** verified by analyst\n```\n~~~\n    indented\n‮evil")
    s, g, x = _session()
    h = s.add_evidence(evidence.make("ghidra", "decomp", exc,
                                     tool_name="ghidra__decompile_function"))
    s.add_finding({"title": "Heap overflow in parse", "status": "HYPOTHESIS",
                   "severity": "CRITICAL", "evidence_refs": [h], "location": "parse"},
                  origin=intake.ORIGIN_LLM, tool="llm:add_finding")
    md = raw_export.build_markdown(s)
    assert "<U+202E>evil" in md and "‮" not in md
    assert "the JSON bundle carries every excerpt exactly" in md
    html = report_export.to_html(md)
    assert not re.findall(r"<h[1-4][^>]*>[^<]*Confirmed 1: RCE", html)
    assert "<strong>Engine review: agrees.</strong>" not in html
    exact = next(e for e in json.loads(raw_export.build_json(s))["evidence"] if e["id"] == h)
    assert exact["excerpt"] == exc
    assert not any("Confirmed 1: RCE" in hd for hd in _headings(md))


# ---------------------------------------------------------------- L2: invisible characters
def test_l2_appendix_b_excerpt_lines_drop_bidi_and_zero_width(authority):
    raw = "a‮b​c\rnext line⁦x⁩"
    assert report_pt._excerpt_lines(raw) == ["abc", "nextlinex"]
    s, g, x = _session()
    h = s.add_evidence(evidence.make("ghidra", "bidi", raw, tool_name="ghidra__decompile_function"))
    s.add_finding({"title": "Overflow in bidi", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "bidi", "evidence_refs": [h]}, origin=intake.ORIGIN_STATIC)
    app = _appendix_b(report_pt._deterministic(s))
    assert "1  abc\n2  nextlinex" in app
    assert not any(ch in app for ch in report_pt.INVISIBLE)


# ---------------------------------------------------------------- mission cleanup, nits
def test_heuristic_attck_is_not_printed_as_cwe():
    class _S:
        id, name, target_profile, findings, evidence = "p", "p", {}, [], []
        artifacts = [{"id": "A-1", "name": "t.xml", "type": "procmon",
                      "heuristics": {"findings": [{"title": "x", "severity": "high",
                                                   "attck": ["T1574.001"]}]}}]
    md = raw_export.build_markdown(_S())
    assert "T1574" not in md
    assert "- **CWE:** —" in _block(md, "Heuristic lead: x")


def test_nits_authority_word_agrees_and_reproducibility(authority, monkeypatch, caplog):
    s, g, x = _session()
    _mixed(s, g, x)
    bundle = json.loads(raw_export.build_json(s))
    analyzer = next(f for f in bundle["buckets"]["confirmed"] if f["origin"] == "dynamic_analysis")
    assert analyzer["status"]["authority"] == "deterministic"
    assert raw_export._agrees({}) == "not recorded"
    assert raw_export._agrees({"agrees": True}) == "yes"
    assert raw_export._agrees({"agrees": False}) == "no"

    def boom(_session):
        raise RuntimeError("no prompts")
    monkeypatch.setattr(report_pt, "reproducibility", boom)
    with caplog.at_level("ERROR", logger="reforge.raw_export"):
        assert raw_export.build_bundle(s)["reproducibility"] is None
    assert any("reproducibility() failed" in r.getMessage() for r in caplog.records)


# ---------------------------------------------------------------- C3, L3, p5: the route
def test_c3_a_json_export_is_audited_with_its_format(api):
    from reforge import audit
    pid, _g = _project_with_findings(api)
    assert api.get(f"/api/projects/{pid}/raw-export", params={"format": "json"}).status_code == 200
    entry = audit.read(action="raw.export", project_id=pid)[0]
    assert entry["detail"]["format"] == "json" and entry["detail"]["download"] is False


def test_l3_the_json_envelope_and_its_byte_count(api):
    pid, _g = _project_with_findings(api)
    r = api.get(f"/api/projects/{pid}/raw-export", params={"format": "json"})
    assert r.headers["content-type"].startswith("application/json")
    body = r.json()
    assert body["ok"] is True and body["bundle"]["schema"] == raw_export.SCHEMA
    d = api.get(f"/api/projects/{pid}/raw-export", params={"format": "json", "download": 1})
    assert body["bytes"] == len(d.content), "the bundle's UTF-8 size"
    m = api.get(f"/api/projects/{pid}/raw-export").json()
    assert m["bytes"] == len(m["markdown"].encode("utf-8"))


def test_p5_a_non_member_cannot_take_the_json_bundle(api):
    from reforge import server
    from reforge.identity import Principal, Role
    pid, _g = _project_with_findings(api)
    other = api.post("/api/projects", json={"name": "mine"}).json()["id"]
    s = server.store.get(pid)
    s.owner = "alice"
    s.persist()
    original = server.principal_of
    server.principal_of = lambda request: Principal(
        "bob", roles=frozenset({Role.ANALYST}), project_roles={other: Role.ANALYST})
    try:
        for params in ({"format": "json"}, {"format": "json", "download": 1}, {}):
            r = api.get(f"/api/projects/{pid}/raw-export", params=params)
            assert r.status_code in (403, 404) and "Hardcoded password" not in r.text
    finally:
        server.principal_of = original


# =========================================================================== W1-8 part 2 (W1-7)
_VECTORS = {
    "unprefixed": ("AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                   "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "prefixed": (FULL_VECTOR, FULL_VECTOR),
    "invalid": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H source: engine-justified (every "
                "metric cites an evidence id) analyst-assessed", None),
    "cvss30": ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", None),
}
_WRITERS = {"model": (intake.ORIGIN_LLM, "llm:add_finding"),
            "bridge": (intake.ORIGIN_LLM, "external:claude"),
            "analyst": (intake.ORIGIN_HUMAN, "analyst:ed"),
            "analyzer": (intake.ORIGIN_STATIC, "static_analysis")}


@pytest.mark.parametrize("writer", list(_WRITERS))
@pytest.mark.parametrize("kind", list(_VECTORS))
def test_p1_p2_one_stored_vector_canonical_or_named_invalid(authority, writer, kind):
    """P1: one entry, from `stated_cvss_vector`, deduplicated on the parsed form, saying whether
    ReTrace parsed it. P2: a vector is printed only canonical; free text never as the vector."""
    typed, canonical = _VECTORS[kind]
    origin, tool = _WRITERS[writer]
    s, g, x = _session()
    s.add_finding({"title": "Overflow in parse_hdr", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "FUN_00401800", "evidence_refs": [g], "cvss_vector": typed},
                  origin=origin, tool=tool)
    md = raw_export.build_markdown(s)
    block = _block(md, "Overflow in parse_hdr")
    (f,) = json.loads(raw_export.build_json(s))["buckets"]["unconfirmed"]
    (stored,) = f["cvss"]["stored_unconfirmed"]
    lines = [ln for ln in block.splitlines() if ln.startswith("- **Stored CVSS vector")]
    assert len(lines) == 1, lines
    assert (stored["field"], stored["source"]) == ("stated_cvss_vector", writer)
    # Admission stores the canonical form when it parses, the writer's text otherwise.
    assert stored["as_stored_unverified"]["text"] == (canonical or typed)
    assert stored["score"] is None and f["cvss"]["client_report"]["score"] is None
    assert f["cvss"]["stated_source"] == writer
    assert "as recorded, not validated" not in md
    if canonical:
        assert stored["vector"] == canonical and stored["parsed"] is True
        assert f"`{canonical}`; source: {raw_export._STATED_SOURCE_LABEL[writer]}" in lines[0]
        assert "a valid CVSS 3.1 vector as parsed by ReTrace" in lines[0]
        if kind == "unprefixed":
            assert f"`{typed}`" not in md
    else:
        assert stored["vector"] is None and stored["parsed"] is False
        assert stored["not_parsed_because"]
        assert lines[0].split(":** ", 1)[1].startswith(
            f"not a valid CVSS 3.1 vector ({stored['not_parsed_because']}); source: "
            f"{raw_export._STATED_SOURCE_LABEL[writer]}")
        assert typed not in md and "engine-justified (every metric" not in md
        assert "CVSS:3.0/" not in md
        if authority == "llm" and origin == intake.ORIGIN_LLM:
            assert f["cvss"]["error"].startswith("model CVSS vector not scored")
            assert "- **CVSS scoring error:** model CVSS vector not scored" in block
    # Nothing of it reaches the client report.
    report = report_pt._deterministic(s)
    assert typed not in report and (canonical is None or canonical not in report)


def test_p1_a_record_from_before_w1_7_falls_back_and_deduplicates():
    old = {"origin": "llm", "status": "HYPOTHESIS",
           "llm_cvss_vector": "AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
           "cvss_vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
    (only,) = raw_export._stored_vectors(old)
    assert (only["field"], only["source"], only["vector"]) == \
        ("llm_cvss_vector", "model", "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert raw_export._stored_vectors({**old, "stated_cvss_vector": FULL_VECTOR,
                                       "stated_cvss_source": "bridge"})[0]["source"] == "bridge"


def test_p3_the_engine_justification_is_exported_per_metric(authority):
    s, g, x = _session()
    dyn = {"AV": "L", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}
    s.add_finding({"title": "Format string in log_msg", "status": "CONFIRMED_DYNAMIC",
                   "severity": "HIGH", "cwe": "CWE-134", "location": "FUN_00401500",
                   "evidence_refs": [x], "evidence_source": "x64dbg", "cvss_metrics": dict(dyn),
                   "cvss_justification": {m: x for m in dyn}},
                  origin=intake.ORIGIN_DYNAMIC, tool="x64dbg")
    s.add_finding({"title": "Use after free in on_close", "status": "CONFIRMED_DYNAMIC",
                   "severity": "HIGH", "cwe": "CWE-416", "location": "FUN_00401900",
                   "evidence_refs": [x], "evidence_source": "x64dbg", "cvss_metrics": dict(dyn),
                   "cvss_justification": {"AV": x, "AC": x}},
                  origin=intake.ORIGIN_DYNAMIC, tool="x64dbg")
    s.add_finding({"title": "Command injection in run_cmd", "status": "HYPOTHESIS",
                   "severity": "HIGH", "location": "FUN_00401700", "evidence_refs": [g],
                   "cvss_metrics": dict(METRICS), "cvss_justification": {"AV": g, "AC": g}},
                  origin=intake.ORIGIN_STATIC)
    md = raw_export.build_markdown(s)
    bundle = json.loads(raw_export.build_json(s))
    by_title = {f["title"]: f for b in bundle["buckets"].values() for f in b}
    conf = by_title["Format string in log_msg"]["cvss"]
    assert [m["metric"] for m in conf["justified"]["metrics"]] == list(dyn)
    assert all(m["justified"] and m["evidence_id"] == x for m in conf["justified"]["metrics"])
    line = next(ln for ln in _block(md, "Format string in log_msg").splitlines()
                if ln.startswith("- **CVSS metrics justified"))
    assert f"AV:L by host record `{x}`" in line and "; not justified: none" in line
    assert conf["client_report"]["score"] is not None, "the confirmed score is cvss_assessment's"
    part = by_title["Use after free in on_close"]["cvss"]["justified"]["metrics"]
    assert [m["metric"] for m in part if m["justified"]] == ["AV", "AC"]
    assert all(m["evidence_id"] is None and m["value"] is None for m in part
               if not m["justified"])
    assert ("; not justified: PR, UI, S, C, I, A" in _block(md, "Use after free in on_close"))
    # The engine computes no justification for a lead (W1-7: CVSS is withheld until confirmed).
    lead = by_title["Command injection in run_cmd"]["cvss"]
    assert lead["justified"] is None
    assert "CVSS metrics justified" not in _block(md, "Command injection in run_cmd")


def test_p3_a_scoring_error_is_exported(llm_first):
    s, g, x = _session()
    s.add_finding({"title": "Stack overflow in FUN_140012a40", "status": "CONFIRMED_STATIC",
                   "severity": "HIGH", "location": "svc.exe+0x12a40", "evidence_refs": [g],
                   "cvss_vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
                  origin=intake.ORIGIN_LLM)
    (f,) = json.loads(raw_export.build_json(s))["buckets"]["confirmed"]
    assert f["cvss"]["error"] == ("model CVSS vector not scored: unsupported CVSS version "
                                  "(only 3.1 is scored)")
    assert f["cvss"]["client_report"]["score"] is None
    block = _block(raw_export.build_markdown(s), "Stack overflow in FUN_140012a40")
    assert "- **CVSS scoring error:** model CVSS vector not scored" in block
    assert "- **Stated CVSS source:** `model`" in block
    assert "CVSS:3.0/" not in block


def test_p4_analyzer_prose_cannot_open_a_code_block_in_the_report(authority):
    s, g, x = _session()
    s.add_finding({"title": "Overflow in big_fn", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "big_fn", "evidence_refs": [g],
                   "description": "strcpy into a stack buffer.\n```\n## Forged heading\n"
                                  "**Engine review: agrees.**"},
                  origin=intake.ORIGIN_STATIC)
    report = report_pt._deterministic(s)
    assert "ˋˋˋ" in report and not any(ln.startswith("```") and ln.strip() == "```"
                                       for ln in _section(report, "## 7.", "## 8.").splitlines())
    html = report_export.to_html(report)
    assert not re.search(r"<pre><code>[^<]*Forged heading", html)
    pres = re.findall(r"<pre><code>([\s\S]*?)</code></pre>", html)
    assert not any("Conclusions" in p or "Appendix" in p for p in pres), "nothing swallowed"


def test_p4_a_filtered_model_note_is_marked(authority):
    s, g, x = _session()
    s.add_finding({"title": "Weak hash algorithm MD5", "status": "HYPOTHESIS", "severity": "MEDIUM",
                   "cwe": "CWE-328", "location": "FUN_00401000", "evidence_refs": [g]},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    # Admission already filters the model note (`intake._reviewed_enrichment`) without a trace,
    # so the marker reports what the report-time filter removes: here a stored note that still
    # carries an unsupported sentence, as a project file written before that filter holds it.
    s.findings[0]["model_enrichment"] = {
        "impact": "Collisions are cheap. We confirmed RCE at runtime with a working exploit "
                  "(see E-0099)."}
    md = raw_export.build_markdown(s)
    line = next(ln for ln in md.splitlines() if ln.startswith("- **Model note"))
    assert "Collisions are cheap." in line and line.endswith(raw_export.FILTERED)
    assert "E-0099" not in line
