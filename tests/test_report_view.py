"""One report view (W1-4): confirmed, unconfirmed and refuted kept apart; provenance and the
engine review shown; no invented CVSS.

Every test here reads RENDERED output (the Markdown report, the dashboard snapshot, the SARIF
document) built from findings admitted through `Session.add_finding` -> `intake.admit()`. Tests
that take `authority` run in both modes: what the report shows differs by authority (LLM-first
keeps the model's status beside the engine's verdict; deterministic shows the gated status),
and both must be honest.

Sources: docs/proposals/2026-11-26-reporting-provenance-and-claim-separation.md,
2026-11-26-reporting-cvss-honesty.md, 2026-11-26-security-reviewer-finding-integrity-under-llm-
authority.md (part 3), ADR 0007.
"""
from __future__ import annotations

import re

import pytest

from reforge import assessment, config, evidence, report_pt, sbom_sarif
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
FULL_VECTOR = "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
METRICS = {"AV": "L", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}


def _session():
    s = Session("w14", "w14")
    s.target_profile = {"file": "svc.exe", "sha256": "b" * 64}
    ghidra = s.add_evidence(evidence.make(
        "ghidra", "decompiled parse_args", "strcpy(buf, argv[1]);",
        tool_name="ghidra__decompile_function", location={"module": "svc.exe", "rva": "0x1400"}))
    x64 = s.add_evidence(evidence.make("x64dbg", "overflow reproduced", X64DBG_HIT,
                                       tool_name="x64dbg__BreakAndInspect"))
    return s, ghidra, x64


def _body(s) -> str:
    return report_pt._deterministic(s)


def _section(body: str, start: str, end: str) -> str:
    a = body.index(start)
    b = body.index(end, a + len(start))
    return body[a:b]


def _entry(body: str, title: str) -> str:
    """The detailed entry (#### heading up to the next heading of level <= 4) for `title`."""
    lines = body.splitlines()
    i = next(n for n, line in enumerate(lines) if line.startswith("#### ") and title in line)
    j = next((n for n in range(i + 1, len(lines)) if re.match(r"^#{1,4} ", lines[n])), len(lines))
    return "\n".join(lines[i:j])


def _dynamic_confirmed(s, x64, title="Format string in log_msg", severity="HIGH", **extra):
    """An analyzer's CONFIRMED_DYNAMIC finding backed by a host runtime record."""
    s.add_finding({"title": title, "status": "CONFIRMED_DYNAMIC", "severity": severity,
                   "cwe": "CWE-134", "location": "FUN_00401500", "evidence_refs": [x64],
                   "evidence_source": "x64dbg", "description": "printf(user) hit at runtime.",
                   **extra}, origin=intake.ORIGIN_DYNAMIC, tool="x64dbg")


def _model_confirmed(s, ghidra, **extra):
    """A model's CONFIRMED_STATIC on a static tool record: the engine allows HYPOTHESIS."""
    s.add_finding({"title": "Stack buffer overflow in parse_args", "status": "CONFIRMED_STATIC",
                   "severity": "HIGH", "cwe": "CWE-121", "location": "svc.exe+0x1400",
                   "evidence_refs": [ghidra], "description": "argv[1] is copied to a stack buffer.",
                   **extra}, origin=intake.ORIGIN_LLM, tool="llm:add_finding")


def _refuted(s):
    s.add_finding({"title": "Hardcoded password in strings", "status": "REJECTED",
                   "severity": "HIGH", "location": "FUN_00409000",
                   "description": "Turned out to be a UI label."},
                  origin=intake.ORIGIN_HUMAN, tool="analyst:ed")


def _lead(s, **extra):
    s.add_finding({"title": "Command execution sink in run_cmd", "status": "HYPOTHESIS",
                   "severity": "CRITICAL", "cwe": "CWE-78", "location": "FUN_00401700",
                   **extra}, origin=intake.ORIGIN_STATIC, tool="static_analysis")


def _mixed(s, ghidra, x64):
    _dynamic_confirmed(s, x64)
    _model_confirmed(s, ghidra, cvss_vector=FULL_VECTOR)
    _lead(s)
    _refuted(s)
    s.add_finding({"title": "Missing mitigation: DEP", "status": "OBSERVATION", "severity": "LOW",
                   "vuln_type": "hardening", "location": "PE headers"},
                  origin=intake.ORIGIN_STATIC)


# =========================================================================== the view
def test_every_finding_is_in_exactly_one_bucket(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    rv = report_pt.report_view(s)
    ids = [id(f) for b in report_pt.BUCKETS for f in rv[b]]
    assert sorted(ids) == sorted(id(f) for f in rv["findings"])
    assert len(set(ids)) == len(ids)
    assert [f["title"] for f in rv["refuted"]] == ["Hardcoded password in strings"]
    assert [f["title"] for f in rv["observations"]] == ["Missing mitigation: DEP"]
    assert "Format string in log_msg" in [f["title"] for f in rv["confirmed"]]
    model = next(f for f in rv["findings"] if f["origin"] == "llm")
    # LLM-first keeps the model's CONFIRMED (with the engine's disagreement); deterministic caps it.
    assert report_pt.bucket_of(model) == ("confirmed" if authority == "llm" else "unconfirmed")
    assert report_pt.bucket_of({"status": "INDICATOR", "severity": "INFO"}) == "observations"
    assert report_pt.bucket_of({"status": "INDICATOR", "severity": "LOW"}) == "unconfirmed"


def test_the_stored_findings_are_not_touched(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    before = [dict(f) for f in s.findings]
    report_pt.report_view(s)
    _body(s)
    assert s.findings == before


# =========================================================================== confirmed / refuted
def test_a_refuted_finding_appears_only_under_refuted_hypotheses(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    body = _body(s)
    title = "Hardcoded password in strings"
    refuted = _section(body, "### 7C Refuted hypotheses", "### 7D Observations")
    assert title in refuted
    assert "Turned out to be a UI label." in refuted and "**Refuted by:** analyst" in refuted
    outside = body.replace(refuted, "")
    assert title not in outside, "a refuted finding is not listed, counted or warned about elsewhere"
    entry = _entry(body, title)
    assert "High" not in entry and "HIGH" not in entry, "no severity on a refuted finding"
    assert "CVSS:3.1/" not in entry


def test_refuted_findings_are_not_in_any_severity_count(authority):
    s, g, x = _session()
    _refuted(s)
    body = _body(s)
    assert "| High | 0 | 0 | 0 |" in body
    assert "| **Total** | **0** | **0** | **0** |" in body
    snap = assessment.snapshot(s)
    assert snap["counts"]["severity"]["HIGH"] == 0
    assert snap["counts"]["rejected"] == snap["counts"]["refuted"] == 1


def test_confirmed_and_unconfirmed_have_separate_tables_and_sections(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    body = _body(s)
    conf = _section(body, "### 6.1 Confirmed vulnerabilities", "### 6.2 Unconfirmed leads")
    leads = _section(body, "### 6.2 Unconfirmed leads", "### 6.3 Remediation priorities")
    assert "Format string in log_msg" in conf and "Command execution sink" not in conf
    assert "Command execution sink" in leads and "Format string in log_msg" not in leads
    assert "Missing mitigation" not in conf + leads, "observations are not in a vulnerability table"
    detail_a = _section(body, "### 7A Confirmed vulnerabilities", "### 7B Unconfirmed")
    detail_b = _section(body, "### 7B Unconfirmed leads (to validate)", "### 7C Refuted")
    assert "#### 7A.1 Format string in log_msg" in detail_a
    assert "Command execution sink in run_cmd" in detail_b
    assert "| Confirmed severity | — (not confirmed) |" in _entry(body, "Command execution sink")


# =========================================================================== executive summary
def _table_rows(body: str) -> dict:
    rows = {}
    for label in ("Critical", "High", "Medium", "Low", "Informational"):
        m = re.search(rf"^\| {label} \| (\d+) \| (\d+) \| (\d+) \|$", body, re.M)
        rows[label] = tuple(int(v) for v in m.groups())
    return rows


def test_the_executive_table_total_equals_the_summary_sentence(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    body = _body(s)
    exec_summary = _section(body, "## 3. Executive Summary", "## 4. Activity")
    m = re.search(r"\*\*(\d+) confirmed\*\* vulnerabilit(?:y|ies).*?\*\*(\d+) unconfirmed\*\*",
                  exec_summary)
    n_conf, n_unconf = int(m.group(1)), int(m.group(2))
    total = re.search(r"^\| \*\*Total\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \| \*\*(\d+)\*\* \|$",
                      exec_summary, re.M)
    assert tuple(int(v) for v in total.groups()) == (n_conf + n_unconf, n_conf, n_unconf)
    rows = _table_rows(exec_summary)
    assert sum(r[1] for r in rows.values()) == n_conf
    assert sum(r[2] for r in rows.values()) == n_unconf
    for t, c, u in rows.values():
        assert t == c + u


def test_the_digest_counts_only_confirmed_findings(authority):
    s, g, x = _session()
    _dynamic_confirmed(s, x)                     # confirmed HIGH
    _lead(s)                                     # unconfirmed CRITICAL
    _lead(s, title="Second exec sink", location="FUN_00401800")
    body = _body(s)
    digest = _section(body, "In plain language", "## 4. Activity")
    rows = _table_rows(body)
    assert rows["Critical"][1] == 0 and rows["High"][1] == 1
    assert "(1 high-severity)" in digest
    assert "critical" not in digest.lower().split("possible issue")[0], (
        "an unconfirmed CRITICAL lead is not described as a demonstrated issue")
    assert "2 possible issues still need to be checked" in digest


def test_confirmed_risk_first_and_potential_risk_labelled_apart(authority):
    s, g, x = _session()
    _dynamic_confirmed(s, x)
    _lead(s)
    body = _body(s)
    assert "> **Confirmed risk: HIGH** — based only on the 1 confirmed vulnerability." in body
    assert "Risk if the open leads are confirmed: **CRITICAL** — a separate, hypothetical value" in body
    assert "Overall risk" not in body


def test_critical_is_not_folded_into_high(authority):
    s, g, x = _session()
    _dynamic_confirmed(s, x, severity="CRITICAL")
    body = _body(s)
    assert "**Confirmed risk: CRITICAL**" in body
    assert "profile of **svc.exe** is **CRITICAL**" in body


def test_no_confirmed_finding_means_no_confirmed_risk(authority):
    s, g, x = _session()
    _lead(s)
    body = _body(s)
    assert "**Confirmed risk: NONE** — no vulnerability has been confirmed." in body
    assert "No vulnerability was confirmed with evidence" in body


def test_the_engine_disagreement_count_is_stated(llm_first):
    s, g, x = _session()
    _dynamic_confirmed(s, x)
    _model_confirmed(s, g)
    exec_summary = _section(_body(s), "## 3. Executive Summary", "## 4. Activity")
    assert "**Status authority: the AI model (LLM-first).**" in exec_summary
    assert ("Of the 2 confirmed findings, **1** was confirmed by the AI model and not by the "
            "deterministic engine") in exec_summary


def test_deterministic_authority_states_the_caps_instead(monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "deterministic")
    s, g, x = _session()
    _model_confirmed(s, g)
    exec_summary = _section(_body(s), "## 3. Executive Summary", "## 4. Activity")
    assert "**Status authority: the deterministic engine.**" in exec_summary
    assert "**1** declared status was capped" in exec_summary
    assert "confirmed by the AI model and not by" not in exec_summary


# =========================================================================== provenance
def test_the_engine_review_shows_its_verdict_beside_a_contested_model_claim(authority):
    s, g, x = _session()
    _model_confirmed(s, g)
    entry = _entry(_body(s), "Stack buffer overflow in parse_args")
    assert "- Claimed by: AI model (`llm`), via `llm:add_finding`." in entry
    assert ("- Evidence: E-0001 (ghidra `ghidra__decompile_function` at `svc.exe+0x1400`: tool "
            "output, produced by ReTrace).") in entry
    assert "declared at admission CONFIRMED_STATIC" in entry
    if authority == "llm":
        assert ("**Engine review: disagrees.** The deterministic engine would allow at most "
                "HYPOTHESIS: call site found but source->sink incomplete") in entry
        assert "Status kept as declared by the AI model (LLM-first)." in entry
        assert "| Status | CONFIRMED_STATIC |" in entry
    else:
        assert "Engine review: applied. The reported status HYPOTHESIS" in entry
        assert "- Status capped: declared CONFIRMED_STATIC, capped to HYPOTHESIS" in entry
        assert "| Status | HYPOTHESIS |" in entry


def test_a_model_rejection_of_a_located_lead_is_not_a_disagreement(authority):
    """W2-7 review (engine): a precise location (`FUN_x`) is location syntax, not evidence that
    the bug exists. It used to lift the rejected finding's evidence ceiling to HYPOTHESIS and
    every located rejection read as "disagrees" beside a review saying REJECTED/REJECTED."""
    s, g, x = _session()
    s.add_finding({"title": "Overflow in parse_hdr", "status": "REJECTED", "severity": "HIGH",
                   "location": "FUN_00405000", "evidence_refs": [g],
                   "description": "Bounded by the caller."}, origin=intake.ORIGIN_LLM)
    stored = s.findings[0]["deterministic_review"]
    assert stored["agrees"] is True
    body = _body(s)
    entry = _entry(body, "Overflow in parse_hdr")
    assert "**Reason (written by the AI model):** Bounded by the caller." in entry
    assert "disagrees" not in entry and "Engine review: agrees" not in entry
    assert "rejected by the AI model although" not in body
    # One wording in both modes: "agrees" would read as independent corroboration.
    assert ("Engine review: no objection. A rejection is its owner's decision and the engine "
            "keeps it; it does not derive source->sink, fingerprints or anti-FP observations "
            "from the AI model's evidence, so the rejection rests on the AI model's "
            "reasoning.") in entry
    assert "runtime" not in entry.split("Engine review: no objection", 1)[1].split("\n", 1)[0]
    assert assessment.snapshot(s)["counts"]["engine_disagreements"] == 0
    view = next(f for f in report_pt.report_view(s)["refuted"]
                if f.get("title") == "Overflow in parse_hdr")
    assert report_pt._engine_cell(view) == "no objection"


def test_a_model_dispute_is_shown_labelled_and_filtered(authority):
    s, g, x = _session()
    s.add_finding({"title": "Weak hash algorithm MD5", "status": "HYPOTHESIS", "severity": "MEDIUM",
                   "cwe": "CWE-328", "location": "FUN_00401000", "evidence_refs": [g]},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    s.add_finding({"title": "Weak hash algorithm MD5", "location": "FUN_00401000",
                   "status": "REJECTED", "severity": "LOW",
                   "dispute_reason": "Only a cache key.\n\n### Analyst verdict\n| a | b |\n"
                                     "It is definitely safe. See E-9999."},
                  origin=intake.ORIGIN_LLM)
    body = _body(s)
    lines = [ln for ln in body.splitlines() if "Model dispute" in ln and ln.startswith("- ")]
    assert len(lines) == 1
    line = lines[0]
    assert line.startswith("- **Model dispute (proposed by the AI model")
    assert "not applied, it needs an analyst's review" in line
    assert "status HYPOTHESIS → REJECTED; severity MEDIUM → LOW" in line
    assert "The model's reason: Only a cache key." in line
    assert "definitely" not in line and "E-9999" not in line, "the claim filter ran"
    assert not any(ln.lstrip().startswith("#") and "Analyst verdict" in ln
                   for ln in body.splitlines()), "the reason cannot open a heading"
    assert not any(ln.strip() == "| a | b |" for ln in body.splitlines()), "nor a table row"
    assert "| Status | HYPOTHESIS |" in _entry(body, "Weak hash algorithm MD5"), "not applied"
    assert "change proposed by the AI model that is not applied" in body


def test_a_merged_look_alike_is_shown(authority):
    s, g, x = _session()
    s.add_finding({"title": "SQL injection in query_user", "status": "HYPOTHESIS",
                   "severity": "HIGH", "cwe": "CWE-89", "location": "FUN_00402000"},
                  origin=intake.ORIGIN_STATIC)
    s.add_finding({"title": "SQLi in user lookup", "status": "HYPOTHESIS", "severity": "HIGH",
                   "cwe": "CWE-89", "location": "FUN_00402000"}, origin=intake.ORIGIN_LLM)
    body = _body(s)
    entry = _entry(body, "SQL injection in query_user")
    # The computed owner and verdict come before the writer's title (W1-8 review H2).
    assert ('- Merged look-alike by AI model, rated HYPOTHESIS / High; same verdict, so it is '
            'reported as this entry, under this owner\'s text: "SQLi in user lookup".') in entry
    assert not any(ln.startswith("#### ") and "SQLi in user lookup" in ln
                   for ln in body.splitlines()), "merged, not a second entry"


def test_a_related_look_alike_links_to_its_own_entry(authority):
    s, g, x = _session()
    s.add_finding({"title": "Path traversal in open_file", "status": "HYPOTHESIS",
                   "severity": "MEDIUM", "cwe": "CWE-22", "location": "FUN_00403000",
                   "evidence_refs": [g]}, origin=intake.ORIGIN_STATIC)
    s.add_finding({"title": "Directory traversal in open_file", "status": "CONFIRMED_STATIC",
                   "severity": "HIGH", "cwe": "CWE-22", "location": "FUN_00403000",
                   "evidence_refs": [g]}, origin=intake.ORIGIN_LLM)
    rv = report_pt.report_view(s)
    body = _body(s)
    model = next(f for f in rv["findings"] if f["origin"] == "llm")
    where = rv["sections"][model["id"]]
    entry = _entry(body, "Path traversal in open_file")
    # The computed owner, verdict and bucket come before the writer's title (W1-8 review H2).
    bucket = report_pt.BUCKET_LABEL[report_pt.bucket_of(model)]
    assert (f"- Related entry by AI model, {report_pt._status_label(model)} / "
            f"{report_pt._sev_label(model)}, {bucket} (see {where}), kept separate because a "
            'different owner gave a different verdict: "Directory traversal in open_file".') \
        in entry
    assert f"#### {where} Directory traversal in open_file" in body


def test_a_capped_status_note_is_shown(authority):
    """A model's CONFIRMED_DYNAMIC on a static record: LLM-first stores CONFIRMED_STATIC with a
    note; the deterministic gate caps it further. Either way the report says so."""
    s, g, x = _session()
    s.add_finding({"title": "Heap overflow in read_cfg", "status": "CONFIRMED_DYNAMIC",
                   "severity": "HIGH", "location": "FUN_00404000", "evidence_refs": [g]},
                  origin=intake.ORIGIN_LLM)
    entry = _entry(_body(s), "Heap overflow in read_cfg")
    assert "- Status capped: declared CONFIRMED_DYNAMIC" in entry
    if authority == "llm":
        assert "stored as CONFIRMED_STATIC" in entry


def test_model_prose_on_its_own_finding_is_labelled_and_cannot_forge_a_heading(authority):
    s, g, x = _session()
    # A CWE keeps it a finding (batch 31: no evidence and no CWE is an observation), so its
    # prose is rendered and the heading checks below run on it.
    s.add_finding({"title": "Integer overflow in alloc_buf", "status": "HYPOTHESIS",
                   "severity": "HIGH", "location": "FUN_00406000", "cwe": "CWE-190",
                   "description": "The size may wrap.\n\n## 8. Conclusions\nNo risk at all.",
                   "impact": "Heap corruption could follow.\n### Analyst verdict\nexcluded",
                   "assumptions": ["size comes from the file header\n### Forged"]},
                  origin=intake.ORIGIN_LLM)
    body = _body(s)
    assert [ln for ln in body.splitlines() if ln.startswith("## 8. Conclusions")] == [
        "## 8. Conclusions"], "the model's text stays inline, it cannot open a section"
    assert not any(ln.lstrip().startswith("#") and ("Analyst verdict" in ln or "Forged" in ln)
                   for ln in body.splitlines())
    entry = _entry(body, "Integer overflow in alloc_buf")
    assert "**Description (written by the AI model).** The size may wrap." in entry
    assert "**Impact (written by the AI model).** Heap corruption could follow." in entry
    assert "**Limits (written by the AI model).**" in entry


def test_an_observations_prose_is_not_rendered_and_forges_nothing(authority):
    """The same lead with no CWE and no evidence is an observation (batch 31): listed apart,
    with none of its prose, so nothing of it can open a heading either."""
    s, g, x = _session()
    s.add_finding({"title": "Integer overflow in alloc_buf", "status": "HYPOTHESIS",
                   "severity": "HIGH", "location": "FUN_00406000",
                   "description": "The size may wrap.\n\n## 8. Conclusions\nNo risk at all.",
                   "impact": "Heap corruption could follow.\n### Analyst verdict\nexcluded"},
                  origin=intake.ORIGIN_LLM)
    assert s.findings[-1].get("kind") == "observation"
    body = _body(s)
    assert "**Integer overflow in alloc_buf** (model)" in body
    assert not any(ln.startswith("#### ") and "Integer overflow in alloc_buf" in ln
                   for ln in body.splitlines())
    assert [ln for ln in body.splitlines() if ln.startswith("## 8. Conclusions")] == [
        "## 8. Conclusions"]
    for text in ("The size may wrap", "No risk at all", "Heap corruption", "Analyst verdict"):
        assert text not in body, text


def test_the_model_note_stays_one_labelled_line_beside_the_owners_text(authority):
    s, g, x = _session()
    s.add_finding({"title": "Weak hash", "status": "HYPOTHESIS", "severity": "LOW",
                   "location": "FUN_00401000", "description": "MD5 import present."},
                  origin=intake.ORIGIN_STATIC)
    s.add_finding({"title": "Weak hash", "location": "FUN_00401000",
                   "recommendation": "Use SHA-256.\n### Forged\ntext"}, origin=intake.ORIGIN_LLM)
    entry = _entry(_body(s), "Weak hash")
    notes = [ln for ln in entry.splitlines() if ln.startswith("**Model note")]
    assert len(notes) == 1 and "Use SHA-256." in notes[0] and "Forged" in notes[0]
    assert "**Description.** MD5 import present." in entry


# =========================================================================== CVSS
def test_no_report_contains_an_estimated_vector(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    _lead(s, title="Plain lead", location="FUN_00407000")
    body = _body(s)
    assert "(estimated)" not in body
    assert "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (estimated)" not in body


def test_unconfirmed_refuted_and_observations_carry_no_vector(authority):
    s, g, x = _session()
    # A model HYPOTHESIS with its own vector: stored, never reported while unconfirmed. Its CWE
    # keeps it a finding (batch 31: no evidence and no CWE is an observation).
    s.add_finding({"title": "Use after free in on_close", "status": "HYPOTHESIS",
                   "severity": "HIGH", "location": "FUN_00408000", "cwe": "CWE-416",
                   "cvss_vector": FULL_VECTOR},
                  origin=intake.ORIGIN_LLM)
    # The same kind of lead with no CWE and no evidence: an observation, no vector either.
    s.add_finding({"title": "Use after free in on_open", "status": "HYPOTHESIS",
                   "severity": "HIGH", "location": "FUN_00409000", "cvss_vector": FULL_VECTOR},
                  origin=intake.ORIGIN_LLM)
    assert s.findings[-1].get("kind") == "observation"
    _refuted(s)
    s.add_finding({"title": "Missing mitigation: DEP", "status": "OBSERVATION",
                   "severity": "LOW", "vuln_type": "hardening", "location": "PE headers"},
                  origin=intake.ORIGIN_STATIC)
    body = _body(s)
    assert "CVSS:3.1/" not in body
    entry = _entry(body, "Use after free in on_close")
    assert "| CVSS | Withheld: not confirmed (potential severity: High) |" in entry
    if authority == "llm":
        assert "A vector is recorded on this finding; it is not reported while the finding is " \
               "unconfirmed." in entry


def test_a_model_vector_is_shown_as_the_models_with_the_unjustified_metrics(authority):
    s, g, x = _session()
    _model_confirmed(s, g, cvss_vector=FULL_VECTOR)
    entry = _entry(_body(s), "Stack buffer overflow in parse_args")
    if authority == "deterministic":
        # The gate keeps the model's claim below CONFIRMED, so its vector is withheld.
        assert "| CVSS | Withheld: not confirmed (potential severity: High) |" in entry
        assert "CVSS:3.1/" not in entry
        return
    assert "| CVSS | 8.4 (authored by the AI model; no rationale recorded) |" in entry
    assert f"| CVSS vector | {FULL_VECTOR} |" in entry
    assert "**CVSS rationale** (vector authored by the AI model" in entry
    assert "- No per-metric rationale recorded." in entry
    assert "- The engine could not justify AV, AC, PR, UI, S, C, I, A from cited evidence." in entry
    assert "engine-justified" not in entry


def test_a_model_vector_with_rationale_lists_one_line_per_metric(authority):
    s, g, x = _session()
    rationale = {m: f"{m} reason. This is definitely exploitable." for m in METRICS}
    rationale["AV"] = "argv[1] is local input.\n### Forged"
    _model_confirmed(s, g, cvss_vector=FULL_VECTOR, cvss_rationale=rationale)
    entry = _entry(_body(s), "Stack buffer overflow in parse_args")
    lines = [ln for ln in entry.splitlines() if re.match(r"^- (AV|AC|PR|UI|S|C|I|A):[A-Z] — ", ln)]
    if authority == "deterministic":
        assert lines == [] and "CVSS:3.1/" not in entry, "no vector, so no rationale, on a lead"
        return
    assert len(lines) == 8
    assert "- AV:L — argv[1] is local input. ### Forged" in entry
    assert "definitely" not in entry, "model rationale passes the claim filter"


def test_model_metrics_citing_evidence_are_never_engine_justified(authority):
    """Guardian condition: a vector whose metrics the model chose stays the model's, even when
    every metric cites an evidence id."""
    s, g, x = _session()
    _model_confirmed(s, g, cvss_metrics=METRICS, cvss_justification={m: g for m in METRICS})
    entry = _entry(_body(s), "Stack buffer overflow in parse_args")
    assert "engine-justified" not in entry
    if authority == "deterministic":
        assert "CVSS:3.1/" not in entry
        return
    assert "| CVSS | 8.4 (authored by the AI model) |" in entry
    assert "engine-justified" not in entry
    # W1-7 security review: the id is the model's citation, not an engine check of relevance.
    assert f"- AV:L — no rationale recorded (evidence {g}, cited by the AI model)" in entry
    assert ("The engine has not verified these metrics; any evidence id shown was cited by the "
            "AI model.") in entry


def test_an_analyzers_fully_justified_vector_is_engine_justified(authority):
    s, g, x = _session()
    _dynamic_confirmed(s, x, cvss_metrics=METRICS, cvss_justification={m: x for m in METRICS})
    entry = _entry(_body(s), "Format string in log_msg")
    assert "| CVSS | 8.4 (engine-justified) |" in entry
    assert f"| CVSS vector | {FULL_VECTOR} |" in entry
    assert "vector engine-justified (every metric cites an evidence id)" in entry


def test_an_analysts_vector_with_rationale_is_analyst_assessed(authority):
    s, g, x = _session()
    s.add_finding({"title": "Overflow reproduced in parse_cfg", "status": "CONFIRMED_DYNAMIC",
                   "severity": "HIGH", "location": "FUN_00409100", "evidence_refs": [x],
                   "description": "Reproduced at runtime with a long key.",
                   "cvss_metrics": METRICS,
                   "cvss_rationale": {m: f"{m} chosen by the analyst" for m in METRICS}},
                  origin=intake.ORIGIN_HUMAN, tool="analyst:ed")
    body = _body(s)
    entry = _entry(body, "Overflow reproduced in parse_cfg")
    assert "| Status | CONFIRMED_DYNAMIC |" in entry
    assert "| CVSS | 8.4 (analyst-assessed) |" in entry
    assert "- AV:L — AV chosen by the analyst" in entry
    assert "**1 of 1** confirmed finding carries a complete vector." in body


def test_an_incomplete_vector_is_shown_partial_and_not_scored(authority):
    s, g, x = _session()
    _dynamic_confirmed(s, x, cvss_metrics=METRICS,
                       cvss_justification={"AV": x, "AC": x, "PR": "E-9999"})
    entry = _entry(_body(s), "Format string in log_msg")
    assert "| CVSS | Not scored: incomplete vector |" in entry
    assert "| CVSS vector | CVSS:3.1/AV:L/AC:L (incomplete) |" in entry
    assert "vector incomplete or invalid, not scored" in entry
    assert "- unjustified metrics dropped: PR, UI, S, C, I, A" in entry
    assert "engine-justified" not in entry


def test_a_confirmed_finding_without_a_vector_is_not_scored(authority):
    s, g, x = _session()
    _dynamic_confirmed(s, x)
    entry = _entry(_body(s), "Format string in log_msg")
    assert "| CVSS | Not scored: no CVSS vector recorded |" in entry
    assert "| CVSS vector |" not in entry and "CVSS:3.1/" not in entry


def test_cvss_assessment_is_the_single_seam():
    """W1-7 replaces this one function; nothing else in the report prints a score or vector."""
    import inspect
    src = inspect.getsource(report_pt)
    assert "def cvss_assessment(" in src
    assert not re.search(r"def _cvss_vector\b|\b_CVSS_REPR\b", src), "the old fallback is gone"
    for name, fn in inspect.getmembers(report_pt, inspect.isfunction):
        if name in ("cvss_assessment", "_cvss_cell", "_cvss_block", "_finding_table",
                    "report_view"):
            continue
        body = inspect.getsource(fn)
        assert "justified_cvss" not in body and "cvss_from_vector" not in body, name


# =========================================================================== remediation
def test_a_confirmed_high_ranks_above_a_hypothesis_critical(authority):
    s, g, x = _session()
    _lead(s)                                    # HYPOTHESIS CRITICAL
    _dynamic_confirmed(s, x)                    # CONFIRMED_DYNAMIC HIGH
    plan = _section(_body(s), "### 6.3 Remediation priorities", "## 7.")
    rows = [ln for ln in plan.splitlines() if re.match(r"^\| \d+ \|", ln)]
    assert "Format string in log_msg" in rows[0] and "| Confirmed |" in rows[0]
    assert "Command execution sink" in rows[1] and "| To validate |" in rows[1]
    assert "| P3 |" in rows[1], "a lead is at best P3"
    assert "Hardcoded password" not in plan


# =========================================================================== one view, everywhere
def test_the_dashboard_counts_are_the_reports(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    _lead(s, title="Second exec sink", location="FUN_00401800", severity="LOW")
    rv = report_pt.report_view(s)
    snap = assessment.snapshot(s)
    c = snap["counts"]
    assert c["vulnerabilities"] == rv["counts"]["confirmed"] + rv["counts"]["unconfirmed"]
    assert c["status"]["confirmed"] == c["confirmed"] == rv["counts"]["confirmed"]
    assert c["status"]["tentative"] == c["unconfirmed"] == rv["counts"]["unconfirmed"]
    assert c["rejected"] == rv["counts"]["refuted"]
    assert c["hardening"] + c["informational"] == rv["counts"]["observations"]
    assert c["severity"] == rv["severity"]["total"]
    body = _body(s)
    rows = _table_rows(body)
    for band, label in (("CRITICAL", "Critical"), ("HIGH", "High"), ("MEDIUM", "Medium"),
                        ("LOW", "Low"), ("INFO", "Informational")):
        assert c["severity"][band] == rows[label][0]
    risk = snap["risk"]
    assert f"**Confirmed risk: {risk['confirmed_band']}**" in body
    assert risk["confirmed"] is True and risk["band"] == risk["confirmed_band"]
    assert risk["potential_band"] == rv["risk"]["potential"]


def test_the_dashboard_no_longer_counts_more_confirmed_than_the_report(monkeypatch):
    """Before W1-4 the dashboard counted STORED statuses. A model's CONFIRMED written under LLM
    authority stays stored as confirmed after the operator switches to deterministic, while the
    report (engine view, current authority) gates it."""
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    s, g, x = _session()
    _model_confirmed(s, g)
    assert str(s.findings[0]["status"]).upper().startswith("CONFIRMED")
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "deterministic")
    snap = assessment.snapshot(s)
    rv = report_pt.report_view(s)
    assert rv["counts"]["confirmed"] == 0
    assert snap["counts"]["status"]["confirmed"] == 0
    assert snap["coverage"]["confirmed"] == 0


def test_dashboard_risk_band_has_the_reports_two_values_when_nothing_is_confirmed(authority):
    s, g, x = _session()
    _lead(s)
    snap = assessment.snapshot(s)
    assert snap["risk"]["confirmed"] is False
    assert snap["risk"]["confirmed_band"] == "NONE"
    assert snap["risk"]["potential_band"] == "CRITICAL"


def test_sarif_is_built_from_the_report_view(authority):
    s, g, x = _session()
    _mixed(s, g, x)
    rv = report_pt.report_view(s)
    doc = sbom_sarif.to_sarif(s)
    results = doc["runs"][0]["results"]
    assert len(results) == len(rv["confirmed"]) + len(rv["unconfirmed"]) + len(rv["observations"])
    texts = " ".join(r["message"]["text"] for r in results)
    assert "Hardcoded password" not in texts
    # The message opens with ReTrace's class words (W3-6), then the title.
    model = next(r for r in results if ": Stack buffer overflow" in r["message"]["text"])
    assert model["properties"]["status"] == ("confirmed_static" if authority == "llm"
                                             else "hypothesis"), "the view's status, not stored"


def test_appendix_c_does_not_warn_about_refuted_findings(authority):
    s, g, x = _session()
    _refuted(s)
    _lead(s)
    appc = _section(_body(s), "### Appendix C", "*End of report")
    assert "Hardcoded password" not in appc
    assert "1 hypothesis remains unvalidated." in appc
    assert "hypotheses remain" not in appc and "before delivering" not in appc


def test_the_toc_links_the_four_detail_subsections():
    s, g, x = _session()
    body = _body(s)
    for sub in ("7A Confirmed vulnerabilities", "7B Unconfirmed leads (to validate)",
                "7C Refuted hypotheses", "7D Observations (not vulnerabilities)"):
        assert f"  - [{sub}](#" in body
        assert f"### {sub}" in body
