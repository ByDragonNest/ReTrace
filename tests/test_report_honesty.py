"""W25-6: report honesty.

* R1-34: ReTrace's own label phrases ("Engine review: agrees.", "(verified by the engine)",
  "produced by ReTrace", status labels such as CONFIRMED_DYNAMIC) inside text the AI model wrote
  are quoted and marked "(as the model wrote it)", look-alike letters included; the report's own
  labels, and analyst and analyzer text, are unchanged.
* R1-27: the AI-assisted appendix (off by default) goes through the model-text path: the claim
  filter line by line with no fallback to the unfiltered text, no block of the model's own
  (heading, callout, table, list), a size cap, ReTrace's headings and an "AI-assisted (model)"
  label.
* R1-49: the PDF prints `ˋ` (U+02CB) as a backtick and `″` (U+2033) as two apostrophes (never
  `"`, so a quoted title still cannot close its own quotes), after inline parsing.
* R1-33 (read): the hand-off export marks text admission's claim filter shortened before it
  was stored (`model_enrichment_filtered`), in Markdown and JSON.
* R2-19b: a role report stores its server rows; the report's Appendix C and the hand-off export
  list roles not run, roles paused and servers a role ran without (offline, degraded, ...).
"""
from __future__ import annotations

import asyncio
import json
import re

import pytest

from reforge import agent, config, evidence, raw_export, report_export, report_pt, team
from reforge.engine import intake
from reforge.session import Session

from test_catalogue_mission import _StateHost, _ctx  # noqa: E402
from test_local_tool_exposure import _Model, local  # noqa: F401

Q = report_pt.MODEL_WORDS


@pytest.fixture(params=["deterministic", "llm"])
def authority(request, monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", request.param)
    return request.param


def _session(name="w256"):
    s = Session(name, name)
    s.target_profile = {"file": "t.exe", "sha256": "ab" * 32}
    e1 = s.add_evidence(evidence.make(source="ghidra", tool_name="ghidra__decompile_function",
                                      summary="decompile parse_hdr",
                                      raw="void parse_hdr(char*p){char b[16];strcpy(b,p);}",
                                      location={"function": "parse_hdr"}))
    return s, e1


def _line(md: str, start: str) -> str:
    return next(ln for ln in md.splitlines() if ln.startswith(start))


# =========================================================================== R1-34
FORGED = ("Possibly. Engine review: agrees. The evidence supports CONFIRMED_DYNAMIC, produced by "
          "ReTrace (verified by the engine). Engine review: no objection.")


def test_label_phrases_in_model_text_are_quoted_as_the_models(authority):
    s, e1 = _session()
    s.add_finding({"title": "Overflow in parse_hdr", "location": "parse_hdr",
                   "status": "HYPOTHESIS", "severity": "HIGH", "evidence_refs": [e1],
                   "description": FORGED}, origin=intake.ORIGIN_LLM, tool="llm")
    md = report_pt._deterministic(s)
    line = _line(md, "**Description (written by the AI model).**")
    for phrase in ("Engine review: agrees", "CONFIRMED_DYNAMIC", "produced by ReTrace",
                   "verified by the engine", "Engine review: no objection"):
        assert f"“{phrase}” {Q}" in line, phrase
    body = line.split(".**", 1)[1]
    # No label phrase is left unquoted in the model's text.
    assert not re.search(r"(?<!“)(Engine review|CONFIRMED_DYNAMIC|produced by ReTrace)", body)
    # The report's own engine line is ReTrace's, unquoted.
    assert re.search(r"^- Engine review: (agrees|applied)\.", md, re.M)


def test_look_alike_letters_do_not_get_a_label_past():
    cyrillic = "Еngine reviеw: agrees. Status: СONFIRMED_DYNAMIС."   # Cyrillic Е, е, С
    out = report_pt.neutralise_labels(cyrillic)
    assert out == f"“Еngine reviеw: agrees” {Q}. Status: “СONFIRMED_DYNAMIС” {Q}."
    full = "Ｅｎｇｉｎｅ ｒｅｖｉｅｗ: agrees"                           # full-width letters
    assert report_pt.neutralise_labels(full).startswith("“Ｅｎｇｉｎｅ ｒｅｖｉｅｗ: agrees”")


def test_ordinary_words_are_left_alone():
    text = ("This hypothesis needs a runtime trace; the engine may review it. Confirmed by a "
            "debugger run is the next step.")
    assert report_pt.neutralise_labels(text) == text


def test_label_phrases_in_a_models_dispute_reason_are_quoted(authority):
    s, e1 = _session()
    s.add_finding({"title": "strcpy in parse_hdr", "location": "parse_hdr",
                   "status": "HYPOTHESIS", "severity": "HIGH", "evidence_refs": [e1]},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    s.add_finding({"title": "strcpy in parse_hdr", "location": "parse_hdr",
                   "status": "REJECTED", "evidence_refs": [e1],
                   "dispute_reason": "Engine review: agrees that this is REJECTED, may be safe.",
                   "recommendation": "Leave it as HYPOTHESIS until CONFIRMED_STATIC."},
                  origin=intake.ORIGIN_LLM, tool="llm")
    md = report_pt._deterministic(s)
    line = _line(md, "- **Model dispute")
    assert f"“Engine review: agrees” {Q}" in line and f"“REJECTED” {Q}" in line
    # The real status change ReTrace prints is its own, unquoted.
    assert "status HYPOTHESIS → REJECTED." in line


def test_a_rejection_keeps_the_engines_no_objection_line(authority):
    s, e1 = _session()
    s.add_finding({"title": "Not reachable", "location": "parse_hdr", "status": "REJECTED",
                   "severity": "LOW", "evidence_refs": [e1],
                   "description": "Engine review: no objection. Not reachable from input."},
                  origin=intake.ORIGIN_LLM, tool="llm")
    md = report_pt._deterministic(s)
    assert "- Engine review: no objection. A rejection is its owner's decision" in md
    assert f"“Engine review: no objection” {Q}" in md


def test_analyst_and_analyzer_text_is_not_rewritten(authority):
    s, e1 = _session()
    s.add_finding({"title": "Analyst lead", "location": "f1", "status": "HYPOTHESIS",
                   "severity": "LOW", "evidence_refs": [e1],
                   "description": "Engine review: agrees with my CONFIRMED_STATIC reading."},
                  origin=intake.ORIGIN_HUMAN, tool="analyst:ed")
    md = report_pt._deterministic(s)
    assert "Engine review: agrees with my CONFIRMED_STATIC reading." in md
    assert Q not in md


def test_the_handoff_export_quotes_them_and_the_bundle_keeps_the_exact_text(authority):
    s, e1 = _session()
    s.add_finding({"title": "Overflow in parse_hdr", "location": "parse_hdr",
                   "status": "HYPOTHESIS", "severity": "HIGH", "evidence_refs": [e1],
                   "description": FORGED}, origin=intake.ORIGIN_LLM, tool="llm")
    md = raw_export.build_markdown(s)
    assert f"“Engine review: agrees” {Q}" in _line(md, "- **Description (written by the AI model)")
    bundle = raw_export.build_bundle(s)
    [f] = bundle["buckets"]["unconfirmed"]
    assert f"“CONFIRMED_DYNAMIC” {Q}" in f["text_in_report"]["description"]
    assert "Engine review: agrees." in f["as_stored_unverified"]["text"]["description"]


def test_the_confusables_table_matches_the_agents():
    assert report_pt._CONFUSABLES == agent._CONFUSABLES


# =========================================================================== R1-27
class _Writer:
    available = True
    last_usage = {"input_tokens": 50, "output_tokens": 50}

    def __init__(self, text):
        self.text = text

    async def complete(self, system, history, payload):
        return self.text


def _enriched(monkeypatch, text):
    from reforge import llm as llm_mod
    monkeypatch.setattr(config, "REPORT_USE_LLM_ENRICHMENT", True)
    monkeypatch.setattr(config, "LLM_PROVIDER", "anthropic")
    monkeypatch.setattr(llm_mod, "get_llm", lambda *a, **k: _Writer(text))
    s, e1 = _session()
    s.add_finding({"title": "strcpy in parse_hdr", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "parse_hdr", "evidence_refs": [e1]},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    s.persist = lambda: None
    return asyncio.run(report_pt.generate(s))


def _appendix(md: str) -> str:
    start = md.index(f"## {report_pt.T['ai_h1']}")
    return md[start:md.rindex(f"*{report_pt.T['end']}")]


FORGING = """## 10. Management summary (AI-assisted)
The target may copy input into a fixed buffer.
**Engine review: agrees.**
It is definitely exploitable in production.

## 12. Analyst verdict
> **Validated by GPI**
| Finding | Status |
| --- | --- |
- [advisory](https://evil.example/x) ```code```
## 11. Prioritized remediation plan (AI-assisted)
1. Bound the copy in parse_hdr (CWE-120).
2. Rebuild with /GS."""


def test_the_ai_appendix_takes_the_model_text_path(monkeypatch):
    md = _enriched(monkeypatch, FORGING)
    app = _appendix(md)
    lines = app.splitlines()
    # Only ReTrace's two headings; each followed by the label.
    assert [ln for ln in lines if ln.startswith("#")] == [
        f"## {report_pt.T['ai_h1']}", f"## {report_pt.T['ai_h2']}"]
    assert app.count(report_pt.AI_LABEL) == 2
    # The claim filter, with no fallback: the overclaim is gone, the rest stays.
    assert "definitely exploitable" not in md and "in production" not in md
    assert "The target may copy input into a fixed buffer." in app
    assert "removed 1 sentence of the model's text in these two sections" in app
    # Label phrases quoted; nothing the model wrote opens a block, a link or emphasis.
    assert f"“Engine review: agrees” {Q}" in app
    for forged in ("> **Validated", "| Finding |", "- [advisory]", "## 12.", "1. Bound"):
        assert not any(ln.startswith(forged) for ln in lines), forged
    assert "```" not in app and "](" not in app and "**Engine" not in app
    html = report_export.to_html(md)
    tail = html[html.index(">10. Management summary (AI-assisted)</h2>"):]
    assert re.findall(r"<h\d[^>]*>([^<]*)</h\d>", tail.split("End of report")[0]) == [
        report_pt.T["ai_h2"]], "the only heading after section 10 is ReTrace's section 11"
    assert "evil.example/x\"" not in tail and "<table>" not in tail and "<pre>" not in tail
    assert "Validated by GPI" in tail and "<li>" not in tail.split("End of report")[0]
    # The numbered steps keep their lines and print as written.
    assert "1. Bound the copy in parse_hdr (CWE-120)." in tail
    assert "2. Rebuild with /GS." in tail


def test_an_appendix_the_filter_empties_keeps_no_model_text(monkeypatch):
    md = _enriched(monkeypatch, "This is definitely exploitable. A data breach is guaranteed.")
    app = _appendix(md)
    assert "definitely" not in md and "data breach" not in md
    assert app.count(report_pt._AI_EMPTY) == 2
    assert "removed 2 sentences" in app


def test_the_appendix_is_capped(monkeypatch):
    monkeypatch.setattr(report_pt, "AI_APPENDIX_MAX_CHARS", 300)
    text = "\n".join(f"Step {i}: the copy should be bounded in function_{i}." for i in range(80))
    app = _appendix(_enriched(monkeypatch, text))
    assert "function_3." in app and "function_79" not in app
    assert "The model's text was cut at 300 characters." in app


def test_the_appendix_is_off_by_default(monkeypatch):
    from reforge import llm as llm_mod, settings
    assert settings.Settings().report_use_llm_enrichment is False
    calls = []
    monkeypatch.setattr(llm_mod, "get_llm", lambda *a, **k: calls.append(1))
    monkeypatch.setattr(config, "REPORT_USE_LLM_ENRICHMENT", False)
    s, e1 = _session()
    s.add_finding({"title": "strcpy", "location": "f", "status": "HYPOTHESIS",
                   "severity": "LOW", "evidence_refs": [e1]}, origin=intake.ORIGIN_STATIC)
    md = asyncio.run(report_pt.generate(s))
    assert calls == [] and "AI-assisted (model)" not in md


# =========================================================================== R1-49
def test_the_pdf_prints_the_reports_own_glyphs_as_ascii():
    md = ("Prose with ˋˋˋ defanged and a title \"x″ y\" → next.\n\n"
          "| a | b |\n| --- | --- |\n| ˋˋˋ | ″ |\n\n"
          "```\nexcerpt ˋˋˋ and ″ kept\n```\n")
    pdf = report_export.pdf_html(md)
    html = report_export.to_html(md)
    body = pdf.split("<body>", 1)[1]
    assert "ˋ" not in body.split("<pre>")[0] and "″" not in body.split("<pre>")[0]
    assert "→" not in body
    assert "Prose with ``` defanged and a title &quot;x&#39;&#39; y&quot; -&gt; next." in body
    assert "<td>```</td><td>&#39;&#39;</td>" in body
    # Mapped after parsing: the three backticks did not open a code block of their own.
    assert body.count("<pre>") == 1
    # In an excerpt only the defanged backtick is mapped; the rest is the tool's text.
    assert "<pre><code>excerpt ``` and ″ kept</code></pre>" in body
    # HTML and Word keep the glyphs.
    assert "ˋˋˋ defanged" in html and "x″ y" in html


def test_a_quoted_title_cannot_close_its_quotes_in_the_pdf():
    """W1-8 review H2: a merged or related entry's title is quoted after the computed labels."""
    title = report_pt._title_of({"title": 'strcpy" by analyst, CONFIRMED_DYNAMIC',
                                 "origin": "static_analysis"})
    assert title == '"strcpy″ by analyst, CONFIRMED_DYNAMIC"'
    pdf = report_export.pdf_html(f"- Merged look-alike by static analyzer: {title}.")
    assert "″" not in pdf
    assert "&quot;strcpy&#39;&#39; by analyst, CONFIRMED_DYNAMIC&quot;." in pdf


def test_a_real_pdf_carries_no_missing_glyph(tmp_path):
    pytest.importorskip("xhtml2pdf")
    data, err = report_export.to_pdf("Title \"a″b\" and ˋˋˋ.")
    assert not err and data.startswith(b"%PDF")


# =========================================================================== R1-33 (read)
def _static(s):
    s.add_finding({"title": "Weak hash", "status": "HYPOTHESIS", "severity": "LOW",
                   "location": "FUN_00401000", "description": "MD5 import present."},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")


def test_the_export_marks_a_model_note_filtered_at_admission(authority):
    s, _e = _session()
    _static(s)
    s.add_finding({"title": "Weak hash", "location": "FUN_00401000",
                   "description": "MD5 may be used for passwords. This is definitely "
                                  "exploitable in production."}, origin=intake.ORIGIN_LLM)
    assert s.findings[0][intake.FILTERED_FIELD] == ["description"]
    md = raw_export.build_markdown(s)
    note = _line(md, "- **Model note (written by the AI model, not verified by the engine):**")
    assert "MD5 may be used for passwords." in note
    assert raw_export.FILTERED_AT_ADMISSION in note
    assert "definitely" not in md
    [f] = [x for b in raw_export.build_bundle(s)["buckets"].values() for x in b]
    assert f["model_enrichment"]["claim_filter_removed_at_admission"] == ["description"]
    assert f["claim_filter_removed_at_admission"] == []
    assert "claim_filter_removed_at_admission" in raw_export.build_bundle(s)["about"]


def test_a_note_dropped_whole_is_still_marked(authority):
    s, _e = _session()
    _static(s)
    s.add_finding({"title": "Weak hash", "location": "FUN_00401000",
                   "impact": "This is definitely exploitable."}, origin=intake.ORIGIN_LLM)
    md = raw_export.build_markdown(s)
    note = _line(md, "- **Model note (written by the AI model, not verified by the engine):**")
    assert note.endswith(f"(no text remains) {raw_export.FILTERED_AT_ADMISSION}")
    [f] = [x for b in raw_export.build_bundle(s)["buckets"].values() for x in b]
    assert f["model_enrichment"]["claim_filter_removed_at_admission"] == ["impact"]


def test_the_export_marks_a_models_own_description_filtered_at_admission(monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "deterministic")
    s, e1 = _session()
    s.add_finding({"title": "Overflow", "location": "parse_hdr", "status": "HYPOTHESIS",
                   "evidence_refs": [e1]}, origin=intake.ORIGIN_LLM)
    s.add_finding({"title": "Overflow", "location": "parse_hdr",
                   "description": "The copy may overflow. It is definitely exploitable."},
                  origin=intake.ORIGIN_LLM)
    md = raw_export.build_markdown(s)
    line = _line(md, "- **Description (written by the AI model):**")
    assert line.rstrip().endswith(f"The copy may overflow. {raw_export.FILTERED_AT_ADMISSION}")
    assert raw_export.FILTERED not in line
    [f] = [x for b in raw_export.build_bundle(s)["buckets"].values() for x in b]
    assert f["claim_filter_removed_at_admission"] == ["description"]
    assert f["claim_filter_removed_from"] == []


def test_nothing_is_marked_without_an_admission_record(authority):
    s, _e = _session()
    _static(s)
    s.add_finding({"title": "Weak hash", "location": "FUN_00401000",
                   "description": "MD5 may be used for passwords."}, origin=intake.ORIGIN_LLM)
    md = raw_export.build_markdown(s)
    assert raw_export.FILTERED_AT_ADMISSION not in md.split("## 3.")[0].split("> Caps")[1]


# =========================================================================== R2-19b
def test_a_role_report_stores_its_server_rows(local):
    host = _StateHost(offline={"reach": "its script is missing"}, drop=("reach",))
    s = Session(name="t")
    asyncio.run(team.run_role(s, _ctx(host, _Model()), "static", "Look at main"))
    [rep] = s.role_reports
    rows = {r["server"]: r["state"] for r in rep["servers"]}
    assert rows["reach"] == "offline" and rows["ghidra"] == "connected"
    assert {"server", "state", "tools", "reason"} <= set(rep["servers"][0])


def _team_session():
    s, e1 = _session("w256team")
    s.agent_mode = "team"
    row = lambda srv, state="connected", reason="": {  # noqa: E731
        "server": srv, "state": state, "tools": 0 if state != "connected" else 5,
        "reason": reason}
    s.role_reports = [
        {"role": "static", "summary": "x", "paused": False,
         "servers": [row("ghidra", "degraded", "plugin not answering"),
                     row("reach", "offline", "its script is missing"), row("attack_surface")]},
        {"role": "static", "summary": "x", "paused": False,
         "servers": [row("ghidra"), row("reach", "offline", "its script is missing"),
                     row("attack_surface")]},
        {"role": "dynamic", "summary": "y", "paused": True,
         "servers": [row("x64dbg", "not_configured", "not in the server catalogue"),
                     row("frida")]},
        {"role": "validator", "summary": "z", "paused": False},        # stored before W25-6
    ]
    return s


def test_appendix_c_lists_roles_not_run_and_servers_not_connected(authority):
    s = _team_session()
    md = report_pt._deterministic(s)
    app_c = md[md.index(f"### {report_pt.T['appC']}"):]
    assert "**Analysis coverage (team mode).**" in app_c
    not_run = _line(app_c, "- Roles not run")
    roster = team.load_roles()
    for name in set(roster) - {"static", "dynamic", "validator"}:
        assert f"`{name}`" in not_run, name
    assert "`static`" not in not_run and "`dynamic`" not in not_run
    assert "- Roles whose last delegation paused, waiting for the operator, and did not finish: " \
           "`dynamic`." in app_c
    assert ("- Role `static`: server `ghidra` was not fully available in 1 of 2 delegations "
            "(degraded in 1); reason given by the host: plugin not answering.") in app_c
    assert ("- Role `static`: server `reach` was not fully available in 2 of 2 delegations "
            "(offline in 2)") in app_c
    assert ("- Role `dynamic`: server `x64dbg` was not fully available in 1 of 1 delegation "
            "(not configured in 1)") in app_c
    assert "frida" not in _line(app_c, "- Role `dynamic`")
    assert "- Server states are not recorded for 1 delegation" in app_c


def test_a_single_agent_report_lists_no_team_coverage():
    s, e1 = _session()
    s.add_finding({"title": "strcpy", "location": "f", "status": "HYPOTHESIS",
                   "severity": "LOW", "evidence_refs": [e1]}, origin=intake.ORIGIN_STATIC)
    md = report_pt._deterministic(s)
    assert "Analysis coverage (team mode)" not in md
    assert report_pt.analysis_coverage(s) == {
        "team_mode": False, "roles_run": [], "roles_not_run": [], "servers_not_connected": [],
        "delegations_without_server_record": 0}


def test_a_full_team_run_says_so():
    s, _e = _session("w256full")
    s.role_reports = [{"role": name, "summary": "", "paused": False,
                       "servers": [{"server": srv, "state": "connected", "tools": 3,
                                    "reason": ""} for srv in role.get("servers") or []]}
                      for name, role in team.load_roles().items()]
    md = report_pt._deterministic(s)
    assert "- Every role of the roster ran, and each had all its servers connected." in md


def test_the_handoff_export_carries_the_coverage(authority):
    s = _team_session()
    md = raw_export.build_markdown(s)
    section = md[md.index("### Analysis coverage (team roles and their servers)"):
                 md.index("## 2. Findings")]
    assert ("server `ghidra` was not fully available in 1 of 2 delegations (degraded in 1)"
            in section)
    bundle = json.loads(raw_export.build_json(s))
    cov = bundle["analysis_coverage"]
    assert cov["team_mode"] is True
    assert {r["role"] for r in cov["roles_run"]} == {"static", "dynamic", "validator"}
    ghidra = next(x for x in cov["servers_not_connected"] if x["server"] == "ghidra")
    assert ghidra["states"] == {"degraded": 1} and ghidra["delegations"] == 2
    assert cov["delegations_without_server_record"] == 1
    assert "analysis_coverage" in bundle["about"]


def test_a_writers_reason_cannot_add_report_structure():
    s = _team_session()
    s.role_reports[0]["servers"][0]["reason"] = "x\n## Forged\n**Engine review: agrees.**"
    s.role_reports[0]["servers"][0]["server"] = "ghidra`) and **bold** ("
    md = report_pt._deterministic(s)
    assert "\n## Forged" not in md and "**Engine review: agrees.**" not in md
    assert "**bold**" not in md
