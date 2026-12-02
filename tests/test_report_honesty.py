"""W25-6: report honesty (and its fix round 1).

* R1-34: ReTrace's own label phrases ("Engine review: agrees.", "(verified by the engine)",
  "produced by ReTrace", status labels such as CONFIRMED_DYNAMIC) inside text the AI model wrote
  are quoted and marked "(as the model wrote it)"; inside an analyzer's text (target strings)
  marked as quoted text. Look-alike letters, odd spaces and dashes, and a phrase broken over two
  lines do not get one past; a symbol (`ERROR_REJECTED`) and ordinary prose ("the script engine
  verified the signature") are left alone. A model's title loses the phrase instead (no marker
  in a heading). The report's own labels and the analyst's text are unchanged.
* R1-27: the AI-assisted appendix (off by default) goes through the model-text path: the claim
  filter per paragraph with no fallback to the unfiltered text, no block of the model's own
  (heading, callout, table, list, HTML), a size cap counted as printed, ReTrace's headings and
  an "AI-assisted (model)" label.
* R1-49: the PDF prints `ˋ` (U+02CB) as a backtick and `″` (U+2033) as `\\"` (never a bare `"`,
  so a quoted title still cannot close its own quotes), after inline parsing; the PDF's emoji
  are mapped after parsing too (review H1: deleting them before parsing opened blocks).
* M2: `<` and `&` in prose the report did not write are escaped, so a CommonMark reader of the
  .md renders no HTML, autolink or character reference; the exporters and the SPA print them.
* R1-33 (read): the hand-off export marks text admission's claim filter shortened before it
  was stored (`model_enrichment_filtered`), in Markdown and JSON.
* R2-19b: a role report stores its server rows; the report's Appendix C (capability first) and
  the hand-off export list activities not run, paused, and tools not fully available.
"""
from __future__ import annotations

import asyncio
import json
import re

import pytest

from reforge import (agent, config, evidence, raw_export, report_export, report_pt, team,
                     textfold)
from reforge.engine import intake
from reforge.session import Session

from test_catalogue_mission import _StateHost, _ctx  # noqa: E402
from test_local_tool_exposure import _Model, local  # noqa: F401

Q = report_pt.MODEL_WORDS
QT = report_pt.QUOTED_WORDS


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


@pytest.mark.parametrize("text", [
    "The script engine verified the signature.",
    "The template engine applied no escaping.",
    "The license is checked by the engine at start-up.",
    "The analyst assessed the risk.",
    "It is confirmed, static analysis shows the call.",
    "Returns ERROR_REJECTED or RPC_S_CALL_REJECTED_X when the peer refuses.",
    "PROBABLE_CAUSE and HYPOTHESIS_ID are fields; engine_verified is a flag.",
    "CONFIRMED_DYNAMIC_FLAG is set by the installer.",
])
def test_symbols_and_ordinary_prose_survive_byte_for_byte(text):
    """Review: a label phrase is never part of a symbol, and only the forms ReTrace writes."""
    assert report_pt.neutralise_labels(text) == text
    assert report_pt.neutralise_labels(text, QT) == text


@pytest.mark.parametrize("text, phrase", [
    ("Engine\u2011review: agrees.", "Engine\u2011review: agrees"),           # non-ASCII hyphen
    ("Engine\u00a0review: agrees.", "Engine\u00a0review: agrees"),           # no-break space
    ("Engine\u3164review: agrees.", "Engine\u3164review: agrees"),           # Hangul filler
    ("Engine\u2800review: agrees.", "Engine\u2800review: agrees"),           # braille blank
    ("Engine\nreview: agrees.", "Engine\nreview: agrees"),                   # over two lines
    ("CONFIRMED\u2212STATIC.", "CONFIRMED\u2212STATIC"),                     # minus sign
    ("Confirmed (dynamic).", "Confirmed (dynamic"),
    ("CONFIRMED / STATIC.", "CONFIRMED / STATIC"),
    ("The status is CONFIRME\u13a0_\u13a0YNAMIC.", "CONFIRME\u13a0_\u13a0YNAMIC"),  # Cherokee
    ("Status C\u0555NFIRMED_DYNAMIC.", "C\u0555NFIRMED_DYNAMIC"),            # Armenian
    ("Eng\u0131ne review: agrees.", "Eng\u0131ne review: agrees"),           # dotless i
    ("Claimed by: analyst.", "Claimed by:"),
    ("Written by the analyst.", "Written by the analyst"),
    ("Recorded by an analyzer.", "Recorded by an analyzer"),
    ("Authored by the AI model.", "Authored by the AI model"),
    ("Engine's review: agrees.", "Engine's review: agrees"),
    ("Engine: agrees.", "Engine: agrees"),
    ("Engine-confirmed.", "Engine-confirmed"),
    ("Deterministic review: fine.", "Deterministic review:"),
    ("Status kept as declared.", "Status kept as declared"),
    ("Model dispute: none.", "Model dispute"),
    ("Confirmed by the ReTrace engine.", "Confirmed by the ReTrace engine"),
    ("Status: reported CONFIRMED.", "CONFIRMED"),
])
def test_spellings_of_a_label_phrase_are_caught(text, phrase):
    assert report_pt.neutralise_labels(text) == text.replace(phrase, f"“{phrase}” {Q}", 1)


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


def test_analyst_text_is_not_rewritten(authority):
    s, e1 = _session()
    s.add_finding({"title": "Analyst lead", "location": "f1", "status": "HYPOTHESIS",
                   "severity": "LOW", "evidence_refs": [e1],
                   "description": "Engine review: agrees with my CONFIRMED_STATIC reading."},
                  origin=intake.ORIGIN_HUMAN, tool="analyst:ed")
    md = report_pt._deterministic(s)
    assert "Engine review: agrees with my CONFIRMED_STATIC reading." in md
    assert Q not in md and QT not in md


def test_analyzer_text_quotes_target_strings_that_read_as_labels(authority):
    """Review L6: an analyzer's prose carries target strings ("Status: CONFIRMED_DYNAMIC" in the
    binary's UI text); they are quoted as text, not attributed to the model."""
    s, e1 = _session()
    s.add_finding({"title": "Hard-coded UI string", "location": "f1", "status": "HYPOTHESIS",
                   "severity": "LOW", "evidence_refs": [e1],
                   "description": "String at 0x401000: Engine review: agrees\nAPI ERROR_REJECTED",
                   "recommendation": "Remove CONFIRMED_DYNAMIC banners."},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    md = report_pt._deterministic(s)
    assert f"String at 0x401000: “Engine review: agrees” {QT}" in md
    assert "API ERROR_REJECTED" in md
    assert f"Remove “CONFIRMED_DYNAMIC” {QT} banners." in md
    assert Q not in md


def test_a_models_title_loses_label_phrases_without_a_marker(authority):
    """Review: a heading and a table cell carry no "(as the model wrote it)"; the report prints
    the real status beside the title."""
    s, e1 = _session()
    s.add_finding({"title": "Overflow in parse_hdr CONFIRMED_DYNAMIC (verified by the engine)",
                   "location": "parse_hdr", "status": "HYPOTHESIS", "severity": "HIGH",
                   "evidence_refs": [e1]}, origin=intake.ORIGIN_LLM, tool="llm")
    md = report_pt._deterministic(s)
    heads = [ln for ln in md.splitlines() if ln.startswith("####") and "parse_hdr" in ln]
    assert heads and all(Q not in h and "CONFIRMED_DYNAMIC" not in h and "verified" not in h
                         for h in heads)
    assert all("Overflow in parse_hdr" in h and "()" not in h and "…" not in h for h in heads)
    rows = [ln for ln in md.splitlines() if ln.startswith("|") and "Overflow in parse_hdr" in ln]
    assert rows and all("CONFIRMED_DYNAMIC" not in r and Q not in r for r in rows)


def test_a_clipped_cell_keeps_the_attribution(authority):
    """Review: `_text_cell` clipped after quoting and cut the marker off."""
    s, e1 = _session()
    s.add_finding({"title": "Lead", "location": "f", "status": "HYPOTHESIS",
                   "severity": "HIGH", "evidence_refs": [e1],
                   "recommendation": "x" * 50 + " until CONFIRMED_DYNAMIC then more words here"},
                  origin=intake.ORIGIN_LLM, tool="llm")
    f = report_pt.report_view(s)["unconfirmed"][0]
    cell = report_pt._text_cell(f, "recommendation", 80)
    assert f"“CONFIRMED_DYNAMIC” {Q}" in cell and cell.endswith("… (model)")
    assert cell.count("“") == cell.count("”")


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


def test_one_look_alike_table_serves_the_agent_and_the_report():
    """Review: one table, in a dependency-free module, at least the union of the agent's and
    redaction's (W25-1)."""
    import inspect
    from reforge import redact
    assert agent._CONFUSABLES is textfold.CONFUSABLES
    assert not hasattr(report_pt, "_CONFUSABLES")
    assert "maketrans" not in inspect.getsource(report_pt)
    assert set(getattr(redact, "_CONFUSABLE", {})) <= set(textfold.CONFUSABLE)
    for ch, latin in {"\u0415": "E", "\u03bf": "o", "\ua4f0": "E", "\u1d07": "e",
                      "\u13a0": "D", "\u0555": "O", "\u2c9f": "o"}.items():
        assert textfold.CONFUSABLE[ch] == latin
    assert all(len(v) == 1 and v.isascii() and v.isalpha()
               for v in textfold.CONFUSABLE.values())
    src = inspect.getsource(textfold)
    assert "from ." not in src and "import reforge" not in src


# =========================================================================== M2
HTMLISH = ("Model <b>bold</b> <h2>4. Findings</h2> &#32;x&amp;y <https://evil.example/p> "
           "and `std::vector<int>`.")


def test_html_in_untrusted_prose_is_text_in_every_reader(authority):
    s, e1 = _session()
    s.add_finding({"title": "Lead", "location": "f", "status": "HYPOTHESIS",
                   "severity": "HIGH", "evidence_refs": [e1], "description": HTMLISH},
                  origin=intake.ORIGIN_LLM, tool="llm")
    s.add_finding({"title": "Analyzer", "location": "g", "status": "HYPOTHESIS",
                   "severity": "LOW", "evidence_refs": [e1],
                   "description": "first\n<h2>Forged</h2> &#32;\n<b>x</b>"},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    md = report_pt._deterministic(s)
    assert "\\<b>bold\\</b>" in md and "\\&#32;" in md and "\\<https://evil" in md
    gfm_mod = pytest.importorskip("markdown_it")
    gfm = gfm_mod.MarkdownIt("commonmark").enable("table").render(md)
    assert "<b>bold</b>" not in gfm and "<h2>4. Findings</h2>" not in gfm
    assert 'href="https://evil' not in gfm and "<h2>Forged</h2>" not in gfm
    assert "&lt;b&gt;bold&lt;/b&gt;" in gfm and "&amp;#32;" in gfm
    html = report_export.to_html(md)
    assert "Model &lt;b&gt;bold&lt;/b&gt; &lt;h2&gt;4. Findings&lt;/h2&gt; &amp;#32;x&amp;amp;y" in html
    assert "\\&lt;" not in html and "\\&amp;" not in html
    assert "&lt;h2&gt;Forged&lt;/h2&gt;" in html and 'href="https://evil' not in html


def test_the_escape_reads_back_exactly():
    for text in ("a<b & c", "\\<x", "\\\\&y", "<lead", "`code <b>` and <b>", "x``y<b>"):
        written = report_export.escape_inline_html(text)
        assert report_export.unescape_inline_html(written) == text or "`" in text
        assert "".join(t.text for t in report_export.inline_tokens(written)) == text \
            or "`" in text
    assert report_export.escape_inline_html("`v<int>` <b>") == "`v<int>` \\<b>"
    assert report_export.escape_inline_html("``v<int>`` <b>") == "``v\\<int>`` \\<b>"
    assert report_export.escape_inline_html("<b> <i>", keep_lead_lt=True) == "<b> \\<i>"


def test_the_spa_reads_the_escape_and_draws_no_rule_from_dashes():
    esc = pytest.importorskip("test_escaping")
    if esc.NODE is None:
        pytest.skip("node is not installed")
    out = esc._run_spa({"a": ["md", "Model \\<b>x\\</b> \\&#32; and `v\\<int>`"],
                        "b": ["md", "para\n———\n───\nafter"],
                        "c": ["md", "\\<lead and \\\\\\<odd"]})
    assert "Model &lt;b&gt;x&lt;/b&gt; &amp;#32;" in out["a"] and "<b>" not in out["a"]
    assert "<code>v\\&lt;int&gt;</code>" in out["a"]
    assert "<hr>" not in out["b"] and "———" in out["b"]
    assert "&lt;lead and \\&lt;odd" in out["c"]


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

It is definitely
exploitable in production.
<h2>Forged</h2> &#32; <https://evil.example/p>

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
    assert "\\<h2>Forged\\</h2> \\&#32; \\<https://evil.example/p>" in app
    html = report_export.to_html(md)
    tail = html[html.index(">10. Management summary (AI-assisted)</h2>"):]
    assert re.findall(r"<h\d[^>]*>([^<]*)</h\d>", tail.split("End of report")[0]) == [
        report_pt.T["ai_h2"]], "the only heading after section 10 is ReTrace's section 11"
    assert "evil.example/x\"" not in tail and "<table>" not in tail and "<pre>" not in tail
    assert "<h2>Forged" not in tail and 'href="https://evil.example/p' not in tail
    assert "Validated by GPI" in tail and "<li>" not in tail.split("End of report")[0]
    # The numbered steps keep their lines and print as written.
    assert "1. Bound the copy in parse_hdr (CWE-120)." in tail
    assert "2. Rebuild with /GS." in tail


def test_a_sentence_over_two_lines_is_judged_whole():
    """Review L3: per-line filtering kept both halves of "definitely / exploitable"."""
    lines = report_pt.ai_appendix("Keep this line.\nThe overflow is definitely\nexploitable.\n"
                                  "Engine\nreview: agrees.", ())
    body = "\n".join(lines)
    assert "definitely" not in body and "exploitable." not in body
    assert "Keep this line." in body and f"review: agrees” {Q}" in body
    assert "removed 1 sentence " in body


def test_html_in_the_appendix_is_text():
    lines = report_pt.ai_appendix("A <b>bold</b> &#32; note.\n<h2>x</h2>", ())
    body = "\n".join(lines)
    assert "A \\<b>bold\\</b> \\&#32; note." in body and "\n\\<h2>x\\</h2>" in body


def test_an_appendix_the_filter_empties_keeps_no_model_text(monkeypatch):
    md = _enriched(monkeypatch, "This is definitely exploitable. A data breach is guaranteed.")
    app = _appendix(md)
    assert "definitely" not in md and "data breach" not in md
    assert app.count(report_pt._AI_EMPTY) == 2
    assert "removed 2 sentences" in app


def test_the_appendix_is_capped_as_printed(monkeypatch):
    monkeypatch.setattr(report_pt, "AI_APPENDIX_MAX_CHARS", 300)
    text = "\n".join(f"Step {i}: CONFIRMED_STATIC copy bounded in function_{i}."
                     for i in range(80))
    text += "\n## 11. Prioritized remediation plan\nBound it."
    app = _appendix(_enriched(monkeypatch, text))
    shown = app.split(report_pt.AI_LABEL)[1].split("##")[0]
    assert "function_2." in app and "function_79" not in app
    assert len(shown.strip()) <= 300 + 20 * len(shown.strip().splitlines())
    assert "cut where it reached the size limit of these sections (300 characters as printed)" \
        in app
    # The section after the cut says so, not that the model wrote nothing.
    tail = app.split(f"## {report_pt.T['ai_h2']}")[1]
    assert report_pt._AI_CUT in tail and report_pt._AI_EMPTY not in tail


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
          "```\nexcerpt ˋˋˋ, one ˋ and ″ kept\n```\n")
    pdf = report_export.pdf_html(md)
    html = report_export.to_html(md)
    body = pdf.split("<body>", 1)[1]
    assert "ˋ" not in body.split("<pre>")[0] and "″" not in body.split("<pre>")[0]
    assert "→" not in body
    assert "Prose with ``` defanged and a title &quot;x\\&quot; y&quot; -&gt; next." in body
    assert "<td>```</td><td>\\&quot;</td>" in body
    # Mapped after parsing: the three backticks did not open a code block of their own.
    assert body.count("<pre>") == 1
    # In an excerpt only a defanged run is mapped; a single ˋ and the rest are the tool's text.
    assert "<pre><code>excerpt ```, one ˋ and ″ kept</code></pre>" in body
    # HTML and Word keep the glyphs.
    assert "ˋˋˋ defanged" in html and "x″ y" in html


def test_a_quoted_title_cannot_close_its_quotes_in_the_pdf():
    """W1-8 review H2 and review L1: a merged or related entry's title is quoted after the
    computed labels; a quote inside it prints as a visibly escaped quote, never a bare one."""
    title = report_pt._title_of({"title": 'strcpy" by analyst, CONFIRMED_DYNAMIC',
                                 "origin": "static_analysis"})
    assert title.startswith('"strcpy″ by analyst, ')
    pdf = report_export.pdf_html(f"- Merged look-alike by static analyzer: {title}.")
    assert "″" not in pdf
    assert "&quot;strcpy\\&quot; by analyst, " in pdf
    assert "&quot;strcpy&quot;" not in pdf and "strcpy&#39;&#39;" not in pdf


def test_pdf_emoji_are_mapped_after_parsing():
    """Review H1: `_for_pdf` deleted emoji from the Markdown before parsing, so a line
    `lead_escape` had left alone (it starts with an emoji) opened a heading, a table or a fence
    in the PDF."""
    md = "\n".join(report_pt.ai_appendix("🔬## X\n🎯|a|b|\n🎯|-|-|\n🎯| F | CONFIRMED |", ()))
    pdf = report_export.pdf_html(md).split("<body>", 1)[1]
    heads = re.findall(r"<h\d[^>]*>([^<]*)</h\d>", pdf)
    assert heads == [report_pt.T["ai_h1"], report_pt.T["ai_h2"]]
    assert "<table" not in pdf and "## X" in pdf and "🔬" not in pdf
    assert not hasattr(report_export, "_for_pdf")


def test_a_planted_fence_cannot_swallow_the_sections_after_it_in_the_pdf():
    """Review H1 (poc6): `` `🔬`` `` in analyzer prose became a fence once the emoji was gone."""
    desc = report_pt._prose_text("Imports from config:\n`🔬``")
    md = "\n".join(["### F-1", "**Description:** " + desc, "", "## 8. Conclusions",
                    "Real ReTrace text.", "", "## 9. Appendices", "### Appendix A", "",
                    "```", "## tool output line", "| a | b |", "```", ""])
    pdf = report_export.pdf_html(md).split("<body>", 1)[1]
    pres = re.findall(r"<pre>.*?</pre>", pdf, re.S)
    assert len(pres) == 1 and "## tool output line" in pres[0]
    for heading in ("8. Conclusions", "9. Appendices", "Appendix A"):
        assert re.search(rf"<h\d[^>]*>{heading}</h\d>", pdf), heading
        assert all(heading not in p for p in pres)


def test_a_real_pdf_is_produced(tmp_path):
    """Only checks that xhtml2pdf produces a PDF from the mapped HTML (`%PDF` header); the
    glyph mapping itself is checked on `pdf_html` above. Skipped without xhtml2pdf."""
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


def test_appendix_c_states_limits_capability_first(authority):
    s = _team_session()
    md = report_pt._deterministic(s)
    app_c = md[md.index(f"### {report_pt.T['appC']}"):]
    assert "**Analysis coverage.**" in app_c
    for name in set(team.load_roles()) - {"static", "dynamic", "validator"}:
        label = report_pt.ROLE_CAPABILITY[name][0]
        assert f"- {label} was not performed in this assessment (it uses: " in app_c, name
    recon = _line(app_c, "- Reconnaissance of the binary")
    assert "decompilation (ghidra)" in recon and recon.endswith(
        "The attack-surface map and the inventory of embedded components may be incomplete.")
    assert ("- Runtime (dynamic) validation was started but did not finish: it was waiting for "
            "an operator action.") in app_c
    assert ("- Decompilation (ghidra) was not fully available during 1 of 2 runs of static "
            "source-to-sink analysis (degraded in 1); reported reason: plugin not answering. "
            "What it would have shown in that run is not covered.") in app_c
    assert ("- Reachability analysis (reach) was not fully available during 2 of 2 runs of "
            "static source-to-sink analysis (offline in 2); reported reason: its script is "
            "missing. What it would have shown in those runs is not covered.") in app_c
    assert ("- Debugger (x64dbg) was not fully available during 1 of 1 run of runtime "
            "(dynamic) validation (not configured in 1)") in app_c
    assert "Instrumentation (frida)" not in app_c
    assert "- Tool availability is not recorded for 1 analysis run" in app_c
    # Client-facing: no role ids, no refusal mechanics, no host jargon.
    assert "Role `" not in app_c and "refused" not in app_c and "reason given by the host" \
        not in app_c


def test_dynamic_not_run_says_what_it_means():
    s = _team_session()
    s.role_reports = [r for r in s.role_reports if r["role"] != "dynamic"]
    md = report_pt._deterministic(s)
    line = _line(md, "- Runtime (dynamic) validation was not performed in this assessment")
    assert "debugger (x64dbg), instrumentation (frida), fuzzing (fuzz)" in line
    assert "Weaknesses that only runtime testing confirms may be under-represented" in line


def test_trimmed_reports_do_not_claim_not_run():
    """Review L5: only the last 200 role reports are kept."""
    s, _e = _session("w256trim")
    s.role_reports = [{"role": "static", "summary": "", "paused": False, "servers": []}
                      for _ in range(report_pt.ROLE_REPORTS_KEPT)]
    md = report_pt._deterministic(s)
    line = _line(md, "- Runtime (dynamic) validation was ")
    assert "not on record among the last 200 analysis runs (it may have run earlier)" in line
    assert "not performed" not in line


def test_a_single_agent_report_lists_no_team_coverage(monkeypatch):
    monkeypatch.setattr(config, "AGENT_MODE", "single")
    s, e1 = _session()
    s.add_finding({"title": "strcpy", "location": "f", "status": "HYPOTHESIS",
                   "severity": "LOW", "evidence_refs": [e1]}, origin=intake.ORIGIN_STATIC)
    md = report_pt._deterministic(s)
    assert "Analysis coverage" not in md
    assert report_pt.analysis_coverage(s)["team_mode"] is False


def test_the_effective_team_mode_counts(monkeypatch):
    """Review L5: a project with no stored mode runs as the settings say."""
    monkeypatch.setattr(config, "AGENT_MODE", "team")
    s, _e = _session("w256eff")
    cov = report_pt.analysis_coverage(s)
    assert cov["team_mode"] is True and cov["roles_not_run"]


def test_a_full_team_run_says_so():
    s, _e = _session("w256full")
    s.role_reports = [{"role": name, "summary": "", "paused": False,
                       "servers": [{"server": srv, "state": "connected", "tools": 3,
                                    "reason": ""} for srv in role.get("servers") or []]}
                      for name, role in team.load_roles().items()]
    md = report_pt._deterministic(s)
    assert "- All planned analysis activities ran with their tools available." in md


def test_the_handoff_export_carries_the_coverage(authority):
    s = _team_session()
    md = raw_export.build_markdown(s)
    section = md[md.index("### Analysis coverage (team roles and their servers)"):
                 md.index("## 2. Findings")]
    assert ("Decompilation (ghidra) was not fully available during 1 of 2 runs of static "
            "source-to-sink analysis (degraded in 1)") in section
    assert "Role `static`, server `ghidra`." in section
    assert "a delegation to a role is refused, and leaves no role report" in section
    bundle = json.loads(raw_export.build_json(s))
    cov = bundle["analysis_coverage"]
    assert cov["team_mode"] is True and cov["reports_trimmed"] is False
    assert {r["role"] for r in cov["roles_run"]} == {"static", "dynamic", "validator"}
    ghidra = next(x for x in cov["servers_not_connected"] if x["server"] == "ghidra")
    assert ghidra["states"] == {"degraded": 1} and ghidra["delegations"] == 2
    assert cov["delegations_without_server_record"] == 1
    assert "analysis_coverage" in bundle["about"]


def test_a_writers_state_is_an_identifier():
    """Review L4."""
    s = _team_session()
    s.role_reports[0]["servers"][1]["state"] = "weird **state** `x` [y](https://e.x)"
    cov = report_pt._deterministic(s).split("Analysis coverage")[1]
    assert "**state**" not in cov and "](" not in cov and "`x`" not in cov
    assert "weirdstatexyhttps:e.x in 1" in cov


def test_a_writers_reason_cannot_add_report_structure():
    s = _team_session()
    s.role_reports[0]["servers"][0]["reason"] = "x\n## Forged\n**Engine review: agrees.**"
    s.role_reports[0]["servers"][0]["server"] = "ghidra`) and **bold** ("
    for md in (report_pt._deterministic(s), raw_export.build_markdown(s)):
        assert "\n## Forged" not in md and "**Engine review: agrees.**" not in md
        assert "**bold**" not in md


# =========================================================================== fix round 2
@pytest.mark.parametrize("title, shown", [
    ("Heap overflow - Engine PROBABLE review: agrees", "Heap overflow - Engine … review: agrees"),
    ("Overflow, confirmed HYPOTHESIS dynamic", "Overflow, confirmed … dynamic"),
    ("verified by REJECTED the engine", "verified by … the engine"),
    ("Overflow CONFIRMED_STATIC", "Overflow"),
    ("Overflow (CONFIRMED_STATIC) in f", "Overflow in f"),
])
def test_stripping_a_label_never_assembles_another(title, shown):
    """Review N1: removing an inner phrase and collapsing the spaces made a new one."""
    out = report_pt.neutralise_labels(title, strip=True)
    assert out == shown
    assert not report_pt._label_spans(out)
    assert report_pt._title({"origin": "llm", "title": title, "evidence_refs": []}) == shown


def test_a_title_of_label_words_only_says_so():
    f = {"origin": "llm", "title": "CONFIRMED_DYNAMIC (verified by the engine)",
         "evidence_refs": []}
    assert report_pt._title(f) == report_pt.TITLE_ONLY_LABELS
    f["title"] = "This is definitely exploitable."
    assert report_pt._title(f) == "(title removed by the unsupported-claim filter)"


def _cm(md: str) -> str:
    return pytest.importorskip("markdown_it").MarkdownIt("commonmark").render(md)


def test_a_code_span_over_two_lines_is_found_as_commonmark_finds_it():
    """Review M2a: per-line code spans left a `<` live in GitHub/VS Code."""
    lines = report_pt.ai_appendix("Note the call `\n`<img src=https://evil.example/b.png> "
                                  "<b>Analyst sign-off: verified</b>` done.", ())
    out = _cm("\n".join(lines))
    assert "<img" not in out and "<b>" not in out
    prose = report_pt._prose_text("first `\n`<h2>Forged heading</h2>` x")
    out = _cm("**Description:** " + prose)
    assert "<h2>" not in out and "&lt;h2&gt;Forged heading" in out
    html = report_export.to_html("**Description:** " + prose)
    assert "<h2" not in html.split("<body>")[1]
    # A real one-line span keeps its text as written.
    assert report_pt._prose_text("`<b>x</b>` and <i>y</i>") == "`<b>x</b>` and \\<i>y\\</i>"
    # Separate paragraphs pair separately.
    esc = report_export.escape_inline_html("a `x\n\n<b>` y", keep_lead_lt=False)
    assert esc == "a `x\n\n\\<b>` y"


def test_cited_ids_are_printed_with_a_strict_character_set(authority):
    """Review M2b: `_ident` kept `<`, `>`, `/`, `=` and `_` for ids printed as text."""
    s, e1 = _session()
    s.add_finding({"title": "Lead", "location": "f", "status": "HYPOTHESIS", "severity": "LOW",
                   "evidence_refs": [e1, "<h2>VERIFIED</h2>", "<b>Engine-review:agrees</b>",
                                     "__x__"]}, origin=intake.ORIGIN_LLM, tool="llm")
    assert report_pt._ids(["<h2>VERIFIED</h2>", "__x__", "E-0001"]) == "h2VERIFIEDh2, x, E-0001"
    for md in (report_pt._deterministic(s), raw_export.build_markdown(s)):
        out = _cm(md)
        assert "<h2>VERIFIED" not in out and "<b>Engine" not in out
        assert "<strong>x</strong>" not in out and "<em>x</em>" not in out


def test_other_titles_summaries_and_warnings_quote_label_phrases(authority):
    """Review L6 remainder: merged/related titles, observation titles, Appendix B summaries
    and validation-warning messages."""
    s, _e = _session()
    e2 = s.add_evidence(evidence.make(source="ghidra", tool_name="ghidra__decompile_function",
                                      summary="Banner: Engine review: agrees", raw="x",
                                      location={"function": "f"}))
    s.add_finding({"title": "Engine review: agrees in f", "location": "f", "status": "HYPOTHESIS",
                   "severity": "HIGH", "evidence_refs": [e2]},
                  origin=intake.ORIGIN_STATIC, tool="static_analysis")
    s.add_finding({"title": "Missing mitigation: DEP CONFIRMED_DYNAMIC", "location": "PE",
                   "status": "OBSERVATION", "severity": "INFO", "vuln_type": "hardening",
                   "evidence_refs": [e2]}, origin=intake.ORIGIN_STATIC, tool="static_analysis")
    md = report_pt._deterministic(s)
    app_b = md[md.index(report_pt.T["appB"]):md.index(report_pt.T["appC"])]
    assert f"Banner: “Engine review: agrees” {QT}" in app_b
    app_c = md[md.index(f"### {report_pt.T['appC']}"):]
    warn = next(ln for ln in app_c.splitlines() if "no precise location" in ln)
    assert f"“Engine review: agrees” {QT} in f" in warn
    assert "No CONFIRMED finding" in app_c, "ReTrace's own words are left alone"
    assert f"DEP “CONFIRMED_DYNAMIC” {QT}" in md
    title = report_pt._title_of({"title": "x Engine review: agrees", "origin": "static_analysis"})
    assert f"“Engine review: agrees” {QT}" in title
    warn_model = report_pt._warning_title({"origin": "llm", "title": "f CONFIRMED_STATIC"})
    assert warn_model == "f"


def test_an_analysts_backslash_before_lt_survives():
    """Review N2: a Windows path with a backslash before `<` lost the backslash in every
    reader."""
    text = "Path C:\\Temp\\<user>\\x and a\\&b, <b>not html</b>"
    for md in (report_pt._trusted_line(text), report_pt._prose_text(text, trusted=True)):
        html = report_export.md_to_html_fragment(md)
        assert "Path C:\\Temp\\&lt;user&gt;\\x and a\\&amp;b, &lt;b&gt;not html&lt;/b&gt;" in html
        out = _cm(md)
        assert "C:\\Temp\\&lt;user&gt;" in out and "<b>" not in out


# =========================================================================== fix round 3
def _shown(html: str) -> str:
    import html as _h
    return _h.unescape(re.sub(r"<[^>]+>", "", html))


def test_a_span_over_two_lines_loses_no_backslash_in_retraces_reader():
    """Review N3 (poc17): the writer found the span per paragraph, ReTrace's reader per line,
    so a backslash before `&` inside it was lost."""
    out = report_pt._prose_text("open `quote\nC:\\&dir` then `a<b` end")
    shown = _shown(report_export.md_to_html_fragment("**D:** " + out))
    assert "C:\\&dir" in shown and "a<b" in shown and "\\<" not in shown
    # A line with an odd count, a double run or an escaped backtick has no code span at all.
    assert report_pt._paired_backticks("a `b` c `d") == "a ˋbˋ c ˋd"
    assert report_pt._paired_backticks("uses ``x`` here") == "uses ˋˋxˋˋ here"
    assert report_pt._paired_backticks("a \\` `b`") == "a \\ˋ ˋbˋ"
    assert report_pt._paired_backticks("`char **argv` and `x`") == "`char **argv` and `x`"
    # The analyst's text keeps its backticks.
    assert report_pt._prose_text("a `b\nc` d", trusted=True) == "a `b\nc` d"


def test_writer_and_readers_agree_on_every_backslash():
    """A slice of the review's poc15 fuzz: ReTrace's reader shows exactly the backslashes the
    writer was given, and CommonMark renders no HTML of the writer's."""
    import random
    rnd = random.Random(7)
    alpha = ["\\", "<", ">", "&", "a", "b", " ", "`", "``", "#", "&#32;", "<b>", "</b>", "x",
             "\n", "\n\n", "-", "|", "*", "_", "1.", "<img src=x>"]
    try:
        from markdown_it import MarkdownIt
        cm = MarkdownIt("commonmark")
    except ImportError:
        cm = None
    for _ in range(1500):
        s = "".join(rnd.choice(alpha) for _ in range(rnd.randint(1, 30)))
        out = "**D:** " + report_pt._prose_text(s)
        shown = _shown(report_export.md_to_html_fragment(out))
        assert shown.count("\\") == s.count("\\"), (s, out, shown)
        if cm is not None:
            for md in (out, "\n".join(report_pt.ai_appendix(s, ()))):
                assert not re.search(r"<(b|/b|img)[\s>/]", cm.render(md)), (s, md)


def test_a_cut_never_leaves_half_an_escape():
    assert report_pt._clip("abc \\\\\\<def ghi", 6) == "abc…"
    assert report_pt._clip("word\\\\ more text here", 6) == "word…"
    f = {"origin": "human", "title": "A" * 44 + " <b> tail text here"}
    shown = report_pt._title(f, clip=48)
    assert shown.endswith("…") and not shown.endswith("\\…")
