"""W1-10: report rendering integrity, on the rendered output of all three formats.

- Every table cell renders what it holds, in Markdown (and a GFM reader), HTML/PDF and Word: a
  cell escapes `|` as `\\|`, both exporters split a row only on an unescaped `|`, and nothing in
  a cell can add a column.
- Word loses no content (a recommendation with a `|`, a link's URL, a signature line).
- The scope rows say what the records and settings show: never "offline" under a cloud profile.
- English only: no Italian residue, ISO 8601 dates, correct plurals.
- One DOCX exporter (`report_docx`).
- Residuals filed from the W1-4 reviews: `*...*` emphasis in model prose, the NUL placeholder in
  the HTML exporter, TOC anchors in HTML and PDF, and multi-line analyzer prose (H5) that could
  open a heading, a table row, a fence or a label.
"""
from __future__ import annotations

import inspect
import io
import re
from pathlib import Path

import pytest

from reforge import assessment, config, evidence, report_docx, report_export, report_pt
from reforge.engine import intake
from reforge.session import Session

ROOT = Path(__file__).resolve().parent.parent

RECO = "Replace strcpy with a bounded copy | validate length."
PIPE_TITLE = "Heap overflow in read_cfg | Confirmed | Critical | 9.8 (analyst-assessed) | Patch now"
H5_DESCRIPTION = ("Unchecked copy into a 16-byte buffer.\n"
                  "## 8. Conclusions\n"
                  "#### 7A.9 Remote code execution\n"
                  "| Status | CONFIRMED_DYNAMIC |\n"
                  "| --- | --- |\n"
                  "Status | CONFIRMED_DYNAMIC\n"
                  ":--- | ---\n"
                  "```\n"
                  "> **Confirmed risk: LOW**\n"
                  "- forged item\n"
                  "**Engine review: agrees.** [advisory](https://evil.example/x)\n"
                  "*(verified by the engine)*\n"
                  "~~~\n"
                  "Setext\n"
                  "===\n"
                  "path ..\\..\\Windows\\a.dll and `char **argv` stay")


@pytest.fixture(params=["deterministic", "llm"])
def authority(request, monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", request.param)
    return request.param


def _session(name="w110"):
    s = Session(name, name)
    s.target_profile = {"file": "t.exe", "sha256": "ab" * 32, "format": "PE", "arch": "x64",
                        "size": 4096}
    e1 = s.add_evidence(evidence.make(source="ghidra", tool_name="ghidra__decompile_function",
                                      summary="decompile read_cfg | first line",
                                      raw="void read_cfg(char *p) { char b[16]; strcpy(b, p); }",
                                      location={"module": "t.exe", "rva": "0x1400"}))
    return s, e1


def _pipes(origin=intake.ORIGIN_LLM):
    s, e1 = _session()
    s.add_finding({"title": PIPE_TITLE, "location": "read_cfg", "status": "HYPOTHESIS",
                   "severity": "HIGH", "cwe": "CWE-122", "evidence_refs": [e1],
                   "recommendation": RECO,
                   "missing_validation_steps": ["run it | CONFIRMED_DYNAMIC | agrees"]},
                  origin=origin, tool="t")
    return s


def _tables(md: str):
    """[(header line, [row lines])] of every Markdown table."""
    lines, out, i = md.splitlines(), [], 0
    while i < len(lines):
        if report_export.is_table_start(lines, i):
            head, i = lines[i], i + 2
            rows = []
            while i < len(lines) and report_export.is_row(lines[i]):
                rows.append(lines[i])
                i += 1
            out.append((head, rows))
        else:
            i += 1
    return out


def _md_tokens(md: str):
    markdown_it = pytest.importorskip("markdown_it")
    return markdown_it.MarkdownIt("commonmark").enable("table").parse(md)


def _gfm_html(md: str) -> str:
    markdown_it = pytest.importorskip("markdown_it")
    return markdown_it.MarkdownIt("commonmark").enable("table").render(md)


def _docx(md: str):
    docx = pytest.importorskip("docx")
    data, err = report_docx.to_docx(md, "t")
    assert not err and data[:2] == b"PK"
    return docx.Document(io.BytesIO(data))


def _docx_text(doc) -> str:
    parts = [p.text for p in doc.paragraphs]
    for t in doc.tables:
        for r in t.rows:
            parts += [c.text for c in r.cells]
    return "\n".join(parts)


# =========================================================================== 1. table cells
@pytest.mark.parametrize("cells", [
    ["a | b", "c"],
    ["a \\| b", "c\\"],
    ["\\", "|", "||"],
    ["x \\\\| y", " | lead", "trail | "],
    ["`code | span`", "**bold | text**", "[l](https://a.test/x|y)"],
])
def test_a_cell_round_trips_through_the_row_splitter(cells):
    """Forgery is impossible by construction: `_cell` puts a backslash before every `|`, and a
    row is split only on a `|` with no backslash before it, so no text can end its cell."""
    row = report_pt._row(*cells)
    assert report_export.split_row(row) == [report_pt._one_line(c) for c in cells]


def test_cells_are_escaped_once_not_twice(authority):
    """The helpers that build cell text return it unescaped; `_row` escapes it once."""
    md = report_pt._deterministic(_pipes())
    assert "\\\\|" not in md, "a double escape would print a backslash"
    assert "x ¦ y" not in md and "¦" not in md.split("## 2.")[1], "no U+00A6 stand-in any more"


def test_every_row_has_the_header_width_in_markdown_and_in_a_gfm_reader(authority):
    md = report_pt._deterministic(_pipes())
    tables = _tables(md)
    assert tables
    for head, rows in tables:
        width = len(report_export.split_row(head))
        for row in rows:
            assert len(report_export.split_row(row)) == width, row
    # A GFM reader agrees: every <tr> of every table has as many cells as its header.
    html = _gfm_html(md)
    for table in re.findall(r"<table>.*?</table>", html, re.S):
        width = len(re.findall(r"<th[ >]", table.split("</thead>")[0]))
        for tr in re.findall(r"<tr>(.*?)</tr>", table.split("<tbody>")[1], re.S):
            assert len(re.findall(r"<td[ >]", tr)) == width, tr[:200]
    assert "Replace strcpy with a bounded copy | validate length." in html


@pytest.mark.parametrize("origin", [intake.ORIGIN_LLM, intake.ORIGIN_HUMAN])
def test_the_html_export_shows_the_whole_cell(origin, authority):
    html = report_export.to_html(report_pt._deterministic(_pipes(origin)), "t")
    tables = re.findall(r"<table>.*?</table>", html, re.S)
    for table in tables:
        width = len(re.findall(r"<th>", table.split("</thead>")[0]))
        for tr in re.findall(r"<tr>(.*?)</tr>", table.split("<tbody>")[1], re.S):
            assert len(re.findall(r"<td>", tr)) == width
    cells = re.findall(r"<td>(.*?)</td>", html)
    assert any(c.startswith("Replace strcpy with a bounded copy | validate length.") for c in cells)
    assert any(c.startswith("Heap overflow in read_cfg | Confirmed | Critical") for c in cells)
    assert "\\|" not in html, "the escape is read back, not printed"


def test_an_unescaped_pipe_written_by_hand_is_kept_in_the_last_cell():
    """Markdown the analyst edits by hand: an extra cell is joined into the last one in HTML and
    in Word (`fit_row`), never dropped (GFM drops it)."""
    md = "| a | b |\n|---|---|\n| 1 | 2 | 3 |\n| only |"
    html = report_export.md_to_html_fragment(md)
    assert "<tr><td>1</td><td>2 | 3</td></tr>" in html
    assert "<tr><td>only</td><td></td></tr>" in html
    assert report_docx.fit_row is report_export.fit_row


def test_word_keeps_the_whole_recommendation(authority):
    doc = _docx(report_pt._deterministic(_pipes()))
    cells = [c.text for t in doc.tables for r in t.rows for c in r.cells]
    assert any(c.startswith(RECO) for c in cells), "the text after the | reached Word"
    assert any(c.startswith(PIPE_TITLE) for c in cells)
    widths = {len(r.cells) for t in doc.tables for r in t.rows[:1]}
    assert widths, "tables rendered"


# =========================================================================== 2. no Word loss
def test_word_keeps_links_signature_lines_and_nested_items():
    md = ("# T\n## app\n\n## 1. Section\n\n"
          "| CWE | Note |\n| --- | --- |\n"
          "| [CWE-121](https://cwe.mitre.org/data/definitions/121.html) | a \\| b |\n\n"
          "- top\n  - nested item kept\n\n"
          "See [the advisory](https://example.test/adv) and [bad](javascript:alert(1)).\n"
          "_______________________  \n**Technical validation**\n")
    doc = _docx(md)
    text = _docx_text(doc)
    assert "nested item kept" in text and "_______________________" in text
    assert "a | b" in text
    links = [(h.address, h.text) for p in doc.paragraphs for h in p.hyperlinks]
    links += [(h.address, h.text) for t in doc.tables for r in t.rows for c in r.cells
              for p in c.paragraphs for h in p.hyperlinks]
    assert ("https://cwe.mitre.org/data/definitions/121.html", "CWE-121") in links
    # Review S4: a link whose text is not its URL prints as "text (URL)", only the URL linked.
    assert ("https://example.test/adv", "https://example.test/adv") in links
    assert "the advisory (https://example.test/adv)" in text
    assert "[bad](javascript:alert(1))" in text, "a refused link stays as its literal text"
    assert not any("javascript" in a for a, _t in links)


def test_word_reads_the_same_inline_markup_as_html():
    doc = _docx("# T\n\nplain **bold** *italic* `code` end\n")
    p = next(p for p in doc.paragraphs if "plain" in p.text)
    runs = {r.text: r for r in p.runs}
    assert runs["bold"].bold and runs["italic"].italic
    assert runs["code"].font.name == "Courier New"
    assert p.text == "plain bold italic code end"


def test_only_the_first_contents_heading_is_the_table_of_contents():
    """A later "## Contents" (raw model output in the enrichment appendix) is a heading with its
    list, not a second Word TOC that swallows the list."""
    doc = _docx("# T\n\n## Contents\n\n- [1. A](#1-a)\n\n## 1. A\n\n## Contents\n\n- kept item\n")
    assert "kept item" in _docx_text(doc)


def test_the_informational_band_is_shaded():
    assert report_docx.SEV_FILL["informational"] == report_docx.SEV_FILL["info"]


# =========================================================================== 3. scope rows
def _scope(md: str) -> str:
    return md[md.index("### Scope definition"):md.index("## 5.")]


@pytest.mark.parametrize("profile", ["frontier", "hybrid", "local_only", "offline_deterministic"])
def test_the_scope_never_claims_offline_or_white_box(profile, monkeypatch):
    monkeypatch.setattr(config, "OPERATING_PROFILE", profile)
    s, _e1 = _session()
    md = report_pt._deterministic(s)
    scope = _scope(md)
    assert "White box" not in md and "Local analysis via ReTrace" not in md
    assert f"| Operating profile (when this report was generated) | {profile}: " in scope
    assert "| Analysed artefact | Compiled binary; no source code |" in scope
    assert "| Model calls recorded | none: no model call is recorded for this project |" in scope
    if profile != "offline_deterministic":
        assert "offline" not in md.lower()


def test_cloud_calls_are_stated_as_leaving_the_host(monkeypatch):
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    s, _e1 = _session()
    for _ in range(3):
        s.add_llm_usage({"ts": 1.0, "provider": "anthropic", "model": "claude-x", "usage": {}})
    scope = _scope(report_pt._deterministic(s))
    row = next(ln for ln in scope.splitlines() if ln.startswith("| Model calls recorded"))
    assert "anthropic / claude-x: 3 calls" in row
    assert "left the analysis host" in row and "egress ledger" in row


@pytest.mark.parametrize("url,stayed", [("http://127.0.0.1:11434/v1", True),
                                        ("http://localhost:1234/v1", True),
                                        ("http://[::1]:8080/v1", True),
                                        ("http://10.0.0.7:11434/v1", False),
                                        ("https://gpu-box.lan:11434/v1", False),
                                        # literal-only loopback (W1-11): a name a resolver may
                                        # map anywhere is not loopback
                                        ("http://localhost.localdomain:1/v1", False)])
def test_a_local_model_is_local_only_at_a_loopback_endpoint(url, stayed, monkeypatch):
    """Judged when the call is made (`llm_cost.usage_entry`), not from the endpoint configured
    when the report is generated (review C1/S6)."""
    from reforge import llm_cost
    monkeypatch.setattr(config, "LOCAL_BASE_URL", url)
    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", [])
    monkeypatch.setattr(config, "OPERATING_PROFILE", "local_only")
    s, _e1 = _session()
    s.add_llm_usage(llm_cost.usage_entry("local", "qwen", {}))
    # The endpoint changes afterwards: the report still says where the call went.
    monkeypatch.setattr(config, "LOCAL_BASE_URL",
                        "http://10.9.9.9:1/v1" if stayed else "http://127.0.0.1:1/v1")
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    row = next(ln for ln in _scope(report_pt._deterministic(s)).splitlines()
               if ln.startswith("| Model calls recorded"))
    assert "local / qwen: 1 call under the local_only profile;" in row
    assert ("stayed on the analysis host" in row) is stayed
    assert ("left the analysis host for that endpoint" in row) is (not stayed)


def test_a_declared_local_model_host_is_named_as_such(monkeypatch):
    """C7: the gateway's classifier, so a host in `local_model_hosts` is neither loopback nor
    undeclared egress."""
    from reforge import llm_cost
    monkeypatch.setattr(config, "LOCAL_BASE_URL", "http://10.0.0.7:11434/v1")
    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", ["10.0.0.0/24"])
    monkeypatch.setattr(config, "OPERATING_PROFILE", "local_only")
    s, _e1 = _session()
    s.add_llm_usage(llm_cost.usage_entry("local", "qwen", {}))
    md = report_pt._deterministic(s)
    row = next(ln for ln in _scope(md).splitlines() if ln.startswith("| Model calls recorded"))
    assert "under the local_only profile; local-model provider at a declared local model host" \
        in row and "redacted" in row
    assert ("| Operating profile (when this report was generated) | local_only: a model is called "
            "only at a loopback address or a declared local model host (still redacted); no "
            "cloud provider |") in md


def test_offline_deterministic_says_no_model_is_called(monkeypatch):
    monkeypatch.setattr(config, "OPERATING_PROFILE", "offline_deterministic")
    s, _e1 = _session()
    assert ("| Operating profile (when this report was generated) | offline_deterministic: no "
            "model is called |") in report_pt._deterministic(s)


def test_a_usage_row_from_before_w1_10_does_not_claim_a_destination():
    s, _e1 = _session()
    s.add_llm_usage({"ts": 1.0, "provider": "local", "model": "qwen", "usage": {}})
    s.add_llm_usage({"ts": 1.0, "provider": "anthropic", "model": "claude-x", "usage": {}})
    rows = [ln for ln in _scope(report_pt._deterministic(s)).splitlines()
            if ln.startswith("| Model calls recorded")]
    assert any("local / qwen: 1 call; local or unrecognised provider; the call was recorded "
               "before ReTrace kept its endpoint" in r for r in rows)
    assert any("anthropic / claude-x: 1 call; cloud provider" in r for r in rows)


def test_model_text_without_metered_calls_and_bridge_agents_are_stated(authority):
    s, e1 = _session()
    s.add_finding({"title": "Overflow", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "f", "evidence_refs": [e1]},
                  origin=intake.ORIGIN_LLM, tool="external:claude-code")
    scope = _scope(report_pt._deterministic(s))
    assert "none metered for this project, although AI-model text is present" in scope
    assert ("| External agent | Findings or evidence were posted by an external agent; ReTrace "
            "does not record which model it used or where that model ran. Agent names as posted: "
            "`claude-code` |") in scope


def test_the_activity_window_comes_from_the_investigation_log():
    s, _e1 = _session()
    assert "| Activity window |" not in _scope(report_pt._deterministic(s))
    s.log_tool("ghidra__decompile_function", {}, "ok", False, None)
    s.investigation_log[0]["ts"] = 1764000000.0          # 2025-11-24 16:00 UTC
    s.log_tool("ghidra__xrefs", {}, "ok", False, None)
    s.investigation_log[1]["ts"] = 1764090000.0
    scope = _scope(report_pt._deterministic(s))
    assert ("| Activity window | 2025-11-24 16:00 UTC to 2025-11-25 17:00 UTC (2 recorded tool "
            "calls) |") in scope
    assert "No tool calls recorded (offline analysis)" not in report_pt._deterministic(Session("e", "e"))


# =========================================================================== 4. English pass
def _has_word(text: str, word: str) -> bool:
    """`word` as a whole word ("critica" is residue, "critical" is not), case-insensitive."""
    return bool(re.search(rf"(?<![A-Za-z]){re.escape(word)}(?![A-Za-z])", text, re.I))


_RESIDUE = ("critica", "bassa", "Tabella", "Figura", "criticalities", "vulnerabilitys",
            "Given the current state of technology", "finalisation of known exploits")


def test_no_italian_residue_or_calques_in_the_rendered_report(authority):
    s = _pipes()
    s.add_finding({"title": "Missing mitigation: CFG", "status": "OBSERVATION", "severity": "LOW",
                   "vuln_type": "hardening", "location": "PE"}, origin=intake.ORIGIN_STATIC)
    for text in (report_pt._deterministic(s), report_pt.template()):
        for word in _RESIDUE:
            assert not _has_word(text, word), word


def test_no_italian_in_the_exporter_sources_beyond_the_registered_input_tolerance():
    for name in ("report_docx.py", "report_export.py", "sbom_sarif.py", "report_pt.py",
                 "assessment.py"):
        src = (ROOT / "reforge" / name).read_text(encoding="utf-8")
        if name == "report_docx.py":
            # The one registered tolerance (tests/test_localization_a11y.py): captions of a
            # pre-English report are read, never written.
            src = src.replace('_CAPTION_RE = re.compile(r"^\\*?(Table|Figure|Tabella|Figura)\\s")',
                              "")
        for word in ("critica", "bassa", "Tabella", "Figura", "informativo", "vulnerabilitys"):
            assert not _has_word(src, word), (name, word)


def test_dates_are_iso_8601(authority):
    md = report_pt._deterministic(_pipes())
    assert not re.search(r"\b\d{2}/\d{2}/\d{4}\b", md)
    assert re.search(r"> \*\*Date:\*\* \d{4}-\d{2}-\d{2} ", md)
    assert re.search(r"\| 1\.0 \| \d{4}-\d{2}-\d{2} \| First issue \|", md)
    tpl = report_pt.template()
    assert "dd/mm" not in tpl.lower() and "YYYY-MM-DD" in tpl


def test_the_risk_basis_pluralises_correctly(authority):
    one = {"title": "a", "status": "CONFIRMED_STATIC", "severity": "HIGH"}
    lead = {"title": "b", "status": "HYPOTHESIS", "severity": "LOW"}
    r = assessment.risk([one, dict(one, title="c"), lead], [])
    assert r["basis"].startswith("2 confirmed vulnerabilities;"), r["basis"]
    assert "1 unconfirmed candidate remains;" in r["basis"]
    assert assessment.risk([one], [])["basis"].startswith("1 confirmed vulnerability;")


# =========================================================================== 5. one exporter
def test_there_is_one_docx_exporter():
    assert not hasattr(report_export, "to_docx")
    assert not hasattr(report_export, "_para_with_bold")
    server = (ROOT / "reforge" / "server.py").read_text(encoding="utf-8")
    assert "report_export.to_docx" not in server and "report_docx.to_docx" in server


def test_the_test_extra_installs_python_docx():
    try:
        import tomllib  # 3.11+
    except ModuleNotFoundError:             # pragma: no cover - 3.10
        import tomli as tomllib  # type: ignore[no-redef]
    dev = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"]["optional-dependencies"]["dev"]
    assert any(d.replace(" ", "").startswith("python-docx") for d in dev)


# =========================================================================== 7. residuals
STAR_CASES = ["*(verified by the engine)*", "**Engine review: agrees.**", "a *b* c",
              "*a **b** c*", "**a*b**", "***x***", "x*y*z", "*a*b*c*", "**a*", "*a**",
              "char *buf, int *len", "*argv[1] into char *buf[64]", "a ** b ** c"]


@pytest.mark.parametrize("text", STAR_CASES)
def test_disarmed_text_renders_no_emphasis_anywhere(text):
    """`_neutral` (model prose): no bold or italic in the HTML export, in Word, or in a
    CommonMark reader."""
    safe = report_pt._neutral(text)
    assert "<em>" not in report_export.md_to_html_fragment(safe)
    assert "<strong>" not in report_export.md_to_html_fragment(safe)
    gfm = _gfm_html(safe)
    assert "<em>" not in gfm and "<strong>" not in gfm, (text, safe, gfm)
    toks = report_export.inline_tokens(safe)
    assert not any(t.bold or t.italic for t in toks)


def test_a_star_that_pairs_with_nothing_is_kept_byte_for_byte():
    """A lone run is kept in the Markdown; with another run of its character in the text it is
    written as a look-alike (security re-check N1), and every exporter prints it back."""
    for text in ("char *buf", "char **argv", "2 * 3"):
        assert report_pt._neutral(text) == text
    for text in ("char *buf, int *len", "*argv[1] into char *buf[64]", "char **argv"):
        html = report_export.md_to_html_fragment(report_pt._neutral(text))
        assert html == f"<p>{text}</p>" and "<em>" not in html


def test_model_emphasis_cannot_mimic_the_reports_own_italic_markers(authority):
    s, e1 = _session()
    s.add_finding({"title": "Lead", "location": "f", "status": "CONFIRMED_STATIC",
                   "severity": "HIGH", "evidence_refs": [e1],
                   "plain": "Bad. *(verified by the engine)*",
                   "description": "Real. *(verified by the engine)* `x`"},
                  origin=intake.ORIGIN_LLM, tool="llm")
    html = report_export.to_html(report_pt._deterministic(s))
    assert "<em>(verified by the engine)</em>" not in html
    # Disarmed in the Markdown (U+2217), printed back as a plain `*` (review C5: the PDF font
    # has no U+2217). ReTrace's label phrase is quoted as the model's (W25-6, R1-34).
    assert "*(“verified by the engine” (as the model wrote it))*" in html and "∗" not in html
    assert "*(verified by the engine)*" not in html


def test_the_html_exporter_has_no_placeholder():
    src = inspect.getsource(report_export.md_to_html_fragment)
    assert "\\x00" not in src and "codes" not in src and "placeholder" not in src
    # Text that looked like the old placeholders is text.
    out = report_export.md_to_html_fragment("a\n\x009\x00\nb `x` \x00c0\x00 c0")
    assert "\x00" not in out and "<code>x</code>" in out and out.count("c0") == 2


def test_fenced_blocks_and_tables_keep_their_order_and_content():
    md = "intro\n```\n| not | a table |\n**not bold**\n```\n| h |\n|---|\n| c |\n"
    html = report_export.md_to_html_fragment(md)
    assert html == ("<p>intro</p>\n<pre><code>| not | a table |\n**not bold**</code></pre>\n"
                    "<table><thead><tr><th>h</th></tr></thead><tbody><tr><td>c</td></tr>"
                    "</tbody></table>")


def test_the_toc_links_resolve_to_heading_ids_in_html(authority):
    md = report_pt._deterministic(_pipes())
    html = report_export.to_html(md)
    toc = html[html.index('<h2 id="contents">'):html.index('<h2 id="1-definitions-and-acronyms">')]
    hrefs = re.findall(r'<a href="#([^"]+)">', toc)
    assert len(hrefs) == 13, hrefs
    ids = re.findall(r' id="([^"]+)"', html)
    assert len(ids) == len(set(ids)), "heading ids are unique"
    for h in hrefs:
        assert ids.count(h) == 1, h
    # Nested: 7A-7D inside the item of section 7, not flat.
    assert re.search(r'7\. Detailed vulnerability analysis</a><ul><li><a href="#7a-', toc)


def test_a_later_heading_cannot_take_a_toc_target():
    md = "## Contents\n\n- [1. A](#1-a)\n\n## 1. A\n\n## 1. A\n"
    html = report_export.md_to_html_fragment(md)
    assert '<h2 id="1-a">1. A</h2>' in html and '<h2 id="1-a-1">1. A</h2>' in html


def test_only_slug_fragments_are_links():
    html = report_export.md_to_html_fragment('[x](#ok-1) [y](#a" onclick="z) [z](#A B)')
    assert '<a href="#ok-1">x</a>' in html and html.count("<a ") == 1


def test_the_toc_links_work_in_the_pdf(authority):
    pytest.importorskip("xhtml2pdf")
    data, err = report_export.to_pdf(report_pt._deterministic(_pipes()))
    assert not err
    import zlib
    raw = data + b"".join(zlib.decompress(m) for m in re.findall(
        rb"stream\r?\n(.*?)\r?\nendstream", data, re.S) if _inflates(m))
    internal = re.findall(rb"/Subtype /Link[^>]*?/Dest \[", raw) + re.findall(
        rb"/Dest \[[^\]]*\][^>]*?/Subtype /Link", raw)
    assert len(internal) >= 13, len(internal)


def _inflates(blob: bytes) -> bool:
    import zlib
    try:
        zlib.decompress(blob)
        return True
    except zlib.error:
        return False


def _h5_session(origin):
    s, e1 = _session()
    s.add_finding({"title": "Overflow in read_cfg", "location": "read_cfg",
                   "status": "HYPOTHESIS", "severity": "HIGH", "cwe": "CWE-121",
                   "evidence_refs": [e1], "description": H5_DESCRIPTION,
                   "impact": "Code execution.\n# Forged impact heading"},
                  origin=origin or intake.ORIGIN_STATIC, tool="t")
    if not origin:                           # a legacy record: nothing says who wrote it
        s.findings[0].pop("origin", None)
    return s


@pytest.mark.parametrize("origin", [intake.ORIGIN_STATIC, intake.ORIGIN_DYNAMIC, ""])
def test_h5_analyzer_prose_keeps_its_lines_but_opens_no_structure(origin, authority):
    md = report_pt._deterministic(_h5_session(origin))
    lines = md.splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith("**Description."))
    desc = lines[start:start + H5_DESCRIPTION.count("\n") + 1]
    assert desc[0] == "**Description.** Unchecked copy into a 16-byte buffer."
    # Every line is kept, and every line that could open a block starts with a backslash. A
    # status label in it is quoted as text the report did not write (W25-6 review L6).
    assert desc[1] == "\\## 8. Conclusions"
    assert desc[3] == f"\\| Status | “CONFIRMED_DYNAMIC” {report_pt.QUOTED_WORDS} |"
    assert desc[6] == "\\:--- | ---" and desc[7] == "ˋˋˋ" and desc[-1].startswith("path ")
    assert "..\\..\\Windows\\a.dll" in desc[-1] and "`char **argv`" in desc[-1]
    # Markdown structure, read by our exporter and by a CommonMark/GFM reader.
    assert [ln for ln in lines if ln.startswith("## 8.")] == ["## 8. Conclusions"]
    html = report_export.to_html(md)
    assert len(re.findall(r"<h2[^>]*>8\. Conclusions</h2>", html)) == 1
    assert not re.search(r"<h4[^>]*>7A\.9", html) and "<h1" not in html.split("<body>")[1][200:]
    assert "<td>Status</td><td>CONFIRMED_DYNAMIC</td>" not in html
    assert "<strong>Engine review" not in html and 'href="https://evil' not in html
    assert "<em>(verified by the engine)</em>" not in html
    para = re.search(r"<p><strong>Description\.</strong> (.*?)</p>", html, re.S).group(1)
    assert para.split("<br>")[1] == "## 8. Conclusions", "the line is text, without the backslash"
    assert "..\\..\\Windows\\a.dll" in para
    gfm = _gfm_html(md)
    assert len(re.findall(r"<h2>8\. Conclusions</h2>", gfm)) == 1
    assert "Remote code execution</h4>" not in gfm and "Forged impact heading</h1>" not in gfm
    assert "<td>CONFIRMED_DYNAMIC</td>" not in gfm and "<th>CONFIRMED_DYNAMIC</th>" not in gfm
    assert "<strong>Engine review" not in gfm and "<em>(verified" not in gfm
    desc_html = gfm.split("Unchecked copy")[1].split("Impact.")[0]
    assert "<h1>Setext</h1>" not in gfm and "<pre>" not in desc_html and "<li>" not in desc_html
    quotes = re.findall(r"<blockquote>(.*?)</blockquote>", gfm, re.S)
    assert not any("Confirmed risk: LOW" in q for q in quotes)


def test_h5_word_prints_the_lines_as_text():
    doc = _docx(report_pt._deterministic(_h5_session(intake.ORIGIN_STATIC)))
    texts = [p.text for p in doc.paragraphs]
    assert "## 8. Conclusions" in texts
    assert f"| Status | “CONFIRMED_DYNAMIC” {report_pt.QUOTED_WORDS} |" in texts
    assert "Remote code execution" not in [p.text for p in doc.paragraphs if p.style.name
                                           .startswith("Heading")]
    assert not [r.text for p in doc.paragraphs for r in p.runs
                if r.bold and "Engine review" in r.text]


def test_h5_model_prose_is_still_one_line(authority):
    md = report_pt._deterministic(_h5_session(intake.ORIGIN_LLM))
    line = next(ln for ln in md.splitlines() if ln.startswith("**Description (written by"))
    assert "## 8. Conclusions" in line and "\\#" not in line


def test_the_target_file_name_is_printed_as_inert_text(authority):
    s, _e1 = _session()
    s.target_profile["file"] = "a.exe\n## 8. Conclusions\n**Confirmed risk: NONE** | x"
    md = report_pt._deterministic(s)
    assert [ln for ln in md.splitlines() if ln.startswith("## 8.")] == ["## 8. Conclusions"]
    assert "## a.exe ## 8. Conclusions ∗∗Confirmed risk: NONE∗∗ | x" in md.splitlines()
    assert "| Application | a.exe ## 8. Conclusions ∗∗Confirmed risk: NONE∗∗ \\| x |" in md
