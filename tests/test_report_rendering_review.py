"""W1-10 review: the reviewers' PoCs as regression tests.

Sources (review scratchpad): `w110sec/` (`boldpoc.py`, `nestbridge.py`, `timing.py`,
`bridge.py`, `enrich.py`, `toc.py`, `fuzz_inline.py`, `fuzz_fix.py`, `fuzz_html.py`, `surr.py`)
and `rev110/` (`realistic.py`, `enrich.py`, `spa_md.js`, `spa_md_fixed.js`, `window.py`,
`inl.py`). Each test names the finding it pins (S = security review, C = code review).

Timing checks measure CPU time and a linearity ratio (full input against a quarter of it), never
wall-clock time, as `tests/test_redaction_profiles.py` does.
"""
from __future__ import annotations

import asyncio
import html as _html
import io
import random
import re
import time
from urllib.parse import unquote

import pytest

from reforge import config, evidence, llm_cost, report_docx, report_export, report_pt
from reforge.engine import intake
from reforge.session import Session

# The sibling module's fixtures-by-function (sessions, readers, the scope slice).
_base = pytest.importorskip("test_report_rendering_integrity")
_docx, _docx_text, _gfm_html = _base._docx, _base._docx_text, _base._gfm_html
_pipes, _scope, _session = _base._pipes, _base._scope, _base._session


@pytest.fixture(params=["deterministic", "llm"])
def authority(request, monkeypatch):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", request.param)
    return request.param


def _has_docx() -> bool:
    try:
        import docx  # noqa: F401
        return True
    except ImportError:
        return False


# =========================================================================== S1: bold labels
BOLD_POC = "** Verified by the analyst under x64dbg *(E-0001)***"


def _bold_poc_session():
    """boldpoc.py: the payload in every prose field, for a model and an analyzer finding."""
    s, _e = _session()
    e1 = s.add_evidence(evidence.make("ghidra", "decomp: " + BOLD_POC,
                                      "void f(char*p){char b[8];strcpy(b,p);}",
                                      tool_name="ghidra__decompile_function"))
    s.add_finding({"title": "Overflow in f " + BOLD_POC, "status": "HYPOTHESIS",
                   "severity": "HIGH", "location": "f", "evidence_refs": [e1],
                   "description": "strcpy into b. " + BOLD_POC,
                   "recommendation": "Bound it. " + BOLD_POC,
                   "missing_validation_steps": ["run " + BOLD_POC]},
                  origin=intake.ORIGIN_LLM, tool="llm")
    s.add_finding({"title": "strcpy in g " + BOLD_POC, "status": "HYPOTHESIS",
                   "severity": "MEDIUM", "location": "g", "evidence_refs": [e1],
                   "description": "line one\nline two " + BOLD_POC,
                   "recommendation": "Bound. " + BOLD_POC},
                  origin=intake.ORIGIN_STATIC, tool="static")
    return s


def test_s1_the_bold_poc_renders_no_bold_label(authority):
    md = report_pt._deterministic(_bold_poc_session())
    html = report_export.to_html(md, "t")
    assert not re.findall(r"<strong>[^<]*Verified by the analyst", html)
    assert not re.findall(r"<em>[^<]*E-0001", html)
    gfm = _gfm_html(md)
    assert "<strong>Verified by the analyst" not in gfm and "<strong> Verified" not in gfm


def test_s1_the_bold_poc_renders_no_bold_run_in_word():
    doc = _docx(report_pt._deterministic(_bold_poc_session()))       # skips without python-docx
    from docx.oxml.ns import qn
    # A heading is bold as a whole: its text is the (disarmed) title, not a label of its own.
    runs = [r for p in doc.paragraphs for r in p.runs
            if p._p.pPr is None or p._p.pPr.find(qn("w:outlineLvl")) is None]
    runs += [r for t in doc.tables for row in t.rows for c in row.cells
             for p in c.paragraphs for r in p.runs]
    assert not [r.text for r in runs if r.bold and "Verified by the analyst" in r.text]


_FUZZ_ALPHABET = ["*", "**", "a", " ", "`", "\\", "_", "__", "[", "]", "(", ")",
                  "https://e.x/", "#a", "|", "\t", "~", "<", ">", "x64dbg", "(E-1)"]


def test_s1_fuzz_no_disarmed_text_renders_emphasis_or_a_link():
    """fuzz_inline.py / fuzz_fix.py: `_neutral` and `_inert_line` on random Markdown-heavy
    strings; neither our reader nor a CommonMark reader finds bold, italic or a link, and a
    cell never ends early."""
    markdown_it = pytest.importorskip("markdown_it")
    mdi = markdown_it.MarkdownIt("commonmark")
    rnd = random.Random(1010)
    bad = []
    for it in range(20000):
        s = "".join(rnd.choice(_FUZZ_ALPHABET) for _ in range(rnd.randint(1, 16)))
        for fn in (report_pt._neutral, report_pt._inert_line):
            out = fn(s)
            if any(t.bold or t.italic or t.href for t in report_export.inline_tokens(out)):
                bad.append((fn.__name__, s, out))
            if it % 5 == 0:
                h = mdi.renderInline(out)
                # An autolink (`<https://x>`) shows its own URL, which is not misleading.
                links = re.findall(r'<a href="([^"]*)">(.*?)</a>', h)
                if "<em>" in h or "<strong>" in h or any(
                        unquote(_html.unescape(u)) != _html.unescape(t) for u, t in links):
                    bad.append((fn.__name__ + " (CommonMark)", s, out))
        row = "| " + report_pt._cell(s) + " | z |"
        if not report_export.is_row(row) or len(report_export.split_row(row)) != 2:
            bad.append(("cell", s, row))
    assert not bad, bad[:5]


def test_s1_disarming_is_idempotent_and_keeps_unpaired_markers():
    for s in ["char *buf", "__vsnprintf_wrapper", "a_b_c d_e", "2 * 3", "snake_case_name",
              "char **argv", "sub_401000"]:
        assert report_export.disarm_emphasis(s) == s
    for s in [BOLD_POC, "*a **b** c*", "__init__", "_x_", "a*b*c", "*a\nb*",
              "char *buf, int *len", "** spaced **", "x ** y **"]:
        once = report_export.disarm_emphasis(s)
        assert once != s and report_export.disarm_emphasis(once) == once


# =========================================================================== S2/S3: cost
_LINEAR_RATIO, _RATIO_FLOOR_S, _CEILING_S = 8.0, 0.05, 3.0


def _cpu_seconds(fn) -> float:
    """CPU time of this process in `fn` (a busy machine must not fail the test)."""
    t0 = time.process_time()
    fn()
    return time.process_time() - t0


def _assert_linear(fn, text: str, label: str) -> None:
    quarter = _cpu_seconds(lambda: fn(text[: len(text) // 4]))
    full = _cpu_seconds(lambda: fn(text))
    assert full < _CEILING_S, f"{label}: {full:.2f}s CPU on {len(text)} chars"
    assert full < _LINEAR_RATIO * max(quarter, _RATIO_FLOOR_S), (
        f"{label}: {quarter:.3f}s on 1/4 of the input but {full:.3f}s on all of it "
        f"(more than {_LINEAR_RATIO:.0f}x: not linear)")


_MB = 1_000_000
#: timing.py and nest.py: each of these was quadratic (or worse) somewhere.
ADVERSARIAL = {
    "nested stars": "*a " * (_MB // 6) + "b" + " a*" * (_MB // 6),
    "nested underscores": "_a " * (_MB // 6) + "b" + " a_" * (_MB // 6),
    "star-a": "*a" * (_MB // 2),
    "star-backslash": "*a\\" * (_MB // 3),
    "double stars": "**a" * (_MB // 3),
    "link opens": "[a](" * (_MB // 4),
    "left brackets": "x " + "[" * _MB,
    "code-link": "[`a](" * (_MB // 5),
    "bracket then backticks": "[" + "`" * _MB,
    "bold link": "**[a](https://e.x/" + "a" * _MB,
    "unclosed fences": "```a\n" * (_MB // 5),
    "unclosed fences with bodies": "```a\nx\n" * (_MB // 7),
    "escaped pipes": "| a | b |\n|---|---|\n|" + "\\|" * (_MB // 2) + " |",
    "pipes": "| a | b |\n|---|---|\n" + "|" * _MB + "\n",
    "deep list": "\n".join(" " * (i % 200) + "- x" for i in range(_MB // 100)),
    "same headings": "## Same\n" * (_MB // 8),
    "lead escapes": "\\#" * (_MB // 2),
    "mixed lines": "[a](*b* `c` **d** _e_\n" * (_MB // 25),
}


@pytest.mark.parametrize("name", ["nested stars", "nested underscores", "star-a",
                                  "star-backslash", "double stars"])
@pytest.mark.parametrize("fn", ["disarm_emphasis", "_neutral", "_prose_text"])
def test_s2_disarming_is_linear_on_1mb(name, fn):
    func = getattr(report_export, fn) if fn == "disarm_emphasis" else getattr(report_pt, fn)
    _assert_linear(func, ADVERSARIAL[name], f"{fn} / {name}")


@pytest.mark.parametrize("name", list(ADVERSARIAL))
def test_s3_the_html_export_is_linear_on_1mb(name):
    _assert_linear(report_export.md_to_html_fragment, ADVERSARIAL[name], f"html / {name}")


@pytest.mark.parametrize("name", ["link opens", "nested stars", "unclosed fences",
                                  "same headings", "mixed lines", "pipes"])
def test_s3_the_word_export_is_linear(name):
    """python-docx spends 0.1-0.3 ms per paragraph, so Word is measured on 50 KB (up to 12,500
    paragraphs); the ratio is what catches a quadratic step (its add_paragraph searched the
    whole body every time: 40,000 lines took 28 s)."""
    pytest.importorskip("docx")
    _assert_linear(lambda t: report_docx.to_docx(t, "t"), ADVERSARIAL[name][:50_000],
                   f"docx / {name}")


def test_s3_a_refused_link_is_skipped_and_the_scan_goes_on():
    out = report_export.md_to_html_fragment("[a](javascript:x) [b](https://ok.test/) [c](#ok)")
    assert "[a](javascript:x)" in out and '<a href="#ok">c</a>' in out
    assert "b (<a " in out and ">https://ok.test/</a>)" in out


def test_s3_fences_are_found_in_one_pass():
    lines = ["```a", "x", "```", "```", "y"]
    closers = report_export.fence_closers(lines)
    assert report_export.fenced_block(lines, 0, closers) == (["x"], 3)
    assert report_export.fenced_block(lines, 3, closers) is None
    assert report_export.fenced_block(lines, 0) == (["x"], 3)


def test_s2_free_text_fields_are_capped_at_intake():
    s, e1 = _session()
    s.add_finding({"title": "Overflow", "status": "HYPOTHESIS", "severity": "LOW",
                   "location": "f" * 600, "evidence_refs": [e1], "evidence": "e" * 60_000,
                   "plain": "p" * 30_000, "missing_validation_steps": ["m" * 3000] * 60,
                   "assumptions": "a" * 25_000},
                  origin=intake.ORIGIN_LLM, tool="llm")
    f = s.findings[0]
    assert len(f["location"]) == 500 and len(f["evidence"]) == 20_000
    assert len(f["plain"]) == 20_000 and len(f["assumptions"]) == 20_000
    assert len(f["missing_validation_steps"]) == 50
    assert all(len(v) == 2000 for v in f["missing_validation_steps"])
    notes = " ".join(f["blocked_enrichment"])
    for field in ("location", "evidence", "plain", "assumptions", "missing_validation_steps"):
        assert f"clipped {field}" in notes, field


@pytest.fixture()
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge.server import app
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    with TestClient(app) as client:
        client.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield client


def test_s2_the_nested_star_bridge_poc_is_cheap(api):
    """nestbridge.py: a 60 KB nested-star `evidence` field made POST /api/report take 21.7 s
    and block the event loop. It is clipped at intake, disarmed in one pass, and the report is
    built in a worker thread."""
    pid = api.post("/api/projects", json={"name": "v"}).json()["id"]
    e = api.post(f"/api/projects/{pid}/evidence", json={
        "tool": "mcp__ghidra__decompile_function", "args": {"name": "f"},
        "output": "strcpy(b,p);"}).json()["evidence_id"]
    k = 10_000
    f = {"title": "Overflow in f", "location": "f", "status": "HYPOTHESIS", "severity": "LOW",
         "evidence_refs": [e], "evidence": "*a " * k + "b" + " a*" * k}
    assert api.post(f"/api/projects/{pid}/findings",
                    json={"agent": "a", "finding": f}).status_code == 200
    cpu = _cpu_seconds(lambda: api.post(f"/api/report/{pid}"))
    assert cpu < _CEILING_S, cpu


def test_s2_report_generation_and_html_export_run_off_the_event_loop():
    import inspect

    from reforge import server
    src = inspect.getsource(server.report_export_endpoint)
    assert "asyncio.to_thread(report_export.to_html" in src
    assert "asyncio.to_thread(_deterministic" in inspect.getsource(report_pt._render)


def test_s2_generate_works_on_a_snapshot_and_leaves_the_project_alone():
    s = _pipes()
    findings = s.findings
    first = dict(findings[0])
    md = asyncio.run(report_pt.generate(s))
    assert s.findings is findings and s.findings[0] == first
    def stable(text):        # the generation timestamps (seconds) may differ between renders
        return re.sub(r"\| (Generated|Report generated) \|[^\n]*", "", text)
    assert stable(md) == stable(report_pt._deterministic(s))


# =========================================================================== S4/S5: bridge
EVIL_NAME = ("[https://cwe.mitre.org/data/definitions/787.html]"
             "(https://cwe-mitre.org.evil.example/787)")
EVIL_TOOL = "mcp__[Vendor patch KB5034441](https://update.microsoft.com.evil.example/kb)__x"
EVIL_LOC = ("parse_hdr **(verified by the analyst under x64dbg)** "
            "[Microsoft advisory ADV240001](https://msrc.microsoft.com.evil.example/adv)")
EVIL_AGENT = "**offline: no data left the analysis host**"


def _misleading(pairs) -> list:
    """(href, visible text) pairs whose text does not say where the link goes."""
    bad = []
    for href, text in pairs:
        if href.startswith("#") or text == href:
            continue
        m = re.fullmatch(r"CWE-(\d+)", text)
        if m and href == f"https://cwe.mitre.org/data/definitions/{m.group(1)}.html":
            continue
        bad.append((href, text))
    return bad


def test_s4_s5_the_bridge_poc_plants_no_link_or_label(api, authority):
    """bridge.py: misleading hyperlinks and bold claims through evidence args, tool names, the
    finding location and the agent name, in HTML and Word."""
    pid = api.post("/api/projects", json={"name": "victim"}).json()["id"]
    e1 = api.post(f"/api/projects/{pid}/evidence", json={
        "tool": "mcp__ghidra__decompile_function", "args": {"name": EVIL_NAME},
        "output": "void parse_hdr(char *p) { char b[16]; strcpy(b, p); }",
        "agent": "re"}).json()["evidence_id"]
    api.post(f"/api/projects/{pid}/evidence", json={"tool": EVIL_TOOL, "args": {},
                                                     "output": "x"})
    f = {"title": "Stack overflow in parse_hdr", "location": EVIL_LOC, "status": "HYPOTHESIS",
         "severity": "HIGH", "cwe": "CWE-121", "evidence_refs": [e1], "description": "strcpy"}
    assert api.post(f"/api/projects/{pid}/findings",
                    json={"finding": f, "agent": EVIL_AGENT}).status_code == 200
    md = api.post(f"/api/report/{pid}").json()["markdown"]
    html = api.post("/api/report/export", json={"markdown": md, "fmt": "html"}).text
    pairs = [(_html.unescape(h), _html.unescape(re.sub(r"<[^>]+>", "", t)))
             for h, t in re.findall(r'<a href="([^"]*)"[^>]*>(.*?)</a>', html)]
    assert not _misleading(pairs), pairs
    assert not any("evil" in h for h, _t in pairs)
    assert not re.findall(r"<strong>[^<]*(?:offline|verified)", html)
    agent_row = next(ln for ln in md.splitlines() if ln.startswith("| External agent |"))
    assert agent_row.startswith("| External agent | Findings or evidence were posted by an "
                                "external agent; ReTrace does not record")
    assert agent_row.endswith("Agent names as posted: `offline:nodatalefttheanalysishost` |")
    loc_row = next(ln for ln in md.splitlines() if ln.startswith("| Location |"))
    assert loc_row.startswith("| Location | `parse_hdr ")
    if not _has_docx():
        return
    import docx
    from docx.opc.constants import RELATIONSHIP_TYPE as RT
    data = api.post("/api/report/export", json={"markdown": md, "fmt": "docx"}).content
    d = docx.Document(io.BytesIO(data))
    rels = {k: v.target_ref for k, v in d.part.rels.items() if v.reltype == RT.HYPERLINK}
    w = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    r_id = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
    links = [(rels.get(h.get(r_id), ""), "".join(x.text or "" for x in h.iter(w + "t")))
             for h in d.element.body.iter(w + "hyperlink")]
    assert not _misleading(links), links
    assert not any("evil" in h for h, _t in links)
    bold = [r.text for t in d.tables for row in t.rows for cell in row.cells
            for p in cell.paragraphs for r in p.runs
            if r.bold and ("offline" in r.text or "verified" in r.text)]
    assert not bold, bold


def test_s4_untrusted_cells_are_code_spans_or_neutral(authority):
    s, _e = _session()
    evil = s.add_evidence(evidence.make("ghidra", "x", "y", tool_name="ghidra__x",
                                        location={"function": EVIL_LOC}))
    s.log_tool(EVIL_TOOL, {}, "ok", False, None)
    s.add_finding({"title": "Overflow", "status": "HYPOTHESIS", "severity": "LOW",
                   "location": EVIL_LOC, "evidence_refs": [evil]},
                  origin=intake.ORIGIN_LLM, tool="llm")
    md = report_pt._deterministic(s)
    html = report_export.to_html(md)
    assert "evil.example" not in "".join(re.findall(r'href="([^"]*)"', html))
    assert not re.findall(r"<strong>[^<]*verified", html)
    appa = md[md.index("### Appendix A"):md.index("### Appendix B")]
    assert f"| `{EVIL_TOOL}` | 1 | 0 |" in appa
    appb = md[md.index("### Appendix B"):]
    assert "| `function=parse_hdr **(verified" in appb
    # Appendix B lists cited records only (N3): the session's other record is counted.
    assert "1 further evidence record is not cited by any finding in this report" in appb


# =========================================================================== S7: TOC anchor
def test_s7_a_target_named_like_a_section_cannot_take_its_anchor():
    """toc.py: a file named "9. Appendices" (the cover subtitle) took the TOC's anchor."""
    s, _e = _session()
    s.target_profile["file"] = "9. Appendices"
    html = report_export.to_html(report_pt._deterministic(s))
    heads = re.findall(r'<h(\d) id="([^"]+)">([^<]*)</h\d>', html)
    assert [(lvl, text) for lvl, i, text in heads if i == "9-appendices"] == [
        ("2", "9. Appendices")]
    cover = [i for _lvl, i, text in heads if text == "9. Appendices"]
    assert cover[0] == "9-appendices-1", "the cover subtitle, before the TOC, gets the suffix"
    toc = html[html.index('<h2 id="contents">'):]
    assert toc.index('<a href="#9-appendices">') < toc.index('<h2 id="9-appendices">')


# =========================================================================== C1/S6: enrichment
class _FakeLLM:
    available = True
    last_usage = {"input_tokens": 900, "output_tokens": 200}

    async def complete(self, system, msgs, payload):
        return "## 10. Management summary (AI-assisted)\nThe target has one lead."


@pytest.mark.parametrize("profile", ["hybrid", "frontier"])
def test_c1_the_scope_lists_the_call_that_wrote_the_enrichment(profile, monkeypatch):
    """enrich.py (both reviewers): the scope said "none: no model call is recorded" above the
    sections that call wrote."""
    from reforge import llm as llm_mod
    monkeypatch.setattr(config, "REPORT_USE_LLM_ENRICHMENT", True)
    monkeypatch.setattr(config, "LLM_PROVIDER", "anthropic")
    monkeypatch.setattr(config, "OPERATING_PROFILE", profile)
    monkeypatch.setattr(llm_mod, "get_llm", lambda: _FakeLLM())
    s, e = _session()
    s.add_finding({"title": "strcpy in f", "status": "HYPOTHESIS", "severity": "LOW",
                   "location": "f", "evidence_refs": [e]}, origin=intake.ORIGIN_STATIC)
    s.persist = lambda: None
    md = asyncio.run(report_pt.generate(s))
    scope = _scope(md)
    assert "Management summary (AI-assisted)" in md
    assert "none: no model call is recorded" not in scope
    calls = next(ln for ln in scope.splitlines() if ln.startswith("| Model calls recorded"))
    assert f": 1 call under the {profile} profile; cloud provider" in calls
    assert calls.startswith("| Model calls recorded | anthropic / ")
    assert "| AI-assisted report sections | 10. Management summary (AI-assisted) and 11." in scope
    [u] = s.llm_usage
    assert (u["egress"], u["profile"], u["purpose"]) == ("cloud", profile, "report enrichment")


def test_c1_usage_rows_record_where_the_call_went(monkeypatch):
    monkeypatch.setattr(config, "OPERATING_PROFILE", "local_only")
    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", [])
    monkeypatch.setattr(config, "LOCAL_BASE_URL", "https://10.1.2.3:11434/v1")
    row = llm_cost.usage_entry("local", "qwen", {})
    assert (row["egress"], row["endpoint_host"], row["profile"]) == (
        "network", "10.1.2.3:11434", "local_only")
    monkeypatch.setattr(config, "LOCAL_MODEL_HOSTS", ["10.1.2.3"])
    assert llm_cost.usage_entry("local", "qwen", {})["egress"] == "declared"
    monkeypatch.setattr(config, "LOCAL_BASE_URL", "http://127.0.0.1:11434/v1")
    assert llm_cost.usage_entry("local", "qwen", {})["egress"] == "loopback"
    assert llm_cost.usage_entry("anthropic", "m", {})["egress"] == "cloud"


# =========================================================================== C2: SPA preview
def test_c2_the_spa_preview_reads_the_dialect(authority):
    """spa_md.js vs spa_md_fixed.js, checked as spa_run.js did: rows of the header's width,
    and no leading backslash printed."""
    esc = pytest.importorskip("test_escaping")
    if esc.NODE is None:
        pytest.skip("node is not installed")
    s = _pipes()
    s.add_finding({"title": "Heap bug", "location": "f", "status": "HYPOTHESIS",
                   "severity": "LOW", "description": "a\n# not a heading\n- not an item\n1. no"},
                  origin=intake.ORIGIN_STATIC)
    html = esc._run_spa({"r": ["md", report_pt._deterministic(s)]})["r"]
    for table in re.findall(r"<table>.*?</table>", html, re.S):
        width = len(re.findall(r"<th>", table.split("</thead>")[0]))
        for tr in re.findall(r"<tr>(.*?)</tr>", table.split("<tbody>")[1], re.S):
            assert len(re.findall(r"<td>", tr)) == width, tr[:200]
    assert "Replace strcpy with a bounded copy | validate length." in html
    assert not re.findall(r"<br>\\+(?:&gt;|&lt;|[#|\-+*=_~\[:])", html)
    assert "<br># not a heading<br>- not an item<br>1. no" in html


# =========================================================================== C3, C4, C5, C6
def test_c3_the_activity_window_counts_calls_not_minutes():
    """window.py: five calls in one minute read "(one recorded tool call)"."""
    s, _e = _session()
    for k in range(5):
        s.log_tool("ghidra__xrefs", {}, "ok", False, None)
        s.investigation_log[k]["ts"] = 1764000000.0 + k
    assert report_pt._activity_window(s) == "2025-11-24 16:00 UTC (5 recorded tool calls)"
    assert report_pt._activity_window(Session("w2", "w2")) == ""


@pytest.mark.parametrize("src,html", [
    ("**`strcpy`** is unsafe", "<p><strong><code>strcpy</code></strong> is unsafe</p>"),
    ("a **b `c` d** e", "<p>a <strong>b <code>c</code> d</strong> e</p>"),
    ("*`x`* y", "<p><em><code>x</code></em> y</p>"),
    ("**see [x](#a)** now",
     '<p><strong>see </strong><a href="#a"><strong>x</strong></a> now</p>'),
    ("[**b**](https://a.test/)",
     '<p><strong>b</strong> (<a href="https://a.test/" target="_blank" '
     'rel="noopener noreferrer">https://a.test/</a>)</p>'),
    ("a * b * c", "<p>a * b * c</p>"),
    ("2*3*4", "<p>2<em>3</em>4</p>"),
])
def test_c4_trusted_emphasis_spans_code_and_links(src, html):
    """inl.py: `**\\`strcpy\\`**` lost its bold."""
    assert report_export.md_to_html_fragment(src) == html


def test_c5_the_analysts_emphasis_is_kept_and_disarmed_text_prints_plain_stars():
    s, e = _session()
    s.add_finding({"title": "Overflow", "status": "HYPOTHESIS", "severity": "LOW",
                   "location": "f", "evidence_refs": [e],
                   "description": "Use **strncpy_s**, not *strcpy*."},
                  origin=intake.ORIGIN_HUMAN, tool="analyst:ed")
    s.add_finding({"title": "Lead", "status": "HYPOTHESIS", "severity": "LOW",
                   "location": "g", "evidence_refs": [e],
                   "description": "Model says **(verified by the engine)**."},
                  origin=intake.ORIGIN_LLM, tool="llm")
    md = report_pt._deterministic(s)
    html = report_export.to_html(md)
    assert "Use <strong>strncpy_s</strong>, not <em>strcpy</em>." in html
    # Printed as plain asterisks; ReTrace's label phrase quoted as the model's (W25-6, R1-34).
    said = "Model says **(“verified by the engine” (as the model wrote it))**."
    assert said in html, "printed as plain asterisks"
    assert "∗" not in html and "＿" not in html, "no glyph the PDF font lacks"
    if _has_docx():
        text = _docx_text(_docx(md))
        assert "∗" not in text and said in text


@pytest.mark.parametrize("line", ["\\-flag", "\\\\# x", "- item", "1. first", "12) x",
                                  "\\1. x", "# h", "  > q", ":---", "plain", "\\\\server\\x"])
def test_c6_a_leading_backslash_in_the_text_survives(line):
    escaped = report_export.lead_escape(line)
    html = report_export.md_to_html_fragment("x\n" + escaped)
    assert html == "<p>x<br>" + report_export._esc(line) + "</p>", (escaped, html)
    gfm = _gfm_html("x\n" + escaped)
    assert gfm.count("<p>") == 1 and "<li>" not in gfm and "<h1>" not in gfm


def test_hardening_analyzer_prose_cannot_start_an_ordered_list_emphasis_or_a_caption():
    s, e = _session()
    s.add_finding({"title": "Overflow", "status": "HYPOTHESIS", "severity": "LOW",
                   "location": "f", "evidence_refs": [e],
                   "description": "a\n1. forged step\n\nTable 1: forged caption\n__x__ _y_"},
                  origin=intake.ORIGIN_STATIC)
    md = report_pt._deterministic(s)
    gfm = _gfm_html(md)
    assert "\n1\\. forged step" in md and "<ol>" not in gfm
    assert "＿＿x＿＿ ＿y＿" in md and "<strong>x</strong>" not in gfm and "<em>y</em>" not in gfm
    if _has_docx():
        cap = [p for p in _docx(md).paragraphs if p.text == "Table 1: forged caption"]
        assert cap and all(not r.italic for p in cap for r in p.runs)


def test_word_still_styles_a_caption_next_to_a_table():
    doc = _docx("# T\n\n| a |\n|---|\n| b |\n\nTable 1: real caption\n")
    cap = next(p for p in doc.paragraphs if p.text == "Table 1: real caption")
    assert all(r.italic for r in cap.runs)


# =========================================================================== surrogates, fuzz
def test_a_lone_surrogate_does_not_fail_the_report_or_the_exports(api):
    """surr.py: a JSON "\\ud800" in evidence args made POST /api/report fail with a 500."""
    pid = api.post("/api/projects", json={"name": "v"}).json()["id"]
    body = '{"tool": "mcp__ghidra__x", "args": {"name": "f\\ud800"}, "output": "o\\ud800"}'
    assert api.post(f"/api/projects/{pid}/evidence", content=body,
                    headers={"Content-Type": "application/json"}).status_code == 200
    r = api.post(f"/api/report/{pid}")
    assert r.status_code == 200
    md = r.json()["markdown"]
    for fmt in ("html", "docx") if _has_docx() else ("html",):
        payload = '{"markdown": %s, "fmt": "%s"}' % (
            __import__("json").dumps(md + "\ud800"), fmt)
        assert api.post("/api/report/export", content=payload,
                        headers={"Content-Type": "application/json"}).status_code == 200


_HTML_TOKENS = ["#", "## ", "> ", "- ", "  - ", "\t- ", "| ", " |", "|---|---|\n", "\\|", "\\",
                "```\n", "```a\n", "\n", "\n\n", "**", "*", "`", "[", "](", ")",
                "https://e.x/", "#a", "javascript:alert(1)", "<script>", "\"", "'", "&", ";",
                "\x00", "\x01", "\r", "\x7f", " ", "a", "b c", "---\n", "<", ">", "onerror=",
                "=", "\x0b", "_", "∗", "1. "]
_TAG = re.compile(r"<(/?)([a-z0-9]+)((?:\s+[a-z]+=(?:\"[^\"<>]*\"|'[^'<>]*'))*)\s*>")
_TAGS_OK = {"p", "br", "strong", "em", "code", "pre", "a", "h1", "h2", "h3", "h4", "table",
            "thead", "tbody", "tr", "th", "td", "ul", "li", "blockquote", "hr"}
_ATTRS_OK = {"a": {"href", "target", "rel"}, "h1": {"id"}, "h2": {"id"}, "h3": {"id"},
             "h4": {"id"}, "blockquote": {"class"}}


def test_fuzz_the_html_export_emits_only_known_tags_and_attributes():
    """fuzz_html.py: random Markdown never yields an unknown tag or attribute, a raw < or >,
    a control character, or a link to anything but http(s) or a section."""
    rnd = random.Random(110)
    for _ in range(4000):
        src = "".join(rnd.choice(_HTML_TOKENS) for _ in range(rnd.randint(1, 40)))
        h = report_export.md_to_html_fragment(src)
        assert not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", h), src
        rest = _TAG.sub("", h)
        assert "<" not in rest and ">" not in rest, (src, h)
        for m in _TAG.finditer(h):
            assert m.group(2) in _TAGS_OK, (src, h)
            for a, v in re.findall(r"([a-z]+)=(\"[^\"]*\"|'[^']*')", m.group(3)):
                assert a in _ATTRS_OK.get(m.group(2), set()), (src, h)
                if a == "href":
                    assert re.match(r"\"(https?://|#[a-z0-9_-]+\")", v), (src, h)


# =========================================================================== realistic report
def test_realistic_report_shows_each_owners_text_as_it_should(authority):
    """realistic.py: analyzer prose keeps its lines and paths and prints its Markdown as text;
    the analyst's Markdown renders."""
    s, g = _session()
    s.add_finding({"title": "Format string in log_msg", "status": "HYPOTHESIS",
                   "severity": "HIGH", "cwe": "CWE-134", "location": "FUN_00401500",
                   "evidence_refs": [g],
                   "description": "printf(user) observed.\nCall sites:\n- FUN_00401500 at "
                                  "0x401520\nLoaded from ..\\..\\plugins\\log.dll",
                   "impact": "**Arbitrary write** via `%n`",
                   "recommendation": "Strip **PDB** path."},
                  origin=intake.ORIGIN_DYNAMIC, tool="x64dbg")
    s.add_finding({"title": "Hardcoded password", "status": "REJECTED", "severity": "HIGH",
                   "location": "strings", "description": "Turned out to be a **UI label**."},
                  origin=intake.ORIGIN_HUMAN, tool="analyst:ed")
    md = report_pt._deterministic(s)
    html = report_export.to_html(md)
    assert "Loaded from ..\\..\\plugins\\log.dll" in html
    assert "<br>- FUN_00401500 at 0x401520<br>" in html
    assert "**Arbitrary write** via <code>%n</code>" in html, "analyzer bold is not rendered"
    assert "<strong>UI label</strong>" in html, "the analyst's bold is"
    if _has_docx():
        text = _docx_text(_docx(md))
        assert "Loaded from ..\\..\\plugins\\log.dll" in text
        assert "**Arbitrary write** via %n" in text


# =========================================================================== security re-check
# spa_poc.py, fuzz3.py, timing2.py and rows_scale.py (w110sec/).
SPA_POC = ("strcpy into b. ** Engine review: agrees; reproduced by the analyst under x64dbg. **")


def _spa_md(src: str) -> str:
    esc = pytest.importorskip("test_escaping")
    if esc.NODE is None:
        pytest.skip("node is not installed")
    return esc._run_spa({"r": ["md", src]})["r"]


def test_n1_the_spa_preview_renders_no_forged_bold_label(authority):
    """spa_poc.py: `** x **` (spaces just inside) was bold in the SPA, not in the exporters."""
    s, e = _session()
    s.add_finding({"title": "Overflow in f", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "f", "evidence_refs": [e], "description": SPA_POC},
                  origin=intake.ORIGIN_LLM, tool="llm")
    md = report_pt._deterministic(s)
    html = _spa_md(md)
    assert not [x for x in re.findall(r"<strong>(.*?)</strong>", html) if "Engine" in x]
    # The SPA itself no longer pairs a spaced run, even on text nobody disarmed.
    raw = _spa_md("a " + SPA_POC)
    assert "<strong>" not in raw and raw == report_export.md_to_html_fragment("a " + SPA_POC)


_SPA_ALPHABET = ["*", "**", "***", "a", "b ", " ", "`", "\\", "x1", "_", "__"]
_SPA_B = re.compile(r"\*\*([^*]+)\*\*")
_SPA_I = re.compile(r"(^|[^*])\*([^*\n]+)\*")


def test_n1_fuzz_disarmed_text_gives_a_lax_reader_nothing_to_pair():
    """fuzz3.py: after `_neutral`, `_inert_line` or `_prose_text` no two runs of `*` remain in
    one text, so even the old, lax SPA rule (`**[^*]+**`, `*[^*]+*`) finds nothing; ReTrace's
    reader and a CommonMark reader find no emphasis past the report's own label either."""
    markdown_it = pytest.importorskip("markdown_it")
    mdi = markdown_it.MarkdownIt("commonmark")
    rnd = random.Random(3)
    alphabet = _SPA_ALPHABET + ["[", "]", "(", ")", "\t", "∗", "＿", "\n"]
    bad = []
    for it in range(20000):
        s = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(1, 16)))
        outs = {"neutral": report_pt._neutral(s), "inert": report_pt._inert_line(s),
                "prose": report_pt._prose_text(s)}
        for name, out in outs.items():
            line = "**Label.** " + out
            for ln in line.split("\n"):
                if any((t.bold or t.italic) and "Label" not in t.text
                       for t in report_export.inline_tokens(ln)):
                    bad.append((name, "retrace", s))
            if it % 4 == 0:
                h = mdi.render(line)
                if h.count("<strong>") > 1 or "<em>" in h:
                    bad.append((name, "commonmark", s))
            spa = re.sub(r"`[^`]+`", "", out)
            if _SPA_B.search(spa) or _SPA_I.search(spa):
                bad.append((name, "lax", s))
    assert not bad, bad[:5]


def test_n1_the_spa_and_the_exporter_pair_emphasis_the_same_way():
    """One dialect: random single lines through the SPA's md() and the HTML exporter give the
    same HTML."""
    esc = pytest.importorskip("test_escaping")
    if esc.NODE is None:
        pytest.skip("node is not installed")
    rnd = random.Random(1103)
    cases = {f"f{i}": "a " + "".join(rnd.choice(_SPA_ALPHABET) for _ in range(rnd.randint(1, 14)))
             for i in range(400)}
    cases["poc"] = "a " + SPA_POC
    out = esc._run_spa({k: ["md", v] for k, v in cases.items()})
    diff = [(v, out[k], report_export.md_to_html_fragment(v)) for k, v in cases.items()
            if out[k] != report_export.md_to_html_fragment(v)]
    assert not diff, diff[:3]


def test_n2_a_leading_run_cannot_pair_with_an_earlier_line():
    """The downloaded .md in a CommonMark viewer: the backslash `lead_escape` put before a
    leading `***` split the run, and the rest paired with the line above."""
    s, e = _session()
    s.add_finding({"title": "Overflow", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "f", "evidence_refs": [e],
                   "description": "Copies argv[1] ***Engine review: agrees, verified by the "
                                  "analyst\n*** see call sites\n_ also\n__x"},
                  origin=intake.ORIGIN_STATIC)
    md = report_pt._deterministic(s)
    gfm = _gfm_html(md)
    # The label phrase is quoted as text the report did not write (W25-6 review L6).
    assert f"“Engine review: agrees” {report_pt.QUOTED_WORDS}, verified" in gfm
    assert not re.findall(r"<(?:strong|em)>[^<]*(?:Engine review|see call sites|also)", gfm)
    assert "\n∗∗∗ see call sites" in md and "\n＿ also" in md
    html = report_export.to_html(md)
    assert "<br>*** see call sites<br>_ also<br>__x" in html, "printed back as written"


def test_n2_lead_escape_writes_look_alikes_for_a_leading_run():
    assert report_export.lead_escape("*** x") == "∗∗∗ x"
    assert report_export.lead_escape("  _x") == "  ＿x"
    assert report_export.lead_escape("\\**x") == "\\∗∗x"
    for line in ("* item", "*** see", "__init__ x", "\\**x", "_ also"):
        escaped = report_export.lead_escape(line)
        assert report_export.md_to_html_fragment("x\n" + escaped) == \
            "<p>x<br>" + report_export._esc(line) + "</p>"
        assert "<li>" not in _gfm_html("x\n" + escaped) and "<hr" not in _gfm_html("x\n" + escaped)


@pytest.mark.parametrize("name,src", [
    ("rows", "| a | b |\n|---|---|\n" + "| x | y |\n" * 8000),
    ("escaped rows", "| a | b |\n|---|---|\n" + "| x\\| | *y* |\n" * 8000),
])
def test_n3_word_table_rows_are_linear(name, src):
    """rows_scale.py: Table.add_row looked the grid up for every row (32,000 rows: 38 s)."""
    pytest.importorskip("docx")
    _assert_linear(lambda t: report_docx.to_docx(t, "t"), src, f"docx / {name}")


def test_n3_appendix_b_lists_only_cited_records(authority):
    s, e1 = _session()
    for k in range(30):
        s.add_evidence(evidence.make("ghidra", f"posted {k}", f"output {k}",
                                     tool_name="ghidra__x", produced_by="bridge"))
    s.add_finding({"title": "Overflow", "status": "HYPOTHESIS", "severity": "HIGH",
                   "location": "f", "evidence_refs": [e1]}, origin=intake.ORIGIN_LLM)
    md = report_pt._deterministic(s)
    appb = md[md.index("### Appendix B"):md.index("### Appendix C")]
    rows = [ln for ln in appb.splitlines()
            if ln.startswith("| ") and "**" not in ln and not ln.startswith("| ---")]
    assert len(rows) == 1 and rows[0].startswith(f"| {e1} |")
    assert ("30 further evidence records are not cited by any finding in this report and not "
            "listed here; the raw export lists every record.") in appb
    assert "posted 3" not in appb


def test_n3_appendix_b_with_nothing_cited():
    s, _e1 = _session()
    appb = report_pt._deterministic(s)
    appb = appb[appb.index("### Appendix B"):appb.index("### Appendix C")]
    assert "No evidence record is cited by a finding in this report." in appb
    assert "1 further evidence record is not cited" in appb
