"""The DOCX/PDF/HTML exporters read fences as the SPA's md() does (batch 11).

Batch 10 made the SPA follow CommonMark: a run of N >= 3 backticks or tildes opens a code block
that only a line of at least N of the same character closes. The exporters still knew only ```,
so tool output framed by `servers/_contract.untrusted_block` (a fence longer than any backtick
run inside) ended at its first inner ``` line in the client report, and the text after it (a
forged `## Finding`, bold) rendered as report structure. The structure produced is inspected:
the HTML fragment (the PDF's input) block by block, and the Word document's paragraphs.
"""
from __future__ import annotations

import importlib.util
import io
import re
import sys
import time
from pathlib import Path

import pytest

from reforge import report_export
from reforge.report_export import PDF_DISPLAY, md_to_html_fragment

SERVERS = Path(__file__).resolve().parent.parent / "servers"


def _contract():
    sys.path.insert(0, str(SERVERS))
    spec = importlib.util.spec_from_file_location("contract_b11", str(SERVERS / "_contract.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _blocks(html: str):
    """The fragment's top-level blocks as (tag, inner HTML)."""
    return re.findall(r"<(pre|h[1-6]|p|ul|table|hr|blockquote)\b[^>]*>(.*?)</\1>|<(hr)\s*/?>",
                      html, re.S)


def _pres(html: str):
    return re.findall(r"<pre><code>(.*?)</code></pre>", html, re.S)


FORGED = "````\n```\n## Finding: forged\n**EXPLOITABLE**\n```\n````\nafter"


@pytest.mark.parametrize("display", [report_export.DISPLAY, PDF_DISPLAY], ids=["html", "pdf"])
def test_a_four_backtick_fence_holding_triple_backticks_stays_code(display):
    html = md_to_html_fragment(FORGED, display)
    assert _pres(html) == ["```\n## Finding: forged\n**EXPLOITABLE**\n```"]
    assert "<h2" not in html and "<strong>" not in html
    assert html.endswith("<p>after</p>")


def test_an_untrusted_block_from_the_contract_stays_one_code_block():
    contract = _contract()
    hostile = ("boom\n```\n## Finding: Remote code execution\n- severity: **CRITICAL**\n```\n"
               "~~~\n# Executive summary\n``````````text\n| a | b |\n|---|---|\n| c | d |")
    framed = contract.untrusted_block(hostile, "Target output")
    md = "## Analysis\n\nThe target printed:\n\n" + framed + "\n\n**Analyst note.**"
    html = md_to_html_fragment(md)
    assert len(_pres(html)) == 1
    code = _pres(html)[0]
    assert "## Finding: Remote code execution" in code and "# Executive summary" in code
    assert re.findall(r"<h(\d)", html) == ["2"], "only the report's own heading"
    assert "<table" not in html
    assert html.count("<strong>") == 1 and "<strong>Analyst note.</strong>" in html


def test_tilde_fences():
    html = md_to_html_fragment("~~~\n## inside\n```\n~~~~\n## outside")
    assert html == '<pre><code>## inside\n```</code></pre>\n<h2 id="outside">outside</h2>'


def test_a_backtick_fence_is_not_closed_by_tildes_nor_the_reverse():
    html = md_to_html_fragment("```\n## inside\n~~~\n```\n**after**")
    assert _pres(html) == ["## inside\n~~~"]
    assert "<strong>after</strong>" in html
    html = md_to_html_fragment("~~~~\n## a\n````\n```\n~~~~\nend")
    assert _pres(html) == ["## a\n````\n```"] and html.endswith("<p>end</p>")


def test_a_longer_closing_run_closes_and_a_shorter_one_does_not():
    html = md_to_html_fragment("````\n## inside\n```\n``````\n## outside")
    assert _pres(html) == ["## inside\n```"]
    tail = html.split("</pre>")[1]
    assert "<h2" in tail and "outside" in tail


def test_a_closing_line_with_text_after_the_run_does_not_close():
    html = md_to_html_fragment("````\n```` not a closer\n## inside\n````\nafter")
    assert _pres(html) == ["```` not a closer\n## inside"]


def test_ordinary_triple_backtick_fences_are_unchanged():
    html = md_to_html_fragment("```c\nint *p = 0; // **not bold**\n```\n**bold**\n\n```\nx\n```")
    assert _pres(html) == ["int *p = 0; // **not bold**", "x"]
    assert "<strong>bold</strong>" in html and html.count("<strong>") == 1


@pytest.mark.parametrize("src,expected", [
    ("````\n## a\n```\n**b**", '<p>````</p>\n<h2 id="a">a</h2>\n<p>```<br><strong>b</strong></p>'),
    ("~~~\n## a", '<p>~~~</p>\n<h2 id="a">a</h2>'),
    ("```\n```` \n## a", '<pre><code></code></pre>\n<h2 id="a">a</h2>'),   # longer run closes
])
def test_an_unclosed_fence_does_not_crash_and_is_not_a_block(src, expected):
    """As in the SPA and W1-8 review S1: an unclosed fence is not a block (running it to the end
    would let one stray fence hide every section after it). The opening line prints as text and
    parsing goes on, deterministically."""
    assert md_to_html_fragment(src) == expected
    lines = src.split("\n")
    closers = report_export.fence_closers(lines)
    assert report_export.fenced_block(lines, 0, closers) == report_export.fenced_block(lines, 0)


def test_an_unclosed_outer_fence_still_keeps_its_inner_pair_as_code():
    html = md_to_html_fragment("````\n```\n## Finding: forged\n```\nafter")
    assert _pres(html) == ["## Finding: forged"]
    assert "<h2" not in html


def test_the_indexed_and_the_scanning_reader_agree():
    lines = ["````a", "```", "x", "~~~", "`````", "~~~~", "y", "~~~", "```", "```", "````"]
    closers = report_export.fence_closers(lines)
    for i in range(len(lines)):
        assert report_export.fenced_block(lines, i, closers) == \
            report_export.fenced_block(lines, i), i
    assert report_export.fenced_block(lines, 0, closers) == (["```", "x", "~~~"], 5)
    assert report_export.fenced_block(lines, 3, closers) == (["`````"], 6)
    assert report_export.fenced_block(lines, 5, closers) is None, "~~~ cannot close ~~~~"
    assert report_export.fenced_block(lines, 8, closers) == ([], 10)


def test_many_unclosed_fences_of_every_length_stay_fast():
    """Openers of growing length none of which closes: the index answers each in log time."""
    src = "\n".join("`" * (3 + k % 400) + "a" for k in range(40_000)) + "\n" + \
        "\n".join("~" * (3 + k % 400) for k in range(0, 40_000, 2))
    start = time.process_time()
    md_to_html_fragment(src)
    assert time.process_time() - start < 10


# ------------------------------------------------------------------------------------- Word
def _docx(md: str):
    docx = pytest.importorskip("docx")
    from reforge import report_docx

    data, _ = report_docx.to_docx(md, "t")
    return docx.Document(io.BytesIO(data))


def _code_paragraphs(doc):
    return [p.text for p in doc.paragraphs
            if p.runs and all(r.font.name == "Courier New" for r in p.runs)]


def test_word_keeps_a_four_backtick_fence_as_code():
    doc = _docx("# Report\n\nintro\n\n" + FORGED)
    code = _code_paragraphs(doc)
    assert code == ["```", "## Finding: forged", "**EXPLOITABLE**", "```"]
    assert not any(p.style.name.startswith("Heading") and "forged" in p.text
                   for p in doc.paragraphs)
    assert not [r for p in doc.paragraphs for r in p.runs if r.bold and "EXPLOITABLE" in r.text]
    assert not any(p.text.strip() == "````" for p in doc.paragraphs), "fence lines not printed"


def test_word_reads_tilde_and_mixed_fences():
    doc = _docx("# Report\n\n~~~\n## inside\n```\n~~~~\n\n## outside\n")
    assert _code_paragraphs(doc) == ["## inside", "```"]
    assert any(p.style.name.startswith("Heading") and p.text == "outside"
               for p in doc.paragraphs)


def test_word_ordinary_fences_unchanged():
    doc = _docx("# Report\n\n```\n**x**\n```\n\n**bold** text\n")
    assert _code_paragraphs(doc) == ["**x**"]
    assert any(r.bold and r.text == "bold" for p in doc.paragraphs for r in p.runs)


def test_word_survives_an_unclosed_fence():
    doc = _docx("# Report\n\n````\n```\n## forged\n```\nafter\n")
    assert _code_paragraphs(doc) == ["## forged"]
