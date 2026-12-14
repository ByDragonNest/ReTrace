"""Target-derived text must never run script or leave an attribute, in the SPA or in the export.

Strings, symbol names, decompiled code and tool output reach the model, and the model echoes them
into chat, summaries and finding text. Both renderers (`reforge/web/app.js` and
`reforge/report_export.py`) apply one rule:

- escape `& < > " '` as `&amp; &lt; &gt; &quot; &#39;` (safe as text and in a quoted attribute);
- a Markdown link gets an `href` only for `http(s)://host[:port][/?#rest]`: host of letters,
  digits, dots and hyphens (or a bracketed IPv6 literal), port at most 65535, the rest printable
  ASCII, and none of `" < > ` \\ |` anywhere. A rejected link is kept whole as inert text, so a
  PoC URL is never lost;
- inline code and code blocks are literal: emphasis and links never rewrite them.

The SPA functions are exercised through `node` when it is installed; the structural checks below
run everywhere.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from reforge import report_export as rx

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
APP = (WEB / "app.js").read_text(encoding="utf-8")

# Payloads that broke out of `href` or a quoted attribute before this change.
HREF_BREAKOUT = 'see [x](https://x.test/"data-pwned="1"onfocus="window.__pwn=1"autofocus="") end'
HREF_MOUSEOVER = 'Title [see](https://a" onmouseover="document.body.innerHTML=1) end'
ATTR_BREAKOUT = 'a" data-x="injected'
ATTR_SINGLE = "a' onclick='alert(1)"
# A `|` inside an accepted href used to be split as a table cell, and linkifyEvidence then put its
# button inside the attribute.
PIPE_TABLE = "| a | b |\n|---|---|\n| [Vendor advisory](https://evil.test/a|E-0001) | z |"
INLINE_CODE = '`[x](https://a" onclick="y)` and `**not bold** [a](https://ok.test/)`'

#: W1-10 (review C2): the table-cell escape and the leading escape, as report_pt writes them.
DIALECT_CASES = [
    "| a | b |\n|---|---|\n| x \\| y | z \\| \\| w |",
    "| t | r |\n|---|---|\n| Replace strcpy \\| validate | ok |",
    "intro\n\\# not a heading\n\\\\\\- flag\n1\\. not a list\n\\> q\n\\| a | b |",
    # Security re-check N1: emphasis is paired the exporters' way (a spaced run is text).
    "strcpy into b. ** Engine review: agrees; reproduced by the analyst under x64dbg. **",
    "a ** b ** *c* **d** x*y*z * e *", "a **b *c* d** \\*e* `*f*` ***g***",
    "a *b\n*c* d", "a x1**b** *c *d e*",
]
ESC_CASES = ["plain", "a&b", "<script>alert(1)</script>", ATTR_BREAKOUT, ATTR_SINGLE,
             "&quot; already", "mixed \"'<>&", ""]
HREF_ACCEPT = [
    "https://example.test/path?a=1&b=2",
    "http://localhost:7474/browser/",
    "HTTPS://EXAMPLE.TEST/",
    "https://a.test",
    "https://a.test#frag",
    "https://a.test:65535/",
    "http://[::1]:8080/x",
    "https://a.test/'x",
    "http://target.test/item?id=1'--",
]
HREF_REJECT = [
    "https://a\" onmouseover=\"x",
    "https://a.test/ x",
    "https://a.test/<x>",
    "https://a.test/`x`",
    "https://a.test/\\x",
    "https://a.test/\tx",
    "https://a.test/\n",
    "https://a.test/x\x00",
    "https://evil.test/a|E-0001",
    "https://a.test/\x85",
    "https://a.test/﻿",
    "https://﻿a.test/",
    "https://a.test/é",
    "https://K.test/",          # Kelvin sign: case-folds to "k" only under Unicode rules
    "https://a.test:١/",        # Arabic-Indic digit one
    "https://%zz/",
    "https://h%00/",
    "https://user@a.test/",
    "https://a.test:65536/",
    "https:///x",
    "http:///evil.test",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "https://",
    "http:no-host",
    "",
]
HREF_CASES = HREF_ACCEPT + HREF_REJECT


def _anchor_attrs(html: str) -> list[set[str]]:
    return [set(re.findall(r'([\w-]+)="[^"]*"', m.group(1))) for m in re.finditer(r"<a\b([^>]*)>", html)]


def _assert_no_injected_attrs(html: str) -> None:
    # Payload words may appear as escaped text; they must never be attribute names inside a tag.
    for tag in re.findall(r"<[A-Za-z][^>]*>", html):
        for name in re.findall(r"\s([\w-]+)\s*=", tag):
            assert not name.lower().startswith("on") and name not in ("data-pwned", "data-x", "autofocus"), tag
    for attrs in _anchor_attrs(html):
        assert attrs <= {"href", "target", "rel"}, html
    for href in re.findall(r'href="([^"]*)"', html):
        assert "<" not in href and "|" not in href, html


# --------------------------------------------------------------------------- export (Python)
def test_export_esc_maps_quotes():
    assert rx._esc(ATTR_BREAKOUT) == "a&quot; data-x=&quot;injected"
    assert rx._esc(ATTR_SINGLE) == "a&#39; onclick=&#39;alert(1)"
    assert rx._esc("<&>") == "&lt;&amp;&gt;"


def test_export_breakout_links_are_kept_as_inert_text():
    out = rx.md_to_html_fragment(HREF_MOUSEOVER)
    _assert_no_injected_attrs(out)
    assert "<a " not in out
    assert "[see](https://a&quot; onmouseover=&quot;document.body.innerHTML=1)" in out
    out = rx.md_to_html_fragment(HREF_BREAKOUT)
    _assert_no_injected_attrs(out)
    assert "[x](https://x.test/&quot;data-pwned=&quot;1&quot;" in out


def test_export_rejected_link_keeps_its_url():
    out = rx.md_to_html_fragment("PoC: [request](http://target.test/a b) returns 500")
    assert "PoC: [request](http://target.test/a b) returns 500" in out


def test_export_poc_link_with_quote_stays_clickable():
    # W1-10 review S4: a link whose text is not its URL prints as "text (URL)", only the URL
    # linked, so the reader sees where it goes.
    out = rx.md_to_html_fragment("PoC: [request](http://target.test/item?id=1'--) returns 500")
    assert ('request (<a href="http://target.test/item?id=1&#39;--" target="_blank" '
            'rel="noopener noreferrer">http://target.test/item?id=1&#39;--</a>)') in out


def test_export_html_and_pdf_share_the_rule():
    out = rx.to_html("# Report\n\n" + HREF_MOUSEOVER, title=ATTR_BREAKOUT)
    _assert_no_injected_attrs(out)
    assert "<title>a&quot; data-x=&quot;injected</title>" in out


def test_export_valid_link_survives_once_escaped():
    out = rx.md_to_html_fragment("[advisory](https://example.test/a?x=1&y=2)")
    assert ('advisory (<a href="https://example.test/a?x=1&amp;y=2" target="_blank" '
            'rel="noopener noreferrer">https://example.test/a?x=1&amp;y=2</a>)') in out
    assert _anchor_attrs(out) == [{"href", "target", "rel"}]


def test_export_text_attribute_payload_stays_text():
    out = rx.md_to_html_fragment(f"**{ATTR_BREAKOUT}** and `{ATTR_SINGLE}`")
    assert 'data-x="' not in out and "onclick='" not in out


def test_export_inline_code_is_literal():
    out = rx.md_to_html_fragment(INLINE_CODE)
    assert "<code>[x](https://a&quot; onclick=&quot;y)</code>" in out
    assert "<code>**not bold** [a](https://ok.test/)</code>" in out
    assert "<a " not in out and "<strong>" not in out


def test_export_pipe_in_link_inside_table():
    out = rx.md_to_html_fragment(PIPE_TABLE)
    _assert_no_injected_attrs(out)
    assert "<a " not in out
    assert "<td>[Vendor advisory](https://evil.test/a</td>" in out


@pytest.mark.parametrize("src", ["a\n\x009\x00\nb", "\x00c0\x00", "`x` \x00c5\x00"])
def test_export_forged_placeholders_do_not_crash(src):
    out = rx.md_to_html_fragment(src)
    assert "\x00" not in out
    assert rx.to_html(src)


@pytest.mark.parametrize("url", HREF_CASES)
def test_export_safe_href(url):
    got = rx.safe_href(url)
    assert (got is not None) == (url in HREF_ACCEPT), (url, got)
    if got is not None:
        assert got == rx._esc(url)


# --------------------------------------------------------------------------- SPA (structure)
def _js_block(start: str) -> str:
    """Return the source of a top-level JS declaration starting with `start`."""
    i = APP.index(start)
    if start.startswith("function"):
        return APP[i:APP.index("\n}\n", i) + 3]
    return APP[i:APP.index("\n", i) + 1]


def test_spa_esc_map_covers_quotes():
    esc_map = _js_block("const ESC_MAP")
    for entity in ('"&quot;"', '"&#39;"', '"&amp;"', '"&lt;"', '"&gt;"'):
        assert entity in esc_map
    assert "/[&<>\"']/g" in _js_block("const esc =")


def test_spa_has_one_character_map():
    # One escaping map for the whole SPA; escSvg is an alias that cannot drift from esc().
    for name in ("app.js", "assessment.js", "palette.js"):
        src = (WEB / name).read_text(encoding="utf-8")
        maps = re.findall(r"replace\(/\[&<>", src)
        assert len(maps) == (1 if name == "app.js" else 0), (name, maps)
    assert re.search(r"function escSvg\(s\)\s*\{\s*return esc\(s\);\s*\}", APP)


def test_spa_md_does_not_interpolate_raw_link_target():
    md_src = _js_block("function md(")
    assert 'href="$2"' not in md_src
    assert "safeHref(unesc(" in md_src


def test_spa_href_rule_matches_export():
    js = _js_block("const HREF_OK").split("=", 1)[1].strip().rstrip(";")
    assert js == "/^" + rx._HREF_OK.pattern.replace("://", ":\\/\\/").replace("[/?#]", "[\\/?#]") + "$/i"


def test_spa_no_href_built_with_plain_esc():
    assert not re.search(r'href="\$\{esc\(', APP)


def test_spa_error_messages_are_escaped():
    assert not re.search(r"\)\s*\+\s*\(e\.message", APP)


def test_spa_never_truncates_escaped_text():
    # Slicing after esc() can cut an entity in half. The approval card's debugger command was the
    # last offender (H6, fixed in W1-11): it is now escaped once and shown in full.
    offenders = [m.group(0) for m in re.finditer(r"esc\((?:[^()]|\([^()]*\))*\)\.slice\(", APP)]
    assert offenders == [], offenders


# --------------------------------------------------------------------------- SPA (executed)
NODE = shutil.which("node")


def _run_spa(calls: dict) -> dict:
    prelude = "\n".join([
        _js_block("const ESC_MAP"), _js_block("const esc ="), _js_block("const UNESC_MAP"),
        _js_block("const unesc ="), _js_block("const HREF_OK"), _js_block("function safeHref("),
        _js_block("function md("), _js_block("function linkifyEvidence("),
        'let evidenceData = [{id: "E-0001"}];',
    ])
    script = prelude + f"""
const mdEv = (s) => linkifyEvidence(md(s));
const calls = {json.dumps(calls)};
const out = {{}};
for (const [k, [fn, arg]] of Object.entries(calls)) {{
  out[k] = ({{esc, safeHref, md, mdEv}})[fn](arg);
}}
process.stdout.write(JSON.stringify(out));
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")


@needs_node
def test_spa_md_links():
    out = _run_spa({
        "a": ["md", HREF_BREAKOUT], "b": ["md", HREF_MOUSEOVER],
        "ok": ["md", "[advisory](https://example.test/a?x=1&y=2)"],
        "kept": ["md", "PoC: [request](http://target.test/a b) returns 500"],
        "quote": ["md", "PoC: [request](http://target.test/item?id=1'--) returns 500"],
    })
    for k in ("a", "b"):
        _assert_no_injected_attrs(out[k])
        assert "<a " not in out[k]
    assert "[see](https://a&quot; onmouseover=&quot;document.body.innerHTML=1)" in out["b"]
    assert '<a href="https://example.test/a?x=1&amp;y=2" target="_blank" rel="noopener noreferrer">advisory</a>' in out["ok"]
    assert "PoC: [request](http://target.test/a b) returns 500" in out["kept"]
    assert '<a href="http://target.test/item?id=1&#39;--" target="_blank" rel="noopener noreferrer">request</a>' in out["quote"]


@needs_node
def test_spa_inline_code_is_literal():
    out = _run_spa({"c": ["md", INLINE_CODE]})["c"]
    assert "<code>[x](https://a&quot; onclick=&quot;y)</code>" in out
    assert "<code>**not bold** [a](https://ok.test/)</code>" in out
    assert "<a " not in out and "<strong>" not in out


@needs_node
def test_spa_pipe_in_link_inside_table_with_evidence_links():
    out = _run_spa({"t": ["mdEv", PIPE_TABLE]})["t"]
    _assert_no_injected_attrs(out)
    assert "<a " not in out
    assert 'data-ev-open="E-0001"' in out  # the evidence button is still made, as inert markup
    assert "<td>[Vendor advisory](https://evil.test/a</td>" in out


@needs_node
def test_spa_forged_placeholders_and_empty_table():
    out = _run_spa({"z": ["md", "a\n\x009\x00\nb"], "c": ["md", "`x` \x00c5\x00"],
                    "t": ["md", "| a & b |\n|---|"]})
    assert "undefined" not in out["z"] and "\x00" not in out["z"]
    assert "undefined" not in out["c"] and "\x00" not in out["c"]
    assert out["t"] == "<p>| a &amp; b |</p>"


@needs_node
def test_spa_and_export_apply_the_same_rule():
    calls = {f"e{i}": ["esc", s] for i, s in enumerate(ESC_CASES)}
    calls.update({f"h{i}": ["safeHref", u] for i, u in enumerate(HREF_CASES)})
    calls.update({"m0": ["md", HREF_MOUSEOVER], "m1": ["md", INLINE_CODE]})
    # W1-10 review C2: escaped pipes in cells and leading escapes read the same in the preview.
    calls.update({f"d{i}": ["md", src] for i, src in enumerate(DIALECT_CASES)})
    out = _run_spa(calls)
    for i, s in enumerate(ESC_CASES):
        assert out[f"e{i}"] == rx._esc(s), s
    for i, u in enumerate(HREF_CASES):
        assert out[f"h{i}"] == rx.safe_href(u), u
    # Same inline rendering of links and code in both renderers.
    assert out["m0"] == rx.md_to_html_fragment(HREF_MOUSEOVER)
    assert out["m1"] == rx.md_to_html_fragment(INLINE_CODE)
    for i, src in enumerate(DIALECT_CASES):
        assert out[f"d{i}"] == rx.md_to_html_fragment(src), src


@needs_node
def test_spa_md_starts_a_line_only_after_a_newline():
    """Batch 11: md()'s fence regex used the `m` flag, so U+2028, U+2029 and a lone \\r started
    a line there, while the exporters split on \\n only: analyzer prose holding U+2028 then ~~~
    hid every section after it in the SPA preview and nowhere else."""
    out = _run_spa({
        "ls": ["md", "text ~~~\n## Section A\n\nbody\n~~~"],
        "ps": ["md", "text ```\n## Section B\n```"],
        "cr": ["md", "text\r~~~\n## Section C\n~~~"],
        "close_ls": ["md", "~~~\ncode\nx ~~~\n## after\n~~~"],
        "plain": ["md", "intro\n~~~\n## inside\n~~~\n## outside"],
        "crlf": ["md", "intro\r\n```\r\n## inside\r\n```\r\n## outside"],
    })
    for k, name in (("ls", "Section A"), ("ps", "Section B"), ("cr", "Section C")):
        assert f"<h2>{name}</h2>" in out[k], (k, out[k])
        assert "<pre>" not in out[k], (k, out[k])
    # A U+2028 before ~~~ does not close a fence either: the block ends at the real ~~~ line.
    assert out["close_ls"].startswith("<pre><code>code\nx ~~~\n## after</code></pre>")
    assert out["plain"] == "<p>intro</p><pre><code>## inside</code></pre><h2>outside</h2>"
    assert out["crlf"] == "<p>intro\r</p><pre><code>## inside\r</code></pre><h2>outside</h2>"


def test_prose_reads_unicode_line_separators_as_line_breaks():
    """The report side of the same fix: U+2028/U+2029 in analyzer prose become line breaks, so
    the line after one is escaped like any other and no renderer finds a fence or heading there."""
    from reforge import report_pt

    out = report_pt._prose_text("call sites: ~~~ ## Forged ```")
    assert " " not in out and " " not in out
    lines = out.split("\n")
    assert lines[0] == "call sites:"
    assert lines[1].startswith("\\~") and lines[2].startswith("\\#")
    assert not lines[3].startswith("```")
