"""Target-derived text must never run script or leave an attribute, in the SPA or in the export.

Strings, symbol names, decompiled code and tool output reach the model, and the model echoes them
into chat, summaries and finding text. Both renderers (`reforge/web/app.js` and
`reforge/report_export.py`) apply one rule:

- escape `& < > " '` as `&amp; &lt; &gt; &quot; &#39;` (safe as text and in a quoted attribute);
- a Markdown link gets an `href` only for an absolute http(s) URL with a host and no whitespace,
  quotes, angle brackets, backticks, backslashes or control characters; otherwise only the link
  text is rendered.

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
APP = (ROOT / "reforge" / "web" / "app.js").read_text(encoding="utf-8")

# Payloads that broke out of `href` or a quoted attribute before this change.
HREF_BREAKOUT = 'see [x](https://x.test/"data-pwned="1"onfocus="window.__pwn=1"autofocus="") end'
HREF_MOUSEOVER = 'Title [see](https://a" onmouseover="document.body.innerHTML=1) end'
ATTR_BREAKOUT = 'a" data-x="injected'
ATTR_SINGLE = "a' onclick='alert(1)"

ESC_CASES = ["plain", "a&b", "<script>alert(1)</script>", ATTR_BREAKOUT, ATTR_SINGLE,
             "&quot; already", "mixed \"'<>&", ""]
HREF_CASES = [
    "https://example.test/path?a=1&b=2",
    "http://localhost:7474/browser/",
    "https://a\" onmouseover=\"x",
    "https://a.test/'x",
    "https://a.test/ x",
    "https://a.test/<x>",
    "https://a.test/`x`",
    "https://a.test/\\x",
    "https://a.test/\tx",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "https://",
    "http:no-host",
    "",
]


def _attrs_of_first_anchor(html: str) -> list[str]:
    m = re.search(r"<a\b([^>]*)>", html)
    assert m, html
    return re.findall(r'([\w-]+)="[^"]*"', m.group(1))


# --------------------------------------------------------------------------- export (Python)
def test_export_esc_maps_quotes():
    assert rx._esc(ATTR_BREAKOUT) == "a&quot; data-x=&quot;injected"
    assert rx._esc(ATTR_SINGLE) == "a&#39; onclick=&#39;alert(1)"
    assert rx._esc("<&>") == "&lt;&amp;&gt;"


@pytest.mark.parametrize("payload", [HREF_BREAKOUT, HREF_MOUSEOVER])
def test_export_link_cannot_add_attributes(payload):
    out = rx.md_to_html_fragment(payload)
    assert "onmouseover=" not in out and "onfocus=" not in out and "data-pwned=" not in out
    for m in re.finditer(r"<a\b([^>]*)>", out):
        assert set(re.findall(r'([\w-]+)="[^"]*"', m.group(1))) <= {"href", "target", "rel"}
    # The rejected link keeps its text.
    assert ">see<" in out or "see" in re.sub(r"<[^>]+>", "", out)


def test_export_html_and_pdf_share_the_rule():
    out = rx.to_html("# Report\n\n" + HREF_MOUSEOVER, title=ATTR_BREAKOUT)
    assert "onmouseover=" not in out
    assert "<title>a&quot; data-x=&quot;injected</title>" in out


def test_export_valid_link_survives_once_escaped():
    out = rx.md_to_html_fragment("[advisory](https://example.test/a?x=1&y=2)")
    assert '<a href="https://example.test/a?x=1&amp;y=2" target="_blank" rel="noopener noreferrer">advisory</a>' in out
    assert _attrs_of_first_anchor(out) == ["href", "target", "rel"]


def test_export_text_attribute_payload_stays_text():
    out = rx.md_to_html_fragment(f"**{ATTR_BREAKOUT}** and `{ATTR_SINGLE}`")
    assert 'data-x="' not in out and "onclick='" not in out


@pytest.mark.parametrize("url", HREF_CASES)
def test_export_safe_href(url):
    got = rx.safe_href(url)
    ok = url.startswith(("http://", "https://")) and url not in ("https://",) \
        and not re.search(r"[\s\"'<>`\\]", url)
    assert (got is not None) == ok, (url, got)
    if got is not None:
        assert '"' not in got and "'" not in got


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
    # escSvg is an alias, not a second map that can drift from esc().
    assert APP.count("&amp;") == 2, "only ESC_MAP and UNESC_MAP may spell out &amp;"
    assert re.search(r"function escSvg\(s\)\s*\{\s*return esc\(s\);\s*\}", APP)


def test_spa_md_does_not_interpolate_raw_link_target():
    md_src = _js_block("function md(")
    assert 'href="$2"' not in md_src
    assert "safeHref(unesc(" in md_src


def test_spa_no_href_built_with_plain_esc():
    assert not re.search(r'href="\$\{esc\(', APP)


# --------------------------------------------------------------------------- SPA (executed)
NODE = shutil.which("node")


def _run_spa(calls: dict) -> dict:
    prelude = "\n".join([
        _js_block("const ESC_MAP"), _js_block("const esc ="), _js_block("const UNESC_MAP"),
        _js_block("const unesc ="), _js_block("function safeHref("), _js_block("function md("),
    ])
    script = prelude + f"""
const calls = {json.dumps(calls)};
const out = {{}};
for (const [k, [fn, arg]] of Object.entries(calls)) {{
  out[k] = ({{esc, safeHref, md}})[fn](arg);
}}
process.stdout.write(JSON.stringify(out));
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_spa_md_link_cannot_add_attributes():
    out = _run_spa({"a": ["md", HREF_BREAKOUT], "b": ["md", HREF_MOUSEOVER],
                    "ok": ["md", "[advisory](https://example.test/a?x=1&y=2)"]})
    for k in ("a", "b"):
        assert "onfocus=" not in out[k] and "onmouseover=" not in out[k] and "data-pwned=" not in out[k], out[k]
        for m in re.finditer(r"<a\b([^>]*)>", out[k]):
            assert set(re.findall(r'([\w-]+)="[^"]*"', m.group(1))) <= {"href", "target", "rel"}
    assert '<a href="https://example.test/a?x=1&amp;y=2" target="_blank" rel="noopener noreferrer">advisory</a>' in out["ok"]


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_spa_and_export_apply_the_same_rule():
    calls = {f"e{i}": ["esc", s] for i, s in enumerate(ESC_CASES)}
    calls.update({f"h{i}": ["safeHref", u] for i, u in enumerate(HREF_CASES)})
    out = _run_spa(calls)
    for i, s in enumerate(ESC_CASES):
        assert out[f"e{i}"] == rx._esc(s), s
    for i, u in enumerate(HREF_CASES):
        assert out[f"h{i}"] == rx.safe_href(u), u
