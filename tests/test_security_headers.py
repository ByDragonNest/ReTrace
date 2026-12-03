"""A strict Content-Security-Policy for the SPA (W3-7).

W1-3 made every attribute the SPA builds safe (`esc()` maps quotes, `safeHref()` checks links).
The CSP is the second line: if text from the target binary ever gets past the escaping, the
browser still refuses to run it, because the page allows script, style, fonts and connections
from ReTrace itself only. That holds only while the page keeps to it, so the markup and the
templates are checked here for the things the policy refuses: inline script, `<style>`, `style=""`
attributes, event-handler attributes, `javascript:` URLs, string evaluation, and any other host.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from reforge import config

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
HTML = (WEB / "index.html").read_text(encoding="utf-8")
SCRIPTS = {name: (WEB / name).read_text(encoding="utf-8")
           for name in ("app.js", "assessment.js", "palette.js")}


@pytest.fixture()
def client():
    from fastapi.testclient import TestClient

    from reforge.server import app
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


def _directives(policy: str) -> dict[str, list[str]]:
    out = {}
    for part in policy.split(";"):
        words = part.split()
        if words:
            out[words[0]] = words[1:]
    return out


# --------------------------------------------------------------------------- the header
def test_the_page_is_served_with_the_strict_policy(client):
    r = client.get("/")
    assert r.status_code == 200
    csp = _directives(r.headers["content-security-policy"])
    assert csp["default-src"] == ["'self'"]
    for directive in ("script-src", "style-src", "font-src", "connect-src", "img-src"):
        assert csp[directive] == ["'self'"], f"{directive} is {csp[directive]}"
    assert csp["frame-ancestors"] == ["'none'"], "another site could frame the UI"
    assert csp["object-src"] == ["'none'"] and csp["base-uri"] == ["'none'"]


def test_the_policy_never_relaxes_script_or_style():
    from reforge.server import CONTENT_SECURITY_POLICY
    for weak in ("'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'", "data:", "blob:", "*",
                 "http:", "https:"):
        assert weak not in CONTENT_SECURITY_POLICY.split(), f"{weak} in the CSP"


def test_every_response_carries_it_including_the_assets_and_the_api(client):
    for path in ("/styles.css", "/app.js", "/fonts/IBMPlexMono-Regular-Latin1.woff2",
                 "/api/projects", "/api/no-such-route"):
        r = client.get(path)
        assert "content-security-policy" in r.headers, path
        assert r.headers["x-content-type-options"] == "nosniff", path


def test_the_fonts_are_served_by_retrace(client):
    for name in ("IBMPlexSansVar-Roman-Latin1.woff2", "IBMPlexMono-Regular-Latin1.woff2",
                 "IBMPlexMono-Medium-Latin1.woff2", "IBMPlexMono-SemiBold-Latin1.woff2"):
        r = client.get(f"/fonts/{name}")
        assert r.status_code == 200, name
        assert r.headers["content-type"].startswith("font/woff2"), r.headers["content-type"]
        assert r.content[:4] == b"wOF2", name


def test_the_referrer_policy_keeps_the_origin_on_the_spas_own_writes(client):
    """`no-referrer` would make a browser send `Origin: null` on same-origin POSTs, which the
    cross-origin check refuses. `same-origin` sends nothing to another site and keeps the UI
    working."""
    assert client.get("/").headers["referrer-policy"] == "same-origin"


def test_a_handler_that_sets_its_own_policy_keeps_it():
    """The middleware adds the default; it does not overwrite a stricter per-route value."""
    import asyncio

    from reforge.server import _SecurityHeaders

    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-security-policy", b"default-src 'none'")]})
        await send({"type": "http.response.body", "body": b""})

    sent = []

    async def send(message):
        sent.append(message)

    asyncio.run(_SecurityHeaders(inner)({"type": "http", "path": "/x"}, None, send))
    csp = [v for k, v in sent[0]["headers"] if k == b"content-security-policy"]
    assert csp == [b"default-src 'none'"]


# --------------------------------------------------------------------------- the page keeps to it
def test_the_markup_has_nothing_the_policy_refuses():
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", HTML), "inline <script> in index.html"
    assert "<style" not in HTML, "<style> element in index.html"
    assert not re.search(r"\sstyle\s*=", HTML), "style attribute in index.html"
    assert not re.search(r"\son[a-z]+\s*=", HTML), "event-handler attribute in index.html"
    assert "javascript:" not in HTML.lower()


def test_the_stylesheet_loads_nothing_the_policy_refuses():
    """img-src and font-src are 'self': a data: URI (the search field's clear cross used to be a
    data: SVG mask) or another host is blocked and the control silently disappears."""
    css = (WEB / "styles.css").read_text(encoding="utf-8")
    urls = re.findall(r"url\(\s*['\"]?([^'\")]+)", css)
    assert urls, "no url() at all: the @font-face rules are gone"
    assert all(u.startswith("/fonts/") for u in urls), [u[:40] for u in urls if not u.startswith("/fonts/")]
    assert "@import" not in css


@pytest.mark.parametrize("name", sorted(SCRIPTS))
def test_the_templates_have_nothing_the_policy_refuses(name):
    """A `style="..."` or `onclick="..."` in markup assigned to innerHTML is refused by the
    browser just like one in index.html. A computed colour or width goes in `data-bg` / `data-w`
    (applied through the CSSOM by app.js); a handler is attached with addEventListener."""
    src = SCRIPTS[name]
    assert not re.search(r"""\sstyle\s*=\s*["'\\$]""", src), f"style attribute in {name} markup"
    assert not re.search(r"""\son[a-z]+\s*=\s*["'\\]""", src), f"event-handler attribute in {name}"
    assert not re.search(r"""setAttribute\(\s*["'](?:style|on[a-z]+)["']""", src)
    assert not re.search(r"\beval\s*\(|\bnew\s+Function\s*\(", src), f"string evaluation in {name}"
    assert not re.search(r"""set(?:Timeout|Interval)\(\s*["'`]""", src), f"string timer in {name}"
    assert "javascript:" not in src.lower(), f"javascript: URL in {name}"
    assert "<style" not in src, f"<style> element built in {name}"


def test_computed_styles_go_through_the_cssom():
    app = SCRIPTS["app.js"]
    assert "new MutationObserver" in app and "function applyDataStyle" in app
    assert 'data-bg="${_nodeColor(' in app
    assert 'data-w="${w}"' in SCRIPTS["assessment.js"]
