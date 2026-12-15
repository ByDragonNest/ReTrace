"""A strict Content-Security-Policy for the SPA (W3-7).

W1-3 made every attribute the SPA builds safe (`esc()` maps quotes, `safeHref()` checks links).
The CSP is the second line: if text from the target binary ever gets past the escaping, the
browser still refuses to run it, because the page allows script, style, fonts and connections
from ReTrace itself only. That holds only while the page keeps to it, so the markup and the
templates are checked here for the things the policy refuses: inline script, `<style>`, `style=""`
attributes, event-handler attributes, `javascript:` URLs, string evaluation, and any other host.

FastAPI's interactive pages (/docs runs Swagger UI from a CDN in ReTrace's origin, unauthenticated)
are off unless the `api_docs` developer setting is on, and an unhandled error still answers with
the headers.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from reforge import config

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
HTML = (WEB / "index.html").read_text(encoding="utf-8")
SCRIPTS = {name: (WEB / name).read_text(encoding="utf-8")
           for name in ("app.js", "assessment.js", "palette.js")}
NODE = shutil.which("node")

#: The vendored fonts, pinned: a swapped file is a changed dependency and must be deliberate.
FONT_SHA256 = {
    "IBMPlexSansVar-Roman-Latin1.woff2":
        "c9b893129ff599a5ac0e396344631ba5814bec464b5616b985bdc294c82b44e9",
    "IBMPlexMono-Regular-Latin1.woff2":
        "e8993d946649b9d01abb1ed06d574b19d8ea3e66b5c3948602db335c44c18e56",
    "IBMPlexMono-Medium-Latin1.woff2":
        "41201b658a328b9d00368215c2f1102770f80b15952ab82631e4006255e6365d",
    "IBMPlexMono-SemiBold-Latin1.woff2":
        "b7acd05041ab65f3b7039e218ddd893065e11a07e85ea85019473152a51b6b7d",
}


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


def _run(inner, path: str = "/x"):
    """Drive `_SecurityHeaders` around a bare ASGI app; returns the messages it sent."""
    from reforge.server import _SecurityHeaders

    sent = []

    async def send(message):
        sent.append(message)

    asyncio.run(_SecurityHeaders(inner)({"type": "http", "path": path, "method": "GET"},
                                        None, send))
    return sent


def _headers(message) -> dict[bytes, bytes]:
    return dict(message["headers"])


# --------------------------------------------------------------------------- the header
def test_the_page_is_served_with_the_strict_policy(client):
    r = client.get("/")
    assert r.status_code == 200
    csp = _directives(r.headers["content-security-policy"])
    assert csp["default-src"] == ["'self'"]
    for directive in ("script-src", "style-src", "font-src", "connect-src", "img-src"):
        assert csp[directive] == ["'self'"], f"{directive} is {csp[directive]}"
    for directive in ("frame-ancestors", "object-src", "base-uri", "frame-src", "worker-src",
                      "manifest-src"):
        assert csp[directive] == ["'none'"], f"{directive} is {csp[directive]}"
    assert r.headers["x-frame-options"] == "DENY"


def test_the_policy_never_relaxes_script_or_style():
    from reforge.server import CONTENT_SECURITY_POLICY
    for weak in ("'unsafe-inline'", "'unsafe-eval'", "'unsafe-hashes'", "data:", "blob:", "*",
                 "http:", "https:"):
        assert weak not in CONTENT_SECURITY_POLICY.split(), f"{weak} in the CSP"


def test_every_response_carries_it_including_the_assets_and_the_api(client):
    for path in ("/styles.css", "/app.js", "/fonts/IBMPlexMono-Regular-Latin1.woff2",
                 "/api/projects", "/api/no-such-route", "/no-such-page"):
        r = client.get(path)
        assert "content-security-policy" in r.headers, path
        assert r.headers["x-content-type-options"] == "nosniff", path
        assert r.headers["x-frame-options"] == "DENY", path


def test_the_referrer_policy_keeps_the_origin_on_the_spas_own_writes(client):
    """`no-referrer` would make a browser send `Origin: null` on same-origin POSTs, which the
    cross-origin check refuses. `same-origin` sends nothing to another site and keeps the UI
    working."""
    assert client.get("/").headers["referrer-policy"] == "same-origin"


def test_the_handler_wins_and_no_handler_sets_these_headers():
    """A response that already carries one of the headers keeps its own value (documented next
    to `_SECURITY_HEADERS`). That is only safe while no route sets a weaker one, so no route sets
    any: the middleware is the one place they come from."""
    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-security-policy", b"default-src 'none'")]})
        await send({"type": "http.response.body", "body": b""})

    assert _headers(_run(inner)[0])[b"content-security-policy"] == b"default-src 'none'"
    setter = re.compile(r"""headers\s*\[\s*["'](?:content-security-policy|x-frame-options|"""
                        r"""referrer-policy|x-content-type-options)["']""", re.I)
    for path in sorted((ROOT / "reforge").rglob("*.py")):
        src = path.read_text(encoding="utf-8")
        assert not setter.search(src), f"{path.name} sets a security header of its own"


# --------------------------------------------------------------------------- unhandled errors
def test_an_unhandled_error_answers_json_with_the_headers():
    """Starlette's own 500 comes from ServerErrorMiddleware, outside every user middleware, so it
    left without a CSP; the middleware now answers it with the uniform envelope."""
    async def inner(scope, receive, send):
        raise RuntimeError("boom")

    start, body = _run(inner)
    assert start["status"] == 500
    headers = _headers(start)
    assert b"default-src 'self'" in headers[b"content-security-policy"]
    assert headers[b"x-frame-options"] == b"DENY"
    assert headers[b"content-type"] == b"application/json"
    err = json.loads(body["body"])["error"]
    assert err["code"] == "internal_error" and "boom" not in err["message"]


def test_an_error_after_the_response_started_is_not_answered_twice():
    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        raise RuntimeError("mid-stream")

    with pytest.raises(RuntimeError):
        _run(inner)


def test_the_middleware_is_installed_inside_the_version_prefix():
    from reforge import server
    classes = [m.cls for m in server.app.user_middleware]
    # Outside both: only the Host allowlist (batch 20, DNS rebinding), whose own 421 answer
    # carries a deny-all policy itself (tests/test_host_allowlist.py).
    assert classes[0] is server._HostAllowlist
    assert classes[1] is server._VersionPrefix and classes[2] is server._SecurityHeaders


# --------------------------------------------------------------------------- API docs pages
def test_the_interactive_api_pages_are_off_by_default(client):
    assert config.API_DOCS is False
    for path in ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"):
        r = client.get(path)
        assert r.status_code == 404, path
        assert "swagger" not in r.text.lower() and "redoc" not in r.text.lower()
        assert "content-security-policy" in r.headers, path


def test_the_api_docs_setting_exists_and_defaults_off():
    from reforge.settings import Settings
    field = Settings.model_fields["api_docs"]
    assert field.default is False
    assert "/docs" in field.description


def test_the_docs_pages_when_enabled_still_cannot_be_framed_or_sniffed():
    """With `api_docs` on, Swagger needs its CDN script, so the strict CSP is replaced there -
    by `frame-ancestors 'none'`, never by nothing."""
    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    for path in ("/docs", "/redoc", "/docs/oauth2-redirect"):
        headers = _headers(_run(inner, path)[0])
        assert headers[b"content-security-policy"] == b"frame-ancestors 'none'", path
        assert headers[b"x-frame-options"] == b"DENY"
        assert headers[b"x-content-type-options"] == b"nosniff"
        assert headers[b"referrer-policy"] == b"same-origin"
    # /openapi.json is data, not a page: it keeps the strict policy.
    headers = _headers(_run(inner, "/openapi.json")[0])
    assert b"script-src 'self'" in headers[b"content-security-policy"]


# --------------------------------------------------------------------------- fonts
def test_the_fonts_are_served_by_retrace(client):
    for name in FONT_SHA256:
        r = client.get(f"/fonts/{name}")
        assert r.status_code == 200, name
        assert r.headers["content-type"].startswith("font/woff2"), r.headers["content-type"]
        assert r.content[:4] == b"wOF2", name


def test_the_vendored_fonts_are_the_recorded_files():
    readme = (WEB / "fonts" / "README.txt").read_text(encoding="utf-8")
    shipped = {p.name for p in (WEB / "fonts").glob("*.woff2")}
    assert shipped == set(FONT_SHA256), "a font was added or removed without pinning it"
    for name, digest in FONT_SHA256.items():
        assert hashlib.sha256((WEB / "fonts" / name).read_bytes()).hexdigest() == digest, name
        assert f"{digest}  {name}" in readme, f"fonts/README.txt does not record {name}"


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


def _data_style_block() -> str:
    app = SCRIPTS["app.js"]
    start = app.index("const DATA_STYLE")
    return app[start:app.index("\n}\n", app.index("function applyDataStyle", start)) + 3]


def test_computed_styles_go_through_the_cssom_and_are_validated():
    """The values come from fixed tables today; the check makes that a guarantee: only the four
    elements that use it, only a hex colour, only a 0-100 width."""
    app = SCRIPTS["app.js"]
    block = _data_style_block()
    assert "new MutationObserver" in app
    assert "/^#[0-9a-f]{3,8}$/i" in block and "Math.min(100, Math.max(0," in block
    selectors = re.search(r'const DATA_STYLE = "([^"]+)"', block).group(1).split(",")
    assert selectors and all(re.fullmatch(r"\.[\w-]+\[data-(?:bg|w)\]", s) for s in selectors)
    assert 'data-bg="${_nodeColor(' in app
    assert "Object.hasOwn(GV_COLORS, t)" in app, "_nodeColor must not read inherited keys"
    assert 'data-w="${w}"' in SCRIPTS["assessment.js"]


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_data_style_values_are_checked_when_applied():
    script = _data_style_block() + """
const el = (bg, w) => ({dataset: {bg, w}, style: {}});
const out = [];
for (const [bg, w] of [["#e6e4df", undefined], ["red;background:url(//x)", undefined],
                       ["url(https://x.test/a.png)", undefined], [undefined, "40"],
                       [undefined, "250"], [undefined, "-5"], [undefined, "x"]]) {
  const e = el(bg, w); applyDataStyle(e); out.push(e.style);
}
console.log(JSON.stringify(out));
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert out[0] == {"background": "#e6e4df"}
    assert out[1] == {} and out[2] == {}, "a non-hex value reached the CSSOM"
    assert [o["width"] for o in out[3:]] == ["40%", "100%", "0%", "0%"]
