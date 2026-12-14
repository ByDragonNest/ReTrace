"""The SPA's event stream and downloads stay in the owner rate bucket (batch 14).

Batch 10's `_origin_class` puts a session request that lacks the session's check value
(`X-Retrace-Session`) and carries no browser signal (no Origin, no `Sec-Fetch-Site`) in the
foreign bucket: an `<img>` from another port of the host carries the ambient cookie and nothing
else. The SPA's `EventSource` stream and its `window.open` exports could not send the header
either, so over plain HTTP on a LAN address (no `Sec-Fetch-*` from any browser) they drew from
that foreign bucket, and a hostile page could starve them.

The fix is in the SPA, not in the server's trust rules: the stream is read through the wrapped
`fetch` (`openEventStream`) and the downloads go through `fetch` too (`exportGraphArtifact`,
`downloadApi`), so they carry the check value like every other call. These tests pin both
properties: the SPA's stream and downloads land in the owner bucket, and a foreign page, which
cannot read the check value and can only send a custom header in a CORS request (with its
Origin), cannot get there. The SPA side is executed with `node` when it is installed.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from reforge import browser_session, config
from reforge import harness as _harness_mod
from reforge.server import app

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
APP = (WEB / "app.js").read_text(encoding="utf-8")
SCRIPTS = {p.name: p.read_text(encoding="utf-8") for p in sorted(WEB.glob("*.js"))}
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")


def _block(src: str, start: str) -> str:
    i = src.index(start)
    return src[i:src.index("\n}\n", i) + 3]


def _wrapper() -> str:
    """app.js's fetch-wrapper IIFE, verbatim."""
    i = APP.index("(function () {\n  const realFetch")
    return APP[i:APP.index("\n})();\n", i) + 7]


# --------------------------------------------------------------------------- the SPA source
def test_no_spa_request_to_the_api_bypasses_the_fetch_wrapper():
    """EventSource and window.open cannot send a header; neither may reach /api/."""
    for name, src in SCRIPTS.items():
        assert "new EventSource" not in src, name
        for m in re.finditer(r"window\.open\(([^)]*)\)", src):
            assert "/api" not in m.group(1), (name, m.group(0))
    connect = _block(APP, "function connect(")
    assert "openEventStream(`/api/stream/${id}`" in connect
    stream = _block(APP, "function openEventStream(")
    assert "await fetch(url" in stream                    # the wrapped fetch, not realFetch
    assert "fetch(path)" in _block(APP, "async function downloadApi(")
    assert "fetch(url)" in _block(APP, "async function exportGraphArtifact(")
    for name in ("assessment.js", "palette.js"):
        assert 'exportGraphArtifact("sarif")' in SCRIPTS[name]
        assert 'exportGraphArtifact("cyclonedx")' in SCRIPTS[name]
    assert 'downloadApi("/api/report/template"' in SCRIPTS["assessment.js"]


_NODE_HARNESS = r"""
var window = globalThis;
const store = {"retrace.session-check": "CHECK-VALUE"};
globalThis.sessionStorage = {getItem: (k) => store[k] || null, setItem: (k, v) => { store[k] = v; },
                             removeItem: (k) => { delete store[k]; }};
globalThis.location = {hash: "", pathname: "/", search: ""};
globalThis.history = {replaceState() {}};
const el = () => ({style: {}, setAttribute() {}, appendChild() {}, remove() {}, click() {
  clicked.push(this.download); }});
globalThis.document = {readyState: "complete", addEventListener() {}, createElement: el,
                       body: el(), documentElement: el()};
globalThis.setInterval = () => 0;
globalThis.alert = (m) => alerts.push(m);
globalThis.URL.createObjectURL = () => "blob:x"; globalThis.URL.revokeObjectURL = () => {};
let seen = [], answers = [], clicked = [], alerts = [];
const enc = new TextEncoder();
function sse(chunks) {
  return new ReadableStream({start(c) { for (const x of chunks) c.enqueue(enc.encode(x)); c.close(); }});
}
// The browser's fetch, under the wrapper: records what was sent, answers from `answers`.
globalThis.fetch = async (input, init) => {
  const url = typeof input === "string" ? input : input.url;
  const h = new Headers((init && init.headers) || undefined);
  seen.push({url, check: h.get("X-Retrace-Session")});
  if (url === "/api/whoami") return new Response("{}", {status: 200});
  const a = answers.shift() || {status: 401, body: "{}"};
  return new Response(a.stream ? sse(a.stream) : (a.body || ""), {status: a.status,
                      headers: a.headers || {}});
};
"""


def _run_node(body: str) -> dict:
    script = (_NODE_HARNESS + _wrapper() + _block(APP, "function openEventStream(")
              + _block(APP, "async function downloadApi(") + body)
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout.strip().splitlines()[-1])


@needs_node
def test_the_stream_sends_the_check_value_parses_events_and_reconnects():
    out = _run_node(r"""
(async () => {
  answers = [
    {status: 200, stream: [": keepalive\n\n", "data: {\"a\":1}\n\nda", "ta: {\"b\":2}\n\n",
                           "data: x\r\n\r\n"]},
    {status: 503, body: "{}"},
    {status: 200, stream: ["data: {\"c\":3}\n\n"]},
    {status: 401, body: "{}"},
  ];
  const real = globalThis.setTimeout;
  globalThis.setTimeout = (f) => real(f, 0);           // no real backoff in the test
  const got = [], opened = [];
  const s = openEventStream("/api/stream/P1", {onmessage: (m) => got.push(m.data),
                                               onopen: () => opened.push(1)});
  for (let i = 0; i < 50 && !s.closed; i++) await new Promise((r) => real(r, 5));
  const stream = seen.filter((x) => x.url === "/api/stream/P1");
  process.stdout.write(JSON.stringify({got, opened: opened.length, closed: s.closed,
    requests: stream.length, checks: stream.map((x) => x.check)}));
})();
""")
    assert out["got"] == ['{"a":1}', '{"b":2}', "x", '{"c":3}']
    assert out["opened"] == 2                               # first connection and the reconnect
    assert out["closed"] is True and out["requests"] == 4   # 401 ends it, as EventSource does
    assert out["checks"] == ["CHECK-VALUE"] * 4             # every attempt carries the check value


@needs_node
def test_close_stops_the_stream_and_no_reconnect_follows():
    out = _run_node(r"""
(async () => {
  answers = [{status: 200, stream: ["data: 1\n\n"]}, {status: 200, stream: ["data: 2\n\n"]}];
  const got = [];
  const s = openEventStream("/api/stream/P1", {onmessage: (m) => { got.push(m.data); s.close(); }});
  await new Promise((r) => setTimeout(r, 1500));       // longer than the first backoff
  process.stdout.write(JSON.stringify({got, requests: seen.filter((x) => x.url.startsWith(
    "/api/stream/")).length}));
})();
""")
    assert out == {"got": ["1"], "requests": 1}


@needs_node
def test_downloads_send_the_check_value_and_take_the_servers_file_name():
    out = _run_node(r"""
(async () => {
  answers = [{status: 200, body: "# T", headers: {"Content-Disposition":
              'attachment; filename="template_report.md"'}}, {status: 500, body: "{}"}];
  await downloadApi("/api/report/template", "fallback.md");
  await downloadApi("/api/report/template", "fallback.md");
  process.stdout.write(JSON.stringify({clicked, alerts: alerts.length,
    checks: seen.filter((x) => x.url === "/api/report/template").map((x) => x.check)}));
})();
""")
    assert out == {"clicked": ["template_report.md"], "alerts": 1,
                   "checks": ["CHECK-VALUE", "CHECK-VALUE"]}


# --------------------------------------------------------------------------- the server's buckets
@pytest.fixture()
def door(tmp_path, monkeypatch):
    """Clients on a LAN address over plain HTTP: no Sec-Fetch-* unless a test sends it."""
    from fastapi.testclient import TestClient
    from reforge import server

    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "AUTH_REQUIRED", True)
    monkeypatch.setattr(config, "AUTH_TRUST_LOCALHOST", False)
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "local")
    monkeypatch.setattr(config, "RATE_LIMIT_PER_MINUTE", 0)
    monkeypatch.delenv(_harness_mod.TOKEN_ENV, raising=False)
    _harness_mod._cache.update(key=None, token="")
    frozen = server.time.time()
    monkeypatch.setattr(server, "_rate_limiter", server._RateLimiter(clock=lambda: frozen))
    clients = []

    def make():
        c = TestClient(app, client=("192.168.1.20", 5), base_url="http://192.168.1.10:8000")
        clients.append(c.__enter__())
        return c

    yield make, server
    for c in clients:
        c.__exit__(None, None, None)
    _harness_mod._cache.update(key=None, token="")


#: The GETs the SPA used to make without a header. A missing project answers 404 from the handler
#: (or the route policy), after the rate limit has counted the request, which is all these need.
_HEADERLESS_BEFORE = ("/api/stream/no-such-project",
                      "/api/projects/no-such-project/export/sarif",
                      "/api/projects/no-such-project/export/cyclonedx",
                      "/api/report/template")


def test_the_spas_stream_and_downloads_stay_in_the_owner_bucket_under_a_foreign_flood(
        door, monkeypatch):
    make, server = door
    sid, check = browser_session.create()
    spa = make()
    spa.cookies.set(browser_session.COOKIE, sid)
    spa.headers.update({browser_session.CHECK_HEADER: check})   # what the fetch wrapper sends
    img = make()                                                # a hostile page: the cookie only
    img.cookies.set(browser_session.COOKIE, sid)
    monkeypatch.setattr(config, "RATE_LIMIT_PER_MINUTE", 20)
    flood = [img.get(path).status_code for _ in range(10) for path in _HEADERLESS_BEFORE]
    assert flood.count(429) == 20, "the foreign bucket throttles itself"
    for path in _HEADERLESS_BEFORE:
        for _ in range(4):
            assert spa.get(path).status_code != 429, path
    owner = [k for k in server._rate_limiter._hits if "|session:" in k]
    assert len(owner) == 1 and server._rate_limiter._hits[owner[0]] == 16
    assert list(server._rate_limiter._foreign) == [owner[0] + "|foreign"]


def test_a_foreign_page_cannot_reach_the_owner_bucket(door, monkeypatch):
    """Even holding the check value (it cannot read it; assume it leaked), a page that is not the
    SPA can only send the header in a CORS request, which carries its Origin: foreign. Without
    the header, every shape of request it can make is foreign too."""
    make, server = door
    sid, check = browser_session.create()
    hostile = make()
    hostile.cookies.set(browser_session.COOKIE, sid)
    monkeypatch.setattr(config, "RATE_LIMIT_PER_MINUTE", 1000)
    shapes = [
        {},                                                     # <img>, plain HTTP: no signal
        {browser_session.CHECK_HEADER: "guess"},                # a wrong check value
        {"Sec-Fetch-Site": "same-site"},
        {"Sec-Fetch-Site": "cross-site"},
        {"Origin": "http://192.168.1.10:9999"},                 # another port of the host
        {"Origin": "http://192.168.1.10:9999", browser_session.CHECK_HEADER: check},
        {"Origin": "null", browser_session.CHECK_HEADER: check},
        {"Origin": "http://192.168.1.10:9999", "Sec-Fetch-Site": "same-origin"},
        # A ticket-looking query parameter buys nothing: there is no such mechanism.
        {"_query": "?ticket=anything"},
    ]
    for h in shapes:
        q = h.pop("_query", "")
        for path in _HEADERLESS_BEFORE:
            hostile.get(path + q, headers=h)
    assert not [k for k in server._rate_limiter._hits if "|session:" in k], \
        "a foreign request reached the owner bucket"
    foreign = list(server._rate_limiter._foreign)
    assert len(foreign) == 1 and foreign[0].startswith("192.168.1.20|session:") \
        and foreign[0].endswith("|foreign")
