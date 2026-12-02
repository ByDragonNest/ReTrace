"""Request body limit on every JSON API route (W25-3, R1-36).

Only the two upload routes bounded what they read. Every JSON route - the external-agent bridge
included - read whatever arrived, so one request could hold the server's memory before any handler
ran. `server._RequestBodyLimit` answers 413 by the declared Content-Length and by the bytes it
counts, inside authentication, and leaves the upload routes to their own streaming limits.
"""
from __future__ import annotations

import io
import json

import pytest

from reforge import agent_bridge, config, server

LIMIT = server.MAX_JSON_BODY_BYTES


@pytest.fixture()
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    with TestClient(server.app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


def _padded(size: int, head: bytes = b'{"pad": "') -> bytes:
    """A syntactically valid JSON object of exactly `size` bytes."""
    tail = b'"}'
    out = head + b"a" * (size - len(head) - len(tail)) + tail
    assert len(out) == size
    return out


def _assert_413(r, limit=LIMIT):
    assert r.status_code == 413, r.text[:200]
    err = r.json()["error"]
    assert err["code"] == "payload_too_large" and err["context"]["limit_bytes"] == limit


def test_the_limit_covers_the_largest_legitimate_bridge_record():
    """A 400,000-character tool output, every character escaped as \\uXXXX, fits with room for
    the rest of the record: the cap refuses abuse, not a real post."""
    assert LIMIT >= 6 * agent_bridge._MAX_RAW + 64 * 1024
    assert LIMIT <= 8 << 20, "a cap is only a cap if it stays small"


def test_an_oversized_declared_body_is_refused_before_the_route_runs(api, monkeypatch):
    called = []
    monkeypatch.setattr(config, "persist_settings", lambda *a, **k: called.append(1))
    r = api.post("/api/settings", content=_padded(LIMIT + 1),
                 headers={"Content-Type": "application/json"})
    _assert_413(r)
    assert called == []


def test_a_body_at_the_limit_reaches_the_route(api):
    r = api.post("/api/projects", content=_padded(LIMIT, head=b'{"name": "x", "pad": "'),
                 headers={"Content-Type": "application/json"})
    assert r.status_code == 200 and r.json()["name"] == "x", r.text[:200]


def test_a_chunked_body_with_no_length_is_counted(api):
    """A declared length is the client's word; a chunked body declares nothing."""
    def chunks():
        yield b'{"pad": "'
        for _ in range(LIMIT // 65536 + 2):
            yield b"a" * 65536
        yield b'"}'

    r = api.post("/api/settings", content=chunks(), headers={"Content-Type": "application/json"})
    assert "content-length" not in {k.lower() for k in r.request.headers}
    _assert_413(r)


def test_a_lying_content_length_does_not_get_past_the_count(api):
    body = _padded(LIMIT + 1024)

    class _Lie:
        def __iter__(self):
            yield body

    r = api.post("/api/settings", content=_Lie(),
                 headers={"Content-Type": "application/json", "Content-Length": "10"})
    assert r.status_code in (400, 413), r.text[:200]   # never processed as a 10-byte body
    if r.status_code == 413:
        _assert_413(r)


def test_the_bridge_routes_are_capped(api):
    pid = api.post("/api/projects", json={"name": "bridge"}).json()["id"]
    for path in (f"/api/projects/{pid}/evidence", f"/api/projects/{pid}/findings",
                 f"/api/projects/{pid}/agent-tools/read_evidence"):
        _assert_413(api.post(path, content=_padded(LIMIT + 1),
                             headers={"Content-Type": "application/json"}))


def test_a_full_size_bridge_record_is_still_accepted(api):
    """The largest output the bridge keeps, non-ASCII throughout (6 bytes per character once
    escaped), is not refused for size."""
    pid = api.post("/api/projects", json={"name": "bridge"}).json()["id"]
    body = json.dumps({"tool": "ghidra__decompile_function", "output": "é" * agent_bridge._MAX_RAW})
    assert len(body) > 2_000_000
    r = api.post(f"/api/projects/{pid}/evidence", content=body.encode("ascii"),
                 headers={"Content-Type": "application/json"})
    assert r.status_code == 200, r.text[:200]


def test_the_versioned_prefix_is_capped_too(api):
    _assert_413(api.post("/api/v1/settings", content=_padded(LIMIT + 1),
                         headers={"Content-Type": "application/json"}))


def test_a_form_content_type_does_not_bypass_the_cap_on_a_json_route(api):
    r = api.post("/api/settings", content=b"x" * (LIMIT + 1),
                 headers={"Content-Type": "multipart/form-data; boundary=zzz"})
    _assert_413(r)


def test_the_report_export_route_has_its_own_larger_limit(api):
    big = server.MAX_REPORT_BODY_BYTES
    assert server.request_body_limit("POST", "/api/report/export") == big > LIMIT
    # Over the general cap, under its own: not refused for size (an unknown format is a 400).
    body = json.dumps({"markdown": "a" * (LIMIT + 1), "fmt": "nope"}).encode()
    r = api.post("/api/report/export", content=body, headers={"Content-Type": "application/json"})
    assert r.status_code == 400, r.text[:200]
    _assert_413(api.post("/api/report/export", content=_padded(big + 1),
                         headers={"Content-Type": "application/json"}), limit=big)


def test_uploads_keep_their_own_limits_and_are_not_capped_here(api, monkeypatch):
    for path in ("/api/projects/p/upload", "/api/projects/p/artifacts",
                 "/api/v1/projects/p/artifacts"):
        assert server.request_body_limit("POST", path) is None
    assert server.request_body_limit("POST", "/api/projects/p/target") == LIMIT
    assert server.request_body_limit("GET", "/styles.css") is None
    monkeypatch.setattr(config, "MIN_FREE_DISK_BYTES", 0)
    pid = api.post("/api/projects", json={"name": "up"}).json()["id"]
    r = api.post(f"/api/projects/{pid}/artifacts",
                 files={"file": ("big.log", io.BytesIO(b"x" * (LIMIT + 4096)), "text/plain")})
    assert r.status_code == 200, r.text[:200]


def test_an_unauthenticated_oversized_body_is_refused_as_unauthenticated(api):
    """The limit sits inside authentication: a caller who may not reach the API is refused
    without anything being buffered, and learns nothing about the route's limits."""
    from fastapi.testclient import TestClient

    with TestClient(server.app) as anon:
        r = anon.post("/api/settings", content=_padded(LIMIT + 1),
                      headers={"Content-Type": "application/json"})
    assert r.status_code == 401, r.text[:200]


def test_small_bodies_pass_through_unchanged(api):
    r = api.post("/api/projects", json={"name": "a small one"})
    assert r.status_code == 200 and r.json()["name"] == "a small one"
