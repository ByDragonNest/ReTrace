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


def _drive(scope_path: str, chunks, headers, method="POST"):
    """Run `_RequestBodyLimit` alone over a stub route that reads the whole body. Returns
    (status, body bytes the route saw or None, response JSON)."""
    import asyncio

    seen = {}

    async def route(scope, receive, send):
        body = b""
        while True:
            message = await receive()
            body += message.get("body", b"")
            if not message.get("more_body"):
                break
        seen["body"] = body
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    messages = [{"type": "http.request", "body": c, "more_body": i < len(chunks) - 1}
                for i, c in enumerate(chunks)]
    sent = []

    async def receive():
        return messages.pop(0) if messages else {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": method, "path": scope_path,
             "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]}
    asyncio.run(server._RequestBodyLimit(route)(scope, receive, send))
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, seen.get("body"), (json.loads(body) if body else None)


def test_a_lying_content_length_does_not_get_past_the_count():
    """The declared length says 10 bytes; the bytes that arrive are counted anyway."""
    chunks = [b"a" * 65536] * (LIMIT // 65536 + 1)
    status, seen, payload = _drive("/api/settings", chunks, {"Content-Length": "10"})
    assert status == 413 and seen is None, "the route never ran"
    assert payload["error"]["code"] == "payload_too_large"
    # Under the limit, the route sees exactly the bytes that were sent.
    status, seen, _ = _drive("/api/settings", [b'{"a":', b' 1}'], {"Content-Length": "10"})
    assert status == 200 and seen == b'{"a": 1}'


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


def test_uploads_are_bounded_by_the_upload_limit_not_the_json_cap(api, monkeypatch):
    upload_cap = config.MAX_UPLOAD_BYTES + server.MULTIPART_OVERHEAD_BYTES
    for path in ("/api/projects/p/upload", "/api/projects/p/artifacts",
                 "/api/v1/projects/p/artifacts"):
        assert server.request_body_limit("POST", path) == upload_cap
    assert server.request_body_limit("POST", "/api/projects/p/target") == LIMIT
    assert server.request_body_limit("GET", "/styles.css") is None
    monkeypatch.setattr(config, "MIN_FREE_DISK_BYTES", 0)
    pid = api.post("/api/projects", json={"name": "up"}).json()["id"]
    r = api.post(f"/api/projects/{pid}/artifacts",
                 files={"file": ("big.log", io.BytesIO(b"x" * (LIMIT + 4096)), "text/plain")})
    assert r.status_code == 200, r.text[:200]


def test_an_upload_past_its_limit_is_refused_by_length_and_by_count(api, monkeypatch):
    """Review L4: uploads were not counted here, so the form parser spooled any size to a
    temporary file before `store_stream` could refuse it."""
    monkeypatch.setattr(config, "MAX_UPLOAD_BYTES", 1024)
    cap = 1024 + server.MULTIPART_OVERHEAD_BYTES
    pid = api.post("/api/projects", json={"name": "up"}).json()["id"]
    boundary = "zzzBOUNDARYzzz"
    head = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; "
            f"filename=\"big.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n").encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    payload = head + b"x" * (cap + 65536) + tail
    ctype = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
    # Declared.
    _assert_413(api.post(f"/api/projects/{pid}/artifacts", content=payload, headers=ctype),
                limit=cap)

    # Counted: chunked, no length declared. Streamed through, never buffered here.
    def chunks():
        for i in range(0, len(payload), 65536):
            yield payload[i:i + 65536]

    r = api.post(f"/api/projects/{pid}/upload", content=chunks(), headers=ctype)
    assert "content-length" not in {k.lower() for k in r.request.headers}
    _assert_413(r, limit=cap)
    assert api.get(f"/api/projects/{pid}/artifacts").json()["artifacts"] == []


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
