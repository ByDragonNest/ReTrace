"""DNS rebinding (batch 20, fix 1): the Host allowlist and loopback trust keyed on the Host.

A page at http://rebind.attacker.test:8000 whose name is re-pointed at 127.0.0.1 makes requests
the browser considers same-origin: Origin equals the Host it sends, Sec-Fetch-Site is
`same-origin`, and the client address is loopback. Before the fix `_same_origin` passed them and
loopback trust admitted them as LOOPBACK_OPERATOR: the page could read every project, the
findings, the audit trail and the settings, and create projects. Now any Host that does not name
this server is refused (421) before anything else runs, and loopback trust needs a loopback Host.
"""
from __future__ import annotations

import pytest

from reforge import config
from tests.test_harness_token import (SECRET, _analyst, _client, app_state,  # noqa: F401
                                      project, state)

EVIL = "rebind.attacker.test:8000"
REBOUND = {"Host": EVIL, "Origin": f"http://{EVIL}", "Sec-Fetch-Site": "same-origin",
           "Sec-Fetch-Mode": "cors"}


def _refused(r):
    assert r.status_code == 421, (r.status_code, r.text[:200])
    assert r.json()["error"]["code"] == "host_not_allowed"
    assert SECRET not in r.text
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store"
    assert "default-src 'none'" in r.headers["content-security-policy"]


def test_a_rebound_page_reads_and_writes_nothing(app_state, project):
    """The audit's proof of concept, inverted: every read and write it made is refused."""
    with _client(app_state, headers=REBOUND) as c:
        for path in ("/api/whoami", "/api/projects", f"/api/projects/{project}/findings",
                     "/api/audit", "/api/settings", f"/api/projects/{project}/raw-export",
                     "/api/v1/projects", "/", "/static/app.js"):
            _refused(c.get(path))
        _refused(c.post("/api/projects", json={"name": "planted-by-rebind"}))
        _refused(c.post(f"/api/projects/{project}/target", json={"path": "/etc/hosts"}))
        _refused(c.post("/api/report/export", json={"session_id": project, "format": "md"}))
        _refused(c.post("/api/settings", json={"safety_mode": "autonomous"}))
    with _analyst(app_state) as c:
        names = [p.get("name") for p in c.get("/api/projects").json().get("projects", [])]
    assert "planted-by-rebind" not in names


def test_the_access_token_does_not_open_a_foreign_host_either(app_state):
    """The allowlist runs before authentication: a credential does not change the answer."""
    with _client(app_state, headers={**REBOUND, "X-Reforge-Token": config.AUTH_TOKEN}) as c:
        _refused(c.get("/api/projects"))


@pytest.mark.parametrize("host", ["127.0.0.1:8000", "127.0.0.1", "localhost:8000", "localhost",
                                  "LOCALHOST:8000", "[::1]:8000", "[::1]"])
def test_loopback_names_with_the_served_port_or_none_are_served(app_state, monkeypatch, host):
    monkeypatch.setattr(config, "PORT", 8000)
    with _client(app_state, headers={"Host": host}) as c:
        r = c.get("/api/projects")
    assert r.status_code == 200, r.text
    assert r.json()["projects"] is not None


@pytest.mark.parametrize("host", ["127.0.0.1:9999", "localhost:1", "127.0.0.2:8000",
                                  "localhost.:8000", "127.0.0.1.nip.io:8000", "",
                                  "evil.test@127.0.0.1", "127.0.0.1:8000/x", "::1",
                                  "[::1", "localhost:99999"])
def test_other_ports_names_and_malformed_hosts_are_refused(app_state, monkeypatch, host):
    monkeypatch.setattr(config, "PORT", 8000)
    from reforge import server

    assert not server.host_allowed(host, ("testserver", 80))


def test_the_configured_host_unless_wildcard_and_the_accepting_address(app_state, monkeypatch):
    from reforge import server

    monkeypatch.setattr(config, "PORT", 8000)
    monkeypatch.setattr(config, "HOST", "retrace.lab")
    assert server.host_allowed("retrace.lab:8000") and server.host_allowed("retrace.lab")
    assert not server.host_allowed("retrace.lab:9000")
    monkeypatch.setattr(config, "HOST", "0.0.0.0")
    assert not server.host_allowed("0.0.0.0:8000")
    # Bound to every address: the IP the connection was accepted on is this server's name. A
    # page cannot make a browser send another site's IP address as Host, so no rebinding.
    assert server.host_allowed("192.168.1.10:8000", ("192.168.1.10", 8000))
    assert not server.host_allowed("192.168.1.11:8000", ("192.168.1.10", 8000))
    assert not server.host_allowed("lab-box:8000", ("192.168.1.10", 8000))


def test_allowed_hosts_and_cors_origins_extend_the_list(app_state, monkeypatch):
    from reforge import server

    monkeypatch.setattr(config, "ALLOWED_HOSTS", ["retrace.example.com", "tunnel.test:8443"])
    monkeypatch.setattr(config, "CORS_ALLOW_ORIGINS", ["https://ui.example.org"])
    assert server.host_allowed("retrace.example.com")
    assert server.host_allowed("RETRACE.example.com:443")
    assert server.host_allowed("tunnel.test:8443") and not server.host_allowed("tunnel.test:80")
    assert server.host_allowed("ui.example.org") and server.host_allowed("ui.example.org:443")
    assert not server.host_allowed("ui.example.org:8443")
    assert not server.host_allowed("example.com")


def test_loopback_trust_needs_a_loopback_host(app_state, monkeypatch):
    """Defence in depth: a name in allowed_hosts reaches the server, but a loopback client
    using it is not trusted as loopback; it must present a credential."""
    monkeypatch.setattr(config, "ALLOWED_HOSTS", ["retrace.example.com"])
    with _client(app_state, headers={"Host": "retrace.example.com"}) as c:
        r = c.get("/api/projects")
        assert r.status_code == 401, r.text
        r = c.get("/api/projects", headers={"X-Reforge-Token": config.AUTH_TOKEN})
        assert r.status_code == 200, r.text
    with _client(app_state, headers={"Host": "127.0.0.1:8000"}) as c:
        assert c.get("/api/whoami").status_code == 200


def test_the_testclient_name_is_a_test_seam_only():
    """`testserver` is allowed by tests/conftest.py through `_TESTCLIENT_HOSTS`, which ships
    empty; no setting allows it."""
    import ast
    from pathlib import Path

    source = (Path(__file__).resolve().parent.parent / "reforge" / "server.py").read_text()
    tree = ast.parse(source)
    shipped = [node for node in tree.body if isinstance(node, ast.AnnAssign)
               and getattr(node.target, "id", "") == "_TESTCLIENT_HOSTS"]
    assert len(shipped) == 1 and ast.unparse(shipped[0].value) == "frozenset()"
    assert "testserver" not in source.replace("Host `testserver`", "")
