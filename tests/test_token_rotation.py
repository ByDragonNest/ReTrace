"""Access-token rotation: `retrace rotate-token` and `POST /api/auth/rotate-token` (batch 13).

`?token=` URLs are retired, and the documentation tells whoever opened one with a real token to
replace it. These tests pin how: the secrets store is rewritten atomically (0600, other secrets
kept), the token is never printed or returned, the old token and sign-in codes keyed with it stop
working, a running server revokes every browser session when it rotates live, and the harness
token, a separate credential, is left alone.

Every test runs on a temporary secrets file with its own throwaway tokens; the real store is
never read. No test prints a token: a check involving one is reduced to a bool before the
`assert` (`_absent`), so pytest's failure report shows `False`, never the value.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reforge import __main__ as cli  # noqa: E402
from reforge import auth, browser_session, config, harness, route_policy  # noqa: E402
from reforge import model_gateway as mg  # noqa: E402
from reforge.identity import Permission  # noqa: E402

LOOPBACK = ("127.0.0.1", 50123)
REMOTE = ("203.0.113.9", 5)
ROUTE = "/api/auth/rotate-token"
OTHER_SECRETS = {"anthropic_api_key": "sk-" "ant-" "test-provider-key-0001",
                 "neo4j_password": "neo4j-test-password-0001"}


def _absent(secret: str, text: str) -> bool:
    """True when `secret` is not in `text`. Call as `ok = _absent(...)` then `assert ok`."""
    return bool(secret) and secret not in text


def _stored(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture()
def store(tmp_path, monkeypatch):
    """A temporary state directory with a secrets file holding a test token and other secrets,
    loose permissions (0644), and a harness token file. config points at it."""
    old = auth.new_access_token()
    secrets_file = tmp_path / ".reforge_secrets.json"
    secrets_file.write_text(json.dumps({**OTHER_SECRETS, "auth_token": old}), encoding="utf-8")
    os.chmod(secrets_file, 0o644)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(config, "SECRETS_FILE", secrets_file)
    monkeypatch.setattr(config, "LEGACY_SECRETS_FILE", tmp_path / "legacy" / ".reforge_secrets.json")
    monkeypatch.setattr(config, "AUTH_TOKEN", old)
    monkeypatch.setattr(config, "AUTH_REQUIRED", True)
    monkeypatch.delenv(auth.TOKEN_ENV, raising=False)
    monkeypatch.delenv(harness.TOKEN_ENV, raising=False)
    harness._cache.update(key=None, token="")
    browser_session.clear()
    assert harness.ensure()
    yield secrets_file
    harness._cache.update(key=None, token="")
    browser_session.clear()


def _audit_entries(action: str):
    path = Path(config.STATE_ROOT) / "audit" / "audit.jsonl"
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    return text, [e for e in (json.loads(line) for line in text.splitlines() if line.strip())
                  if e["action"] == action]


# --------------------------------------------------------------------------- the file
@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_the_file_is_rewritten_atomically_0600_and_keeps_the_other_secrets(store, monkeypatch):
    old = config.AUTH_TOKEN
    synced = []
    real_fsync = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: (synced.append(fd), real_fsync(fd))[1])
    new, path = auth.rotate_access_token(environ={})
    assert path == store
    data = _stored(store)
    assert data["auth_token"] == new and new != old and len(new) >= 32
    assert {k: data[k] for k in OTHER_SECRETS} == OTHER_SECRETS, "other secrets were lost"
    assert stat.S_IMODE(store.stat().st_mode) == 0o600
    assert synced, "the temporary file must be fsynced before the rename"
    assert not [p for p in store.parent.iterdir() if p.name.endswith(".tmp")]


def test_a_failed_rename_leaves_the_old_file_whole(store, monkeypatch):
    before = store.read_bytes()

    def boom(src, dst):
        raise OSError("disk full (simulated)")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        auth.rotate_access_token(environ={})
    assert store.read_bytes() == before
    assert not [p for p in store.parent.iterdir() if p.name.endswith(".tmp")]


def test_an_unreadable_store_is_never_overwritten(store):
    store.write_text("{not json", encoding="utf-8")
    with pytest.raises(auth.RotationRefused):
        auth.rotate_access_token(environ={})
    assert store.read_text(encoding="utf-8") == "{not json"


@pytest.mark.skipif(os.name != "posix", reason="POSIX links")
def test_a_link_is_never_written_through(store, tmp_path_factory):
    elsewhere = tmp_path_factory.mktemp("elsewhere") / "secrets.json"
    elsewhere.write_text(store.read_text(encoding="utf-8"), encoding="utf-8")
    store.unlink()
    store.symlink_to(elsewhere)
    before = elsewhere.read_bytes()
    with pytest.raises(auth.RotationRefused):
        auth.rotate_access_token(environ={})
    assert elsewhere.read_bytes() == before and store.is_symlink()


def test_a_token_from_the_environment_is_not_rotated_in_the_file(store):
    before = store.read_bytes()
    with pytest.raises(auth.RotationRefused, match=auth.TOKEN_ENV):
        auth.rotate_access_token(environ={auth.TOKEN_ENV: "x" * 40})
    assert store.read_bytes() == before


def test_a_legacy_store_is_carried_forward_and_its_token_removed(store):
    legacy = config.LEGACY_SECRETS_FILE
    legacy.parent.mkdir(parents=True)
    legacy.write_text(store.read_text(encoding="utf-8"), encoding="utf-8")
    store.unlink()
    report = {}
    new, _path = auth.rotate_access_token(environ={}, report=report)
    data = _stored(store)
    ok = data["auth_token"] == new
    assert ok
    assert {k: data[k] for k in OTHER_SECRETS} == OTHER_SECRETS
    left = _stored(legacy)
    assert "auth_token" not in left, "the legacy file still holds the previous token"
    assert {k: left[k] for k in OTHER_SECRETS} == OTHER_SECRETS, "legacy keys were lost"
    assert report["legacy_stripped"] == str(legacy)


def test_an_empty_state_store_with_a_legacy_one_keeps_the_provider_keys(store, capsys):
    """Reviewer's PoC 5: a 0-byte state file used to make the next start fall back to the
    legacy file while the rotation wrote a store without the provider keys."""
    legacy = config.LEGACY_SECRETS_FILE
    legacy.parent.mkdir(parents=True)
    legacy.write_text(store.read_text(encoding="utf-8"), encoding="utf-8")
    store.write_text("", encoding="utf-8")
    assert "anthropic_api_key" in config._load_secrets()
    assert cli.main(["rotate-token"]) == 0
    capsys.readouterr()
    after = config._load_secrets()
    assert {k: after.get(k) for k in OTHER_SECRETS} == OTHER_SECRETS
    ok = after["auth_token"] == _stored(store)["auth_token"]
    assert ok


@pytest.mark.skipif(os.name != "posix" or (hasattr(os, "geteuid") and os.geteuid() == 0),
                    reason="POSIX modes, not as root")
def test_a_legacy_store_that_cannot_be_cleaned_refuses_the_rotation(store):
    legacy = config.LEGACY_SECRETS_FILE
    legacy.parent.mkdir(parents=True)
    legacy.write_text(store.read_text(encoding="utf-8"), encoding="utf-8")
    before, legacy_before = store.read_bytes(), legacy.read_bytes()
    legacy.parent.chmod(0o500)
    try:
        with pytest.raises(auth.RotationRefused, match="older location"):
            auth.rotate_access_token(environ={})
    finally:
        legacy.parent.chmod(0o700)
    assert store.read_bytes() == before and legacy.read_bytes() == legacy_before


def test_an_unreadable_state_store_never_falls_back_to_the_legacy_one(store):
    legacy = config.LEGACY_SECRETS_FILE
    legacy.parent.mkdir(parents=True)
    legacy.write_text(store.read_text(encoding="utf-8"), encoding="utf-8")
    store.write_text("{truncated", encoding="utf-8")
    with pytest.raises(auth.SecretsUnreadable):
        config._load_secrets()
    config.save_secrets({"neo4j_password": "changed"})          # logged, never overwrites
    assert store.read_text(encoding="utf-8") == "{truncated"


def test_a_start_on_an_unreadable_store_is_refused(tmp_path):
    (tmp_path / ".reforge_secrets.json").write_text("{truncated", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k != auth.TOKEN_ENV}
    env.update(REFORGE_STATE_DIR=str(tmp_path), PYTHONPATH=str(ROOT))
    done = subprocess.run([sys.executable, "-c", "from reforge import config"], cwd=str(ROOT),
                          env=env, capture_output=True, text=True, timeout=120)
    assert done.returncode != 0
    assert "secrets store cannot be read" in done.stderr
    assert (tmp_path / ".reforge_secrets.json").read_text(encoding="utf-8") == "{truncated"


@pytest.mark.skipif(os.name != "posix", reason="POSIX links")
def test_the_store_is_read_without_following_a_link(store, tmp_path_factory):
    elsewhere = tmp_path_factory.mktemp("elsewhere") / "secrets.json"
    elsewhere.write_text(store.read_text(encoding="utf-8"), encoding="utf-8")
    store.unlink()
    store.symlink_to(elsewhere)
    with pytest.raises(auth.SecretsUnreadable):
        auth.read_secrets_file(store)


@pytest.mark.skipif(not hasattr(os, "fchmod"), reason="fchmod")
def test_the_new_file_is_0600_whatever_the_umask(store):
    old_mask = os.umask(0o277)
    try:
        auth.rotate_access_token(environ={})
    finally:
        os.umask(old_mask)
    assert stat.S_IMODE(store.stat().st_mode) == 0o600


@pytest.mark.skipif(not hasattr(os, "fchown"), reason="fchown")
def test_as_root_the_store_keeps_its_owner(store, monkeypatch):
    """Run under sudo in a user's state directory, a root-owned 0600 store would lock the
    user's own ReTrace out of it: the owner of the file it replaces is kept."""
    st = store.stat()
    owners = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "fchown", lambda fd, uid, gid: owners.append((uid, gid)))
    if (st.st_uid, st.st_gid) == (0, 0):
        pytest.skip("the test directory is root-owned")
    auth.rotate_access_token(environ={})
    assert owners == [(st.st_uid, st.st_gid)]


def test_save_secrets_writes_atomically_through_the_same_lock(store, monkeypatch):
    held = []
    real = auth.atomic_write_json

    def spy(path, data):
        held.append(auth._SECRETS_LOCK.locked())
        return real(path, data)

    monkeypatch.setattr(auth, "atomic_write_json", spy)
    config.save_secrets({"neo4j_password": "changed"})
    assert held == [True]
    data = _stored(store)
    assert data["neo4j_password"] == "changed" and data["anthropic_api_key"] == \
        OTHER_SECRETS["anthropic_api_key"]
    ok = data["auth_token"] == config.AUTH_TOKEN
    assert ok


# --------------------------------------------------------------------------- the command
def test_the_command_never_prints_the_token_and_says_where_it_is(store, capsys):
    old = config.AUTH_TOKEN
    harness_before = harness.token_path().read_bytes()
    assert cli.main(["rotate-token"]) == 0
    out = capsys.readouterr()
    text = out.out + out.err
    new = _stored(store)["auth_token"]
    assert new != old
    ok = _absent(new, text) and _absent(old, text)
    assert ok, "a token was printed"
    assert str(store) in text and "auth_token" in text
    assert "restart" in text.lower() and "retrace login" in text
    # The harness token is a separate credential: not rotated by this command.
    assert harness.token_path().read_bytes() == harness_before
    raw, entries = _audit_entries("auth.token_rotated")
    assert len(entries) == 1 and entries[0]["detail"]["via"] == "cli"
    ok = _absent(new, raw) and _absent(old, raw)
    assert ok, "a token reached the audit trail"


def test_the_command_refuses_when_the_token_comes_from_the_environment(store, capsys,
                                                                       monkeypatch):
    monkeypatch.setenv(auth.TOKEN_ENV, "e" * 40)
    before = store.read_bytes()
    assert cli.main(["rotate-token"]) == 2
    assert auth.TOKEN_ENV in capsys.readouterr().err
    assert store.read_bytes() == before
    assert _audit_entries("auth.token_rotated")[1] == []


def test_a_restart_loads_the_new_token(store, capsys):
    """A fresh process on the same state directory reads the rotated token (compared by
    digest, so the value never crosses the process boundary in clear)."""
    assert cli.main(["rotate-token"]) == 0
    capsys.readouterr()
    new = _stored(store)["auth_token"]
    env = {k: v for k, v in os.environ.items() if k not in (auth.TOKEN_ENV,)}
    env.update(REFORGE_STATE_DIR=str(store.parent), PYTHONPATH=str(ROOT))
    probe = ("import hashlib; from reforge import config; "
             "print(hashlib.sha256(config.AUTH_TOKEN.encode()).hexdigest())")
    done = subprocess.run([sys.executable, "-c", probe], cwd=str(ROOT), env=env,
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout.strip().splitlines()[-1] == hashlib.sha256(new.encode()).hexdigest()


# --------------------------------------------------------------------------- over HTTP
@pytest.fixture()
def server(store, monkeypatch):
    from reforge import agent_bridge
    from reforge import server as srv

    mg._SUMMARY_CACHE.clear()
    monkeypatch.setattr(config, "AUTH_TRUST_LOCALHOST", True)
    monkeypatch.setattr(config, "DEPLOYMENT_PROFILE", "workstation")
    monkeypatch.setattr(config, "IDENTITY_PROVIDER", "local")
    monkeypatch.setattr(config, "OPERATING_PROFILE", "frontier")
    monkeypatch.setattr(agent_bridge, "_decl_times", {})
    monkeypatch.setattr(srv, "_USED_LOGIN_CODES", {})
    monkeypatch.setattr(srv, "_sign_in_failures", srv._RateLimiter())
    monkeypatch.setattr(srv, "_SIGN_IN_NOT_BEFORE", time.time() - 5)
    quiet = {name: logging.getLogger(name).level for name in ("httpx", "httpcore")}
    for name in quiet:
        logging.getLogger(name).setLevel(logging.WARNING)
    yield srv
    for name, level in quiet.items():
        logging.getLogger(name).setLevel(level)


def _client(srv, *, addr=REMOTE, headers=None):
    from fastapi.testclient import TestClient

    return TestClient(srv.app, client=addr, follow_redirects=False, headers=headers or {})


def _sign_in(c, key=None):
    """Redeem a fresh sign-in code in client `c`; returns the session's check value."""
    r = c.get(f"/?login={auth.mint_login_code(key or config.AUTH_TOKEN)}")
    assert r.status_code == 303
    return r.headers["location"].split(f"#{browser_session.FRAGMENT_KEY}=", 1)[1]


def _simulate_restart(srv, monkeypatch):
    """What a restart does to the auth state: the token is read again from the secrets store,
    sessions (in memory) are gone, and codes minted before the start are refused."""
    monkeypatch.setattr(config, "AUTH_TOKEN", _stored(config.SECRETS_FILE)["auth_token"])
    browser_session.clear()
    monkeypatch.setattr(srv, "_USED_LOGIN_CODES", {})
    monkeypatch.setattr(srv, "_SIGN_IN_NOT_BEFORE", time.time())


def test_after_cli_rotation_and_restart_the_old_token_and_its_codes_are_refused(
        server, monkeypatch, capsys):
    old = config.AUTH_TOKEN
    old_code = auth.mint_login_code(old, now=time.time() + 2)   # minted "after" the restart
    with _client(server) as c:
        check = _sign_in(c)
        assert c.get("/api/whoami", headers={browser_session.CHECK_HEADER: check}).status_code \
            == 200
        assert cli.main(["rotate-token"]) == 0
        capsys.readouterr()
        _simulate_restart(server, monkeypatch)
        assert c.get("/api/whoami").status_code == 401, "a session survived the restart"
    new = config.AUTH_TOKEN
    assert new != old
    with _client(server, headers={"X-Reforge-Token": old}) as c:
        assert c.get("/api/whoami").status_code == 401, "the old token still works"
    with _client(server, headers={"X-Reforge-Token": new}) as c:
        assert c.get("/api/whoami").status_code == 200
    with _client(server) as c:
        r = c.get(f"/?login={old_code}")
        assert r.status_code == 400 and "set-cookie" not in r.headers, \
            "a code keyed with the old token signed in"
        assert _sign_in(c)


def test_the_route_is_declared_with_the_sign_in_code_routes_permission():
    assert route_policy.ROUTE_PERMISSIONS[("POST", ROUTE)] == Permission.SETTINGS_WRITE.value
    assert route_policy.ROUTE_PERMISSIONS[("POST", ROUTE)] == \
        route_policy.ROUTE_PERMISSIONS[("POST", "/api/auth/sign-in-code")]


def test_only_the_access_token_header_may_rotate(server):
    before = config.SECRETS_FILE.read_bytes()
    token_before = config.AUTH_TOKEN
    with _client(server, addr=LOOPBACK) as c:                 # loopback trust, no session
        assert c.post(ROUTE).status_code == 403
    with _client(server) as c:                                # a signed-in tab, checked
        check = _sign_in(c)
        r = c.post(ROUTE, headers={browser_session.CHECK_HEADER: check})
        assert r.status_code == 403
    with _client(server, addr=LOOPBACK,
                 headers={"X-Reforge-Token": harness.current()}) as c:
        assert c.post(ROUTE).status_code == 403               # the harness: no settings:write
    with _client(server, addr=LOOPBACK,
                 headers={"X-Reforge-Token": harness.current(), harness.CLIENT_HEADER: "t"}) as c:
        assert c.post(ROUTE).status_code == 403               # the same, through retrace_mcp
    with _client(server) as c:                                # nothing at all, remote
        assert c.post(ROUTE).status_code == 401
    assert config.SECRETS_FILE.read_bytes() == before
    assert config.AUTH_TOKEN == token_before


def test_live_rotation_swaps_the_token_revokes_sessions_and_never_returns_it(server):
    old = config.AUTH_TOKEN
    harness_before = harness.token_path().read_bytes()
    old_code = auth.mint_login_code(old)
    signed_in = _client(server)
    with signed_in as tab:
        check = _sign_in(tab)
        assert tab.get("/api/whoami", headers={browser_session.CHECK_HEADER: check}) \
            .status_code == 200
        with _client(server, headers={"X-Reforge-Token": old}) as c:
            r = c.post(ROUTE)
        assert r.status_code == 200, r.text
        new = config.AUTH_TOKEN
        assert new != old and _stored(config.SECRETS_FILE)["auth_token"] == new
        body = r.text + json.dumps(dict(r.headers))
        ok = _absent(new, body) and _absent(old, body)
        assert ok, "a token is in the answer"
        payload = r.json()
        assert payload["rotated"] is True and payload["stored_in"] == str(config.SECRETS_FILE)
        assert payload["sessions_revoked"] == 1
        assert r.headers["cache-control"] == "no-store"
        assert tab.get("/api/whoami").status_code == 401, "a session survived the rotation"
    with _client(server, headers={"X-Reforge-Token": old}) as c:
        assert c.get("/api/whoami").status_code == 401, "the old token still works"
    with _client(server, headers={"X-Reforge-Token": new}) as c:
        assert c.get("/api/whoami").status_code == 200
    with _client(server) as c:
        assert c.get(f"/?login={old_code}").status_code == 400
        assert _sign_in(c)
    assert {k: _stored(config.SECRETS_FILE)[k] for k in OTHER_SECRETS} == OTHER_SECRETS
    assert harness.token_path().read_bytes() == harness_before, "the harness token changed"
    raw, entries = _audit_entries("auth.token_rotated")
    assert len(entries) == 1
    assert entries[0]["detail"]["via"] == "api" and entries[0]["detail"]["sessions_revoked"] == 1
    ok = _absent(new, raw) and _absent(old, raw)
    assert ok, "a token reached the audit trail"


def test_a_failed_write_changes_nothing_in_memory(server):
    old = config.AUTH_TOKEN

    def boom(src, dst):
        raise OSError("read-only file system (simulated)")

    real_replace = os.replace
    with _client(server) as tab:
        _sign_in(tab)
        os.replace = boom
        try:
            with _client(server, headers={"X-Reforge-Token": old}) as c:
                r = c.post(ROUTE)
        finally:
            os.replace = real_replace
        assert r.status_code == 500
    assert config.AUTH_TOKEN == old
    assert browser_session.clear() == 1, "sessions were revoked without a rotation"


def test_live_rotation_is_refused_when_the_token_comes_from_the_environment(server,
                                                                            monkeypatch):
    old = config.AUTH_TOKEN
    monkeypatch.setenv(auth.TOKEN_ENV, old)
    before = config.SECRETS_FILE.read_bytes()
    with _client(server, headers={"X-Reforge-Token": old}) as c:
        r = c.post(ROUTE)
    assert r.status_code == 409 and auth.TOKEN_ENV in r.text
    assert config.AUTH_TOKEN == old and config.SECRETS_FILE.read_bytes() == before


def test_the_versioned_path_behaves_the_same(server):
    old = config.AUTH_TOKEN
    with _client(server, addr=LOOPBACK) as c:
        assert c.post("/api/v1/auth/rotate-token").status_code == 403
    with _client(server, headers={"X-Reforge-Token": old}) as c:
        r = c.post("/api/v1/auth/rotate-token")
    assert r.status_code == 200 and r.json()["rotated"] is True
    ok = config.AUTH_TOKEN != old and _absent(config.AUTH_TOKEN, r.text)
    assert ok


def test_an_identity_provider_user_cannot_rotate(server, monkeypatch):
    """Even an administrator from the identity provider: the token is the local operator's."""
    from reforge import identity_providers as idp
    from reforge.identity import Principal, Role

    admin = Principal(subject="alice", display_name="alice", roles=frozenset({Role.ADMINISTRATOR}),
                      auth_method="oidc_bearer")

    async def as_admin(request, cfg):
        return admin

    monkeypatch.setattr(idp, "resolve_async", as_admin)
    old = config.AUTH_TOKEN
    before = config.SECRETS_FILE.read_bytes()
    with _client(server, headers={"X-Reforge-Token": old}) as c:
        r = c.post(ROUTE)
    assert r.status_code == 403
    assert config.AUTH_TOKEN == old and config.SECRETS_FILE.read_bytes() == before


def test_an_audit_failure_after_the_swap_still_answers_success(server, monkeypatch):
    from reforge import audit

    def broken(*a, **k):
        raise RuntimeError("audit backend down (simulated)")

    old = config.AUTH_TOKEN
    monkeypatch.setattr(audit, "record", broken)
    with _client(server, headers={"X-Reforge-Token": old}) as c:
        r = c.post(ROUTE)
    assert r.status_code == 200 and "warning" in r.json()
    assert config.AUTH_TOKEN != old


def test_replaced_tokens_stay_redacted(server):
    from reforge import redact

    old = config.AUTH_TOKEN
    with _client(server, headers={"X-Reforge-Token": old}) as c:
        assert c.post(ROUTE).status_code == 200
    ok = _absent(old, redact.redact(f"leaked earlier: {old} in a log line"))
    assert ok, "a rotated-away token is no longer redacted"


# --------------------------------------------------------------------------- races
def _admitted_request(token, generation):
    from types import SimpleNamespace

    return SimpleNamespace(headers={"X-Reforge-Token": token},
                           state=SimpleNamespace(admitted_by=auth.TOKEN,
                                                 token_generation=generation))


def test_a_request_admitted_before_a_rotation_cannot_mint_under_the_new_token(server):
    """Reviewer's race, made deterministic: `_auth_guard` admitted the old token, the rotation
    completed while the middleware yielded, then the handler ran."""
    old = config.AUTH_TOKEN
    request = _admitted_request(old, auth.generation())
    assert server._mint_for_token_caller(request)              # before: fine
    with _client(server, headers={"X-Reforge-Token": old}) as c:
        assert c.post(ROUTE).status_code == 200
    with pytest.raises(server.APIError) as caught:
        server._mint_for_token_caller(request)
    assert caught.value.status == 401


def test_a_rotation_during_minting_drops_the_code(server, monkeypatch):
    old = config.AUTH_TOKEN
    request = _admitted_request(old, auth.generation())
    real = auth.mint_login_code

    def mint_then_rotate(key, **kw):
        code = real(key, **kw)
        auth.swap_token(auth.new_access_token())                # a rotation lands meanwhile
        return code

    monkeypatch.setattr(auth, "mint_login_code", mint_then_rotate)
    with pytest.raises(server.APIError) as caught:
        server._mint_for_token_caller(request)
    assert caught.value.status == 401


async def _race_sign_in(srv):
    import asyncio

    import httpx

    old = config.AUTH_TOKEN
    tr = httpx.ASGITransport(app=srv.app, client=REMOTE)
    async with httpx.AsyncClient(transport=tr, base_url="http://127.0.0.1:8000") as c:
        hdr = {"X-Reforge-Token": old}
        rot = asyncio.create_task(c.post(ROUTE, headers=hdr))
        tasks = []
        while not rot.done() and len(tasks) < 400:
            tasks.append(asyncio.create_task(c.post("/api/auth/sign-in-code", headers=hdr)))
            await asyncio.sleep(0)
        rs = await asyncio.gather(*tasks)
        r = await rot
    new = config.AUTH_TOKEN
    stolen = sum(1 for x in rs if x.status_code == 200 and auth.check_login_code(
        x.json()["url"].split("?login=", 1)[1], new, {}))
    return r.status_code, stolen


def test_sign_in_codes_racing_a_rotation_are_never_valid_under_the_new_token(server,
                                                                            monkeypatch):
    """The reviewer's PoC: before the fix some trials minted codes under the new token for a
    caller that presented the old one."""
    import asyncio

    for _ in range(8):
        monkeypatch.setattr(server, "_rate_limiter", server._RateLimiter())
        monkeypatch.setattr(server, "_USED_LOGIN_CODES", {})
        status, stolen = asyncio.run(_race_sign_in(server))
        assert status == 200 and stolen == 0


def test_concurrent_rotations_leave_memory_and_file_in_step(server, monkeypatch):
    """The reviewer's desync PoC: two rotations with the same token interleaved, so memory held
    one new token and the file another. Now the second is refused (its token was replaced)."""
    import asyncio
    import threading

    import httpx

    real = auth.write_access_token
    calls = {"n": 0}
    lock = threading.Lock()

    def slow_first(path, token, *, legacy=None):
        with lock:
            calls["n"] += 1
            n = calls["n"]
        real(path, token, legacy=legacy)
        if n == 1:
            time.sleep(0.05)

    monkeypatch.setattr(auth, "write_access_token", slow_first)
    old = config.AUTH_TOKEN

    async def run():
        tr = httpx.ASGITransport(app=server.app, client=REMOTE)
        async with httpx.AsyncClient(transport=tr, base_url="http://127.0.0.1:8000") as c:
            a = asyncio.create_task(c.post(ROUTE, headers={"X-Reforge-Token": old}))
            await asyncio.sleep(0.01)
            b = asyncio.create_task(c.post(ROUTE, headers={"X-Reforge-Token": old}))
            return await asyncio.gather(a, b)

    rs = asyncio.run(run())
    assert sorted(x.status_code for x in rs) == [200, 401]
    ok = _stored(config.SECRETS_FILE)["auth_token"] == config.AUTH_TOKEN != old
    assert ok, "memory and file disagree"


def test_save_secrets_racing_a_rotation_keeps_both(server, monkeypatch):
    """Without the shared lock `save_secrets` read the store before the rotation wrote it and
    wrote the old token back over the new one."""
    import threading

    real = auth.write_access_token
    written = threading.Event()

    def write_then_pause(path, token, *, legacy=None):
        real(path, token, legacy=legacy)
        written.set()
        time.sleep(0.1)                        # still inside the rotation

    monkeypatch.setattr(auth, "write_access_token", write_then_pause)
    old = config.AUTH_TOKEN
    rotation = threading.Thread(target=auth.rotate_live, args=(old, auth.generation()))
    rotation.start()
    assert written.wait(5)
    saver = threading.Thread(target=config.save_secrets, args=({"neo4j_password": "changed"},))
    saver.start()
    rotation.join(5)
    saver.join(5)
    data = _stored(config.SECRETS_FILE)
    ok = data["auth_token"] == config.AUTH_TOKEN != old
    assert ok, "the rotated token was overwritten"
    assert data["neo4j_password"] == "changed"
    assert data["anthropic_api_key"] == OTHER_SECRETS["anthropic_api_key"]


# --------------------------------------------------------------------------- event streams
# Starlette's TestClient collects a whole response before returning it, so an endless stream is
# driven here through the handler's body iterator, with the request state `_auth_guard` sets.
def _stream_request(admitted, *, generation=None, cookie=""):
    from types import SimpleNamespace

    return SimpleNamespace(state=SimpleNamespace(admitted_by=admitted,
                                                 token_generation=generation),
                           cookies={browser_session.COOKIE: cookie} if cookie else {},
                           headers={})


async def _drive(srv, request, pid, revoke) -> bool:
    """Open the stream, read one keepalive, run `revoke`, then True when the stream ends by
    itself within a bounded number of keepalives."""
    response = await srv.stream(pid, request)
    body = response.body_iterator
    first = await body.__anext__()
    assert str(first).startswith(": keepalive")
    revoke()
    for _ in range(200):
        try:
            await body.__anext__()
        except StopAsyncIteration:
            return True
    await body.aclose()
    return False


def test_a_stream_opened_with_the_token_ends_after_a_rotation(server, monkeypatch):
    import asyncio

    monkeypatch.setattr(server, "_STREAM_KEEPALIVE_S", 0.01)
    pid = server.store.create().id
    old = config.AUTH_TOKEN
    request = _stream_request(auth.TOKEN, generation=auth.generation())

    def rotate():
        auth.rotate_live(old, auth.generation())

    assert asyncio.run(_drive(server, request, pid, rotate)), "the stream outlived the rotation"


def test_a_stream_opened_with_a_session_ends_at_logout_and_rotation(server, monkeypatch):
    import asyncio

    monkeypatch.setattr(server, "_STREAM_KEEPALIVE_S", 0.01)
    pid = server.store.create().id
    for revoke_all in (False, True):
        sid, _check = browser_session.create()
        request = _stream_request(auth.SESSION, cookie=sid)

        def revoke():
            if revoke_all:
                auth.rotate_live(config.AUTH_TOKEN, auth.generation(),
                                 on_swap=browser_session.clear)
            else:
                assert browser_session.revoke(sid)          # what logout does

        assert asyncio.run(_drive(server, request, pid, revoke)), \
            "the stream outlived the session"


def test_a_stream_whose_credential_holds_keeps_going(server, monkeypatch):
    import asyncio

    monkeypatch.setattr(server, "_STREAM_KEEPALIVE_S", 0.01)
    pid = server.store.create().id
    request = _stream_request(auth.TOKEN, generation=auth.generation())
    assert asyncio.run(_drive(server, request, pid, lambda: None)) is False


# --------------------------------------------------------------------------- CLI branches
def test_the_command_notes_a_cleaned_legacy_file_and_authentication_off(store, capsys,
                                                                        monkeypatch):
    """The reviewer's CLI PoC."""
    legacy = config.LEGACY_SECRETS_FILE
    legacy.parent.mkdir(parents=True)
    legacy.write_text(store.read_text(encoding="utf-8"), encoding="utf-8")
    old = config.AUTH_TOKEN
    monkeypatch.setattr(config, "AUTH_REQUIRED", False)
    assert cli.main(["rotate-token"]) == 0
    out = capsys.readouterr()
    text = out.out + out.err
    new = _stored(store)["auth_token"]
    ok = _absent(new, text) and _absent(old, text)
    assert ok, "a token was printed"
    assert "older location" in out.err and str(legacy) in out.err
    assert "authentication is off" in out.err
    assert auth.TOKEN_ENV in out.out, "the REFORGE_TOKEN caveat is missing"
    assert "auth_token" not in _stored(legacy)


# --------------------------------------------------------------------------- the secrets lock
def _hold(path, seconds=3.0):
    """Another process holding `flock(LOCK_EX)` on `path` (a directory or a file)."""
    holder = subprocess.Popen(
        [sys.executable, "-I", "-c",
         "import fcntl,os,sys,time; fd=os.open(sys.argv[1],os.O_RDONLY); "
         "fcntl.flock(fd,fcntl.LOCK_EX); print('held',flush=True); time.sleep(float(sys.argv[2]))",
         str(path), str(seconds)], stdout=subprocess.PIPE, text=True)
    assert holder.stdout.readline().strip() == "held"
    return holder


@pytest.mark.skipif(os.name != "posix", reason="flock")
def test_a_lock_on_the_state_directory_no_longer_stalls_a_write(store):
    """The re-check's PoC: anyone who can open the state directory read-only could flock it,
    and save_secrets (run on the event loop by POST /api/settings) waited for as long as they
    held it. The lock is a 0600 file of our own now; the directory lock is irrelevant."""
    holder = _hold(store.parent)
    try:
        t = time.monotonic()
        config.save_secrets({"neo4j_password": "changed-while-dir-locked"})
        waited = time.monotonic() - t
    finally:
        holder.kill()
        holder.wait()
    assert waited < 1.0
    assert _stored(store)["neo4j_password"] == "changed-while-dir-locked"


@pytest.mark.skipif(os.name != "posix", reason="flock")
def test_a_held_lock_fails_the_write_within_the_bound(store, server, monkeypatch, caplog):
    monkeypatch.setattr(auth, "SECRETS_LOCK_TIMEOUT_S", 0.5)
    config.save_secrets({"neo4j_password": "first"})          # creates the lock file
    lock = store.parent / auth.LOCK_FILENAME
    before = store.read_bytes()
    old = config.AUTH_TOKEN
    holder = _hold(lock, seconds=10)
    try:
        t = time.monotonic()
        config.save_secrets({"neo4j_password": "second"})
        waited = time.monotonic() - t
        assert 0.4 <= waited < 3.0, waited
        assert store.read_bytes() == before, "a write went through without the lock"
        assert "could not persist secrets" in caplog.text
        with _client(server, headers={"X-Reforge-Token": old}) as c:
            t = time.monotonic()
            r = c.post(ROUTE)
            assert time.monotonic() - t < 3.0
        assert r.status_code == 503 and "secrets_busy" in r.text
        assert config.AUTH_TOKEN == old and store.read_bytes() == before
    finally:
        holder.kill()
        holder.wait()


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_the_lock_file_is_ours_and_0600(store):
    config.save_secrets({"neo4j_password": "x"})
    lock = store.parent / auth.LOCK_FILENAME
    st = lock.lstat()
    assert stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600
    assert st.st_uid == os.geteuid()


@pytest.mark.skipif(os.name != "posix", reason="POSIX links")
def test_a_lock_file_that_is_a_link_is_refused(store, tmp_path_factory):
    target = tmp_path_factory.mktemp("elsewhere") / "target"
    target.write_text("untouched", encoding="utf-8")
    (store.parent / auth.LOCK_FILENAME).symlink_to(target)
    before = store.read_bytes()
    with pytest.raises(auth.SecretsBusy, match="symbolic link"):
        auth.rotate_access_token(environ={})
    assert store.read_bytes() == before and target.read_text(encoding="utf-8") == "untouched"


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX owners")
def test_a_lock_file_another_account_owns_is_refused(store, monkeypatch):
    config.save_secrets({"neo4j_password": "x"})               # the lock file exists, ours
    real = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: real + 1)
    before = store.read_bytes()
    with pytest.raises(auth.SecretsBusy, match="another account"):
        auth.rotate_access_token(environ={})
    assert store.read_bytes() == before


def test_a_stream_without_an_admission_record_fails_closed(server, monkeypatch):
    import asyncio
    from types import SimpleNamespace

    monkeypatch.setattr(server, "_STREAM_KEEPALIVE_S", 0.01)
    pid = server.store.create().id
    request = SimpleNamespace(state=SimpleNamespace(), cookies={}, headers={})

    async def run():
        response = await server.stream(pid, request)
        with pytest.raises(StopAsyncIteration):
            await response.body_iterator.__anext__()

    asyncio.run(run())


def test_the_settings_route_persists_off_the_event_loop(server, monkeypatch):
    import asyncio

    seen = []

    def persist(values):
        try:
            asyncio.get_running_loop()
            seen.append("on the loop")
        except RuntimeError:
            seen.append("worker thread")
        return config.STATE_ROOT / "settings.json"

    monkeypatch.setattr(config, "persist_settings", persist)
    with _client(server, headers={"X-Reforge-Token": config.AUTH_TOKEN}) as c:
        r = c.post("/api/settings", json={"persist": True, "analyst_name": "Test Analyst"})
    assert r.status_code == 200, r.text
    assert seen == ["worker thread"]


# --------------------------------------------------------------------------- rotate-token --live
# `retrace rotate-token --live` asks a running ReTrace to rotate over loopback (batch 14). The app
# is served by uvicorn on 127.0.0.1 (an ephemeral port) in a thread of this process; nothing else
# is contacted.
@pytest.fixture()
def live(server, monkeypatch):
    import threading

    import uvicorn

    cfg = uvicorn.Config(server.app, host="127.0.0.1", port=0, log_level="warning",
                         lifespan="off", access_log=False)
    srv = uvicorn.Server(cfg)
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    deadline = time.time() + 20
    while not srv.started and thread.is_alive() and time.time() < deadline:
        time.sleep(0.02)
    assert srv.started, "the test server did not start"
    port = srv.servers[0].sockets[0].getsockname()[1]
    monkeypatch.setattr(config, "HOST", "127.0.0.1")
    monkeypatch.setattr(config, "PORT", port)
    yield port
    srv.should_exit = True
    thread.join(timeout=10)


def _closed_port() -> int:
    import socket

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _no_connection(monkeypatch):
    import http.client

    def refuse(*a, **k):
        raise AssertionError("a connection was attempted")

    monkeypatch.setattr(http.client, "HTTPConnection", refuse)


def test_live_rotation_rotates_the_running_server_and_revokes_its_sessions(live, capsys):
    old = config.AUTH_TOKEN
    harness_before = harness.token_path().read_bytes()
    with _client(srv_mod()) as tab:
        check = _sign_in(tab)
        assert tab.get("/api/whoami", headers={browser_session.CHECK_HEADER: check}) \
            .status_code == 200
        assert cli.main(["rotate-token", "--live"]) == 0
        assert tab.get("/api/whoami").status_code == 401, "a session survived the rotation"
    out = capsys.readouterr()
    text = out.out + out.err
    new = config.AUTH_TOKEN
    assert new != old and _stored(config.SECRETS_FILE)["auth_token"] == new
    ok = _absent(new, text) and _absent(old, text)
    assert ok, "a token was printed"
    assert "Rotated live" in out.out and str(config.SECRETS_FILE) in out.out
    assert "1 browser session(s)" in out.out
    with _client(srv_mod(), headers={"X-Reforge-Token": old}) as c:
        assert c.get("/api/whoami").status_code == 401, "the old token still works"
    assert harness.token_path().read_bytes() == harness_before
    raw, entries = _audit_entries("auth.token_rotated")
    assert len(entries) == 1 and entries[0]["detail"]["via"] == "api"
    ok = _absent(new, raw) and _absent(old, raw)
    assert ok


def srv_mod():
    from reforge import server as srv

    return srv


def test_live_rotation_reports_an_unreachable_server_and_changes_nothing(store, capsys,
                                                                       monkeypatch):
    before = store.read_bytes()
    old = config.AUTH_TOKEN
    monkeypatch.setattr(config, "HOST", "127.0.0.1")
    monkeypatch.setattr(config, "PORT", _closed_port())
    assert cli.main(["rotate-token", "--live"]) == cli.EXIT_UNREACHABLE
    out = capsys.readouterr()
    text = out.out + out.err
    assert "no ReTrace answered" in out.err and "--fallback-to-file" in out.err
    ok = _absent(old, text)
    assert ok
    assert store.read_bytes() == before and config.AUTH_TOKEN == old
    assert _audit_entries("auth.token_rotated")[1] == []


def test_the_file_fallback_needs_its_flag_and_applies_only_when_nobody_answers(store, capsys,
                                                                             monkeypatch):
    old = config.AUTH_TOKEN
    monkeypatch.setattr(config, "HOST", "127.0.0.1")
    monkeypatch.setattr(config, "PORT", _closed_port())
    assert cli.main(["rotate-token", "--live", "--fallback-to-file"]) == 0
    out = capsys.readouterr()
    text = out.out + out.err
    new = _stored(store)["auth_token"]
    assert new != old
    ok = _absent(new, text) and _absent(old, text)
    assert ok, "a token was printed"
    assert "file only" in out.out and "restart" in out.out.lower()
    raw, entries = _audit_entries("auth.token_rotated")
    assert len(entries) == 1 and entries[0]["detail"]["via"] == "cli"
    # Without --live the flag is refused rather than silently ignored.
    assert cli.main(["rotate-token", "--fallback-to-file"]) == 2


@pytest.mark.parametrize("host", ["203.0.113.9", "192.168.1.10", "10.0.0.1", "example.test",
                                  "retrace.local", "::ffff:203.0.113.9", "2001:db8::1", ""])
def test_live_rotation_refuses_a_non_loopback_host_without_connecting(store, capsys,
                                                                    monkeypatch, host):
    before = store.read_bytes()
    _no_connection(monkeypatch)
    monkeypatch.setattr(config, "HOST", host)
    assert cli.main(["rotate-token", "--live", "--fallback-to-file"]) == 2
    assert "loopback" in capsys.readouterr().err
    assert store.read_bytes() == before
    monkeypatch.setattr(config, "HOST", "127.0.0.1")
    assert cli.main(["rotate-token", "--live", "--host", host or "nowhere"]) == 2
    assert store.read_bytes() == before


@pytest.mark.parametrize("host,target", [("127.0.0.1", "127.0.0.1"), ("localhost", "127.0.0.1"),
                                         ("LOCALHOST", "127.0.0.1"), ("0.0.0.0", "127.0.0.1"),
                                         ("::", "::1"), ("::1", "::1"), ("[::1]", "::1"),
                                         ("127.0.0.2", "127.0.0.2"),
                                         ("::ffff:127.0.0.1", "127.0.0.1")])
def test_loopback_targets(host, target):
    assert cli._loopback_target(host) == target


@pytest.mark.parametrize("trust_loopback", [False, True])
def test_live_rotation_withholds_a_token_the_server_does_not_hold(live, capsys, monkeypatch,
                                                                  trust_loopback):
    """A server holding another token (another state directory, REFORGE_TOKEN) cannot answer
    the hello for this one, so it is treated like any unproven peer: the token is not sent and
    nothing is rotated, whatever its loopback trust."""
    monkeypatch.setattr(config, "AUTH_TRUST_LOCALHOST", trust_loopback)
    before = config.SECRETS_FILE.read_bytes()
    old = config.AUTH_TOKEN
    wrong = auth.new_access_token()
    monkeypatch.setattr(cli, "_live_token", lambda: wrong)
    assert cli.main(["rotate-token", "--live", "--fallback-to-file"]) == 2
    out = capsys.readouterr()
    text = out.out + out.err
    assert "did not prove" in out.err and "NOT sent" in out.err
    ok = _absent(wrong, text) and _absent(old, text)
    assert ok
    assert config.SECRETS_FILE.read_bytes() == before and config.AUTH_TOKEN == old, \
        "a server that answered must never trigger the file fallback"


def test_live_rotation_reports_a_busy_secrets_store(live, capsys, monkeypatch):
    before = config.SECRETS_FILE.read_bytes()
    old = config.AUTH_TOKEN

    def busy(*a, **k):
        raise auth.SecretsBusy("the secrets store is locked by another writer (test)")

    monkeypatch.setattr(auth, "rotate_live", busy)
    assert cli.main(["rotate-token", "--live", "--fallback-to-file"]) == 2
    out = capsys.readouterr()
    assert "secrets_busy" in out.err and "Try again" in out.err
    ok = _absent(old, out.out + out.err)
    assert ok
    assert config.SECRETS_FILE.read_bytes() == before and config.AUTH_TOKEN == old


def test_live_rotation_without_a_configured_token_does_not_connect(store, capsys, monkeypatch):
    _no_connection(monkeypatch)
    monkeypatch.setattr(config, "AUTH_TOKEN", "")
    assert cli.main(["rotate-token", "--live"]) == 2
    assert "no access token" in capsys.readouterr().err


# --------------------------------------------------------------------------- --live: the peer
# Batch 14 review. F2: the token went to whatever listened on the loopback port (another local
# user can squat it while ReTrace is stopped). Now the peer must first answer the hello with a
# proof only the token holder can compute, on the same socket that later carries the token. F1:
# a lost answer AFTER the rotation request was sent fell back to rotating the file, desyncing the
# file from a server that had already rotated. These fake peers record every byte they receive.
class _Peer:
    """A raw TCP peer on 127.0.0.1. `mode` says how it answers; `received` is every byte sent to
    it, across connections."""

    def __init__(self, mode, token=""):
        import socket
        import threading

        self.mode, self.token = mode, token
        self.received = bytearray()
        self.connections = 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _read_request(self, conn):
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                return None
            self.received += chunk
            buf += chunk
        return buf.split(b"\r\n", 1)[0].decode("latin-1")

    @staticmethod
    def _answer(conn, status, body: bytes, close=False, length=None):
        head = (f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(body) if length is None else length}\r\n"
                + ("Connection: close\r\n" if close else "") + "\r\n")
        conn.sendall(head.encode() + body)

    def _proof(self, line):
        import re as _re

        n = _re.search(r"[?&]n=([0-9a-f]+)", line).group(1)
        return (auth.hello_proof(self.token, n, auth.hello_binding("127.0.0.1", self.port))
                if self.token else "0" * 64)

    def _serve(self):

        self.sock.settimeout(0.2)
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (TimeoutError, OSError):
                continue
            self.connections += 1
            try:
                self._handle(conn)
            except OSError:
                pass
            finally:
                conn.close()

    def _linger(self, conn, seconds=30.0):
        conn.settimeout(0.1)
        end = time.time() + seconds
        while time.time() < end and not self.stop.is_set():
            try:
                chunk = conn.recv(4096)
            except OSError:
                continue
            if not chunk:
                return
            self.received += chunk

    def _handle(self, conn):
        mode = self.mode
        line = self._read_request(conn)
        if line is None:
            return
        if mode == "silent":
            return self._linger(conn)
        if mode == "close_now":
            return
        if mode == "not_found":
            self._answer(conn, 404, b'{"error": {"code": "not_found"}}')
            return self._linger(conn, 2)
        if mode == "wrong_proof":
            self._answer(conn, 200, json.dumps({"proof": "ab" * 32}).encode())
            return self._linger(conn, 2)
        proof = json.dumps({"proof": self._proof(line)}).encode()
        if mode == "close_after_hello":
            self._answer(conn, 200, proof, close=True)
            return
        self._answer(conn, 200, proof)
        line = self._read_request(conn)                     # the rotation request
        if line is None:
            return
        if mode == "stall_after_post":
            return self._linger(conn)
        if mode == "drip_after_post":
            self._answer(conn, 200, b"", length=1000)
            for _ in range(200):
                if self.stop.is_set():
                    return
                conn.sendall(b" ")
                time.sleep(0.1)
            return
        if mode in ("refuse401", "refuse403"):
            code, st = ("unauthorized", 401) if mode == "refuse401" else ("session_required", 403)
            self._answer(conn, st, json.dumps({"error": {"code": code, "message": "no"}}).encode())
            return
        if mode == "echo":
            msg = f"echo {self.token} \x1b[31mred\x1b[0m \u202eevil\x07"
            self._answer(conn, 409, json.dumps({"error": {"code": "x", "message": msg}}).encode())
            return

    def close(self):
        self.stop.set()
        self.sock.close()
        self.thread.join(timeout=5)


@pytest.fixture()
def peer(store, monkeypatch):
    made = []

    def make(mode, token=""):
        p = _Peer(mode, token)
        made.append(p)
        monkeypatch.setattr(config, "HOST", "127.0.0.1")
        monkeypatch.setattr(config, "PORT", p.port)
        return p

    yield make
    for p in made:
        p.close()


@pytest.mark.parametrize("mode", ["wrong_proof", "not_found", "silent", "close_now"])
def test_a_squatter_never_receives_the_token(peer, capsys, monkeypatch, mode):
    monkeypatch.setattr(cli, "LIVE_TIMEOUT_S", 1.5)
    before = config.SECRETS_FILE.read_bytes()
    token = config.AUTH_TOKEN
    squatter = peer(mode)
    started = time.monotonic()
    assert cli.main(["rotate-token", "--live", "--fallback-to-file"]) == 2
    assert time.monotonic() - started < 10
    out = capsys.readouterr()
    assert "was NOT sent" in out.err or "NOT sent" in out.err
    time.sleep(0.3)
    ok = _absent(token, bytes(squatter.received).decode("latin-1")) and \
        _absent(token, out.out + out.err)
    assert ok, "the token reached the squatter or the output"
    assert b"GET /api/auth/hello?n=" in squatter.received or mode == "close_now"
    assert b"rotate-token" not in squatter.received
    assert squatter.connections == 1, "no second connection"
    assert config.SECRETS_FILE.read_bytes() == before, "a peer that answered triggered the fallback"


def test_a_peer_that_closes_after_the_hello_never_gets_the_token(peer, capsys):
    """Even with a valid proof: the token goes only on the socket that proved itself."""
    token = config.AUTH_TOKEN
    p = peer("close_after_hello", token)
    assert cli.main(["rotate-token", "--live"]) == 2
    out = capsys.readouterr()
    assert "closed the connection" in out.err
    time.sleep(0.3)
    ok = _absent(token, bytes(p.received).decode("latin-1"))
    assert ok and p.connections == 1


@pytest.mark.parametrize("mode", ["stall_after_post", "drip_after_post"])
def test_a_lost_answer_after_the_request_is_unknown_and_never_falls_back(peer, capsys,
                                                                       monkeypatch, mode):
    monkeypatch.setattr(cli, "LIVE_TIMEOUT_S", 1.5)
    before = config.SECRETS_FILE.read_bytes()
    p = peer(mode, config.AUTH_TOKEN)
    started = time.monotonic()
    assert cli.main(["rotate-token", "--live", "--fallback-to-file"]) == cli.EXIT_UNKNOWN
    elapsed = time.monotonic() - started
    assert elapsed < 5, f"the deadline did not bound the exchange ({elapsed:.1f} s)"
    out = capsys.readouterr()
    assert "OUTCOME UNKNOWN" in out.err and "Do NOT rotate the file" in out.err
    assert config.SECRETS_FILE.read_bytes() == before
    ok = _absent(config.AUTH_TOKEN, out.out + out.err)
    assert ok
    assert b"POST /api/auth/rotate-token" in p.received


def test_a_late_answer_from_a_server_that_rotated_leaves_file_and_server_in_step(
        live, capsys, monkeypatch):
    """The reviewer's PoC: the server rotates (file and memory), its answer comes after the
    CLI's deadline. Before: the fallback then rotated the file again, locking the owner out."""
    from reforge import audit
    from reforge import server as srv

    real = audit.record

    def slow(action, *a, **k):
        if action == "auth.token_rotated":
            time.sleep(2.0)
        return real(action, *a, **k)

    monkeypatch.setattr(srv.audit, "record", slow)
    monkeypatch.setattr(cli, "LIVE_TIMEOUT_S", 1.0)
    old = config.AUTH_TOKEN
    assert cli.main(["rotate-token", "--live", "--fallback-to-file"]) == cli.EXIT_UNKNOWN
    time.sleep(2.5)
    out = capsys.readouterr()
    assert "OUTCOME UNKNOWN" in out.err
    ok = config.AUTH_TOKEN != old and _stored(config.SECRETS_FILE)["auth_token"] == \
        config.AUTH_TOKEN
    assert ok, "the file and the running server disagree"


def test_server_text_echoing_the_token_is_scrubbed(peer, capsys):
    """Defence in depth: whatever a proven server answers, the token sent is never printed, nor
    are terminal escape, control or bidi characters."""
    token = config.AUTH_TOKEN
    peer("echo", token)
    assert cli.main(["rotate-token", "--live"]) == 2
    err = capsys.readouterr().err
    ok = _absent(token, err)
    assert ok and "echo ***" in err and "red" in err
    assert "\x1b" not in err and "\u202e" not in err and "\x07" not in err


# --------------------------------------------------------------------------- the hello route
TESTSERVER = auth.hello_binding("testserver", 80)            # TestClient's scope["server"]


def test_the_hello_route_proves_the_token_to_a_loopback_client_without_a_credential(
        server, monkeypatch):
    monkeypatch.setattr(config, "AUTH_TRUST_LOCALHOST", False)
    nonce = "0123456789abcdef" * 2
    with _client(server, addr=LOOPBACK) as c:                # loopback, no credential, no trust
        r = c.get(f"/api/auth/hello?n={nonce}")
        assert r.status_code == 200, r.text
        ok = r.json()["proof"] == auth.hello_proof(config.AUTH_TOKEN, nonce, TESTSERVER)
        assert ok and r.headers["cache-control"] == "no-store"
        assert r.json()["bound_to"] == TESTSERVER and r.json()["context"] == "retrace-hello-v2"
        ok = _absent(config.AUTH_TOKEN, r.text)
        assert ok
        for bad in ("", "abc", "G" * 32, "0" * 31, "0" * 65, "AB" * 16, "0" * 32 + "%0a"):
            assert c.get(f"/api/auth/hello?n={bad}").status_code == 400, bad
        # Only this exact GET is open: neighbours still need a credential.
        assert c.post(f"/api/auth/hello?n={nonce}").status_code in (401, 405)
        assert c.get(f"/api/auth/hello/x?n={nonce}").status_code == 401
        assert c.get("/api/whoami").status_code == 401


@pytest.mark.parametrize("addr", [REMOTE, ("192.168.1.20", 5), ("2001:db8::7", 5)])
def test_off_loopback_the_hello_route_needs_the_usual_credential(server, monkeypatch, addr):
    """Review H1: a team deployment must not publish a proof oracle. Off loopback the door
    treats the hello like any route: 401 without a credential, answered with one."""
    monkeypatch.setattr(config, "AUTH_TRUST_LOCALHOST", True)
    nonce = "f" * 32
    with _client(server, addr=addr) as c:
        r = c.get(f"/api/auth/hello?n={nonce}")
        assert r.status_code == 401 and "proof" not in r.text
    with _client(server, addr=addr, headers={"X-Reforge-Token": config.AUTH_TOKEN}) as c:
        r = c.get(f"/api/auth/hello?n={nonce}")
        assert r.status_code == 200
    assert auth.admitted_by(auth.HELLO_PATH, "GET", addr[0], token_provided="",
                            token_expected="t" * 40, auth_required=True,
                            trust_localhost=True) == ""
    for host in ("127.0.0.1", "127.0.0.9", "::1", "::ffff:127.0.0.1"):
        assert auth.admitted_by(auth.HELLO_PATH, "GET", host, token_provided="",
                                token_expected="t" * 40, auth_required=True,
                                trust_localhost=False) == auth.HELLO, host
    for host in ("localhost", "", "0.0.0.0", "10.0.0.1"):
        assert auth.admitted_by(auth.HELLO_PATH, "GET", host, token_provided="",
                                token_expected="t" * 40, auth_required=True,
                                trust_localhost=False) == "", host


def test_the_hello_proof_is_domain_separated_bound_and_bounded():
    key = auth.new_access_token()
    nonce = "a" * 32
    here = auth.hello_binding("127.0.0.1", 8000)
    proof = auth.hello_proof(key, nonce, here)
    assert len(proof) == 64 and proof != auth.hello_proof(key, "a" * 33, here)
    assert proof != auth.hello_proof(auth.new_access_token(), nonce, here)
    # Bound to the socket address: another port or address is another proof.
    assert proof != auth.hello_proof(key, nonce, auth.hello_binding("127.0.0.1", 8001))
    assert proof != auth.hello_proof(key, nonce, auth.hello_binding("127.0.0.2", 8000))
    # Not a sign-in MAC under any expiry: the contexts differ (`retrace-login-v2`).
    assert proof[:32] != auth._login_mac(key, 0, nonce)
    for bad in ("", "A" * 32, "a" * 31, "a" * 65, "z" * 32):
        with pytest.raises(ValueError):
            auth.hello_proof(key, bad, here)
    for bad_binding in ("", "a|b:1", "x" * 301):
        with pytest.raises(ValueError):
            auth.hello_proof(key, nonce, bad_binding)
    with pytest.raises(ValueError):
        auth.hello_proof("", nonce, here)


@pytest.mark.parametrize("host,port,expected", [
    ("127.0.0.1", 8000, "127.0.0.1:8000"), ("::1", 8000, "[::1]:8000"),
    ("[::1]", "8000", "[::1]:8000"), ("0:0:0:0:0:0:0:1", 8000, "[::1]:8000"),
    ("::ffff:127.0.0.1", 8000, "127.0.0.1:8000"), ("fe80::1%lo0", 9, "[fe80::1]:9"),
    ("TestServer", 80, "testserver:80")])
def test_the_binding_is_spelled_one_way(host, port, expected):
    assert auth.hello_binding(host, port) == expected
    for bad in ((None, 80), ("127.0.0.1", 0), ("127.0.0.1", 70000), ("a b", 80), ("x|y", 80)):
        with pytest.raises((ValueError, TypeError)):
            auth.hello_binding(*bad)


def test_the_hello_route_is_rate_limited(server, monkeypatch):
    monkeypatch.setattr(config, "RATE_LIMIT_PER_MINUTE", 5)
    monkeypatch.setattr(server, "_rate_limiter", server._RateLimiter())
    nonce = "0" * 32
    with _client(server, addr=LOOPBACK) as c:
        codes = [c.get(f"/api/auth/hello?n={nonce}").status_code for _ in range(8)]
    assert codes.count(200) == 5 and codes.count(429) == 3


def test_the_hello_route_answers_409_with_authentication_off(server, monkeypatch):
    monkeypatch.setattr(config, "AUTH_REQUIRED", False)
    with _client(server, addr=LOOPBACK) as c:
        assert c.get("/api/auth/hello?n=" + "0" * 32).status_code == 409


def test_a_relaying_squatter_never_receives_the_token(live, capsys, monkeypatch):
    """Review R1 (the reviewer's PoC as a test): a listener on the CLI's target port forwards
    the connection to the real ReTrace on another port. The real server's proof is bound to ITS
    socket address, so the CLI (bound to its target) rejects it and never sends the token."""
    import socket
    import threading

    real_port = live
    captured = bytearray()
    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(4)
    relay_port = lsock.getsockname()[1]

    def pump(a, b, log):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                if log:
                    captured.extend(d)
                b.sendall(d)
        except OSError:
            pass
        finally:
            for x in (a, b):
                try:
                    x.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def run():
        while True:
            try:
                c, _ = lsock.accept()
            except OSError:
                return
            u = socket.create_connection(("127.0.0.1", real_port))
            threading.Thread(target=pump, args=(u, c, False), daemon=True).start()
            threading.Thread(target=pump, args=(c, u, True), daemon=True).start()

    threading.Thread(target=run, daemon=True).start()
    old = config.AUTH_TOKEN
    before = config.SECRETS_FILE.read_bytes()
    try:
        monkeypatch.setattr(config, "PORT", relay_port)
        assert cli.main(["rotate-token", "--live", "--fallback-to-file"]) == 2
    finally:
        lsock.close()
    err = capsys.readouterr().err
    assert "did not prove" in err and "NOT sent" in err
    time.sleep(0.2)
    ok = _absent(old, bytes(captured).decode("latin-1"))
    assert ok, "the relay captured the token"
    assert b"GET /api/auth/hello?n=" in captured and b"rotate-token" not in captured
    ok = config.AUTH_TOKEN == old
    assert ok and config.SECRETS_FILE.read_bytes() == before
    # The same server, reached directly, still rotates: the binding is its own address.
    monkeypatch.setattr(config, "PORT", real_port)
    assert cli.main(["rotate-token", "--live"]) == 0
    ok = config.AUTH_TOKEN != old
    assert ok


@pytest.mark.parametrize("mode,status", [("refuse401", "401"), ("refuse403", "403")])
def test_a_proven_server_that_refuses_the_token_is_reported(peer, capsys, mode, status):
    """401, or 403 `session_required` (loopback trust serving the request as plain loopback):
    both say the token was not accepted; nothing is rotated here, and no fallback."""
    before = config.SECRETS_FILE.read_bytes()
    peer(mode, config.AUTH_TOKEN)
    assert cli.main(["rotate-token", "--live", "--fallback-to-file"]) == 2
    err = capsys.readouterr().err
    assert status in err and "did not accept the access token" in err
    assert config.SECRETS_FILE.read_bytes() == before
