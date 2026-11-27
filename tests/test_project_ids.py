"""A project id is an id, never a path (W1-12 review, F1).

`SessionStore.get` used to build `PROJECTS_DIR / f"{sid}.json"` from whatever it was given, cache
the result under the id written INSIDE the file and save it to the database. Every body-scoped
check calls it, so a `session_id` such as an absolute path to an uploaded JSON file forged a
session over another project's evidence, `"id": "<victim>"` took over the victim's row, a case or
`../projects/` variant replaced the victim's live cached session, and `persist` wrote wherever
the forged id pointed.
"""
from __future__ import annotations

import json

import pytest

from reforge import config, db, workspace
from reforge.identity import Principal, Role
from reforge.server import app, store


@pytest.fixture()
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    root = tmp_path / "state"
    (root / "projects").mkdir(parents=True)
    monkeypatch.setattr(config, "STATE_ROOT", root)
    monkeypatch.setattr(config, "WORKSPACE_DIR", root / "workspace")
    monkeypatch.setattr(config, "PROJECTS_DIR", root / "projects")
    monkeypatch.setattr(config, "PROJECTS_DB", root / "reforge.db")
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


class _As:
    def __init__(self, subject, role=Role.ANALYST):
        self.p = Principal(subject=subject, roles=frozenset({role}))

    def __enter__(self):
        from reforge import server
        self._o = server.principal_of
        server.principal_of = lambda request: self.p

    def __exit__(self, *exc):
        from reforge import server
        server.principal_of = self._o


@pytest.fixture()
def two(api):
    with _As("alice"):
        alice = api.post("/api/projects", json={"name": "alice-engagement"}).json()["id"]
    with _As("bob"):
        bob = api.post("/api/projects", json={"name": "bob-engagement"}).json()["id"]
    return alice, bob


def _upload(api, pid, name, payload: dict) -> str:
    r = api.post(f"/api/projects/{pid}/artifacts",
                 files={"file": (name, json.dumps(payload).encode())})
    return r.json()["artifact"]["path"]


# --------------------------------------------------------------------------- the grammar
@pytest.mark.parametrize("value,ok", [
    ("0a1b2c3d4e5f", True), ("p", True), ("w17r", True), ("proj-1", True), ("legacy_1", True),
    ("0A1B2C3D4E5F", False), ("P", False), ("", False), (".", False), ("..", False),
    ("a/b", False), ("../projects/x", False), ("/abs/path", False), ("a.json", False),
    ("a b", False), ("x_", False), ("_x", False), ("-x", False), (None, False), (12, False),
    ("a" * 65, False),
])
def test_one_project_id_grammar(value, ok):
    assert workspace.is_project_id(value) is ok


def test_session_ids_match_the_grammar():
    from reforge.session import Session
    assert all(workspace.is_project_id(Session().id) for _ in range(50))


# --------------------------------------------------------------------------- the PoCs
def test_a_forged_session_from_an_uploaded_json_is_not_loaded(api, two, tmp_path):
    """poc1 §4 / poc2: `session_id` = the absolute or relative path of an uploaded JSON."""
    alice, bob = two
    with _As("bob"):
        p = _upload(api, bob, "f.json", {"id": "f0f0f0f0f0f0", "name": "forged",
                                          "owner": "bob", "target_path": "/x"})
        sid_abs = p[:-5]
        sid_rel = "../workspace/" + p.split("/workspace/", 1)[1][:-5]
        for sid in (sid_abs, sid_rel):
            for url, body in (("/api/stop", {"session_id": sid}),
                              ("/api/message", {"session_id": sid, "text": "x"}),
                              ("/api/jobs", {"session_id": sid, "kind": "report_generation"})):
                r = api.post(url, json=body)
                assert r.status_code == 404 and r.json()["error"]["code"] == "not_found", url
    assert store.get("f0f0f0f0f0f0") is None
    assert db.load_project("f0f0f0f0f0f0", include_deleted=True) is None


def test_a_forged_json_naming_another_project_does_not_take_its_row(api, two):
    """poc1 §5: `{"id": "<alice>", "owner": "bob"}` loaded through a path id."""
    alice, bob = two
    with _As("bob"):
        p = _upload(api, bob, "g.json", {"id": alice, "name": "pwned", "owner": "bob"})
        assert api.post("/api/stop", json={"session_id": p[:-5]}).status_code == 404
        assert api.get(f"/api/projects/{alice}").status_code == 404
    assert store.get(alice).owner == "alice"
    assert db.load_project(alice)["owner"] == "alice"


@pytest.mark.parametrize("variant", ["upper", "traversal", "absolute", "mirror-mismatch"])
def test_a_variant_of_an_id_is_a_404_and_the_cached_session_is_untouched(api, two, variant):
    """poc1 §3: a case or `../projects/` variant used to replace Alice's live cached object."""
    alice, bob = two
    live = store.get(alice)
    live.pending["A-1"] = object()                       # state only the live object holds
    if variant == "mirror-mismatch":
        # A mirror whose content names another project: never cached under either id.
        (config.PROJECTS_DIR / "0123456789ab.json").write_text(
            json.dumps({"id": alice, "name": "x", "owner": "bob"}), encoding="utf-8")
        sid = "0123456789ab"
    else:
        sid = {"upper": alice.upper(),
               "traversal": f"../projects/{alice}",
               "absolute": str(config.PROJECTS_DIR / alice)}[variant]
    for who in ("bob", "alice"):
        with _As(who):
            assert api.post("/api/stop", json={"session_id": sid}).status_code == 404
    assert store.get(sid) is None
    assert store._sessions[alice] is live and store.get(alice) is live
    assert "A-1" in live.pending
    live.persist()                                       # no StaleWrite: nothing wrote under it
    assert db.load_project(alice)["owner"] == "alice"


def test_a_non_dict_json_outside_the_state_dir_is_not_renamed(api, two, tmp_path):
    """poc2: `session_id` pointing at any JSON file renamed a non-object one to `.corrupt`."""
    victim = tmp_path / "victim.json"
    victim.write_text("[1, 2]")
    with _As("bob"):
        assert api.post("/api/stop", json={"session_id": str(victim)[:-5]}).status_code == 404
    assert victim.read_text() == "[1, 2]"
    assert not (tmp_path / "victim.json.corrupt").exists()


def test_persist_never_writes_outside_the_projects_dir(api, two, tmp_path):
    """poc5 / poc6: a forged id made `persist` write `<anything>.json`, e.g. settings.json."""
    from reforge.session import Session

    target = config.STATE_ROOT / "settings"
    before = (target.with_suffix(".json").read_text()
              if target.with_suffix(".json").exists() else None)
    for sid in (str(target), "../settings", "../../outside", "UPPER"):
        with pytest.raises(ValueError):
            Session(sid=sid, name="x").persist()
    after = target.with_suffix(".json").read_text() if target.with_suffix(".json").exists() else None
    assert after == before
    assert not (tmp_path / "outside.json").exists()


def test_project_dir_refuses_a_non_id():
    for bad in ("../x", "/abs", "A", "a.b", ""):
        with pytest.raises(workspace.UnsafePathError):
            workspace.project_dir(bad)


def test_a_mirror_is_only_imported_under_its_own_name(api):
    (config.PROJECTS_DIR / "abcabcabcabc.json").write_text(
        json.dumps({"id": "defdefdefdef", "name": "x"}), encoding="utf-8")
    (config.PROJECTS_DIR / "Upper.json").write_text(json.dumps({"name": "y"}), encoding="utf-8")
    db.migrate_json_projects(config.PROJECTS_DIR)
    assert db.load_project("defdefdefdef") is None
    assert db.load_project("abcabcabcabc") is None
    assert db.load_project("Upper") is None
