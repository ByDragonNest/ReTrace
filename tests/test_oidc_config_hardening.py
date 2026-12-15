"""OIDC configuration hardening (batch 13).

* An explicit `oidc_jwks_url` must be https off the workstation profile, like a discovered
  jwks_uri; unlike one, it may be on a host other than the issuer's (key hosts are often
  separate). Refused when the setting is saved (`retrace config set`) or loaded, with the
  setting named, and again at use (tests/test_oidc_jwks_cache.py).
* The JWKS and discovery caches are dropped when the OIDC settings in force change
  (`config._export`), instead of aging out.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from reforge import __main__ as cli  # noqa: E402
from reforge import config  # noqa: E402
from reforge import identity_providers as idp
from reforge import settings as settings_mod  # noqa: E402
from reforge.settings import Settings  # noqa: E402


# --------------------------------------------------------------------------- the model
@pytest.mark.parametrize("url", ["http://keys.example.test/jwks", "ftp://keys.example.test/k",
                                 "keys.example.test/jwks", "https:///jwks"])
def test_a_team_install_refuses_an_explicit_jwks_url_that_is_not_https(url):
    with pytest.raises(ValidationError) as caught:
        Settings(deployment_profile="team", oidc_jwks_url=url)
    errors = caught.value.errors()
    assert [e["loc"] for e in errors] == [("oidc_jwks_url",)], "the error must name the field"
    message = settings_mod.describe_errors(caught.value)
    assert "oidc_jwks_url" in message and "https" in message
    assert url not in message or url.startswith("https"), "the URL must not be echoed"


def test_an_explicit_jwks_url_on_another_host_is_accepted_on_a_team_install():
    s = Settings(deployment_profile="team", oidc_issuer="https://idp.example.test",
                 oidc_jwks_url="  https://keys.elsewhere.test/jwks  ")
    assert s.oidc_jwks_url == "https://keys.elsewhere.test/jwks"


def test_the_workstation_profile_keeps_accepting_an_http_jwks_url():
    assert Settings(oidc_jwks_url="http://localhost:8080/jwks").oidc_jwks_url == \
        "http://localhost:8080/jwks"


def test_a_settings_file_with_an_http_jwks_url_drops_only_that_key(tmp_path):
    (tmp_path / settings_mod.SETTINGS_FILENAME).write_text(json.dumps(
        {"deployment_profile": "team", "identity_provider": "oidc_bearer",
         "oidc_issuer": "https://idp.example.test", "oidc_audience": "retrace-api",
         "oidc_jwks_url": "http://keys.example.test/jwks"}), encoding="utf-8")
    s, notes, dropped = settings_mod.load_report(tmp_path)
    assert s.deployment_profile == "team", "the profile must survive a bad JWKS URL"
    assert s.oidc_issuer == "https://idp.example.test" and s.oidc_audience == "retrace-api"
    assert s.oidc_jwks_url == "" and "oidc_jwks_url" in dropped
    assert any("oidc_jwks_url" in n for n in notes)


# --------------------------------------------------------------------------- config set
def test_config_set_refuses_an_http_jwks_url_on_a_team_install(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.delenv("REFORGE_DEPLOYMENT_PROFILE", raising=False)
    monkeypatch.delenv("REFORGE_OIDC_JWKS_URL", raising=False)
    assert cli.main(["config", "set", "deployment_profile", "team"]) == 0
    capsys.readouterr()
    before = (tmp_path / "settings.json").read_text()
    assert cli.main(["config", "set", "oidc_jwks_url", "http://keys.example.test/jwks"]) == 2
    err = capsys.readouterr().err
    assert "rejected" in err and "oidc_jwks_url" in err and "https" in err
    assert (tmp_path / "settings.json").read_text() == before, "the refused value was saved"
    assert cli.main(["config", "set", "oidc_jwks_url", "https://keys.elsewhere.test/jwks"]) == 0
    saved = json.loads((tmp_path / "settings.json").read_text())
    assert saved["oidc_jwks_url"] == "https://keys.elsewhere.test/jwks"


def test_config_set_refuses_switching_to_team_over_an_http_jwks_url(tmp_path, capsys,
                                                                    monkeypatch):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.delenv("REFORGE_DEPLOYMENT_PROFILE", raising=False)
    monkeypatch.delenv("REFORGE_OIDC_JWKS_URL", raising=False)
    assert cli.main(["config", "set", "oidc_jwks_url", "http://localhost:8080/jwks"]) == 0
    capsys.readouterr()
    assert cli.main(["config", "set", "deployment_profile", "team"]) == 2
    err = capsys.readouterr().err
    assert "oidc_jwks_url" in err and "https" in err
    saved = json.loads((tmp_path / "settings.json").read_text())
    assert saved.get("deployment_profile", "workstation") == "workstation"


# --------------------------------------------------------------------------- cache reset
def _fill_caches():
    jwt = pytest.importorskip("jwt")  # noqa: F841 - _IssuerKeys builds a PyJWKClient
    idp._issuer_keys("https://idp.example.test", "https://idp.example.test/jwks")
    with idp._cache_lock:
        idp._discovered["https://idp.example.test"] = (idp._now(), "", "unreachable (test)")


def _caches_empty() -> bool:
    with idp._cache_lock:
        return not idp._key_sets and not idp._discovered


@pytest.mark.parametrize("field,value", [
    ("oidc_issuer", "https://other-idp.example.test"),
    ("oidc_jwks_url", "https://keys.elsewhere.test/jwks"),
    ("identity_provider", "oidc_bearer"),
    ("oidc_audience", "another-api"),
])
def test_changing_the_oidc_settings_resets_the_key_caches(field, value):
    original = config.SETTINGS
    try:
        _fill_caches()
        config.SETTINGS = original.model_copy(update={"analyst_name": "Someone Else"})
        config._export()
        assert not _caches_empty(), "an unrelated change must not drop the caches"
        config.SETTINGS = original.model_copy(update={field: value})
        config._export()
        assert _caches_empty(), f"changing {field} left the caches filled"
    finally:
        config.SETTINGS = original
        config._export()
        idp._reset_caches()


# --------------------------------------------------------------------------- oidc_jwks_ttl_s (batch 14)
def test_the_jwks_lifetime_is_a_bounded_setting():
    assert Settings().oidc_jwks_ttl_s == 300
    assert Settings(oidc_jwks_ttl_s=30).oidc_jwks_ttl_s == 30
    assert Settings(oidc_jwks_ttl_s=3600).oidc_jwks_ttl_s == 3600
    for bad in (29, 3601, 0, -1, "soon"):
        with pytest.raises(ValidationError) as info:
            Settings(oidc_jwks_ttl_s=bad)
        assert [e["loc"] for e in info.value.errors()] == [("oidc_jwks_ttl_s",)]
    assert config.OIDC_JWKS_TTL_S == config.SETTINGS.oidc_jwks_ttl_s


def test_an_unreadable_jwks_lifetime_takes_the_shortest(tmp_path):
    (tmp_path / settings_mod.SETTINGS_FILENAME).write_text(json.dumps(
        {"oidc_jwks_ttl_s": 99999, "oidc_issuer": "https://idp.example.test"}), encoding="utf-8")
    s, _notes, dropped = settings_mod.load_report(tmp_path, environ={})
    assert s.oidc_jwks_ttl_s == settings_mod.FAIL_CLOSED_VALUES["oidc_jwks_ttl_s"] == 30
    assert "oidc_jwks_ttl_s" in dropped and s.oidc_issuer == "https://idp.example.test"


def test_config_set_validates_the_jwks_lifetime(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    monkeypatch.delenv("REFORGE_OIDC_JWKS_TTL_S", raising=False)
    assert cli.main(["config", "set", "oidc_jwks_ttl_s", "10"]) == 2
    assert "oidc_jwks_ttl_s" in capsys.readouterr().err
    assert cli.main(["config", "set", "oidc_jwks_ttl_s", "60"]) == 0
    assert json.loads((tmp_path / "settings.json").read_text())["oidc_jwks_ttl_s"] == 60


def test_changing_the_jwks_lifetime_resets_the_key_caches():
    original = config.SETTINGS
    try:
        _fill_caches()
        config.SETTINGS = original.model_copy(update={"oidc_jwks_ttl_s": 60})
        config._export()
        assert _caches_empty(), "a shorter lifetime must hold for keys already cached"
        assert config.OIDC_JWKS_TTL_S == 60
    finally:
        config.SETTINGS = original
        config._export()
