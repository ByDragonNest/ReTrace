"""servers/sbom_mcp.py `detect_components` identifies components with `reforge.libs.fingerprint`.

One banner table serves both the static baseline and the model's tool (W1-9). Before that, sbom
kept a private table of its own and the two could disagree on the same binary.
"""
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

pytest.importorskip("mcp.server.fastmcp")


@pytest.fixture(scope="module")
def sbom():
    spec = importlib.util.spec_from_file_location("sbom_srv_t", str(ROOT / "servers" / "sbom_mcp.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_sbom_has_no_banner_table_of_its_own(sbom):
    from reforge import libs
    assert not hasattr(sbom, "BANNERS")
    assert sbom._fingerprint is libs.fingerprint


def test_detect_components_matches_the_static_baseline(sbom, tmp_path):
    from reforge import libs
    target = tmp_path / "t.bin"
    target.write_bytes(b"\x00MZ junk OpenSSL 1.1.1k  26 Mar 2021\x00"
                       + "zlib version 1.2.11".encode("utf-16le") + b"\x00\x00padding")
    out = sbom.detect_components(str(target))
    assert "**OpenSSL** 1.1.1k" in out
    assert 'cve_lookup(product="openssl", version="1.1.1k")' in out
    # A banner stored as a UTF-16 string (Windows resources) is found by the same table.
    assert "**zlib** 1.2.11" in out
    baseline = {(c["library"], c["version"]) for c in libs.audit(str(target))["components"]}
    assert ("OpenSSL", "1.1.1k") in baseline


def test_detect_components_says_what_to_do_when_nothing_matches(sbom, tmp_path):
    target = tmp_path / "plain.bin"
    target.write_bytes(b"\x00" * 64)
    assert "No version banner recognised" in sbom.detect_components(str(target))
    missing = sbom.detect_components(str(tmp_path / "absent.bin"))
    assert missing.startswith("file not found") and "absolute path" in missing


def test_detect_components_refuses_an_oversized_file(sbom, tmp_path, monkeypatch):
    target = tmp_path / "big.bin"
    target.write_bytes(b"OpenSSL 1.1.1k" + b"\x00" * 2048)
    monkeypatch.setattr(sbom, "FINGERPRINT_LIMIT_MB", 0)
    out = sbom.detect_components(str(target))
    assert out.startswith("Cannot read big.bin") and "MB" in out
