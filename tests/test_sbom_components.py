"""servers/sbom_mcp.py `detect_components` identifies components with `reforge.libs.scan_file`.

One detector serves both the static baseline and the model's tool (W1-9). Before that, sbom kept a
private banner table and its own UTF-16 handling, and the two could disagree on the same binary.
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


def test_sbom_has_no_detector_of_its_own(sbom):
    from reforge import libs
    assert not hasattr(sbom, "BANNERS")
    assert not hasattr(sbom, "_fingerprint_bytes")
    assert sbom._scan_file is libs.scan_file


def test_detect_components_and_the_static_baseline_report_the_same_components(sbom, tmp_path):
    """Parity on raw bytes AND on a banner stored only as UTF-16 (a Windows resource string),
    which sbom used to report and the baseline missed."""
    from reforge import libs
    target = tmp_path / "t.bin"
    target.write_bytes(b"\x00MZ junk OpenSSL 1.1.1k  26 Mar 2021\x00"
                       + "zlib version 1.2.11".encode("utf-16le") + b"\x00\x00padding")
    out = sbom.detect_components(str(target))
    assert "**OpenSSL** 1.1.1k" in out
    assert 'cve_lookup(product="openssl", version="1.1.1k")' in out
    assert "**zlib** 1.2.11" in out
    baseline = {(c["library"], c["version"]) for c in libs.audit(str(target))["components"]}
    assert baseline == {("OpenSSL", "1.1.1k"), ("zlib", "1.2.11")}
    for lib, ver in baseline:
        assert f"**{lib}** {ver}" in out


def test_detect_components_says_what_to_do_when_nothing_matches(sbom, tmp_path):
    target = tmp_path / "plain.bin"
    target.write_bytes(b"\x00" * 64)
    assert "No version banner recognised" in sbom.detect_components(str(target))
    # A missing file is a failure, not a result (W2-5): it is raised, so it never becomes evidence.
    with pytest.raises(sbom.ToolError) as exc:
        sbom.detect_components(str(tmp_path / "absent.bin"))
    missing = str(exc.value)
    # Batch 31 (B1): the model is told to pass the placeholder ReTrace shows, never to guess.
    assert missing.startswith("file not found") and \
        "Pass the project target's path (the placeholder ReTrace shows as Target)." in missing


def test_detect_components_says_when_the_list_is_truncated(sbom, tmp_path):
    from reforge import libs
    target = tmp_path / "many.bin"
    target.write_bytes(b" ".join(b"Qt 5.%d.0" % i for i in range(40)))
    out = sbom.detect_components(str(target))
    assert out.count("**Qt**") == libs.MAX_VERSIONS_PER_LIBRARY
    assert "Truncated: Qt: more than" in out


def test_syft_and_grype_run_without_their_own_update_checks(sbom, monkeypatch):
    seen = {}

    class Done:
        returncode, stdout, stderr = 0, "", ""

    def fake_run(cmd, **kwargs):
        seen.update(kwargs.get("env") or {})
        return Done()

    monkeypatch.setattr(sbom.subprocess, "run", fake_run)
    sbom._run(["grype", "version"], 5)
    assert seen.get("GRYPE_CHECK_FOR_APP_UPDATE") == "false"
    assert seen.get("SYFT_CHECK_FOR_APP_UPDATE") == "false"
    assert "PATH" in seen, "the rest of the environment is passed through"
