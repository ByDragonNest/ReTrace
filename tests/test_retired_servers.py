"""W1-9 follow-ups: retired servers are refused, sbom replaces libs, leftovers of the NVD path.

The findings, libs and floss servers were removed in W1-9. An operator's mcp.servers.json is
git-ignored and survives the upgrade, so the host itself has to refuse them.
"""
import asyncio
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent


# --------------------------------------------------------------------------- host refusal
@pytest.mark.parametrize("name,spec", [
    ("findings", {"command": "python", "args": ["servers/findings_mcp.py"]}),
    ("libs", {"command": "python", "args": ["servers/libs_mcp.py"]}),
    ("floss", {"transport": "sse", "url": "http://127.0.0.1:9/sse"}),
    ("my_notes", {"command": "python", "args": ["/old/copy/findings_mcp.py"]}),
])
def test_the_host_refuses_a_retired_server_with_an_actionable_message(name, spec):
    pytest.importorskip("mcp")
    from reforge import mcp_host
    with pytest.raises(mcp_host.ServerSpecError) as exc:
        mcp_host.check_not_retired(name, spec)
    msg = str(exc.value)
    assert "retired in W1-9" in msg and "mcp.servers.json" in msg and f"'{name}'" in msg

    host = mcp_host.MCPHost({name: spec})
    asyncio.run(host.connect_all())
    assert "retired in W1-9" in host.errors[name]
    assert not host.tools


def test_a_current_server_is_not_mistaken_for_a_retired_one():
    pytest.importorskip("mcp")
    from reforge import mcp_host
    mcp_host.check_not_retired("sbom", {"command": "python", "args": ["servers/sbom_mcp.py"]})
    mcp_host.check_not_retired("libsodium_audit", {"command": "python", "args": ["x/libsodium.py"]})


# --------------------------------------------------------------------------- catalogue
def test_sbom_ships_in_the_default_catalogue_in_place_of_libs():
    cfg = json.loads((ROOT / "reforge" / "mcp.servers.default.json").read_text(encoding="utf-8"))
    servers = cfg["mcpServers"]
    assert servers["sbom"]["args"] == ["servers/sbom_mcp.py"]
    # The long sbom tools get their time per tool (W2-5): above their own 600 s ceiling, while the
    # quick ones keep the default instead of inheriting a server-wide 660 s.
    from reforge import config, mcp_host, mcp_manifest
    host = mcp_host.MCPHost(servers)
    for tool in ("generate_sbom", "scan_vulnerabilities"):
        assert host.timeout_for(f"sbom__{tool}") > 600, tool
    assert host.timeout_for("sbom__detect_components") == config.TOOL_CALL_TIMEOUT
    reg = mcp_manifest.registry()
    for tool in ("cve_lookup", "scan_vulnerabilities"):
        assert reg.resolve("sbom", tool)["risk_class"] == "network", tool
    assert reg.resolve("sbom", "detect_components")["risk_class"] == "safe_read"


# --------------------------------------------------------------------------- workflow
def _session(*tools, sources=()):
    return SimpleNamespace(findings=[], evidence=[{"source": s} for s in sources],
                           investigation_log=[{"tool": t} for t in tools])


@pytest.mark.parametrize("tools,sources,classified", [
    (("sbom__detect_components",), (), True),
    (("sbom__generate_sbom",), (), True),
    (("libs__fingerprint_libraries",), (), True),      # a project stored before W1-9
    ((), ("floss",), True),                            # likewise
    (("sbom__check_sbom_setup",), (), False),          # checks the tooling, inventories nothing
    (("sbom__cve_lookup",), (), False),
])
def test_the_classification_phase_counts_only_an_inventory(tools, sources, classified):
    from reforge import workflow
    assert workflow.snapshot(_session(*tools, sources=sources))["classified"] is classified


# --------------------------------------------------------------------------- NVD leftovers
def test_an_old_nvd_key_is_still_masked(monkeypatch):
    from reforge import config, redact
    env_key = "nvd-env-" "0123456789abcdef"
    stored_key = "nvd-store-" "fedcba9876543210"
    monkeypatch.setenv("NVD_API_KEY", env_key)
    monkeypatch.setattr(config, "_secrets", {**getattr(config, "_secrets", {}),
                                             "nvd_api_key": stored_key})
    out = redact.redact(f"spawned with key={env_key} and {stored_key}")
    assert env_key not in out and stored_key not in out


def test_the_cli_no_longer_treats_nvd_api_key_as_a_setting():
    from reforge import __main__ as cli
    assert "nvd_api_key" not in cli._SECRET_FIELDS


# --------------------------------------------------------------------------- reforge locator
def test_the_locator_does_not_search_the_working_directory(tmp_path, monkeypatch):
    """A copied server started from a directory holding a planted `reforge/` must not import it."""
    planted = tmp_path / "planted"
    (planted / "reforge").mkdir(parents=True)
    (planted / "reforge" / "__init__.py").write_text("raise SystemExit('planted')\n")
    copy_dir = tmp_path / "elsewhere" / "servers"
    copy_dir.mkdir(parents=True)
    (copy_dir / "_reforge_locator.py").write_text(
        (ROOT / "servers" / "_reforge_locator.py").read_text(encoding="utf-8"), encoding="utf-8")
    monkeypatch.chdir(planted)
    monkeypatch.delenv("REFORGE_PATH", raising=False)
    monkeypatch.syspath_prepend(str(copy_dir))
    sys.modules.pop("_reforge_locator", None)
    import _reforge_locator as loc
    try:
        root, tried = loc.ensure_reforge()
        assert root is None
        assert str(planted) not in tried and os.getcwd() not in tried
        # The documented fix still works.
        monkeypatch.setenv("REFORGE_PATH", str(ROOT))
        assert loc.ensure_reforge()[0] == str(ROOT)
    finally:
        sys.modules.pop("_reforge_locator", None)
