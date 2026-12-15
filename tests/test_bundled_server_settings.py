"""Batch 19 review, MUST 2: a bundled MCP server does not load ReTrace's settings unless it
needs them, so it writes no secrets store or state folder.

A bundled server is started with the MCP SDK's default environment (HOME, PATH, USER, ...: no
REFORGE_STATE_DIR). `reforge.config` then takes the package's own folder as the state directory,
reads the secrets store there and creates an access token where there is none. crypto_mcp and
bindiff_mcp reached it on any target with a weak-crypto string (cryptosec, then the redaction's
known-secret lookup), and wrote `.reforge_secrets.json`, `jobs/` and `projects/` into the
package folder. `servers/_reforge_locator.ensure_reforge` now makes the module unimportable in
a fresh server process; the two servers that need the settings (retrace's outbound gateway,
fuzz's workspace roots) ask for them.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from benchmarks import corpus

ROOT = Path(__file__).resolve().parent.parent
SERVERS = ROOT / "servers"
STATE_NAMES = (".reforge_secrets.json", ".reforge_secrets.json.lock", ".reforge_harness_token",
               "reforge.db", "projects", "jobs", "workspace", "sessions", "settings.json")
#: The servers that import reforge and do not need its settings.
NO_SETTINGS = ("bindiff_mcp", "crypto_mcp", "driver_mcp", "hardening_mcp", "sbom_mcp",
               "tshark_mcp", "winsec_mcp", "attack_surface_mcp", "reach_mcp", "frida_mcp",
               "fuzz_mcp", "retrace_mcp")


def _sdk_env() -> dict[str, str]:
    from mcp.client.stdio import get_default_environment

    env = dict(get_default_environment())
    assert not any(k.startswith("REFORGE_") for k in env)
    return env


def _state() -> dict[str, int | None]:
    return {n: (ROOT / n).stat().st_mtime_ns if (ROOT / n).exists() else None
            for n in STATE_NAMES}


def _run(code: str, cwd: Path, env: dict[str, str] | None = None) -> dict:
    proc = subprocess.run([sys.executable, "-c", code], cwd=cwd, env=env or _sdk_env(),
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr[-2000:]
    return json.loads(proc.stdout.strip().splitlines()[-1])


def _fixture(tmp_path: Path, name: str) -> str:
    return str(next(f for f in corpus.fixtures() if f.name == name).write(tmp_path))


def test_the_crypto_scan_loads_no_settings_and_writes_nothing(tmp_path):
    target = _fixture(tmp_path, "pe_vulnerable_components.exe")
    before = _state()
    out = _run(
        "import json, sys\n"
        f"sys.path.insert(0, {str(SERVERS)!r})\n"
        "import crypto_mcp\n"
        f"text = crypto_mcp.crypto_secrets_scan({target!r})\n"
        "print(json.dumps({'config': sys.modules.get('reforge.config') is not None,\n"
        "                  'redact': 'reforge.redact' in sys.modules, 'text': text}))", tmp_path)
    assert out["redact"] is True                  # the redaction ran: the path that loaded it
    assert out["config"] is False
    assert "MD5" in out["text"] or "weak" in out["text"].lower(), out["text"][:400]
    assert _state() == before


def test_the_binary_diff_loads_no_settings_and_writes_nothing(tmp_path):
    a = _fixture(tmp_path, "pe_vulnerable_components.exe")
    b = _fixture(tmp_path, "pe_hardcoded_db_password.exe")
    before = _state()
    out = _run(
        "import json, sys\n"
        f"sys.path.insert(0, {str(SERVERS)!r})\n"
        "import bindiff_mcp\n"
        f"text = bindiff_mcp.binary_diff({a!r}, {b!r})\n"
        "print(json.dumps({'config': sys.modules.get('reforge.config') is not None,\n"
        "                  'text': text}))", tmp_path)
    assert out["config"] is False and out["text"]
    assert _state() == before


def test_the_crypto_scan_does_reach_the_known_secret_lookup(monkeypatch):
    """The control: this target's scan goes through `redact._known_secrets`, the lookup that
    imported the settings, so the two tests above exercise the path that wrote the state."""
    from reforge import cryptosec, redact

    calls = []
    real = redact._known_secrets

    def spy():
        calls.append(1)
        return real()

    monkeypatch.setattr(redact, "_known_secrets", spy)
    fixture = next(f for f in corpus.fixtures() if f.name == "pe_vulnerable_components.exe")
    cryptosec.scan(fixture.build())
    assert calls


@pytest.mark.parametrize("server", NO_SETTINGS)
def test_no_bundled_server_loads_the_settings_when_it_starts(tmp_path, server):
    before = _state()
    out = _run(
        "import json, sys\n"
        f"sys.path.insert(0, {str(SERVERS)!r})\n"
        f"import {server}\n"
        "print(json.dumps({'config': sys.modules.get('reforge.config') is not None}))", tmp_path)
    assert out["config"] is False
    assert _state() == before


def test_a_server_that_asks_for_the_settings_gets_them(tmp_path):
    """retrace's gateway masks ReTrace's known secrets and fuzz reads the workspace: both ask,
    after a call that did not (the order a retrace server takes: token file, then gateway). A
    state directory is given, so nothing is written next to the package."""
    env = {**_sdk_env(), "REFORGE_STATE_DIR": str(tmp_path / "state")}
    out = _run(
        "import json, sys\n"
        f"sys.path.insert(0, {str(SERVERS)!r})\n"
        "from _reforge_locator import ensure_reforge\n"
        "ensure_reforge()\n"
        "blocked = False\n"
        "try:\n"
        "    import reforge.config\n"
        "except ImportError:\n"
        "    blocked = True\n"
        "import retrace_mcp, fuzz_mcp\n"
        "gateway = retrace_mcp._gateway()\n"
        "roots = fuzz_mcp._retrace_roots()\n"
        "print(json.dumps({'blocked': blocked, 'gateway': gateway is not None,\n"
        "                  'roots': bool(roots),\n"
        "                  'config': sys.modules.get('reforge.config') is not None}))", tmp_path,
        env)
    assert out == {"blocked": True, "gateway": True, "roots": True, "config": True}
    for name in ("retrace_mcp.py", "fuzz_mcp.py"):
        assert "ensure_reforge(settings=True)" in (SERVERS / name).read_text(encoding="utf-8")


def test_a_process_that_already_runs_reforge_is_left_as_it_is():
    """The test suite and ReTrace itself import the settings first: the locator never blocks
    them (here, in this process)."""
    sys.path.insert(0, str(SERVERS))
    try:
        from _reforge_locator import SETTINGS_MODULE, ensure_reforge
    finally:
        sys.path.remove(str(SERVERS))
    from reforge import config

    ensure_reforge()
    assert sys.modules[SETTINGS_MODULE] is config
    ensure_reforge(settings=True)
    assert sys.modules[SETTINGS_MODULE] is config


def test_the_redaction_does_without_the_settings(tmp_path):
    out = _run(
        "import json, sys\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        "sys.modules['reforge.config'] = None\n"
        "from reforge import redact\n"
        "text = redact.redact('password=Hunter2Hunter2 and AKIA' + 'IOSFODNN7EXAMPLE',"
        " profile='ingest')\n"
        "print(json.dumps({'secrets': list(redact._known_secrets()), 'text': text}))", tmp_path)
    assert out["secrets"] == []
    assert "Hunter2Hunter2" not in out["text"] and "IOSFODNN7EXAMPLE" not in out["text"]


@pytest.mark.skipif(os.name != "posix", reason="the SDK environment differs on Windows")
def test_the_sdk_environment_has_no_state_directory():
    assert "REFORGE_STATE_DIR" not in _sdk_env()
