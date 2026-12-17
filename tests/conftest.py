"""Test isolation for ReTrace state.

The tool keeps its mutable run-time state (project DB `reforge.db`, project/session JSON, jobs,
analyzed samples) under the repo root by default. Importing the package and creating sessions in a
test therefore used to write real projects into the *shipped* `reforge.db` — which is why a freshly
downloaded build appeared with dozens of phantom projects.

This conftest points `REFORGE_STATE_DIR` at a throwaway temp directory BEFORE `reforge.config` is
imported anywhere, so the whole suite reads code from the repo but writes state into the sandbox.
Nothing under the repo (reforge.db, projects/, sessions/, jobs/, workspace/) is touched.
"""
import os
import tempfile

# Must run at import time, before any test module imports reforge.config.
_STATE_DIR = tempfile.mkdtemp(prefix="retrace-tests-")
os.environ.setdefault("REFORGE_STATE_DIR", _STATE_DIR)
# Settings and the secrets store live in the config directory (batch 27): REFORGE_CONFIG_DIR,
# else REFORGE_STATE_DIR. A REFORGE_CONFIG_DIR in the developer's shell would point the suite at
# their real keys and settings, so it is dropped: the sandbox above is the config directory too.
os.environ.pop("REFORGE_CONFIG_DIR", None)
# The product default is LLM-first (settings.finding_authority = "llm"). Most of this suite was
# written to pin the deterministic gate, which is now the fallback path, so it runs in that mode;
# tests for the LLM-first behaviour switch it on explicitly (tests/test_llm_first_and_team.py).
os.environ.setdefault("REFORGE_FINDING_AUTHORITY", "deterministic")

# No MCP server is started by the suite. The app's lifespan connects every *enabled* server in
# the catalogue, and "enabled" defaults to true for a name with no entry in servers_state.json.
# Once `python` resolved to a real interpreter (mcp_host.resolve_stdio_command) that meant eight
# subprocesses per TestClient start-up, ~0.4 s each, across ~100 tests: the suite went from 8 s to
# 49 s and started depending on what the machine had installed. The state file below disables
# every catalogued server for the sandbox; tests that want a server start it themselves.
import json as _json
import sys as _sys
from pathlib import Path as _Path

_ROOT = _Path(__file__).resolve().parent.parent
# This checkout's `reforge`, first: an editable install of another checkout (the main tree, when
# the suite runs in a git worktree) would otherwise answer `import reforge` under plain `pytest`.
if str(_ROOT) not in _sys.path:
    _sys.path.insert(0, str(_ROOT))
for _cat in (_ROOT / "mcp.servers.json", _ROOT / "reforge" / "mcp.servers.default.json"):
    if _cat.is_file():
        try:
            _names = _json.loads(_cat.read_text(encoding="utf-8"))
            _names = _names.get("mcpServers", _names)
            (_Path(os.environ["REFORGE_STATE_DIR"]) / "servers_state.json").write_text(
                _json.dumps({n: False for n in _names}), encoding="utf-8")
        except (OSError, ValueError):
            pass
        break

# The harness token (owner decision Q1) as a started ReTrace leaves it in the state directory, so
# a test that loads servers/retrace_mcp.py finds one whatever ran before it. Tests of the token
# itself point RETRACE_HARNESS_TOKEN_FILE or REFORGE_STATE_DIR elsewhere.
import secrets as _secrets

_harness_token = _Path(os.environ["REFORGE_STATE_DIR"]) / ".reforge_harness_token"
if not _harness_token.exists():
    try:
        _fd = os.open(_harness_token, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(_fd, "w", encoding="utf-8") as _fh:
            _fh.write(_secrets.token_urlsafe(32) + "\n")
    except OSError:
        pass


# Starlette's TestClient sends `Host: testserver`, a name ReTrace's Host allowlist refuses in
# production (server._HostAllowlist, the DNS-rebinding control). The suite allows that one name
# through the test seam `server._TESTCLIENT_HOSTS`, never through a setting; the allowlist's own
# tests use other names (tests/test_host_allowlist.py).
import pytest as _pytest


@_pytest.fixture(scope="session", autouse=True)
def _testclient_host_allowed():
    from reforge import server as _server

    _server._TESTCLIENT_HOSTS = frozenset({"testserver"})
    yield


@_pytest.fixture(autouse=True)
def _no_egress_binding_between_tests():
    """No test starts with another test's project bound for the model gateway
    (`model_gateway.bind_session`): a test that opens a `MeteredCall` by hand and never ends it
    would otherwise decide every later test's requests under its project."""
    from reforge import model_gateway as _mg

    token = _mg._SESSION.set(None)
    yield
    _mg.unbind_session(token)
