"""ReTrace settings - compatibility facade over reforge/settings.py.

Configuration now lives in a typed, validated, layered model (`reforge.settings.Settings`):

    safe defaults -> legacy block below -> STATE_ROOT/settings.json -> REFORGE_* env -> profile

This module re-exports every setting under its historical UPPER_CASE name so the ~40 modules that
read `config.X` keep working unchanged. It is a facade: assigning to these names at runtime affects
only this process. Use `apply_runtime()` to change settings, and `persist_settings()` to save them.

THE BLOCK BELOW IS LEGACY. It is read ONCE, on an install that has no settings file yet, and its
values are migrated into STATE_ROOT/settings.json. After that it is ignored - a mismatch is
reported at startup by `legacy_drift()`. Editing it is no longer how you configure ReTrace.
Safety settings are deliberately never migrated; see settings.NEVER_MIGRATED and
docs/adr/0001-config-and-secrets.md.
"""
import json
import logging
import os as _os
from pathlib import Path
from typing import Any

from . import settings as _settings_mod

_log = logging.getLogger("reforge.config")

# ==================== USER SETTINGS (LEGACY - migrated once) ====================
# ------- LLM provider -------------------------------------------------
# "auto"      : Anthropic if ANTHROPIC_API_KEY is set, else OpenRouter if its key is in the secrets
#               store, else local if LOCAL_BASE_URL is set, else "none" (offline static analysis)
# "anthropic" : force cloud   "openrouter" : OpenRouter   "local" : force local   "none" : no LLM
LLM_PROVIDER = "local"

# Cloud (Anthropic). LEAVE THIS EMPTY. Put the key in the Settings UI (saved to the git-ignored
# .reforge_secrets.json) or in the ANTHROPIC_API_KEY env var. If you ever type a key here, at the
# next start it is auto-moved to .reforge_secrets.json and this literal is blanked, so a tracked
# config.py never contains a secret.
ANTHROPIC_API_KEY = ""
ANTHROPIC_MODEL = "claude-sonnet-4-5"   # see https://docs.claude.com/en/docs/about-claude/models

# Local LLM (Ollama / LM Studio / llama.cpp — OpenAI-compatible endpoint)
LOCAL_BASE_URL = "http://127.0.0.1:11434/v1"
LOCAL_MODEL = "qwen3:8b"         # fits 16 GB; e.g. "qwen2.5:14b" with more memory
LOCAL_API_KEY = "ollama"                # most local servers ignore this
LOCAL_NUM_CTX = 16384                   # context window passed to Ollama
LOCAL_STREAM = False                    # False = more reliable tool-call detection (recommended)
LOCAL_MAX_TOOLS = 6                     # max MCP tools exposed per step (avoids context overflow)

# ------- generation ---------------------------------------------------
MAX_TOKENS = 4096
LLM_TIMEOUT_S: int = 120          # overridden from Settings by _export(), like everything above
LLM_MAX_RETRIES: int = 2
LOCAL_TIMEOUT_S: int = 600
MAX_AGENT_STEPS = 40
# Semi-autonomous gate: if True, state-changing actions (run/write/patch/delete) wait for human
# approval in the UI. Set False for a fully autonomous run with no confirmation prompts.
REQUIRE_APPROVAL = False
# Anti-loop guards (matter most with weak local models that repeat themselves):
# block an identical tool call after this many repeats in a turn, and end the turn after
# this many consecutive steps that produce no new finding and no new unique tool call.
REPEAT_CALL_LIMIT = 3
LOOP_STALL_LIMIT = 3
# Local context window (Ollama num_ctx). Ollama otherwise defaults to a small window
# (~4096) regardless of the model, which makes long multi-step analyses fall apart.
# Raise this as far as your model + hardware allow.
LOCAL_NUM_CTX = 16384
# Lower temperature = more reliable tool calls and less rambling (faster + more accurate
# for analysis). Keep the model resident between steps to avoid reload latency.
LOCAL_TEMPERATURE = 0.2
LOCAL_KEEP_ALIVE = "30m"
# Cap each tool result fed back into the model history (full output still goes to the logs),
# to keep the context window from filling up across many steps.
TOOL_RESULT_MAX_CHARS = 6000
# Context window of the cloud model (tokens): what the agent's history view is fitted to
# (reforge/llm_context.py). A local model's is LOCAL_NUM_CTX, or what the server serves.
CLOUD_CONTEXT_TOKENS = 200000
# Tools preloaded at the start of every investigation so the agent can act immediately
# without spending a turn on search_tools. Keep this focused — too many tools confuse
# small models and bloat the prompt. Empty the list to restore pure lazy retrieval.
PRELOAD_QUERIES = ["decompile function", "list functions", "cross references xref",
                   "list imports", "strings"]

# ------- intent-based (cost-aware) tool loading ----------------------
# When True (default), the agent loads only the tools relevant to the detected intent of each
# message (e.g. uploading a Procmon XML loads the procmon tools; mentioning x64dbg loads the
# debugger tools). This avoids wasting tokens/credits on tools you won't use. search_tools is
# always available as a fallback, so the model can pull in anything not preloaded.
#   False -> legacy behaviour: load the broad PRELOAD_QUERIES set on the first turn.
COST_AWARE_TOOL_LOADING = True
# Max tools retrieved per intent query (small keeps the prompt lean for local models).
INTENT_TOOL_BUDGET = 2

# ------- report generation -------------------------------------------
# Reports are ALWAYS built deterministically from the findings/evidence (no LLM needed for the
# structure, numbers, severity bands, CVSS or tables). This flag only controls an OPTIONAL extra
# narrative paragraph written by the LLM and appended to the deterministic report.
#   False -> 100% static/deterministic report (recommended; reproducible, no tokens, no network).
#   True  -> deterministic report + an LLM-written narrative section (requires a configured LLM).
REPORT_USE_LLM_ENRICHMENT = False
FINDING_AUTHORITY = "llm"          # llm | deterministic (see settings.finding_authority)
ANALYST_NAME = ""                  # printed next to an analyst's decision (settings.analyst_name)
AGENT_MODE = "single"              # single | team

# ------- safety / autonomy -------------------------------------------
# Risk posture of the agent. "safe" gates every non-read action; "assisted" gates the
# dangerous classes (dynamic execution, write/patch, network, sensitive reads); "autonomous"
# runs with no confirmation prompts. DEFAULT is "assisted" (was fully autonomous before).
SAFETY_MODE = "autonomous"     # "safe" | "assisted" | "autonomous"

# ------- language -----------------------------------------------------
# Language the agent answers in. ReTrace is English-only.
UI_LANG = "en"

# ------- local API access control ------------------------------------
# A random token protects the /api endpoints. Loopback requests are trusted by default so the
# local browser works with zero friction; set AUTH_TRUST_LOCALHOST=False to require the token
# even locally. The token is read from env REFORGE_TOKEN, else a local secrets file, else
# generated on first start (printed once in the logs).
AUTH_REQUIRED = True
AUTH_TRUST_LOCALHOST = True

# ------- workspace / safe paths --------------------------------------
# Files analyzed by ReTrace are resolved safely (no traversal). If ALLOW_OUTSIDE_WORKSPACE is
# False, only files inside WORKSPACE_DIR may be analyzed. Default True preserves the workflow of
# pointing at binaries already present on the RE machine.
WORKSPACE_DIR_SETTING = "workspace"
ALLOW_OUTSIDE_WORKSPACE = True

# ------- MCP tool execution limits -----------------------------------
TOOL_CALL_TIMEOUT = 120        # seconds; a hanging tool returns a timeout error instead of blocking
TOOL_OUTPUT_MAX_CHARS = 200000 # hard cap on a single tool output before it is truncated (safety)
TOOL_BREAKER_THRESHOLD = 4     # consecutive failures before a server is short-circuited
TOOL_BREAKER_COOLDOWN = 60     # seconds the breaker stays open before the next attempt

# ------- logging ------------------------------------------------------
VERBOSE = False          # True -> DEBUG (full tool args/results in the terminal)
LOG_LEVEL = "INFO"       # used when VERBOSE is False

# ------- Neo4j (OPTIONAL graph backend) -------------------------------
# ReTrace's evidence graph is self-contained in per-project SQLite and works with zero external
# services. Neo4j is OPT-IN: when enabled and reachable, the graph is mirrored into Neo4j so you
# can explore it with Cypher / Neo4j Browser. The in-app Evidence Graph keeps using SQLite as the
# source of truth; Neo4j is an additional store + external explorer, never required.
NEO4J_ENABLED = False
NEO4J_URI = "bolt://127.0.0.1:7687"
NEO4J_USER = "neo4j"
NEO4J_PASSWORD = ""
NEO4J_DATABASE = "neo4j"

# ------- web server ---------------------------------------------------
HOST = "127.0.0.1"
PORT = 8000
RELOAD = False

# ------- paths --------------------------------------------------------
# Reference PDFs/notes for consult_methodology. Relative to the project root,
# or an absolute path (e.g. r"C:\\vulnresearch-books").
KNOWLEDGE_DIR_SETTING = "knowledge"
# ========================== END USER SETTINGS =========================

ROOT = Path(__file__).resolve().parent.parent


# All MUTABLE run-time state (project DB, project/session JSON, jobs, analyzed samples, the
# settings file, the secrets store and derived caches) lives under STATE_ROOT, chosen by
# `state_root.default_state_root` (shared with servers/retrace_mcp.py):
#   1. REFORGE_STATE_DIR, when set (the test suite sets it; so may a service unit);
#   2. ROOT, when the code runs from a source checkout (`pyproject.toml` and `reforge/` there):
#      the historical default, so an existing checkout keeps its data where it is;
#   3. otherwise (an installed wheel, where ROOT is site-packages) the per-user data folder
#      (`state_root.user_data_dir`).
# Code is read from ROOT; outside a source checkout nothing is ever written there. Every folder
# ReTrace creates under STATE_ROOT is 0700 and every state file 0600 (`state_perms`). State an
# earlier version left at ROOT is reported at start (`state_root.legacy_state_at`), not moved.
from . import state_perms as _state_perms  # noqa: E402 - needs only the standard library
from . import state_root as _state_root  # noqa: E402 - needs only the standard library

_is_source_checkout = _state_root.is_source_checkout
_user_data_dir = _state_root.user_data_dir
_default_state_root = _state_root.default_state_root

_state_env = _os.environ.get("REFORGE_STATE_DIR")
STATE_ROOT = _default_state_root(_state_env, ROOT)
if not STATE_ROOT.exists():
    # Created here: ReTrace's own, so marked (`state_perms.tighten_state` narrows only a marked
    # folder or one holding a project database).
    _state_perms.private_dir(STATE_ROOT, tighten=False)
    _state_perms.write_marker(STATE_ROOT)
else:
    _state_perms.private_dir(STATE_ROOT, tighten=False)


def _resolve_servers_config() -> Path:
    """Locate the MCP server catalogue, in order of precedence.

    1. STATE_ROOT/mcp.servers.json  - the operator's, survives upgrades
    2. ROOT/mcp.servers.json        - a source checkout
    3. the packaged default         - so an installed wheel has a catalogue at all

    A wheel-only install used to die at startup here: the catalogue was never packaged and a
    missing one raised FileNotFoundError out of the lifespan, taking the whole app down. The
    product must keep working without MCP.
    """
    for candidate in (STATE_ROOT / "mcp.servers.json",
                      ROOT / "mcp.servers.json",
                      Path(__file__).resolve().parent / "mcp.servers.default.json"):
        if candidate.is_file():
            return candidate
    return STATE_ROOT / "mcp.servers.json"          # non-existent: handled, not fatal


SERVERS_CONFIG = _resolve_servers_config()
SESSIONS_DIR = _state_perms.private_dir(STATE_ROOT / "sessions")
PROJECTS_DIR = _state_perms.private_dir(STATE_ROOT / "projects")
PROJECTS_DB = STATE_ROOT / "reforge.db"
JOBS_DIR = _state_perms.private_dir(STATE_ROOT / "jobs")
SERVERS_STATE_FILE = STATE_ROOT / "servers_state.json"
SETTINGS_FILE = STATE_ROOT / _settings_mod.SETTINGS_FILENAME

# ---- secrets: never in source, and never inside the source tree -------------------------
# Secrets live under STATE_ROOT, NOT under ROOT. Writing a credential next to the code
# contaminated every release artifact built from a working copy, and broke read-only installs:
# the write failed inside a bare `except: pass`, so a fresh token was minted on every start and
# the previous one silently stopped working. See docs/adr/0001-config-and-secrets.md.
SECRETS_FILE = STATE_ROOT / ".reforge_secrets.json"
# Installs predating that change keep the file next to the source. It is read once so an existing
# token or provider key keeps working; everything is written forward to the new location.
LEGACY_SECRETS_FILE = ROOT / ".reforge_secrets.json"


def _load_secrets() -> dict[str, Any]:
    """Read the secrets store, preferring the state-dir location over the legacy source-tree one.

    The legacy file is read only when there is no state-dir store (missing, or empty). A
    state-dir store that exists but cannot be read raises `auth.SecretsUnreadable`: falling back
    to the older copy would bring back a token that was rotated away, and starting on an empty
    store would mint a new token and drop the provider keys (batch 13 review). An unreadable
    legacy file is skipped with a warning, as before."""
    from . import auth as _auth

    state = _auth.read_secrets_file(SECRETS_FILE, nofollow=False)
    if state is not None:
        return state
    try:
        return _auth.read_secrets_file(LEGACY_SECRETS_FILE, nofollow=False) or {}
    except _auth.SecretsUnreadable as exc:
        _log.warning("ignoring the legacy secrets store: %s", exc)
        return {}


def save_secrets(values: dict[str, Any]) -> None:
    """Merge+write secrets under STATE_ROOT with restrictive permissions.

    Never writes into the source tree, and never raises: a failure to persist must not take the
    application down, but it is logged rather than swallowed so a read-only state directory is
    visible to the operator instead of silently rotating the token on every start. Written the
    way a token rotation writes (`auth.atomic_write_json`: temporary file, fsync, rename, 0600)
    under the same lock (`auth.secrets_lock`), so a rotation and this never interleave. A store
    that exists but cannot be read is not overwritten, and a lock held by another process past
    `auth.SECRETS_LOCK_TIMEOUT_S` fails the write (logged) instead of waiting forever.
    """
    from . import auth as _auth

    try:
        with _auth.secrets_lock(SECRETS_FILE.parent):
            cur = dict(_load_secrets())
            cur.update({k: v for k, v in values.items() if v is not None})
            _auth.atomic_write_json(SECRETS_FILE, cur)
    except (OSError, _auth.SecretsUnreadable, _auth.SecretsBusy) as exc:
        _log.error("could not persist secrets to %s (%s) - credentials will not survive a restart",
                   SECRETS_FILE, exc)


try:
    _secrets = _load_secrets()
except Exception as _exc:  # auth.SecretsUnreadable: refuse to start, like an unreadable settings file
    _log.error("Refusing to start: the secrets store cannot be read (%s). Fix or move it; "
               "ReTrace does not fall back to an older copy or start on an empty store.", _exc)
    raise SystemExit(f"ReTrace: the secrets store cannot be read ({_exc}). Fix or move it.")


def _warn_if_key_is_a_source_literal() -> None:
    """Copy a key typed directly into the legacy block into the secrets store, and say so.

    This used to rewrite reforge/config.py in place to blank the literal. It no longer does: an
    application must not modify its own source. A packaged, read-only or signed install cannot be
    rewritten, and an install that rewrites itself cannot be verified or upgraded cleanly.

    The literal is copied, not moved. Only the operator can decide whether the working copy is
    safe to edit, and only they can rotate the key. Idempotent: silent once the literals are empty.
    """
    found = {k: v for k, v in (("anthropic_api_key", ANTHROPIC_API_KEY),) if v}
    if not found:
        return
    save_secrets(found)
    _log.warning(
        "A provider key is written as a literal in %s (%s). It has been copied into the secrets "
        "store; clear the literal in the source file, then revoke the key at the provider and "
        "issue a new one.", Path(__file__).name, ", ".join(sorted(found)))


_warn_if_key_is_a_source_literal()

# env > secrets store > legacy literal. Keys are never written back to source.
ANTHROPIC_API_KEY = _os.environ.get("ANTHROPIC_API_KEY") or _secrets.get("anthropic_api_key") or ANTHROPIC_API_KEY
# OpenRouter's key, like Anthropic's: env > secrets store. It has no literal in the legacy block
# (there was never one to migrate), so it is never in a source file at all.
OPENROUTER_API_KEY = (_os.environ.get("OPENROUTER_API_KEY") or _secrets.get("openrouter_api_key")
                      or "")
# Whether the key was given to ReTrace (the secrets store, through Settings). Only then does
# `auto` pick OpenRouter: an OPENROUTER_API_KEY exported in the shell for another tool must not
# route this install's requests to a third party. From the environment alone it is used with
# llm_provider=openrouter set explicitly.
OPENROUTER_KEY_IN_STORE = bool(_secrets.get("openrouter_api_key"))
NEO4J_PASSWORD = _os.environ.get("REFORGE_NEO4J_PASSWORD") or _secrets.get("neo4j_password") or ""

# ---------------------------------------------------------------- the typed settings object
SETTINGS, SETTINGS_NOTES, SETTINGS_DROPPED = _settings_mod.load_report(
    STATE_ROOT, legacy_config=Path(__file__))
for _note in SETTINGS_NOTES:
    _log.info("settings: %s", _note)

# A spend ceiling that was configured but could not be read must not become "unlimited" (the
# field's default): until it is corrected, every model call that is not on the analyst's own
# compute is refused (`model_gateway.check_budget`). Not part of SETTINGS, so a runtime settings
# change does not clear it; correcting the value and restarting does.
PROJECT_BUDGET_UNREADABLE = _settings_mod.budget_unreadable_message(SETTINGS_DROPPED)
if PROJECT_BUDGET_UNREADABLE:
    _log.warning("settings: %s", PROJECT_BUDGET_UNREADABLE)


def _openrouter_for_auto() -> bool:
    """Whether `auto` may resolve to OpenRouter: its key is the one in the secrets store."""
    return bool(OPENROUTER_API_KEY) and OPENROUTER_KEY_IN_STORE


def _export() -> None:
    """Publish the settings object under the historical UPPER_CASE module names.

    One place where the mapping lives, re-run after every runtime change, so the facade can never
    drift from the object it is a facade over.
    """
    s = SETTINGS
    g = globals()
    g.update(
        DEPLOYMENT_PROFILE=s.deployment_profile,
        PROVIDER_SETTING=s.llm_provider,
        LLM_PROVIDER=s.resolve_provider(bool(ANTHROPIC_API_KEY), _openrouter_for_auto()),
        ANTHROPIC_MODEL=s.anthropic_model,
        DEFAULT_MODEL=s.anthropic_model,          # back-compat alias used by the LLM layer
        LOCAL_BASE_URL=s.local_base_url,
        LOCAL_MODEL_HOSTS=list(s.local_model_hosts),
        LOCAL_MODEL=s.local_model,
        LOCAL_API_KEY=s.local_api_key,
        LOCAL_NUM_CTX=s.local_num_ctx,
        LOCAL_STREAM=s.local_stream,
        LOCAL_MAX_TOOLS=s.local_max_tools,
        LOCAL_TEMPERATURE=s.local_temperature,
        LOCAL_KEEP_ALIVE=s.local_keep_alive,
        OPENROUTER_MODEL=s.openrouter_model,
        OPENROUTER_DATA_POLICY=s.openrouter_data_policy,
        OPENROUTER_CONTEXT_TOKENS=s.openrouter_context_tokens,
        PROMPT_PROFILE=s.prompt_profile,
        TEAM_ROLE_MAX_STEPS=s.team_role_max_steps,
        MAX_RUN_MINUTES=s.max_run_minutes,
        MAX_TOKENS=s.max_tokens,
        MAX_AGENT_STEPS=s.max_agent_steps,
        REPEAT_CALL_LIMIT=s.repeat_call_limit,
        LOOP_STALL_LIMIT=s.loop_stall_limit,
        TOOL_RESULT_MAX_CHARS=s.tool_result_max_chars,
        CLOUD_CONTEXT_TOKENS=s.cloud_context_tokens,
        LLM_TIMEOUT_S=s.llm_timeout_s,
        LLM_MAX_RETRIES=s.llm_max_retries,
        LOCAL_TIMEOUT_S=s.local_timeout_s,
        PRELOAD_QUERIES=list(s.preload_queries),
        COST_AWARE_TOOL_LOADING=s.cost_aware_tool_loading,
        INTENT_TOOL_BUDGET=s.intent_tool_budget,
        REPORT_USE_LLM_ENRICHMENT=s.report_use_llm_enrichment,
        FINDING_AUTHORITY=s.finding_authority,
        ANALYST_NAME=s.analyst_name,
        AGENT_MODE=s.agent_mode,
        SAFETY_MODE=s.safety_mode,
        REQUIRE_APPROVAL=s.require_approval,
        UI_LANG=s.ui_lang,
        AUTH_REQUIRED=s.auth_required,
        AUTH_TRUST_LOCALHOST=s.auth_trust_localhost,
        OPERATING_PROFILE=s.operating_profile,
        ROLE_MODELS=dict(s.role_models),
        ROLE_FALLBACKS=dict(s.role_fallbacks),
        PROJECT_BUDGET_USD=s.project_budget_usd,
        RETENTION_DAYS=s.retention_days,
        BACKUP_RETENTION_COUNT=s.backup_retention_count,
        IDENTITY_PROVIDER=s.identity_provider,
        OIDC_ISSUER=s.oidc_issuer,
        OIDC_AUDIENCE=s.oidc_audience,
        OIDC_JWKS_URL=s.oidc_jwks_url,
        OIDC_ROLES_CLAIM=s.oidc_roles_claim,
        OIDC_ROLE_MAP=dict(s.oidc_role_map),
        OIDC_DEFAULT_ROLE=s.oidc_default_role,
        OIDC_JWKS_TTL_S=s.oidc_jwks_ttl_s,
        CORS_ALLOW_ORIGINS=list(s.cors_allow_origins),
        ALLOWED_HOSTS=list(s.allowed_hosts),
        RATE_LIMIT_PER_MINUTE=s.rate_limit_per_minute,
        ALLOW_OUTSIDE_WORKSPACE=s.allow_outside_workspace,
        EXTERNAL_ROOTS=list(s.external_roots),
        WORKSPACE_DIR_SETTING=s.workspace_dir,
        MAX_UPLOAD_BYTES=s.max_upload_bytes,
        MAX_ARTIFACTS_PER_PROJECT=s.max_artifacts_per_project,
        MAX_PROJECT_BYTES=s.max_project_bytes,
        MIN_FREE_DISK_BYTES=s.min_free_disk_bytes,
        ALLOW_UNISOLATED_EXECUTION=s.allow_unisolated_execution,
        APPROVAL_TIMEOUT_MINUTES=s.approval_timeout_minutes,
        UNMANIFESTED_RISK_FLOOR=s.unmanifested_risk_floor,
        TOOL_CALL_TIMEOUT=s.tool_call_timeout,
        TOOL_OUTPUT_MAX_CHARS=s.tool_output_max_chars,
        TOOL_BREAKER_THRESHOLD=s.tool_breaker_threshold,
        TOOL_BREAKER_COOLDOWN=s.tool_breaker_cooldown,
        LOG_FORMAT=s.log_format,
        VERBOSE=s.verbose,
        API_DOCS=s.api_docs,
        LOG_LEVEL=s.effective_log_level,
        NEO4J_ENABLED=s.neo4j_enabled,
        NEO4J_URI=s.neo4j_uri,
        NEO4J_USER=s.neo4j_user,
        NEO4J_DATABASE=s.neo4j_database,
        HOST=s.host,
        PORT=s.port,
        RELOAD=s.reload,
        KNOWLEDGE_DIR_SETTING=s.knowledge_dir,
    )
    _kd = Path(s.knowledge_dir)
    g["KNOWLEDGE_DIR"] = _kd if _kd.is_absolute() else (ROOT / s.knowledge_dir)
    _wd = Path(s.workspace_dir)
    g["WORKSPACE_DIR"] = _wd if _wd.is_absolute() else (STATE_ROOT / s.workspace_dir)
    # Created 0700; an existing folder (the operator may have chosen it) is left as it is.
    _state_perms.private_dir(g["WORKSPACE_DIR"], tighten=False)
    _oidc_changed(s)


#: The OIDC settings the identity provider's caches were filled under (`_oidc_changed`).
_OIDC_IN_FORCE: Any = None


def _oidc_changed(s) -> None:
    """Drop the JWKS and discovery caches when the OIDC settings in force change.

    The key-set cache is keyed by (issuer, JWKS URL), so stale keys are never used for a new
    issuer or URL; this drops them (and a discovery failure remembered for the old issuer) at
    once instead of letting them age out. A changed `oidc_jwks_ttl_s` drops them too: a
    shorter lifetime then holds for keys already cached, not only for the next fetch. Not on the
    first export: nothing is cached yet, and
    importing identity_providers from config's own import is avoided."""
    global _OIDC_IN_FORCE
    current = (s.identity_provider, s.oidc_issuer, s.oidc_jwks_url, s.oidc_audience,
               s.deployment_profile, s.oidc_jwks_ttl_s)
    previous, _OIDC_IN_FORCE = _OIDC_IN_FORCE, current
    if previous is None or previous == current:
        return
    try:
        from . import identity_providers
    except Exception as exc:  # noqa: BLE001 - never fail a settings change on this
        _log.warning("OIDC settings changed but the key caches could not be reset: %s", exc)
        return
    identity_providers._reset_caches()


# Facade surface for the names that have no literal in the legacy block above. _export() assigns
# all of them; declaring them here keeps `config.X` statically resolvable (and keeps a linter or
# type checker able to see the module's real public surface).
DEPLOYMENT_PROFILE: str = SETTINGS.deployment_profile
PROVIDER_SETTING: str = SETTINGS.llm_provider
DEFAULT_MODEL: str = SETTINGS.anthropic_model
WORKSPACE_DIR: Path = STATE_ROOT / SETTINGS.workspace_dir
KNOWLEDGE_DIR: Path = ROOT / SETTINGS.knowledge_dir
MAX_UPLOAD_BYTES: int = SETTINGS.max_upload_bytes
MAX_ARTIFACTS_PER_PROJECT: int = SETTINGS.max_artifacts_per_project
MAX_PROJECT_BYTES: int = SETTINGS.max_project_bytes
MIN_FREE_DISK_BYTES: int = SETTINGS.min_free_disk_bytes
EXTERNAL_ROOTS: list = list(SETTINGS.external_roots)
LOCAL_MODEL_HOSTS: list = list(SETTINGS.local_model_hosts)
UNMANIFESTED_RISK_FLOOR: str = SETTINGS.unmanifested_risk_floor
ALLOW_UNISOLATED_EXECUTION: bool = SETTINGS.allow_unisolated_execution
APPROVAL_TIMEOUT_MINUTES: int = SETTINGS.approval_timeout_minutes
LOG_FORMAT: str = SETTINGS.log_format
CORS_ALLOW_ORIGINS: list = list(SETTINGS.cors_allow_origins)
ALLOWED_HOSTS: list = list(SETTINGS.allowed_hosts)
RATE_LIMIT_PER_MINUTE: int = SETTINGS.rate_limit_per_minute
OPERATING_PROFILE: str = SETTINGS.operating_profile
ROLE_MODELS: dict = dict(SETTINGS.role_models)
ROLE_FALLBACKS: dict = dict(SETTINGS.role_fallbacks)
PROJECT_BUDGET_USD: float = SETTINGS.project_budget_usd
RETENTION_DAYS: int = SETTINGS.retention_days
BACKUP_RETENTION_COUNT: int = SETTINGS.backup_retention_count
IDENTITY_PROVIDER: str = SETTINGS.identity_provider
OIDC_ISSUER: str = SETTINGS.oidc_issuer
OIDC_AUDIENCE: str = SETTINGS.oidc_audience
OIDC_JWKS_URL: str = SETTINGS.oidc_jwks_url
OIDC_ROLES_CLAIM: str = SETTINGS.oidc_roles_claim
OIDC_ROLE_MAP: dict = dict(SETTINGS.oidc_role_map)
OIDC_DEFAULT_ROLE: str = SETTINGS.oidc_default_role
OIDC_JWKS_TTL_S: int = SETTINGS.oidc_jwks_ttl_s
OPENROUTER_MODEL: str = SETTINGS.openrouter_model
OPENROUTER_DATA_POLICY: str = SETTINGS.openrouter_data_policy
PROMPT_PROFILE: str = SETTINGS.prompt_profile
TEAM_ROLE_MAX_STEPS: int = SETTINGS.team_role_max_steps
OPENROUTER_CONTEXT_TOKENS: int = SETTINGS.openrouter_context_tokens
MAX_RUN_MINUTES: int = SETTINGS.max_run_minutes

_export()


def startup_provider_note() -> str:
    """What `auto` resolved to, said once at startup (and by `reforge doctor`-style callers)."""
    if SETTINGS.llm_provider != "auto":
        return f"llm_provider={SETTINGS.llm_provider}"
    note = f"llm_provider=auto resolved to {LLM_PROVIDER}"
    if OPENROUTER_API_KEY and not OPENROUTER_KEY_IN_STORE:
        note += ("; OPENROUTER_API_KEY from the environment is used only with "
                 "llm_provider=openrouter (set the key in Settings for auto to pick OpenRouter)")
    return note


_log.info("%s", startup_provider_note())

# ---- local API access token -------------------------------------------------------------
# env > secrets store > generated once and saved. Generated only when auth is actually required,
# so a deployment that fronts ReTrace with its own authenticating proxy does not mint an unused
# credential.
AUTH_TOKEN = _os.environ.get("REFORGE_TOKEN") or _secrets.get("auth_token") or ""
if AUTH_REQUIRED and not AUTH_TOKEN:
    import secrets as _pysecrets
    AUTH_TOKEN = _pysecrets.token_urlsafe(24)
    save_secrets({"auth_token": AUTH_TOKEN})


def auth_token_location() -> str:
    """Where the access token in force can be read, for the startup log. Never the value."""
    if _os.environ.get("REFORGE_TOKEN"):
        return "the REFORGE_TOKEN environment variable"
    for path in (SECRETS_FILE, LEGACY_SECRETS_FILE):
        try:
            if path.is_file() and json.loads(path.read_text(encoding="utf-8")).get(
                    "auth_token") == AUTH_TOKEN:
                return f"{path} (key 'auth_token')"
        except Exception:  # noqa: BLE001
            continue
    return f"{SECRETS_FILE} (key 'auth_token')"


def legacy_drift() -> dict[str, Any]:
    """Legacy-block values that no longer match the active settings.

    The block is only read on first start. Without this, editing it afterwards would silently do
    nothing - the classic configuration footgun. The server reports the result at startup.
    """
    legacy = _settings_mod.read_legacy_block(Path(__file__))
    return {k: {"in_config_py": v, "active": getattr(SETTINGS, k)}
            for k, v in legacy.items()
            if k in _settings_mod.Settings.model_fields and getattr(SETTINGS, k) != v}


def apply_runtime(provider=None, anthropic_model=None, anthropic_api_key=None,
                  local_model=None, local_base_url=None, require_approval=None,
                  safety_mode=None, deployment_profile=None, local_model_hosts=None,
                  refuse_unusable_endpoint: bool = False, analyst_name=None,
                  openrouter_model=None, openrouter_api_key=None, openrouter_data_policy=None,
                  prompt_profile=None, max_agent_steps=None, team_role_max_steps=None,
                  max_run_minutes=None, role_models=None, role_fallbacks=None) -> None:
    """Update settings for the running process. Validation and profile hardening still apply.

    `refuse_unusable_endpoint`: raise ValueError, and keep the running settings, when the change
    leaves a local model endpoint the `local_only` profile would refuse at every call.

    `role_models` / `role_fallbacks` (ADR 0009): raise `RoleBindingRejected`, and keep the running
    settings, when the binding is out of shape or does not hold under the install's operating
    profile (`role_models.validate`: D1 mixing, D4 fallback family, cloud under local_only).
    The same check runs when the provider, a model, `local_base_url`, `local_model_hosts` or the
    deployment profile changes under a binding: the change is refused if the binding would no
    longer hold.
    """
    global SETTINGS, ANTHROPIC_API_KEY, OPENROUTER_API_KEY, OPENROUTER_KEY_IN_STORE
    if anthropic_api_key is not None:
        ANTHROPIC_API_KEY = anthropic_api_key
    if openrouter_api_key is not None:
        # Given through Settings: the key the secrets store holds from now on (persist_settings).
        OPENROUTER_API_KEY = openrouter_api_key
        OPENROUTER_KEY_IN_STORE = bool(openrouter_api_key)
    update: dict[str, Any] = {}
    for name, value in (("openrouter_model", openrouter_model),
                        ("openrouter_data_policy", openrouter_data_policy),
                        ("prompt_profile", prompt_profile),
                        ("max_agent_steps", max_agent_steps),
                        ("team_role_max_steps", team_role_max_steps),
                        ("max_run_minutes", max_run_minutes),
                        ("role_models", role_models),
                        ("role_fallbacks", role_fallbacks)):
        if value is not None:
            update[name] = value
    for name in ("role_models", "role_fallbacks"):
        if name in update:
            shape = _settings_mod.binding_problems(update[name], name)
            if shape:
                raise RoleBindingRejected(shape)
    if update.get("team_role_max_steps") == -1:
        update["team_role_max_steps"] = None      # back to each role's own limit
    if provider is not None:
        update["llm_provider"] = provider
    if anthropic_model is not None:
        update["anthropic_model"] = anthropic_model
    if local_model is not None:
        update["local_model"] = local_model
    if local_base_url is not None:
        update["local_base_url"] = local_base_url
    if local_model_hosts is not None:
        update["local_model_hosts"] = local_model_hosts
    if deployment_profile is not None:
        update["deployment_profile"] = deployment_profile
    if safety_mode is not None:
        update["safety_mode"] = safety_mode
    if analyst_name is not None:
        update["analyst_name"] = analyst_name
    if require_approval is not None:
        # Legacy toggle. It can only tighten: turning the gate OFF now requires asking for
        # safety_mode="autonomous" explicitly, so a stale `require_approval: false` in an old
        # client payload cannot quietly disable the approval gate.
        if require_approval:
            if update.get("safety_mode", SETTINGS.safety_mode) == "autonomous":
                update["safety_mode"] = "assisted"
        else:
            _log.warning("require_approval=False ignored: set safety_mode='autonomous' explicitly "
                         "to run with no approval gate.")
    if update:
        # model_copy() skips validation, so the candidate is re-validated and only assigned on
        # success. Validating in place would leave a rejected value applied when the constructor
        # raised, which is exactly how a bad settings change becomes a silent relaxation.
        candidate = _settings_mod.Settings(
            **{**SETTINGS.model_dump(), **update})
        if refuse_unusable_endpoint and candidate.operating_profile == "local_only":
            problem = candidate.local_endpoint_problem()
            if problem:
                raise ValueError(problem)
        if local_model_hosts is not None and candidate.deployment_profile != "workstation":
            from .settings import broad_model_hosts, normalise_model_hosts
            broad = broad_model_hosts(normalise_model_hosts(local_model_hosts)[0])
            if broad:
                raise ValueError(
                    f"local_model_hosts: {', '.join(broad)} is a broad or public network, refused "
                    f"on a {candidate.deployment_profile} install. Declare the lab machines "
                    "themselves, or a private range of /16 (IPv6 /48) or narrower.")
        previous = SETTINGS
        SETTINGS = candidate
        _export()
        if _BINDING_INPUTS & set(update) and (candidate.role_models or candidate.role_fallbacks):
            # The binding is checked as it would run: a new binding, or a new provider, model or
            # local endpoint under the one in force, can make it mix families (D1) or send a
            # role off the machine. Checked on the exported configuration, then undone.
            errors = candidate.role_binding_problems()
            if errors:
                SETTINGS = previous
                _export()
                raise RoleBindingRejected(errors)
        return
    _export()


#: The settings a model binding's classes depend on: a change of any of them re-checks the
#: install's binding (`apply_runtime`).
_BINDING_INPUTS = frozenset({"role_models", "role_fallbacks", "llm_provider", "anthropic_model",
                             "local_model", "openrouter_model", "local_base_url",
                             "local_model_hosts", "deployment_profile"})


class RoleBindingRejected(ValueError):
    """A model binding refused: the messages, one per problem (`POST /api/settings` answers
    422 `{"detail": messages}`)."""

    def __init__(self, messages: list[str]):
        self.messages = [str(m) for m in messages if str(m)] or ["the model binding is invalid"]
        super().__init__("; ".join(self.messages))


def persist_settings(values: dict[str, Any]) -> Path:
    """Save settings to STATE_ROOT/settings.json. Secrets are routed to the secrets store.

    Replaces the old persist_to_file(), which rewrote this source file with regex substitutions.
    """
    secret_map = {"anthropic_api_key": "anthropic_api_key",
                  "openrouter_api_key": "openrouter_api_key"}
    secrets_out = {dst: values[src] for src, dst in secret_map.items()
                   if values.get(src) is not None}
    if secrets_out:
        save_secrets(secrets_out)

    keymap = {"provider": "llm_provider", "anthropic_model": "anthropic_model",
              "local_model": "local_model", "local_base_url": "local_base_url",
              "local_model_hosts": "local_model_hosts",
              "safety_mode": "safety_mode", "ui_lang": "ui_lang",
              "deployment_profile": "deployment_profile", "analyst_name": "analyst_name",
              "openrouter_model": "openrouter_model",
              "openrouter_data_policy": "openrouter_data_policy",
              "prompt_profile": "prompt_profile", "max_agent_steps": "max_agent_steps",
              "team_role_max_steps": "team_role_max_steps", "max_run_minutes": "max_run_minutes",
              "role_models": "role_models", "role_fallbacks": "role_fallbacks"}
    update = {keymap[k]: v for k, v in values.items() if k in keymap and v is not None}
    if update:
        apply_runtime(**{k: v for k, v in values.items()
                         if k in ("provider", "anthropic_model", "local_model",
                                  "local_base_url", "local_model_hosts", "safety_mode",
                                  "deployment_profile", "analyst_name", "openrouter_model",
                                  "openrouter_data_policy", "prompt_profile",
                                  "max_agent_steps", "team_role_max_steps",
                                  "max_run_minutes", "role_models", "role_fallbacks")})
        if "analyst_name" in update:
            update["analyst_name"] = SETTINGS.analyst_name      # the validated one-line form
        if "local_model_hosts" in update:
            # model_copy() does not validate: keep the normalised list apply_runtime produced.
            update["local_model_hosts"] = list(SETTINGS.local_model_hosts)
        if "team_role_max_steps" in update:
            update["team_role_max_steps"] = SETTINGS.team_role_max_steps   # -1 read as unset
        if "max_run_minutes" in update:
            update["max_run_minutes"] = SETTINGS.max_run_minutes   # as validation left it
        for name in ("role_models", "role_fallbacks"):
            if name in update:
                update[name] = dict(getattr(SETTINGS, name))       # the normalised binding
        globals()["SETTINGS"] = SETTINGS.model_copy(update=update)
        _export()
    return SETTINGS.save(STATE_ROOT)


def persist_to_file(values: dict[str, str]) -> None:
    """DEPRECATED alias for persist_settings(). Kept so an older client keeps working."""
    _log.warning("persist_to_file() is deprecated; use persist_settings()")
    persist_settings(values)


def current_settings() -> dict[str, Any]:
    """What the UI and /api/settings report. Read from the validated object, not the mirrored
    globals, so the reported posture can never drift from the one actually in force."""
    from .redact import mask
    s = SETTINGS
    return {
        "deployment_profile": s.deployment_profile,
        "provider_setting": s.llm_provider,
        "provider_resolved": s.resolve_provider(bool(ANTHROPIC_API_KEY), _openrouter_for_auto()),
        "anthropic_model": s.anthropic_model,
        "has_anthropic_key": bool(ANTHROPIC_API_KEY),
        "anthropic_key_masked": mask(ANTHROPIC_API_KEY) if ANTHROPIC_API_KEY else "",
        "openrouter_model": s.openrouter_model,
        "has_openrouter_key": bool(OPENROUTER_API_KEY),
        # False for a key from the environment only: `auto` does not pick OpenRouter for it.
        "openrouter_key_in_store": bool(OPENROUTER_API_KEY) and OPENROUTER_KEY_IN_STORE,
        "openrouter_key_masked": mask(OPENROUTER_API_KEY) if OPENROUTER_API_KEY else "",
        "openrouter_data_policy": s.openrouter_data_policy,
        "prompt_profile": s.prompt_profile,
        # 0 = no limit (`settings.max_agent_steps`).
        "max_agent_steps": s.max_agent_steps,
        "team_role_max_steps": s.team_role_max_steps,
        "max_run_minutes": s.max_run_minutes,
        "local_model": s.local_model,
        "local_base_url": s.local_base_url,
        "local_model_hosts": list(s.local_model_hosts),
        "local_endpoint_problem": s.local_endpoint_problem(),
        "local_model_hosts_warning": s.local_model_hosts_warning(),
        "operating_profile": s.operating_profile,
        # A model per role (ADR 0009): the install's binding, and what `role_models.validate`
        # and `role_models.warnings` say of it under the operating profile.
        "role_models": dict(s.role_models),
        "role_fallbacks": dict(s.role_fallbacks),
        "role_models_errors": s.role_binding_problems(),
        "role_models_warnings": s.role_binding_warnings(),
        "require_approval": s.require_approval,
        "safety_mode": s.safety_mode,
        "auth_required": s.auth_required,
        "auth_trust_localhost": s.auth_trust_localhost,
        "allow_outside_workspace": s.allow_outside_workspace,
        "workspace_dir": str(STATE_ROOT / s.workspace_dir)
                         if not Path(s.workspace_dir).is_absolute() else s.workspace_dir,
        "ui_lang": s.ui_lang,
        "analyst_name": s.analyst_name,
        "settings_file": str(SETTINGS_FILE),
        "project_budget_usd": s.project_budget_usd,
        "project_budget_problem": PROJECT_BUDGET_UNREADABLE,
        # Configured keys that could not be read and run on their defaults (names only).
        "settings_unreadable": list(SETTINGS_DROPPED),
        # Why the MCP server catalogue was refused (its permissions), "" when it was not.
        "mcp_catalogue_problem": SERVERS_CONFIG_PROBLEM,
    }


def model_for(provider: str | None) -> str:
    """The configured model id of `provider` (the resolved provider when None); "" for "none":
    no model is in force, and the Anthropic default name was never going to be called (the
    status probe used to say "none / claude-sonnet-4-5")."""
    provider = provider or LLM_PROVIDER
    if provider == "none":
        return ""
    if provider == "local":
        return LOCAL_MODEL
    if provider == "openrouter":
        return OPENROUTER_MODEL
    return ANTHROPIC_MODEL


def active_model() -> str:
    return model_for(LLM_PROVIDER)


def prompt_compact(provider: str | None = None) -> bool:
    """Whether `provider`'s model gets the compact prompt and tool menu (`prompt_profile`)."""
    return SETTINGS.prompt_profile_for(provider or LLM_PROVIDER) == "compact"


def step_limit_text(limit: Any) -> str:
    """A step limit as the report and the logs state it: the number, or "none" for 0."""
    try:
        n = int(limit)
    except (TypeError, ValueError):
        return "unknown"
    return "none" if n <= 0 else str(n)


#: Why the MCP server catalogue was not loaded, when it was refused for its permissions; "" else.
#: Reported by `current_settings` so the UI can say it, not only the log.
SERVERS_CONFIG_PROBLEM = ""
#: The problem last written to the log, so a refused catalogue is logged once per change and not
#: on every /api/servers call.
_LOGGED_CATALOGUE_PROBLEM = ""

#: The catalogue shipped inside the package. It is code, protected like the code next to it, so
#: the operator-file checks below do not apply to it (an install made with a group-writable umask,
#: Linux's 002 for example, would otherwise lose every server). Recognised by the identity
#: (device, inode) of the file actually opened, never by its name.
_PACKAGED_CATALOGUE = Path(__file__).resolve().parent / "mcp.servers.default.json"

_CATALOGUE_TAIL = (" It defines the commands ReTrace starts, so ReTrace starts with no MCP "
                   "servers until it is fixed. Deterministic analysis and reporting still work.")


def _is_packaged_catalogue(st: Any) -> bool:
    try:
        packaged = _os.stat(_PACKAGED_CATALOGUE)
    except OSError:
        return False
    ident = (getattr(st, "st_dev", None), getattr(st, "st_ino", None))
    return None not in ident and ident == (packaged.st_dev, packaged.st_ino)


def _folder_problem(path: Path, me: int) -> str:
    """Why a folder holding the catalogue lets another user replace it, or "" (ssh StrictModes).

    Every folder from the file's own up to `/` must be owned by the analyst or root and not
    group- or world-writable, unless it has the sticky bit (/tmp): there only an entry's owner
    may rename or delete it. Both chains are checked: the folders of the path as written, and
    those of the path with its links resolved. A folder link inside a folder others can write is
    refused through that folder: they could point the link somewhere else."""
    import stat as _stat

    written = Path(_os.path.abspath(str(path))).parent
    try:
        resolved = Path(path).parent.resolve()
    except OSError as exc:
        return f"its folder cannot be resolved ({exc})."
    chain = []
    for current in (written, *written.parents, resolved, *resolved.parents):
        if current not in chain:
            chain.append(current)
    for current in chain:
        try:
            st = _os.stat(current)
        except OSError as exc:
            return f"its folder {current} cannot be checked ({exc})."
        if st.st_uid not in (me, 0):
            return (f"its folder {current} is owned by user id {st.st_uid}, so that user can "
                    f"replace the file. Fix: move the catalogue to a folder you own (for example "
                    f"$REFORGE_STATE_DIR), then `chmod 600` it.")
        mode = _stat.S_IMODE(st.st_mode)
        if mode & (_stat.S_IWGRP | _stat.S_IWOTH) and not mode & _stat.S_ISVTX:
            return (f"its folder {current} is writable by others (mode {mode:04o}), so they can "
                    f"replace the file. Fix: `chmod go-w {current}`, or move the catalogue to a "
                    f"folder only you can write.")
    return ""


def catalogue_problem(path: Path, st: Any) -> str:
    """Why an operator's MCP catalogue must not be loaded, from the `os.fstat` of the opened
    file; "" when it may be. POSIX mode bits and owners only: macOS ACLs and Windows ACLs are
    not checked.

    The catalogue names the commands ReTrace spawns, with the analyst's rights, for every MCP
    server. A file another user can write (group- or world-writable), that another user owns, or
    that sits in a folder another user can write, is a way for them to run code as the analyst
    at the next start. Root may own the file and its folders (a system install); nobody else but
    the analyst. The packaged default is exempt (see `_PACKAGED_CATALOGUE`)."""
    if _os.name != "posix" or not hasattr(_os, "getuid"):
        return ""
    if _is_packaged_catalogue(st):
        return ""
    import stat as _stat

    mode = _stat.S_IMODE(st.st_mode)
    me = _os.getuid()
    head = f"MCP server catalogue {path} is not loaded: "
    if not _stat.S_ISREG(st.st_mode):
        return (head + "it is not a regular file (a FIFO, a device or a folder). Fix: replace it "
                "with the catalogue file itself, then restart ReTrace." + _CATALOGUE_TAIL)
    if st.st_uid not in (me, 0):
        return (head + f"it is owned by user id {st.st_uid}, not by you (user id {me}). Fix: "
                f"check its content, replace it with a copy you own (`cp {path} {path}.new && "
                f"mv {path}.new {path}`), then `chmod 600 {path}` and restart ReTrace."
                + _CATALOGUE_TAIL)
    writers = [who for bit, who in ((_stat.S_IWOTH, "any user"), (_stat.S_IWGRP, "its group"))
               if mode & bit]
    if writers:
        return (head + f"it is writable by {' and '.join(writers)} (mode {mode:04o}). Fix: "
                f"`chmod 600 {path}`, then restart ReTrace." + _CATALOGUE_TAIL)
    folder = _folder_problem(path, me)
    if folder:
        return head + folder + " Then restart ReTrace." + _CATALOGUE_TAIL
    return ""


def _open_catalogue(path: Path) -> int:
    """A read-only descriptor on the catalogue. The last component is never followed when it is
    a symbolic link (O_NOFOLLOW): the file judged must be the file named. O_NONBLOCK: a FIFO put
    at the path cannot hang start-up (it is then refused as not a regular file)."""
    flags = (_os.O_RDONLY | getattr(_os, "O_NOFOLLOW", 0) | getattr(_os, "O_CLOEXEC", 0)
             | getattr(_os, "O_NONBLOCK", 0))
    return _os.open(str(path), flags)


def _catalogue_refused(problem: str) -> dict[str, dict[str, Any]]:
    global SERVERS_CONFIG_PROBLEM, _LOGGED_CATALOGUE_PROBLEM
    SERVERS_CONFIG_PROBLEM = problem
    if problem != _LOGGED_CATALOGUE_PROBLEM:
        _log.error("%s", problem)
        _LOGGED_CATALOGUE_PROBLEM = problem
    return {}


def load_server_config() -> dict[str, dict[str, Any]]:
    """The MCP server catalogue. Never raises.

    A missing or malformed catalogue means "no MCP servers", which the product is designed to
    survive: the deterministic analyzers, the Evidence Graph and the report all work without any
    MCP server at all. Raising here used to turn a packaging detail into a dead application.

    An operator's catalogue that another user could have written (`catalogue_problem`), or one
    named through a symbolic link, is refused the same way: the reason and the fix are logged
    (once per change) and kept in SERVERS_CONFIG_PROBLEM, for /api/settings and the Servers
    panel. It defines the commands ReTrace spawns.
    """
    global SERVERS_CONFIG_PROBLEM, _LOGGED_CATALOGUE_PROBLEM
    SERVERS_CONFIG_PROBLEM = ""
    if not SERVERS_CONFIG.is_file():
        _log.warning("No MCP server catalogue at %s - starting with no MCP servers. "
                     "Deterministic analysis and reporting still work.", SERVERS_CONFIG)
        return {}
    try:
        try:
            fd = _open_catalogue(SERVERS_CONFIG)
        except OSError as exc:
            import errno

            if exc.errno == errno.ELOOP:
                return _catalogue_refused(
                    f"MCP server catalogue {SERVERS_CONFIG} is not loaded: it is a symbolic link, "
                    "so the file read may not be the file checked. Fix: replace the link with the "
                    "file itself (`cp` the target over it), `chmod 600` it, then restart "
                    "ReTrace." + _CATALOGUE_TAIL)
            raise
        # Checked on the open file, then read from it: the file judged is the file read.
        with _os.fdopen(fd, "rb") as fh:
            problem = catalogue_problem(SERVERS_CONFIG, _os.fstat(fh.fileno()))
            if problem:
                return _catalogue_refused(problem)
            data = json.loads(fh.read().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        _log.error("MCP server catalogue %s is unreadable (%s) - starting with no MCP servers.",
                   SERVERS_CONFIG, exc)
        return {}
    _LOGGED_CATALOGUE_PROBLEM = ""
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        _log.error("MCP server catalogue %s has no 'mcpServers' object - starting with none.",
                   SERVERS_CONFIG)
        return {}
    return {name: {k: v for k, v in spec.items() if k != "comment"}
            for name, spec in servers.items() if isinstance(spec, dict)}


def _lang_directive() -> str:
    return "\n\n## Response language\nAlways answer in English.\n"


#: Local models get a short prompt built from `prompts/local_system.md` (what a finding is, the
#: rules), `prompts/local_tools.md` (how to get a tool and read an uploaded file) and one workflow
#: block for the mode they work in (`prompts/local_<mode>.md`). All are versioned by `prompts.py`.
#: Without a mode (a role whose servers the workflow blocks do not name) there is no workflow
#: block. Mode "lead" (the team lead: no search_tools, no analysis tools) gets the first part only.
_LOCAL_MODES = ("static", "dynamic", "auto")


def _local_prompt(mode: str | None) -> str:
    prompts = Path(__file__).parent / "prompts"
    text = (prompts / "local_system.md").read_text(encoding="utf-8")
    if mode == "lead":
        return text
    text += (prompts / "local_tools.md").read_text(encoding="utf-8")
    if mode in _LOCAL_MODES:
        text += "\n" + (prompts / f"local_{mode}.md").read_text(encoding="utf-8")
    return text


def system_prompt(mode: str | None = None, provider: str | None = None) -> str:
    """Base execution prompt, optionally extended with an activity-specific appendix.
    For a compact prompt profile (`prompt_profile`; by default the local provider: a small model
    and context window), returns the compact prompt."""
    if prompt_compact(provider):
        return _local_prompt(mode) + _lang_directive()
    prompts = Path(__file__).parent / "prompts"
    base = (prompts / "reforge_system.md").read_text(encoding="utf-8")
    if mode in ("static", "dynamic"):
        extra_file = prompts / f"{mode}_analysis.md"
        if extra_file.is_file():
            base = base + "\n\n---\n\n" + extra_file.read_text(encoding="utf-8")
    return base + _lang_directive()
