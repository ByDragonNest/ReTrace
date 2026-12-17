"""ReTrace configuration: the facade every module reads as `config.X`. Code only.

No user value lives in this file (batch 27, ADR 0001 amendment). It used to carry a "legacy USER
SETTINGS" block that was the live configuration of any install without a settings file, so a key
typed there could be committed before ReTrace ever moved it. The defaults now live only in the
field defaults of `reforge.settings.Settings`; what the operator sets lives in the CONFIG
directory, outside the source tree:

    field defaults -> CONFIG_DIR/settings.json -> REFORGE_* environment -> deployment profile

CONFIG_DIR (`state_root.default_config_dir`) is REFORGE_CONFIG_DIR, else REFORGE_STATE_DIR, else
the per-user data folder, even for a source checkout. It holds `settings.json`, the secrets store
and the harness token (folder 0700, files 0600). Provider keys come from that store or from the
environment (`secret_store`), never from a file git tracks. The state (database, projects,
workspaces) stays in STATE_ROOT, as before. Into the default config directory, the files an
earlier version left in STATE_ROOT are moved once, at import; into one named by the environment
nothing is moved, and what is left behind is reported (`config_move`, `CONFIG_LEFTOVERS`).

This module re-exports every setting under its historical UPPER_CASE name, so the modules that
read `config.X` keep working. Assigning to these names affects only this process: use
`change_settings()` to change settings and `persist_settings()` to save them.
"""
import json
import logging
import os as _os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from . import secret_store as _secret_store
from . import settings as _settings_mod

_log = logging.getLogger("reforge.config")

ROOT = Path(__file__).resolve().parent.parent


# All MUTABLE run-time state (project DB, project/session JSON, jobs, analyzed samples and derived
# caches) lives under STATE_ROOT, chosen by `state_root.default_state_root` (shared with
# servers/retrace_mcp.py):
#   1. REFORGE_STATE_DIR, when set (the test suite sets it; so may a service unit);
#   2. ROOT, when the code runs from a source checkout (`pyproject.toml` and `reforge/` there):
#      the historical default, so an existing checkout keeps its data where it is;
#   3. otherwise (an installed wheel, where ROOT is site-packages) the per-user data folder
#      (`state_root.user_data_dir`).
# Code is read from ROOT; outside a source checkout nothing is ever written there. Every folder
# ReTrace creates under STATE_ROOT is 0700 and every state file 0600 (`state_perms`). State an
# earlier version left at ROOT is reported at start (`state_root.legacy_state_at`), not moved.
from . import config_move as _config_move  # noqa: E402
from . import state_perms as _state_perms  # noqa: E402 - needs only the standard library
from . import state_root as _state_root  # noqa: E402 - needs only the standard library

_is_source_checkout = _state_root.is_source_checkout
_user_data_dir = _state_root.user_data_dir
_default_state_root = _state_root.default_state_root

_state_env = _os.environ.get(_state_root.STATE_ENV)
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

# ---- the config directory: settings and secrets, never in the source tree -------------------
_config_env = _os.environ.get(_state_root.CONFIG_ENV)
CONFIG_DIR = _state_root.default_config_dir(_config_env, _state_env)
#: The environment named the config directory (REFORGE_CONFIG_DIR or REFORGE_STATE_DIR): nothing
#: is moved into it, and what an earlier version left elsewhere is only reported.
CONFIG_DIR_EXPLICIT = bool((_config_env or "").strip() or (_state_env or "").strip())
_state_perms_shared = _state_root.is_inside(CONFIG_DIR, STATE_ROOT) and _state_root.is_inside(
    STATE_ROOT, CONFIG_DIR)
# Each raises `config_move.MoveRefused` (a SystemExit): a config directory another account owns
# or can write, a store or settings file another account owns or a link, or a config directory
# inside a git work tree, the checkout or the state directory.
_config_move.prepare_config_dir(CONFIG_DIR, shared_with_state=_state_perms_shared)
_config_move.check_config_dir(CONFIG_DIR)
_config_move.check_location(CONFIG_DIR, root=ROOT, source_checkout=_is_source_checkout(ROOT),
                            state_root=STATE_ROOT, state_env=_state_env)
#: The config directory is inside a source checkout: only REFORGE_STATE_DIR pointed there (the
#: one location the checks let through) can do that. Said at start and in Settings "Security".
CONFIG_IN_SOURCE_TREE = _is_source_checkout(ROOT) and _state_root.is_inside(CONFIG_DIR, ROOT)
if CONFIG_IN_SOURCE_TREE:
    _log.warning("The config directory %s is inside the source checkout %s: settings and keys "
                 "there are one `git add` away from a commit. Point REFORGE_CONFIG_DIR at a "
                 "folder outside it.", CONFIG_DIR, ROOT)
SETTINGS_FILE = CONFIG_DIR / _settings_mod.SETTINGS_FILENAME
SECRETS_FILE = _secret_store.store_path(CONFIG_DIR)

# Into the DEFAULT config directory only, the settings file, secrets store and harness token an
# earlier version kept in STATE_ROOT (the source checkout itself, for a checkout) are moved once.
# Raises `config_move.MoveRefused` when one exists and cannot be read.
if CONFIG_DIR_EXPLICIT:
    CONFIG_MOVED = {name: "absent" for name in _config_move.MOVED}
else:
    CONFIG_MOVED = _config_move.move_into_config_dir(STATE_ROOT, CONFIG_DIR)


def config_leftovers() -> list[str]:
    """The secrets stores (with their locks), settings files and harness tokens still present
    at ROOT (a source checkout) and at STATE_ROOT, outside the config directory, whatever the
    environment says. Paths only."""
    places = ([ROOT] if _is_source_checkout(ROOT) else []) + [STATE_ROOT]
    return _config_move.leftovers(places, CONFIG_DIR)


#: What was left behind at this start (`config_leftovers`): logged here, printed by
#: `retrace check`, listed by `GET /api/settings/security`.
CONFIG_LEFTOVERS = config_leftovers()
for _left in CONFIG_LEFTOVERS:
    _log.warning("Left behind outside the config directory %s: %s. ReTrace does not read it%s; "
                 "move what you need into the config directory (or Settings), then delete it.",
                 CONFIG_DIR, _left,
                 " (REFORGE_CONFIG_DIR or REFORGE_STATE_DIR is set, so nothing is moved)"
                 if CONFIG_DIR_EXPLICIT else "")


def _load_secrets() -> dict[str, Any]:
    """The secrets store in the config directory ({} when there is none). Raises
    `auth.SecretsUnreadable` when it exists and cannot be read: starting on an empty store would
    mint a new token and drop the provider keys (batch 13 review). A link is not followed."""
    return _secret_store.read(CONFIG_DIR)


def save_secrets(values: dict[str, Any]) -> None:
    """Merge `values` into the secrets store (`secret_store.update`: atomic, 0600, under
    `auth.secrets_lock` with a bounded wait; a store that cannot be read is never overwritten).

    Never raises: a failure to persist must not take the application down, but it is logged
    (the path and the reason, never a value) so a read-only config directory is visible instead
    of silently rotating the token on every start."""
    try:
        _secret_store.update(CONFIG_DIR, values)
    except _secret_store.StoreUnavailable as exc:
        _log.error("could not persist secrets (%s) - credentials will not survive a restart",
                   exc)


try:
    _secrets = _load_secrets()
except Exception as _exc:  # auth.SecretsUnreadable: refuse to start, like an unreadable settings file
    _log.error("Refusing to start: the secrets store cannot be read (%s). Fix or move it; "
               "ReTrace does not fall back to an older copy or start on an empty store.", _exc)
    raise SystemExit(f"ReTrace: the secrets store cannot be read ({_exc}). Fix or move it.")


# ---- the facade: every name below is assigned by `_export()` (or `_apply_secrets()`) -------
# Declared, not assigned, so `config.X` stays statically resolvable without a literal default
# anywhere in this file.
ANTHROPIC_API_KEY: str
OPENROUTER_API_KEY: str
OPENROUTER_KEY_IN_STORE: bool
LOCAL_API_KEY: str
NEO4J_PASSWORD: str
DEPLOYMENT_PROFILE: str
PROVIDER_SETTING: str
LLM_PROVIDER: str
ANTHROPIC_MODEL: str
DEFAULT_MODEL: str
LOCAL_BASE_URL: str
LOCAL_MODEL_HOSTS: list
LOCAL_MODEL: str
LOCAL_NUM_CTX: int
LOCAL_STREAM: bool
LOCAL_MAX_TOOLS: int
LOCAL_TEMPERATURE: float
LOCAL_KEEP_ALIVE: str
OPENROUTER_MODEL: str
OPENROUTER_DATA_POLICY: str
OPENROUTER_CONTEXT_TOKENS: int
PROMPT_PROFILE: str
TEAM_ROLE_MAX_STEPS: Any
MAX_RUN_MINUTES: int
MAX_TOKENS: int
MAX_AGENT_STEPS: int
REPEAT_CALL_LIMIT: int
LOOP_STALL_LIMIT: int
TOOL_RESULT_MAX_CHARS: int
CLOUD_CONTEXT_TOKENS: int
LLM_TIMEOUT_S: int
LLM_MAX_RETRIES: int
LOCAL_TIMEOUT_S: int
PRELOAD_QUERIES: list
COST_AWARE_TOOL_LOADING: bool
INTENT_TOOL_BUDGET: int
REPORT_USE_LLM_ENRICHMENT: bool
FINDING_AUTHORITY: str
ANALYST_NAME: str
AGENT_MODE: str
SAFETY_MODE: str
REQUIRE_APPROVAL: bool
UI_LANG: str
AUTH_REQUIRED: bool
AUTH_TRUST_LOCALHOST: bool
OPERATING_PROFILE: str
ROLE_MODELS: dict
ROLE_FALLBACKS: dict
PROJECT_BUDGET_USD: float
RETENTION_DAYS: int
BACKUP_RETENTION_COUNT: int
IDENTITY_PROVIDER: str
OIDC_ISSUER: str
OIDC_AUDIENCE: str
OIDC_JWKS_URL: str
OIDC_ROLES_CLAIM: str
OIDC_ROLE_MAP: dict
OIDC_DEFAULT_ROLE: str
OIDC_JWKS_TTL_S: int
CORS_ALLOW_ORIGINS: list
ALLOWED_HOSTS: list
RATE_LIMIT_PER_MINUTE: int
ALLOW_OUTSIDE_WORKSPACE: bool
EXTERNAL_ROOTS: list
WORKSPACE_DIR_SETTING: str
MAX_UPLOAD_BYTES: int
MAX_ARTIFACTS_PER_PROJECT: int
MAX_PROJECT_BYTES: int
MIN_FREE_DISK_BYTES: int
ALLOW_UNISOLATED_EXECUTION: bool
APPROVAL_TIMEOUT_MINUTES: int
UNMANIFESTED_RISK_FLOOR: str
TOOL_CALL_TIMEOUT: int
TOOL_OUTPUT_MAX_CHARS: int
TOOL_BREAKER_THRESHOLD: int
TOOL_BREAKER_COOLDOWN: int
LOG_FORMAT: str
VERBOSE: bool
API_DOCS: bool
LOG_LEVEL: str
NEO4J_ENABLED: bool
NEO4J_URI: str
NEO4J_USER: str
NEO4J_DATABASE: str
HOST: str
PORT: int
RELOAD: bool
KNOWLEDGE_DIR_SETTING: str
KNOWLEDGE_DIR: Path
WORKSPACE_DIR: Path


def _apply_secrets(stored: dict[str, Any]) -> None:
    """Publish the secrets in force (environment first, then the store) under their facade
    names. Re-run after every write of a provider key (`put_secret`, `delete_secret`)."""
    global _secrets, ANTHROPIC_API_KEY, OPENROUTER_API_KEY, OPENROUTER_KEY_IN_STORE
    global LOCAL_API_KEY, NEO4J_PASSWORD
    _secrets = dict(stored or {})
    ANTHROPIC_API_KEY = _secret_store.effective("anthropic_api_key", _secrets)
    OPENROUTER_API_KEY = _secret_store.effective("openrouter_api_key", _secrets)
    # Whether the key was given to ReTrace (the secrets store, through Settings). Only then does
    # `auto` pick OpenRouter: an OPENROUTER_API_KEY exported in the shell for another tool must
    # not route this install's requests to a third party. From the environment alone it is used
    # with llm_provider=openrouter set explicitly.
    OPENROUTER_KEY_IN_STORE = bool(_secrets.get("openrouter_api_key"))
    LOCAL_API_KEY = (_secret_store.effective("local_api_key", _secrets)
                     or _secret_store.LOCAL_KEY_PLACEHOLDER)
    NEO4J_PASSWORD = (_os.environ.get("REFORGE_NEO4J_PASSWORD") or _secrets.get("neo4j_password")
                      or "")


_apply_secrets(_secrets)

# ---------------------------------------------------------------- the typed settings object
SETTINGS, SETTINGS_NOTES, SETTINGS_DROPPED = _settings_mod.load_report(CONFIG_DIR)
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


def _facade(s) -> dict[str, Any]:
    """The UPPER_CASE names a settings object publishes. One place where the mapping lives, so
    the facade can never drift from the object it is a facade over, and so a candidate can be
    checked through the same names before it is put in force (`facade_view`)."""
    knowledge = Path(s.knowledge_dir)
    workspace = Path(s.workspace_dir)
    return dict(
        DEPLOYMENT_PROFILE=s.deployment_profile,
        PROVIDER_SETTING=s.llm_provider,
        LLM_PROVIDER=s.resolve_provider(bool(ANTHROPIC_API_KEY), _openrouter_for_auto()),
        ANTHROPIC_MODEL=s.anthropic_model,
        DEFAULT_MODEL=s.anthropic_model,          # back-compat alias used by the LLM layer
        LOCAL_BASE_URL=s.local_base_url,
        LOCAL_MODEL_HOSTS=list(s.local_model_hosts),
        LOCAL_MODEL=s.local_model,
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
        KNOWLEDGE_DIR=knowledge if knowledge.is_absolute() else (ROOT / s.knowledge_dir),
        WORKSPACE_DIR=workspace if workspace.is_absolute() else (STATE_ROOT / s.workspace_dir),
    )


def facade_view(s) -> SimpleNamespace:
    """A read-only stand-in for this module as it would read with `s` in force: the facade
    names, `SETTINGS`, and the secrets in force. What a candidate change is checked against
    (`role_models.validate`, the preview) without putting it in force, even for an instant."""
    return SimpleNamespace(**_facade(s), SETTINGS=s, ANTHROPIC_API_KEY=ANTHROPIC_API_KEY,
                           OPENROUTER_API_KEY=OPENROUTER_API_KEY, LOCAL_API_KEY=LOCAL_API_KEY,
                           OPENROUTER_KEY_IN_STORE=OPENROUTER_KEY_IN_STORE,
                           STATE_ROOT=STATE_ROOT, ROOT=ROOT)


def _export() -> None:
    """Publish the settings object under the historical UPPER_CASE module names. Re-run after
    every runtime change."""
    s = SETTINGS
    facade = _facade(s)
    globals().update(facade)
    # Created 0700; an existing folder (the operator may have chosen it) is left as it is.
    _state_perms.private_dir(facade["WORKSPACE_DIR"], tighten=False)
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


_export()
# The workspace is known only now: a config directory inside it is refused too.
_config_move.check_location(CONFIG_DIR, root=ROOT, source_checkout=_is_source_checkout(ROOT),
                            state_root=STATE_ROOT, state_env=_state_env, workspace=WORKSPACE_DIR)  # noqa: F821 - assigned by _export() above


def startup_provider_note() -> str:
    """What `auto` resolved to, said once at startup (and by `reforge doctor`-style callers)."""
    if SETTINGS.llm_provider != "auto":
        return f"llm_provider={SETTINGS.llm_provider}"
    note = f"llm_provider=auto resolved to {LLM_PROVIDER}"  # noqa: F821 - a facade global (_export)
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
if SETTINGS.auth_required and not AUTH_TOKEN:
    import secrets as _pysecrets
    AUTH_TOKEN = _pysecrets.token_urlsafe(24)
    save_secrets({"auth_token": AUTH_TOKEN})


def auth_token_location() -> str:
    """Where the access token in force can be read, for the startup log. Never the value."""
    if _os.environ.get("REFORGE_TOKEN"):
        return "the REFORGE_TOKEN environment variable"
    return f"{SECRETS_FILE} (key 'auth_token')"


# ---------------------------------------------------------------- provider keys (batch 27)
def secrets_status() -> dict[str, dict[str, Any]]:
    """`GET /api/secrets`: `{name: {set, source}}` for the closed list of provider keys."""
    return _secret_store.status(_secrets)


def _reload_secrets() -> None:
    """Re-read the store and put the keys in force: the facade names, `auto`'s resolution and
    the LLM clients built with the old key (`llm.reset`)."""
    try:
        stored = _load_secrets()
    except Exception as exc:  # noqa: BLE001 - auth.SecretsUnreadable: keep what is in force
        _log.error("the secrets store could not be read back (%s); the keys in force are kept",
                   exc)
        return
    _apply_secrets(stored)
    _export()
    try:
        from . import llm
        llm.reset()
    except Exception as exc:  # noqa: BLE001 - never fail a key write on a client cache
        _log.warning("LLM clients could not be reset after a key change: %s", type(exc).__name__)


#: Provider keys this process replaced or deleted through the API: no longer in force, but text
#: written before the change can still carry one, so redaction keeps masking them for the rest
#: of the process (`redact._known_secrets`, like `auth.REPLACED_TOKENS`).
REPLACED_SECRETS: set[str] = set()


def _retire(name: str, keep: str = "") -> None:
    old = _secrets.get(name)
    if isinstance(old, str) and old and old != keep and old != _secret_store.LOCAL_KEY_PLACEHOLDER:
        REPLACED_SECRETS.add(old)


def put_secret(name: str, value: str) -> None:
    """Store one provider key in the config directory's secrets store and put it in force.
    `secret_store.SecretRefused` for a name outside the closed list or a value of the wrong
    shape, `secret_store.StoreUnavailable` when the store cannot be written. Never logs the
    value. The key it replaces stays known to redaction (`REPLACED_SECRETS`)."""
    _secret_store.put(CONFIG_DIR, name, value)
    _retire(name, keep=value)
    _reload_secrets()


def delete_secret(name: str) -> bool:
    """Remove one provider key from the store; returns whether it held one. A key that comes
    from the environment stays in force (the environment wins). The removed key stays known to
    redaction (`REPLACED_SECRETS`)."""
    held = _secret_store.delete(CONFIG_DIR, name)
    _retire(name)
    _reload_secrets()
    return held


# ---------------------------------------------------------------- runtime changes
#: Names `change_settings` and `persist_settings` accept that are not field names.
_ALIASES = {"provider": "llm_provider"}


class RoleBindingRejected(ValueError):
    """A model binding refused: the messages, one per problem (`POST /api/settings` answers
    422 `{"detail": messages}`)."""

    def __init__(self, messages: list[str]):
        self.messages = [str(m) for m in messages if str(m)] or ["the model binding is invalid"]
        super().__init__("; ".join(self.messages))


#: The settings a model binding's classes depend on: a change of any of them re-checks the
#: install's binding (`plan_runtime`).
_BINDING_INPUTS = frozenset({"role_models", "role_fallbacks", "llm_provider", "anthropic_model",
                             "local_model", "openrouter_model", "local_base_url",
                             "local_model_hosts", "deployment_profile"})


def runtime_update(values: dict[str, Any], *, none_clears: bool = False) -> dict[str, Any]:
    """A change as field names: aliases mapped (`provider`), the older clients'
    `team_role_max_steps=-1` read as "unset", and the legacy `require_approval` toggle, which can
    only tighten (turning the gate off needs `safety_mode="autonomous"` by name, so a stale
    `require_approval: false` from an old client cannot quietly disable it).

    None: "not changed" for the internal callers (`persist_settings`); with `none_clears` (the settings API, where an absent key is
    the "not changed" and null is sent on purpose) it clears the field, which `Settings` refuses
    for a field that cannot be empty."""
    update: dict[str, Any] = {}
    require_approval = None
    for key, value in values.items():
        if value is None and (not none_clears or key == "require_approval"):
            continue
        if key == "require_approval":
            require_approval = value
            continue
        update[_ALIASES.get(key, key)] = value
    if update.get("team_role_max_steps") == -1:
        update["team_role_max_steps"] = None      # back to each role's own limit
    if require_approval is not None:
        if require_approval:
            if update.get("safety_mode", SETTINGS.safety_mode) == "autonomous":
                update["safety_mode"] = "assisted"
        else:
            _log.warning("require_approval=False ignored: set safety_mode='autonomous' explicitly "
                         "to run with no approval gate.")
    return update


def plan_runtime(update: dict[str, Any], *, refuse_unusable_endpoint: bool = False):
    """The settings object `update` (field names, `runtime_update`) would put in force,
    validated and checked, without putting it in force. Raises pydantic's ValidationError,
    ValueError (an unusable endpoint, a broad network) or RoleBindingRejected.

    `refuse_unusable_endpoint`: refuse a change that leaves a local model endpoint the
    `local_only` profile would refuse at every call.

    `role_models` / `role_fallbacks` (ADR 0009): refused when the binding is out of shape or does
    not hold under the install's operating profile (`role_models.validate`: D1 mixing, D4
    fallback family, cloud under local_only). The same check runs when the provider, a model,
    `local_base_url`, `local_model_hosts` or the deployment profile changes under a binding. The
    check reads the candidate through `facade_view`, so nothing is ever in force unchecked."""
    unknown = sorted(k for k in update if k not in _settings_mod.Settings.model_fields)
    if unknown:
        raise ValueError(f"unknown settings: {', '.join(unknown)}")
    for name in ("role_models", "role_fallbacks"):
        if name in update:
            shape = _settings_mod.binding_problems(update[name], name)
            if shape:
                raise RoleBindingRejected(shape)
    # model_copy() skips validation, so the candidate is built and validated whole. Validating
    # in place would leave a rejected value applied when the constructor raised, which is
    # exactly how a bad settings change becomes a silent relaxation.
    candidate = _settings_mod.Settings(**{**SETTINGS.model_dump(), **update})
    if refuse_unusable_endpoint and candidate.operating_profile == "local_only":
        problem = candidate.local_endpoint_problem()
        if problem:
            raise ValueError(problem)
    if "local_model_hosts" in update and candidate.deployment_profile != "workstation":
        from .settings import broad_model_hosts, normalise_model_hosts
        broad = broad_model_hosts(normalise_model_hosts(update["local_model_hosts"])[0])
        if broad:
            raise ValueError(
                f"local_model_hosts: {', '.join(broad)} is a broad or public network, refused "
                f"on a {candidate.deployment_profile} install. Declare the lab machines "
                "themselves, or a private range of /16 (IPv6 /48) or narrower.")
    if _BINDING_INPUTS & set(update) and (candidate.role_models or candidate.role_fallbacks):
        errors = candidate.role_binding_problems(cfg=facade_view(candidate))
        if errors:
            raise RoleBindingRejected(errors)
    return candidate


def change_settings(values: dict[str, Any], *, none_clears: bool = False,
                    commit: bool = True) -> tuple[dict[str, Any], Any]:
    """THE way to change settings at run time, for the server and every other caller: `values`
    by field name (or the historical `provider`) are mapped (`runtime_update`), checked and
    validated whole (`plan_runtime`), and, with `commit`, put in force (the facade re-exported).
    Returns (update as field names, the settings object). Without `commit` nothing changes: what
    the preview and the relaxation check read. A change of `local_base_url` or
    `local_model_hosts` that leaves an endpoint `local_only` would refuse at every call is
    refused. Provider keys are not settings (ValueError): `put_secret`.

    None: "not changed", unless `none_clears` (the settings API, where an absent key is "not
    changed" and null is sent on purpose to clear)."""
    global SETTINGS
    _refuse_keys(values)
    update = runtime_update(values, none_clears=none_clears)
    candidate = (plan_runtime(update, refuse_unusable_endpoint=bool(
        {"local_base_url", "local_model_hosts"} & set(update))) if update else SETTINGS)
    if commit:
        SETTINGS = candidate
        _export()
    return update, candidate


def _refuse_keys(values: dict[str, Any]) -> None:
    secret = sorted(k for k in values if k in _secret_store.NAMES and values[k] is not None)
    if secret:
        raise ValueError(f"{', '.join(secret)}: a provider key is not a setting; it is set "
                         "through the secrets store (PUT /api/secrets/{name}), never in "
                         "settings.json")


def persist_settings(values: dict[str, Any]) -> Path:
    """Apply `values` (field names, or the historical `provider`; `change_settings`) and save the
    settings file in the config directory. Never writes the source tree, and never a secret: a
    provider key is refused (ValueError) and so is any value that looks like one
    (`Settings.save`)."""
    change_settings(values)
    return SETTINGS.save(CONFIG_DIR)


def current_settings() -> dict[str, Any]:
    """What the UI and /api/settings report. Read from the validated object, not the mirrored
    globals, so the reported posture can never drift from the one actually in force. Provider
    keys appear as booleans only: no fragment of a key, ever."""
    from .model_gateway import display_url

    s = SETTINGS
    return {
        "deployment_profile": s.deployment_profile,
        "provider_setting": s.llm_provider,
        "provider_resolved": s.resolve_provider(bool(ANTHROPIC_API_KEY), _openrouter_for_auto()),
        "anthropic_model": s.anthropic_model,
        "has_anthropic_key": bool(ANTHROPIC_API_KEY),
        "openrouter_model": s.openrouter_model,
        "has_openrouter_key": bool(OPENROUTER_API_KEY),
        # False for a key from the environment only: `auto` does not pick OpenRouter for it.
        "openrouter_key_in_store": bool(OPENROUTER_API_KEY) and OPENROUTER_KEY_IN_STORE,
        "openrouter_data_policy": s.openrouter_data_policy,
        "prompt_profile": s.prompt_profile,
        # 0 = no limit (`settings.max_agent_steps`).
        "max_agent_steps": s.max_agent_steps,
        "team_role_max_steps": s.team_role_max_steps,
        "max_run_minutes": s.max_run_minutes,
        "local_model": s.local_model,
        # Without a user:password@ part (security S2, `model_gateway.display_url`). The schema
        # withholds any other credential-shaped value (`settings.schema`).
        "local_base_url": display_url(s.local_base_url),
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
    # The facade globals below are assigned by `_export()` (declared, not bound, at the top).
    provider = provider or LLM_PROVIDER  # noqa: F821 - a facade global (_export)
    if provider == "none":
        return ""
    if provider == "local":
        return LOCAL_MODEL  # noqa: F821 - a facade global (_export)
    if provider == "openrouter":
        return OPENROUTER_MODEL  # noqa: F821 - a facade global (_export)
    return ANTHROPIC_MODEL  # noqa: F821 - a facade global (_export)


def active_model() -> str:
    return model_for(LLM_PROVIDER)  # noqa: F821 - a facade global (_export)


def prompt_compact(provider: str | None = None) -> bool:
    """Whether `provider`'s model gets the compact prompt and tool menu (`prompt_profile`)."""
    return SETTINGS.prompt_profile_for(provider or LLM_PROVIDER) == "compact"  # noqa: F821 - a facade global (_export)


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
