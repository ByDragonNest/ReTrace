"""Typed, layered, validated configuration (slice P0-S2, ADR 0001).

Precedence, lowest to highest:

    1. defaults               - the field defaults in `Settings` below: the ONLY place a default
                                value is written (batch 27: `config.py` holds none)
    2. settings file          - CONFIG_DIR/settings.json, written by `Settings.save()`
    3. environment            - REFORGE_<FIELD>, plus the historical aliases
    4. deployment profile     - a hardening pass that can only tighten, never relax

Secrets are deliberately NOT part of this model. Provider keys and the access token live in the
secrets store in the config directory (`secret_store`) and must never be written into a settings
file that an operator might copy, diff or attach to a support bundle: `Settings.save` refuses a
value that looks like a credential (`secret_store.looks_like_a_secret`).

Why this module exists: configuration used to be the source file `reforge/config.py`, rewritten
in place by `persist_to_file()` at runtime, then a "legacy block" in that tracked file that was
the live configuration of any install without a settings file. That made every install a
divergent fork, and let a key typed into a tracked file be committed.

Every field also carries what the Settings view shows (`FIELD_META`: group, label, one help
line, whether a restart is needed, whether it is advanced) and the API's view of it
(`API_READ_ONLY`, `schema`).
"""
from __future__ import annotations

import contextvars
import copy
import json
import logging
import math
import os
import re
import stat
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator, model_validator

from . import role_models as _rm

log = logging.getLogger("reforge.settings")

SETTINGS_FILENAME = "settings.json"

Provider = Literal["auto", "anthropic", "openrouter", "local", "none"]
SafetyMode = Literal["safe", "assisted", "autonomous"]
Profile = Literal["workstation", "team"]

# The safety settings: a configuration that cannot be read in full never applies one of them in
# the direction that relaxes the shipped posture (`validate_per_field`, `_relaxes`). (They were
# also the settings the retired legacy-block migration never carried forward.)
SAFETY_SETTINGS = frozenset({
    "safety_mode", "allow_outside_workspace", "auth_required", "auth_trust_localhost",
    "operating_profile", "unmanifested_risk_floor", "cors_allow_origins", "external_roots",
    "approval_timeout_minutes", "allowed_hosts", "openrouter_data_policy", "allow_unbounded_runs",
    # A model per role (ADR 0009): a binding can send a role's work to a cloud provider, so a
    # configuration that is partly unreadable does not get to apply one (`_relaxes`).
    "role_models", "role_fallbacks",
})

# The value a SECURITY setting takes when its configured value cannot be read (W25-3, R2-18). The
# shipped default is the right answer for a setting nobody configured. It is the wrong answer for
# one somebody configured and ReTrace could not read, because the shipped defaults are the
# workstation's (`workstation`, `frontier`): a shared install whose `deployment_profile` or
# `operating_profile` was mistyped would come up as one analyst's laptop, free to send decompiled
# code to a cloud provider. So an unreadable security setting falls back to its most restrictive
# value, after the lower configuration layer has been tried (`validate_per_field`). Every other
# setting keeps the per-field fallback to its default.
FAIL_CLOSED_VALUES: dict[str, Any] = {
    "deployment_profile": "team",
    "operating_profile": "local_only",
    "safety_mode": "safe",
    "unmanifested_risk_floor": "write_or_patch",
    "auth_required": True,
    "auth_trust_localhost": False,
    "allow_outside_workspace": False,
    "allow_unisolated_execution": False,
    # An approval card nobody answers expires and its call is NOT run (W25-4). An unreadable
    # timeout takes the shortest window an operator at the desk can still answer in: a card left
    # open for hours can be approved long after anyone remembers why the model asked.
    "approval_timeout_minutes": 5,
    "cors_allow_origins": [],
    "allowed_hosts": [],
    "external_roots": [],
    # A mistyped provider must not become `auto`, which picks the cloud provider when a key is
    # set: no model at all until it is corrected (deterministic analysis still runs).
    "llm_provider": "none",
    # An unreadable OpenRouter data policy is the strictest one: zero-data-retention endpoints of
    # providers that do not collect data.
    "openrouter_data_policy": "zdr",
    # Identity: an unreadable audience is empty, and an empty audience refuses every bearer token
    # outside the workstation profile (`identity_providers.validate_bearer`); an unreadable roles
    # claim reads no roles rather than the conventional `roles` claim nobody configured.
    "oidc_audience": "",
    "oidc_roles_claim": "",
    "oidc_role_map": {},
    "oidc_default_role": "",
    # An unreadable key-cache lifetime takes the shortest one: a key the provider withdraws is
    # then trusted for the least time (`oidc_jwks_ttl_s`).
    "oidc_jwks_ttl_s": 30,
    # An unreadable model binding binds nothing: every role inherits the install's one model,
    # which the operator chose and the operating profile already governs (ADR 0009).
    "role_models": {},
    "role_fallbacks": {},
}


class SettingsFileUnreadable(SystemExit):
    """`settings.json` exists and cannot be read as a JSON object: ReTrace refuses to start.

    Owner decision Q4 (2026-12-02). Starting anyway, on the defaults or on the most restrictive
    values, would run the install on a configuration nobody chose; the file is the operator's own,
    and they can correct it in a minute once told where the error is.

    A `SystemExit`, so an entry point that does not catch it ends with the message on stderr and
    exit status 1, and no traceback. Nothing that catches `Exception` swallows it. The message
    names the file and the parser's position and reason, never the file's content (it may hold a
    URL with credentials in it).
    """

    def __init__(self, path: Path, reason: str):
        self.path = Path(path)
        self.reason = reason
        super().__init__(
            f"ReTrace refuses to start: the settings file {self.path} cannot be parsed "
            f"({reason}). Correct the file, or move it aside to start from the shipped "
            "defaults, then start ReTrace again.")


class Settings(BaseModel):
    """Every non-secret setting, validated. Defaults are the shipped, fail-closed posture."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    # ---- deployment ------------------------------------------------------------------------
    deployment_profile: Profile = Field(
        "workstation",
        description="`workstation` is one analyst on one machine. `team` is a shared install, and "
                    "forces the hardened posture regardless of the other values (see "
                    "_harden_for_profile).\n\n"
                    "There used to be an `enterprise` value as well. It behaved identically to "
                    "`team` - the hardening branch only ever asked 'is this workstation?' - so it "
                    "was a label that implied a distinction the code did not make. ReTrace targets "
                    "a single analyst and small teams; two profiles is the whole range. A "
                    "configuration that still says `enterprise` is read as `team`.")

    # ---- LLM provider ----------------------------------------------------------------------
    llm_provider: Provider = Field(
        "local",
        description="Which model provider ReTrace calls. `local`: the OpenAI-compatible server at "
                    "local_base_url (Ollama, LM Studio, llama.cpp). `anthropic`, `openrouter`: a "
                    "cloud API, with its key in the secrets store or the environment. `auto`: "
                    "Anthropic if its key is set, else OpenRouter if its key is in the secrets "
                    "store, else the local endpoint. `none`: no model (deterministic analysis "
                    "only). The default is `local`: what an install without a settings file has "
                    "always run on (it was the value of the retired config.py block).")
    anthropic_model: str = "claude-sonnet-4-5"
    local_base_url: str = "http://127.0.0.1:11434/v1"
    local_model_hosts: list[str] = Field(
        default_factory=list,
        description="Hosts, besides loopback, that count as LOCAL for the local model provider: "
                    "host names or IP addresses matched literally (never resolved), or CIDR "
                    "networks such as 10.20.0.0/24.\n\n"
                    "Empty - the default - means loopback only (127.0.0.0/8, ::1, localhost). A "
                    "`local_base_url` pointing anywhere else is egress like a cloud provider: "
                    "classified, redacted, recorded in the ledger, and refused under "
                    "`local_only`. An RE-lab GPU box is a legitimate place to run the model, but "
                    "it has to be a declared one. A declared host is permitted under `local_only`, "
                    "`hybrid` and `frontier` (`offline_deterministic` calls no model at all) and "
                    "recorded as `declared_local`; requests to it are still redacted, because they "
                    "cross a network. Plain http:// is refused to any non-loopback host that is "
                    "not declared here; to a declared host it carries the payload in clear on the "
                    "LAN, which is the operator's accepted risk.\n\n"
                    "A URL, `host:port` or `[v6]:port` entry is reduced to its host; an entry that "
                    "is still not a host, an address or a network is dropped with a note, never "
                    "an error (an error would reset the whole configuration to its defaults).")
    # Sized for a 16 GB Apple-silicon laptop: an 8B Q4 model plus a 16k-token KV cache stays
    # around 7-8 GB. A 14B model at 16k context needs about 12 GB. Re-decide on eval numbers.
    local_model: str = "qwen3:8b"
    local_num_ctx: int = Field(16384, ge=512)
    local_stream: bool = False
    local_max_tools: int = Field(6, ge=1)
    local_temperature: float = Field(0.2, ge=0.0, le=2.0)
    local_keep_alive: str = "30m"
    openrouter_model: str = Field(
        "anthropic/claude-sonnet-4.5", min_length=1, max_length=200,
        description="The model OpenRouter is asked for, as OpenRouter names it (`author/slug`, "
                    "e.g. `anthropic/claude-sonnet-4.5`, `qwen/qwen3-30b-a3b`). Used when "
                    "llm_provider is `openrouter`. The API key is a secret: it lives in the "
                    "secrets store or OPENROUTER_API_KEY, never in a settings file.")
    openrouter_data_policy: Literal["zdr", "deny_data_collection", "account_default"] = Field(
        "zdr",
        description="Which OpenRouter providers may serve a request. `zdr` (default, the "
                    "strictest documented option): only Zero Data Retention endpoints of "
                    "providers that do not collect user data (`provider.zdr: true`, "
                    "`provider.data_collection: \"deny\"`). `deny_data_collection`: providers "
                    "that do not collect data. `account_default`: nothing is sent and the "
                    "OpenRouter account's privacy settings decide. Fewer models are available "
                    "under `zdr`; relax it only for models no ZDR endpoint serves. A safety "
                    "setting: never migrated, and a partly unreadable configuration cannot relax "
                    "it.")
    openrouter_context_tokens: int = Field(
        32_000, ge=4096,
        description="Context window assumed for the OpenRouter model, in tokens, until "
                    "OpenRouter's own endpoint list for the model has been read (it is read with "
                    "the price, when a spend ceiling is set, and then its smallest "
                    "context_length is used). Conservative by default: an OpenRouter id can name "
                    "a model that serves far less than a frontier model's 200k, and a request "
                    "past the window fails.")
    prompt_profile: Literal["auto", "full", "compact"] = Field(
        "auto",
        description="Which prompt and tool menu the model gets. `full`: the complete system "
                    "prompt and every loaded tool, for frontier models. `compact`: the short "
                    "prompt, the capped tool menu (local_max_tools) and the small-model loop "
                    "guards, for 20-30B models. `auto`: compact for the `local` provider, full for "
                    "`anthropic` and `openrouter`. A small model reached through OpenRouter "
                    "wants `compact`; a large model on a lab GPU box wants `full`. Egress and "
                    "the Ollama-specific behaviour follow the provider and its endpoint, never "
                    "this setting.")

    # ---- generation ------------------------------------------------------------------------
    max_tokens: int = Field(4096, ge=256)
    llm_timeout_s: int = Field(
        120, ge=5, le=3600,
        description="Wall-clock ceiling for one provider request. The SDK defaults (10 minutes "
                    "for Anthropic) are sized for batch jobs; a turn that hangs that long on a "
                    "stalled provider is indistinguishable from a hung product (prompt §9.2).")
    llm_max_retries: int = Field(2, ge=0, le=10,
                                 description="Retries the SDK may make on transport errors and 429/5xx.")
    local_timeout_s: int = Field(
        600, ge=5, le=7200,
        description="Ceiling for one request to the LOCAL provider. Separate from llm_timeout_s "
                    "because a local model is slow in ways a cloud one is not: the first call "
                    "loads weights from disk, and replies are not streamed, so a 2,000-token answer "
                    "at 20 tok/s is 100 s of wall clock before anything comes back.")
    max_agent_steps: int = Field(
        40, ge=0,
        description="Model steps one agent turn may take (single mode, and the team lead). 0 means "
                    "no limit: the run continues until the model stops, the analyst stops it, "
                    "or another guard ends it: max_run_minutes, the spend ceiling "
                    "project_budget_usd, repeat_call_limit, and loop_stall_limit (which, without "
                    "a step limit, counts only steps that add evidence or a finding as progress). "
                    "The context window does not end a run: older results are shortened instead. "
                    "0 rather than null so the value stays an integer in the settings file, the "
                    "environment (REFORGE_MAX_AGENT_STEPS=0) and the API.")
    max_run_minutes: int = Field(
        240, ge=0,
        description="Wall-clock minutes one analysis turn may run, team roles included, whatever "
                    "the step limits: the backstop that ends a run nothing else ends. 0 means no "
                    "time limit, and is kept only with a spend ceiling (project_budget_usd) or "
                    "allow_unbounded_runs; otherwise the default applies, with a warning. On a "
                    "`team` install a run without a step limit keeps a time limit unless a "
                    "spend ceiling is set.")
    allow_unbounded_runs: bool = Field(
        False,
        description="Lets max_run_minutes=0 stand without a spend ceiling, on a workstation: an "
                    "analyst who watches the run and pays for it. Ignored on `team`. A safety "
                    "setting: never migrated.")
    team_role_max_steps: int | None = Field(
        None, ge=0,
        description="Model steps EVERY team role may take for one delegated task, when set. "
                    "Unset (null, the default): each role keeps its own limit, the max_steps in "
                    "its roles/*.md front matter (25 when it has none), capped by "
                    "max_agent_steps as before. Set, it overrides the front matter: every "
                    "shipped role declares max_steps, so a setting the front matter could "
                    "override would change nothing. 0 means no limit, with the same guards as "
                    "max_agent_steps. Through the API, -1 puts it back to unset.")
    repeat_call_limit: int = Field(3, ge=1)
    loop_stall_limit: int = Field(3, ge=1)
    tool_result_max_chars: int = Field(
        6000, ge=256,
        description="Ceiling on one tool result shown to the model. Below it, the cap is a share "
                    "of the model's context (agent context shaping, W2-8); the full output is "
                    "stored as evidence and read_evidence reads the rest.")
    cloud_context_tokens: int = Field(
        200_000, ge=8192,
        description="Context window of the cloud model, in tokens. The agent fits what it sends "
                    "to it: once a long investigation passes half of it, older tool results are "
                    "shortened to stubs that keep their evidence ids. A local model's figure is "
                    "local_num_ctx, or what the server reports it serves.")
    preload_queries: list[str] = Field(default_factory=lambda: [
        "decompile function", "list functions", "cross references xref",
        "list imports", "strings"])
    cost_aware_tool_loading: bool = True
    intent_tool_budget: int = Field(2, ge=1)

    # ---- agentic behaviour -----------------------------------------------------------------
    finding_authority: Literal["llm", "deterministic"] = Field(
        "llm",
        description="Who decides a finding's status, severity and CVSS. `llm` (default): the model "
                    "investigates and creates the findings; the deterministic engine reviews each "
                    "one and attaches its verdict as advice (`deterministic_review`) without "
                    "overriding it, and deterministic analyzers produce leads for the model. "
                    "`deterministic`: the evidence gate caps every model-proposed finding and "
                    "analyzers write findings directly. The deterministic path is also the "
                    "automatic fallback when no model is available.")
    agent_mode: Literal["single", "team"] = Field(
        "single",
        description="Default way a turn is run. `single`: one agent with every tool. `team`: a lead "
                    "agent plans and delegates to role agents (recon, static, dynamic, ...) that "
                    "each start with a fresh context and only their own servers' tools - which is "
                    "what keeps a small local model inside its context window. Overridable per "
                    "message.")

    # ---- reporting -------------------------------------------------------------------------
    report_use_llm_enrichment: bool = False
    analyst_name: str = Field(
        "", max_length=120,
        description="The analyst's name on the workstation profile, printed in the report next "
                    "to each decision on a finding (\"Reviewed by <name> (`local-operator`)\"). "
                    "The local operator has no name of its own; an identity provider's user is "
                    "named by the provider. One line; empty until set.")

    # ---- safety ----------------------------------------------------------------------------
    safety_mode: SafetyMode = Field(
        "assisted",
        description="FAIL-CLOSED DEFAULT. Was shipped as 'autonomous', which disabled the "
                    "approval gate entirely while the README promised it was on.")

    approval_timeout_minutes: int = Field(
        30, ge=1, le=1440,
        description="Minutes an approval request waits for the operator. When nobody answers in "
                    "time the card expires, the call is NOT run, and the model is told to record "
                    "the hypothesis with the runtime check that would confirm it; no further "
                    "approval is asked in that turn. Bounds an unattended run, which used to wait "
                    "forever, and a card approved long after anyone remembers why the model asked. "
                    "1 to 1440. An unreadable value falls back to 5 minutes, the safe side.")

    # ---- language --------------------------------------------------------------------------
    #: English only, by design. It is a field rather than a constant so the value is reported in
    #: the settings payload like everything else, and so a second language - if one were ever
    #: wanted - has somewhere to go. It is not a switch today.
    ui_lang: Literal["en"] = "en"

    # ---- API access control ----------------------------------------------------------------
    auth_required: bool = True
    auth_trust_localhost: bool = Field(
        True,
        description="Profile-dependent. On `workstation` this is True: the analyst's own browser "
                    "reaches the API with no friction, which is the whole point of that profile. "
                    "`team` forces it False and it cannot be relaxed there, because "
                    "the loopback interface is shared with other processes and other people.\n\n"
                    "It was briefly shipped False for every profile. That broke the bundled SPA, "
                    "which carries no token, and the resulting 401s were invisible to the user: "
                    "every API call failed and the UI looped on an undefined project. The real "
                    "lesson was not the default but the missing handling - see the bootstrap "
                    "cookie set by `GET /` and the 401 banner in the SPA.")

    # ---- model egress --------------------------------------------------------------------------
    operating_profile: Literal[
        "offline_deterministic", "local_only", "hybrid", "frontier"] = Field(
        "frontier",
        description="What may leave this machine when a model is called.\n\n"
                    "`offline_deterministic` calls no model at all; `local_only` calls one running "
                    "here; `hybrid` lets minimized, redacted context reach a frontier provider but "
                    "keeps raw bytes and decompiled code local; `frontier` permits cloud use, "
                    "still classified, redacted and recorded.\n\n"
                    "The default is `frontier` on a workstation - the analyst's own machine, their "
                    "own call, with every request in the ledger - and forced to `hybrid` on `team` "
                    "on a shared install, because a shared default must not let a customer's "
                    "decompiled code reach an external provider (prompt §9.1).")

    project_budget_usd: float = Field(
        0.0, ge=0.0,
        description="Estimated model spend a single project may reach before further requests are "
                    "refused. 0 means unlimited, which is the workstation default - an analyst "
                    "paying for their own key does not need the tool second-guessing them.\n\n"
                    "Checked BEFORE a request goes out. A budget only checked afterwards is an "
                    "invoice, not a limit. The figure is estimated locally from the model's price "
                    "list, because the provider's actual number arrives too late to enforce.")

    # ---- model per role (ADR 0009, owner decisions D1-D4) ---------------------------------------
    role_models: dict[str, str] = Field(
        default_factory=dict,
        description="The model each team role runs on, as {key: reference}. Keys: `lead`, `*` "
                    "(every role not named) or a role name. A reference is `inherit` (the `*` "
                    "binding, else the install's one model), `local:<model>`, "
                    "`anthropic:<model>` or `openrouter:<model>`. Empty, the default, means "
                    "every role inherits.\n\n"
                    "Only this setting (and a project's override of it) binds a role to a "
                    "model: a role file cannot, and the lead cannot choose. It never widens "
                    "egress: under `local_only` and `offline_deterministic` a cloud reference "
                    "is refused; outside `hybrid` one binding is all local (or lab) or all "
                    "cloud (D1); under `hybrid` a cloud model on a code-reading role is allowed "
                    "with a warning, and that role does not see decompiler or disassembly "
                    "output (D2). The model gateway still decides every request. At most "
                    "32 keys. A safety setting: never migrated, and a partly unreadable "
                    "configuration does not apply one that adds a cloud reference.")
    role_fallbacks: dict[str, str] = Field(
        default_factory=dict,
        description="The model a role retries on once when its own fails before answering "
                    "(connection error, timeout, 429, 5xx), as {key: reference}, keys and "
                    "references as in `role_models`. Only within the same class family as the "
                    "primary (local or lab to local or lab, cloud to cloud: D4); the report "
                    "names the model that answered. Empty, the default: no fallback.")

    # ---- retention -----------------------------------------------------------------------------
    retention_days: int = Field(
        0, ge=0,
        description="Days after a project's last update before it is marked for deletion. "
                    "0 - the default - keeps everything forever.\n\n"
                    "Expiry **soft-deletes**: the project is hidden and recoverable, not erased. "
                    "Automatically destroying an engagement's findings is not something a tool "
                    "should do on a timer; `purge_expired()` is the separate, deliberate step "
                    "that actually removes them.")
    backup_retention_count: int = Field(
        10, ge=1,
        description="Pre-migration backups kept. They accumulate beside the database, each a full "
                    "copy, and an unbounded series of them eventually fills the disk the product "
                    "is trying to protect. The backup just taken is never pruned.")

    # ---- identity ----------------------------------------------------------------------------
    identity_provider: Literal["local", "oidc_bearer"] = Field(
        "local",
        description="`local` is the workstation profile's single implicit operator. Any other "
                    "profile must use `oidc_bearer`; `identity_providers.resolve()` refuses to "
                    "mint a local operator outside `workstation`, so a misconfigured deployment "
                    "answers 401 rather than handing every caller administrator.")
    oidc_issuer: str = ""
    oidc_audience: str = ""
    oidc_jwks_url: str = Field("", description="Leave empty to discover it from the issuer.")
    oidc_roles_claim: str = Field(
        "roles", description="Claim holding the caller's groups; dotted for nested, e.g. "
                             "`realm_access.roles` on Keycloak.")
    oidc_role_map: dict[str, str] = Field(
        default_factory=dict,
        description="Maps provider group names onto ReTrace roles, e.g. "
                    "{\"sec-team\": \"security_manager\"}. An unmapped group grants nothing: "
                    "inferring a role from a group name is how someone ends up with permissions "
                    "nobody granted.")
    oidc_default_role: str = Field(
        "", description="Role for an authenticated caller whose groups map to nothing. Empty "
                        "means no permissions, which is the fail-closed choice.")
    oidc_jwks_ttl_s: int = Field(
        300, ge=30, le=3600,
        description="Seconds a fetched JWK set (the identity provider's signing keys) is trusted "
                    "before it is fetched again. A key the provider withdraws is still accepted "
                    "for up to this long after the last fetch that saw it: revoking an already "
                    "cached key needs a refetch, and this is how soon one happens. 30 to 3600; "
                    "the default 300 (5 minutes). Lower it when a withdrawn key must stop "
                    "working sooner; each issuer's set is then fetched once per this interval, "
                    "and bearer authentication survives an identity-provider outage only as "
                    "long as the cached set (503 after it expires). "
                    "An unreadable value falls back to 30, the shortest window.")

    # ---- browser-facing request policy -----------------------------------------------------
    cors_allow_origins: list[str] = Field(
        default_factory=list,
        description="Extra origins allowed to call the API from a browser. Empty - the default - "
                    "means same-origin only, which is what a bundled SPA needs. Only set this when "
                    "the UI is genuinely served from another origin.")
    allowed_hosts: list[str] = Field(
        default_factory=list,
        description="Extra names the browser may use to reach ReTrace (the HTTP Host header), "
                    "for a reverse proxy or a tunnel: `retrace.example.com`, or `name:port` to "
                    "allow one port only. Every other Host is refused (421), which is what stops "
                    "a DNS-rebinding page from reading the API through the browser. Always "
                    "allowed without listing them: 127.0.0.1, [::1] and localhost (with the "
                    "served port, or none), the configured `host` unless it is 0.0.0.0 or ::, "
                    "the address a connection was accepted on, and the hosts of "
                    "`cors_allow_origins`. List a loopback name on another port here too (an SSH "
                    "or Docker forward: `localhost:9000`). Loopback trust "
                    "(`auth_trust_localhost`) applies only to a loopback Host (127.0.0.1, [::1], "
                    "localhost), never to any other name listed here.")
    rate_limit_per_minute: int = Field(
        600, ge=0,
        description="Per-client API requests per minute; 0 disables it. The SPA is chatty (polling "
                    "plus SSE), so this is set to bound abuse rather than to shape traffic.")

    # ---- workspace -------------------------------------------------------------------------
    workspace_dir: str = "workspace"
    allow_outside_workspace: bool = Field(
        False,
        description="FAIL-CLOSED DEFAULT. When off, only the workspace and `external_roots` are "
                    "reachable. Turning it on falls back to a deny-list of sensitive locations, "
                    "which is structurally incomplete - prefer naming the roots you need.")
    external_roots: list[str] = Field(
        default_factory=list,
        description="Absolute directories, besides the workspace, whose files may be analyzed.\n\n"
                    "This is the allow-list that replaces the deny-list. A deny-list at a security "
                    "boundary can only enumerate what someone thought of: the shipped one covers "
                    "/etc, /root, /proc, /sys, /boot, /dev, the Windows system directories and "
                    "~/.ssh, and misses ~/.aws, ~/.config, ~/Library/Keychains, ~/.docker and /var. "
                    "Naming the two or three directories where samples actually live is both "
                    "safer and less work than enumerating everywhere they do not.")

    # ---- upload and storage limits ---------------------------------------------------------
    # Uploads used to stream to disk with no bound of any kind: no size cap, no file count, no
    # per-project quota, no free-space check. A single request could fill the analyst's disk.
    max_upload_bytes: int = Field(
        1 << 30, ge=1024,
        description="Largest single upload. 1 GiB covers a big Procmon export; raise it "
                    "deliberately for firmware dumps rather than leaving it unbounded.")
    max_artifacts_per_project: int = Field(500, ge=1)
    max_project_bytes: int = Field(
        20 * (1 << 30), ge=1 << 20,
        description="Total bytes an single project may hold on disk.")
    min_free_disk_bytes: int = Field(
        1 << 30, ge=0,
        description="Headroom kept free. An upload that would eat into it is refused before the "
                    "first byte is written, so filling the disk cannot take the host down with it.")

    # ---- the offline static pass (threat-model T-2) ----------------------------------------
    # It reads every target, hostile or not, before any model or analyst looks at it, so it
    # runs in a child process that is killed at its deadline (`static_analysis.analyze_bounded`).
    static_analysis_timeout_s: int = Field(
        600, ge=10, le=7200,
        description="Wall-clock deadline of the offline static pass over one target, in seconds. "
                    "The pass runs in a child process killed at the deadline; the result then "
                    "carries a coverage gap instead of findings. About 40 s per 100 MB on an M4 "
                    "laptop, so 600 covers an ordinary image up to the 1 GiB upload limit.")
    static_analysis_max_memory_mb: int = Field(
        4096, ge=0,
        description="Memory cap of the offline static pass's child process, in MB (0: none). "
                    "The pass peaks at about four times the file size. Enforced on Linux "
                    "(address space and resident size) and macOS (peak resident size, checked "
                    "while it runs); "
                    "Windows has the deadline only.")
    static_analysis_max_parallel: int = Field(
        1, ge=1, le=8,
        description="How many offline static passes run at once, across every project. Each "
                    "can take up to its memory cap, so 1 suits a 16 GB laptop; a pass waits "
                    "for a slot before its deadline starts. A file already analysed and not "
                    "changed since is not analysed again.")

    # ---- where dangerous work may run ----------------------------------------------------------
    allow_unisolated_execution: bool = Field(
        True,
        description="Whether work that asks for isolation this deployment cannot provide may run "
                    "anyway, in the ReTrace process.\n\n"
                    "True on a workstation by default: one analyst, their own machine, their own "
                    "decision to debug a sample there - and refusing would just mean they do it "
                    "outside the tool with no record at all. Every such run is logged as a "
                    "warning. `team` forces this to False: running a client's binary in "
                    "the same process that serves everyone else is not a tradeoff, it is a "
                    "defect (threat T-3).")

    # ---- MCP tool risk -----------------------------------------------------------------------
    unmanifested_risk_floor: Literal[
        "safe_read", "sensitive_read", "network", "dynamic_execution", "write_or_patch"] = Field(
        "sensitive_read",
        description="Minimum risk class for a tool from a server that ships no manifest.\n\n"
                    "Both the tool name and the catalogue's own `risk_class` come from the server "
                    "itself, so neither can establish that a tool is safe. A floor is what makes "
                    "an unreviewed server surface as an approval instead of running silently - "
                    "threat T-4. Lowering this to `safe_read` restores the pre-P2-S3 behaviour and "
                    "the gap with it.")

    # ---- MCP tool execution limits ---------------------------------------------------------
    tool_call_timeout: int = Field(120, ge=1)
    tool_output_max_chars: int = Field(200_000, ge=1024)
    tool_breaker_threshold: int = Field(4, ge=1)
    tool_breaker_cooldown: int = Field(60, ge=1)

    # ---- logging ---------------------------------------------------------------------------
    log_format: Literal["text", "json"] = Field(
        "text",
        description="`json` emits one structured object per line with the correlation id, actor "
                    "and project - what a log collector needs. `text` stays readable in a "
                    "terminal, which is what a workstation needs.")
    verbose: bool = False
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # ---- developer switches ----------------------------------------------------------------
    api_docs: bool = Field(
        False,
        description="Serve FastAPI's interactive API pages (/docs, /redoc, /openapi.json). Off by "
                    "default: they are unauthenticated and /docs runs Swagger UI from a CDN in "
                    "ReTrace's origin. For development only; read at start.")

    # ---- optional Neo4j mirror -------------------------------------------------------------
    neo4j_enabled: bool = False
    neo4j_uri: str = "bolt://127.0.0.1:7687"
    neo4j_user: str = "neo4j"
    neo4j_database: str = "neo4j"

    # ---- web server ------------------------------------------------------------------------
    host: str = "127.0.0.1"
    port: int = Field(8000, ge=1, le=65535)
    reload: bool = False

    # ---- paths -----------------------------------------------------------------------------
    knowledge_dir: str = "knowledge"

    # -------------------------------------------------------------------------- validation
    @field_validator("deployment_profile", mode="before")
    @classmethod
    def _legacy_enterprise_is_team(cls, v: Any) -> Any:
        """`enterprise`, the retired profile that always behaved exactly like `team`, reads as
        `team`. Refused, it was dropped, and a dropped profile came up as `workstation`: the
        shared install an operator had labelled the strictest lost its hardening."""
        if isinstance(v, str) and v.strip().lower() == "enterprise":
            log.warning("deployment_profile=enterprise is retired; it is read as team")
            return "team"
        return v

    @field_validator("analyst_name", mode="before")
    @classmethod
    def _one_line_name(cls, v: Any) -> Any:
        """One line, no control or invisible format characters: the name is printed in the
        report next to a decision and must not open a heading, a table row or a forged label."""
        if v is None:
            return ""
        if isinstance(v, str):
            import unicodedata
            text = "".join(ch if ch.isprintable() else " " if ch.isspace() else ""
                           for ch in v)
            text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
            return " ".join(text.split())
        return v

    @field_validator("local_base_url")
    @classmethod
    def _url_shape(cls, v: str) -> str:
        """Empty (no local model), or a well-formed http(s) URL with a real host. A value that is
        not a URL (`inf`, `http://`, `http://:11434`) would otherwise reach the endpoint
        classification as a host-less address."""
        if not v:
            return v
        if not v.startswith(("http://", "https://")):
            raise ValueError("local_base_url must start with http:// or https://")
        problem = url_host_problem(v)
        if problem:
            raise ValueError(f"local_base_url is not a usable URL: {problem}")
        return v

    @field_validator("oidc_jwks_url")
    @classmethod
    def _jwks_url_is_https_off_workstation(cls, v: str, info: ValidationInfo) -> str:
        """Off the workstation profile an explicit JWKS URL must be https with a real host: the
        keys fetched from it decide who every bearer token belongs to, and plain http lets anyone
        on the path substitute their own. Not tied to the issuer's host (a discovered jwks_uri
        is, `identity_providers._check_jwks_url`): providers often publish keys on a separate
        host, and an explicit value is the operator's deliberate choice. Checked again at use
        (`identity_providers.validate_bearer`). `deployment_profile` is declared before this
        field, so it is already validated here."""
        url = (v or "").strip()
        if not url:
            return ""
        profile = (info.data or {}).get("deployment_profile", "workstation")
        if profile == "workstation":
            return v
        problem = jwks_url_problem(url)
        if problem:
            raise ValueError(f"oidc_jwks_url {problem} on the {profile} profile (an https URL "
                             "is required off the workstation profile; it may be on a host "
                             "other than the issuer's)")
        return url

    @field_validator("project_budget_usd", mode="before")
    @classmethod
    def _budget_is_a_figure(cls, v: Any) -> Any:
        """A finite number of dollars, 0 or more. `inf` would be a ceiling nothing can reach, and
        NaN a ceiling no comparison can apply; neither is a limit."""
        message = ("project_budget_usd must be a finite amount in US dollars, 0 or more "
                   "(0 means unlimited)")
        if isinstance(v, bool):
            raise ValueError(message)
        try:
            figure = float(v)
        except (TypeError, ValueError, OverflowError):
            raise ValueError(message) from None
        if not math.isfinite(figure) or figure < 0:
            raise ValueError(message)
        return v

    @field_validator("local_model_hosts", mode="before")
    @classmethod
    def _hosts_shape(cls, v: Any) -> list[str]:
        """Normalised, never raised: a raise here makes `load()` fall back to the defaults, and
        one bad entry would turn a `local_only` install into `frontier`. Unusable entries are
        dropped (`load()` notes them; a runtime change logs them)."""
        kept, dropped = normalise_model_hosts(v)
        if dropped:
            # A count on the captured log; the entries (machine names) on the content logger.
            log.warning("local_model_hosts: ignored %d entr%s (not a host, an address or a "
                        "network)", len(dropped), "y" if len(dropped) == 1 else "ies")
            logging.getLogger("reforge.content.settings").warning(
                "local_model_hosts: ignored %s", ", ".join(repr(d) for d in dropped))
        return kept

    @field_validator("role_models", "role_fallbacks", mode="before")
    @classmethod
    def _binding_shape(cls, v: Any, info: ValidationInfo) -> Any:
        """A binding in shape (`binding_problems`), or a raise: an unreadable binding is a
        security setting that falls back to `{}` (FAIL_CLOSED_VALUES), every role inheriting.
        Whether the references suit the operating profile is `role_binding_problems`."""
        problems = binding_problems(v, info.field_name or "role_models")
        if problems:
            raise ValueError("; ".join(problems))
        return normalise_binding(v)

    def role_binding_problems(self, profile: str | None = None, cfg=None) -> list[str]:
        """Why the install's model binding does not hold under `profile` (default: the
        operating profile), from `role_models.validate`; [] when it does.

        Reported, not raised, as `local_endpoint_problem`: raising would make `load()` drop the
        whole configuration to its defaults. At call time the model gateway refuses a request
        the profile does not permit, a turn refuses a binding that mixes families outside
        hybrid (`role_models.mixing_problem`), and a fallback of the other family is never used;
        a write through the API, and a change of the provider, its model or the local endpoint
        under a binding, is refused at once (`config.plan_runtime`, which passes the candidate's own
        view of the facade as `cfg`)."""
        return role_binding_check(self.role_models, self.role_fallbacks,
                                  profile or self.operating_profile, cfg=cfg)[0]

    def role_binding_warnings(self, profile: str | None = None, cfg=None) -> list[str]:
        """`role_models.warnings` for the install's binding (non-blocking notes)."""
        return role_binding_check(self.role_models, self.role_fallbacks,
                                  profile or self.operating_profile, cfg=cfg)[1]

    def local_model_hosts_warning(self) -> str:
        """"" unless a declared network is broad (see `broad_model_hosts`). A workstation keeps
        it and is warned; `team` drops it (`_harden_for_profile`)."""
        broad = broad_model_hosts(self.local_model_hosts)
        if not broad:
            return ""
        return (f"{len(broad)} local_model_hosts entr{'y is' if len(broad) == 1 else 'ies are'} "
                "a broad or public network: every host in it counts as local. Declare the lab "
                "machines themselves, or a narrower private range.")

    def local_endpoint_problem(self) -> str:
        """"" when the local model endpoint is usable under the operating profile, else why not.

        Reported, not raised: raising here would make `load()` fall back to the defaults
        (operating_profile=frontier), which turns a strict misconfiguration into a lax one. The
        refusal itself happens at call time, in the model gateway.
        """
        from . import model_gateway
        ep = model_gateway.classify_endpoint(self.local_base_url, self.local_model_hosts)
        if ep.refusal:
            return ep.refusal
        if ep.remote and self.operating_profile in ("local_only", "offline_deterministic"):
            return (f"local_base_url points at {ep.destination}, which is not this machine; "
                    f"operating_profile={self.operating_profile} refuses it. Add the host to "
                    "local_model_hosts if it is a lab machine you control.")
        return ""

    @model_validator(mode="after")
    def _harden_for_profile(self) -> Settings:
        """A non-workstation profile can only tighten the posture, never relax it.

        Enforced in the model rather than at the call sites so there is exactly one place where
        'is this allowed in this profile' is decided, and it cannot be bypassed by setting a
        field afterwards (validate_assignment re-runs this). Any profile: a run without a time
        limit needs a spend ceiling or the opt-in (`_bound_runs`).
        """
        self._bound_runs()
        if self.deployment_profile == "workstation":
            return self
        forced: list[str] = []
        if not self.auth_required:
            object.__setattr__(self, "auth_required", True)
            forced.append("auth_required=True")
        if self.auth_trust_localhost:
            object.__setattr__(self, "auth_trust_localhost", False)
            forced.append("auth_trust_localhost=False")
        if self.allow_outside_workspace:
            object.__setattr__(self, "allow_outside_workspace", False)
            forced.append("allow_outside_workspace=False")
        if self.safety_mode == "autonomous":
            object.__setattr__(self, "safety_mode", "assisted")
            forced.append("safety_mode=assisted")
        if self.allow_unisolated_execution:
            object.__setattr__(self, "allow_unisolated_execution", False)
            forced.append("allow_unisolated_execution=False")
        if self.allow_unbounded_runs:
            object.__setattr__(self, "allow_unbounded_runs", False)
            forced.append("allow_unbounded_runs=False")
        broad = broad_model_hosts(self.local_model_hosts)
        if broad:
            # A /8 or a public range turns "declared lab host" into "most of the network": on a
            # shared install that is not one analyst's call.
            object.__setattr__(self, "local_model_hosts",
                               [h for h in self.local_model_hosts if h not in broad])
            forced.append(f"local_model_hosts without {len(broad)} broad or public network(s)")
        if self.operating_profile == "frontier":
            # §9.1: a shared install must prevent the binary or a full decompilation from
            # reaching an external provider. `hybrid` still allows the model to help.
            object.__setattr__(self, "operating_profile", "hybrid")
            forced.append("operating_profile=hybrid")
        if forced and not _QUIET.get():
            log.warning("deployment_profile=%s overrode: %s",
                        self.deployment_profile, ", ".join(forced))
        unbounded = [f for f in ("max_agent_steps", "team_role_max_steps") if getattr(self, f) == 0]
        if unbounded and not _QUIET.get():
            # Allowed on a shared install too, but said: a run with no step limit is ended only
            # by the model, the analyst, the loop guards and the spend ceiling.
            log.warning("deployment_profile=%s with no step limit (%s=0): runs continue until the "
                        "model stops, the analyst stops them or a guard ends them (time limit: "
                        "%s)%s", self.deployment_profile, ", ".join(unbounded),
                        f"{self.max_run_minutes} minutes" if self.max_run_minutes else "none",
                        "" if self.project_budget_usd > 0 else
                        "; no spend ceiling is set (project_budget_usd), set one")
        return self

    # -------------------------------------------------------------------------- derived
    @property
    def require_approval(self) -> bool:
        return self.safety_mode != "autonomous"

    @property
    def effective_log_level(self) -> str:
        return "DEBUG" if self.verbose else self.log_level

    def resolve_provider(self, has_anthropic_key: bool, has_openrouter_key: bool = False) -> str:
        """'auto' resolves against what is actually configured; everything else is taken as-is.

        A provider key is something the operator set; `local_base_url` always has its default.
        So a key decides first: Anthropic's (the precedence it has always had), then
        OpenRouter's, never OpenRouter without its key; then the local endpoint."""
        if self.llm_provider != "auto":
            return self.llm_provider
        # `has_openrouter_key` is the key in ReTrace's secrets store (set through Settings), not
        # an OPENROUTER_API_KEY that happens to be in the environment: a variable exported for
        # another tool must not send this install's requests to OpenRouter (config.py).
        if has_anthropic_key:
            return "anthropic"
        if has_openrouter_key:
            return "openrouter"
        if self.local_base_url:
            return "local"
        return "none"

    def _bound_runs(self) -> None:
        """No time limit (max_run_minutes=0) needs a spend ceiling or, on a workstation, the
        analyst's opt-in (allow_unbounded_runs); without one the default time limit stands. On
        `team` the opt-in does not count: a run there keeps a time limit or a spend ceiling."""
        if self.max_run_minutes or self.project_budget_usd > 0:
            return
        team = self.deployment_profile != "workstation"
        if self.allow_unbounded_runs and not team:
            return
        default = type(self).model_fields["max_run_minutes"].default
        object.__setattr__(self, "max_run_minutes", default)
        if not _QUIET.get():
            log.warning("max_run_minutes=0 needs a spend ceiling (project_budget_usd)%s; the "
                        "time limit stays at %d minutes",
                        "" if team else " or allow_unbounded_runs", default)

    def prompt_profile_for(self, provider: str) -> str:
        """`full` or `compact` for `provider`, from `prompt_profile`."""
        if self.prompt_profile in ("full", "compact"):
            return self.prompt_profile
        return "compact" if provider == "local" else "full"

    # -------------------------------------------------------------------------- persistence
    def save(self, config_dir: Path, changes: dict[str, Any] | None = None,
             environ: dict[str, str] | None = None) -> Path:
        """Write to CONFIG_DIR/settings.json (0600). Never touches the source tree.

        Writes what the operator set, not every field. It used to dump the whole effective
        object, which put the shipped (workstation, permissive) defaults, values that came from
        the environment and values the `team` profile had forced into the file as if someone had
        chosen them: a lower layer that then defeated the fail-closed fallback, and a profile
        switch that kept the old profile's forced values (W25-3 B1).

        `changes`: exactly these keys are written over the file's current content. Without it,
        the keys written are the ones in which this object differs from what the file and the
        environment already give, less any that the rest of the write produces by itself (a value
        the profile forces, for instance).

        Refuses (ValueError, naming the keys, never the values) a file that would hold a value
        that looks like a credential (`secret_shaped_keys`): a key pasted into an ordinary field,
        a URL with `user:password@`, a token. Keys belong in the secrets store. Nothing is
        written then."""
        path = Path(config_dir) / SETTINGS_FILENAME
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            existing = read_settings_file(path) if settings_file_present(path) else {}
        except SettingsFileUnreadable as exc:
            # Never a SystemExit from a running server; and an unreadable file is not overwritten.
            raise ValueError(str(exc)) from None
        if changes is not None:
            payload = {**existing, **changes}
        else:
            payload = self._minimal_file(existing, environ)
        refused = secret_shaped_keys(payload)
        if refused:
            raise ValueError(secret_refusal(refused))
        text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
        # Atomic: a crash mid-write must not leave a truncated file, which `load` cannot read
        # (and ReTrace refuses to start on a file it cannot parse: `SettingsFileUnreadable`).
        import tempfile

        fd, tmp = tempfile.mkstemp(prefix=".settings.", suffix=".tmp", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return path

    def _minimal_file(self, existing: dict[str, Any],
                      environ: dict[str, str] | None) -> dict[str, Any]:
        """The settings file content that, under the current environment, gives this object:
        the file as it is, plus the keys in which this object differs from what it gives now,
        minus those the rest of that write produces anyway."""
        env_values, _problems = env_overrides(environ)
        target = self.model_dump(mode="json")

        def simulate(file_values: dict[str, Any]) -> dict[str, Any]:
            token = _QUIET.set(True)
            try:
                s, _n, _d = resolve_layers(file_values, env_values, [], environ=environ,
                                           quiet=True)
            finally:
                _QUIET.reset(token)
            return s.model_dump(mode="json")

        now = simulate(existing)
        changed = sorted(k for k in target if target[k] != now.get(k))
        candidate = dict(existing)
        candidate.update({k: target[k] for k in changed})
        reached = simulate(candidate)
        for key in changed:
            trial = dict(candidate)
            if key in existing:
                trial[key] = existing[key]
            else:
                trial.pop(key, None)
            result = simulate(trial)
            if result == reached and result.get(key) == target[key]:
                candidate = trial                 # redundant: forced or implied by another key
        return candidate


# Set while `save` simulates a load, so the simulation does not repeat the profile warnings.
_QUIET: contextvars.ContextVar[bool] = contextvars.ContextVar("reforge_settings_quiet",
                                                                default=False)


# ------------------------------------------------------------------------------ model per role
# The grammar and the rules are `role_models`' (one source of truth); these names are the
# settings' view of them.
ROLE_BINDING_MAX_KEYS = _rm.MAX_KEYS
ROLE_KEY_RE = _rm.KEY_RE
ROLE_REF_RE = _rm.REF_RE
CLOUD_REF_PROVIDERS = _rm.CLOUD_PROVIDERS
OPERATING_PROFILES = _rm.PROFILES
CODE_READING_ROLES = _rm.CODE_READING_ROLES
#: The most characters a binding may have in the environment (`REFORGE_ROLE_MODELS`): 32 keys of
#: a reference each, with room for the JSON around them.
BINDING_ENV_MAX_CHARS = 16384


def _binding_key_ok(key: Any) -> bool:
    return isinstance(key, str) and _rm.is_key(key.strip())


def binding_problems(value: Any, field: str = "role_models") -> list[str]:
    """Why `value` is not a model binding, [] when it is: an object of at most
    ROLE_BINDING_MAX_KEYS keys (`lead`, `*` or a role name) to references (`role_models.parse`:
    no scheme, no `user:password@`). A reference is never quoted back (the grammar allows
    `user:pass@host`-shaped text); a key only when it is in the key grammar."""
    if value is None:
        return []
    if not isinstance(value, dict):
        return [f"{field} must be an object of key: reference"]
    problems: list[str] = []
    if len(value) > ROLE_BINDING_MAX_KEYS:
        problems.append(f"{field} has {len(value)} keys; at most {ROLE_BINDING_MAX_KEYS}")
        return problems
    for n, (key, ref) in enumerate(value.items(), 1):
        if not _binding_key_ok(key):
            problems.append(f"{field}: key {n} is not lead, * or a role name (a lowercase "
                            "letter, then up to 31 lowercase letters, digits, _ or -)")
            continue
        if not isinstance(ref, str) or not _rm.is_ref(ref.strip()):
            problems.append(f"{field}[{key.strip()}] is not a model reference "
                            f"({_rm.REF_GRAMMAR})")
    keys = [k.strip() for k in value if isinstance(k, str)]
    if len(set(keys)) != len(keys):
        problems.append(f"{field} names a key twice")
    return problems


def normalise_binding(value: Any) -> dict[str, str]:
    """A binding in shape (`binding_problems` found nothing), keys and references stripped."""
    if not value:
        return {}
    return {str(k).strip(): str(v).strip() for k, v in value.items()}


def ref_provider(ref: Any) -> str:
    """The provider a reference names ("" for `inherit` or text that is not a reference)."""
    text = str(ref or "").strip()
    if not _rm.is_ref(text) or text == _rm.INHERIT:
        return ""
    return text.split(":", 1)[0]


def ref_is_cloud(ref: Any) -> bool:
    """Whether a reference names a cloud provider. A `local:` reference is never cloud here."""
    return ref_provider(ref) in CLOUD_REF_PROVIDERS


def binding_relaxes(new: Any, old: Any) -> list[str]:
    """The keys `new` binds to a cloud provider that `old` did not bind to one: a binding change
    that adds cloud references is a relaxation of egress, handled like one (audited as such,
    and never applied from a partly unreadable configuration, `_relaxes`)."""
    new = new if isinstance(new, dict) else {}
    old = old if isinstance(old, dict) else {}
    return sorted(str(k) for k, ref in new.items()
                  if ref_is_cloud(ref) and not ref_is_cloud(old.get(k)))


def binding_digest(value: Any) -> str:
    """SHA-256 of a binding's canonical JSON: what the audit records instead of the values."""
    import hashlib

    canonical = json.dumps(value if isinstance(value, dict) else {}, sort_keys=True,
                           separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def profile_relaxes(profile: Any, than: Any) -> bool:
    """Whether operating profile `profile` lets more leave the machine than `than`. A value that
    cannot be ranked counts as relaxing: it is not known to be safe."""
    return _EGRESS_RANK.get(str(profile), 99) > _EGRESS_RANK.get(str(than), 0)


def role_reads_code(role: dict[str, Any] | None) -> bool:
    """Whether a role reads code (D2): `role_models.code_reading`."""
    return isinstance(role, dict) and _rm.code_reading(role)


def role_binding_check(bindings: Any, fallbacks: Any, profile: str,
                       project: Any = None, cfg=None) -> tuple[list[str], list[str]]:
    """(errors, warnings) of a binding under `profile`, from `role_models.validate` and
    `role_models.warnings`, read against `cfg` (default: the facade in force); `project`'s
    analyst library roles are roles it may name. An empty
    binding holds under every profile. Fails closed: when the check itself fails, a non-empty
    binding is an error."""
    bindings = bindings if isinstance(bindings, dict) else {}
    fallbacks = fallbacks if isinstance(fallbacks, dict) else {}
    if not bindings and not fallbacks:
        return [], []
    try:
        with _rm.roles_of(project):
            errors = [str(e) for e in _rm.validate(dict(bindings), dict(fallbacks),
                                                   str(profile), cfg) or []]
            notes = [str(w) for w in _rm.warnings(dict(bindings), dict(fallbacks),
                                                  str(profile), cfg) or []]
    except Exception as exc:  # noqa: BLE001 - a check that fails must not pass the binding
        log.warning("role binding check failed: %s", type(exc).__name__)
        return [f"the model binding could not be checked ({type(exc).__name__})"], []
    return errors, notes


# ------------------------------------------------------------------------------ model hosts
_HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?"
                       r"(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$")


def normalise_model_host(raw: Any) -> str:
    """One `local_model_hosts` entry reduced to a host, an IP address or a CIDR network; "" when
    nothing usable is left. `http://gpu.lan:11434/v1`, `gpu.lan:11434`, `[fe80::1]:11434` and
    `user@gpu.lan` all become the host."""
    import ipaddress

    s = str(raw or "").strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    if "@" in s.split("/", 1)[0]:
        s = s.split("@", 1)[1] if s.count("@") == 1 else s.rsplit("@", 1)[1]
    if "/" in s:
        head, tail = s.split("/", 1)
        prefix = tail.split("/", 1)[0]
        if prefix.isdigit():
            try:
                return str(ipaddress.ip_network(f"{head.strip('[]')}/{prefix}", strict=False))
            except ValueError:
                return ""
        s = head
    if s.startswith("["):
        s = s[1:s.index("]")] if "]" in s else ""
    elif s.count(":") == 1:
        s = s.split(":", 1)[0]
    s = s.rstrip(".")
    if not s:
        return ""
    try:
        return str(ipaddress.ip_address(s.split("%", 1)[0]))
    except ValueError:
        pass
    return s if _HOSTNAME.match(s) else ""


def jwks_url_problem(url: str) -> str:
    """Why `url` is not acceptable as an explicit `oidc_jwks_url` off the workstation profile,
    phrased to follow the setting's name ("must be https ..."), or "" when it is: https, with a
    host (any host: not necessarily the issuer's). Never quotes the URL."""
    from urllib.parse import urlsplit

    try:
        scheme = urlsplit(str(url or "").strip()).scheme.lower()
    except ValueError:
        scheme = ""
    if scheme != "https":
        return (f"must be https (it is {scheme}://)" if scheme in ("http", "ftp", "file")
                else "must be an https URL")
    problem = url_host_problem(str(url).strip())
    return f"is not a usable URL: {problem}" if problem else ""


def url_host_problem(url: str) -> str:
    """Why `url` is not a usable model endpoint URL, or "" when it is: an http(s) URL with a host
    that is an IP address or a well-formed host name, a valid port if any, and no whitespace or
    control characters."""
    import ipaddress
    from urllib.parse import urlsplit

    s = str(url or "")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in s):
        return "it contains whitespace or control characters"
    # The messages never quote the URL: it can carry credentials (`https://user:key@host`).
    try:
        parts = urlsplit(s)
        host = (parts.hostname or "").rstrip(".")
        parts.port                                    # raises on a port that is not a number
    except ValueError:
        return "it cannot be parsed (a malformed host or port)"
    if parts.scheme not in ("http", "https"):
        return "the scheme must be http or https"
    if not host:
        return "it has no host"
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        return ""
    except ValueError:
        pass
    return "" if _HOSTNAME.match(host) else "the host is not a host name or an IP address"


#: The narrowest a declared network may be broad: an IPv4 network shorter than /16 or an IPv6
#: network shorter than /48, or any network reaching beyond private address space.
BROAD_V4_PREFIX = 16
BROAD_V6_PREFIX = 48


def broad_model_hosts(hosts: Any) -> list[str]:
    """The `local_model_hosts` network entries that are too broad to vouch for (see above).
    Single hosts and addresses are never broad."""
    import ipaddress

    out = []
    for entry in hosts or []:
        if "/" not in str(entry):
            continue
        try:
            net = ipaddress.ip_network(str(entry), strict=False)
        except ValueError:
            continue
        if net.prefixlen == net.max_prefixlen:
            continue
        floor = BROAD_V4_PREFIX if net.version == 4 else BROAD_V6_PREFIX
        if net.prefixlen < floor or not net.is_private:
            out.append(str(entry))
    return out


def normalise_model_hosts(values: Any) -> tuple[list[str], list[str]]:
    """(kept, dropped) for a `local_model_hosts` value: a list, a JSON array or a comma list."""
    if isinstance(values, str):
        text = values.strip()
        if text.startswith("["):
            try:
                values = json.loads(text)
            except ValueError:
                return [], [values]
        else:
            values = [p for p in text.split(",")]
    kept: list[str] = []
    dropped: list[str] = []
    for raw in values or []:
        if not str(raw or "").strip():
            continue
        host = normalise_model_host(raw)
        if not host:
            dropped.append(str(raw))
        elif host not in kept:
            kept.append(host)
    return kept, dropped


# ------------------------------------------------------------------------------ env layer
# Historical names kept working so an existing deployment's environment does not break.
_ENV_ALIASES = {
    "REFORGE_NEO4J_ENABLED": "neo4j_enabled",
    "REFORGE_NEO4J_URI": "neo4j_uri",
    "REFORGE_NEO4J_USER": "neo4j_user",
    "REFORGE_NEO4J_DATABASE": "neo4j_database",
}

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


def _coerce(field: str, raw: str) -> Any:
    """Turn an environment string into the field's type. Raises ValueError with a usable message."""
    annotation = Settings.model_fields[field].annotation
    if annotation is bool:
        low = raw.strip().lower()
        if low in _TRUE:
            return True
        if low in _FALSE:
            return False
        raise ValueError(f"expected a boolean (one of {sorted(_TRUE | _FALSE)}), got {raw!r}")
    if annotation is int:
        return int(raw)
    if annotation is float:
        return float(raw)
    if field in ("role_models", "role_fallbacks"):
        # A JSON object, as `retrace config show` prints it: REFORGE_ROLE_MODELS='{"lead": ...}'.
        # Bounded, and a nesting deep enough to exhaust the parser is refused like any bad value.
        if len(raw) > BINDING_ENV_MAX_CHARS:
            raise ValueError(f"longer than {BINDING_ENV_MAX_CHARS} characters")
        try:
            parsed = json.loads(raw)
        except (ValueError, RecursionError):
            raise ValueError("expected a JSON object of key: reference") from None
        if not isinstance(parsed, dict):
            raise ValueError("expected a JSON object of key: reference")
        return parsed
    if annotation == list[str]:
        text = raw.strip()
        if text.startswith("["):
            # A JSON array, as `retrace config show` prints it.
            try:
                parsed = json.loads(text)
            except ValueError as exc:
                raise ValueError(f"expected a JSON array or a comma-separated list: {exc}") from None
            if not isinstance(parsed, list):
                raise ValueError("expected a JSON array or a comma-separated list")
            return [str(p).strip() for p in parsed if str(p).strip()]
        return [p.strip() for p in raw.split(",") if p.strip()]
    return raw


def env_overrides(environ: dict[str, str] | None = None) -> tuple[dict[str, Any], list[str]]:
    """Collect REFORGE_<FIELD> overrides. Returns (values, problems); never raises."""
    env = dict(os.environ if environ is None else environ)
    out: dict[str, Any] = {}
    problems: list[str] = []
    for field in Settings.model_fields:
        key = f"REFORGE_{field.upper()}"
        if key in env:
            try:
                out[field] = _coerce(field, env[key])
            except ValueError as exc:
                problems.append(f"{key}: {exc}")
    for alias, field in _ENV_ALIASES.items():
        if alias in env and field not in out:
            try:
                out[field] = _coerce(field, env[alias])
            except ValueError as exc:
                problems.append(f"{alias}: {exc}")
    return out, problems


# ------------------------------------------------------------------------------ loader
def load(config_dir: Path, environ: dict[str, str] | None = None) -> tuple[Settings, list[str]]:
    """Build the effective Settings from all layers. Returns (settings, notes)."""
    settings, notes, _dropped = load_report(config_dir, environ=environ)
    return settings, notes


def load_report(config_dir: Path,
                environ: dict[str, str] | None = None) -> tuple[Settings, list[str], list[str]]:
    """`load`, plus the configured keys that could not be read (`validate_per_field`). `config`
    uses it to know that a configured spend ceiling was lost.

    Raises `SettingsFileUnreadable` (a `SystemExit`) when the settings file exists and is not a
    readable JSON object: ReTrace refuses to start rather than run on a configuration nobody chose
    (owner decision Q4)."""
    notes: list[str] = []
    file_values: dict[str, Any] = {}

    settings_file = Path(config_dir) / SETTINGS_FILENAME
    if settings_file_present(settings_file):
        file_values = read_settings_file(settings_file)

    env_values, env_problems = env_overrides(environ)
    notes.extend(env_problems)
    # Unknown keys (a stale settings file from an older version) must not take the app down.
    unknown = sorted(set(file_values) - set(Settings.model_fields))
    if unknown:
        notes.append(f"ignored unknown settings: {', '.join(unknown)}")
        if "local_api_key" in unknown:
            notes.append("local_api_key is a secret now, not a setting: set it in Settings > "
                         "Models & keys (the secrets store) or REFORGE_LOCAL_API_KEY, and remove "
                         "it from the settings file")
    shaped = secret_shaped_keys({k: v for k, v in file_values.items() if k not in unknown})
    if shaped:
        # Read all the same (the operator wrote it), but said: the next save refuses the file.
        notes.append(f"the settings file holds values that look like credentials "
                     f"({', '.join(shaped)}); keys belong in the secrets store, and the next "
                     "save refuses the file until they are removed")
    return resolve_layers(file_values, env_values, notes, environ=environ)


def resolve_layers(file_values: dict[str, Any],
                   env_values: dict[str, Any], notes: list[str], *,
                   environ: dict[str, str] | None = None,
                   quiet: bool = False) -> tuple[Settings, list[str], list[str]]:
    """The effective Settings from the configuration layers above the defaults, lowest first.
    Returns
    (settings, notes, dropped keys). `quiet` keeps warnings off the log (a simulation by `save`).
    """
    # An environment value that could not even be converted (`REFORGE_PROJECT_BUDGET_USD=ten`)
    # was configured and is lost, like a value that fails validation.
    env = dict(os.environ if environ is None else environ)
    unconverted = [f for f in Settings.model_fields
                   if f"REFORGE_{f.upper()}" in env and f not in env_values]

    known = set(Settings.model_fields)
    # Lowest layer first. A value that cannot be read falls back to the next layer down before
    # any default (`validate_per_field`) - except a security setting, which goes straight to its
    # most restrictive value: a lower layer may hold a permissive default written by an older
    # `save` that wrote every field, and an operator who set the value in the environment wanted
    # it to win over the file.
    layers = [("the settings file", file_values),
              ("the environment", env_values)]
    values: dict[str, Any] = {}
    source: dict[str, str] = {}
    fallbacks: dict[str, list[tuple[str, Any]]] = {}
    for layer_name, layer in layers:
        for key, value in layer.items():
            if key not in known:
                continue
            if key in values and key not in FAIL_CLOSED_VALUES:
                fallbacks.setdefault(key, []).insert(0, (source[key], values[key]))
            values[key], source[key] = value, layer_name
    for field in unconverted:
        if field in FAIL_CLOSED_VALUES:
            values[field] = copy.deepcopy(FAIL_CLOSED_VALUES[field])
            note = (f"{field}: the environment value could not be read; as a security setting "
                    f"it falls back to its most restrictive value ({FAIL_CLOSED_VALUES[field]!r})")
            if not quiet:
                log.warning("settings: %s", note)
            notes.append(note)
        elif field in values:
            note = (f"{field}: the environment value could not be read; the value from a lower "
                    "configuration layer is used instead")
            if not quiet:
                log.warning("settings: %s", note)
            notes.append(note)
        else:
            note = (f"{field}: the environment value could not be read; it falls back to the "
                    "default")
            if not quiet:
                log.warning("settings: %s", note)
            notes.append(note)

    if "local_model_hosts" in values:
        _kept, dropped = normalise_model_hosts(values["local_model_hosts"])
        if dropped:
            # Notes are logged on a captured logger: a count here, the names on the content one.
            notes.append(f"local_model_hosts: ignored {len(dropped)} entr"
                         f"{'y' if len(dropped) == 1 else 'ies'} (not a host name, an IP "
                         "address or a CIDR network)")
            if not quiet:
                logging.getLogger("reforge.content.settings").warning(
                    "local_model_hosts: ignored %s", ", ".join(repr(d) for d in dropped))

    settings, dropped = validate_per_field(values, notes, fallbacks=fallbacks,
                                           already_dropped=unconverted, quiet=quiet)
    return settings, notes, sorted(set(dropped) | set(unconverted))


def settings_file_present(path: Path) -> bool:
    """Whether a settings file is there to read. Anything at the path that is not a readable
    regular file (a directory left by a container bind mount, a dangling symlink) is
    `SettingsFileUnreadable`, not "no file": starting on the defaults would run the install on a
    configuration nobody chose."""
    path = Path(path)
    if not os.path.lexists(path):
        return False
    try:
        mode = os.stat(path).st_mode                  # follows a symlink
    except OSError as exc:
        raise SettingsFileUnreadable(
            path, f"it cannot be read: {exc.strerror or type(exc).__name__}")
    if not stat.S_ISREG(mode):
        raise SettingsFileUnreadable(path, "it is not a regular file")
    return True


def read_settings_file(path: Path) -> dict[str, Any]:
    """The settings file as a dict, or `SettingsFileUnreadable` naming the file and where the
    parser stopped. The reason carries the position and the parser's own message, never the
    file's content (it can hold a URL with credentials in it)."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise SettingsFileUnreadable(
            path, f"it cannot be read: {exc.strerror or type(exc).__name__}")
    try:
        text = raw.decode("utf-8-sig")           # a byte-order mark from a Windows editor is fine
    except UnicodeDecodeError as exc:
        raise SettingsFileUnreadable(path, f"it is not UTF-8 text: byte {exc.start}")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SettingsFileUnreadable(path, f"line {exc.lineno}, column {exc.colno}: {exc.msg}")
    except RecursionError:
        raise SettingsFileUnreadable(path, "it is nested too deeply to parse")
    except MemoryError:
        raise SettingsFileUnreadable(path, "it is too large to parse")
    except ValueError as exc:                    # e.g. a number too long to convert
        raise SettingsFileUnreadable(path, f"it is not valid JSON: {type(exc).__name__}")
    if not isinstance(parsed, dict):
        raise SettingsFileUnreadable(path, "it is not a JSON object")
    return parsed


def budget_unreadable_message(dropped: list[str]) -> str:
    """The operator-facing reason every non-own-compute call is refused, when a configured
    `project_budget_usd` could not be read (`load_report`'s dropped keys); "" otherwise."""
    dropped = list(dropped or [])
    if "project_budget_usd" not in dropped:
        return ""
    return ("the configured spend ceiling (project_budget_usd) could not be read; until it is "
            "corrected (a finite amount in US dollars, 0 or more) and ReTrace restarted, every "
            "model call that is not on your own compute is refused")


# The direction in which each safety setting relaxes the posture (see SAFETY_SETTINGS).
_SAFETY_RANK = {"safe": 0, "assisted": 1, "autonomous": 2}
# What may leave the machine: higher is more permissive.
_EGRESS_RANK = {"offline_deterministic": 0, "local_only": 1, "hybrid": 2, "frontier": 3}
# Who may serve an OpenRouter request: higher lets more providers keep or collect the data.
_DATA_POLICY_RANK = {"zdr": 0, "deny_data_collection": 1, "account_default": 2}
# The floor for an unmanifested tool: LOWER is more permissive (fewer calls ask).
_RISK_RANK = {"safe_read": 0, "sensitive_read": 1, "network": 2, "dynamic_execution": 3,
              "write_or_patch": 4}


def _relaxes(field: str, value: Any, default: Any) -> bool:
    """Whether `value` is more permissive than the shipped default for a safety setting. A value
    this cannot rank counts as relaxing: it is not known to be safe."""
    if field == "safety_mode":
        return _SAFETY_RANK.get(str(value), 99) > _SAFETY_RANK.get(str(default), 0)
    if field == "operating_profile":
        # Against the shipped default (`frontier`, the most permissive) no valid value relaxes,
        # so this cannot fire today; it is here so a stricter default would be protected too.
        return _EGRESS_RANK.get(str(value), 99) > _EGRESS_RANK.get(str(default), 0)
    if field == "openrouter_data_policy":
        return _DATA_POLICY_RANK.get(str(value), 99) > _DATA_POLICY_RANK.get(str(default), 0)
    if field == "unmanifested_risk_floor":
        return _RISK_RANK.get(str(value), -1) < _RISK_RANK.get(str(default), 99)
    if field == "approval_timeout_minutes":
        # A longer window keeps a card approvable for longer.
        try:
            return float(value) > float(default)
        except (TypeError, ValueError):
            return True
    if field in ("allow_outside_workspace", "auth_trust_localhost", "allow_unbounded_runs"):
        return bool(value) and not bool(default)
    if field == "auth_required":
        return not bool(value) and bool(default)
    if field in ("role_models", "role_fallbacks"):
        # A binding that sends a role to a cloud provider the default (`{}`) does not.
        if not isinstance(value, dict):
            return bool(value)
        return bool(binding_relaxes(value, default))
    if field in ("cors_allow_origins", "external_roots", "allowed_hosts"):
        # An origin allowed to call the API, or a directory opened to analysis, that the default
        # does not already allow.
        if not isinstance(value, (list, tuple)):
            return bool(value)
        allowed = set(default or [])
        return any(str(v).strip() and v not in allowed for v in value)
    return False


def describe_errors(exc: Exception) -> str:
    """A validation error as `field: message` pairs, never quoting the rejected input (a URL with
    credentials in it must not reach a log line or an HTTP response)."""
    errors = getattr(exc, "errors", None)
    if callable(errors):
        try:
            items = errors(include_input=False, include_url=False)
            return "; ".join(f"{'.'.join(str(p) for p in e.get('loc') or ()) or '(settings)'}: "
                             f"{e.get('msg', 'invalid')}" for e in items)
        except TypeError:
            pass
    return type(exc).__name__


def fail_closed_settings() -> Settings:
    """Every security setting at its most restrictive value (FAIL_CLOSED_VALUES), the rest at
    their defaults: what a configuration that cannot be read as a whole falls back to."""
    return Settings(**copy.deepcopy(FAIL_CLOSED_VALUES))


def validate_per_field(values: dict[str, Any], notes: list[str], *,
                       fallbacks: dict[str, list[tuple[str, Any]]] | None = None,
                       already_dropped: list[str] | None = None,
                       quiet: bool = False) -> tuple[Settings, list[str]]:
    """Validate `values`, replacing only the keys that fail and keeping the rest: one unreadable
    field must not reset the deployment profile, the operating profile, the declared model hosts
    or the spend ceiling to the workstation defaults.

    A security setting (FAIL_CLOSED_VALUES) that fails takes its most restrictive value at once.
    Any other key that fails takes the value of the next lower configuration layer (`fallbacks`,
    highest first, e.g. the settings file under an unreadable environment value), then its
    default, with a warning. Either way it is reported as dropped: the value configured at the top
    was lost.

    When anything was dropped (here, or before: `already_dropped`), a safety setting
    (SAFETY_SETTINGS) that would RELAX the shipped posture is dropped too: a configuration that is
    partly wrong does not get to apply a partial relaxation (an extra CORS origin or external root
    included). A setting that tightens it is kept. Returns (settings, dropped keys)."""
    from pydantic import ValidationError

    def warn(note: str) -> None:
        if not quiet:
            log.warning("settings: %s", note)
        notes.append(note)

    values = dict(values)
    pending = {k: list(v) for k, v in (fallbacks or {}).items() if k not in FAIL_CLOSED_VALUES}
    dropped: list[str] = []
    restricted: set = set()
    bound = len(values) + sum(len(v) for v in pending.values()) + 2 * len(FAIL_CLOSED_VALUES) + 2
    for _attempt in range(bound):
        try:
            settings = Settings(**values)
            break
        except ValidationError as exc:
            fields = sorted({str(e["loc"][0]) for e in exc.errors(include_input=False,
                                                                     include_url=False)
                             if e.get("loc")} & set(values))
            if not fields:
                warn(f"invalid configuration ({describe_errors(exc)}); falling back to the most "
                     "restrictive security settings and the defaults for the rest")
                return fail_closed_settings(), sorted(set(dropped) | set(values))
            secure = [f for f in fields if f in FAIL_CLOSED_VALUES and f not in restricted]
            lower = [f for f in fields if f not in secure and pending.get(f)]
            plain = [f for f in fields if f not in secure and f not in lower]
            reason = describe_errors(exc)
            for f in secure:
                values[f] = copy.deepcopy(FAIL_CLOSED_VALUES[f])
                restricted.add(f)
                warn(f"invalid configuration: {f} could not be read ({reason}); as a security "
                     f"setting it falls back to its most restrictive value "
                     f"({FAIL_CLOSED_VALUES[f]!r}), not to the default; the other settings are "
                     "kept")
            for f in lower:
                layer_name, values[f] = pending[f].pop(0)
                warn(f"invalid configuration: {f} could not be read ({reason}); the value from "
                     f"{layer_name} is used instead, the other settings are kept")
            if plain:
                warn(f"invalid configuration: {', '.join(plain)} could not be read ({reason}); "
                     f"{'it falls' if len(plain) == 1 else 'they fall'} back to the default, the "
                     "other settings are kept")
            if "retention_days" in plain:
                # Not silently "keep forever": the operator is told the policy is not applied.
                # Expiry is not guessed instead: it hides an engagement's findings on a timer.
                warn("retention_days could not be read: NO retention policy is applied (projects "
                     "are kept until deleted) until it is corrected and ReTrace restarted")
            for f in plain:
                values.pop(f, None)
            dropped.extend(f for f in fields if f not in dropped)
    else:                                             # pragma: no cover - bounded above
        warn("invalid configuration; falling back to the most restrictive security settings and "
             "the defaults for the rest")
        return fail_closed_settings(), sorted(set(dropped) | set(values))
    if dropped or already_dropped:
        defaults = Settings()
        relaxing = sorted(f for f in SAFETY_SETTINGS
                          if f in values and _relaxes(f, values[f], getattr(defaults, f)))
        if relaxing:
            warn(f"invalid configuration: the safety settings {', '.join(relaxing)} are back at "
                 "their fail-closed defaults, because a configuration that could not be read in "
                 "full does not apply a partial relaxation")
            for f in relaxing:
                values.pop(f, None)
            settings = Settings(**values)
    return settings, dropped


# ------------------------------------------------------------------------------ secrets refused
def secret_shaped_keys(values: dict[str, Any]) -> list[str]:
    """The keys of `values` whose value, or any string inside it, looks like a credential
    (`secret_store.looks_like_a_secret`): a known key shape, or a value the outbound redaction
    would change. Names only. What `Settings.save` and the settings API refuse."""
    from . import secret_store

    return secret_store.secret_shaped_paths(values)


def secret_refusal(keys: list[str]) -> str:
    """The message for a settings write refused because of `keys`. Never quotes a value."""
    return (f"{', '.join(keys)}: the value looks like a credential (an API key, a token, a "
            "password or a URL with one in it). Settings never hold secrets: set provider keys "
            "in Settings > Models & keys (the secrets store), and remove credentials from URLs.")


# ------------------------------------------------------------------------------ the Settings view
#: Groups, in the order the Settings view shows them.
GROUPS = ("models", "profile", "safety", "analysis", "tools", "reports", "access", "advanced")

#: Fields the settings API never writes: what decides who reaches ReTrace (authentication,
#: identity, the browser origins and host names, the bind address), which folders it reads
#: (workspace, external roots, the knowledge library) and where the optional graph mirror sends
#: project data. A browser session, or script running in the SPA's origin, must not be able to
#: widen those and keep the change. They are set in settings.json, the environment or with
#: `retrace config set`, and shown read-only.
API_READ_ONLY = frozenset({
    "auth_required", "auth_trust_localhost", "identity_provider", "oidc_issuer",
    "oidc_audience", "oidc_jwks_url", "oidc_roles_claim", "oidc_role_map", "oidc_default_role",
    "oidc_jwks_ttl_s", "cors_allow_origins", "allowed_hosts", "rate_limit_per_minute", "host",
    "port", "reload", "api_docs", "workspace_dir", "allow_outside_workspace", "external_roots",
    "knowledge_dir", "neo4j_enabled", "neo4j_uri", "neo4j_user", "neo4j_database", "ui_lang",
})

_R, _A = "restart", "advanced"

#: field -> (group, label, help, flags). Every field has an entry (a test keeps it so): a new
#: setting must say where it is shown and what it does. `restart`: read only at start.
#: `advanced`: folded away by default.
FIELD_META: dict[str, tuple[str, str, str, frozenset]] = {
    # -- models & keys
    "llm_provider": ("models", "Model provider",
                     "Which model ReTrace calls: local server, Anthropic, OpenRouter, auto or none.",
                     frozenset()),
    "anthropic_model": ("models", "Anthropic model",
                        "Model id sent to Anthropic, for example claude-sonnet-4-5.", frozenset()),
    "openrouter_model": ("models", "OpenRouter model",
                         "Model id as OpenRouter names it (author/slug), for example "
                         "qwen/qwen3-30b-a3b.", frozenset()),
    "openrouter_data_policy": ("models", "OpenRouter data policy",
                               "Which OpenRouter providers may serve a request; zdr is the "
                               "strictest.", frozenset()),
    "openrouter_context_tokens": ("models", "OpenRouter context window",
                                  "Tokens assumed for the OpenRouter model until its endpoint "
                                  "list is read.", frozenset({_A})),
    "local_base_url": ("models", "Local model URL",
                       "OpenAI-compatible endpoint of the local server, for example "
                       "http://127.0.0.1:11434/v1.", frozenset()),
    "local_model": ("models", "Local model", "Model name the local server serves, for example "
                    "qwen3:8b.", frozenset()),
    "local_model_hosts": ("models", "Lab model hosts",
                          "Hosts besides loopback that count as local (host names, addresses or "
                          "CIDR networks).", frozenset({_A})),
    "local_num_ctx": ("models", "Local context window",
                      "Context window requested from Ollama, in tokens.", frozenset()),
    "local_temperature": ("models", "Local temperature",
                          "Sampling temperature for the local model; lower is steadier.",
                          frozenset({_A})),
    "local_keep_alive": ("models", "Local keep-alive",
                         "How long Ollama keeps the model loaded between steps, for example 30m.",
                         frozenset({_A})),
    "local_stream": ("models", "Stream local replies",
                     "Stream replies from the local server (off detects tool calls more "
                     "reliably).", frozenset({_A})),
    "local_max_tools": ("models", "Local tool menu size",
                        "Most tools offered to a compact-profile model per step.",
                        frozenset({_A})),
    "local_timeout_s": ("models", "Local request timeout",
                        "Seconds one request to the local model may take.", frozenset({_A})),
    "llm_timeout_s": ("models", "Cloud request timeout",
                      "Seconds one request to a cloud provider may take.", frozenset({_A})),
    "llm_max_retries": ("models", "Cloud retries",
                        "Retries on transport errors and 429/5xx answers.", frozenset({_A})),
    "max_tokens": ("models", "Reply token limit", "Most tokens one model reply may use.",
                   frozenset({_A})),
    "cloud_context_tokens": ("models", "Cloud context window",
                             "Context window of the cloud model, in tokens.", frozenset({_A})),
    "prompt_profile": ("models", "Prompt profile",
                       "Full prompt for large models, compact for small ones; auto picks by "
                       "provider.", frozenset()),
    "role_models": ("models", "Model per role",
                    "The model each team role runs on; edited in Team & models.",
                    frozenset({_A})),
    "role_fallbacks": ("models", "Fallback per role",
                       "The model a role retries on once when its own fails; edited in Team & "
                       "models.", frozenset({_A})),
    # -- operating profile
    "operating_profile": ("profile", "Operating profile",
                          "What may leave this machine when a model is called.", frozenset()),
    "deployment_profile": ("profile", "Deployment profile",
                           "workstation is one analyst; team is a shared install and forces the "
                           "hardened posture.", frozenset()),
    "project_budget_usd": ("profile", "Spend ceiling per project (USD)",
                           "Estimated model spend a project may reach; 0 means unlimited.",
                           frozenset()),
    # -- safety & approvals
    "safety_mode": ("safety", "Safety mode",
                    "safe gates every action, assisted gates the dangerous ones, autonomous "
                    "asks for nothing.", frozenset()),
    "approval_timeout_minutes": ("safety", "Approval timeout",
                                 "Minutes an approval request waits before it expires unrun.",
                                 frozenset()),
    "unmanifested_risk_floor": ("safety", "Risk floor for unreviewed tools",
                                "Least risk class of a tool whose server ships no manifest.",
                                frozenset()),
    "allow_unisolated_execution": ("safety", "Allow unisolated execution",
                                   "Let work that asks for isolation run in the ReTrace process "
                                   "when none is available.", frozenset()),
    "allow_unbounded_runs": ("safety", "Allow runs without a time limit",
                             "Let max_run_minutes=0 stand without a spend ceiling "
                             "(workstation only).", frozenset({_A})),
    # -- analysis
    "agent_mode": ("analysis", "Agent mode",
                   "single runs one agent; team runs a lead that delegates to role agents.",
                   frozenset()),
    "finding_authority": ("analysis", "Finding authority",
                          "Who decides a finding's status and severity: the model or the "
                          "deterministic gate.", frozenset()),
    "max_agent_steps": ("analysis", "Steps per turn",
                        "Model steps one agent turn may take; 0 means no limit.", frozenset()),
    "team_role_max_steps": ("analysis", "Steps per team role",
                            "Steps every team role may take per task; empty keeps each role's "
                            "own limit.", frozenset()),
    "max_run_minutes": ("analysis", "Time limit per run",
                        "Minutes one analysis turn may run; 0 needs a spend ceiling.",
                        frozenset()),
    "repeat_call_limit": ("analysis", "Repeated call limit",
                          "Identical tool calls allowed in a turn before they are blocked.",
                          frozenset({_A})),
    "loop_stall_limit": ("analysis", "Stall limit",
                         "Steps without progress before a turn ends.", frozenset({_A})),
    "tool_result_max_chars": ("analysis", "Tool result shown to the model",
                              "Most characters of one tool result put in the model's context.",
                              frozenset({_A})),
    "preload_queries": ("analysis", "Preloaded tool queries",
                        "Tool searches run at the start of an investigation.", frozenset({_A})),
    "cost_aware_tool_loading": ("analysis", "Load tools by intent",
                                "Load only the tools the message needs instead of the broad "
                                "preload.", frozenset({_A})),
    "intent_tool_budget": ("analysis", "Tools per intent",
                           "Most tools loaded for one detected intent.", frozenset({_A})),
    "static_analysis_timeout_s": ("analysis", "Static pass deadline",
                                  "Seconds the offline static pass may spend on one target.",
                                  frozenset({_A})),
    "static_analysis_max_memory_mb": ("analysis", "Static pass memory cap",
                                      "Memory cap of the static pass process, in MB (0: none).",
                                      frozenset({_A})),
    "static_analysis_max_parallel": ("analysis", "Static passes at once",
                                     "How many offline static passes run at the same time.",
                                     frozenset({_A, _R})),
    # -- tools (MCP servers)
    "tool_call_timeout": ("tools", "Tool call timeout",
                          "Seconds one MCP tool call may take.", frozenset()),
    "tool_output_max_chars": ("tools", "Tool output cap",
                              "Most characters kept from one tool output.", frozenset()),
    "tool_breaker_threshold": ("tools", "Failures before a server pauses",
                               "Consecutive failures that open a server's circuit breaker.",
                               frozenset({_A})),
    "tool_breaker_cooldown": ("tools", "Breaker cool-down",
                              "Seconds a paused server waits before the next attempt.",
                              frozenset({_A})),
    # -- reports
    "analyst_name": ("reports", "Analyst name",
                     "Printed in the report next to your decisions on findings.", frozenset()),
    "report_use_llm_enrichment": ("reports", "Model-written narrative",
                                  "Add a model-written paragraph to the deterministic report.",
                                  frozenset()),
    "retention_days": ("reports", "Project retention",
                       "Days after the last update before a project is hidden; 0 keeps "
                       "everything.", frozenset({_R})),
    "backup_retention_count": ("reports", "Backups kept",
                               "Pre-migration database backups kept.", frozenset({_A})),
    # -- access
    "auth_required": ("access", "Require authentication",
                      "Protect the API with the access token or a signed-in session.",
                      frozenset({_R})),
    "auth_trust_localhost": ("access", "Trust loopback",
                             "Let local processes reach the API without a credential "
                             "(workstation only).", frozenset({_R})),
    "identity_provider": ("access", "Identity provider",
                          "local for one analyst; oidc_bearer for a shared install.",
                          frozenset({_R})),
    "oidc_issuer": ("access", "OIDC issuer", "Issuer URL of the identity provider.",
                    frozenset({_A})),
    "oidc_audience": ("access", "OIDC audience", "Audience a bearer token must carry.",
                      frozenset({_A})),
    "oidc_jwks_url": ("access", "OIDC key set URL",
                      "Where the provider's signing keys are; empty discovers it.",
                      frozenset({_A})),
    "oidc_roles_claim": ("access", "OIDC roles claim",
                         "Claim holding the caller's groups, dotted for nested.",
                         frozenset({_A})),
    "oidc_role_map": ("access", "OIDC role map", "Provider groups mapped to ReTrace roles.",
                      frozenset({_A})),
    "oidc_default_role": ("access", "OIDC default role",
                          "Role for a caller whose groups map to nothing; empty grants nothing.",
                          frozenset({_A})),
    "oidc_jwks_ttl_s": ("access", "OIDC key cache lifetime",
                        "Seconds a fetched key set is trusted before it is fetched again.",
                        frozenset({_A})),
    "cors_allow_origins": ("access", "Allowed browser origins",
                           "Extra origins allowed to call the API; empty is same-origin only.",
                           frozenset({_R})),
    "allowed_hosts": ("access", "Allowed host names",
                      "Extra names a browser may use to reach ReTrace (reverse proxy, tunnel).",
                      frozenset()),
    "rate_limit_per_minute": ("access", "Requests per minute",
                              "Per-client API requests per minute; 0 disables the limit.",
                              frozenset({_A})),
    "workspace_dir": ("access", "Workspace folder",
                      "Where uploaded samples are kept, relative to the state folder or "
                      "absolute.", frozenset({_A})),
    "allow_outside_workspace": ("access", "Allow files outside the workspace",
                                "Reach any file except a deny-list; prefer external roots.",
                                frozenset()),
    "external_roots": ("access", "External roots",
                       "Absolute folders, besides the workspace, whose files may be analysed.",
                       frozenset()),
    # -- advanced
    "max_upload_bytes": ("advanced", "Largest upload", "Largest single upload, in bytes.",
                         frozenset()),
    "max_artifacts_per_project": ("advanced", "Files per project",
                                  "Most files one project may hold.", frozenset()),
    "max_project_bytes": ("advanced", "Bytes per project",
                          "Most bytes one project may hold on disk.", frozenset()),
    "min_free_disk_bytes": ("advanced", "Free disk kept",
                            "Headroom an upload may not eat into, in bytes.", frozenset()),
    "log_format": ("advanced", "Log format", "text for a terminal, json for a log collector.",
                   frozenset({_R})),
    "verbose": ("advanced", "Verbose logging", "Log at DEBUG, with full tool arguments.",
                frozenset({_R})),
    "log_level": ("advanced", "Log level", "Log level when verbose logging is off.",
                  frozenset({_R})),
    "api_docs": ("advanced", "Interactive API pages",
                 "Serve /docs and /redoc (development only; unauthenticated).",
                 frozenset({_R, _A})),
    "neo4j_enabled": ("advanced", "Neo4j mirror", "Mirror the evidence graph into Neo4j.",
                      frozenset({_A})),
    "neo4j_uri": ("advanced", "Neo4j URI", "Bolt URI of the Neo4j server.", frozenset({_A})),
    "neo4j_user": ("advanced", "Neo4j user", "User name for Neo4j; the password is a secret.",
                   frozenset({_A})),
    "neo4j_database": ("advanced", "Neo4j database", "Database name in Neo4j.",
                       frozenset({_A})),
    "host": ("advanced", "Listen address", "Address the web server binds to.",
             frozenset({_R})),
    "port": ("advanced", "Port", "Port the web server listens on.", frozenset({_R})),
    "reload": ("advanced", "Auto-reload", "Reload the server when code changes (development).",
               frozenset({_R, _A})),
    "knowledge_dir": ("advanced", "Knowledge folder",
                      "Folder of reference documents for consult_methodology.",
                      frozenset({_R, _A})),
    "ui_lang": ("advanced", "Language", "ReTrace is English only.", frozenset({_A})),
}


def _field_type(annotation: Any) -> tuple[str, list[str] | None, bool]:
    """(type, enum values, nullable) of a field annotation, as the schema states it."""
    import typing

    nullable = False
    args = typing.get_args(annotation)
    if typing.get_origin(annotation) in (typing.Union, getattr(__import__("types"), "UnionType",
                                                                 None)) and type(None) in args:
        nullable = True
        annotation = next(a for a in args if a is not type(None))
    if typing.get_origin(annotation) is Literal:
        return "str", [str(a) for a in typing.get_args(annotation)], nullable
    if annotation is bool:
        return "bool", None, nullable
    if annotation is int:
        return "int", None, nullable
    if annotation is float:
        return "float", None, nullable
    if annotation == list[str]:
        return "list", None, nullable
    if annotation == dict[str, str]:
        return "dict", None, nullable
    return "str", None, nullable


def _bounds(field_info: Any) -> tuple[Any, Any]:
    low = high = None
    for m in field_info.metadata:
        if hasattr(m, "ge"):
            low = m.ge
        if hasattr(m, "le"):
            high = m.le
    return low, high


#: The fields the deployment profile's hardening and the run bound can force
#: (`Settings._harden_for_profile`, `Settings._bound_runs`).
PROFILE_FORCED = frozenset({"auth_required", "auth_trust_localhost", "allow_outside_workspace",
                            "safety_mode", "allow_unisolated_execution", "allow_unbounded_runs",
                            "local_model_hosts", "operating_profile", "max_run_minutes"})


def env_var_for(field: str, environ: dict[str, str] | None = None) -> str:
    """The environment variable that sets `field` in this process, or "" (REFORGE_<FIELD>, or a
    historical alias)."""
    env = os.environ if environ is None else environ
    key = f"REFORGE_{field.upper()}"
    if key in env:
        return key
    for alias, name in _ENV_ALIASES.items():
        if name == field and alias in env:
            return alias
    return ""


def field_sources(effective: Settings, config_dir: Path,
                  environ: dict[str, str] | None = None) -> dict[str, str]:
    """Where each field's value comes from: `env` (a REFORGE_* variable), `profile` (forced by
    the deployment profile's hardening or the run bound, whatever was configured), `file` (the
    settings file) or `default`. Read fresh from the file; an unreadable file counts as empty
    here (the start-up already refused it)."""
    try:
        path = Path(config_dir) / SETTINGS_FILENAME
        file_values = read_settings_file(path) if settings_file_present(path) else {}
    except SettingsFileUnreadable:
        file_values = {}
    env_values, _problems = env_overrides(environ)
    defaults = Settings.model_construct().model_dump(mode="json")
    configured = {**defaults,
                  **{k: v for k, v in file_values.items() if k in Settings.model_fields},
                  **env_values}
    token = _QUIET.set(True)
    try:
        hardened = Settings(**configured).model_dump(mode="json")
    except Exception:  # noqa: BLE001 - a candidate that does not validate: no profile claim
        hardened = None
    finally:
        _QUIET.reset(token)
    out: dict[str, str] = {}
    current = effective.model_dump(mode="json")
    for field in Settings.model_fields:
        if env_var_for(field, environ) and field in env_values:
            out[field] = "env"
        elif (field in PROFILE_FORCED and hardened is not None
              and hardened.get(field) != _configured_json(field, configured.get(field))
              and current.get(field) == hardened.get(field)):
            out[field] = "profile"
        elif field in file_values:
            out[field] = "file"
        else:
            out[field] = "default"
    return out


def _configured_json(field: str, value: Any) -> Any:
    """A configured value as the validated object would state it, before any hardening."""
    if field == "local_model_hosts":
        return normalise_model_hosts(value)[0]
    return json.loads(json.dumps(value, default=str))


def value_relaxes(field: str, value: Any, than: Any) -> bool:
    """Whether `value` for `field` lets ReTrace do more, or send more off the machine, than
    `than`: the safety settings (`_relaxes`), plus the settings whose widening the Settings view
    marks and the preview asks a confirmation for."""
    if field in SAFETY_SETTINGS:
        return _relaxes(field, value, than)
    if field == "allow_unisolated_execution":
        return bool(value) and not bool(than)
    if field == "deployment_profile":
        return value == "workstation" and than != "workstation"
    if field == "local_model_hosts":
        before = set(than or [])
        return any(v not in before for v in (value or []))
    if field == "api_docs":
        return bool(value) and not bool(than)
    if field == "llm_provider":
        cloud = {"anthropic", "openrouter", "auto"}
        return value in cloud and than not in cloud
    if field == "finding_authority":
        # The model, not the deterministic engine, decides a finding's status and severity.
        return value == "llm" and than != "llm"
    if field == "retention_days":
        # Client data kept longer: 0 keeps it forever.
        try:
            new, old = int(value), int(than)
        except (TypeError, ValueError):
            return True
        if old == 0:
            return False
        return new == 0 or new > old
    if field == "log_level":
        return value == "DEBUG" and than != "DEBUG"
    if field in ("verbose", "report_use_llm_enrichment"):
        return bool(value) and not bool(than)
    return False


def schema(effective: Settings, config_dir: Path,
           environ: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """`GET /api/settings/schema`: one entry per field, in group order. `relaxes`: the value in
    force is more permissive than the shipped default (`value_relaxes`). `writable`: the API
    accepts a change (not `API_READ_ONLY`, and not set by the environment). A value that looks
    like a credential (written by hand into the file or the environment: the writer refuses
    them) is never shown: `value` is None and `withheld` is True."""
    defaults = Settings.model_construct().model_dump(mode="json")
    current = effective.model_dump(mode="json")
    sources = field_sources(effective, config_dir, environ)
    withheld = set(secret_shaped_keys(current))
    rows: list[dict[str, Any]] = []
    for field, info in Settings.model_fields.items():
        group, label, help_line, flags = FIELD_META[field]
        kind, enum, nullable = _field_type(info.annotation)
        low, high = _bounds(info)
        row: dict[str, Any] = {
            "key": field, "group": group, "label": label, "help": help_line,
            "type": kind, "default": defaults[field], "value": current[field],
            "source": sources[field],
            "relaxes": value_relaxes(field, current[field], defaults[field]),
            "restart": _R in flags, "advanced": _A in flags,
            "writable": field not in API_READ_ONLY and sources[field] != "env",
        }
        if enum is not None:
            row["enum"] = enum
        if low is not None:
            row["min"] = low
        if high is not None:
            row["max"] = high
        if nullable:
            row["nullable"] = True
        # The variable that sets it: the one in use when the environment sets it (a historical
        # alias included), else the one that would.
        row["env_var"] = env_var_for(field, environ) or f"REFORGE_{field.upper()}"
        if field in withheld:
            row["value"], row["withheld"] = None, True
        rows.append(row)
    order = {g: i for i, g in enumerate(GROUPS)}
    rows.sort(key=lambda r: order[r["group"]])
    return rows
