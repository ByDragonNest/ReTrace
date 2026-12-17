# ADR 0001 — Typed layered configuration; never write the source tree

**Status:** implemented (P0-S1, P0-S2) · **Date:** 2026-10-13 · **Closes:** P0-2, P0-3, P0-4

## Context
`reforge/config.py` is both the schema and the storage of configuration. `persist_to_file()`
regex-rewrites it when a setting changes in the UI; `_migrate_secrets_out_of_source()` rewrites it
at import. `SECRETS_FILE` is pinned to the **source** root, so importing the package generates an
auth token and writes it into the source tree — reproduced in a clean checkout. On a read-only
install the write fails inside a bare `except: pass`, so a fresh token is minted on every start
and the previous one silently stops working. Shipped defaults (`SAFETY_MODE="autonomous"`,
`ALLOW_OUTSIDE_WORKSPACE=True`, `AUTH_TRUST_LOCALHOST=True`) are fail-open and contradict both the
comment above them and the README.

## Decision
1. Precedence: **safe defaults → config file → environment → secret provider (keychain/vault) →
   audited admin override**. Later layers win; every layer is typed and validated at load.
2. The application **never writes inside its own source tree**. All mutable state, including
   secrets and derived indexes, lives under `STATE_ROOT`.
3. Secrets are never written to source, reports, logs or project payloads, and never appear in a
   URL. The `?token=` query parameter is removed.
4. Defaults are **fail-closed**. Relaxing a safety default is an explicit, audited operator action,
   and the resolved posture is reported at startup and in `/api/.../status`.
5. `reforge/config.py` keeps its module-level names as a compatibility facade over the typed
   object, so the ~40 modules that read `config.X` do not all change at once.

## Consequences
Immutable application images and read-only installs work. Upgrades no longer overwrite customer
settings. Tests can assert the source tree is unchanged. Cost: a migration for existing installs
that have a secrets file at the old location (handled by read-old / write-new), and one
breaking change — the shipped `SAFETY_MODE` default moves to `assisted`, which will prompt for
approval where it previously did not. Documented in the changelog.

## Alternatives rejected
*Keep source-as-config* — incompatible with packaging, immutable deployment and upgrades.
*Environment variables only* — no validation, poor ergonomics for ~40 settings, secrets end up in
process listings.

## Implementation notes (2026-10-13)

Delivered in `reforge/settings.py` (typed model, layering, profile hardening) with
`reforge/config.py` reduced to a compatibility facade. Decisions taken while implementing:

- **The legacy block is migrated, not honoured.** `reforge/config.py` keeps its `USER SETTINGS`
  literals, read once by `settings.read_legacy_block()` via `ast` — parsed, never imported or
  executed — on an install that has no `settings.json` yet. A later mismatch is reported at
  startup by `config.legacy_drift()`, so editing the dead block cannot silently do nothing.
- **Safety settings never migrate** (`settings.NEVER_MIGRATED`). An install running
  `autonomous` with no confinement must not keep that posture across the upgrade whose purpose is
  to close it. The operator re-grants explicitly. This is the slice's one deliberate breaking
  change.
- **Profile hardening lives in the model**, as a pydantic `model_validator(mode="after")` with
  `validate_assignment=True`, so it also re-runs on a later assignment. There is exactly one place
  where "is this allowed in this profile" is decided and no call site can bypass it.
- **Validation happens before assignment.** `apply_runtime()` builds and validates a candidate and
  only then replaces the live object. An earlier draft validated in place, which left a rejected
  value applied when the constructor raised — caught by
  `test_an_invalid_runtime_change_leaves_the_running_settings_untouched`.
- **The legacy `require_approval` toggle can only tighten.** A stale `{"require_approval": false}`
  from an older client is logged and ignored; disabling the gate now requires asking for
  `safety_mode="autonomous"` by name.
- **`?token=` is a bootstrap, not a credential channel.** `GET /` accepts it once, exchanges it
  for an `HttpOnly`/`SameSite=Strict`/`Max-Age` cookie and 303-redirects to a clean URL. The API
  middleware no longer reads the query string at all. This also fixed a latent bug: nothing had
  ever *set* the cookie the middleware read, so remote browser use broke after the first request.
  *Superseded 2026-12-14 (owner decision):* `GET /?token=` no longer signs in at all; it answers a
  page explaining the one-time sign-in link (`?login=`, single-use, 10 minutes, printed on stdout
  at start, from `retrace login` or from `POST /api/auth/sign-in-code`) and sets no cookie, since
  a permanent token in a URL reaches browser history, proxy logs and `Referer` headers.

## Amendment (batch 27, 2026-12-17): configuration out of the source tree

**Context.** Decision 2 put every mutable file under `STATE_ROOT`, and `STATE_ROOT` is the source
checkout when ReTrace runs from one without `REFORGE_STATE_DIR`. So `settings.json` and
`.reforge_secrets.json` sat in a folder git tracks, kept out of commits by `.gitignore` alone;
the repository has twice been re-created from a folder that had lost that file. `config.py` still
carried the `USER SETTINGS` block of literals (read by `read_legacy_block`, drift reported by
`legacy_drift`), a file people edit, commit and paste.

**Decision.**

1. **A config directory, separate from the state directory.** `settings.json` and the secrets
   store live in `CONFIG_DIR`: `REFORGE_CONFIG_DIR`, else `REFORGE_STATE_DIR`, else the per-user
   folder, *even for a source checkout*. The folder is 0700 and both files 0600. The state (the
   database, projects, audit trail, harness token) stays where decision 2 put it.
2. **`config.py` is code only.** The legacy block, `read_legacy_block`, `legacy_drift`, the
   automatic move of typed keys and the legacy migration are removed. Defaults live in one place,
   the `Settings` field defaults. The effective configuration of an install without a
   `settings.json` is unchanged except `llm_provider`, whose default is now `local` (what the
   legacy block gave every such install), and `local_api_key`, which is a secret now.
3. **One-time move.** At import, before either file is read, `config_move` moves an older
   install's files from the state directory into the config directory: copied to a 0600
   temporary file, linked into place without replacing anything, the folder fsynced, the
   original removed. When both copies exist, the config directory's is kept and the other is named
   in a warning. A symbolic link is never followed. A read-only source leaves a copy and a warning.
   An unreadable source stops the start (starting without it would mint a new token and drop the
   keys). Concurrent starts are serialised by the store's lock. Contents are never logged. The
   older "read the old secrets path, write the new one" fallback is gone: the move is the only
   migration.
4. **A closed list of provider keys.** `anthropic_api_key`, `openrouter_api_key`,
   `local_api_key`: the environment variable wins, then the store. The API reports
   `{set, source}` and nothing else. The masked tails are removed, because a fragment narrows a
   brute force and identifies a key across logs. Writes go through the existing atomic, locked
   store (`auth.secrets_lock`, `auth.atomic_write_json`). `PUT /api/secrets/{name}` is
   `settings:write`, session-only. The audit records the name and the outcome. The connection
   test sends no target data and goes through the egress gateway with purpose `server_probe`.
   The access token and `neo4j_password` stay in the store but are not in the API's list.
5. **`settings.json` never holds a secret.** The writer refuses a value that matches a known key
   shape, or that the outbound redaction would change, in any field and anywhere inside a list or
   an object. The refusal names the field, never the value. The API also refuses the fields that
   widen access, paths or egress (`API_READ_ONLY`) and the fields an environment variable sets.
6. **A commit guard, opt-in and read-only to ReTrace.** `.githooks/pre-commit` (POSIX sh) refuses
   staged secrets stores, settings files, databases, `.env*`, `*.pem`, `*.key`, the harness token,
   and added lines shaped like a known credential. `scripts/install_git_hooks.sh` sets
   `core.hooksPath .githooks`. ReTrace only reads that value (Settings, Security section, and a
   start-up warning). It never writes git configuration.

**Consequences.** A source checkout no longer holds anything a user configured, so `git add -A`
cannot publish a key even with `.gitignore` gone. Backups must include the config directory as
well as the state directory (`retrace check` names both). An install that relied on `auto`
through a `settings.json` without `llm_provider` now resolves to `local` and must name its cloud
provider. A store already present in the per-user folder takes precedence over a checkout's copy,
which is left in place with a warning.

**Not changed.** The harness token stays in the state directory (`servers/retrace_mcp.py` finds
it there), and is refused by the commit guard. Moving it to the config directory is a follow-up.
