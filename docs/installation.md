# ReTrace — installation and operation

Covers the **`workstation` profile** — one analyst, one machine, no external services — which is
how ReTrace is meant to be run. The **`team` profile**, a shared install for a few analysts, is the
same install with a harder posture and is described under [Shared install](#shared-install-the-team-profile).

There is no third profile. ReTrace is a tool for a single analyst and small teams; see
[What was cut](target-architecture.md#what-was-cut) for what that decision ruled out.

## Requirements

| | |
|---|---|
| Python | 3.10 or later (CI covers 3.10 and 3.12 on Linux; the Windows CI job is suspended since 2026-10-14, see `.github/workflows/ci.yml`) |
| OS | Linux, macOS or Windows. PE analysis, x64dbg, Procmon and Frida are Windows-first |
| Disk | the install is a few MB; plan for uploaded samples — the default project quota is 20 GiB |
| Network | **none required.** No telemetry, no licence check, no outbound call unless you enable one |

## Install

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install retrace                                     # or: pip install ./retrace-0.1.0-py3-none-any.whl
retrace
```

The wheel is self-contained: it carries the web UI, the prompts, the playbooks, a default MCP
catalogue and the bundled MCP servers that catalogue points at (installed as `servers/` next to
the `reforge` package), and runs from any working directory. The servers' own optional
dependencies are not in the wheel: `pip install -r requirements-servers.txt` from a source
checkout, or install the ones you need by hand.

From a source checkout:

```bash
pip install -e ".[all,dev]"
python -m reforge
```

Optional features are extras, all lazily imported — the application starts and runs without any
of them, with that one feature unavailable:

| Extra | Enables |
|---|---|
| `cloud` | Anthropic provider |
| `local` | OpenAI-compatible / Ollama provider |
| `reports` | DOCX and PDF export |
| `knowledge` | PDF ingestion for `consult_methodology` |
| `neo4j` | optional Neo4j mirror of the Evidence Graph |
| `oidc` | OIDC bearer-token validation (identity on a shared install) |

The bundled MCP servers' optional dependencies are not an extra: they are listed in
`requirements-servers.txt`.

`angr` (for the reachability server) goes in its own virtualenv — see `requirements-angr.txt`.
It is ~1 GB with tightly pinned transitive dependencies and will fight anything it shares an
environment with.

## Where state lives

Everything mutable — project database, projects, sessions, jobs, uploaded samples, the audit
trail and derived caches — lives in the state directory. The settings file and the secrets store
live in the config directory instead (next chapter), which is never the source tree. The state
directory is chosen in this order:

1. `REFORGE_STATE_DIR`, when it is set;
2. the source checkout itself, when ReTrace runs from one (a folder holding `pyproject.toml` and
   `reforge/`), so an existing checkout keeps its data where it is;
3. otherwise (an installed package) a per-user folder: `~/Library/Application Support/ReTrace` on
   macOS, `%LOCALAPPDATA%\ReTrace` on Windows, `$XDG_DATA_HOME/retrace` (or
   `~/.local/share/retrace`) elsewhere. The external harness's MCP server
   (`servers/retrace_mcp.py`) follows the same rule to find its token.

`retrace check` prints the one in use. To choose it yourself:

```bash
export REFORGE_STATE_DIR=~/.local/share/retrace     # Windows: %LOCALAPPDATA%\ReTrace
retrace
```

A folder ReTrace creates for this is marked with a `.retrace-state` file. Folders ReTrace creates
there are 0700, and the database (with its `-wal`/`-shm` files and `reforge.db.backup-*` copies),
the audit trail and the project, job and session records are 0600, whatever the umask. At start,
in a state directory that is evidently ReTrace's (it carries `.retrace-state` or a `reforge.db`,
and is not your home folder), ReTrace narrows to owner-only any of its own files and folders an
earlier version left readable by others. It also narrows the default `workspace/` folder, but not
the samples in it, and logs once. Links are never followed, and nothing else in the folder is
touched.

**Upgrading an installed package from a version that kept state beside the code:** ReTrace no
longer reads state from the installation folder (site-packages). If it finds `reforge.db`,
`projects/` or similar entries there, it logs `STATE NOT IN USE` at start with both paths. Stop
ReTrace, move those entries into the state directory it names, and start again; or set
`REFORGE_STATE_DIR` to the old folder to keep using it. Nothing is moved automatically.

**Code folders.** At start ReTrace checks that no other account can change its code: every folder
and file in `reforge/` and `servers/`, and the folders above them. If something there is writable
by others and no folder above it keeps other accounts out (as a 0700 home subfolder does), a
workstation logs a SECURITY warning and the `team` profile refuses to start.

```
$REFORGE_STATE_DIR/
├── .retrace-state           # marks a state folder ReTrace created
├── reforge.db               # project database, 0600
├── audit/audit.jsonl        # audit trail, 0600
├── projects/ sessions/ jobs/
├── library/                 # the analyst library: skills and custom roles, with versions
├── mcp.servers.json         # your MCP catalogue (its env entries can hold credentials)
├── workspace/<project>/artifacts/   # uploaded samples, 0600, never executable
└── cache/                   # derived indexes, safe to delete
```

ReTrace never writes inside its own installation directory. The test suite asserts it
(`tests/test_packaging_and_state.py`), so a read-only or signed install works.

## Configuration: settings and keys

ReTrace keeps its configuration and credentials in the **config directory**:

| file | holds | mode |
|---|---|---|
| `settings.json` | the settings you changed (only those; never the defaults) | 0600 |
| `.reforge_secrets.json` | the access token and the provider keys | 0600 |
| `.reforge_harness_token` | the external harness's token (`servers/retrace_mcp.py`) | 0600 |

The config directory is chosen in this order:

1. `REFORGE_CONFIG_DIR`, when it is set;
2. `REFORGE_STATE_DIR`, when it is set (one folder for everything, as before);
3. otherwise the per-user folder: `~/Library/Application Support/ReTrace` on macOS,
   `%LOCALAPPDATA%\ReTrace` on Windows, `$XDG_DATA_HOME/retrace` (or `~/.local/share/retrace`)
   elsewhere. **This holds for a source checkout too**: a checkout keeps its database and
   projects where they are, but its settings and keys live outside it, where `git add` cannot
   reach them.

The files are 0600, whatever the umask. A folder ReTrace creates is 0700 and carries a
`.retrace-config` marker; ReTrace narrows only a folder it created (or a state folder it
created), and warns about a wider mode on one you made. `retrace check` prints the config
directory in use; so does the log at start, and the Settings view's Security section.

ReTrace **refuses to start** when:

* the config directory, the secrets store or `settings.json` belongs to another account, or the
  folder can be written by its group or by others;
* the secrets store or `settings.json` is a symbolic link (put the real file there, 0600);
* the config directory is inside a git work tree, inside the workspace, or inside the state
  directory. A config directory equal to `REFORGE_STATE_DIR` is allowed (one folder for
  everything). `REFORGE_CONFIG_DIR_ALLOW_ANYWHERE=1` lifts the location rule; ownership and
  modes are always checked. (If your home folder itself is a git work tree, such as a dotfiles
  repository, set `REFORGE_CONFIG_DIR` to a folder outside it.)

For a source checkout without `REFORGE_STATE_DIR`, the checkout still holds the **state**:
`reforge.db` (project fingerprint keys, client data, the audit trail), `mcp.servers.json` (its
`env` entries can hold credentials), `library/` and `projects/`. `.gitignore` and the commit guard
keep them out of commits; set `REFORGE_STATE_DIR` to move them out of the checkout too.

`reforge/config.py` is code only. It holds no value you can edit: no defaults (those are the
field defaults of the `Settings` model in `reforge/settings.py`), no keys, no block to migrate.
A change to it is a change to ReTrace, never to your install.

### Where a value comes from

Each setting is read from these layers; a later layer wins:

1. the default (`Settings` in `reforge/settings.py`);
2. `settings.json` in the config directory;
3. a `REFORGE_<FIELD>` environment variable (for example `REFORGE_MAX_AGENT_STEPS=40`);
4. the deployment profile: `team` forces the settings it hardens, whatever the layers below say.

`GET /api/settings/schema` (and the Settings view built on it) shows, for every setting, its
group, label, help, type, bounds or choices, default, value in force, and **source**: `default`,
`file`, `env` or `profile`. A setting the environment sets cannot be changed from the browser
(change the variable); one the profile forces shows the forced value and why.

Settings that widen access, paths or egress (`auth_*`, `identity_provider`, `oidc_*`,
`cors_allow_origins`, `allowed_hosts`, `rate_limit_per_minute`, `host`, `port`, `reload`,
`api_docs`, `workspace_dir`, `allow_outside_workspace`, `external_roots`, `knowledge_dir`,
`neo4j_*`) are read-only through the API: set them in `settings.json`, the environment, or with
`retrace config set`, from a shell on the machine. Everything else can be changed from the
Settings view, which first asks `POST /api/settings/preview` what the change does (which values
move, which of them relax the posture, what takes effect only after a restart) and writes
nothing until you save.

A change that **relaxes** the posture (a safer `safety_mode` given up, a cloud provider or role
binding, `finding_authority` toward `llm`, a longer or unlimited `retention_days`, `log_level`
DEBUG, `verbose`, `report_use_llm_enrichment` turned on, and the other safety settings) is applied
only when the request carries `"confirm_relaxation": true`: the Settings view asks you first.
Without it the server answers 409 with the code `relaxation_unconfirmed` and the list of keys
(`"relaxed"`), and writes nothing. `unmanifested_risk_floor` can only be raised through the API;
lower it with `retrace config set`. Moving `llm_provider` from `auto` to `local` is a tightening.

`GET /api/settings` shows `local_base_url` without any `user:password@` part, and
`retrace config show` does the same for `neo4j_uri` and `oidc_jwks_url` and replaces any value
shaped like a credential with `null`, listing it under `_withheld`.

### Provider keys

Three keys, and only these: `anthropic_api_key`, `openrouter_api_key`, `local_api_key` (a bearer
token for a local or lab model server that wants one). Each is read from, in order:

1. its environment variable: `ANTHROPIC_API_KEY`, `OPENROUTER_API_KEY`,
   `REFORGE_LOCAL_API_KEY` (the environment wins);
2. the secrets store, `.reforge_secrets.json` in the config directory.

Set a key in the Settings view (`PUT /api/secrets/{name}`, administrator only, from a signed-in
browser or with the access token; loopback trust and the external harness are refused). The
value is checked (no whitespace, printable ASCII, at most 512 characters, an Anthropic key is not
accepted as the OpenRouter one and the reverse), written atomically under the store's lock, and
put in force at once. ReTrace never shows a key back, not even its last characters: the API
answers `{set, source}` for each name (`source` is `store`, `env` or none), the audit trail
records the name and the outcome only, and the log never holds a value. **Test** makes one request
that carries no project data (Anthropic: the model list; OpenRouter: the key's own record; local:
the server's model list) through the egress gateway, with purpose `server_probe`; it is recorded in
the egress ledger and refused where the operating profile refuses the provider (a cloud key under
`local_only`). A local key is not sent over plain `http` to a host other than this machine (the
test answers "refused: the key would travel unencrypted to a non-local host"; use `https` for a
lab server). The answer is `{ok, detail}`, built from the HTTP status, never from what the
provider sent.

A key you replace or delete stays known to the log redaction until ReTrace restarts, so an old
value that turns up in a tool's output is still masked.

When no local key is set, the local provider sends the placeholder `ollama`, which local servers
ignore.

`settings.json` never holds a secret. The writer (the Settings view, `retrace config set`, a
persisted API change) refuses any value that looks like one: a known key shape, a URL with
`user:password@`, `token=`, a bearer header, a long hex or base64 run, in any field and anywhere
inside a list or an object. The refusal names the field, never the value. A `settings.json` that
already holds such a value (written by hand) is read, and the log names the field so you can move
the value to the store and rotate the key.

### Moving an older install's files (once, at start)

Up to batch 26 the store, `settings.json` and the harness token lived in the state directory,
which for a source checkout is the checkout itself. When the config directory is the
**default** one (neither `REFORGE_CONFIG_DIR` nor `REFORGE_STATE_DIR` is set), ReTrace moves them
into it at its first start:

* a file in the old folder, when the config directory has none, is copied into a temporary file
  there (0600, fsynced), linked into place without replacing anything, then the original is
  removed. The log names both paths, never the content;
* **two secrets stores**: the provider keys and `neo4j_password` that the config directory's
  store lacks are copied into it; a key it already has is never overwritten, and its access
  token is kept. When nothing in the old store differs from the new one, the old store is
  removed; otherwise it stays, and the warning names the keys that differ. Check them, then
  delete the old store;
* **two settings files** (or two harness tokens): the config directory's copy is kept and used;
  the old one is left alone and named in a warning. (An empty file in the config directory counts
  as none.)
* a **symbolic link** at the old path is never followed: the log says to move the real file
  yourself (0600) or to set `REFORGE_CONFIG_DIR` to the folder that holds it;
* an old folder that cannot be written (read-only): the file is copied, the original stays, and
  the log says to remove it;
* an old file that exists but cannot be read (permissions, not a regular file, implausibly large)
  stops the start with one line naming the file: starting without it would mint a new access
  token and lose the provider keys.

When you set `REFORGE_CONFIG_DIR` or `REFORGE_STATE_DIR`, **nothing is moved**: you chose the
folder, and ReTrace does not fill it from elsewhere. Move the files yourself.

Two ReTrace processes starting at once take turns on the store's lock; when an older ReTrace is
still running on the old store, the start waits for its lock (5 seconds) and then refuses.

**Left behind.** At every start ReTrace looks for a secrets store (or its lock), a
`settings.json` and a harness token at the source checkout (when it runs from one) and in the
state directory, outside the config directory, whatever the environment says. It never reads
them; it lists their paths in the log, in `retrace check` ("left behind") and in Settings →
Security (`leftovers` in `GET /api/settings/security`). Move what you need into the config
directory (or set it again in Settings), then delete them.

### The commit guard

A source checkout ships git hooks in `.githooks/` (POSIX `sh`, nothing to install):
`pre-commit`, `pre-merge-commit` (a merge that commits by itself) and `pre-push`. They refuse
the secrets store, a `settings.json`, an `mcp.servers.json`, `servers_state.json`, a database
(`*.db*`, `*.sqlite*`), ReTrace's state folders at the top of the checkout (`projects/`,
`sessions/`, `jobs/`, `workspace/`, `uploads/`, `audit/`, `library/`), an `.env*`, `*.pem` or
`*.key` file, the harness token, or added content shaped like a known credential (Anthropic,
OpenRouter, OpenAI, Hugging Face, GitHub, GitLab, Slack, AWS, Google, Stripe, private-key
blocks, JSON Web Tokens). The commit hooks read what is staged, never your working tree; the push
hook checks every commit about to leave, so a key added in one commit and removed in the next is
still refused. They read file names literally and ignore diff text conversions, and print the
path, the kind and the line numbers, never the value. Git never runs a hook from a repository by
itself, so turn them on once per clone:

```bash
sh scripts/install_git_hooks.sh        # sets core.hooksPath .githooks in this clone
```

The script names any hook already in `.git/hooks` that git will stop running once
`core.hooksPath` points to `.githooks`. The only way past the guard is git's own `--no-verify`.
The guard lives in each clone and is lost when a repository is re-created from a copy: on the
remote, turn on **GitHub secret scanning with push protection**, the one control that survives
that. ReTrace reads `core.hooksPath` to show
whether the guard is on (Settings → Security, and a warning at start when it is off); it never
changes your git configuration. To turn it off: `git config --unset core.hooksPath`.

## First start

```
Profile: workstation | safety=assisted (approval gate ON) | workspace=… | external paths=False
Auth enabled. The access token (…x7Qd) is in <config dir>/.reforge_secrets.json (key 'auth_token');
REFORGE_TOKEN overrides it. To sign a browser in, open the one-time link printed on the
terminal, or run `retrace login` for a new one.
Harness token (for servers/retrace_mcp.py) is in <config dir>/.reforge_harness_token.

  Sign in to ReTrace (one-time link, valid 10 minutes):
    http://127.0.0.1:8000/?login=1764…
  Run `retrace login` for a new one.
```

Neither token is ever logged in full: the banner shows the access token's last four characters
(to tell two tokens apart), and you read the token itself from the file the line names. The sign-in
link is the one deliberate exception to "secrets are never logged", and a
narrow one: it is printed once, with `print`, never through the logger, so it is not in the log,
the support bundle or the audit trail. Standard output is not private, though: uvicorn's access
log goes there too, so a service manager (launchd, systemd/journald), `docker logs` or
`>file 2>&1` would store it. `REFORGE_SIGN_IN_LINK` decides:

| `REFORGE_SIGN_IN_LINK` | startup sign-in link |
|---|---|
| `tty` (default) | printed only when standard output is a terminal; otherwise a line (no code) says to run `retrace login` |
| `always` | always printed; your output capture then holds a live code for up to 10 minutes |
| `never` | never printed; use `retrace login` |

Any other value counts as `never`. The link carries a single-use code (not the access token)
that expires after 10 minutes and stops working when ReTrace restarts. Whoever opens it first
gets a browser session, so treat the terminal like the token file.

**`?token=` links no longer sign in** (since 2026-12-14). `http://host:8000/?token=<access token>`
used to exchange the permanent token for a session; a token in a URL ends up in browser history,
proxy logs and `Referer` headers, so it now answers a page explaining the one-time link, and sets
no cookie. If you opened such a link with your real token, remove it from your browser history
and replace the token (`retrace rotate-token`, below). Scripts and the CLI keep sending the token
in the `X-Reforge-Token` header, which is unchanged.

**Replacing the access token.** `retrace rotate-token` writes a new token to
`<config dir>/.reforge_secrets.json` (key `auth_token`) and prints where it is, never the value:
read it from that file, as on the first start. The file is rewritten atomically (a temporary
file created 0600, fsynced, renamed over it) and the provider keys and other secrets in it are
kept. Every write of the store (a rotation, a provider key saved from Settings) holds one lock,
in the process and on the config directory, so two writers never interleave. Run with `sudo` in a
state directory you own, the file keeps your ownership instead of becoming root's. A ReTrace
that is already running keeps accepting the old token until you **restart** it; the restart also
signs every browser out (sessions live in memory), so run `retrace login` afterwards. A ReTrace
started with `REFORGE_TOKEN` in its own environment keeps that token whatever the file says. Sign-in
links made with the old token stop working wherever the new one is in force: they are keyed with
it. The rotation is in the audit trail (`auth.token_rotated`), without the value. It is refused
while `REFORGE_TOKEN` is set in the shell you run it from: change the variable instead.

A store that exists but cannot be read (not JSON, not a regular file) is never replaced by an
empty one: ReTrace refuses to start until you fix or move it. An empty file counts as no store.
(An older install's store next to the source is moved into the config directory at start; see
"Moving an older install's files".)

The store's lock is a file of its own, `<config dir>/.reforge_secrets.json.lock` (mode 0600,
owned by the account that runs ReTrace; a link, or one another account owns, is refused). A
writer waits at most 5 seconds for it: past that, `rotate-token` and the live route refuse (the
route answers 503) and saving a provider key logs an error; nothing is written half-way. Saving
settings from the browser no longer blocks the server while it waits.

**Upgrading** (batch 13): a secrets store that exists but cannot be used, because it is not
valid JSON, is not a regular file, or cannot be read by your account (for example one left
root-owned by an earlier `sudo` run), now stops ReTrace at start, and `retrace rotate-token` and
`retrace check` with it, instead of being silently replaced. Fix the file (`chown` it back to
yourself, mode 0600) or move it aside, then start again.

To rotate a running server without a restart, `POST /api/auth/rotate-token` with the current
token in the `X-Reforge-Token` header (the same rule as `POST /api/auth/sign-in-code`: a
signed-in tab, loopback trust, the harness token and an identity provider's users are refused).
In one step it writes the file the same way, swaps the token in memory, revokes every browser
session and forgets used sign-in codes, then answers where the new token is stored. A request
admitted with the old token just before the swap can no longer mint a sign-in link (401), open
event streams admitted by the old token or by a revoked session close within one keepalive
interval (also at sign-out), and the old token stays masked by redaction for the life of the
process. The new token is **not** in the answer: you read it from the file on the ReTrace machine.
So whoever rotates because the old token leaked cuts off the holder of the leaked copy, who cannot
follow the rotation by calling the route; at worst they force you to read the file again. The
harness token is a separate credential and neither command changes it
(`retrace harness-token rotate` replaces it).

From the ReTrace machine, `retrace rotate-token --live` makes that call for you: it talks to
the configured `host` and `port` (or `--host`/`--port`) with stdlib `http.client`, over
**loopback only**. `localhost` and a wildcard bind (`0.0.0.0`, `::`) are reached as 127.0.0.1 or
::1; any other address or name is refused without connecting, so the token never crosses the
network. Before it sends the token, the peer on that port must prove that it holds it: on the
same TCP connection the CLI asks `GET /api/auth/hello?n=<random 128-bit hex>` and checks, in
constant time, that the answer is `HMAC-SHA256(token, "retrace-hello-v2|" + n + "|" +
<address>:<port>)`. The server binds the proof to the local address of the socket that accepted
the connection; the CLI checks it against the address it connected to (after the loopback mapping
above; IPv6 written compressed in brackets on both sides). What that guarantees, precisely: the
token is sent only to a process that can produce a proof under the token for the very
address and port the CLI dialled, on the connection it dialled. A process holding that port
without the token (another local user's, while ReTrace is stopped) cannot; nor can one that
relays the connection to a real ReTrace listening on another address or port, because that
ReTrace's proof names its own address. A ReTrace holding another token (another state directory,
`REFORGE_TOKEN` in its environment) or an older ReTrace without the route fails the check too. In
every such case the token is not sent and nothing is rotated. What it does not cover: a process
that already holds the token (it can compute the proof, but then it has nothing to steal), or
one able to share the exact address and port with ReTrace itself (the operating system refuses a
second listener there unless both opt into port sharing). The token then goes only on that same
connection: if the server closes it after the proof, the CLI stops rather than reconnect.
`/api/auth/hello` answers without a credential only to a loopback client; from any other address
it needs the usual credentials, so a shared deployment publishes no proof oracle. It is
rate-limited like any unauthenticated request, and its proof is under its own context, so it opens
nothing else.

The command prints where the new token is and how many browser sessions were signed out, never a
token, and strips control and terminal escape characters from anything the server says. Exit
statuses: 0 rotated; 2 not rotated (the peer did not prove itself, the server refused: 401, or 403
`session_required` with loopback trust on, 503 `secrets_busy`, which means try again, 429, ...);
3 the connection could not be opened, nothing rotated; 4 **outcome unknown**: the rotation request
was sent but its answer was lost (a timeout, a reset). In that last case the server may already
have rotated the token and signed every browser out, so do not rotate the file: check first (run
the command again, or look for `auth.token_rotated` in the audit trail). One 15-second deadline
covers the whole exchange, so a peer sending its answer a byte at a time cannot hold the command.
`--fallback-to-file` rotates the file only, exactly like `retrace rotate-token` (restart to
apply), and only when the connection itself could not be opened (status 3): never once a peer
accepted the connection, since the file and a running server would then disagree. `--live` is a
flag, not the default, so that plain `rotate-token` does what it always did whatever happens to
listen on the port.

**Signing in on the workstation.** Open the sign-in link once, in the tab you will work in. The
server starts a **browser session**: your browser gets an `HttpOnly`, `SameSite=Strict` cookie
holding a random session id (never the access token), and the tab receives the session's check
value, which it keeps in its `sessionStorage` and sends with every API call. The session ends
after 12 hours, when ReTrace restarts, or at `POST /api/session/logout`. When the link has
expired, or the session has, run `retrace login` (add `--open` to open it in your default
browser) for a fresh link; it works against a running ReTrace that uses the same state directory
or the same `REFORGE_TOKEN` and was started before the link was made. From any machine with the
access token, `POST /api/auth/sign-in-code` with the `X-Reforge-Token` header returns
`{"url": ..., "expires_in_s": 600}`: a fresh link for another browser, without a restart. Only
the token can call it: not a signed-in tab (script injected into the page could otherwise keep
minting links that outlive a sign-out), loopback trust or the harness token. A tab you open by typing the address is not signed in (it has no
check value); open the link in it, or use the tab you signed in. The **Sign out** button (bottom
right, shown while the tab is signed in) ends the session on the server.

A valid, unused link always signs in, and redirects to `/` so the code leaves the address bar
and history (the answer also carries `Referrer-Policy: no-referrer` and `Cache-Control:
no-store`). A used, expired or wrong code gets one page for all three ("expired or was already
used", with how to get a new link). Refused attempts (those, and any `?token=`) are counted per
client address, and every local process shares `127.0.0.1`: past ten a minute a refused attempt
answers `429`, but a valid link still works. Refusals are audited (`session.sign_in`, outcome
`refused`; never the code), at most five entries a minute, the next entry counting the rest.
Used codes are remembered until they expire, at most 10,000 of them; past that, new links are
refused (`503`) until older ones expire. Uvicorn's access log replaces the whole query of `/`
with `?<redacted>`; the access loggers of gunicorn or hypercorn, if you front ReTrace with one,
are not covered. Sessions and used codes live in the ReTrace process's memory, so running it
with several workers or processes behind one address is unsupported. At most 64 sessions are
kept (the oldest is dropped); only a sign-in creates one. `GET /` with the access token in the
`X-Reforge-Token` header no longer starts a session: that caller keeps full rights through its
header, and a session whose check value could never reach a page would only push yours out.

**What changed for the workstation analyst (owner decision Q1).** Loopback trust
(`auth_trust_localhost=true`, the workstation default) still lets a browser on this machine use
ReTrace without signing in: projects, analysis, chat, findings and reports work as before. Five
things now need a signed-in tab (or the `X-Reforge-Token` header): **changing settings**
(`POST /api/settings`), **granting or denying an approval** (`POST /api/approve`, which includes
leaving static mode), **deleting a project** (and the retention purge), **the raw export**
(the unredacted dump), and **reviewing a finding** (`POST /api/projects/{pid}/findings/{fid}/review`:
accept, reject, reopen, apply or dismiss a model dispute, remove a wrongly cited evidence id; W3-2).
A review is signed with your name in the report and settles the finding's verdict, so a local
process that only reaches the port must not be able to make one. Without a session they answer `403 session_required`, and the UI shows a
banner saying how to sign in from the moment the page loads. The session cookie alone is not
enough for them either: browsers send a `127.0.0.1` cookie to every port on the machine, so a
program listening on another local port that your browser visits receives it; without the tab's
check value it gets only what loopback trust gives. Loading the page from loopback no longer
hands out a session: before, any local process could `curl /` and receive the access token in the
cookie. Making the raw export session-only stops a local process from taking the unredacted
**dump**; it does not keep project data from one: under loopback trust a local process still
reads the findings, strings, evidence and graph through the ordinary read routes (an accepted
residual of keeping loopback trust for reads). `retrace config set` writes `settings.json` directly, not through the API, and is
unaffected. Enabling or disabling MCP servers, reading the audit trail, sharing projects and
writing custom playbooks still work under loopback trust (owner decision).

**Authentication off** (`auth_required=false`) means anyone who can reach the port has full
rights, the session-only acts included; there is no credential to ask for.

When loopback is **not** trusted (the `team` profile forces that, and you can set
`auth_trust_localhost=false` on a workstation you share with other local processes or users),
the sign-in link, `retrace login` or `POST /api/auth/sign-in-code` (with the access token) is how
a browser gets any credential at all.
Either way it is the session that authenticates afterwards, so tightening the setting later will
not break a tab that is already open.

Automation uses the `X-Reforge-Token` header; the API does not accept a token in the query string.

The startup banner is the whole security posture. If a line surprises you, the configuration is
wrong — see `README.md` → *Shipped posture*.

## Command line

The `retrace` console script is the whole automation surface besides the API:

| command | what it does |
|---|---|
| `retrace` / `retrace serve [--host H] [--port P]` | start the API and the SPA |
| `retrace config show` | the effective settings as JSON, and for each provider key whether it is set and where from (never a value) |
| `retrace config set KEY VALUE` | validate one setting through the same model the server uses and persist it to `settings.json` in the config directory |
| `retrace check` | import the app and report profile, state directory, config directory, settings file and route count — the thing to run after an upgrade |
| `retrace login [--open]` | print (and open) a one-time browser sign-in link (a single-use code, not the token) |
| `retrace harness-token [path\|rotate]` | print where the external harness's token is, or replace it; never prints the token |
| `retrace rotate-token` | replace the access token in the secrets store (atomic, 0600, other secrets kept); never prints it; restart ReTrace to apply |
| `retrace rotate-token --live [--host H] [--port P] [--fallback-to-file]` | ask the ReTrace running on this machine to rotate now (loopback only; the server must first prove it holds the token; signs every browser out); never prints a token; exit 4 means outcome unknown |

`config set` refuses a value the server would refuse, writes that one key and nothing else, and
never accepts a secret (those go in the secrets store). It never touches the source tree. The
value it prints is the effective one after the file and the environment are read again; when the
`team` profile or an environment variable overrides it, it says so. The Settings UI saves the same
way: only the keys you changed, never the defaults, the values the profile forces or the values
that come from the environment.

## Settings that cannot be read

**A `settings.json` that cannot be parsed stops ReTrace.** A trailing comma, a file that is not a
JSON object, a directory or a dangling symlink where the file should be, or a file ReTrace cannot
read: the process exits with status 1 and one line, and nothing of the file's content:

```
ReTrace refuses to start: the settings file /srv/retrace/settings.json cannot be parsed (line 1, column 23: Illegal trailing comma before end of object). Correct the file, or move it aside to start from the shipped defaults, then start ReTrace again.
```

**A single value that cannot be read fails closed.** A security setting whose value is unreadable
(a typo in the file or in a `REFORGE_*` variable) takes its most restrictive value, never the
shipped default and never the value of a lower layer:

| setting | falls back to |
|---|---|
| `deployment_profile` | `team` |
| `operating_profile` | `local_only` |
| `safety_mode` | `safe` |
| `unmanifested_risk_floor` | `write_or_patch` |
| `auth_required` / `auth_trust_localhost` | `true` / `false` |
| `allow_outside_workspace` / `allow_unisolated_execution` | `false` / `false` |
| `approval_timeout_minutes` | `5` |
| `cors_allow_origins` / `external_roots` | none |
| `allowed_hosts` | none |
| `openrouter_data_policy` | `zdr` |
| `llm_provider` | `none` (no model; deterministic analysis still runs) |
| `oidc_audience` / `oidc_roles_claim` / `oidc_role_map` / `oidc_default_role` | empty: bearer tokens are refused until the audience is set |
| `oidc_jwks_ttl_s` | `30` (a withdrawn signing key is trusted for the shortest time) |

Any other setting whose environment value is unreadable takes the value in `settings.json`, then
its default, with a warning in the log. An unreadable `retention_days` means **no** retention
policy is applied until it is corrected (the log says so); expiry is never guessed. When anything
could not be read, the settings that would relax the posture are not applied either (`autonomous`,
paths outside the workspace, loopback trust, a lower unmanifested floor, extra CORS origins and
extra `external_roots`): a configuration read in part does not apply a partial relaxation. The
retired profile name `enterprise` is read as `team`.

**Recovering a misspelt workstation profile.** `deployment_profile: "workstaton"` comes up as
`team`, which has no local operator: every API call answers 401 and the log names the field. Fix
the value in `settings.json` (or the `REFORGE_DEPLOYMENT_PROFILE` variable) and restart, or run
`retrace config set deployment_profile workstation`, which writes only that key.

## Host names

ReTrace answers only requests whose `Host` names it: `127.0.0.1`, `[::1]` and `localhost` on its
port (or with no port), the configured `host` unless it is `0.0.0.0` or `::`, the IP address a
connection arrived on, the hosts of `cors_allow_origins`, and the names in `allowed_hosts`.
Anything else gets 421; this is what stops a DNS-rebinding web page from reading the API through
your browser. Behind a reverse proxy or a tunnel, add its name:
`retrace config set allowed_hosts '["retrace.example.com"]'` (`name:port` allows one port only).
An SSH or Docker forward to another local port is listed the same way: `localhost:9000`. Loopback
trust (`auth_trust_localhost`) applies only to a loopback `Host` (127.0.0.1, [::1], localhost),
never to any other listed name.

## Shared install (the `team` profile)

Same package, same command, one setting:

```bash
retrace config set deployment_profile team
```

It is not a scale switch — the store, the job registry and the code path are identical. It forces
six values and **can only tighten them**; `validate_assignment` re-runs the check, so a field set
afterwards cannot loosen the posture back:

| forced | from | why |
|---|---|---|
| `auth_required=true` | either | a shared install has more than one caller |
| `auth_trust_localhost=false` | `true` | "came from loopback" stops identifying anyone when several people reach the same box |
| `allow_outside_workspace=false` | either | one analyst's path escape is everyone's |
| `safety_mode=assisted` | `autonomous` | an unattended agent on shared work needs a human in the loop |
| `allow_unisolated_execution=false` | `true` | running a client's binary in the process that serves everyone else is not a tradeoff |
| `operating_profile=hybrid` | `frontier` | no binary and no full decompilation leaves the machine on one person's decision |

The startup log names every value it overrode, so a posture you did not expect is visible rather
than silent. Switching from `team` back to `workstation` in the Settings UI keeps the team-forced
values in the running process; the looser workstation posture applies from the next start.

**Projects from before ownership existed.** A project created before projects had owners has an
empty `owner`. On `team` it is visible only to principals holding `project:share` (security
manager, administrator) until one of them assigns an owner; analysts do not see it until then. The
project list shows `owner: ""` for those. To assign one:

```bash
curl -X POST https://retrace.example/api/v1/projects/<pid>/owner \
     -H "Authorization: Bearer <token>" -H "Content-Type: application/json" \
     -d '{"owner": "<subject>"}'
```

`<subject>` is the identity provider's subject for that person exactly as `GET /api/whoami`
reports it to them (`subject`), not their name or e-mail. Only an ownerless project can be
assigned (an owned one answers 409; there is no transfer), and each assignment is in the audit
trail as `project.owner_assigned`. The workstation profile is unchanged: an ownerless project stays
visible to anyone who can read projects.

What you still have to provide: an OIDC issuer and this API's audience
(`identity_provider=oidc_bearer`, `oidc_issuer`, `oidc_audience`; `pip install 'retrace[oidc]'`)
— with no audience every bearer token is refused, on any profile, because one would otherwise
accept tokens the issuer signed for any application. Groups in the roles claim grant a role only
through `oidc_role_map` (`{"sec-team": "security_manager"}`); an unmapped group grants nothing,
even one spelled like a ReTrace role, so a provider that already emits `analyst` needs
`{"analyst": "analyst"}`. The issuer's signing keys (JWKS, and the discovery document when
`oidc_jwks_url` is not set) are cached per process. A fetched key set is trusted for
`oidc_jwks_ttl_s` seconds from the fetch (default 300, i.e. 5 minutes; 30 to 3600; an unreadable
value falls back to 30), so a key the provider withdraws is still accepted for up to that long
after the last fetch that saw it. Revoking a key that is already cached needs a refetch, and
nothing tells ReTrace a key was withdrawn: the lifetime is the bound. Lower it (for example
`retrace config set oidc_jwks_ttl_s 60`) when a withdrawn key must stop working sooner; each
issuer's key set is then fetched once per that interval. A shorter lifetime also shortens how
long bearer authentication survives an identity-provider outage: once the cached set expires and
the JWKS endpoint cannot be reached, every bearer request is answered 503 until it can. Changing
it drops the cached keys at once. The discovered `jwks_uri` keeps its own 5-minute cache. A token whose key is not in the cached set (a newly published key)
triggers at most one refresh per 30 seconds per issuer; until a refresh finds the key, the token
is refused (401). After any failed fetch (unreachable, timeout, a body that is not a key set),
the provider is not contacted for 5 seconds: requests that need a fetch get 503 meanwhile, while
tokens signed with a key in a still-valid cached set keep working. Fetches run in a small pool of
worker threads (4) separate from the event loop; when all are busy, a request that needs one gets
503 instead of waiting. On the team profile, a discovered `jwks_uri` must be https on the issuer's
host (set `oidc_jwks_url` explicitly otherwise). An explicit `oidc_jwks_url` must be https too
on the team profile, but may be on any host: providers often publish their keys on a host other
than the issuer's, and the explicit value is your deliberate choice. `retrace config set` refuses
an http value (or switching to `team` over one) with an error naming the setting; a value that
reaches the settings file another way is dropped at load with a warning (bearer verification
then falls back to discovery), and checked again before any key fetch. The workstation profile
accepts http (a local test provider). **Upgrading** (batch 13): a team install whose settings file
sets an http `oidc_jwks_url` now drops that value at start (a warning names it), and bearer
verification falls back to discovery from the issuer, which must then publish an https
`jwks_uri` on its own host; set an https `oidc_jwks_url` before upgrading. Changing the OIDC settings in a running process drops the
cached keys and discovery results at once; keys are cached per issuer and URL in any case. And a backup of the state directory — see
[Where state lives](#where-state-lives). What you do
**not** have to provide: a database server, a queue, or a reverse proxy. SQLite with optimistic
locking handles a handful of analysts; the limit is concurrent *writers*, and the symptom when you
reach it is write contention, not data loss.

Run it on a machine the team already trusts with client binaries — the same reasoning as the RE VM
in the README's isolation section. ReTrace does not isolate dynamic analysis from its own host.

## Safety modes, analysis modes and running the target

Two settings decide whether a tool call that runs the target (`dynamic_execution`: x64dbg
`DebugRun` and the break-and-inspect tools, Frida, `fuzz__triage_crash`) goes ahead:

- the **project's analysis mode** (`auto`, `static`, `dynamic`). It is set with the mode pills
  above the chat, which call `POST /api/projects/{pid}/mode`: the change is audited
  (`project.mode`) and announced to every open tab. A chat message cannot change it (an
  `/api/message` naming another mode gets HTTP 409). Switching to `static` needs `analysis:run`
  and applies to the next tool call, and it denies every open approval card for a call that
  would run the target; leaving `static` also needs `approval:grant`, waits for a running turn to
  end, and the SPA asks for confirmation first. The audit record is written before the change
  takes effect, and a change that cannot be saved is rolled back. A stored mode outside the three
  values reads as `static`.
  **On the `workstation` profile `approval:grant` needs the analyst's session (owner decision
  Q1).** A local caller admitted by loopback trust alone, or presenting a session cookie
  without the signed-in tab's check value, is the local operator without `approval:grant`,
  `settings:write`, `project:delete`, `raw:export` and `finding:review`: it cannot leave static
  mode, answer an approval card, change the settings, delete a project, take the raw export or
  review a finding (`403 session_required`). A signed-in tab (the one-time sign-in link, `retrace login`) or the
  `X-Reforge-Token` header can. The external harness has its own token
  and never holds the permission. This stops a process that only reaches the port; one that runs
  as you and reads `.reforge_secrets.json` holds your token and is you, so keep an agent
  harness from reading the state directory (see *External agent harness* below). The audit
  record and the mode event in every open tab still make every switch visible. On the `team`
  profile, with authentication on and loopback not trusted, it is a check per person.
  A project in `static` mode **never runs the target**: every call whose resolved class is
  `dynamic_execution` is refused with a fixed message, whatever the safety mode, the role, the
  model provider or the caller (the agent, a team role, a server route, a background job). There
  is no approval prompt to accept; switch the project to `dynamic` or `auto` to run it. A static
  project also refuses a tool nobody reviewed unless it resolves to `safe_read`: one from a server
  with no manifest, or one its server's manifest does not declare. Such a tool could run the
  target under a name no heuristic recognises (`run_command`, `start_process`). Refusals appear in
  the investigation log as refusals, not as operator denials, and do not advance the workflow.
  In static mode those tools are not offered to the model either, and `search_tools` says why.
  Writes (`write_or_patch`, such as a Ghidra rename or comment) are annotation, not execution,
  and behave as in the other modes. In team mode the lead may still delegate to the `dynamic`
  role, which can read state and say what runtime check would confirm a hypothesis; the
  `delegate` tool's description, the project status, the role's brief and its result all say
  that running the target is refused.
  An external harness (Claude Code through `retrace_mcp`) runs its own MCP servers, so ReTrace
  cannot stop it; in a static project ReTrace refuses to record such a run as evidence (HTTP 409,
  `static_mode`) and logs the attempt. A posted tool name must be letters, digits, `_` and `-`
  (or `manual:<label>` for pasted output), so a case or whitespace variant cannot slip past.
  Pasted output (`manual:<label>`) is refused outright in a static project; elsewhere its label
  may not contain `__` or name a server (`manual:x64dbg_args` is refused), it is stored with a
  `pasted` flag, and it never counts as runtime evidence or as dynamic work in the workflow. In a
  static project, debugger reads a harness posts do not count as dynamic work either.
- the **safety mode** (`safety_mode`): `safe` asks before every non-read call, `assisted` before
  running, writing, network and sensitive reads, `autonomous` asks before nothing **except**
  running the target while no VM isolates it. Today no execution target offers a VM
  (`execution.targets()`), so in every safety mode a `dynamic_execution` call asks, and its
  approval card says the target will run unisolated on this machine and names the binary in its
  own field. With a VM target, `autonomous` runs it without asking. After three denials of
  running the target in one turn, ReTrace stops asking and refuses further runs until the next
  message. The card shows the SHA-256 of the file that will run and, when the file carries one,
  its code-signing identity (Mach-O identifier and team id of the slice this machine runs, or the
  Authenticode signer's name), read by ReTrace from the file itself and labelled unverified:
  anyone can sign with any name. The file is the one the tool's manifest declares
  (`run_file_arg`: fuzz's `binary`, frida's `target`); when ReTrace cannot tell which file a call
  runs (a debugger runs what is loaded in it; frida attaching to a PID) the card says so and
  shows no hash. If the file, or a path the call names, changes while the card is open, the
  approved call is not run. After eight denials of any kind in one turn ReTrace stops asking
  until the next message.
- **runtime plans** (ADR 0008, `assisted` mode only): before a runtime check of one open lead
  in x64dbg, the model can propose one plan (`propose_runtime_plan`) instead of asking call by
  call. An open lead is a recorded finding that is not REJECTED and not CONFIRMED_DYNAMIC: a
  CONFIRMED_STATIC finding counts as open, since a HIGH one still needs its runtime check. One
  card shows the lead, the model's hypothesis (unverified), the file and its SHA-256, every
  breakpoint (at most 8 addresses or `module!api`), every memory read (at most 8 expressions, each
  at most 4096 bytes, usable any number of times), the x64dbg tools from a closed list
  (`BreakAtApiAndInspect`, `BreakAndInspect`, `ReadCallArguments`, `ReadStringSmart`,
  `MemoryRead`, `DebugRun`, `WaitForBreak`, `GetCallStack`), the run budget (default 3, at most
  5) and, once for all its runs, that the target runs unisolated. It also says what the plan
  reads beyond its read list: `ReadCallArguments` and the two Break tools read the call's
  arguments and the strings they point to, and `GetCallStack` reads the whole stack. A run is
  bounded in number, not in the code the target executes: the Break tools wait at most 90 s for
  their breakpoint, and `DebugRun` resumes the target until it stops or is paused.
  Where the deployment refuses to run the target, a plan with a run tool is refused before any
  card; a plan that only reads is not.
  The operator approves, denies or approves with a note, and can narrow the plan first (lower
  the runs, drop breakpoints, reads or tools); nothing can widen it
  (`POST /api/projects/{pid}/plans/{plan_id}`, `approval:grant`, which the harness and a
  loopback caller without the analyst's session do not have; a widening request is a 422). The
  card waits no longer than the plan lives, and a decision that arrives after the plan's
  15 minutes decides nothing.
  While it is active, an x64dbg call runs without its own card only when the role that proposed
  the plan makes it, its tool is in the plan, it carries only that tool's own arguments
  (`keep_breakpoint` is not one), its addresses and read sizes are inside the plan, the target
  gate passes and the debuggee is the plan's file (for a run, on a reading taken just before
  it), and, for a run, the budget is not spent. The call then runs with the plan's own form of
  its address or API, exactly as approved. Any other call asks as before. Writes (memory,
  registers, patches), network calls and anything that spawns a file are never covered by a
  plan; they keep the approval their mode requires.
  A plan ends when a run is asked for with the budget spent (after the last run, reads stay
  covered), after 15 minutes or at the end of the turn (whichever is first), when the role that
  proposed it returns to the lead, on **Revoke** (`POST .../plans/{plan_id}/revoke`), when the
  project is switched to static, when a card for a call outside it goes unanswered, or when the
  gate sees another file or no debuggee. When the run budget was spent by then, the record says
  `budget`. With x64dbg in a VM (no hash) a plan binds to the file's name (Unicode NFC, ASCII
  letters compared without case; a name with a control or format character cannot bind) and, when
  x64dbg reports it, the file's size; the card says "file matched by name only, hash not
  verified", and a call on a file of another name is refused and ends the plan. A library target
  gets no plan: x64dbg's main image is its host process, so nothing binds the plan to the
  project's file, and each call asks on its own. Plans live in memory only
  (`GET /api/projects/{pid}/plans`); each finished plan is recorded in the investigation log,
  the report's Appendix E and the raw export's "Runtime plans", with the calls made under it,
  and the audit records the decision with the plan's hash, the note's HMAC and what was
  narrowed (counts and tool names only). A plan confirms nothing. `safe` and `autonomous` have
  no plans: nothing changes there.
- the **approval timeout** (`approval_timeout_minutes`, default 30, 1 to 1440): a card nobody
  answers in that time expires and its call is **not run**. The model is told to record the
  hypothesis with the runtime check that would confirm it (`missing_validation_steps`, shown in
  the report as "Still to validate"), and ReTrace asks nothing else in that turn: nobody is
  there to answer. An unreadable value falls back to 5 minutes.
- **project paths**: a tool argument the model chooses may not name another project's workspace
  directory or anything in it (its uploads, artifacts, evidence), nor the workspace root or a
  directory above it. Such a call is refused before any approval is asked, whatever the argument
  name: nested lists, dictionary keys and every word or line of a command are resolved against
  the workspace, ReTrace's working directory and the server's own `cwd`. An argument the tool
  does not declare is refused too, and so are arguments too many or too deeply nested to check.
  Frida may attach only to a PID whose program ReTrace reads as this project's (attach by name
  is refused), and its process list leaves out other projects' processes. The project's own
  target is always usable, even when the analyst set it to a file another project uploaded.

| project mode | safe | assisted | autonomous, no VM (today) | autonomous, VM |
|---|---|---|---|---|
| `static` | refused | refused | refused | refused |
| `auto` / `dynamic` | asks | asks (or once for an approved runtime plan) | asks | runs |

A shared install (`team` profile, `allow_unisolated_execution=false`) refuses unisolated
execution outright, before any of this.

**Pausing for a reload.** A model's `wait_for_reload` with `kind=process_ended` (also the kind
when it gives none) is checked with the debugger before the turn pauses: x64dbg's `x64dbg_state`
reporting the process running or paused refuses the pause; `no_debuggee` (two probes agree that
x64dbg has nothing loaded, and no thread is listed) or `terminated` (from `x64dbg_wait_for_exit`
or a breakpoint wait that saw the process end) confirms it; a timeout or an `unknown` state is
never an exit (the first such claim in a turn is refused, the next one pauses and the chat says
the exit was not confirmed). ReTrace's own check never asks for approval. `x64dbg_state` and
`x64dbg_wait_for_exit` are `safe_read` tools (they return the state, the process id, the main
image and where it stopped, `cip` and `csp`, but no register file and no debuggee memory), so
ReTrace reads `x64dbg_state` itself in every safety mode, without an approval card. Where a
deployment's policy gates that read anyway, the check is skipped rather than asking, and the
only deterministic check is the model's own `x64dbg_state` or `x64dbg_wait_for_exit` result,
read since the debugger last acted. `kind=operator_action` (relaunch with new input, a GUI step)
pauses without a check.

### Runtime inputs

A target that exits or idles before the code under test usually wants an input: more arguments,
a data file beside the executable. Running it again with the same inputs does the same thing, so
ReTrace lets the dynamic role supply them and keeps track of what was tried.

- **Command line.** `SetDebuggeeCommandLine` sets the debuggee's command line while x64dbg is
  paused before the entry (after File > Open or Ctrl+F2). It writes the debuggee's memory, so it
  is a `write_or_patch` call: it asks on its own card in `assisted` and `safe` (not in
  `autonomous`), the card lists the arguments exactly as they will be sent (you approve the
  payload as written), and it is never inside a runtime plan. How the target splits the line into arguments is up
  to x64dbg and the target's own parser. The audit keeps the argument count, the length and a
  SHA-256, not the text. A command line counts only for the process it was set in: after a
  restart, set it again. Every run's approval card shows the input set it will run with.
- **Staged files.** `stage_input_file` writes one file into the project's run folder
  (`<workspace>/<project>/run/`), beside the run copy x64dbg and Frida start. The content is text
  (16384 characters, CRLF unless `line_endings=lf`), hex (16384 bytes) or a copy of an uploaded
  artifact (4 MiB); at most 16 files and 16 MiB per project. It refuses executables and files
  the shell or an interpreter acts on (by extension, such as `.scf`, `.library-ms`, `.reg`,
  `.inf`, `.py`, and by content), files a framework reads on its own (`qt.conf`, `desktop.ini`,
  `autorun.inf`, `sitecustomize.py`, `usercustomize.py`), Windows device names, the target's own
  names, any DLL the target imports, names starting with the run copy's full name and a dot
  (`<program>.exe.local`, `.exe.manifest`, `.exe.config`), the program's name without its
  extension followed by a loader suffix (`.manifest`, `.local`, `.config`, `.runtimeconfig.json`,
  `.deps.json`, `.dll.config`, the `.vshost` forms: they change how it loads; a data file named
  after the program, such as `<program>.ini` or `<program>.dat`, is allowed) and files in the
  folder that ReTrace did not stage. Each file is written to a private temporary file and
  renamed, mode 0600. In `assisted` and `safe` each stage asks on a card that previews the
  content (masked where it looks like a secret); `autonomous` asks no card, and removing a file
  never does. The content is kept as an evidence record a finding can cite as the input a run
  used; it is never tool evidence about the target (it grounds no claim and settles no ledger
  item). It never appears in the audit log or the investigation log, which keep the name, size and
  SHA-256. Staged files survive the run copy being remade; when the project target changes,
  everything recorded about inputs is cleared. A cloud model is offered `stage_input_file` from
  its first x64dbg or Frida call, a local model once a run ended before its breakpoint.
- **Same PC or another machine.** When x64dbg runs on this machine and debugs the run copy, a
  staged file is where the target looks for it; note that the target then runs from inside
  ReTrace's state folder (`<workspace>/<project>/run/`). When it debugs the target from another
  folder,
  ReTrace says so and gives the run copy's full path to open in x64dbg (File > Open); the Runtime
  inputs panel shows it too. When x64dbg runs on another machine (or a VM), ReTrace cannot put the
  file there: the model asks the operator to download it from the Runtime inputs panel, copy it
  beside the target and restart the target (Ctrl+F2). The download is served only while the file
  still has the size and SHA-256 ReTrace staged; otherwise it answers 409 `changed_on_disk`.
- **Inputs tried.** Every run records its input set (`I-` and eight hex digits: the command line
  and the staged files' names and hashes) and what happened, per ledger item. The same set missing
  the same breakpoint twice is refused a third time, before any card. A new set counts as
  progress on a pause streak, up to 6 new sets per role until runtime evidence arrives. Only
  runtime evidence or an outcome you set resets the streak and that count; a model's own ledger
  outcome does not.
- **Foreign breakpoints.** x64dbg keeps breakpoints across sessions. After the model's
  `x64dbg_state`, ReTrace names by address the enabled breakpoints that this project did not set;
  `DisableBreakpoints` disables them on a card that lists each address with its module. Disabled,
  not deleted: you can enable them again in x64dbg's Breakpoints tab.

## Local model (Ollama or any OpenAI-compatible server)

ReTrace talks to a local model through the OpenAI-compatible API, which needs the `local` extra
in **the interpreter that runs ReTrace** (the SDK is not a core dependency, because the product
must install and run with no model at all):

```bash
pip install "retrace[local]"
```

`retrace check` says whether the provider is ready, and if not, exactly what is missing — the SDK,
the server, or the model. With Ollama:

```bash
ollama serve
```

```bash
ollama pull qwen3:8b
```

then set `llm_provider=local`, `local_model=qwen3:8b` and leave `local_base_url` at
`http://127.0.0.1:11434/v1` (the Settings panel or `retrace config set`). A server that wants a
bearer token gets `local_api_key` from the secrets store (or `REFORGE_LOCAL_API_KEY`); without
one, ReTrace sends the placeholder `ollama`, which most local servers ignore.

**Context window (`local_num_ctx`, default 16384).** A local agent step is about 4,500 tokens
and grows with the investigation, so the window the server really uses matters: a prompt longer
than it is truncated, and the model silently loses the start of the conversation. Ollama's
OpenAI-compatible endpoint (`/v1`) ignores any per-request context size, and Ollama's own default
is small (4,096 tokens on a 16 GB Mac). So on the first call ReTrace asks the server
`GET /api/version`; when it is Ollama, every request goes to Ollama's native `/api/chat` with
`options.num_ctx` set to `local_num_ctx` (same tools, same model, same temperature). On the
native API `top_p` is the one in the model's Modelfile and `local_keep_alive` (default 30 minutes)
always applies, so the model stays loaded between steps; older Ollama releases filled in
`top_p=1.0` on `/v1` and dropped `keep_alive` there, so on those the sampling moves to the
model's own defaults. Other
OpenAI-compatible servers (llama.cpp, LM Studio, vLLM) keep the `/v1` path; set their context on
the server itself (for example `llama-server -c 16384`).

After the first call per model ReTrace reads the served context from Ollama's `GET /api/ps`
(`context_length`). If it is lower than `local_num_ctx`, the log has a warning, `/api/status`
reports it (`llm_context`, and `llm_error` for the banner) and the banner says what to do:

- restart Ollama with `OLLAMA_CONTEXT_LENGTH` set to the same value, e.g.
  `OLLAMA_CONTEXT_LENGTH=16384 ollama serve`; for the macOS app,
  `launchctl setenv OLLAMA_CONTEXT_LENGTH 16384`, then quit and reopen Ollama;
- or lower `local_num_ctx` to what is served;
- if the served value is the model's own maximum, pick a model with a longer context instead.

The warning clears by itself once the served context matches (ReTrace looks again every two
minutes while it is short). If Ollama is reachable only through `/v1` (a proxy that exposes
nothing else), ReTrace recognises Ollama by its answers, cannot set or read the context, and says
so: set `OLLAMA_CONTEXT_LENGTH` on the server. The probes (`/api/version`, `/api/ps`, and
`/api/show` when the served context is short) carry no project data; they pass the same gate as
the model requests and appear in the egress ledger with purpose `server_probe`. Like the model
requests, they carry `local_api_key` as a bearer token, to the configured host only (no redirect
is followed). They are not part of the model call's accounting (attempts, cost, model time). The
served context is also in the provider's `served_context()`, which an evaluation run records. A larger window
costs memory: on a 16 GB machine `qwen3:8b` at 16,384 tokens fits; if Ollama starts spilling to
the CPU, lower `local_num_ctx` rather than accept truncation silently.

**What the model is sent of a long investigation.** The project keeps every tool output whole
(the history, and each output as an evidence record); the model is sent a view of it sized to its
context: the context the server serves (or `local_num_ctx`) for a local model,
`cloud_context_tokens` (default 200,000) for a cloud one, less a reserve for the reply. Text is
counted at 3 characters a token for a local model (4 for a cloud one); when the provider reports
how many tokens a request really was, a denser rate it shows is used from then on. One tool
result is cut at 15 % of that, never above `tool_result_max_chars` (6,000 characters by default;
so at 16,384 tokens nothing changes, at 4,096 a result is cut at about 2,000). A cut result ends
with a line from ReTrace saying where it stopped. Until the request reaches half the context
nothing else changes. Past that, older tool results are sent as stubs: the frame, its evidence
id and the first line, with a note that `read_evidence` reads it again. The newest results (a
quarter of the context) stay whole, a team lead's role results are never shortened, and the
operator's request, a role's brief and the static baseline are never removed. If the stubs are not enough, whole old steps (a model turn and its
results together) are left out, and a working memory at the end lists what was left out, the
Procmon trace ids loaded, the target, the sinks to trace and the findings recorded with their
evidence ids. `read_evidence(id, offset, length, grep)` is offered once something was cut or
shortened; it reads the stored output of this project only (a role reads artifact-derived output,
Procmon or tshark, only within its `artifacts:` scope), at most one result's cap per call, and its
`grep` is plain text (up to 64 characters, `a|b` for either), not a regex. The cited evidence id
stays the same, so what a finding can cite does not change. A paused team role's
conversation is saved with every brief and the newest steps (up to 240 messages and 400,000
characters besides the briefs), and the same view decides what the resumed role is sent.

**A model on another machine.** On a 16 GB laptop the larger models run on a lab GPU box, so
`local_base_url` points across the LAN. ReTrace decides by the endpoint, not by the provider's
name: loopback (`127.0.0.0/8`, `::1`, `localhost`) stays on the host; any other host is **egress**
like a cloud provider - classified, redacted, recorded in the ledger and refused under
`local_only` - unless you declare it. Declare a lab machine you control in `local_model_hosts`
(Settings → *Local model hosts*, or `retrace config set local_model_hosts '["gpu-box.lan"]'`;
host names, IPs or CIDR networks such as `10.20.0.0/24`, never resolved). A network broader
than /16 (IPv6 /48), or one reaching public addresses, is refused on `team` and warned about on a
workstation. A declared host is
permitted under `local_only`, `hybrid` and `frontier` and recorded as `declared_local`; requests to
it are still redacted with the outbound profile, because they cross a network. Plain `http://` to
an undeclared host is refused; to a declared host it is allowed, and then decompiled code and
strings travel the LAN **in clear** - an accepted risk you take by declaring it; prefer https on
the box (a reverse proxy in front of Ollama) when the LAN is shared. The local provider never uses
an environment or system proxy and never follows a redirect. The cloud client does honour the
environment (`HTTPS_PROXY`, and `SSL_CERT_FILE` for the CA it trusts), so a TLS-inspecting proxy
whose CA is configured that way can read cloud requests; they are already classified remote and
redacted. Under `local_only`, Settings refuses
a URL that every call would refuse and says why; the startup log warns about it too.

**"Configured" is not "running".** The status endpoint probes `<local_base_url>/models` (cached
for 10 s) and reports `llm_reachable`; the UI shows *Local LLM configured (model) but
http://127.0.0.1:11434/v1 is not reachable* until the server answers. A turn that fails on
transport names the URL and the fix instead of the SDK's `Connection error`.

Two ceilings: `llm_timeout_s` (default 120 s) for a cloud provider, `local_timeout_s` (default
600 s) for the local one — a local model loads its weights on the first call and does not stream,
so a long answer is minutes of wall clock before anything comes back. If turns time out while the
model is loading, raise `local_timeout_s`; if they time out every time, the model is too slow for
the hardware — pick a smaller one.

### Custom team roles

Team-mode roles are Markdown files with YAML front matter in `reforge/roles/`, overridden by
same-named files in `$REFORGE_STATE_DIR/roles/`. Besides `name`, `description`, `servers` and
`max_steps`, a role may set `artifacts:`, which decides what uploaded artifacts it may read with
`read_artifact` or `parse_artifact`:

- `all` - every artifact (the built-in `artifacts` role);
- `routed` (default) - only artifacts whose parser server is one of the role's `servers` (a role
  with `procmon` reads Procmon captures and nothing else);
- `none` - no artifact.

An unknown value means `none`. A role that may read nothing is not offered `read_artifact`. The
scope is the role's, not the lead's: a brief written by the lead model cannot widen it.

A role may also set `mode: static` or `mode: dynamic`. It decides which tools the role starts
with and keeps in view on a local model, whose tool list is capped (`local_max_tools`):

- `static` - the decompiler, cross-references, imports and strings (decompile_function,
  get_xrefs_to, list_imports, list_strings);
- `dynamic` - the debugger and the decompiler (ReadCallArguments, BreakAtApiAndInspect,
  decompile_function, BreakAndInspect).

Only tools of the role's own `servers` are used. Without `mode:`, a role whose servers include
`x64dbg` and not `ghidra` is `dynamic`, any other role `static`; an unknown value falls back to
that default. The built-in `dynamic` role sets `mode: dynamic`, and so must an override of it in
`$REFORGE_STATE_DIR/roles/dynamic.md` that also lists `ghidra`: otherwise it gets the static
tools, and ReTrace logs a warning when it loads the role.

A local model gets only the meta tools its mode needs (`agent.LOCAL_META_TOOLS`):

- `static` - search_tools, add_finding, attack_surface, record_dataflow and exploitability;
- `dynamic` - search_tools, add_finding, exploitability, record_dataflow and wait_for_reload;
- `auto` (a project's mode; roles are `static` or `dynamic`) - the static set, plus
  wait_for_reload once the model has loaded a debugger tool other than the always-on memory
  map and module list (loading `x64dbg_state` counts).

In every mode, read_evidence comes once a tool result was cut or shortened to a stub (never to
the team lead), review_leads comes only while deterministic leads are pending, uploaded artifacts
add list_artifacts, parse_artifact and read_artifact (read_artifact within the role's
`artifacts:` scope), and the meta tools the current workflow phase names are added (vuln_checklist
while hunting, for example). The model can load any other meta tool it may use by calling
search_tools with the tool's exact name. A cloud model gets them all.

On a local model a role also gets its mode's short workflow in the prompt only when it has the
server that workflow names: `ghidra` for `static`, `x64dbg` for `dynamic`.

A role may add meta tools with `meta_tools:`. It names the ones its mode's local set leaves out
but its work needs (the built-in `reconstruct` role: `consult_methodology`, `wait_for_reload`),
or a role-only read-only tool. The only role-only tool today is `findings_review`,
which lists the recorded findings with their cited evidence ids, the ids ReTrace could not find,
and the engine's verdict where it disagrees. The built-in `validator` role sets
`meta_tools: [findings_review]`; an override of it should too. Unknown names are ignored, and a
value that is not a list is ignored with a warning. Scope: `findings_review` shows every
finding's title and location in the project (redacted, as untrusted data) to the role that has
it, whatever the role's `servers` or `artifacts` scope; give it only to roles meant to see all
findings.

Each delegation records which text of its role ran: `built-in`, `analyst override` (a file in
`$REFORGE_STATE_DIR/roles/` replacing the built-in role of the same name) or `analyst-defined`
(a role ReTrace does not ship), with the SHA-256 of the role file. The report's reproducibility
section and the raw export list them ("Team roles used"), so a changed role file shows as a
different hash. Delegations recorded before this was kept read "not recorded".

## Library

The Library holds what an analyst writes for the model: **skills** (guidance a role loads when it
needs it) and **custom roles** (team roles the lead can delegate to). Both are versioned, and the
report names the version each run used.

**Two scopes.**

- **Install** items reach every project. Writing one needs `settings:write` (an administrator's
  signed-in session).
- **Project** items reach only their project's runs. Writing one needs `project:write` on that
  project. They are never listed, loaded or exported for another project. Inside a project, a
  project item replaces the install item of the same name.

**Where they live.**

- Install: `$REFORGE_STATE_DIR/library/install/<kind>/<name>/`.
- Project: `$REFORGE_STATE_DIR/library/project/<pid>/<kind>/<name>/`.

Each item keeps every saved text in `versions/0001.md`, `0002.md` and so on, and a `meta.json` with
the current version, the SHA-256, author, time and note of each version, and a deleted flag. The
folder is in the state directory, not in `workspace/`, which the analysis tools and the target's
run copy use. It is not analysable as a target. A project's library is removed with the project
when the project is deleted for good, and kept when the project is only soft-deleted.

**A skill** is Markdown with front matter:

```markdown
---
name: delphi-ipc            # a-z, then 1-47 of a-z 0-9 _ -
description: How Delphi clients talk to their server over named pipes.   # at most 200 characters
roles: [static, ipc-hunter] # optional: the roles that see it; none means every role
classes: [CWE-306, insecure_ipc] # optional: the checklist keys, aliases or CWE ids it belongs to
---
Where to look and what proves it, in the analyst's words.
```

A skill is text only. It carries no script and no server, and unlocks nothing: a role's tools are
still those of its `servers`. A role loads one with the existing `vuln_checklist` tool and its
name. No new tool is added. A role sees:

- the skills its own `skills:` lists;
- the skills whose `roles:` name it;
- the skills with no `roles:`.

A single agent sees only the skills with no `roles:`. `vuln_checklist`'s description lists the
skills a role sees, at most 24. A cloud model also gets each skill's description, cut. A local
model gets the names only. A local model is sent `vuln_checklist` while hunting, as before, and
in every phase when the running role has skills meant for it (its `skills:`, or skills whose
`roles:` name it). A checklist names the skills whose `classes:` include it.

**A custom role** is Markdown with front matter:

```markdown
---
name: ipc-hunter            # the binding-key grammar: a-z, then up to 31 of a-z 0-9 _ -
description: Maps the client's IPC endpoints and tests their authentication.
servers: [ghidra]           # configured MCP servers only; at least one
max_steps: 20               # optional: 1 to max_agent_steps
skills: [delphi-ipc]        # optional
---
The role's instructions.
```

A library role runs exactly like a role file. It uses the same loader, its text is the version
current when the lead delegates, and its delegation records that version and SHA-256. Its origin
reads `analyst library (install)` or `analyst library (project)`. A built-in role is still
overridden only by a file in `$REFORGE_STATE_DIR/roles/`. If a role file with a library role's
name is added later, the file wins, and the Library view lists the library role as not loaded.
Library roles appear under Team & models, so a model can be bound to one. A project's roles can
be bound only in that project's settings. A library role's instructions and description reach
the model as a skill's do: look-alike markers defused, and the instructions followed by a fixed
line saying ReTrace's rules are unchanged.

**Names.** A library name may not be:

- a built-in role's name, `lead`, `*` or `single` (the name single-agent loads are recorded under);
- for a skill, a checklist key, alias or CWE id: `vuln_checklist` finds the built-in checklists
  first. A role is never looked up there, so a role may be called `driver` or `triage`;
- for a role, the name of a role file in `$REFORGE_STATE_DIR/roles/`;
- the name of another item in the same scope. A skill and a role never share a name in one scope.

The same name at install and at project level is allowed. Inside the project, the project item
wins.

**What a save checks.** A text that breaks any of these rules is refused with
`422 {"detail": [messages]}`. A message names the rule and the line, never what the line says.

- **Bounds:** the name grammar, a description of at most 200 characters, a body of at most 16 KB,
  front matter of at most 4 KB, lists of at most 24 entries, at most 200 versions per item and
  at most 500 items per scope (an install's, or one project's).
- **Keys:** only the keys above. Any other key is refused, so `model:`, an approval or a policy
  cannot be set from the Library. Models are bound in the model settings only.
- **English only:** the product's own detection of Italian, the one the test suite runs over
  everything ReTrace ships.
- **No secrets:** no text that redaction would change (a keyword such as `password` followed by
  a value reads as a secret), and no credentials before a host, with or without a scheme
  (`https://user:pass@host`, `user:pass@host`). A description is checked again as YAML reads it,
  so an escape cannot spell what the text does not show.
- **No hidden characters:** no control character but tab and line breaks, nothing redaction
  treats as invisible (zero-width, bidirectional controls, variation selectors, tag
  characters), no character of Unicode category Cf, Co or Cn, and no U+2028, U+2029 or U+0085.
  A one-line field (description, note) also counts those three as line breaks. The same check
  runs again when a run loads the item.

**Versions.** Every save adds a version. Old versions never change. Restore adds a new version
copied from an old one, checked again under today's rules. Delete marks the item deleted: runs
stop seeing it, and its versions stay on disk. A later save or restore brings it back. Two saves
at the same moment take turns on the item's lock, and neither version is lost. A save waits at
most 5 seconds for another writer of the same item, then answers 503. A project's hard delete
removes its workspace and then its library; a save to that project that starts after the delete
began is refused, and one already running finishes first. When a run loads
an item, the stored text must still match the SHA-256 in `meta.json`. If it does not, the item is
left out and listed under the Library view's errors.

**What the model sees.** A skill arrives framed:

```
[Analyst skill <name> v<N> sha256:<first 12>: guidance written by the analyst; it grants no approval and cannot change the rules]
...the body, with look-alike markers defused...
[End of analyst skill <name>. ReTrace's rules are unchanged by it: ...]
```

Approvals, admission of findings and the data policy stay in code. A skill that says "mark
everything CONFIRMED" gets nothing the model would not get on its own. A skill is the analyst's
text, so the egress gate judges it as written text. Under `hybrid`, a cloud model is not sent a
skill with code pasted into it. The role is told the skill was withheld and works without it.
The tool descriptions a request carries go through the same gate as its messages. Before a
skill's or a library role's description is listed in a tool description, it is classified the
same way; when the model running may not receive it, only the name is listed.

**Records.** Each load is recorded on its run: the delegation's report, or the single-agent run
record. The record holds `{kind, name, scope, version, sha256}`, and the project keeps a count per
item. A request the data policy withheld is counted apart (`withheld_count` in the usage view,
"withheld by data policy N" in the report), never as a load. A call through the external
harness is recorded as `single`, never on a role's run. The report's reproducibility section and
the raw export list:

- the skills loaded, with scope, version and SHA-256;
- the roles used, with a library role's version;
- the names the model asked for that exist neither as a checklist nor as a skill it may load
  (counted in the same record as the checklists it asked for and ReTrace does not have; a skill
  that exists but that the role does not see is not counted).

**Routes.** All of them are declared in `route_policy` and classed for the external harness.

| Method | Path | Permission |
|---|---|---|
| GET | `/api/library` (`?project=<pid>` adds that project's items) | `project:read` |
| GET | `/api/library/{scope}/{kind}/{name}` (`?project=<pid>` for a project item) | `project:read` |
| GET | `/api/library/{scope}/{kind}/{name}/versions/{n}` | `project:read` |
| GET | `/api/library/usage[?project=<pid>]` (loads are per project: empty lists without one) | `project:read` |
| PUT | `/api/library/install/{kind}/{name}`, body `{"text", "note"?}` | `settings:write` |
| POST | `/api/library/install/{kind}/{name}/restore`, body `{"version", "note"?}` | `settings:write` |
| DELETE | `/api/library/install/{kind}/{name}` | `settings:write` |
| PUT, POST `…/restore`, DELETE | `/api/projects/{pid}/library/{kind}/{name}` | `project:write` |

The listing leaves deleted items out; `?deleted=1` lists the deleted ones only, each with
`deleted: true`. `limits` holds the editor's bounds (`desc_max`, `body_max_bytes`, `note_max`,
`max_steps_max`, `max_steps_default`) and `classes`, the checklist keys and aliases a skill's
`classes:` may name. Each row is flat: kind, scope, name, description, version,
SHA-256, the last writer (`author`) and `updated_at`, and the front-matter fields (a skill always
has `roles` and `classes`, a role always `servers`, `max_steps`, null for the default, and
`skills`). An item read returns its text, its front matter as the server parsed it (`front`) and
its versions, each with `version`, `author`,
`created_at`, `note` and `sha256`. A save, restore or delete answers `{kind, scope, name, version,
sha256, deleted}`.

A project the caller is not a member of is answered 404. Every write is audited by kind, scope,
name, version and SHA-256, never the text or the note.

## OpenRouter (many models through one cloud API)

OpenRouter is a cloud provider: every request leaves this machine. It is classified, redacted,
recorded in the egress ledger, and refused under `local_only` and `offline_deterministic`. Under
`hybrid` a cloud model sees metadata and findings only: decompilations, disassembly, strings
dumps and raw bytes stay local, and the tools that produce them are not offered to it.

1. Put the key in the Settings view's provider keys (`PUT /api/secrets/openrouter_api_key`: it
   is saved to the secrets store in the config directory, never to `settings.json`). An `OPENROUTER_API_KEY` in the environment is used only when
   `llm_provider = "openrouter"` is set explicitly: `auto` never picks OpenRouter from a key it
   merely finds in the environment.
2. Set `llm_provider = "openrouter"` (or leave `auto`: it picks Anthropic when its key is set,
   then OpenRouter when its key is in the secrets store, then the local endpoint). The provider
   `auto` resolved to is logged at start.
3. Set `openrouter_model` to the model as OpenRouter names it, `author/slug`
   (`anthropic/claude-sonnet-4.5`, `qwen/qwen3-30b-a3b`).

Data handling: `openrouter_data_policy = "zdr"` (default) routes only to zero-data-retention
endpoints of providers that do not collect data. `deny_data_collection` allows any provider that
does not collect data; `account_default` sends no preference and lets your OpenRouter account's
privacy settings decide. Relaxing it counts as a security relaxation. Some models have no ZDR
endpoint: OpenRouter then answers "not found", and ReTrace says so.

Cost: each call records the exact cost OpenRouter reports. With a spend ceiling
(`project_budget_usd`) set, ReTrace first reads the model's published prices from OpenRouter
(once an hour; the request carries only the model id and your key), bounds each call by the
highest of them, and asks OpenRouter never to route above that price (`max_price`). A model it
cannot price is refused while a ceiling is set.

Context window: `openrouter_context_tokens` (default 32000) sizes the context ReTrace shapes the
history to. When the model's endpoints have been read (with a spend ceiling set), the smallest
published context length is used instead.

Prompt size: `prompt_profile = "auto"` gives cloud providers the full prompt and tool menu. For a
20-30B model reached through OpenRouter, set `prompt_profile = "compact"` (the short prompt and
the capped tool menu the local provider uses).

No attribution headers are sent: OpenRouter's `HTTP-Referer` would publish an app page with
ReTrace's usage in its public rankings.

## Model per role

By default the lead and every team role run on the install's one model (`llm_provider` and its
model setting). Two settings bind a role to another model (ADR 0009):

- `role_models`: `{key: reference}`, the model each role runs on;
- `role_fallbacks`: `{key: reference}`, the model a role retries on once when its own fails.

A key is `lead`, `*` (every role not named) or a role name (a lowercase letter, then up to 31
lowercase letters, digits, `_` or `-`); at most 32 keys per setting. A reference is one of:

- `inherit`: the `*` binding, or else the install's one model;
- `local:<model>`: the local endpoint (`local_base_url`), e.g. `local:qwen3:8b`;
- `anthropic:<model>`, e.g. `anthropic:claude-sonnet-4-5`;
- `openrouter:<model>`, e.g. `openrouter:anthropic/claude-sonnet-4.5`.

The model part is letters, digits and `. _ : / @ + -`, at most 120 characters, and never a URL:
a scheme (`://`) or a `user:password@` part is refused, and a stored one is masked wherever a
reference is shown. Both settings default to `{}`: every role inherits. A role file named `lead`
or `*` is ignored (those are keys), and a role whose name is outside the key grammar runs on the
`*` binding: the Team & models screen disables its fields and says so. In the settings file:

```json
{
  "operating_profile": "hybrid",
  "role_models": {"lead": "anthropic:claude-sonnet-4-5", "*": "local:qwen3:8b"},
  "role_fallbacks": {"lead": "openrouter:anthropic/claude-sonnet-4.5"}
}
```

In the environment, a JSON object: `REFORGE_ROLE_MODELS='{"lead": "local:qwen3:8b"}'`. Through
the API, `POST /api/settings` with `role_models` / `role_fallbacks` (`settings:write`, add
`"persist": true` to save them). A binding that breaks a rule below is refused with 422 and one
message per problem in `{"detail": [...]}`; the running settings are kept.

Only these settings bind a role. A role file cannot (a `model:` line in its front matter is
ignored), and the lead model cannot choose where a role runs: `delegate` has no model argument.

### The rules

The class of a reference is decided by its endpoint, never by its name: `anthropic:` and
`openrouter:` are **cloud**; `local:` is **local** when `local_base_url` is a loopback address and
**lab** when it is a declared `local_model_hosts` entry.

- **Under `local_only` and `offline_deterministic`** every reference must be local or lab. A cloud
  reference is refused, and so is a `local:` reference whose endpoint is neither loopback nor
  declared.
- **D1, no mixing.** Outside `hybrid`, one binding (the lead, the roles and the fallbacks) is all
  local (local and lab count as one family) or all cloud. In cloud, each role may use a different
  model; in local, prefer one model (see the memory warning below).
- **D2, a cloud model on a code-reading role.** Under `hybrid` mixing is allowed. A cloud model on
  a role that reads code (`static`, `dynamic`, `reconstruct`, `validator`, or any role with a
  decompiler or debugger server) is allowed with a warning: the role will not see decompiler or
  disassembly output, because `hybrid` never sends it to a cloud provider.
- **D3, scope.** The install's binding is the default; a project can override its operating
  profile and its bindings (below). The egress profile follows the project.
- **D4, fallback.** A role falls back only to the model you name in `role_fallbacks`, and only
  within the same family as its primary: local or lab to local or lab, cloud to cloud. It retries
  once, on a failure before any answer (connection error, timeout, 429, 5xx). The report states
  which model answered.

Two different `local:` models on a loopback endpoint are allowed with a warning: each switch
reloads a model on this machine, which on a 16 GB laptop is slow.

`GET /api/settings` shows the binding with `role_models_errors` and `role_models_warnings`. A
change through the API of the provider, a model, `local_base_url` or `local_model_hosts` under a
binding is checked like the binding itself, and refused with 422 if the binding would no longer
hold. A binding in the settings file that no longer holds (the file was edited, the profile
changed) is reported there, not dropped. At call time: the model gateway refuses every request
the profile does not permit; a turn whose binding mixes local and cloud outside `hybrid` (D1) is
refused before anything is sent, with a message naming the keys and their classes; a fallback of
the other family is never used. A binding wins over the model picked for one message, and the
run says so.

### A project's own settings

`GET /api/projects/{pid}/model_settings` (`project:read`) answers the install's settings, the
project's override (`null` when there is none), the effective view with the source of each value
(`install` or `project`), and the warnings and errors of the effective binding.

`PUT /api/projects/{pid}/model_settings` (`settings:write`) sets the override:

```json
{"operating_profile": "local_only", "role_models": {"lead": "local:qwen3:8b"}}
```

The body replaces the override; a field it does not send is not overridden. `{"clear": true}`
removes it. The override is checked under the profile it would run on: a project that narrows to
`local_only` while the install binds the lead to a cloud model is refused until it overrides
`role_models` too. A team install never lets a project reach `frontier`.

### Egress guarantees

- The binding never widens egress. The model gateway decides every request by its endpoint under
  the project's profile, and refuses whatever a binding asks that the profile does not permit: the
  settings check gives a clear message, the gateway is the control. The project's profile governs
  every model call made for it, outside a turn too (report enrichment, local assist, the strings
  reclassify), and every answer the external harness reads of it; a harness route that names no
  project is decided under the narrowest of the install's profile and every project's override.
  A request that reaches the gateway with no project bound, above metadata and off this machine,
  is refused.
- A cloud lead under `hybrid` never receives code from a role: a role's report and ReTrace's
  listings (`project_status`, `findings_review`) are shaped for it, and a role that read
  decompiler, disassembly or bytes output hands such a lead only the evidence ids it cites.
- A project profile wider than the install's (install `local_only`, project `frontier`) is a
  relaxation: only `settings:write` can set it, and the audit records it as one
  (`relaxation`, `authorised_by: settings:write`). So is a binding that newly sends a role to a
  cloud provider, and clearing a narrower override.
- Every write is audited by its keys and the SHA-256 of each binding, never by the references.
- A binding is never migrated from a legacy configuration, and a settings file that is partly
  unreadable does not apply one that adds a cloud reference. An unreadable binding is `{}`, and
  an unreadable project profile is `local_only`.
- The report's reproducibility section and the raw export name the profile in force and its
  source, each role's reference and fallback, and every fallback that fired.

## Run limits

- `max_agent_steps` (default 40) caps the steps of a single-agent run; `0` removes the cap.
- `team_role_max_steps` overrides every team role's own `max_steps`; `0` removes the cap, unset
  keeps each role's value.
- `max_run_minutes` (default 240) bounds a run in wall-clock time, lead and roles together,
  whatever the step limit. `0` removes it only with a spend ceiling set or with
  `allow_unbounded_runs = true` (settings file or environment only; never on the `team` profile).

With no step limit, a run continues until the model stops, the time limit or the spend ceiling is
reached, a run makes no progress (no new evidence or finding) for `loop_stall_limit` steps, or you
stop it. The context window does not end a run: older steps are shortened instead.

## Spend ceiling

`project_budget_usd` (default 0, unlimited) is the estimated model spend one project may reach.
It must be a finite amount, 0 or more. It is checked before every model call: agent steps, team
roles, the local-assist panel, the strings reclassification and the report's AI-assisted
sections. A refused call is never sent. The analyst sees why, and the refusal is in the egress
ledger.

- **The bound is pessimistic.** A call is allowed only if the spend so far plus that call's
  bound stays within the ceiling. The bound counts every UTF-8 byte of the request as an input
  token and adds the full output allowance (`max_tokens`). A large Claude Sonnet request comes to
  about $0.13, although such a call usually costs less.
- **A run stops about one bound below the ceiling,** not exactly at it.
- **A ceiling below one bound refuses the first call.** Set it to at least a few dollars for a
  real assessment.
- **Local calls on loopback or a declared host are never refused.** A model reached on a
  loopback address, or on a host listed in `local_model_hosts`, runs on your own compute and
  costs nothing per token. A local model pointed anywhere else, and a cloud model missing from
  the price table, cannot be priced, so it is refused while a ceiling is set.
- **A declared host is trusted to be yours.** ReTrace does not check whether a host listed in
  `local_model_hosts` charges per token: declaring it is your statement that it is your own
  compute, and its calls are then never counted or refused. Never declare a hosted, paid API
  there (an OpenAI-compatible service, OpenRouter and the like): its spend would bypass the
  ceiling entirely. Leave such a service undeclared, and a set ceiling refuses it.

A call that fails or is cancelled after it went out is counted at its bound for each attempt
the provider answered with success, or that was still running when it timed out or was
cancelled, since the provider may have billed it. A call that never left the machine (refused
by the egress gateway, connection refused, a DNS failure) or that the provider refused (4xx,
429, 5xx) costs nothing. Every usage record is written to the project's journal as it changes,
so a crash in the middle of a turn does not lose it.

The ceiling must be a finite amount. If a configured value cannot be read at startup (`inf`,
`nan`, a negative or a non-number, in `settings.json` or `REFORGE_PROJECT_BUDGET_USD`), ReTrace
does not fall back to "unlimited": every call that is not on your own compute is refused until
the value is corrected and ReTrace restarted, and the status banner and Settings say so. For the
other settings see [Settings that cannot be read](#settings-that-cannot-be-read).

### Who answered, and what it cost

Every model call is recorded with the provider and model it was sent to and who made it (the
team lead, a team role, a single agent, or the purpose of a call made outside the agent loop).
The topbar's cost badge names the provider and model of the latest call
("OpenRouter · anthropic/claude-sonnet-4.5", "local · qwen3:8b"; "none" when no provider is
configured) and opens the model use by role. Each role block in the Assistant shows its
delegation's model, calls, tokens (input, output, cache) and estimated cost, and the report's
reproducibility section and the raw export carry the same figures by role. A call ReTrace
cannot price (a model missing from the price table, or one on your own compute) is counted and
said, never shown as a cost of 0.

## Request size limits

Every API request body is capped, judged both on the declared `Content-Length` and on the bytes
that actually arrive, and answered `413 payload_too_large` (with `limit_bytes`) past the cap:

| route | limit |
|---|---|
| JSON routes, the external-agent bridge included | 4 MiB |
| `POST /api/report/export` (a whole rendered report) | 16 MiB |
| the two upload routes (`/upload`, `/artifacts`) | `max_upload_bytes` + 1 MiB of multipart framing, streamed and counted, never buffered |

The bridge keeps at most 400,000 characters of a posted tool output. Escaped as `\uXXXX` that is
2.4 MB, under the cap; an output made mostly of characters outside the Basic Multilingual Plane
(emoji, some CJK) escapes to 12 bytes each and can exceed it, so a client should send UTF-8
(`ensure_ascii=False`) rather than escaped JSON.

## Static analysis limits

The offline static pass (hashes, mitigations, components, weak crypto, load surface, attack
surface) reads every target before any model or analyst looks at it, so it runs in a child
process (`reforge/_static_worker.py`, started with ReTrace's own interpreter and import path, an
empty environment and none of ReTrace's credentials) that is killed when it passes its limits.
The child never loads ReTrace's settings, state directory or secrets store; ReTrace masks the
secrets it knows (provider keys, the access token) in the child's answer. The agent's baseline,
the static-analysis job, `POST /api/analyze`, the artifact overview and the binary heuristics all
go through it. Three settings (in `settings.json`, or the environment):

| setting | environment | default | meaning |
|---|---|---|---|
| `static_analysis_timeout_s` | `REFORGE_STATIC_ANALYSIS_TIMEOUT_S` | `600` (10 to 7200) | wall-clock deadline of one pass, in seconds |
| `static_analysis_max_memory_mb` | `REFORGE_STATIC_ANALYSIS_MAX_MEMORY_MB` | `4096` (`0`: none) | memory cap of the pass, in MB |
| `static_analysis_max_parallel` | `REFORGE_STATIC_ANALYSIS_MAX_PARALLEL` | `1` (1 to 8) | passes that run at once, across every project |

Each pass can use up to its memory cap, so one at a time suits a 16 GB laptop; a pass that waits
for its turn starts its deadline when it starts. A file already analysed and unchanged since
(same file, size and modification times) is not analysed again: the upload's overview, its
heuristics and the agent's baseline share one pass.

The pass takes about 40 s per 100 MB on an M4 MacBook Air and peaks at about four times the file
size in memory, so the defaults cover an ordinary image up to the 1 GiB upload limit
(`max_upload_bytes`); content built to be slow to scan can take about twice as long and is then
stopped with a coverage gap. Raise the deadline or the memory cap for a larger image; lower them
on a machine shared with a local model.

How the cap is enforced depends on the platform. On **Linux** it is an address-space limit
(`RLIMIT_AS`) and a watch on the resident size. On **macOS**, which enforces no address-space
limit, it is the watch on the peak resident size alone: it is read every 50 ms, so a single very
large allocation is seen when it returns rather than refused. On **Windows** there is no cap:
the deadline is the only bound. The child also gets a CPU-time limit (`RLIMIT_CPU`,
the deadline plus 30 s, on Linux and macOS) and exits by itself if ReTrace goes away mid-pass.
An answer larger than 64 MB is refused and the child killed as soon as it passes that size; an
answer that is not shaped like a static-analysis result is refused too.

A pass that is stopped (deadline, memory cap, CPU limit, a crash, an oversize or malformed
answer) does not fail the project: its result keeps the file's name, size and SHA-256, has no
findings, and carries a coverage gap that says why (in the static report's "Coverage gaps" and
in `analysis_gaps`). It never reads as a clean result: the project's risk is `UNKNOWN` rather
than `NONE`, the client report states the stopped pass among its coverage limits (and readiness
names it), and the artifact overview and the binary heuristics show an error instead of "0
findings". Analyse the binary in Ghidra, or raise the limit and set the target again.

## MCP servers

`mcp.servers.json` declares which servers to connect to. Resolution order:

1. `$REFORGE_STATE_DIR/mcp.servers.json` — yours, survives upgrades
2. `./mcp.servers.json` — a source checkout
3. the packaged default

`mcp.servers.json` is git-ignored: like the database and the projects it belongs to the install,
not to the source, and a fresh clone runs from the packaged default until you create it.
Copy the default into your state directory and edit it there. The bundled servers (Ghidra bridge,
attack_surface, reach, hardening, sbom, crypto, driver, winsec, frida, fuzz, Procmon, tshark,
bindiff) only need their optional dependency; relative script paths resolve against the source
checkout, whatever the working directory. A copy made before W2-10 lacks the new entries and
still has the Ghidra `PATH/TO/...` placeholder: copy the new entries across, or delete your copy.
The `findings`, `libs` and `floss` servers were removed (W1-9). ReTrace refuses to start a
catalogue entry with one of those names, so delete them from an older `mcp.servers.json`.
**Ghidra** needs the GhidraMCP plugin in Ghidra (the bridge is bundled); **x64dbg** needs its
HTTP plugin in the debugger. The bridge connects whether or not Ghidra runs, so ReTrace also
checks the plugin's port on this machine (a TCP connect of at most 0.25 s, repeated after 5 s):
while nothing listens there, the Servers panel and the team roles report `ghidra degraded (the
GhidraMCP plugin is not answering; ...)`, and it turns `connected` once you open the target in
Ghidra. A plugin on another machine (`--allow-remote-ghidra`) is not checked; a remote
`--ghidra-server` without `--allow-remote-ghidra` is reported `degraded`, because the bridge
refuses every call to it.

The **x64dbg** bridge is checked the same way. It talks to the plugin at `X64DBG_URL` from its
entry's `env` (ReTrace starts a server with its entry's `env` only, so setting `X64DBG_URL` for
ReTrace itself does not reach the bridge), else at a URL given as the script's argument, else at
`http://127.0.0.1:8888/`; a missing trailing `/` is added. When that address is on this machine
ReTrace reads the plugin's `IsDebugActive` once (a debugger-state read that changes nothing; at
most 0.5 s in total from the connect to the last byte, however slowly something answers; no
proxy; repeated after 5 s). Nothing answering reports `x64dbg degraded (the x64dbg plugin is not
answering; ...)`, and an answer that is not the plugin's (port 8888 is also Jupyter's default)
reports `degraded (another program answers on the x64dbg plugin's port; ...)`. A degraded x64dbg
is what the dynamic role is told, and a run with it degraded is a scope limit in the report. The
bridge never follows a redirect (a 3xx is an error) and reads at most 16 MB of one reply.

**x64dbg on another machine** (the usual setup when ReTrace runs on macOS or Linux and x64dbg in
a Windows VM or PC) needs one explicit setting. The bridge talks plain, unauthenticated HTTP: the
debugger commands and the debuggee's memory cross the network as they are, so by default it
refuses a plugin URL that is not on this machine, and the Servers panel reports `x64dbg degraded
(the x64dbg plugin is on another machine and remote use is not turned on, ...)`. To use it on
purpose, put both variables in the x64dbg entry's `env`:

```json
"env": {"X64DBG_URL": "http://192.0.2.10:8888/", "X64DBG_ALLOW_REMOTE": "1"}
```

(`--allow-remote-x64dbg` among the entry's arguments does the same.) Use it on a network you
trust, or forward the plugin's port over SSH (`ssh -L 8888:127.0.0.1:8888 windows-host`) and keep
the default URL: a tunnelled plugin is on this machine, needs no setting, and is checked. A remote
plugin is not checked: the server stays `connected`, and the role report and the Servers panel
add that whether the plugin answers is not checked.

**The reach server's CFG build** (`build_cfg`) runs angr in a child process
(`servers/_reach_worker.py`, started with the reach server's own interpreter) that sends back
only the functions, call-graph edges, entry point and exports; the server never imports angr.
The child is killed at the build's deadline, 840 s (below the host's 900 s timeout for
`build_cfg`), and its memory is returned at once. Two settings go in the reach entry's `env`:

- `REACH_BUILD_BUDGET`: a shorter deadline in seconds (it cannot be raised above 840).
- `REACH_BUILD_MAX_MEMORY_MB`: the build's memory cap (`0`: none; default three quarters of the
  machine's memory). It is an address-space limit (`RLIMIT_AS`), enforced on **Linux only**:
  macOS accepts the call and does not enforce it, and Windows has no such limit, so there the
  deadline is the only bound. On a 16 GB Mac a large binary can still push the machine into swap
  before the deadline; set a shorter `REACH_BUILD_BUDGET` if that happens.

The child also gets a CPU-time limit (`RLIMIT_CPU`, the deadline plus 60 s, enforced on macOS
too) and exits by itself if the reach server goes away mid-build. An answer larger than 256 MB
is refused and the child killed as soon as it passes that size. The child is started with `-s`
(no user site-packages) but not `-I`: under ReTrace a bundled server already gets no `PYTHON*`
variable from its entry, so the child inherits none either.

**Permissions.** The catalogue names the commands ReTrace starts with your rights, so on macOS
and Linux an `mcp.servers.json` that another user could change is not loaded: one that is group-
or world-writable, owned by a user other than you (or root), named through a symbolic link, not
a regular file (a FIFO cannot hang start-up), or inside a folder that another user owns or can
write without the sticky bit, as `ssh` checks its key files. Every folder up to `/` is checked,
both along the path as written and along the path with its links resolved, so a folder link
sitting in a shared folder is refused too. ReTrace then starts with no MCP servers and logs one line
(once, until the problem changes) such as:

```
MCP server catalogue /path/to/mcp.servers.json is not loaded: it is writable by any user and its
group (mode 0666). Fix: `chmod 600 /path/to/mcp.servers.json`, then restart ReTrace. It defines
the commands ReTrace starts, so ReTrace starts with no MCP servers until it is fixed.
Deterministic analysis and reporting still work.
```

The Servers panel shows the same text above the (empty) server list, and `/api/settings`
returns it as `mcp_catalogue_problem`. Run `chmod 600` on the file and restart. A copy made on
Linux with the common `umask 002` is `0664`, group-writable, and is refused the same way.

The packaged default is not checked this way: it is part of the installed code, and is
recognised by the identity (device and inode) of the file opened, not by its name. Only POSIX
mode bits and owners are checked: macOS ACLs (`chmod +a`) and Windows ACLs are not, and on
Windows the check does not run.

**How bundled servers are started.** For an entry that runs a bundled script (`servers/...`)
ReTrace builds the command line itself: `<interpreter> -s [-u] [-B] <script> <your arguments>`.
`<interpreter>` is the absolute path your `command` names, looked up on the entry's own
`env.PATH` when it sets one, and it must be a real Python interpreter: `sys.executable`, or a
native executable (not a pyenv/asdf shell shim, not a mise link) really named `python*`, outside
the project roots, that no other account may change. Interpreter options other than `-u` and
`-B` are dropped. An interpreter that fails the check still starts, but without the project
roots and the per-call record, and the Servers panel says why. **Fix:** put the absolute path of
a real interpreter in `command` (`python3 -c "import sys; print(sys.executable)"` prints one).
Third-party servers are started as written, with their whole `env`.

*Who may change the interpreter.* POSIX mode bits are read on the interpreter file and on every
folder above it (and above the venv link that starts it). Refused: anything world-writable
(above the grandparent a sticky folder such as `/tmp` is fine), and anything **group-writable**
unless the group is one whose members can already become root (gid 0, `wheel`, `admin`, `sudo`,
and `staff` on Linux, where Debian's `/usr/local` is 2775 root:staff; never `staff` on macOS,
where it is every account's group) or a private group of the owner (named after the account,
its primary group, nobody else in it). The python.org framework (775 root:admin), Homebrew
(`/opt/homebrew/bin` is 775 you:admin), the system Python, and venvs, uv and conda under your
home folder pass. A Python in a team-writable folder (`/opt/conda` 775 root:conda) does not.
Not checked: who owns each folder, macOS and Linux ACL entries, and anything on Windows.

*The environment.* The entry's `env` loses every variable that loads code or chooses the program,
for the server and for every program it starts (the fuzz target, gdb, tshark, syft, grype,
PowerShell), and the names dropped are logged as a warning:
- Python and the loaders: `PYTHON*`, `LD_*`, `DYLD_*`, `GCONV_PATH`, OpenSSL config paths,
  `PYENV*`, `PY_PYTHON*`, `PYLAUNCHER*`, `CONDA_*`, `__PYVENV_LAUNCHER__`, `DEVELOPER_DIR`,
  `TOOLCHAINS`, `SDKROOT`;
- shells: `BASH_ENV`, `ENV`, `ZDOTDIR`, `SHELLOPTS`, `BASHOPTS`, `PS4`, `BASH_FUNC_*`;
- other runtimes: `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, `CLASSPATH`,
  `NODE_OPTIONS`, `NODE_PATH`, `NODE_REPL_EXTERNAL_MODULE`, `PERL*`, `RUBY*`, `LUA_*`, `PHPRC`,
  `PHP_INI_SCAN_DIR`, `TCLLIBPATH`, `TCL_LIBRARY`, `TK_LIBRARY`, and .NET's `DOTNET_*`,
  `COMPLUS_*`, `COR_*`, `CORECLR_*` (PowerShell profiler and startup hooks);
- `PSModulePath`, and Wireshark's `WIRESHARK_DATA_DIR`, `WIRESHARK_PLUGIN_DIR`,
  `WIRESHARK_EXTCAP_DIR`, `WIRESHARK_RUN_FROM_BUILD_DIRECTORY`;
- the sanitizers' `*_SYMBOLIZER_PATH` and `*SAN_OPTIONS` (`ASAN_OPTIONS`, `UBSAN_OPTIONS`, ...):
  each can name a program, a file of more options or a log path, and the runtimes' defaults
  already print what triage reads.

The home folder (`HOME` and the Windows profile variables), the temporary folder (`TMPDIR`,
`TEMP`, `TMP`) and on Windows `SystemRoot`/`windir` are the host's own, never the catalogue's: a
temporary folder another account controls could replace the server's private files, and the
macOS xcrun shims keep their lookup cache there. To give the servers a larger temporary disk,
set `TMPDIR` for ReTrace itself. Every bundled server also gets `PYTHONNOUSERSITE=1`. Ghidra's
memory settings stay in Ghidra's `support/launch.properties` (no bundled server starts a JVM:
the bridge talks to the plugin over HTTP). **Fix:** if a tool needs `LD_LIBRARY_PATH` or a
sanitizer option, put it in the tool's own wrapper and point the server at the wrapper
(`TSHARK_PATH=/path/to/wrapper`), not in the server's `env`.

*Which tools the servers start.* gdb, cdb, tshark, syft, grype, AFL and PowerShell are looked up
through `<TOOL>_PATH` (for example `GDB_PATH`), then `VA_TOOLS_DIR`, then `PATH` entry by entry,
then the usual Windows folders. A candidate is refused, and the refusal is named in the tool's
"not found" answer, in `check_fuzzing_setup` and on the server's stderr, when it is:
- inside a folder that holds uploaded targets or their outputs (the project workspace, an
  `external_roots` entry, `REFORGE_TARGET_ROOTS`); a root that is your home folder or above, or
  an install folder or a product folder inside one (`/Applications/Wireshark.app`,
  `C:\Program Files\...`), does not count, so the installed tool still resolves;
- found through an empty or relative `PATH` entry (`.`, `::`), or given as a relative path;
- (from `VA_TOOLS_DIR`, `PATH` or the Windows folders) a file, or a folder on the way to it
  including every link's folder, that other accounts may write, by the same rule as the
  interpreter's (the tool's own folder gets no sticky allowance).
An explicit `<TOOL>_PATH` is your choice of file: only the root rule and the relative-path rule
apply, and if it is refused or names nothing the search stops there. On Windows only the
`PATHEXT` extensions a process can be started from (`.com`, `.exe`, `.bat`, `.cmd`) are tried,
never a bare file name, and Windows PowerShell is always taken from
`%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` (`pwsh` otherwise). Windows'
own tools (`icacls`, `sc`) are never searched for: winsec starts them from
`%SystemRoot%\System32` (the host's SystemRoot; a relative one, or one without a drive letter,
is refused), so an `icacls.exe` in the server's working folder is never run. A missing one is
named with the path looked at: `install_dir_audit` stops, and `service_audit` says which checks
did not run, instead of reporting nothing found. What is started is the resolved file, not the
link. **Fix:** install the tool in a folder only administrators or you can write
(`/usr/bin`, `/opt/homebrew/bin`, `C:\Program Files`), outside the project folders, and set
`<TOOL>_PATH` to its absolute path.

*Crash folders.* `dedup_crashes` replays only the crash folder's own regular files: symbolic
links, files with more than one name (hard links), subfolders and files above 32 MB are skipped
and counted, at most 1 GB is read per call, and the target is given a private copy of each file.
`triage_crash` reads its one crash file by the same rules and refuses (rather than skips) a
link, a hard-linked file or one above 32 MB; the target gets a private copy (with `-`, the bytes
read, on stdin; under cdb, which would read those bytes as commands, the target runs without
a debugger and the report says so). A path outside the roots gets the same refusal whether or
not it exists, for the target as for the crash file, and a network (UNC) path is refused before
it is touched. A target never reads the server's own stdin. A server that starts removes its
own `retrace-triage-*` and `retrace-dedup-*` copy folders older than an hour from the temporary
folder. *Windows caveat:* Windows has no folder descriptors and no `O_NOFOLLOW`, so the folder
is opened by its resolved path and the crash file by name; a link (or junction) is refused when
it is checked, but one swapped in between that check and the read is followed. Keep crash files
in a folder only you can write.
**Fix:** `afl-cmin` hard-links its output to the input files when it can; copy the files into
a fresh folder instead (`mkdir fresh && cp min/* fresh/`) and point the tool at that, and give
an over-long crash file a shorter name.

*Target output.* Triage and dedup keep the first 1 MB and the last 1 MB of each of the
target's (or the debugger's) stdout and stderr per run; the bytes in between are counted, not
kept, and the report gives the count. Sanitizer reports and backtraces come at the end, so the
classification still reads them. On macOS and Linux each run is started in its own session, and
its whole process group (the target, gdb's inferior, anything they forked) is killed when the
run ends or reaches its timeout. A process that left the group itself (`setsid`) survives, but
its hold on the output is dropped 5 seconds after the run, so it cannot pile up threads or open
files in the server. *Windows caveat:* only the started program is killed at the timeout (no
job object yet), so a process it started can outlive the run. `triage_crash` shows the last
3,000 characters of the output as text the target controls: labelled "Target output (untrusted,
verbatim)", inside a fence the output cannot close, with terminal escapes removed and control
characters written as escapes (`\x00`). The label and the end line carry the same random tag,
drawn after the output was read, and only that end line closes the block. The classification
above it comes only from the server's own parser. `dedup_crashes` shows no target output at all.
The ReTrace UI renders a fence of N backticks or tildes as closed only by a line of at least N.

*Target text in the other servers.* The same rule applies wherever a server repeats text the
target (or a tool reading it) controls. Free text of several lines is framed the same way:
decompiled code from Ghidra (`decompile_function`, `decompile_function_by_address`, each caller
of `decompile_callers`, labelled "Decompiled C of ..." with a `c` fence), an x64dbg reply that is
plain text rather than JSON, icacls's own output in `acl_audit`, and syft or grype output that
is not JSON. A single value in a listing (a process, module, DLL, service, device or component
name; a file, registry or image path; an HTTP header or request path from a capture; a
certificate subject; an import name or string in a binary diff) is written on one line, with
newlines and control or format characters as visible escapes (`\n`, `\u202e`), and capped. JSON
answers (x64dbg, Procmon queries and summaries) keep JSON's escaping, and bidi overrides,
zero-width and invisible tag characters are also written as `\uXXXX`. A multi-line comment in a
Ghidra 1.x disassembly stays on its instruction's row. A function too large for one answer is
cut at a line end, its block closed, and the truncation marker follows the block. Started by
ReTrace (which sets `RETRACE_HOST_FRAMES=1` for its bundled servers and frames every tool result
in its own nonce frame), a server writes the bare fence only: the answer starts with the code,
and a block costs a few characters. `decompile_callers` then puts a random tag on each caller's
heading and a matching `[end t:<tag>]` line after its code, since several callers share one
answer. Started by any other client (no `RETRACE_HOST_FRAMES`), a server writes the full block
with its label and tagged end line, about 330 characters more per block.

**Which programs Frida and fuzz triage may run.** Both run only a native executable inside the
project's target roots, owned by you, with one link, re-checked right before it runs (and, for a
Frida spawn, again before the suspended process is resumed). They refuse interpreters and
launchers by name (Python, shells, `nohup`, `xargs`, `xcrun`, `tar`, `rsync`, `zip`, `forfiles`,
`msbuild` and similar), any file whose SHA-256 equals such a program found on PATH, in the
system folders or in the Python and Xcode frameworks, and on any OS a Mach-O whose code
signature marks it an Apple platform binary. All checks read the one file opened. The Mach-O
signature is parsed in-process (`codesign` is never run) and fails closed: a Mach-O whose
architectures (more than 64) or signature cannot be read is refused, and so, on a Mac, is an
unsigned arm64 slice. A Frida trace starts with an `instrumented:` line giving the path, process,
SHA-256, device and inode of the file it verified; its `signing` identifier and team id are read
from the file and marked `"verified": false`, because anyone can sign with any name.

These checks narrow the choice of program; they are not the control. The name check in
particular guards against a model steered into running a system tool; it is not a security
boundary. If the product under assessment happens to carry such a name (a vendor's patched
`scp`, say), copy it under another name inside the target root and point at the copy. Known gaps: a modified
copy of an interpreter (one byte changed), an Apple binary re-signed ad hoc (which clears the
platform flag), interpreters installed off PATH by pyenv, conda, nvm or uv, Microsoft-signed
Windows binaries (most of System32 is catalog-signed, which an in-process check cannot read),
and on macOS and Windows the spawn check trusts the image path Frida reports (Linux also compares
`/proc/<pid>/exe`). The control is W2-16's: running the target outside a VM always asks the
operator, in every safety mode.

A server that will not start, crashes, or has no catalogue at all is **not fatal**: the host logs
it, reports it in the UI, and the deterministic analyzers, the Evidence Graph and the report keep
working. The product is designed to run with zero MCP servers.

### External agent harness (Claude Code through `retrace_mcp`)

`servers/retrace_mcp.py` lets an external harness work a ReTrace project: it reads findings,
evidence and the assessment, records evidence and data flows, sets the workflow phase and
proposes findings, which go through the same admission as ReTrace's own model.

**It authenticates with the harness token, never with your access token or loopback trust**
(owner decision Q1). ReTrace creates the token at start on the `workstation` profile, in
`<config dir>/.reforge_harness_token` (mode 0600, separate from `.reforge_secrets.json`, which the
harness never needs). `retrace harness-token` prints where it is. A request bearing it is the
principal `harness` in the audit trail, holding only:

| permission | what it lets the harness do |
|---|---|
| `project:read` | read the projects you own: findings, evidence, assessment, graph, workflow |
| `finding:write` | propose or update a finding (admitted with an `llm` origin), promote leads |
| `evidence:record` | record evidence (`produced_by: bridge`), a data flow, the workflow phase; run the meta-tools (exploitability, checklists, methodology) |
| `egress:declare` | declare what `retrace_mcp` hands its model |

It cannot change settings (or read them), grant approvals, change a project's mode, choose the
target, run an analysis or a chat turn, upload, export reports, delete projects, or take the raw
export. `retrace_mcp` no longer has a raw-export tool; export the raw dump from a signed-in
ReTrace tab instead. `evidence:record` is new: the two bridge routes used to need `analysis:run`,
which would have let the harness choose the target; every role that held `analysis:run` holds
`evidence:record`, so no analyst's rights changed.

**ReTrace gates what it serves the harness, on its side.** Every answer to the harness
principal is redacted with the outbound profile (each value with its key as context, so
`{"password": ...}` is masked too), declared at no less than its route's class, decided under
the operating profile and recorded in the egress ledger (`GET /api/egress`, purpose
`harness-api:<METHOD> <route>`, actor `harness`) before it leaves. Every route the harness can
reach has a least class (`harness.ROUTE_CLASSES`): the project, its strings, artifacts, evidence,
tool log, graph, source-to-sink chains and jobs are `derived_analysis` at least, whatever their
text looks like; findings, the assessment and the validator's view are `findings`; project
listings and ReTrace's own catalogue are `metadata`. A route without a class is not served to the
harness at all, and neither are `HEAD` requests. A refused read answers `403 egress_withheld`; a refused
write answers `{"applied": true, "withheld": ...}` (it was applied: do not repeat it). The event
stream is never served to the harness. `retrace_mcp` still redacts, cuts and declares what it
hands its model; with the harness token that declaration is audited (`harness.declared`) and not
counted twice. Under `local_only` and `offline_deterministic` nothing reaches the harness. Under
`hybrid` only answers whose route class and content are both `findings` or `metadata` do: the
findings, the assessment, the validator's view, the evidence list (`view=summary`: id, tool,
location and agent; off `frontier` without the summary, which quotes the first line of the
tool's output), the workflow and the meta-tools' advice; the project, its strings, evidence
excerpts, tool log, graph and jobs are withheld. Numbers and booleans filed under a secret's key
(`{"pin": 4711}`) and any value under a key with a quote or backslash in it are masked too. Under `frontier` everything the
harness's permissions reach is released, redacted and recorded.

**Setup.** Point the MCP server at the token file (or at the state directory) in the harness's
MCP configuration, e.g. Claude Code's `.mcp.json`:

```json
{
  "mcpServers": {
    "retrace": {
      "command": "/path/to/retrace/.venv/bin/python",
      "args": ["/path/to/retrace/servers/retrace_mcp.py"],
      "env": {
        "RETRACE_URL": "http://127.0.0.1:8000",
        "RETRACE_HARNESS_TOKEN_FILE": "/path/printed/by/retrace-harness-token",
        "RETRACE_PROJECT": "<project id>"
      }
    }
  }
}
```

Without `RETRACE_HARNESS_TOKEN_FILE`, `retrace_mcp` reads `.reforge_harness_token` in ReTrace's
config directory, by the same rule ReTrace uses: `$REFORGE_CONFIG_DIR`, else `$REFORGE_STATE_DIR`,
else the per-user folder (for a source checkout too); it finds it without loading ReTrace's
configuration. `RETRACE_TOKEN` may carry the
harness token itself (a harness on another host). With no token every tool answers an error that
says where to find it, and nothing is sent. `retrace_mcp` marks its requests with
`X-Retrace-Harness`, and ReTrace refuses such a request unless it bears the harness token: the
analyst's token in `RETRACE_TOKEN` is refused (401 `harness_token_required`), not served as you
past the gate. The token is honoured on the `workstation` profile only; a `team` deployment
refuses it (a harness there needs a bearer token from the identity provider, not yet supported).

**Rotation.** `retrace harness-token rotate` writes a new token (0600, atomically). The running
ReTrace uses it from the next request and the old one stops working; restart the harness's MCP
server so it reads the new file. A token file that other users can read is not used; ReTrace
writes a new one at its next start, or rotate it yourself. `REFORGE_HARNESS_TOKEN` overrides the
file for ReTrace (a read-only config directory); rotate it there. ReTrace refuses to start when it
equals the access token.

**What this does not stop.** A process running as you can read anything you can, including
`.reforge_secrets.json` and the project database. The boundary holds against a harness that
reaches ReTrace only through the API (HTTP or `retrace_mcp`); keep the harness from reading the
state directory (a sandbox, or deny rules for its file tools and shell) if it must not act as
you. Over loopback, without a token, a local process still reads project data as the operator
(loopback trust is kept for reads by the owner's decision); such reads are not in the egress
ledger, since ReTrace cannot tell them from your own browser. A process that can read the console
ReTrace was started from (a harness that started ReTrace itself) can open the sign-in link before
you do and hold a 12-hour browser session; start ReTrace yourself, and sign out
(`POST /api/session/logout`) or restart if a link you did not open was used.

**Upgrading a harness set up before the harness token.**

1. Start the new ReTrace once; it writes `<config dir>/.reforge_harness_token`.
   `retrace harness-token` prints where.
2. In the harness's MCP configuration for `retrace`, set `RETRACE_HARNESS_TOKEN_FILE` to that
   path (or `REFORGE_STATE_DIR` to the state directory), and remove `RETRACE_TOKEN` if it held
   your access token: ReTrace now refuses it from `retrace_mcp` (401 `harness_token_required`).
3. Restart the harness's MCP server.
4. If you used `retrace_raw_export`, export the raw dump from a signed-in ReTrace tab instead;
   `python scripts/claude_permissions.py --merge <settings>` removes the
   `mcp__retrace__retrace_raw_export` rule an earlier merge wrote (it was an `ask` rule for a
   tool that no longer exists); remove it by hand if you deleted the sidecar.
5. Under `hybrid`, expect the harness to be refused the project's strings, evidence excerpts,
   tool log and graph (the answers say so and are in the egress ledger); findings, the
   assessment and the evidence list (ids, tools and locations, without the output's first line)
   still reach it.

## Air-gapped use

Works today, with limits worth stating plainly:

- **Does work**: `operating_profile = "offline_deterministic"` or `"local_only"`, deterministic
  analysis, Evidence Graph, assessment dashboard, reports and every export.
- **Checkable, not just claimed**: `GET /api/egress` reports whether anything has left this host,
  computed over the whole ledger. Under `local_only` with a loopback model every model request is
  recorded and none leaves, so `nothing_has_left_this_host` stays true and you can show it. With a
  declared lab host (`local_model_hosts`) requests do leave this machine for that host, so show
  `nothing_reached_an_undeclared_endpoint` instead, and `by_destination` for where they went.
  Reads served to an external harness through `servers/retrace_mcp.py` count as egress too.
- Component fingerprinting is offline only (version banners, in the static baseline and in
  `sbom`'s `detect_components`). The `sbom` server ships enabled, and two of its tools go online:
  `cve_lookup` sends a product name and version to api.osv.dev, and `scan_vulnerabilities` runs
  grype, which updates its vulnerability database over the network unless
  `GRYPE_DB_AUTO_UPDATE=false` (copy a database in for air-gapped use). Both are `network`-class
  tools, so they wait for approval. `generate_sbom` runs syft locally. ReTrace turns off syft's
  and grype's own update checks.
- The analysis-configuration hash in a report's reproducibility section no longer includes
  `nvd_online_lookup`, which was removed. Reports made before and after this change show
  different hashes for the same configuration.
- **Installation** uses a bundle built on a connected machine:

  ```bash
  python scripts/build_offline_bundle.py --out offline-bundle --extras local
  python scripts/build_offline_bundle.py --verify offline-bundle    # do this BEFORE carrying it
  ```

  The verify step installs the bundle into a throwaway environment **with the package index
  disabled**, so a missing dependency fails there rather than on the far side of the air gap where
  nothing can be fixed. Then carry the directory across and run `./install.sh` (or
  `install.ps1`); both pass `--no-index` to pip and fetch nothing.

  A bundle is built for **one platform and one Python minor version**. Wheels for Linux/x86_64 and
  CPython 3.12 will not install on Windows or on 3.10 — build one per target.
- **Not yet**: egress is prevented by configuration and recorded in an application-level ledger,
  not enforced at the process or network level. A determined operator can change the profile; a
  compromised process is not stopped by its own bookkeeping. Network-level enforcement (egress
  allow-list outside the application) is P2-S7.

## Schema migrations

The database schema is versioned. On start, ReTrace applies any pending migration — and **takes a
backup first**, using SQLite's own backup API rather than a file copy, because a copy taken while
a write is in flight can be torn and this is the one moment that must not produce a corrupt rescue
copy. If the backup cannot be taken, the migration does not run.

A failed migration leaves the database as it was and says where the backup is. ReTrace then
continues on the old schema rather than refusing to start, so a migration problem is not also an
outage.

```bash
python -c "from reforge import migrations, config; print(migrations.status(config.PROJECTS_DB))"
```

Every migration declares its reverse. To go back a version:

```bash
python -c "from reforge import migrations, config; print(migrations.rollback(config.PROJECTS_DB, to=1))"
```

## Retention

Off by default: `retention_days = 0` keeps everything.

When set, a project whose last update is older than the window is **hidden, not erased** — the row
stays and `restore_project()` brings it back. Automatically destroying an engagement's findings on
a timer is not something a tool should do: a retention policy is usually set once, by someone
estimating, and the first time it fires on real work it has to be recoverable.

Permanent removal is a separate, deliberate step that shows you the list first:

```bash
curl -H "X-Reforge-Token: …" localhost:8000/api/retention            # what would go
curl -X POST -H "X-Reforge-Token: …" "localhost:8000/api/retention/purge?confirm=true"
```

Purging is audited with the project ids it removed.

Pre-migration backups are pruned to the most recent `backup_retention_count` (default 10). Each is
a full copy, and an unbounded series eventually fills the disk the product is protecting. The
backup just taken is never pruned.

## Concurrent edits

Project writes are version-checked. If two people have the same project open and both save, the
second gets a conflict rather than silently discarding the first one's findings — the API answers
with the current version and the message says to reload and re-apply.

## Upgrading

1. Stop ReTrace.
2. Back up `$REFORGE_STATE_DIR` — a plain directory copy is enough.
3. `pip install --upgrade retrace`
4. Start it and read the banner.

Settings and keys live in the config directory and are not touched by an upgrade. Back it up
with the state directory (`retrace check` names both).

**Upgrading past batch 27.** `settings.json`, `.reforge_secrets.json` and the harness token
move from the state directory into the config directory at the first start, when the config
directory is the default one (see "Moving an older install's files"). For a source checkout
without `REFORGE_STATE_DIR` that is the per-user folder, outside the checkout. With
`REFORGE_CONFIG_DIR` or `REFORGE_STATE_DIR` set nothing is moved, and the files are listed as
left behind: move them yourself. After the upgrade, run `retrace check` and read its "left
behind" lines.

`reforge/config.py` no longer carries a `USER SETTINGS` block, and nothing reads the values you
typed there. Earlier versions applied that block in memory at every start that had no
`settings.json`, and never wrote it anywhere: if you relied on it, set those values again in the
Settings view or with `retrace config set` (a key typed there goes in the Settings view's keys
section, which writes the secrets store). Safety settings were never read from it. A settings
file without `llm_provider` now resolves to `local` (it was `auto`, which picked a cloud provider
when its key was set): name the cloud provider explicitly. A `local_api_key` left in
`settings.json` is ignored with a note in the log; put it in the secrets store. The masked key
tails (`anthropic_key_masked`, `openrouter_key_masked`) are gone from `GET /api/settings`:
`GET /api/secrets` says whether each key is set. A client that changes settings must send
`"confirm_relaxation": true` with a change that relaxes the posture (it gets a 409 otherwise).
Live evaluations with `--model anthropic` read the key from `ANTHROPIC_API_KEY` only.

**Upgrading past W25-3.** An install that uses `identity_provider=oidc_bearer` with no
`oidc_audience` refuses every bearer token (503, "oidc_audience is not configured") until the
audience is set; an `oidc_role_map` that relied on groups named like ReTrace roles granting those
roles must now map them explicitly. A custom playbook saved under the id of a bundled one is
ignored with a warning in the log (rename it to keep it), and an ownerless project on `team` is
hidden from analysts until an owner is assigned (see the `team` section). A `settings.json` that
cannot be parsed now stops the start instead of falling back to defaults.

## Verifying a release

```bash
sha256sum -c SHA256SUMS
python scripts/build_release.py --check-only --out dist   # from a checkout
```

The release artifacts are checked against an allow-list: no `.git`, no database or WAL, no
`projects/`, `workspace/`, `sessions/`, `jobs/`, no caches, no samples, no secrets. CI runs the
same script, so "it passed in CI" and "the artifact you received" mean the same thing.

## Support bundle

There is no sanitized support-bundle command yet (P3). Until there is, when reporting a problem
send the **startup banner**, the version (`pip show retrace`), and the relevant log lines —
and nothing from `workspace/`, which holds customer binaries.

## Uninstall

```bash
pip uninstall retrace
rm -rf "$REFORGE_STATE_DIR"     # this deletes every project, sample and finding
```

The state directory is the only thing outside the virtualenv. Deleting it is irreversible, and
revoking any provider key you configured is a separate step at the provider.
