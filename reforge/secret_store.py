"""The secrets ReTrace keeps: the closed list of provider keys, their status, and every write.

Batch 27 (ADR 0001 amendment). A secret lives in exactly two places: the secrets store in the
config directory (`config.SECRETS_FILE`, 0600, written atomically under `auth.secrets_lock`) or
the process environment. Never in `settings.json`, never in a source file, never in an API
answer, a log line, the audit trail, a report or an export: not even a fragment of it (no "last
four characters"). What anyone outside this module learns about a key is `{set, source}`.

The list of names is closed (`NAMES`): an API caller cannot create a new entry in the store, so
the store cannot be used to smuggle anything else in, and nothing it holds can be read back
through a name the UI made up. The access token (`auth.TOKEN_KEY`) and the Neo4j password are
also kept in the store, but they are not provider keys: the token is rotated by
`auth.rotate_access_token`, the Neo4j password is read from the store or REFORGE_NEO4J_PASSWORD,
and neither is reachable through this module's write path.

`looks_like_a_secret` is what the settings writer uses to refuse a key pasted into an ordinary
field: a value the outbound redaction would change, or one with a known key prefix.
"""
from __future__ import annotations

import logging
import os
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

log = logging.getLogger("reforge.secrets")

#: The file name of the secrets store in the config directory.
STORE_FILENAME = ".reforge_secrets.json"

#: Every secret name ReTrace knows, in display order. Closed: nothing else is accepted.
NAMES: tuple[str, ...] = ("anthropic_api_key", "openrouter_api_key", "local_api_key")

#: The environment variable that supplies each secret. The environment wins over the store.
#: `local_api_key` keeps the variable it had as a setting (REFORGE_LOCAL_API_KEY).
ENV_VARS: dict[str, str] = {
    "anthropic_api_key": "ANTHROPIC_API_KEY",
    "openrouter_api_key": "OPENROUTER_API_KEY",
    "local_api_key": "REFORGE_LOCAL_API_KEY",
}

#: What the local provider sends as its bearer token when no key is set. Most local servers
#: (Ollama, llama.cpp, LM Studio) ignore it, and the OpenAI SDK refuses an empty key. Not a
#: secret: it is never reported as a set key, and redaction does not treat it as one.
LOCAL_KEY_PLACEHOLDER = "ollama"

#: Bounds on a value given through the API.
MAX_VALUE_CHARS = 512

#: A key in the wrong slot: an OpenRouter key sent to Anthropic (or the reverse) would hand one
#: provider the other's credential.
_WRONG_SLOT = {
    "anthropic_api_key": ("sk-or-",),
    "openrouter_api_key": ("sk-ant-",),
}

#: Known credential shapes: the shapes `tests/test_no_secret_literals.py` keeps out of every
#: tracked file, plus OpenRouter's. `.githooks/pre-commit` (POSIX sh, it cannot import this)
#: refuses staged content matching the same expressions; a test keeps the three in step. The
#: settings writer refuses these AND anything the outbound redaction would change (broader).
KEY_PATTERNS: dict[str, str] = {
    "AWS access key id": r"(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}",
    "Google API key": r"AIza[0-9A-Za-z_-]{30,}",
    "GitHub token": r"(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{30,}",
    "GitHub fine-grained token": r"github_pat_[0-9A-Za-z_]{20,}",
    "GitLab token": r"glpat-[0-9A-Za-z_-]{10,}",
    "Slack token": r"xox[abposr]-[0-9A-Za-z-]{10,}",
    "Anthropic key": r"sk-ant-[0-9A-Za-z_-]{10,}",
    "OpenRouter key": r"sk-or-[0-9A-Za-z_-]{20,}",
    "OpenAI key": r"sk-(?:proj-)?[0-9A-Za-z]{32,}",
    "OpenAI project or service key": r"sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}",
    "Hugging Face token": r"hf_[A-Za-z0-9]{30,}",
    "Stripe key": r"(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,}",
    "private key block": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "JSON Web Token": r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
}
_KEY_RE = re.compile("|".join(f"(?:{p})" for p in KEY_PATTERNS.values()))


class SecretRefused(ValueError):
    """A secret name or value refused. The message never contains the value."""


class StoreUnavailable(RuntimeError):
    """The store could not be read or written (unreadable, a link, locked too long). Nothing was
    written. The message names the file, never a value."""


# --------------------------------------------------------------------------- names and values
def check_name(name: Any) -> str:
    """`name` when it is one of `NAMES`, else SecretRefused. Never quotes an unknown name back
    beyond a short, printable prefix (it is the caller's text)."""
    if isinstance(name, str) and name in NAMES:
        return name
    raise SecretRefused(f"unknown secret name; the known names are {', '.join(NAMES)}")


def value_problem(name: str, value: Any) -> str:
    """Why `value` cannot be stored as `name`, or "". Never quotes the value."""
    if not isinstance(value, str):
        return "the value must be a string"
    if not value:
        return "the value is empty; use DELETE to remove a key"
    if len(value) > MAX_VALUE_CHARS:
        return f"the value is longer than {MAX_VALUE_CHARS} characters"
    if any(ch.isspace() for ch in value):
        return "the value contains whitespace (a key has none; check what was pasted)"
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in value):
        return "the value contains characters a key does not have (printable ASCII only)"
    if name == "local_api_key" and value == LOCAL_KEY_PLACEHOLDER:
        return f"'{LOCAL_KEY_PLACEHOLDER}' is the placeholder sent when no key is set; nothing to store"
    for prefix in _WRONG_SLOT.get(name, ()):
        if value.startswith(prefix):
            other = "an OpenRouter" if prefix == "sk-or-" else "an Anthropic"
            return f"this looks like {other} key, not a key for {name}"
    return ""


def looks_like_a_secret(value: Any) -> bool:
    """Whether a value about to be written into `settings.json` looks like a credential: it has
    a known key shape, or the outbound redaction would change it (a URL with `user:password@`,
    `token=...`, a long hex run, a bearer header, a known secret)."""
    if not isinstance(value, str) or not value:
        return False
    if _KEY_RE.search(value):
        return True
    from . import redact

    try:
        return redact.redact(value) != value
    except Exception:  # noqa: BLE001 - a check that fails refuses
        return True


def secret_shaped_paths(values: dict[str, Any]) -> list[str]:
    """The keys of `values` (a settings change) whose value, or any string inside it (list items,
    object keys and values), looks like a credential. Names only, never values."""
    found: list[str] = []

    def walk(obj: Any) -> bool:
        if isinstance(obj, str):
            return looks_like_a_secret(obj)
        if isinstance(obj, dict):
            return any(walk(k) or walk(v) for k, v in obj.items())
        if isinstance(obj, (list, tuple)):
            return any(walk(v) for v in obj)
        return False

    for key, value in (values or {}).items():
        if walk(value):
            found.append(str(key))
    return found


# --------------------------------------------------------------------------- status
def env_value(name: str, environ: dict[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    return str(env.get(ENV_VARS[name], "") or "")


def status_of(name: str, stored: dict[str, Any], environ: dict[str, str] | None = None
              ) -> dict[str, Any]:
    """`{set, source}` for one name: `env` when its variable is set (it wins), `store` when the
    store holds a non-empty value, else `{set: False, source: None}`. Nothing of the value."""
    if env_value(name, environ):
        return {"set": True, "source": "env"}
    value = stored.get(name) if isinstance(stored, dict) else None
    if isinstance(value, str) and value:
        return {"set": True, "source": "store"}
    return {"set": False, "source": None}


def status(stored: dict[str, Any], environ: dict[str, str] | None = None
           ) -> dict[str, dict[str, Any]]:
    """`GET /api/secrets`: every name in `NAMES`, in order."""
    return {name: status_of(name, stored, environ) for name in NAMES}


def effective(name: str, stored: dict[str, Any], environ: dict[str, str] | None = None) -> str:
    """The value in force for `name`: the environment's, else the store's, else "" (the local
    provider then sends `LOCAL_KEY_PLACEHOLDER`, decided by `config`)."""
    env = env_value(name, environ)
    if env:
        return env
    value = stored.get(name) if isinstance(stored, dict) else None
    return value if isinstance(value, str) else ""


# --------------------------------------------------------------------------- the store
def store_path(config_dir) -> Path:
    return Path(config_dir) / STORE_FILENAME


def read(config_dir) -> dict[str, Any]:
    """The store's content ({} when there is none). Raises `auth.SecretsUnreadable` for a store
    that exists and cannot be used (a link is not followed)."""
    from . import auth

    return dict(auth.read_secrets_file(store_path(config_dir)) or {})


def update(config_dir, changes: dict[str, Any], *, remove: Iterable[str] = ()) -> None:
    """Merge `changes` into the store and drop the keys in `remove`, as one atomic write under
    the store's lock (`auth.secrets_lock`, bounded wait; `auth.atomic_write_json`: temporary
    file, fsync, rename, 0600). A store that exists and cannot be read is never overwritten.
    Raises StoreUnavailable (message without values)."""
    from . import auth

    path = store_path(config_dir)
    try:
        with auth.secrets_lock(Path(config_dir)):
            current = dict(auth.read_secrets_file(path) or {})
            current.update({k: v for k, v in changes.items() if v is not None})
            for key in remove:
                current.pop(key, None)
            auth.atomic_write_json(path, current)
    except (OSError, auth.SecretsUnreadable, auth.SecretsBusy) as exc:
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
        raise StoreUnavailable(f"the secrets store {path} could not be written ({reason})"
                               ) from None


def put(config_dir, name: str, value: str) -> None:
    """Store one provider key. SecretRefused for a name outside `NAMES` or a value of the wrong
    shape; StoreUnavailable when the store cannot be written."""
    check_name(name)
    problem = value_problem(name, value)
    if problem:
        raise SecretRefused(problem)
    update(config_dir, {name: value})


def delete(config_dir, name: str) -> bool:
    """Remove one provider key from the store. Returns whether the store held it."""
    check_name(name)
    held = bool(read(config_dir).get(name))
    update(config_dir, {}, remove=(name,))
    return held


# --------------------------------------------------------------------------- the test call
#: The network a connection test uses, replaced by tests with an `httpx.MockTransport`. The
#: gateway's hooks still run on every request (`model_gateway.http_client`).
PROBE_TRANSPORT = None
PROBE_TIMEOUT_S = 10.0
ANTHROPIC_BASE = "https://api.anthropic.com"
ANTHROPIC_VERSION = "2023-06-01"


def _probe_request(name: str, cfg) -> tuple[str, str, dict[str, str], Any]:
    """(provider, url, headers, endpoint) of the one request a test makes. No target data: a
    model listing (Anthropic, local) or the key's own record (OpenRouter, whose model listing
    is public and would accept any key)."""
    from . import llm_openrouter, model_gateway

    if name == "anthropic_api_key":
        url = f"{ANTHROPIC_BASE}/v1/models?limit=1"
        headers = {"x-api-key": str(cfg.ANTHROPIC_API_KEY or ""),
                   "anthropic-version": ANTHROPIC_VERSION}
        return "anthropic", url, headers, model_gateway.classify_endpoint(
            ANTHROPIC_BASE, provider="anthropic")
    if name == "openrouter_api_key":
        base = llm_openrouter.BASE_URL.rstrip("/")
        headers = {"Authorization": f"Bearer {cfg.OPENROUTER_API_KEY or ''}"}
        return "openrouter", f"{base}/key", headers, model_gateway.classify_endpoint(
            base, provider="openrouter")
    base = str(cfg.LOCAL_BASE_URL or "").rstrip("/")
    key = str(cfg.LOCAL_API_KEY or "")
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    return "local", f"{base}/models", headers, model_gateway.classify_endpoint(
        base, list(cfg.LOCAL_MODEL_HOSTS or []))


def _outcome(status: int) -> tuple[bool, str]:
    if 200 <= status < 300:
        return True, f"connected: the provider accepted the request (HTTP {status})"
    if status in (401, 403):
        return False, f"the provider refused the key (HTTP {status})"
    if status == 404:
        return False, "the endpoint was not found (HTTP 404); check the base URL"
    if status == 429:
        return False, "the provider is rate limiting this key (HTTP 429); the key was accepted"
    return False, f"the provider answered HTTP {status}"


async def probe(name: str, cfg) -> dict[str, Any]:
    """One request that carries no target data, through the egress gateway (declared metadata,
    purpose `server_probe`, recorded in the ledger, refused where the operating profile refuses
    the provider). Returns `{ok, detail}`; the detail is built here from the HTTP status or the
    exception's type, never from the provider's answer, and never names the key."""
    from . import model_gateway

    check_name(name)
    if name != "local_api_key" and not effective(name, getattr(cfg, "_secrets", {}) or {}):
        return {"ok": False, "detail": "no key is set"}
    if name == "local_api_key" and not str(cfg.LOCAL_BASE_URL or ""):
        return {"ok": False, "detail": "no local model endpoint is set (local_base_url)"}
    if name == "local_api_key" and _cleartext_off_host(cfg):
        return {"ok": False, "detail": PLAIN_HTTP_REFUSAL}
    provider, url, headers, endpoint = _probe_request(name, cfg)
    model = model_for(provider, cfg)
    try:
        model_gateway.guard("", provider=provider, model=model, purpose="server_probe",
                            cfg=cfg, declared=model_gateway.DataClass.METADATA,
                            endpoint=endpoint)
    except model_gateway.EgressDenied as exc:
        return {"ok": False, "detail": f"not sent: {_reason(exc)}"}
    try:
        client = model_gateway.http_client(timeout=PROBE_TIMEOUT_S,
                                           trust_env=provider != "local",
                                           transport=PROBE_TRANSPORT)
        with model_gateway.unmetered():
            async with client:
                async with client.stream("GET", url, headers=headers) as resp:
                    code = int(resp.status_code)
    except model_gateway.EgressDenied as exc:
        return {"ok": False, "detail": f"not sent: {_reason(exc)}"}
    except Exception as exc:  # noqa: BLE001 - transport errors, timeouts: named by type only
        return {"ok": False, "detail": f"could not connect ({type(exc).__name__})"}
    finally:
        model_gateway.end_send()
    ok, detail = _outcome(code)
    return {"ok": ok, "detail": detail}


#: The answer of a local key test that would send a real key over plain http off this machine.
PLAIN_HTTP_REFUSAL = "refused: the key would travel unencrypted to a non-local host"


def _cleartext_off_host(cfg) -> bool:
    """A real local key (not the placeholder) and `local_base_url` over plain http to a host
    that is not this machine (security NOTE 4): the test does not send it."""
    from urllib.parse import urlsplit

    key = str(getattr(cfg, "LOCAL_API_KEY", "") or "")
    if not key or key == LOCAL_KEY_PLACEHOLDER:
        return False
    try:
        parts = urlsplit(str(cfg.LOCAL_BASE_URL or ""))
    except ValueError:
        return True
    if parts.scheme.lower() != "http":
        return False
    host = (parts.hostname or "").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return False
    import ipaddress

    try:
        return not ipaddress.ip_address(host).is_loopback
    except ValueError:
        return True


def _reason(exc: Exception) -> str:
    """The gateway's refusal reason (its own text: the profile, the data class, the endpoint),
    stripped of anything that looks like a secret all the same."""
    from . import redact

    return redact.redact(str(getattr(exc, "reason", "") or exc))[:300]


def model_for(provider: str, cfg) -> str:
    try:
        return str(cfg.model_for(provider) or "")
    except Exception:  # noqa: BLE001 - the ledger's model column only
        return ""
