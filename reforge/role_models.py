"""Which model each team role runs on, inside the egress profile (ADR 0009, batch 24).

A binding maps a key to a model reference. Keys are `lead`, `*` (every role not named) and any
role name from `team.load_roles()`. A reference is a string:

* `inherit`: the binding for `*`, or else the install's current single model;
* `local:<model>`, `anthropic:<model>`, `openrouter:<model>`.

What a reference is ALLOWED to do is never decided here by its provider's name. Its class is
decided by where its requests go (`model_gateway.classify_endpoint`): `local` is a loopback
endpoint, `lab` a host declared in `local_model_hosts`, `cloud` everything else, a `local:`
model on an undeclared host included. `validate` gives an operator a clear message at save time;
the gateway (`model_gateway.guard`) is still the control at call time, and refuses whatever
slips past this module.

Owner decisions (ADR 0009, 2026-12-15) applied here:
* D1: outside `hybrid` a run is all local (local and lab) or all cloud, never mixed.
* D2: under `hybrid` mixing is allowed; a cloud model on a code-reading role is a warning.
* D3: an install-wide binding that a project may override (`session.model_settings`); the
  egress profile follows the project.
* D4: a fallback stays in its primary's family (local to local, cloud to cloud).

Nothing here lets a role file or a model choose a model: bindings come from settings only.
"""
from __future__ import annotations

import contextlib
import contextvars
import logging
import re
from typing import Any

log = logging.getLogger("reforge")

# The grammar of a binding, here and nowhere else: settings, the routes, the report and the
# export import it.
INHERIT = "inherit"
#: The keys every binding may use besides the role names of `team.load_roles()`. Neither may be
#: a role's own name (`team._parse` refuses a role file named either).
ROLE_KEYS = ("lead", "*")
PROVIDERS = ("local", "anthropic", "openrouter")
#: Providers whose references are always cloud. What a `local:` reference is (loopback, lab or
#: an undeclared host) is decided by its endpoint (`ref_class`), never by its name.
CLOUD_PROVIDERS = ("anthropic", "openrouter")
MODEL_RE = re.compile(r"^[A-Za-z0-9._:/@+-]{1,120}$")
#: A role name as a binding key: a lowercase letter, then up to 31 lowercase letters, digits,
#: `_` or `-`. A role whose name is outside it runs on `*` and cannot be bound on its own.
KEY_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
#: A reference (contract section 1): `inherit`, or `<provider>:<model>`.
REF_RE = re.compile(r"^(?:inherit|(?:local|anthropic|openrouter):[A-Za-z0-9._:/@+-]{1,120})$")
#: What a model name never needs and a URL with credentials has: a scheme, or `user:pass@`.
#: Refused in a reference and masked wherever one is shown (`show_ref`).
CREDENTIAL_RE = re.compile(r"://|[^:/@]+:[^@/]*@")
#: The most keys one binding may hold: `lead`, `*` and the roles.
MAX_KEYS = 32
#: The operating profiles, narrowest first.
PROFILES = ("offline_deterministic", "local_only", "hybrid", "frontier")
REF_GRAMMAR = ("inherit, local:<model>, anthropic:<model> or openrouter:<model>, the model "
               "part letters, digits and . _ : / @ + -, at most 120 characters, with no "
               "scheme (://) and no user:password@")

CLASS_LOCAL, CLASS_LAB, CLASS_CLOUD = "local", "lab", "cloud"
#: The two families D1 and D4 speak of: own compute (local and lab) and cloud.
FAMILY_OWN, FAMILY_CLOUD = "local", "cloud"

#: Roles that read code by their job, whatever their servers (D2).
CODE_READING_ROLES = ("static", "dynamic", "reconstruct", "validator")
#: What `warnings` says of a cloud model on a code-reading role under `hybrid` (D2).
CODE_WARNING = "the role will not see decompiler or disassembly output"
#: What `warnings` says when two different local models share this machine.
RELOAD_WARNING = "each switch reloads a model on this machine"


class BadReference(ValueError):
    """A string that is not a model reference."""


# --------------------------------------------------------------------------- references
def parse(ref: str) -> tuple[str, str] | None:
    """(provider, model) of a reference; None for `inherit`. Raises BadReference otherwise."""
    if not isinstance(ref, str):
        raise BadReference("a model reference is a string")
    text = ref
    if text == INHERIT:
        return None
    provider, sep, model = text.partition(":")
    if (not sep or provider not in PROVIDERS or not MODEL_RE.fullmatch(model)
            or CREDENTIAL_RE.search(model)):
        # The text is never quoted back: the grammar admits `user:pass@host`-shaped strings.
        raise BadReference(f"not a model reference ({REF_GRAMMAR})")
    return provider, model


def is_ref(ref: Any) -> bool:
    """Whether `ref` is a reference exactly as written (no surrounding space)."""
    try:
        parse(ref)
    except BadReference:
        return False
    return True


def is_key(key: Any) -> bool:
    """Whether `key` is a binding key exactly as written: `lead`, `*` or a role name."""
    return isinstance(key, str) and (key in ROLE_KEYS or bool(KEY_RE.match(key)))


def show_ref(ref: Any) -> str:
    """A reference as a screen, the report or the export prints it: "" for anything that is not
    one, and a scheme or a `user:password@` part masked (a value stored before they were
    refused)."""
    text = str(ref or "").strip()
    if not REF_RE.match(text):
        return ""
    provider, _sep, model = text.partition(":")
    if model and CREDENTIAL_RE.search(model):
        return f"{provider}:[credentials masked]"
    return text


def _show(ref: Any) -> str:
    """A reference as a message quotes it: printable, bounded."""
    text = re.sub(r"[^\x20-\x7e]", "?", str(ref))
    return "'" + (text[:60] + "..." if len(text) > 60 else text) + "'"


def _cfg(cfg=None):
    if cfg is None:
        from . import config as cfg
    return cfg


def install_model(cfg=None) -> tuple[str, str]:
    """(provider, model) the install runs on today: `llm_provider` and its model setting."""
    cfg = _cfg(cfg)
    provider = str(getattr(cfg, "LLM_PROVIDER", "") or "none")
    attr = {"local": "LOCAL_MODEL", "openrouter": "OPENROUTER_MODEL",
            "anthropic": "ANTHROPIC_MODEL"}.get(provider)
    return provider, (str(getattr(cfg, attr, "") or "") if attr else "")


def provider_class(provider: str, cfg=None) -> str:
    """"local" | "lab" | "cloud" for a provider, decided by its endpoint (`model_gateway`).
    The `local` provider is classified by `local_base_url` and `local_model_hosts`: loopback is
    local, a declared host is lab, anything else is cloud. A cloud provider is cloud wherever its
    URL points. No provider ("none") sends nothing: local."""
    from . import model_gateway
    cfg = _cfg(cfg)
    provider = str(provider or "")
    if model_gateway.is_remote(provider):
        return CLASS_CLOUD
    if provider != "local":
        return CLASS_LOCAL
    ep = model_gateway.classify_endpoint(str(getattr(cfg, "LOCAL_BASE_URL", "") or ""),
                                         getattr(cfg, "LOCAL_MODEL_HOSTS", None) or [])
    if ep.loopback:
        return CLASS_LOCAL
    if ep.declared:
        return CLASS_LAB
    return CLASS_CLOUD


def ref_class(ref: str, cfg=None) -> str:
    """"local" | "lab" | "cloud" of a reference, by its endpoint. `inherit` is the class of the
    install's current model. Raises BadReference for a string that is not a reference."""
    parsed = parse(ref)
    provider = parsed[0] if parsed else install_model(cfg)[0]
    return provider_class(provider, cfg)


def family(cls: str) -> str:
    """The family of a class: own compute (local, lab) or cloud."""
    return FAMILY_CLOUD if cls == CLASS_CLOUD else FAMILY_OWN


def same_family(a: str, b: str) -> bool:
    return family(a) == family(b)


# --------------------------------------------------------------------------- roles
#: The project whose analyst library roles a binding check may name (`roles_of`); None: the
#: install's only.
_PROJECT: contextvars.ContextVar = contextvars.ContextVar("retrace_binding_project",
                                                         default=None)


@contextlib.contextmanager
def roles_of(project):
    """Inside: `validate`, `warnings` and `code_reading` know `project`'s library roles (an id
    or a session; batch 26). A project's roles are never known outside its own check."""
    token = _PROJECT.set(project)
    try:
        yield
    finally:
        _PROJECT.reset(token)


def _roles(project=None) -> dict[str, dict[str, Any]]:
    """The roles a binding may name: `team.roles_for(project)` (else the project `roles_of`
    names), the analyst library's roles of the install and of that project included."""
    if project is None:
        project = _PROJECT.get()
    try:
        from . import team
        return team.roles_for(project)
    except Exception:  # noqa: BLE001 - an unreadable role directory is no role
        return {}


_CODE_SERVERS: set | None = None


def code_servers() -> set:
    """Servers whose manifest declares a tool whose output is code or bytes
    (`model_gateway.CODE_OUTPUT_TOOLS`, `BYTES_OUTPUT_TOOLS`): ghidra and x64dbg today."""
    global _CODE_SERVERS
    if _CODE_SERVERS is None:
        from . import model_gateway
        found: set = set()
        code = model_gateway.CODE_OUTPUT_TOOLS | model_gateway.BYTES_OUTPUT_TOOLS
        try:
            from . import mcp_manifest
            reg = mcp_manifest.registry()
            for server in reg.servers():
                manifest = reg.get(server)
                names = [str(getattr(t, "name", "") or "").lower()
                         for t in (getattr(manifest, "tools", None) or [])]
                if server != "builtin" and any(n in code for n in names):
                    found.add(server)
        except Exception:  # noqa: BLE001 - the two that certainly do
            found = set()
        _CODE_SERVERS = found or {"ghidra", "x64dbg"}
    return set(_CODE_SERVERS)


def code_reading(role: Any) -> bool:
    """Whether a role reads code: by its job (`CODE_READING_ROLES`) or because one of its
    servers returns decompiled code, disassembly, strings dumps or memory (`code_servers`). A
    role named by a string is looked up among the roles of the project `roles_of` names."""
    if isinstance(role, str):
        name, servers = role, (_roles().get(role) or {}).get("servers") or []
    elif isinstance(role, dict):
        name, servers = str(role.get("name") or ""), role.get("servers") or []
    else:
        return False
    return name in CODE_READING_ROLES or bool(set(servers) & code_servers())


# --------------------------------------------------------------------------- effective binding
def _clean_map(value: Any) -> dict[str, str]:
    """A binding as stored: str keys to str values; anything else is dropped (an unreadable
    value is `{}`, every role `inherit`)."""
    if not isinstance(value, dict):
        return {}
    return {k.strip(): v.strip() for k, v in value.items()
            if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip()}


def _install_map(cfg, name: str) -> dict[str, str]:
    """The install-wide binding (`role_models`, `role_fallbacks`): the exported module value
    when there is one, else the settings object's field, else `{}`."""
    value = getattr(cfg, name.upper(), None)
    if value is None:
        value = getattr(getattr(cfg, "SETTINGS", None), name, None)
    return _clean_map(value)


def install_profile(cfg=None) -> str:
    """The install's operating profile, as the gateway reads it (`model_gateway.
    install_profile`: the `OPERATING_PROFILE` facade; an unknown value is hybrid)."""
    from . import model_gateway
    return model_gateway.install_profile(_cfg(cfg)).value


def _override(session) -> dict[str, Any]:
    """`session.model_settings` (the project's override), {} when there is none. Nothing else
    of the session is read: `/api/roles` passes a stand-in with only that attribute."""
    value = getattr(session, "model_settings", None) if session is not None else None
    return value if isinstance(value, dict) else {}


def team_install(cfg=None) -> bool:
    """A shared install (any deployment profile but `workstation`): it never runs `frontier`."""
    cfg = _cfg(cfg)
    deployment = getattr(cfg, "DEPLOYMENT_PROFILE", None)
    if deployment is None:
        deployment = getattr(getattr(cfg, "SETTINGS", None), "deployment_profile", "workstation")
    return str(deployment or "workstation") != "workstation"


def project_profile(session, cfg=None) -> str | None:
    """The profile a project's override sets, or None (the install's applies).

    Fails closed like the stored override (`session.load_model_settings`): a value present but
    unreadable is `local_only`. A project's `frontier` on a team install is capped: the install's
    profile applies (the routes refuse to save it; this is the control at call time)."""
    raw = _override(session).get("operating_profile")
    if raw is None:
        return None
    value = raw.strip().lower() if isinstance(raw, str) else ""
    if value not in PROFILES:
        return "local_only"
    if value == "frontier" and team_install(cfg):
        return None
    return value


def effective(session, cfg=None) -> dict[str, Any]:
    """What applies to `session`: {"profile", "role_models", "role_fallbacks", "source":
    {"profile", "role_models", "role_fallbacks": "install" | "project"}}.

    A project's override (`session.model_settings`: `operating_profile`, `role_models`,
    `role_fallbacks`, each optional) replaces the install's value of that key whole: a binding
    is never merged from both, so one validated binding is what runs."""
    cfg = _cfg(cfg)
    ov = _override(session)
    out: dict[str, Any] = {"source": {}}
    p = project_profile(session, cfg)
    out["profile"] = p or install_profile(cfg)
    out["source"]["profile"] = "project" if p else "install"
    for name in ("role_models", "role_fallbacks"):
        if ov.get(name) is not None:
            # Present: the project's, whole; unreadable is {} (every role inherits).
            out[name], out["source"][name] = _clean_map(ov[name]), "project"
        else:
            out[name], out["source"][name] = _install_map(cfg, name), "install"
    return out


def _binding_for(bindings: dict[str, str], key: str) -> tuple[str, str]:
    """(ref, source) bound to `key`: its own entry ("role"), else `*` ("default"), else the
    install's model ("install", ref `inherit`). An entry that is not a valid reference is
    skipped, as `inherit` (logged): the validator refuses it at save time."""
    order = [("*", "default")] if key == "*" else [(key, "role"), ("*", "default")]
    for k, source in order:
        ref = bindings.get(k)
        if not ref or ref == INHERIT:
            continue
        try:
            parse(ref)
        except BadReference:
            log.warning("role model for %r is not a reference; using inherit", k)
            continue
        return ref, source
    return INHERIT, "install"


def _concrete(ref: str, cfg) -> tuple[str, str]:
    parsed = parse(ref) if ref != INHERIT else None
    return parsed if parsed else install_model(cfg)


def resolve(session, role: str, cfg=None) -> dict[str, Any]:
    """Where `role` runs for `session`: {"provider", "model", "class", "fallback":
    {"provider", "model", "class", "ref"} | None, "ref", "source", "scope"}.

    `role` is a role name, `lead`, or `*` (a single agent). `ref` is the reference that decided
    (`inherit` when nothing is bound), `source` where it came from ("role": its own key,
    "default": `*`, "install": the install's single model), `scope` whose binding it is
    ("install" or "project"). A fallback is the role's own entry in `role_fallbacks`, else the
    `*` one; it is given only when it is a different model of the same family (D4), and the
    gateway is still the control at call time."""
    cfg = _cfg(cfg)
    eff = effective(session, cfg)
    ref, source = _binding_for(eff["role_models"], str(role or "*"))
    provider, model = _concrete(ref, cfg)
    cls = provider_class(provider, cfg)
    out: dict[str, Any] = {"provider": provider, "model": model, "class": cls, "ref": ref,
                           "source": source, "scope": eff["source"]["role_models"],
                           "fallback": None}
    fb = _fallback_ref(eff["role_fallbacks"], str(role or "*"))
    if fb is not None:
        if fb == INHERIT:
            fprov, fmodel = _concrete(_binding_for(eff["role_models"], "*")[0], cfg)
        else:
            fprov, fmodel = parse(fb)
        fcls = provider_class(fprov, cfg)
        if (fprov, fmodel) != (provider, model) and fprov != "none" and same_family(cls, fcls):
            out["fallback"] = {"provider": fprov, "model": fmodel, "class": fcls, "ref": fb}
        elif not same_family(cls, fcls):
            log.warning("fallback for %r crosses from %s to %s; not used", role, cls, fcls)
    return out


def _fallback_ref(fallbacks: dict[str, str], key: str) -> str | None:
    for k in (key, "*"):
        ref = fallbacks.get(k)
        if not ref:
            continue
        try:
            parse(ref)
        except BadReference:
            continue
        return ref
    return None


# --------------------------------------------------------------------------- validation
def _check_maps(bindings: Any, fallbacks: Any, errors: list[str]) -> tuple[dict, dict]:
    maps = []
    for label, value in (("role_models", bindings), ("role_fallbacks", fallbacks)):
        if value is None:
            value = {}
        if not isinstance(value, dict):
            errors.append(f"{label} must be an object mapping a role to a model reference")
            maps.append({})
            continue
        clean: dict[str, str] = {}
        for k, v in value.items():
            if not isinstance(k, str) or not is_key(k.strip()):
                errors.append(f"{label}: a key is not a role name (lead, * or a role name)")
                continue
            if not isinstance(v, str):
                errors.append(f"{label}[{k}]: a model reference is a string")
                continue
            clean[k.strip()] = v
        maps.append(clean)
    return maps[0], maps[1]


def _keys_known(label: str, m: dict[str, str], roles: dict, errors: list[str]) -> None:
    for k in m:
        if k not in ROLE_KEYS and k not in roles:
            errors.append(f"{label}: unknown role {_show(k)} (lead, *, or one of: "
                          f"{', '.join(sorted(roles)) or 'no roles'})")


def _refs_parse(label: str, m: dict[str, str], errors: list[str]) -> dict[str, str]:
    ok: dict[str, str] = {}
    for k, v in m.items():
        try:
            parse(v)
        except BadReference as exc:
            errors.append(f"{label}[{k}]: {exc}")
            continue
        ok[k] = v
    return ok


def _effective_rows(bindings: dict[str, str], fallbacks: dict[str, str], roles: dict,
                    cfg) -> list[dict[str, Any]]:
    """Every agent a run could start under this binding (lead, `*`, each role, each named
    key) with its primary and its fallback, resolved as `resolve` does."""
    keys = list(dict.fromkeys(["lead", "*", *sorted(roles), *bindings, *fallbacks]))
    rows = []
    for key in keys:
        ref, source = _binding_for(bindings, key)
        provider, model = _concrete(ref, cfg)
        row: dict[str, Any] = {"key": key, "ref": ref, "source": source, "provider": provider,
                               "model": model, "class": provider_class(provider, cfg),
                               "fallback": None}
        fb = _fallback_ref(fallbacks, key)
        if fb is not None:
            fref = _binding_for(bindings, "*")[0] if fb == INHERIT else fb
            fprov, fmodel = _concrete(fref, cfg)
            row["fallback"] = {"ref": fb, "provider": fprov, "model": fmodel,
                               "class": provider_class(fprov, cfg),
                               "explicit": fallbacks.get(key) == fb}
        rows.append(row)
    return rows


def _where(provider: str, cfg) -> str:
    from . import model_gateway
    if provider != "local":
        return provider
    ep = model_gateway.classify_endpoint(str(getattr(cfg, "LOCAL_BASE_URL", "") or ""),
                                         getattr(cfg, "LOCAL_MODEL_HOSTS", None) or [])
    return ep.destination


def _mixing(rows: list[dict[str, Any]], prof: str) -> str:
    """D1: outside `hybrid`, the message naming the keys of each family and their classes when
    the rows mix own compute and cloud; "" when they do not. Never a reference."""
    if prof == "hybrid":
        return ""
    fams: dict[str, list[str]] = {}
    for row in rows:
        if row["provider"] != "none":
            fams.setdefault(family(row["class"]), []).append(f"{row['key']} ({row['class']})")
        fb = row["fallback"]
        if fb and fb["provider"] != "none":
            fams.setdefault(family(fb["class"]), []).append(
                f"fallback of {row['key']} ({fb['class']})")
    if len(fams) < 2:
        return ""
    own = ", ".join(fams.get(FAMILY_OWN, [])[:6])
    cloud = ", ".join(fams.get(FAMILY_CLOUD, [])[:6])
    return (f"under {prof} a run is all local or all cloud, never mixed: "
            f"local: {own}; cloud: {cloud}")


def mixing_problem(session, cfg=None) -> str:
    """D1 at run time: the message when the binding in force for `session` (`effective`) mixes
    own compute and cloud outside `hybrid`, "" when it does not. A turn is refused on it: the
    install's binding may have been saved under another profile, endpoint or provider."""
    cfg = _cfg(cfg)
    eff = effective(session, cfg)
    errors: list[str] = []
    bindings, fallbacks = _check_maps(eff["role_models"], eff["role_fallbacks"], errors)
    bindings = _refs_parse("role_models", bindings, [])
    fallbacks = _refs_parse("role_fallbacks", fallbacks, [])
    if not bindings and not fallbacks:
        return ""
    rows = _effective_rows(bindings, fallbacks, _roles(session), cfg)
    return _mixing(rows, str(eff["profile"]))


def validate(bindings: dict, fallbacks: dict, profile: str, cfg=None) -> list[str]:
    """Why this binding may not be saved under `profile`; [] when it may.

    - every key is `lead`, `*` or a known role (the library roles of the project `roles_of`
      names included), every value a reference;
    - `local_only` / `offline_deterministic`: no reference may be cloud (a `local:` model must
      run on loopback or on a declared `local_model_hosts` entry);
    - D1: outside `hybrid` the lead, the roles and the fallbacks are all of one family;
    - D4: a fallback is in its primary's family."""
    cfg = _cfg(cfg)
    errors: list[str] = []
    prof = str(profile or "").strip().lower()
    if prof not in PROFILES:
        errors.append(f"unknown operating profile ({', '.join(PROFILES)})")
        return errors
    bindings, fallbacks = _check_maps(bindings, fallbacks, errors)
    roles = _roles()
    _keys_known("role_models", bindings, roles, errors)
    _keys_known("role_fallbacks", fallbacks, roles, errors)
    bindings = _refs_parse("role_models", bindings, errors)
    fallbacks = _refs_parse("role_fallbacks", fallbacks, errors)

    if prof in ("local_only", "offline_deterministic"):
        for label, m in (("role_models", bindings), ("role_fallbacks", fallbacks)):
            for k, ref in m.items():
                parsed = parse(ref)
                if parsed is None:
                    continue
                cls = provider_class(parsed[0], cfg)
                if cls != CLASS_CLOUD:
                    continue
                if parsed[0] == "local":
                    errors.append(f"{label}[{k}]: the local model runs at {_where('local', cfg)}, "
                                  f"which is neither this machine nor a host declared in "
                                  f"local_model_hosts; {prof} refuses it")
                else:
                    errors.append(f"{label}[{k}]: a {parsed[0]} model is a cloud model and "
                                  f"{prof} sends nothing off this machine")

    rows = _effective_rows(bindings, fallbacks, roles, cfg)
    mixed = _mixing(rows, prof)
    if mixed:
        errors.append(mixed)
    for row in rows:
        fb = row["fallback"]
        if fb and fb["provider"] != "none" and row["provider"] != "none" \
                and not same_family(row["class"], fb["class"]):
            errors.append(f"role_fallbacks[{row['key'] if fb['explicit'] else '*'}]: the "
                          f"fallback of {row['key']} ({fb['provider']}, {fb['class']}) is not in "
                          f"the family of its model ({row['provider']}, {row['class']}); a "
                          "fallback stays local to local or cloud to cloud")
    return list(dict.fromkeys(errors))


def warnings(bindings: dict, fallbacks: dict, profile: str, cfg=None) -> list[str]:
    """Notes that do not block a save: a cloud model on a code-reading role under `hybrid`
    (D2), and two different local models on this machine (each switch reloads one)."""
    cfg = _cfg(cfg)
    errors: list[str] = []
    bindings, fallbacks = _check_maps(bindings, fallbacks, errors)
    bindings = _refs_parse("role_models", bindings, [])
    fallbacks = _refs_parse("role_fallbacks", fallbacks, [])
    roles = _roles()
    rows = _effective_rows(bindings, fallbacks, roles, cfg)
    out: list[str] = []
    prof = str(profile or "").strip().lower()
    if prof == "hybrid":
        for row in rows:
            role = roles.get(row["key"])
            if role is None or not code_reading(role):
                continue
            if row["class"] == CLASS_CLOUD:
                out.append(f"the {row['key']} role runs on a cloud model "
                           f"({row['provider']}) under hybrid: {CODE_WARNING}")
            fb = row["fallback"]
            if fb and fb["class"] == CLASS_CLOUD and row["class"] == CLASS_CLOUD:
                out.append(f"the {row['key']} role falls back to a cloud model "
                           f"({fb['provider']}) under hybrid: {CODE_WARNING}")
    if provider_class("local", cfg) == CLASS_LOCAL:
        models = []
        for row in rows:
            if row["provider"] == "local":
                models.append(row["model"])
            fb = row["fallback"]
            if fb and fb["provider"] == "local":
                models.append(fb["model"])
        distinct = sorted(set(m for m in models if m))
        if len(distinct) > 1:
            out.append(f"{len(distinct)} different local models on this machine: "
                       f"{RELOAD_WARNING}")
    return list(dict.fromkeys(out))
