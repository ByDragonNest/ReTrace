"""Playbook loader.

Loads the analysis playbooks from `reforge/playbooks/*.yaml` (or `.json`). A playbook describes
a repeatable procedure: the steps to run in the recommended order, the UI modules it is offered
in and the system prompt. Whether it needs dynamic tools is derived from its steps
(`requires_dynamic`), never declared. The safety mode is the install's (settings), not the
playbook's.

Fields that playbooks used to carry and that never had an effect (`safety_mode`,
`expected_outputs`, `min_validation`) and the declared `requires_dynamic` flag are read and
ignored: a playbook stored with them still loads (`RETIRED_FIELDS`).

PyYAML is a core dependency (pyproject.toml); `.json` playbooks load through it, or as JSON when
YAML cannot read them.
"""
import json
import logging
import re
from pathlib import Path
from typing import Any

import yaml

PLAYBOOK_DIR = Path(__file__).resolve().parent / "playbooks"
log = logging.getLogger("reforge.playbook")

CUSTOM_DIR = PLAYBOOK_DIR / "custom"          # user-authored playbooks (writable, never bundled)

REQUIRED_FIELDS = ("id", "name", "steps")
#: Read and dropped on load (and never saved): they had no effect. `requires_dynamic` is derived.
RETIRED_FIELDS = ("safety_mode", "expected_outputs", "min_validation", "requires_dynamic")
#: Steps that drive the debugger, and the prefixes of a step that names a dynamic server's tool:
#: a playbook with one of them requires dynamic tools (`requires_dynamic`).
DYNAMIC_STEPS = frozenset({"set_breakpoints", "dynamic_trace", "debugger_attach_or_launch",
                           "breakpoint_plan", "argument_capture", "runtime_evidence_capture"})
DYNAMIC_STEP_PREFIXES = ("x64dbg", "frida")

# Canonical UI module keys a playbook can be attached to (drives the per-module "Run" launchers).
VALID_MODULES = {
    "dashboard", "analysis", "graph", "artifacts", "findings", "evidence",
    "runtime", "strings", "imports", "reports", "servers",
}


def _load_yaml(text: str) -> dict[str, Any]:
    """A playbook file's content. PyYAML is a core dependency (pyproject.toml), so there is no
    hand-written fallback parser: one used to half-read malformed YAML into a playbook."""
    try:
        return yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        # A `.json` playbook that YAML 1.1 cannot read (a tab, a `\/` escape) is still JSON.
        try:
            return json.loads(text) or {}
        except ValueError:
            raise exc from None


def _validate(pb: dict[str, Any], source: str) -> list[str]:
    errs = []
    for f in REQUIRED_FIELDS:
        if not pb.get(f):
            errs.append(f"{source}: required field '{f}' is missing")
    if pb.get("steps") and not isinstance(pb["steps"], list):
        errs.append(f"{source}: 'steps' must be a list")
    mods = pb.get("modules")
    if mods is not None:
        if not isinstance(mods, list):
            errs.append(f"{source}: 'modules' must be a list")
        else:
            bad = [m for m in mods if m not in VALID_MODULES]
            if bad:
                errs.append(f"{source}: unknown modules {bad} (valid: {sorted(VALID_MODULES)})")
    return errs


def load_all(directory: Path | None = None) -> dict[str, dict[str, Any]]:
    """Load every valid playbook (bundled + custom). Returns {id: playbook}.

    Playbooks in `playbooks/custom/` are marked `_custom=True`. A custom playbook can NEVER take
    the place of a bundled one: one stored under a bundled id (saved before W25-3 refused that)
    is skipped with a warning. A playbook's system prompt reaches every engagement that runs it,
    so letting anyone with `project:write` replace a bundled one install-wide was an injection
    channel into every other analyst's work.
    """
    out: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    dirs = [Path(directory)] if directory else [PLAYBOOK_DIR, CUSTOM_DIR]
    bundled: set = set()
    for d in dirs:
        if not d.is_dir():
            continue
        is_custom = (d == CUSTOM_DIR)
        for p in sorted(list(d.glob("*.yaml")) + list(d.glob("*.yml")) + list(d.glob("*.json"))):
            try:
                data = _load_yaml(p.read_text(encoding="utf-8"))
            except Exception as exc:
                errors.append(f"{p.name}: {exc}")
                continue
            errs = _validate(data, p.name)
            if errs:
                errors.extend(errs)
                continue
            if is_custom and data["id"] in bundled:
                log.warning("custom playbook %s uses the id of a bundled playbook (%s) and is "
                            "ignored; rename or delete it", p.name, data["id"])
                errors.append(f"{p.name}: id {data['id']!r} is a bundled playbook's; ignored")
                continue
            data = _current(data)
            data["_source"] = p.name
            data["_custom"] = is_custom
            out[data["id"]] = data
            if not is_custom:
                bundled.add(data["id"])
    if errors:
        out["_errors"] = errors  # type: ignore
    return out


def requires_dynamic(steps: Any) -> bool:
    """Whether a playbook needs dynamic tools: one of its steps drives the debugger
    (`DYNAMIC_STEPS`) or names a dynamic server's tool (`DYNAMIC_STEP_PREFIXES`)."""
    if not isinstance(steps, list):
        return False
    for step in steps:
        name = str(step or "").strip().lower()
        if name in DYNAMIC_STEPS or name.startswith(DYNAMIC_STEP_PREFIXES):
            return True
    return False


def _current(pb: dict[str, Any]) -> dict[str, Any]:
    """A loaded playbook without the retired fields, with `requires_dynamic` derived."""
    out = {k: v for k, v in pb.items() if k not in RETIRED_FIELDS}
    out["requires_dynamic"] = requires_dynamic(out.get("steps"))
    return out


def bundled_ids() -> set:
    """The ids of the playbooks shipped with ReTrace."""
    return {pid for pid in load_all(PLAYBOOK_DIR) if pid != "_errors"}


class PlaybookIdTaken(ValueError):
    """A custom playbook asked for the id of a bundled one."""


def get(playbook_id: str) -> dict[str, Any] | None:
    return load_all().get(playbook_id)


def list_summaries() -> list[dict[str, Any]]:
    """Lightweight summary for the UI (without the full system prompt)."""
    out = []
    for pid, pb in load_all().items():
        if pid == "_errors":
            continue
        out.append({
            "id": pb["id"], "name": pb.get("name", pid),
            "description": pb.get("description", ""),
            "requires_dynamic": bool(pb.get("requires_dynamic")),
            "steps": pb.get("steps", []),
            "modules": pb.get("modules", []),
            "custom": bool(pb.get("_custom")),
        })
    out.sort(key=lambda x: x["id"])
    return out


def for_module(module: str) -> list[dict[str, Any]]:
    """Playbook attached to a given UI module (data-driven via each playbook's `modules` field)."""
    module = (module or "").strip().lower()
    return [s for s in list_summaries() if module in (s.get("modules") or [])]


# --------------------------------------------------------------------------- custom CRUD
_ID_RX = re.compile(r"^[a-z0-9][a-z0-9_-]{2,48}$")


def _slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", (text or "").strip().lower()).strip("_")
    return s[:48] or "playbook"


def validate_payload(pb: dict[str, Any]) -> list[str]:
    """Validate a user-submitted custom playbook before saving (UI editor / API)."""
    errs = _validate(pb, "custom")
    pid = pb.get("id", "")
    if pid and not _ID_RX.match(str(pid)):
        errs.append("invalid id: use lowercase letters, digits, '-' or '_' (3-48 characters)")
    if not isinstance(pb.get("steps", []), list) or not pb.get("steps"):
        errs.append("steps: at least one step is required")
    return errs


def save_custom(pb: dict[str, Any]) -> dict[str, Any]:
    """Persist a custom playbook to playbooks/custom/<id>.yaml. Returns the stored record.

    Bundled playbooks are never overwritten, and never shadowed: a custom playbook may not take a
    bundled playbook's id (`PlaybookIdTaken`), and `load_all` ignores one that has it. LLM/user
    input is validated and the steps are treated as free-text guidance to the agent — NOT
    executable code.
    """
    pb = dict(pb)
    if not pb.get("id"):
        pb["id"] = _slugify(pb.get("name", "playbook"))
    errs = validate_payload(pb)
    if errs:
        raise ValueError("; ".join(errs))
    if str(pb["id"]) in bundled_ids():
        raise PlaybookIdTaken(
            f"the id {pb['id']!r} belongs to a playbook shipped with ReTrace; bundled playbooks "
            "cannot be replaced. Save yours under another id.")
    # Whitelist the persisted fields (drop runtime/internal keys and the retired fields).
    allowed = ("id", "name", "description", "steps", "modules", "system_prompt")
    clean = {k: pb[k] for k in allowed if k in pb}
    CUSTOM_DIR.mkdir(parents=True, exist_ok=True)
    dest = CUSTOM_DIR / f"{_slugify(clean['id'])}.yaml"
    dest.write_text(_dump_yaml(clean), encoding="utf-8")
    clean = _current(clean)
    clean["_source"] = dest.name
    clean["_custom"] = True
    return clean


def delete_custom(playbook_id: str) -> bool:
    """Delete a custom playbook by id. Bundled playbooks cannot be deleted. Returns True if removed."""
    slug = _slugify(playbook_id)
    for ext in (".yaml", ".yml", ".json"):
        p = CUSTOM_DIR / f"{slug}{ext}"
        if p.is_file():
            p.unlink()
            return True
    return False


def _dump_yaml(pb: dict[str, Any]) -> str:
    """Serialize a playbook to YAML."""
    return yaml.safe_dump(pb, allow_unicode=True, sort_keys=False)
