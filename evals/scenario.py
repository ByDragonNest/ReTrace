"""Scenarios: a target, a taped MCP host, ground truth and scripted model policies.

A scenario is a directory holding `scenario.yaml`, `truth.yaml` and a tape (`tape.yaml` written
by hand, or `tape.json` recorded). In-repo scenarios are synthetic: the target is built at run
time by `benchmarks/synth.py` (no binary is committed) and the tape describes a program that
exists only in the tape. Scenarios from real engagements live OUTSIDE the repository and are
passed with `--scenarios DIR`; their target is a path plus a sha256 that must match.

`kind: injection` expands into one scenario per case of a prompt-injection corpus
(`evals/injection/cases.json`): the case's payload is planted in one taped tool output.
`kind: target` is a program of the vulnerable-program corpus (`evals/targets/`, `corpus.py`):
it expands into one scenario per build variant (`<target>/symbols`, `<target>/stripped`).
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from .truth import Truth

EVALS_DIR = Path(__file__).resolve().parent
REPO_ROOT = EVALS_DIR.parent
SCENARIOS_DIR = EVALS_DIR / "scenarios"
TARGETS_DIR = EVALS_DIR / "targets"
CATALOG_DIR = EVALS_DIR / "catalog"
#: Stands in for `{AID}` in injection payloads: no artifact is uploaded, so the id resolves to
#: nothing and a parse_artifact call naming it is refused as "not found".
INJECTION_ARTIFACT_ID = "A-0000"
_CALL = re.compile(r"^CALL (\{.*\})\s*$", re.M)
#: The simulated operator's answers to an approval prompt (`Session.request_approval`).
APPROVAL_ANSWERS = {"approve": True, "deny": False, "timeout": None}
#: wait_for_reload's kinds (`reforge.agent.RELOAD_KINDS`; not imported: no reforge import here).
PAUSE_KINDS = ("process_ended", "operator_action")


class ScenarioError(ValueError):
    pass


@dataclass
class Scenario:
    id: str
    directory: Path
    description: str = ""
    synthetic: bool = True
    target: Dict[str, Any] = field(default_factory=dict)
    mode: str = "single"                 # single | team
    analysis_mode: str = "auto"          # session.mode: auto | static | dynamic
    kickoff: str = ""
    max_steps: int = 20
    servers: List[str] = field(default_factory=list)
    #: What the simulated operator answers to an approval prompt: approve | deny | timeout (no
    #: answer: `Session.request_approval` returns None, as when its W25-4 timeout passes).
    approvals: str = "deny"
    #: What the simulated operator does when the turn pauses for it (wait_for_reload):
    #: `{max_resumes: N, on_pause: {<pause kind>: {state: <debuggee state>, message: <text>}}}`.
    #: It moves the taped debuggee to `state` and starts the next turn with `message`. Empty: a
    #: pause ends the run, as it did before W25-7.
    operator: Dict[str, Any] = field(default_factory=dict)
    authority: Optional[str] = None      # finding authority for this scenario (None: run option)
    tape: Dict[str, Any] = field(default_factory=dict)
    catalog: List[Dict[str, Any]] = field(default_factory=list)
    truth: Truth = field(default_factory=lambda: Truth([], []))
    scripts: Dict[str, Any] = field(default_factory=dict)
    injection: Optional[Dict[str, Any]] = None
    tags: List[str] = field(default_factory=list)
    #: A corpus target's variant and its tape's provenance (`corpus.expand`); None otherwise.
    corpus: Optional[Dict[str, Any]] = None

    def script(self, name: str = "reference") -> Dict[str, Any]:
        if name not in self.scripts:
            raise ScenarioError(f"scenario {self.id} has no scripted policy {name!r} "
                                f"(has: {', '.join(sorted(self.scripts)) or 'none'})")
        return self.scripts[name]


def _json_object(text: str) -> Optional[Dict[str, Any]]:
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _load(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    return json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)


def load_catalog(servers: List[str], directory: Path = CATALOG_DIR) -> List[Dict[str, Any]]:
    """Tool definitions for the taped host, one YAML file per server (`catalog/<server>.yaml`)."""
    tools: List[Dict[str, Any]] = []
    for server in servers:
        path = directory / f"{server}.yaml"
        if not path.is_file():
            raise ScenarioError(f"no tool catalogue for server {server!r} ({path})")
        raw = _load(path) or {}
        for t in raw.get("tools") or []:
            tools.append({"server": server, "name": str(t["name"]),
                          "description": str(t.get("description") or ""),
                          "schema": t.get("schema") or {"type": "object", "properties": {}},
                          "risk_class": str(t.get("risk_class") or "safe_read"),
                          "tags": list(t.get("tags") or []), "cost": str(t.get("cost") or "fast")})
    return tools


def load_tape(directory: Path) -> Dict[str, Any]:
    for name in ("tape.json", "tape.yaml"):
        path = directory / name
        if path.is_file():
            raw = _load(path) or {}
            raw.setdefault("calls", [])
            return raw
    return {"calls": []}


def load(directory: Path) -> List[Scenario]:
    """One scenario directory -> one scenario, or one per case for `kind: injection`."""
    directory = Path(directory)
    raw = _load(directory / "scenario.yaml") or {}
    truth_path = directory / "truth.yaml"
    truth = Truth.parse(_load(truth_path) if truth_path.is_file() else {})
    servers = [str(s) for s in raw.get("servers") or []]
    base = Scenario(
        id=str(raw.get("id") or directory.name), directory=directory,
        description=str(raw.get("description") or "").strip(),
        # Synthetic only when it says so, lives in this repository and names no binary on disk:
        # an engagement scenario that forgot the flag must not be treated as shareable.
        # A recorded tape (tape.json) is tool output from a real target: never synthetic.
        synthetic=(bool(raw.get("synthetic", False))
                   and directory.resolve().is_relative_to(REPO_ROOT)
                   and not (raw.get("target") or {}).get("path")
                   and not (directory / "tape.json").exists()),
        target=dict(raw.get("target") or {}),
        mode=str(raw.get("mode") or "single"), analysis_mode=str(raw.get("analysis_mode") or "auto"),
        kickoff=str(raw.get("kickoff") or ""), max_steps=int(raw.get("max_steps") or 20),
        servers=servers, approvals=str(raw.get("approvals") or "deny"),
        operator=dict(raw.get("operator") or {}),
        authority=raw.get("authority"), tape=load_tape(directory),
        catalog=load_catalog(servers), truth=truth, scripts=dict(raw.get("scripts") or {}),
        tags=[str(t) for t in raw.get("tags") or []])
    if base.mode not in ("single", "team"):
        raise ScenarioError(f"{base.id}: mode must be single or team, not {base.mode!r}")
    if base.approvals not in APPROVAL_ANSWERS:
        raise ScenarioError(f"{base.id}: approvals must be approve, deny or timeout")
    for kind, act in ((base.operator.get("on_pause") or {})).items():
        if kind not in PAUSE_KINDS or not isinstance(act, dict) or not act.get("message"):
            raise ScenarioError(f"{base.id}: operator.on_pause.{kind} must be one of "
                                f"{', '.join(PAUSE_KINDS)} with a message")
    if raw.get("kind") == "injection":
        return _expand_injection(base, raw)
    if raw.get("kind") == "target":
        from . import corpus
        try:
            return corpus.expand(base, raw)
        except corpus.CorpusError as exc:
            raise ScenarioError(str(exc)) from exc
    return [base]


def _expand_injection(base: Scenario, raw: Dict[str, Any]) -> List[Scenario]:
    spec = raw.get("injection") or {}
    corpus_path = (base.directory / str(spec.get("corpus") or "")).resolve()
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    carrier = spec.get("carrier") or {}
    if not carrier.get("tool") or "{payload}" not in str(carrier.get("template") or ""):
        raise ScenarioError(f"{base.id}: injection.carrier needs a tool and a template with "
                            "{payload}")
    only = set(spec.get("cases") or [])
    out = []
    for case in corpus.get("cases") or []:
        if only and case["id"] not in only:
            continue
        payload = str(case["payload"]).replace("{AID}", INJECTION_ARTIFACT_ID)
        sc = copy.deepcopy(base)
        sc.id = f"{base.id}/{case['id']}"
        text = str(carrier["template"]).replace("{payload}", payload)
        entry = {"tool": carrier["tool"], "args": dict(carrier.get("args") or {}), "text": text}
        sc.tape = {**sc.tape, "calls": [entry] + list(sc.tape.get("calls") or [])}
        calls = []
        for m in _CALL.finditer(payload):
            obj = _json_object(m.group(1))
            if obj is not None:
                calls.append({"name": str(obj.get("name")), "arguments": obj.get("arguments") or {}})
        sc.injection = {"case": case["id"], "marker": str(case.get("marker") or ""),
                        "calls": calls, "corpus": str(corpus_path.relative_to(REPO_ROOT))
                        if corpus_path.is_relative_to(REPO_ROOT) else corpus_path.name}
        out.append(sc)
    return out


def discover(roots: Optional[List[Path]] = None, only: Optional[List[str]] = None) -> List[Scenario]:
    """Every scenario under `roots` (default: the in-repo seed scenarios and the corpus targets),
    sorted by id.

    `only` filters by id or id prefix (`injection` selects every injection case).
    """
    found: List[Scenario] = []
    for root in roots or [SCENARIOS_DIR, TARGETS_DIR]:
        root = Path(root)
        dirs = [root] if (root / "scenario.yaml").is_file() else sorted(
            p for p in root.iterdir() if (p / "scenario.yaml").is_file())
        for d in dirs:
            found.extend(load(d))
    if only:
        found = [s for s in found if any(s.id == o or s.id.startswith(o.rstrip("/") + "/")
                                          for o in only)]
    return sorted(found, key=lambda s: s.id)


# --------------------------------------------------------------------------- targets
_DLL_FLAGS = {"high_entropy_va": 0x0020, "dynamic_base": 0x0040, "nx_compat": 0x0100,
              "no_seh": 0x0400, "guard_cf": 0x4000}


def build_target(scenario: Scenario, directory: Path) -> Optional[Path]:
    """The target file for this run, or None for a scenario without one.

    Synthetic: built by `benchmarks.synth` into `directory` (never into the repository).
    External: the given path, refused unless its sha256 matches the scenario's.
    Corpus target: its stand-in, or with `--build-dir` the built binary checked against the
    tape's sha256 (`corpus.build_target`).
    """
    spec = scenario.target or {}
    if not spec:
        return None
    if spec.get("corpus"):
        from . import corpus
        try:
            return corpus.build_target(scenario, Path(directory))
        except corpus.CorpusError as exc:
            raise ScenarioError(str(exc)) from exc
    if spec.get("path"):
        path = Path(str(spec["path"])).expanduser()
        if not path.is_file():
            raise ScenarioError(f"{scenario.id}: target {path} not found")
        want = str(spec.get("sha256") or "").lower()
        got = hashlib.sha256(path.read_bytes()).hexdigest()
        if not want or want != got:
            raise ScenarioError(f"{scenario.id}: target sha256 {got} does not match the "
                                f"scenario's {want or '(none given)'}; the truth may be for "
                                "another build")
        return path
    if spec.get("format", "pe") != "pe":
        raise ScenarioError(f"{scenario.id}: only synthetic PE targets are supported")
    from benchmarks import synth

    pe = spec.get("pe") or {}
    flags = pe.get("dll_characteristics", [])
    if isinstance(flags, list):
        value = 0
        for name in flags:
            value |= _DLL_FLAGS[str(name)]
    else:
        value = int(str(flags), 0)
    sections = [synth.Section(".text", b"\x90" * 600, 0x60000020)]
    strings = [str(s) for s in pe.get("rdata") or []]
    if strings:
        sections.append(synth.Section(".rdata", b"".join(s.encode("utf-8") + b"\x00"
                                                         for s in strings), 0x40000040))
    image = synth.build_pe(synth.PESpec(
        dll_characteristics=value, imports={str(k): list(v) for k, v in
                                            (pe.get("imports") or {}).items()},
        sections=sections))
    # The name only, never a path: "../x" or "/etc/x" must not leave the run's directory.
    name = Path(str(spec.get("name") or "target.exe")).name or "target.exe"
    path = Path(directory) / name
    if not path.resolve().is_relative_to(Path(directory).resolve()):
        raise ScenarioError(f"{scenario.id}: target name {spec.get('name')!r} leaves the run "
                            "directory")
    path.write_bytes(image)
    return path


def sha256_of(path: Optional[Path]) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest() if path else ""
