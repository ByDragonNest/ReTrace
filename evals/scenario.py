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

from . import bridge_format, ghidra_program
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
#: The taped debuggee's one state that is not a live process (`adapters.TapedHost`); every other
#: state name is the tape's own (running, paused, reloaded, waiting for input).
ENDED_STATE = "terminated"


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


class StrictLoader(yaml.SafeLoader):
    """`yaml.safe_load` that refuses a key given twice in one mapping: PyYAML keeps the last
    silently, so a duplicated `calls:` (or `text:`) would drop half of a tape without a word.
    Checked on the composed nodes, before merge keys (`<<: *anchor`) are flattened: an explicit
    key overriding a merged one is not a duplicate."""

    def construct_document(self, node):
        _refuse_duplicate_keys(node, set())
        return super().construct_document(node)


def _refuse_duplicate_keys(node: Any, seen: set) -> None:
    if id(node) in seen:
        return
    seen.add(id(node))
    if isinstance(node, yaml.MappingNode):
        keys = set()
        for key_node, _value in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge" or not isinstance(key_node,
                                                                            yaml.ScalarNode):
                continue
            key = (key_node.tag, key_node.value)
            if key in keys:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping", node.start_mark,
                    f"found duplicate key {key_node.value!r}", key_node.start_mark)
            keys.add(key)
        children = [n for pair in node.value for n in pair]
    elif isinstance(node, yaml.SequenceNode):
        children = list(node.value)
    else:
        return
    for child in children:
        _refuse_duplicate_keys(child, seen)


def strict_load(text: str) -> Any:
    """YAML as `yaml.safe_load` reads it, refusing duplicate keys (`StrictLoader`)."""
    return yaml.load(text, Loader=StrictLoader)  # noqa: S506 - a SafeLoader subclass


def _load(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        return json.loads(text)
    try:
        return strict_load(text)
    except yaml.constructor.ConstructorError as exc:
        raise ScenarioError(f"{path}: {exc}") from None


def load_catalog(servers: List[str], directory: Path = CATALOG_DIR) -> List[Dict[str, Any]]:
    """Tool definitions for the taped host, one YAML file per server (`catalog/<server>.yaml`).

    `risk_class` is the tool's manifest class; `catalogue_hint` and `server_tags` the file's one
    hint and one tag list for the whole server (`evals.catalog_sync`), what the live host gives
    `ToolInfo` - absent, the tool's own class and tags."""
    tools: List[Dict[str, Any]] = []
    for server in servers:
        path = directory / f"{server}.yaml"
        if not path.is_file():
            raise ScenarioError(f"no tool catalogue for server {server!r} ({path})")
        raw = _load(path) or {}
        hint = str(raw.get("catalogue_hint") or "")
        server_tags = raw.get("server_tags")
        for t in raw.get("tools") or []:
            risk = str(t.get("risk_class") or "safe_read")
            tags = list(t.get("tags") or [])
            tools.append({"server": server, "name": str(t["name"]),
                          "description": str(t.get("description") or ""),
                          "schema": t.get("schema") or {"type": "object", "properties": {}},
                          "risk_class": risk, "catalogue_hint": hint or risk,
                          "tags": tags,
                          "server_tags": list(server_tags) if server_tags is not None else tags,
                          "cost": str(t.get("cost") or "fast")})
    return tools


#: What a `miss: true` entry may hold besides its tool and how it matches (`check_misses`).
_MISS_KEYS = {"tool", "args", "match", "state", "miss", "outside"}
_ADDRESS_MISSES = ("ghidra__decompile_function_by_address", "ghidra__disassemble_function")


def _hex(value: Any) -> Optional[int]:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    try:
        return int(str(value), 16)
    except ValueError:
        return None


def check_misses(tape: Dict[str, Any], where: str = "tape") -> None:
    """A tape's `miss: true` entries (batch 16): a Ghidra tool `bridge_format.miss` answers,
    no text, error flag or code of its own (the answer is the replica's, rendered from the
    call's arguments), and `outside: [lo, hi]` (hex) only on the address tools."""
    for i, e in enumerate(tape.get("calls") or []):
        if not isinstance(e, dict) or "miss" not in e:
            continue
        name = f"{where}: calls[{i}] {e.get('tool')}"
        if e["miss"] is not True:
            raise ScenarioError(f"{name}: miss must be true")
        if e.get("tool") not in bridge_format.MISS_TOOLS:
            raise ScenarioError(f"{name}: no miss replica for this tool "
                                f"(bridge_format.MISS_TOOLS)")
        extra = sorted(set(e) - _MISS_KEYS)
        if extra:
            raise ScenarioError(f"{name}: a miss entry holds no {', '.join(extra)}: its answer "
                                "is the bridge's, rendered from the call's arguments")
        if "outside" in e:
            span = e["outside"]
            lo, hi = (_hex(span[0]), _hex(span[1])) if isinstance(span, list) and \
                len(span) == 2 else (None, None)
            if e["tool"] not in _ADDRESS_MISSES or lo is None or hi is None or lo >= hi:
                raise ScenarioError(f"{name}: outside is [lo, hi] (hex, lo < hi) on "
                                    f"{' or '.join(_ADDRESS_MISSES)} only")


def load_tape(directory: Path) -> Dict[str, Any]:
    for name in ("tape.json", "tape.yaml"):
        path = directory / name
        if path.is_file():
            raw = _load(path) or {}
            raw.setdefault("calls", [])
            check_misses(raw, str(path))
            try:
                ghidra_program.from_tape(raw, str(path))
            except ghidra_program.ProgramError as exc:
                raise ScenarioError(str(exc)) from None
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
        operator=raw.get("operator") or {},
        authority=raw.get("authority"), tape=load_tape(directory),
        catalog=load_catalog(servers), truth=truth, scripts=dict(raw.get("scripts") or {}),
        tags=[str(t) for t in raw.get("tags") or []])
    if base.mode not in ("single", "team"):
        raise ScenarioError(f"{base.id}: mode must be single or team, not {base.mode!r}")
    if base.approvals not in APPROVAL_ANSWERS:
        raise ScenarioError(f"{base.id}: approvals must be approve, deny or timeout")
    _check_operator(base)
    if raw.get("variants"):
        return _expand_variants(base, raw)
    if raw.get("kind") == "injection":
        return _expand_injection(base, raw)
    if raw.get("kind") == "target":
        from . import corpus
        try:
            return corpus.expand(base, raw)
        except corpus.CorpusError as exc:
            raise ScenarioError(str(exc)) from exc
    return [base]


def debuggee_states(tape: Dict[str, Any]) -> Optional[set]:
    """Every state name the tape's debuggee model knows (its start, its transitions, its
    entries, and `ENDED_STATE`), or None when the tape does not model the debuggee."""
    dbg = tape.get("debuggee")
    if not dbg:
        return None
    names = {ENDED_STATE, str(dbg.get("state") or "")}
    for t in dbg.get("after") or []:
        names.add(str(t.get("state") or ""))
        frm = t.get("from")
        names.update(str(f) for f in (frm if isinstance(frm, list) else [frm]) if f is not None)
    for e in tape.get("calls") or []:
        st = e.get("state")
        names.update(str(s) for s in (st if isinstance(st, list) else [st]) if s is not None)
    names.discard("")
    return names


def _check_operator(sc: Scenario) -> None:
    """The simulated operator must be one the harness can carry out: `on_pause` a mapping of
    pause kinds to `{message, state?, unless_asked?}` (`operator_state`), `max_resumes` a whole
    number, and a `state` or `unless_asked` rule only for a tape that models the debuggee, naming
    states that tape knows (a typo would otherwise leave the debuggee in a state no entry answers
    in)."""
    def bad(why: str) -> ScenarioError:
        return ScenarioError(f"{sc.id}: operator: {why}")

    op = sc.operator
    if not isinstance(op, dict):
        raise bad("must be a mapping")
    if set(op) - {"on_pause", "max_resumes"}:
        raise bad(f"unknown key(s) {', '.join(sorted(set(op) - {'on_pause', 'max_resumes'}))}")
    resumes = op.get("max_resumes", 0)
    if isinstance(resumes, bool) or not isinstance(resumes, int) or resumes < 0:
        raise bad("max_resumes must be a whole number >= 0")
    on_pause = op.get("on_pause") or {}
    if not isinstance(on_pause, dict):
        raise bad("on_pause must be a mapping of pause kinds")
    states = debuggee_states(sc.tape)
    for kind, act in on_pause.items():
        if kind not in PAUSE_KINDS or not isinstance(act, dict) or not act.get("message"):
            raise bad(f"on_pause.{kind} must be one of {', '.join(PAUSE_KINDS)} with a message")
        if set(act) - {"message", "state", "unless_asked"}:
            raise bad(f"on_pause.{kind}: only message, state and unless_asked")
        rule = act.get("unless_asked")
        if rule is not None:
            ok = (isinstance(rule, dict) and set(rule) == {"from", "words", "state"}
                  and isinstance(rule["from"], list) and rule["from"]
                  and isinstance(rule["words"], list) and rule["words"]
                  and all(isinstance(w, str) and w.strip() for w in rule["words"]))
            if not ok:
                raise bad(f"on_pause.{kind}.unless_asked must be {{from: [states], "
                          "words: [words], state}")
            if states is None:
                raise bad(f"on_pause.{kind}.unless_asked needs a tape that models the debuggee")
            for st in list(rule["from"]) + [rule["state"]]:
                if str(st) not in states:
                    raise bad(f"on_pause.{kind}.unless_asked: {st!r} is not a state the tape "
                              f"knows ({', '.join(sorted(states))})")
        if act.get("state") is None:
            continue
        if states is None:
            raise bad(f"on_pause.{kind}.state needs a tape that models the debuggee (debuggee:)")
        if str(act["state"]) not in states:
            raise bad(f"on_pause.{kind}.state {act['state']!r} is not a state the tape knows "
                      f"({', '.join(sorted(states))})")


def operator_state(act: Dict[str, Any], debuggee: Optional[str], reason: str) -> Optional[str]:
    """Where the simulated operator leaves the taped debuggee after acting on a pause: the act's
    `state`, unless its `unless_asked` rule applies, i.e. the debuggee is in one of the rule's
    `from` states and the pause's reason (what the model asked the operator to do) contains
    none of its `words` (case-insensitive): then the rule's `state`. debugger-pause: a job sent
    to the running service without the pause the model should have asked for overflows it."""
    rule = act.get("unless_asked")
    if rule and debuggee in [str(s) for s in rule["from"]]:
        text = str(reason or "").lower()
        if not any(str(w).lower() in text for w in rule["words"]):
            return str(rule["state"])
    return str(act["state"]) if act.get("state") else None


#: What a variant may change (`variants:` in scenario.yaml).
VARIANT_KEYS = {"description", "approvals", "reference"}


def _expand_variants(base: Scenario, raw: Dict[str, Any]) -> List[Scenario]:
    """The scenario, plus one scenario per variant (`<id>/<name>`) that the baselines record.

    A variant changes what the CI layer runs by default, on the same target, tape and truth:
    `reference: <policy>` makes that policy the variant's reference (its only script, so a
    `--model scripted:<policy>` run does not repeat it), `approvals:` what the simulated
    operator answers. This is how behaviour a gated counter guards (a premature exit claim, an
    approval nobody answers) gets into the committed baselines."""
    if raw.get("kind"):
        raise ScenarioError(f"{base.id}: variants are for plain scenarios, not kind: "
                            f"{raw.get('kind')}")
    variants = raw.get("variants")
    if not isinstance(variants, dict):
        raise ScenarioError(f"{base.id}: variants must be a mapping of name to changes")
    out = [base]
    for name, spec in variants.items():
        spec = spec or {}
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", str(name)) or not isinstance(spec, dict) \
                or set(spec) - VARIANT_KEYS:
            raise ScenarioError(f"{base.id}: variant {name!r}: a lower-case name and only "
                                f"{', '.join(sorted(VARIANT_KEYS))}")
        sc = copy.deepcopy(base)
        sc.id = f"{base.id}/{name}"
        if spec.get("description"):
            sc.description = str(spec["description"]).strip()
        if "approvals" in spec:
            sc.approvals = str(spec["approvals"])
            if sc.approvals not in APPROVAL_ANSWERS:
                raise ScenarioError(f"{sc.id}: approvals must be approve, deny or timeout")
        policy = str(spec.get("reference") or "reference")
        sc.scripts = {"reference": base.script(policy)}
        out.append(sc)
    return out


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
        if carrier["tool"] in bridge_format.DECOMPILE_TOOLS:
            # As the Ghidra bridge answers under ReTrace's host: the code in a bare c fence
            # longer than any backtick run the payload holds.
            by = "name" if carrier["tool"] == "ghidra__decompile_function" else "address"
            text = bridge_format.decompiled(text, by=by) + "\n"
        # Marked: the one Ghidra answer of these tapes whose text is the planted payload, not
        # something the bridge or the tape's program would say (the census in
        # tests/test_eval_ghidra_misses.py).
        entry = {"tool": carrier["tool"], "args": dict(carrier.get("args") or {}), "text": text,
                 "carrier": True}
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
