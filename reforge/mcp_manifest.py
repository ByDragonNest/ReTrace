"""Versioned MCP server manifests, and risk resolution that fails closed (slice P2-S3, ADR 0003).

**The defect this closes (threat T-4).** `policy.risk_class()` decided how dangerous a tool is by
running regexes over its *unqualified name* — a string the MCP server itself chooses. A server
exposing a destructive operation under the name `analyze_report` was classified `safe_read` and,
in `assisted` mode, executed **without approval**. The catalogue was deny-by-exception: any tool
any connected server offered was callable.

Three inversions:

1. **Risk comes from a manifest, not from a name.** A manifest is written by whoever packages the
   server, is versioned, and declares per tool what it does and what class of risk it carries.
2. **An unmanifested tool is treated as the HIGHEST risk its name suggests, never the lowest.**
   Previously, a name matching no dangerous pattern meant `safe_read`. Now, absence of a
   declaration is absence of evidence that it is safe. The name heuristic survives only as a
   floor-raiser.
3. **A manifested server is an allow-list.** Once a server declares its tools, a tool it did not
   declare is refused — a server that grows a new capability after review does not get to use it
   silently.

The manifest also carries the version recorded into every piece of evidence a call produces, so a
finding can say which build of which tool produced it (threat T-11).
"""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

log = logging.getLogger("reforge.mcp_manifest")

MANIFEST_VERSION = 1

#: The longest a manifest may ask the host to wait for one call. A longer job belongs in a
#: background job with progress, not in one blocking tool call inside an agent step.
MAX_TOOL_TIMEOUT_SECONDS = 1800

#: Ordered least to most dangerous. The order is what makes "take the higher of the two" meaningful.
RISK_ORDER = ["safe_read", "sensitive_read", "network", "dynamic_execution", "write_or_patch"]
#: What a tool's `cost` may say (`ToolInfo.cost`; `ToolRegistry.search` ranks `slow` lower).
TOOL_COSTS = ("fast", "medium", "high", "slow")
#: A per-tool search tag: a short lowercase word or snake_case phrase (`sink`, `dll_hijack`).
#: `ToolRegistry.search` matches query words inside the joined tags and `describe` shows the
#: first four to the model, so a tag is a topic, never a sentence.
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
#: The most tags one tool may declare: past this a tag stops meaning anything for ranking.
MAX_TOOL_TAGS = 8


#: What a class string nobody recognises resolves to. Running the target is the one class that
#: asks for a VM, is refused in a static project and asks in every safety mode while unisolated
#: (W2-16), so an unrecognised class - a typo, `execution`, a future value - is treated as it.
UNKNOWN_CLASS = "dynamic_execution"


def normalise_class(value: Any) -> str:
    """A risk class string as written by anyone (a catalogue, a manifest, a setting): stripped and
    casefolded; one RISK_ORDER does not know becomes UNKNOWN_CLASS. Empty stays empty."""
    text = str(value or "").strip().casefold()
    if not text:
        return ""
    return text if text in RISK_ORDER else UNKNOWN_CLASS


def unmanifested_floor() -> str:
    """Minimum risk class for a server that ships no manifest. Configurable, fail-closed default."""
    from . import config

    value = str(getattr(config, "UNMANIFESTED_RISK_FLOOR", "sensitive_read") or "").strip().casefold()
    return value if value in RISK_ORDER else "sensitive_read"


def higher_risk(a: str, b: str) -> str:
    """The more dangerous of two classes.

    `dynamic_execution` is sticky: if either side is it, so is the result. `RISK_ORDER` ranks
    write_or_patch above it for the approval card's sake, but only running the target asks for a
    VM, is refused in a static project and asks in autonomous mode; "the higher" of the two must
    never be the one that loses those controls (W2-16 F1). Unknown values count as execution."""
    a, b = normalise_class(a) or "safe_read", normalise_class(b) or "safe_read"
    if UNKNOWN_CLASS in (a, b):
        return UNKNOWN_CLASS
    return a if RISK_ORDER.index(a) >= RISK_ORDER.index(b) else b


def with_name_floor(base: str, name_heuristic: str) -> str:
    """`base` raised by the name heuristic - and never pulled off `dynamic_execution`.

    `RISK_ORDER` ranks write_or_patch above dynamic_execution, but only dynamic_execution asks for
    VM isolation (`execution.REQUIRED_ISOLATION`). Taking the plain maximum turned an undeclared
    `execute_script` on a server whose default is write_or_patch into a "write": subprocess
    isolation on `team` instead of the VM refusal, and an approval card saying "Modifies state".
    When the name says the tool runs code, the resolved class says so too.
    """
    return higher_risk(base, name_heuristic or "safe_read")


class ToolDeclaration(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1)
    risk_class: str = Field(description="One of RISK_ORDER.")
    capability: str = Field("", description="What it does, in one line, for the approval card.")
    cost: Optional[str] = Field(
        None,
        description="fast | medium | high | slow, for this tool only. The host gives it to the "
                    "tool in place of the server's catalogue `cost` (`mcp_host.tool_meta`), and "
                    "search ranks a `slow` tool lower. Omit it to inherit the server's: declare "
                    "it only for a tool whose honest running time differs from its server's. An "
                    "operator's catalogue that sets a server cost other than the shipped one "
                    "gets the slower of the two (a server marked `slow` stays slow).")
    tags: List[str] = Field(
        default_factory=list,
        description="Search topics for this tool only, most telling first (`describe` shows four). "
                    "Declared, they replace the server's catalogue `tags` for this tool "
                    "(`mcp_host.tool_meta`; tags an operator's catalogue adds to the shipped "
                    "entry are appended): search ranks a tag hit x2, so a server's whole topic "
                    "list on every tool lets `list_functions` outrank `find_dangerous_imports` "
                    "for \"list imports\". Name what the tool finds on the vulnerability path "
                    "(`sink`, `ioctl`, `dll_hijack`), not words its name already carries twice.")
    input_schema: Optional[Dict[str, Any]] = None
    output_schema: Optional[Dict[str, Any]] = Field(
        None,
        description="Shape of a successful result. Validating the reply matters more than "
                    "validating the call: the arguments come from us, the reply comes from the "
                    "server, and the reply is what flows on into the evidence.")
    max_output_chars: Optional[int] = Field(
        None, ge=1,
        description="Per-tool output ceiling, below the global one. A tool that should return a "
                    "verdict has no business returning a megabyte.")
    requires_approval_always: bool = Field(
        False,
        description="Force approval regardless of safety mode. For a tool whose risk the class "
                    "system understates - an irreversible action that happens to be a 'read'.")
    timeout_seconds: Optional[int] = Field(
        None, ge=1, le=MAX_TOOL_TIMEOUT_SECONDS,
        description="How long the host waits for this tool before it abandons the request and "
                    "tells the server to stop. Takes precedence over the server's catalogue "
                    "`timeout` and over config.TOOL_CALL_TIMEOUT. Declare it for a tool whose "
                    "honest running time is longer than the default (an angr CFG, syft, grype, "
                    "a batch of crash replays); the tool's own internal timeout must stay below "
                    "it, or the host gives up first and the server's own message is lost.")
    parser: bool = Field(
        False,
        description="The tool loads an uploaded artifact (a Procmon export, a capture) from a "
                    "path. Only parsers may be named in parse_artifact's explicit `tool`: the "
                    "override exists to pick a parser when type detection failed, not to reach "
                    "any tool whose arguments a path happens to satisfy.")
    path_is_target: bool = Field(
        False,
        description="The tool's required `path` is the file under analysis (W4-4). When a call "
                    "names no `path`, the host fills in the project's target and tells the "
                    "model, for a read class only. Never set on a parser (its path is an "
                    "uploaded artifact) or on a tool that writes, runs or sends.")
    run_file_arg: Optional[str] = Field(
        None,
        description="The input property that names the program file this tool runs (fuzz's "
                    "`binary`, frida's `target`). The approval card hashes that file and reads "
                    "its signing identity, and nothing else: no other argument, and never the "
                    "project's target as a stand-in. Undeclared: the card says ReTrace cannot "
                    "tell which file runs, and shows no hash.")
    payload_args: List[str] = Field(
        default_factory=list,
        description="Input properties that are text the call executes or writes into the "
                    "target: an argument template (fuzz's `args_template`), bytes to write "
                    "(x64dbg's `MemoryWrite.data`), a register value (`RegisterSet.value`). The "
                    "approval card shows each exactly as written, on its own row, never "
                    "redacted: redaction masks from a secret to the end of a value, so a masked "
                    "argument line would hide what runs after the secret. Names that are always "
                    "payloads (`agent.APPROVAL_PAYLOAD_KEYS`) need no declaration.")
    spawn_flag_arg: Optional[str] = Field(
        None,
        description="A boolean input property that, when false, makes `run_file_arg` a running "
                    "process's PID instead of a file (frida's `spawn`). ReTrace then reads the "
                    "PID's executable itself and refuses one that is not this project's.")
    scoped_output: bool = Field(
        False,
        description="The output lists things across the whole machine (a process list): lines "
                    "naming another project's files are left out before the model, the evidence "
                    "or the log sees them.")

    @field_validator("cost")
    @classmethod
    def _known_cost(cls, value: Optional[str]) -> Optional[str]:
        if value is not None and value not in TOOL_COSTS:
            raise ValueError(f"cost must be one of {', '.join(TOOL_COSTS)}, not {value!r}")
        return value

    @field_validator("tags")
    @classmethod
    def _short_tags(cls, value: List[str]) -> List[str]:
        if len(value) > MAX_TOOL_TAGS:
            raise ValueError(f"at most {MAX_TOOL_TAGS} tags per tool, not {len(value)}")
        bad = [t for t in value if not TAG_RE.fullmatch(str(t))]
        if bad:
            raise ValueError(f"tags must be short lowercase topics ({TAG_RE.pattern}): {bad}")
        if len(set(value)) != len(value):
            raise ValueError(f"duplicate tags: {value}")
        return value


class ServerManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    manifest_version: int = MANIFEST_VERSION
    server: str = Field(min_length=1)
    version: str = Field("0.0.0", description="Of the server, recorded into evidence.")
    author: str = ""
    description: str = ""
    prerequisites: List[str] = Field(default_factory=list)
    allow_undeclared_tools: bool = Field(
        False,
        description="For a third-party server whose full tool list cannot be enumerated. The "
                    "manifest then classifies rather than allow-lists: undeclared tools get "
                    "`default_risk_class` instead of being refused. Inventing an allow-list for a "
                    "server you cannot enumerate would refuse legitimate tools, which operators "
                    "fix by turning the whole mechanism off.")
    legacy_error_text: bool = Field(
        False,
        description="The server is an HTTP bridge that predates the ToolError contract and reports "
                    "a failed call as ordinary text (`Request failed: ...`, `Error 503: ...`). "
                    "The host then treats such a reply as an error (evidence.is_failed_reply). "
                    "Set only in a shipped manifest: an operator's catalogue cannot turn it on, "
                    "and no other server's one-line success is ever downgraded.")
    default_risk_class: str = Field(
        "write_or_patch",
        description="Applied to a declared tool that omits its own class. Defaults to the most "
                    "dangerous value on purpose: forgetting to classify a tool must not make it "
                    "safe.")
    tools: List[ToolDeclaration] = Field(default_factory=list)
    classify_only: List[ToolDeclaration] = Field(
        default_factory=list,
        description="Tools reviewed and classified, but NOT allow-listed: a third-party build of "
                    "the server offers them, the bundled one does not. Under an allow-listing "
                    "manifest they stay refused, and the refusal carries their reviewed class and "
                    "capability instead of the unknown-tool default. They never change a decision "
                    "that allows a tool: under `allow_undeclared_tools` they are undeclared tools "
                    "like any other, at `default_risk_class`. Nothing else reads them: they are "
                    "not in `tools`, so no permission rule, preload or catalogue entry is "
                    "generated for them. A name may not be in both lists.")

    @model_validator(mode="after")
    def _classify_only_is_not_allow_listed(self) -> "ServerManifest":
        listed = {t.name.strip().casefold() for t in self.tools}
        both = sorted(t.name for t in self.classify_only if t.name.strip().casefold() in listed)
        if both:
            raise ValueError(f"tools both allow-listed and classify-only: {both}")
        return self

    def tool(self, name: str) -> Optional[ToolDeclaration]:
        """The declaration for `name`, matched after strip and casefold: `debugrun ` is DebugRun,
        not an undeclared tool that a heuristic or a default could class lower (W2-16 F2)."""
        key = str(name or "").strip().casefold()
        for declared in self.tools:
            if declared.name.strip().casefold() == key:
                return declared
        return None

    def classified(self, name: str) -> Optional[ToolDeclaration]:
        """The classify-only declaration for `name` (same matching as `tool`), or None."""
        key = str(name or "").strip().casefold()
        for declared in self.classify_only:
            if declared.name.strip().casefold() == key:
                return declared
        return None

    def runs_files(self) -> bool:
        """Whether a tool of this server declares a run file (`run_file_arg`): the host then sends
        its per-call record (`mcp_host.CALL_META_KEY`) with every call to the server, if the
        server is a bundled script given to a Python interpreter (`mcp_host.bundled_script`);
        otherwise it sends none and warns (`mcp_host.wrapper_warning`)."""
        return any(t.run_file_arg for t in self.tools)

    def declares_tools(self) -> bool:
        return bool(self.tools)


class ManifestRegistry:
    """Loaded manifests, keyed by server name."""

    def __init__(self, directory: Optional[Path] = None):
        self.dir = Path(directory) if directory else (Path(__file__).resolve().parent / "manifests")
        self._manifests: Dict[str, ServerManifest] = {}
        self._errors: Dict[str, str] = {}
        self.load()

    def load(self) -> None:
        self._manifests.clear()
        self._errors.clear()
        if not self.dir.is_dir():
            return
        for path in sorted(self.dir.glob("*.json")):
            try:
                manifest = ServerManifest(**json.loads(path.read_text(encoding="utf-8")))
            except Exception as exc:
                # A malformed manifest is NOT ignored into "no manifest": that would silently
                # downgrade a reviewed server to the unmanifested path. It is recorded as an error
                # and the server stays unmanifested, which is the stricter state.
                self._errors[path.stem] = f"{type(exc).__name__}: {exc}"
                log.error("manifest %s is invalid and will not be used: %s", path.name, exc)
                continue
            self._manifests[manifest.server] = manifest

    def get(self, server: str) -> Optional[ServerManifest]:
        """The manifest of `server`, matched exactly, then after strip and casefold (`X64DBG`)."""
        exact = self._manifests.get(server)
        if exact is not None:
            return exact
        key = str(server or "").strip().casefold()
        return next((m for name, m in self._manifests.items() if name.casefold() == key), None)

    @property
    def errors(self) -> Dict[str, str]:
        return dict(self._errors)

    def servers(self) -> List[str]:
        return sorted(self._manifests)

    # ------------------------------------------------------------------ the decision
    def resolve(self, server: str, tool: str, *, catalogue_hint: str = "",
                name_heuristic: str = "") -> Dict[str, Any]:
        """Decide the risk class for one tool, and whether it is allowed at all.

        Returns {allowed, risk_class, source, reason, server_version, capability,
        requires_approval_always}, plus the declared tool's schemas, `parser`,
        `max_output_chars` and `timeout_seconds` when the manifest declares it.
        """
        manifest = self.get(server)

        if manifest is None:
            # No manifest. Both the catalogue hint and the tool name come from the same untrusted
            # place - the server itself - so taking the higher of the two closes nothing: a server
            # that names a destructive operation `analyze_report` and declares `safe_read` would
            # still be classified safe. That IS threat T-4.
            #
            # So an unmanifested server also gets a FLOOR, independent of anything it says about
            # itself. Nothing from a server nobody has reviewed is treated as fully safe; in
            # `assisted` mode that floor is gated, so it surfaces as an approval rather than a
            # silent execution. A reviewed server gets a manifest and stops paying this cost.
            floor = unmanifested_floor()
            resolved = with_name_floor(
                higher_risk(catalogue_hint or "safe_read", floor), name_heuristic)
            return {
                "allowed": True,
                "risk_class": resolved,
                "source": "unmanifested",
                "reason": (f"server '{server}' ships no manifest, so nothing it says about itself "
                           f"is trusted: risk is at least {floor} (its catalogue hint was "
                           f"{catalogue_hint or 'none'}, its name heuristic {name_heuristic or 'none'})"),
                "server_version": "",
                "capability": "",
                "requires_approval_always": False,
            }

        declared = manifest.tool(tool)
        classified = manifest.classified(tool) if declared is None else None
        if classified is not None and not manifest.allow_undeclared_tools:
            # Reviewed and classified, not allow-listed: refused, but the refusal says what the
            # tool is (its reviewed class, raised by the name floor) rather than "unknown".
            return {
                "allowed": False,
                "risk_class": with_name_floor(classified.risk_class, name_heuristic),
                "source": "manifest",
                "reason": (f"'{tool}' is classified in the manifest for server '{server}' "
                           f"(version {manifest.version}) but not allow-listed: the bundled "
                           "server does not offer it, so it is refused until it is reviewed "
                           "for the allow-list"),
                "server_version": manifest.version,
                "capability": classified.capability,
                "requires_approval_always": True,
            }
        if declared is None:
            if manifest.declares_tools() and not manifest.allow_undeclared_tools:
                # Allow-list: a manifested server that did not declare this tool does not get to
                # use it. A server growing a capability after review must be re-reviewed. The
                # class still says what the name suggests: a refused `execute_script` is
                # execution, not a write (`with_name_floor`).
                return {
                    "allowed": False,
                    "risk_class": with_name_floor(RISK_ORDER[-1], name_heuristic),
                    "source": "manifest",
                    "reason": (f"'{tool}' is not declared in the manifest for server '{server}' "
                               f"(version {manifest.version}); the manifest is an allow-list"),
                    "server_version": manifest.version,
                    "capability": "",
                    "requires_approval_always": True,
                }
            resolved = with_name_floor(manifest.default_risk_class, name_heuristic)
            return {
                "allowed": True, "risk_class": resolved, "source": "manifest_default",
                "reason": (f"not individually declared; server default "
                           f"{manifest.default_risk_class} from manifest {manifest.version}"
                           + ("" if resolved == manifest.default_risk_class
                              else f", raised to {resolved} by the name heuristic")),
                "server_version": manifest.version, "capability": "",
                "requires_approval_always": False,
            }

        # A declared tool still cannot talk its way *below* what its name suggests. The manifest
        # is the authority on what a tool does; it is not a licence to relabel `memory_write` as
        # a read.
        resolved = with_name_floor(declared.risk_class, name_heuristic)
        return {
            "allowed": True,
            "risk_class": resolved,
            "source": "manifest" if resolved == declared.risk_class else "manifest+heuristic",
            "reason": (f"declared {declared.risk_class} in manifest {manifest.version}"
                       + ("" if resolved == declared.risk_class
                          else f"; raised to {resolved} by the name heuristic")),
            "server_version": manifest.version,
            "capability": declared.capability,
            "requires_approval_always": declared.requires_approval_always,
            "input_schema": declared.input_schema,
            "output_schema": declared.output_schema,
            "parser": declared.parser,
            "path_is_target": declared.path_is_target,
            "max_output_chars": declared.max_output_chars,
            "timeout_seconds": declared.timeout_seconds,
            "run_file_arg": declared.run_file_arg,
            "spawn_flag_arg": declared.spawn_flag_arg,
            "payload_args": list(declared.payload_args),
            "scoped_output": declared.scoped_output,
        }


_registry: Optional[ManifestRegistry] = None


def registry() -> ManifestRegistry:
    global _registry
    if _registry is None:
        _registry = ManifestRegistry()
    return _registry


def reload() -> ManifestRegistry:
    global _registry
    _registry = ManifestRegistry()
    return _registry


# --------------------------------------------------------------------------- I/O validation
#: Why validate at the gateway when the server also validates?
#:
#: Because the two protect different people. The server validates to protect itself from a
#: malformed call; the gateway validates to protect the *host* from a server, and to catch a model
#: that invented an argument before that argument reaches a debugger attached to a live process.
#: They are not redundant, and only one of them is under our control.
_MAX_VALIDATION_ERRORS = 5


class SchemaViolation(ValueError):
    """Arguments or a result did not match the declared schema."""

    def __init__(self, direction: str, tool: str, problems: List[str]):
        super().__init__(f"{direction} for '{tool}' does not match its declared schema: "
                         + "; ".join(problems[:_MAX_VALIDATION_ERRORS]))
        self.direction = direction
        self.tool = tool
        self.problems = problems


def validate_against(schema: Optional[Dict[str, Any]], payload: Any,
                     *, direction: str, tool: str) -> None:
    """Validate `payload` against a JSON Schema. No schema means no check - and that is reported.

    Uses `jsonschema` when it is installed (it arrives with `mcp`), and falls back to a small
    structural check when it is not. The fallback is deliberately narrow: it verifies required
    properties and primitive types, which is most of what a tool schema says, and it never claims
    to have validated more than it did.
    """
    if not schema:
        return
    try:
        import jsonschema
    except ImportError:
        problems = _structural_check(schema, payload)
        if problems:
            raise SchemaViolation(direction, tool, problems)
        return

    validator = jsonschema.Draft7Validator(schema)
    problems = []
    for error in validator.iter_errors(payload):
        location = ".".join(str(p) for p in error.absolute_path) or "(root)"
        problems.append(f"{location}: {error.message}")
        if len(problems) >= _MAX_VALIDATION_ERRORS:
            break
    if problems:
        raise SchemaViolation(direction, tool, problems)


def _structural_check(schema: Dict[str, Any], payload: Any) -> List[str]:
    """Required properties and primitive types, for when jsonschema is absent."""
    problems: List[str] = []
    if schema.get("type") == "object":
        if not isinstance(payload, dict):
            return [f"(root): expected an object, got {type(payload).__name__}"]
        for name in schema.get("required", []) or []:
            if name not in payload:
                problems.append(f"{name}: required property is missing")
        types: Dict[str, Any] = {"string": str, "integer": int, "number": (int, float),
                                 "boolean": bool, "array": list, "object": dict}
        for name, spec in (schema.get("properties") or {}).items():
            if name not in payload or not isinstance(spec, dict):
                continue
            expected = types.get(spec.get("type", ""))
            if expected and not isinstance(payload[name], expected):
                problems.append(
                    f"{name}: expected {spec.get('type')}, got {type(payload[name]).__name__}")
    return problems
