"""Egress control for model requests: profiles, classification, redaction, ledger (slice P2-S4).

**The defect (threat T-10).** Whether a customer's decompiled code went to a cloud provider was
decided by one setting — `llm_provider` — and nothing else. There was no classification of what
was about to be sent, no redaction on the outbound path (`redact.py` existed and was used for
*displaying* settings), no egress allow-list, and no record of what had been sent, to whom, or
why. An operator could not answer "did any of this customer's binary reach Anthropic", which for
a product handling material under NDA is the question.

Four operating profiles (prompt §9.1), each a statement about what may leave the machine:

* `offline_deterministic` — no model is called at all. The deterministic analyzers, the Evidence
  Graph and the report still work.
* `local_only` — a model is called, but only one running on this host (loopback) or on a lab
  host the operator declared in `local_model_hosts`. Nothing reaches an undeclared endpoint.
* `hybrid` — raw artifact bytes and full decompilation stay local; only minimized, redacted
  context may reach a frontier provider.
* `frontier` — cloud use allowed, still classified, still redacted, still recorded.

**Enforcement is at the point of no return**, inside each provider, not at the call sites.
A check at the caller is a check a new caller forgets. Both providers pass every request through
`guard`; whether a request leaves is decided by its ENDPOINT (`classify_endpoint`), not by the
provider's name, so a "local" model on another machine is egress like a cloud one (W1-11).

The ledger is the part that makes the rest checkable: every model request is recorded with what
class of data it carried, to which provider, model and destination (`destination`, `remote`,
`off_host`, `declared_local`), for what purpose, how many characters were sent (`sent_chars`) and
how many redactions were made on exactly what was sent (`redactions`). Reads served to an
external agent harness by `servers/retrace_mcp.py` are recorded too (provider `external_harness`). It records *that* data was sent and its shape — never the payload, because a ledger
you have to redact before showing it is not evidence of anything.
"""
from __future__ import annotations

import logging
import math
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger("reforge.model_gateway")


class Profile(str, Enum):
    OFFLINE_DETERMINISTIC = "offline_deterministic"
    LOCAL_ONLY = "local_only"
    HYBRID = "hybrid"
    FRONTIER = "frontier"


class DataClass(str, Enum):
    """What kind of customer-derived material a payload carries. Ordered by sensitivity."""
    METADATA = "metadata"                  # hashes, counts, tool names, findings titles
    FINDINGS = "findings"                  # finding text, evidence summaries
    DERIVED_ANALYSIS = "derived_analysis"  # strings, imports, disassembly, decompiled code
    ARTIFACT_BYTES = "artifact_bytes"      # the sample itself, or a large verbatim extract


_SENSITIVITY = [DataClass.METADATA, DataClass.FINDINGS,
                DataClass.DERIVED_ANALYSIS, DataClass.ARTIFACT_BYTES]

#: What each profile permits to leave the host. A profile absent from this map sends nothing.
_ALLOWED_REMOTE: Dict[Profile, List[DataClass]] = {
    Profile.OFFLINE_DETERMINISTIC: [],
    Profile.LOCAL_ONLY: [],
    # Hybrid is the shared-install default: context and conclusions may go, the customer's code
    # and the sample itself may not. This is the line prompt §9.1 draws.
    Profile.HYBRID: [DataClass.METADATA, DataClass.FINDINGS],
    Profile.FRONTIER: [DataClass.METADATA, DataClass.FINDINGS,
                       DataClass.DERIVED_ANALYSIS, DataClass.ARTIFACT_BYTES],
}


class EgressDenied(PermissionError):
    """The active profile forbids sending this class of data to this provider."""

    def __init__(self, profile: Profile, data_class: DataClass, provider: str, reason: str = ""):
        super().__init__(
            f"profile '{profile.value}' does not permit {data_class.value} to reach "
            f"provider '{provider}'" + (f": {reason}" if reason else ""))
        self.profile = profile
        self.data_class = data_class
        self.provider = provider


# --------------------------------------------------------------------------- classification
# Markers of decompiled/disassembled output and raw extraction. Deliberately coarse: this decides
# whether to REFUSE, so it is tuned to catch code rather than to avoid false alarms. A payload
# wrongly classified as code is refused under `hybrid`, which is a visible, correctable error; the
# opposite is a silent leak.
_CODE_MARKERS = (
    re.compile(r"\b(undefined[0-9]|FUN_[0-9a-f]{4,}|LAB_[0-9a-f]{4,}|DAT_[0-9a-f]{4,})\b"),
    re.compile(r"^\s*(?:0x)?[0-9a-f]{6,}\s*[:|]\s+[0-9a-f]{2}\s", re.MULTILINE),  # disassembly
    re.compile(r"\b(?:push|mov|lea|call|jmp|retn?)\s+(?:e|r)?[a-z]{2}\b", re.IGNORECASE),
    re.compile(r"__(?:cdecl|stdcall|fastcall|thiscall)\b"),
    re.compile(r"\bdecompil", re.IGNORECASE),
)
_HEXDUMP = re.compile(r"(?:[0-9a-fA-F]{2}[ \-]){16,}")
#: A braced block with a declaration or a statement inside it - the shape of decompiled C, which
#: prose about a finding does not have.
_C_BLOCK = re.compile(r"\{[^{}]*;[^{}]*\}", re.DOTALL)

#: Above this, a verbatim block is treated as an extract of the artifact rather than context.
BULK_EXTRACT_CHARS = 8000


def classify(text: str, *, declared: Optional[DataClass] = None,
             by_size: bool = True) -> DataClass:
    """Classify an outbound payload. `declared` wins - a caller that knows is more reliable.

    A *single* code marker is not enough. A finding legitimately cites the function it was found
    in ("RC4 used in FUN_00401000"), and treating that as decompiled code would refuse almost
    every finding under `hybrid` - which is the profile being useless rather than strict. Two
    independent markers, or a code marker alongside C-like block structure, is the line.

    `by_size=False` drops only the length rule: for output whose shape is known to be a list of
    findings or metadata, a long list is not an extract of the artifact. The content rules (hex
    dump, code markers) still apply, so a declared shape cannot carry code past `hybrid`.
    """
    if declared is not None:
        return declared
    if not text:
        return DataClass.METADATA
    if _HEXDUMP.search(text) or (by_size and len(text) > BULK_EXTRACT_CHARS):
        return DataClass.ARTIFACT_BYTES

    hits = sum(1 for marker in _CODE_MARKERS if marker.search(text))
    looks_like_a_block = bool(_C_BLOCK.search(text))
    if hits >= 2 or (hits >= 1 and looks_like_a_block):
        return DataClass.DERIVED_ANALYSIS
    return DataClass.FINDINGS


# --------------------------------------------------------------------------- one part at a time
# A model request is a conversation, not one text. It used to be classified as one string: the
# system prompt, every message and every tool result joined. The cloud system prompt alone is about
# 12,000 characters, past BULK_EXTRACT_CHARS, so under `hybrid` (which `team` forces) every agent
# turn to a cloud model was refused as ARTIFACT_BYTES; and twenty tool results of 500 characters
# each were "a bulk extract" although none of them was one. The size rule exists to stop a large
# verbatim extract of the target. So the rules now apply to each part of the request on its own,
# and the request is as sensitive as its most sensitive part:
#
#   PART_TARGET    carries target-derived content: a tool result, or a block ReTrace framed as
#                  untrusted data (`agent.frame_untrusted`) wherever it sits. Size and content
#                  rules, as `classify` has always applied them, to this part alone.
#   PART_LISTING   a target-derived part whose shape is known to be findings or metadata
#                  (ReTrace's own findings_review and project_status results): the content rules,
#                  not the size rule (`classify(by_size=False)`).
#   PART_AUTHORED  written by ReTrace, the analyst or the model: the system prompt, the analyst's
#                  messages, the model's replies and the arguments it wrote, with every framed
#                  block taken out of them (each framed block is a PART_TARGET). It cannot be an
#                  extract of the artifact, so no size rule; and it talks ABOUT code (the system
#                  prompt says "decompile", a reply names FUN_00401000), so a word or a name is
#                  not enough either. It is refused by the shape of code only (`classify_authored`):
#                  a hex dump, a disassembly listing, or a code marker inside a C-like block. That
#                  still catches decompiled code an earlier local-model turn quoted into a reply
#                  before the project was switched to a cloud provider.
PART_TARGET = "target"
PART_LISTING = "listing"
PART_AUTHORED = "authored"

#: Lines of an instruction listing without addresses ("mov eax, [ebp+8]"): three or more in one
#: authored part are a listing, not a sentence about one instruction. The first operand must be a
#: register, a memory operand or a size prefix, so prose lines that start with "and", "test" or
#: "call" are not instructions.
_ASM_LINE = re.compile(
    r"^\s*(?:push|pop|mov[a-z]*|lea|call|jmp|j[a-z]{1,3}|xor|add|sub|cmp|test|and|or|shl|shr|"
    r"sar|imul|idiv|inc|dec)\s+(?:(?:byte|word|dword|qword)\s+ptr\b|\[|"
    r"(?:[re]?(?:ax|bx|cx|dx|si|di|sp|bp|ip)|r(?:[89]|1[0-5])[dwb]?|[abcd][lh])\b)",
    re.IGNORECASE | re.MULTILINE)
#: The code markers that are names or instructions (not the word "decompile").
_IDENTIFIER_MARKERS = tuple(m for m in _CODE_MARKERS if "decompil" not in m.pattern)
_DISASM_LISTING = _CODE_MARKERS[1]


def classify_authored(text: str) -> DataClass:
    """Classify text written by ReTrace, the analyst or the model (PART_AUTHORED): refused by
    the shape of code, never by its length or by the words it uses."""
    if not text:
        return DataClass.METADATA
    if _HEXDUMP.search(text):
        return DataClass.ARTIFACT_BYTES
    if _DISASM_LISTING.search(text) or len(_ASM_LINE.findall(text)) >= 3:
        return DataClass.DERIVED_ANALYSIS
    if _C_BLOCK.search(text) and any(m.search(text) for m in _IDENTIFIER_MARKERS):
        return DataClass.DERIVED_ANALYSIS
    return DataClass.FINDINGS


# The opening and closing markers `agent.frame_untrusted` writes. The nonce is per frame and the
# framed text cannot contain a marker (`agent.defuse_markers`), so a frame ends where its own
# closing marker is. A frame with no closing marker runs to the end of the text: what follows an
# opening marker is never taken for authored text.
_FRAME_OPEN = re.compile(r"\[UNTRUSTED DATA ([0-9a-f]{16}) from [^\]\n]*\]")


def split_frames(text: str) -> Tuple[str, List[str]]:
    """(the text outside every untrusted-data frame, [each frame's content])."""
    text = str(text or "")
    outside: List[str] = []
    framed: List[str] = []
    pos = 0
    while True:
        m = _FRAME_OPEN.search(text, pos)
        if m is None:
            outside.append(text[pos:])
            break
        outside.append(text[pos:m.start()])
        end_marker = f"[END UNTRUSTED DATA {m.group(1)}]"
        end = text.find(end_marker, m.end())
        if end < 0:
            framed.append(text[m.end():])
            break
        framed.append(text[m.end():end])
        pos = end + len(end_marker)
    return "".join(outside), framed


@dataclass
class Part:
    """One part of a model request, for classification: what kind it is and its text."""
    kind: str
    text: str
    label: str = ""      # where it came from ("system", "tool_result", ...): for the ledger


def authored_parts(text: str, label: str) -> List[Part]:
    """An authored text as parts: itself without its frames, and each frame as target content."""
    outside, framed = split_frames(text)
    parts = [Part(PART_AUTHORED, outside, label)]
    parts.extend(Part(PART_TARGET, f, label + ":framed") for f in framed)
    return parts


def classify_part(part: Part) -> DataClass:
    if part.kind == PART_AUTHORED:
        return classify_authored(part.text)
    if part.kind == PART_LISTING:
        return classify(part.text, by_size=False)
    return classify(part.text)


def classify_parts(parts: List[Part]) -> Tuple[DataClass, Dict[str, Any]]:
    """The most sensitive class among `parts`, and what decided it (shape only: counts, kinds
    and sizes, never text). No parts at all is METADATA, like an empty payload."""
    worst, decided_by = DataClass.METADATA, None
    for part in parts or []:
        cls = classify_part(part)
        if _SENSITIVITY.index(cls) > _SENSITIVITY.index(worst):
            worst, decided_by = cls, part
    detail: Dict[str, Any] = {"classified_parts": len(parts or []),
                              "largest_part_chars": max((len(p.text or "") for p in parts or []),
                                                        default=0)}
    if decided_by is not None:
        detail["decided_by"] = decided_by.label or decided_by.kind
    return worst, detail


def active_profile(cfg) -> Profile:
    """The operating profile in force, derived from configuration."""
    raw = str(getattr(cfg, "OPERATING_PROFILE", "") or "").strip().lower()
    try:
        return Profile(raw)
    except ValueError:
        return Profile.HYBRID            # unknown value: the stricter of the two usable defaults


def is_remote(provider: str) -> bool:
    """Whether a provider, by NAME, is a third-party service. A cloud provider always is.

    The `local` provider is not decided here: whether it is local depends on where its endpoint
    is (`classify_endpoint`), not on what it is called.
    """
    return str(provider or "").lower() in ("anthropic", "openai", "openrouter", "frontier",
                                           "external_harness")


# --------------------------------------------------------------------------- endpoints
# "Local" used to be whatever URL `local_base_url` held: an Ollama on a GPU box across the LAN, or
# a hosted OpenAI-compatible service, was a "local" provider, unclassified, unredacted and absent
# from the ledger, while `/api/egress` said nothing had left the host. Where a request goes is now
# decided by its endpoint:
#
#   loopback   127.0.0.0/8, ::1, `localhost`: nothing leaves the machine.
#   declared   a host the operator listed in `local_model_hosts` (an RE-lab GPU box): data leaves
#              this machine for a host the operator vouched for. It counts as local for the
#              profile, is redacted with the outbound profile (it crosses a network) and is
#              recorded as `declared_local`.
#   remote     anything else: egress, exactly like a cloud provider - classified, redacted,
#              recorded, refused under `local_only`.
#
# Host names are matched literally and never resolved for the classification. Loopback is a
# literal loopback address or `localhost`, nothing else: `*.localhost`, `localhost.localdomain`
# and `ip6-localhost` are names a resolver may map anywhere. `localhost` itself is checked again
# at send time (`attempt_hook`), where every address it resolves to must be loopback.
_LOOPBACK_NAMES = frozenset({"localhost"})


@dataclass
class Endpoint:
    """Where a model request goes, and what that makes it."""
    destination: str            # host[:port] as configured, never a path or credential
    scheme: str = ""
    loopback: bool = False      # stays on this machine
    declared: bool = False      # listed in local_model_hosts
    remote: bool = True         # egress for the profile (neither loopback nor declared)
    refusal: str = ""           # set when no profile may send here (cleartext to an undeclared host)

    @property
    def off_host(self) -> bool:
        """Whether the bytes leave this machine at all (declared hosts included)."""
        return not self.loopback

    def as_ledger(self) -> Dict[str, Any]:
        return {"destination": self.destination, "scheme": self.scheme,
                "remote": self.remote, "off_host": self.off_host,
                "declared_local": self.declared}


def _host_matches(host: str, entry: str) -> bool:
    import ipaddress

    entry = str(entry or "").strip().lower().rstrip(".")
    if not entry:
        return False
    if host == entry:
        return True
    try:
        net = ipaddress.ip_network(entry, strict=False)
        return ipaddress.ip_address(host) in net
    except ValueError:
        return False


def is_loopback_host(host: str) -> bool:
    import ipaddress

    host = str(host or "").strip().lower().strip("[]").rstrip(".")
    if host in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def classify_endpoint(url: str, declared_hosts=None, *, provider: str = "local") -> Endpoint:
    """Classify a model endpoint URL. Pure: no DNS, no network.

    A named cloud provider is remote wherever its URL points (a loopback proxy in front of a
    cloud API still forwards the payload to the cloud).
    """
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(str(url or ""))
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
        scheme = (parts.scheme or "").lower()
    except ValueError:
        host, port, scheme = "", None, ""
    destination = (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")
    if is_remote(provider):
        return Endpoint(destination or provider, scheme, loopback=False, declared=False,
                        remote=True)
    if not host:
        return Endpoint("(none)", scheme, remote=True,
                        refusal="the model endpoint has no host; set local_base_url")
    if is_loopback_host(host):
        return Endpoint(destination, scheme, loopback=True, declared=False, remote=False)
    declared = any(_host_matches(host, e) for e in (declared_hosts or []))
    if declared:
        return Endpoint(destination, scheme, loopback=False, declared=True, remote=False)
    refusal = ""
    if scheme != "https":
        refusal = (f"{scheme or 'a non-https'}:// to {destination} would send the payload in "
                   "clear text to a host that is not declared; use https, or add the host to "
                   "local_model_hosts if it is a lab machine you control")
    return Endpoint(destination, scheme, loopback=False, declared=False, remote=True,
                    refusal=refusal)


def configured_local_endpoint(cfg) -> Optional[Endpoint]:
    """The local provider's endpoint from configuration, or None when `cfg` does not say."""
    url = getattr(cfg, "LOCAL_BASE_URL", None)
    if url is None:
        return None
    return classify_endpoint(url, getattr(cfg, "LOCAL_MODEL_HOSTS", None) or [])


def _client_provider(llm, provider: str) -> str:
    name = str(getattr(llm, "provider_name", "") or "")
    return name if name and name != "none" else str(provider or "")


def call_endpoint(llm, provider: str, cfg) -> Endpoint:
    """Where a call through the client `llm` actually goes, classified by the same rule as the
    egress gate (`classify_endpoint`). The client's own endpoint first (`LocalLLM._endpoint`, the
    URL it was built with), then its base URL, then the configured local endpoint."""
    name = _client_provider(llm, provider)
    if is_remote(name):
        base = str(getattr(getattr(llm, "_c", None), "base_url", "") or "")
        return classify_endpoint(base, provider=name)
    probe = getattr(llm, "_endpoint", None)
    if callable(probe):
        try:
            ep = probe()
            if isinstance(ep, Endpoint):
                return ep
        except Exception:                    # noqa: BLE001 - fall back to the configuration
            pass
    base = getattr(llm, "_base_url", None)
    if base is None:
        base = getattr(cfg, "LOCAL_BASE_URL", "")
    return classify_endpoint(str(base or ""), getattr(cfg, "LOCAL_MODEL_HOSTS", None) or [])


def is_own_compute(llm, provider: str, cfg) -> bool:
    """Whether a call through `llm` runs on the analyst's own compute, and so costs nothing per
    token: a `local` provider whose endpoint is loopback, or a host the operator declared in
    `local_model_hosts` (a lab machine they vouched for). Decided from the endpoint, never from
    the provider's name: a `local` provider pointed at a hosted service is a paid, unpriced call."""
    if _client_provider(llm, provider) != "local":
        return False
    try:
        ep = call_endpoint(llm, provider, cfg)
    except Exception:                        # noqa: BLE001 - unknown is not free
        return False
    return bool(ep.loopback or ep.declared)


# --------------------------------------------------------------------------- the decision
@dataclass
class EgressDecision:
    allowed: bool
    profile: Profile
    data_class: DataClass
    provider: str
    model: str
    purpose: str
    redacted_chars: int = 0
    payload_chars: int = 0
    reason: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    def as_ledger_entry(self) -> Dict[str, Any]:
        """What goes in the ledger. Shape and provenance only - never the payload."""
        return {
            "allowed": self.allowed,
            "profile": self.profile.value,
            "data_class": self.data_class.value,
            "provider": self.provider,
            "model": self.model,
            "purpose": self.purpose,
            "payload_chars": self.payload_chars,
            "redacted_chars": self.redacted_chars,
            "reason": self.reason,
            **self.extra,
        }


def _endpoint_for(provider: str, cfg, endpoint: Optional[Endpoint]) -> Endpoint:
    """The endpoint a decision is about. The `local` provider is classified by its configured
    URL whenever configuration names one, whoever the caller is; a caller-supplied endpoint wins."""
    if endpoint is not None:
        return endpoint
    if is_remote(provider):
        return Endpoint(str(provider or "?"), remote=True)
    configured = configured_local_endpoint(cfg) if str(provider).lower() == "local" else None
    if configured is not None:
        return configured
    # No URL to judge (a test double, an in-process provider): only the name is known.
    return Endpoint(str(provider or "?"), loopback=True, remote=False)


def evaluate(text: str, *, provider: str, model: str, purpose: str, cfg,
             declared: Optional[DataClass] = None,
             endpoint: Optional[Endpoint] = None,
             parts: Optional[List[Part]] = None) -> EgressDecision:
    """Decide whether this payload may go to this endpoint under the active profile.

    `parts`, when given, is the payload split into its parts (`Part`): the class is then the most
    sensitive part's (`classify_parts`), each part judged by the rules for its kind. Without it,
    `text` is classified as one payload. `declared` wins over both. `text` is still the whole
    payload: its length is what the ledger records as `payload_chars`."""
    profile = active_profile(cfg)
    part_detail: Dict[str, Any] = {}
    if declared is not None:
        data_class = declared
    elif parts is not None:
        data_class, part_detail = classify_parts(parts)
    else:
        data_class = classify(text)
    ep = _endpoint_for(provider, cfg, endpoint)

    def decide(allowed: bool, reason: str) -> EgressDecision:
        return EgressDecision(allowed, profile, data_class, provider, model, purpose,
                              payload_chars=len(text or ""), reason=reason,
                              extra={**ep.as_ledger(), **part_detail})

    # No model at all, wherever it runs: checked before anything about the endpoint.
    if profile is Profile.OFFLINE_DETERMINISTIC:
        return decide(False, "no model may be called in this profile")

    if ep.refusal:
        return decide(False, ep.refusal)

    if not ep.remote:
        if ep.loopback:
            return decide(True, "loopback endpoint; nothing leaves the host")
        return decide(True, f"declared local model host {ep.destination} (local_model_hosts)")

    permitted = _ALLOWED_REMOTE.get(profile, [])
    if data_class not in permitted:
        reason = (f"{data_class.value} may not leave the host under '{profile.value}'; "
                  f"permitted: {', '.join(c.value for c in permitted) or 'nothing'}")
        if not is_remote(provider):
            reason += (f". The local model endpoint {ep.destination} is not on this machine; "
                       "if it is a lab host you control, add it to local_model_hosts")
        return decide(False, reason)

    return decide(True, "permitted by profile")


def guard(text: str, *, provider: str, model: str, purpose: str, cfg,
          declared: Optional[DataClass] = None,
          sent: Optional[str] = None,
          endpoint: Optional[Endpoint] = None,
          parts: Optional[List[Part]] = None) -> Tuple[str, EgressDecision]:
    """Evaluate, redact and record. Returns the text to actually send.

    Raises EgressDenied when the profile forbids it. Both outcomes are recorded: a refusal is as
    much a fact about this deployment as a send, and a ledger of only successes cannot answer
    "did we ever try".

    `sent` is the payload as the caller actually sends it, when the caller redacts it itself part
    by part (both providers do: `llm._apply_redaction`). The decision is still made on `text`,
    the payload before redaction, and the redactions are counted on `sent`, which is returned.
    Outbound redaction neutralises a plain mask already in its input, so the count is the masks
    this pass added.

    Redaction applies to every request that leaves this machine (`Endpoint.off_host`), a
    declared lab host included; a loopback request is sent as it is.

    `parts`: the payload before redaction, part by part (`evaluate`). Both providers pass it for
    every model request, so a request is judged one part at a time and never as one block.
    """
    decision = evaluate(text, provider=provider, model=model, purpose=purpose, cfg=cfg,
                        declared=declared, endpoint=endpoint, parts=parts)

    outbound = text or ""
    if decision.allowed and decision.extra.get("off_host"):
        from . import redact as _redact

        outbound = sent if sent is not None else _redact.redact(outbound)
        # Count the redactions, not a character delta: the mask has its own length, so a delta is
        # neither the number of secrets removed nor their size, and would read as both.
        decision.extra["redactions"] = outbound.count(_redact._MASK)
        decision.redacted_chars = len(text or "") - len(outbound)
    else:
        decision.extra["redactions"] = 0
    decision.extra["sent_chars"] = len(outbound) if decision.allowed else 0

    record(decision)
    if not decision.allowed:
        _SEND.set(None)
        raise EgressDenied(decision.profile, decision.data_class, provider, decision.reason)
    _SEND.set({"decision": decision, "attempts": 0})
    return outbound, decision


# --------------------------------------------------------------------------- at send time
# `guard` decides on the endpoint as configured. Two things can still move the bytes elsewhere:
# the HTTP client (an environment or system proxy, a redirect) and the resolver (`localhost`).
# Both providers build their HTTP client without redirects (and the local one without proxies),
# and install `attempt_hook`, which runs for every request the SDK sends - retries included -
# before a byte goes out.
#
# It refuses a request that no `guard` decided in this task, a request whose host is not the
# decided destination, and a loopback decision whose name resolves to anything but loopback. It
# records every attempt after the first: an SDK retry, or the second request of a fallback, sends
# the payload again, and the ledger counts sends.
import contextvars as _contextvars

_SEND: _contextvars.ContextVar = _contextvars.ContextVar("retrace_egress_send", default=None)


class EgressMismatch(EgressDenied):
    """A request about to go somewhere the gateway did not decide on."""

    def __init__(self, decision: "EgressDecision", reason: str):
        PermissionError.__init__(self, f"refused at send time: {reason}")
        self.profile, self.data_class = decision.profile, decision.data_class
        self.provider = decision.provider


def _host_of(destination: str) -> str:
    d = str(destination or "").strip().lower()
    if d.startswith("["):
        return d[1:d.index("]")] if "]" in d else d.strip("[]")
    return d.rsplit(":", 1)[0] if d.count(":") == 1 else d


def _is_literal_ip(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
        return True
    except ValueError:
        return False


async def _resolves_to_loopback_only(host: str, port: int) -> bool:
    import asyncio
    import ipaddress

    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port or None)
    except OSError:
        return False
    addrs = {info[4][0] for info in infos}
    try:
        return bool(addrs) and all(ipaddress.ip_address(a.split("%", 1)[0]).is_loopback
                                   for a in addrs)
    except ValueError:
        return False


async def attempt_hook(request) -> None:
    """httpx `request` event hook. Raises EgressDenied (EgressMismatch) to stop a request."""
    state = _SEND.get()
    if not state:
        raise EgressDenied(Profile.HYBRID, DataClass.METADATA, "?",
                           "no egress decision for this request (it did not pass the gateway)")
    decision: EgressDecision = state["decision"]
    host = str(request.url.host or "").lower().strip("[]").rstrip(".")
    expected = _host_of(decision.extra.get("destination", "")).rstrip(".")
    if expected and host != expected:
        raise EgressMismatch(decision, f"the request goes to {host or '?'}, the decision was "
                                       f"for {expected}")
    if decision.extra.get("off_host") is False and not _is_literal_ip(host):
        if not await _resolves_to_loopback_only(host, request.url.port or 0):
            raise EgressMismatch(decision, f"{host} does not resolve to loopback only")
    # Bound to one request: a retry (or the complete_json fallback) re-sends to the same method
    # and URL; anything else is a new request, which needs its own decision (`end_send` also
    # forgets the decision after each SDK call).
    target = (str(request.method), str(request.url))
    if state.get("target") is None:
        state["target"] = target
    elif state["target"] != target:
        raise EgressMismatch(decision, "a second, different request rode on one egress decision")
    state["attempts"] += 1
    metered = _TRANSPORT.get()
    if metered is not None:
        metered["attempts"] += 1             # passed every check: the request goes out now
    if state["attempts"] > 1:
        record(EgressDecision(decision.allowed, decision.profile, decision.data_class,
                              decision.provider, decision.model, decision.purpose,
                              redacted_chars=decision.redacted_chars,
                              payload_chars=decision.payload_chars,
                              reason="the same payload sent again (retry or fallback)",
                              extra={**decision.extra, "attempt": state["attempts"]}))


def end_send() -> None:
    """Forget the decision once the SDK call it was made for has returned or failed.

    A decision covers one SDK call: its request and the SDK's own retries of it (and, for
    `complete_json`, the fallback request of the same payload). A later request in the same task
    must pass `guard` again; without this it would ride on the old decision as a "retry".
    """
    _SEND.set(None)


# What the transport did for the model call being metered (`llm_cost.MeteredCall`): requests that
# passed `attempt_hook` and went out, responses received, and responses that a provider bills (a
# 2xx; a 4xx, a 429 or a 5xx is refused work). `MeteredCall.open` installs a fresh record, its
# exit reads it: a call that never went out, or was only ever refused, costs nothing.
_TRANSPORT: _contextvars.ContextVar = _contextvars.ContextVar("retrace_metered_transport",
                                                              default=None)


def begin_transport_record():
    """Start recording the transport of one metered call. Returns (token, record).

    `attempts`: requests that passed `attempt_hook`; `responses` and `billable` (2xx): from
    `response_hook`; `connect_failed`: attempts that never reached the provider (refused, DNS,
    connect or pool timeout, proxy refusal), from `_AttemptTransport`. An attempt that connected
    and got no response (a read timeout, a cancellation in flight) may have been processed."""
    record_ = {"attempts": 0, "responses": 0, "billable": 0, "connect_failed": 0}
    return _TRANSPORT.set(record_), record_


def billed_attempts(record_: Optional[Dict[str, int]]) -> Optional[int]:
    """Attempts a provider may bill: every 2xx, plus every attempt that connected and got no
    response. None when nothing was recorded (a client that does not use `http_client`)."""
    if not record_ or int(record_.get("attempts", 0)) <= 0:
        return None
    unanswered = (int(record_.get("attempts", 0)) - int(record_.get("responses", 0))
                  - int(record_.get("connect_failed", 0)))
    return int(record_.get("billable", 0)) + max(0, unanswered)


def _attempt_transport_class():
    import httpx

    never_connected = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout,
                       httpx.ProxyError, httpx.UnsupportedProtocol, httpx.LocalProtocolError)

    class _AttemptTransport(httpx.AsyncBaseTransport):
        """Marks, for the metered call, an attempt that never reached the provider."""

        def __init__(self, inner):
            self._inner = inner

        async def handle_async_request(self, request):
            try:
                return await self._inner.handle_async_request(request)
            except never_connected:
                metered = _TRANSPORT.get()
                if metered is not None:
                    metered["connect_failed"] = int(metered.get("connect_failed", 0)) + 1
                raise

        async def aclose(self) -> None:
            await self._inner.aclose()

    return _AttemptTransport


def end_transport_record(token) -> None:
    try:
        _TRANSPORT.reset(token)
    except (ValueError, RuntimeError):       # reset from another context: forget it instead
        _TRANSPORT.set(None)


class unmetered:
    """`with unmetered():` - requests made inside are not part of the metered model call around
    them (W2-15: the local provider's server probes, `/api/version`, `/api/ps`, `/api/show`).

    They still pass `attempt_hook` and the egress ledger; only the call's transport record is
    hidden from them, so they are neither attempts nor billed responses of the call. The time
    spent inside is added to the record's `unmetered_s`, which `MeteredCall` takes off the
    call's duration: a probe is not time spent waiting for the model.
    """

    def __enter__(self):
        import time as _time
        self._record = _TRANSPORT.get()
        self._token = _TRANSPORT.set(None)
        self._t0 = _time.perf_counter()
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        import time as _time
        try:
            _TRANSPORT.reset(self._token)
        except (ValueError, RuntimeError):   # exited in another context: put the record back
            _TRANSPORT.set(self._record)
        if self._record is not None:
            self._record["unmetered_s"] = (float(self._record.get("unmetered_s", 0.0) or 0.0)
                                           + (_time.perf_counter() - self._t0))
        return False


async def response_hook(response) -> None:
    """httpx `response` event hook: counts the responses of the metered call, and the billable
    (2xx) ones."""
    metered = _TRANSPORT.get()
    if metered is None:
        return
    metered["responses"] += 1
    try:
        if 200 <= int(response.status_code) < 300:
            metered["billable"] += 1
    except (TypeError, ValueError):
        pass


def http_client(*, timeout: float, trust_env: bool = False, transport=None):
    """The httpx client a provider sends with: no redirects, proxies only when `trust_env`,
    `attempt_hook` on every request and `response_hook` on every response.

    `transport` replaces the network (a test's fake transport): the hooks and the wrapper below
    still run on every request, so a test exercises the same send-time checks."""
    import httpx

    kwargs: Dict[str, Any] = {"transport": transport} if transport is not None else {}
    client = httpx.AsyncClient(timeout=timeout, trust_env=trust_env, follow_redirects=False,
                               event_hooks={"request": [attempt_hook],
                                            "response": [response_hook]}, **kwargs)
    # The transports are wrapped after construction, not passed in: a `transport=` argument would
    # make httpx ignore the environment's proxies, which the cloud client must keep (`trust_env`).
    wrap = _attempt_transport_class()
    try:
        client._transport = wrap(client._transport)
        client._mounts = {pattern: (wrap(t) if t is not None else None)
                          for pattern, t in client._mounts.items()}
    except AttributeError:                   # an httpx without these internals: hooks only
        logging.getLogger("reforge.model_gateway").warning(
            "httpx internals changed: connect failures are not told apart from in-flight ones")
    return client


def display_url(url: str) -> str:
    """A URL as it may be shown or logged: credentials (`user:pass@`) removed."""
    import re
    return re.sub(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/@\s]*@", r"\1", str(url or ""))


# --------------------------------------------------------------------------- the ledger
def record(decision: EgressDecision) -> None:
    """Append to the audit trail. Never raises; a ledger failure must not take the call down."""
    try:
        from . import audit

        audit.record("llm.egress" if decision.allowed else "llm.egress_denied",
                     outcome="ok" if decision.allowed else "denied",
                     **decision.as_ledger_entry())
    except Exception as exc:                 # noqa: BLE001 - never break a call over bookkeeping
        log.error("egress ledger write failed: %s", exc)


def ledger(limit: int = 200) -> List[Dict[str, Any]]:
    """What has been sent off this host, newest first."""
    from . import audit

    entries = audit.read(limit=limit * 2)
    return [e for e in entries
            if e.get("action") in ("llm.egress", "llm.egress_denied")][:limit]


_SUMMARY_CACHE: Dict[str, Any] = {}


def _all_egress_entries() -> List[Dict[str, Any]]:
    """Every egress entry in the ledger, oldest first. Cached on the audit file's size and mtime:
    the file is append-only, so an unchanged size means unchanged contents."""
    from . import audit

    try:
        path = audit._log_path()
        st = path.stat()
        key = (str(path), st.st_size, st.st_mtime_ns)
    except OSError:
        key = None
    if key is not None and _SUMMARY_CACHE.get("key") == key:
        return _SUMMARY_CACHE["entries"]
    entries = [e for e in audit._iter_entries()
               if e.get("action") in ("llm.egress", "llm.egress_denied")]
    _SUMMARY_CACHE.update(key=key, entries=entries)
    return entries


def summary() -> Dict[str, Any]:
    """Aggregate for the UI: has anything left this machine, and of what kind.

    Computed over the WHOLE ledger, not a window: a window can be flushed (a thousand loopback
    calls, or as many refused declarations), and "nothing has left" must not become true again
    because the send that did leave scrolled out of it.
    """
    sent = _all_egress_entries()
    # Only sends that LEFT count. A loopback call is recorded for completeness - the ledger
    # should show every model request - but counting it here would mean a `local_only`
    # deployment could never demonstrate that nothing left, which is the one claim this exists
    # to support. Whether a send left is the endpoint's verdict recorded with it (`remote`,
    # `off_host`); entries written before endpoints were recorded fall back to the provider name.
    def _remote(detail: Dict[str, Any]) -> bool:
        if "remote" in detail:
            return bool(detail["remote"])
        return is_remote(detail.get("provider", ""))

    def _off_host(detail: Dict[str, Any]) -> bool:
        if "off_host" in detail:
            return bool(detail["off_host"])
        return _remote(detail)

    ok = [e for e in sent if e.get("action") == "llm.egress"]
    allowed = [e for e in ok if _remote(e.get("detail", {}))]
    declared = [e for e in ok if not _remote(e.get("detail", {}))
                and _off_host(e.get("detail", {}))]
    refused = [e for e in sent if e.get("action") == "llm.egress_denied"]
    by_class: Dict[str, int] = {}
    by_provider: Dict[str, int] = {}
    by_destination: Dict[str, int] = {}
    for entry in allowed + declared:
        detail = entry.get("detail", {})
        by_class[detail.get("data_class", "?")] = by_class.get(detail.get("data_class", "?"), 0) + 1
        by_provider[detail.get("provider", "?")] = by_provider.get(detail.get("provider", "?"), 0) + 1
        dest = detail.get("destination") or detail.get("provider", "?")
        by_destination[dest] = by_destination.get(dest, 0) + 1
    return {
        "window": "entire ledger",
        "entries_considered": len(sent),
        # Sends to an endpoint that is neither loopback nor declared: third-party egress.
        "requests_sent": len(allowed),
        # Sends to a lab host listed in local_model_hosts: off this machine, but vouched for.
        "requests_to_declared_hosts": len(declared),
        "requests_refused": len(refused),
        "by_data_class": by_class,
        "by_provider": by_provider,
        "by_destination": by_destination,
        # Literal: no byte of a model request left this machine.
        "nothing_has_left_this_host": not allowed and not declared,
        # The client's question: did anything reach an endpoint nobody declared.
        "nothing_reached_an_undeclared_endpoint": not allowed,
    }


# --------------------------------------------------------------------------- budgets
"""Spend ceilings per project.

A budget that is only checked after the fact is an invoice. These are checked *before* a request
goes out, so exceeding the ceiling refuses the call rather than reporting it later — which is the
difference between a limit and a log.

Accounting is in US dollars, estimated locally from the configured model's price list
(`llm_cost.py`), because the provider's actual figure arrives too late to enforce anything.
"""


def _usd(value: float) -> str:
    """Dollars for a message: cents when they say something, four places for a single call."""
    return f"${value:.2f}" if value >= 0.01 or value == 0 else f"${value:.4f}"


class BudgetExceeded(PermissionError):
    """The project has spent its allowance, or the next request could take it past the ceiling,
    or the next request cannot be priced while a ceiling is set (`next_call` None)."""

    def __init__(self, project_id: str, spent: float, ceiling: float, *,
                 next_call: Optional[float] = 0.0, model: str = "", invalid: str = ""):
        if invalid:
            text = (f"project '{project_id}' has a spend ceiling, but {invalid}, so the spend "
                    "cannot be checked against it; the request was not sent")
        elif next_call is None:
            text = (f"project '{project_id}' has a spend ceiling of {_usd(ceiling)}, but the model "
                    f"{model or '(unnamed)'} has no price in ReTrace's table, so its cost cannot be "
                    "checked against the ceiling; the request was not sent. Add the model's price "
                    "or set the ceiling to 0 (unlimited) to continue")
        elif spent >= ceiling:
            text = (f"project '{project_id}' has spent an estimated {_usd(spent)} of its "
                    f"{_usd(ceiling)} allowance; further model requests are refused until the "
                    "ceiling is raised")
        else:
            text = (f"project '{project_id}' has spent an estimated {_usd(spent)} of its "
                    f"{_usd(ceiling)} allowance, and the next model request could cost up to "
                    f"{_usd(next_call)}, which would pass the ceiling; it was not sent. Raise the "
                    "ceiling to continue")
        super().__init__(text)
        self.project_id = project_id
        self.spent = spent
        self.ceiling = ceiling
        self.next_call = next_call
        self.model = model


def project_spend(project_id: str) -> float:
    """Estimated spend for a project, summed from its recorded usage."""
    from .session import SessionStore

    try:
        session = SessionStore().get(project_id)
    except Exception:                        # noqa: BLE001
        return 0.0
    if session is None:
        return 0.0
    from .llm_cost import spent_usd

    # Values that are not finite, non-negative numbers are skipped (`llm_cost.spent_usd`); an
    # overflowing total stays infinite, which `check_budget` refuses.
    total = spent_usd(getattr(session, "llm_usage", []) or [])
    return round(total, 4) if math.isfinite(total) else total


def check_budget(project_id: str, cfg, *, spent: Optional[float] = None,
                 next_call_usd: Optional[float] = 0.0, model: str = "") -> Dict[str, Any]:
    """Raise BudgetExceeded when the project is over its ceiling, or when the next request could
    take it past the ceiling. Returns the accounting.

    `spent` is the spend recorded so far; when omitted it is read from the stored project
    (`project_spend`), which lags a running turn, so the agent loop passes the live figure.
    `next_call_usd` is an upper bound on the request about to be sent
    (`llm_cost.projected_call_usd`); None means it cannot be priced, which a set ceiling refuses
    rather than letting an unpriced model run past it unmeasured.

    A ceiling of 0 means unlimited, which is the workstation default: an analyst paying for their
    own key does not need the tool second-guessing them. A team deployment sets a number.
    """
    unreadable = str(getattr(cfg, "PROJECT_BUDGET_UNREADABLE", "") or "")
    if unreadable:
        # A configured ceiling that could not be read is not "unlimited" (config.py).
        record(EgressDecision(False, active_profile(cfg), DataClass.METADATA, "budget", model,
                              "budget_check", reason="the configured ceiling could not be read"))
        raise BudgetExceeded(project_id, 0.0, float("nan"), model=model,
                             invalid="the configured ceiling (project_budget_usd) could not be "
                                     "read at startup")
    ceiling = _as_float(getattr(cfg, "PROJECT_BUDGET_USD", 0.0) or 0.0)
    if spent is None:
        spent = project_spend(project_id) if project_id else 0.0
    spent = _as_float(spent)
    if math.isfinite(spent):
        spent = round(spent, 4)
    if next_call_usd is not None:
        next_call_usd = _as_float(next_call_usd)
        if not math.isfinite(next_call_usd) or next_call_usd < 0:
            next_call_usd = None                 # a bound that is not a number bounds nothing
    status = {"project_id": project_id, "spent_usd": spent, "ceiling_usd": ceiling,
              "next_call_usd": next_call_usd, "unlimited": ceiling <= 0}
    if ceiling <= 0:                         # 0 (or a negative): unlimited; NaN is not <= 0
        return status
    if math.isnan(ceiling):
        reason = "the ceiling is not a number"
    elif not math.isfinite(spent) or spent < 0:
        reason = f"the recorded spend is not a valid figure ({spent})"
    elif next_call_usd is None:
        reason = f"model {model or '?'} has no price; ceiling {ceiling}"
    elif spent >= ceiling or spent + next_call_usd > ceiling:
        reason = f"spent {spent} of {ceiling}, next call up to {next_call_usd}"
    else:
        return status
    record(EgressDecision(False, active_profile(cfg), DataClass.METADATA, "budget", model,
                          "budget_check", reason=reason))
    invalid = math.isnan(ceiling) or not math.isfinite(spent) or spent < 0
    raise BudgetExceeded(project_id, spent, ceiling, next_call=next_call_usd, model=model,
                         invalid=reason if invalid else "")


def _as_float(value: Any) -> float:
    """A configured or recorded figure as a float; anything unreadable is NaN, which every check
    above treats as a refusal rather than as zero."""
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return float("nan")
