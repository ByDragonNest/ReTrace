"""Provider-agnostic LLM layer.

The agent keeps a NEUTRAL message history and never touches a vendor SDK directly.
Two backends implement the same interface:
  - AnthropicLLM: cloud Messages API, token-streamed.
  - LocalLLM:     any OpenAI-compatible endpoint (Ollama / LM Studio / llama.cpp).

Neutral history items:
  {"role": "user", "content": str}
  {"role": "assistant", "text": str, "tool_calls": [{"id","name","input"}]}
  {"role": "tool", "results": [{"id","content","is_error"}]}
"""
import json
import logging
import re
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from . import config

OnDelta = Callable[[str], Awaitable[None]]

_FENCE = re.compile(r"```[A-Za-z0-9_+-]*\s*(.*?)```", re.S)
_TOOLCALL_TAG = re.compile(r"<tool_call>\s*(.*?)\s*</tool_call>", re.S)


def _iter_json_objects(text: str):
    """Yield top-level {...} substrings that parse as JSON (brace-matched)."""
    depth = start = 0
    in_str = esc = False
    for i, ch in enumerate(text):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                chunk = text[start:i + 1]
                try:
                    yield json.loads(chunk)
                except json.JSONDecodeError:
                    pass


def _first_json_object(text: str) -> dict[str, Any]:
    """Best-effort: return the first top-level JSON object found in `text` (dict), else {}.

    Tolerant to models that wrap JSON in ```json fences or surround it with prose. Tries the whole
    text first, then fenced blocks, then any brace-matched object.
    """
    text = (text or "").strip()
    if not text:
        return {}
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    for block in _FENCE.findall(text) + [text]:
        for obj in _iter_json_objects(block):
            if isinstance(obj, dict):
                return obj
    return {}


# A tag's body may not contain another tag, so one "tag" can never span prose between two tags.
_WHOLE_TAGS = re.compile(r"(?:\s*<tool_call>(?:(?!</?tool_call>).)*</tool_call>\s*)+", re.S)
_WHOLE_FENCE = re.compile(r"\s*```[A-Za-z0-9_+-]*\s*(.*?)```\s*", re.S)


def _whole_reply_call(text: str) -> list[str]:
    """The JSON of a reply that consists of nothing but a call: one JSON object, one fence, or
    <tool_call> tags with only whitespace between them. Empty for anything with prose around."""
    t = text or ""
    if _WHOLE_TAGS.fullmatch(t):
        return _TOOLCALL_TAG.findall(t)
    m = _WHOLE_FENCE.fullmatch(t)
    if m and "```" not in m.group(1):
        return [m.group(1)]
    stripped = t.strip()
    try:
        whole = isinstance(json.loads(stripped), dict)
    except (json.JSONDecodeError, ValueError):
        whole = False
    return [stripped] if whole else []


def _json_calls(text: str, *, whole_reply_only: bool = False) -> list[dict[str, Any]]:
    """Calls written as JSON. `whole_reply_only`: only where the reply IS the call: the whole
    stripped reply is one JSON object, one <tool_call> tag or one fence (nothing around it). JSON
    a model quotes inside prose, fenced or not (often a string it read in the target), is then
    not a call."""
    if whole_reply_only:
        candidates = _whole_reply_call(text)
    else:
        candidates = _TOOLCALL_TAG.findall(text) + _FENCE.findall(text)
        if not candidates:
            candidates = [text]
    out = []
    for c in candidates:
        for obj in _iter_json_objects(c):
            fn = obj.get("function") if isinstance(obj.get("function"), dict) else {}
            name = obj.get("name") or obj.get("tool") or fn.get("name")
            if not name or not isinstance(name, str):
                continue
            args = obj.get("arguments", obj.get("parameters", obj.get("input", fn.get("arguments", {}))))
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {}
            out.append({"name": name, "args": args if isinstance(args, dict) else {}})
    return out


_NAME = re.compile(r"\b([A-Za-z0-9_]+__[A-Za-z0-9_]+|search_tools|consult_methodology|add_finding)\b")
_FLAG = re.compile(r"--([A-Za-z0-9_]+)(?:[=\s]+(\"[^\"]*\"|'[^']*'|[^\s]+))?")


def _parse_flags(s: str):
    args, n = {}, 0
    for fm in _FLAG.finditer(s):
        n += 1
        v = fm.group(2)
        args[fm.group(1)] = True if v is None else v.strip("\"'")
    return args, n


def _cli_calls(text: str, valid: set | None) -> list[dict[str, Any]]:
    """Recover pseudo-CLI invocations like `server__tool ghidra__x --name main`.
    Only names in `valid` are accepted; outside code fences a flag is required."""
    found: dict[tuple, dict[str, Any]] = {}

    def add(name, args):
        if valid is not None and name not in valid:
            return
        found.setdefault((name, tuple(sorted(args.items()))), {"name": name, "args": args})

    for block in _FENCE.findall(text):                 # inside fences: bare names ok
        # Lines end at "\n" only: a U+2028 in model or echoed target text does not end a call's
        # flags early or start a line of its own (W2-10 review).
        for line in block.split("\n"):
            for m in _NAME.finditer(line):
                name = m.group(1)
                if valid is not None and name not in valid:
                    continue
                args, _ = _parse_flags(line[m.end():])
                add(name, args)
    for m in _NAME.finditer(text):                     # elsewhere: require >=1 flag
        line = text[m.end():].split("\n", 1)[0]
        args, n = _parse_flags(line)
        if n >= 1:
            add(m.group(1), args)
    return list(found.values())


# Tools a SALVAGED call may never invoke, whatever the text looked like.
#
# Salvage guesses intent from prose. That is acceptable for a read: a misread `list_imports` costs
# one wasted call and corrects itself. It is not acceptable for anything that changes state, and
# least of all for `add_finding` - a finding scraped out of a sentence the model was only
# *discussing* is a fabricated claim with a real title attached to it, which is the one thing this
# product exists not to do (ADR 0002: best-effort parsing "may never produce a finding").
#
# A model that genuinely wants one of these has to emit a real tool call. If it cannot, that is a
# model that should not be recording findings unattended.
_NEVER_SALVAGED = {
    "add_finding", "settle_callsite", "approve", "deny", "set_workflow", "delete_project",
    "export_query_results", "parse_artifact",
    # Pauses the whole turn for the operator: a JSON example quoted in the target must not.
    "wait_for_reload",
}


def salvageable(name: str) -> bool:
    """Whether a tool may be invoked from a call recovered out of free text."""
    base = (name or "").split("__", 1)[-1].lower()
    if base in _NEVER_SALVAGED or name in _NEVER_SALVAGED:
        return False
    from . import policy
    return policy.risk_class(name) == "safe_read"


def salvage_split(text: str, valid: set | None = None
                  ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Calls recovered from TEXT, split into (salvageable, dropped).

    `dropped` are calls the model wrote as text to tools that are not `salvageable` (state-
    changing ones, `_NEVER_SALVAGED`, and anything not a safe read). They are never executed; the
    caller reports them back to the model as not executed (`TurnResult.dropped_calls`), so a
    finding the model meant to record is not lost in silence.

    A dropped call counts only when the reply IS the call (`_json_calls(whole_reply_only=True)`):
    a tool call quoted in prose is usually a string the model read in the target, and answering
    it as a call the model made would hand the target a way to prompt a replay.
    """
    out = _salvage_all(text, valid)
    kept = [r for r in out if _salvage_ok(r)]
    unsafe = [r for r in out if not _salvage_ok(r)]
    dropped: list[dict[str, Any]] = []
    if unsafe:
        logging.getLogger("reforge.llm").info(
            "ignored salvaged call(s) to %s: a state-changing tool must be a real tool call, "
            "not text recovered from the reply", ", ".join(sorted({r["name"] for r in unsafe})))
        dropped = [r for r in _json_calls(text, whole_reply_only=True)
                   if (valid is None or r["name"] in valid) and not _salvage_ok(r)]
    return kept, dropped


#: Arguments that turn a salvageable read into a state change. `workflow_status` is a read
#: unless `set` pins the phase, and the phase decides which tools search boosts: a bare
#: `{"name": "workflow_status", "arguments": {"set": …}}` planted in the target and quoted by the
#: model must not move it.
_STATE_ARGS = {"workflow_status": ("set",)}


def _salvage_ok(call: dict[str, Any]) -> bool:
    name = str(call.get("name") or "")
    if not salvageable(name):
        return False
    args = call.get("args") if isinstance(call.get("args"), dict) else {}
    base = name.split("__", 1)[-1].lower()
    return not any(args.get(a) not in (None, "") for a in _STATE_ARGS.get(base, ()))


def _salvage_all(text: str, valid: set | None) -> list[dict[str, Any]]:
    out = _json_calls(text)
    if not out:
        out = _cli_calls(text, valid)
    if valid is not None:
        out = [r for r in out if r["name"] in valid]
    return out


def salvage_tool_calls(text: str, valid: set | None = None,
                       *, allow_state_changing: bool = False) -> list[dict[str, Any]]:
    """Recover tool calls a weak model emitted as TEXT (JSON, <tool_call>, or pseudo-CLI).

    A COMPATIBILITY FALLBACK, not a parsing strategy. It exists because small local models often
    describe a call instead of emitting one, and losing the whole turn over that is worse than
    guessing. It is restricted to read-only tools: see `_NEVER_SALVAGED`.
    """
    if allow_state_changing:
        return _salvage_all(text, valid)
    return salvage_split(text, valid)[0]


def _salvaged(text: str, tools: list[dict[str, Any]]) -> tuple[list["ToolCall"], list["ToolCall"]]:
    """`salvage_split` over the offered tools, as ToolCalls. A dropped call keeps its name only:
    its arguments are already in the reply text and are never executed."""
    kept, dropped = salvage_split(text, {t["name"] for t in tools})
    return ([ToolCall("call_" + uuid.uuid4().hex[:8], s["name"], s["args"]) for s in kept],
            [ToolCall("text_" + uuid.uuid4().hex[:8], s["name"], {}) for s in dropped])


@dataclass
class ToolCall:
    id: str
    name: str
    input: dict[str, Any]


@dataclass
class TurnResult:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop_reason: str = "end"
    usage: dict[str, Any] = field(default_factory=dict)
    #: Calls the model wrote as TEXT to a tool salvage may not run (add_finding and anything not
    #: a safe read, see `salvageable`). Not executed; the agent loop answers each with a tool
    #: error so the model can emit a real call. Only the name is kept.
    dropped_calls: list[ToolCall] = field(default_factory=list)


# --------------------------------------------------------------------------- offered tools
# The tools list sent with a request is a statement of what the model may call in that step. Only
# Anthropic's API enforces it, and only partly: an OpenAI-compatible local server (Ollama, LM
# Studio, llama.cpp) returns whatever name the model wrote in `tool_calls`. Without a check on our
# side, a team-mode lead that was offered only `delegate` and `project_status` could drive Ghidra
# directly, and text planted in the target could name a tool the step never offered.
def offered_names(tools: list[dict[str, Any]]) -> frozenset:
    """Names of the tools sent to the model for one step."""
    return frozenset(str(t.get("name")) for t in (tools or []) if t.get("name"))


#: A tool name as a refusal repeats it (`unoffered_refusal`); a name outside it is not repeated.
TOOL_NAME_SHOWN = re.compile(r"[A-Za-z0-9_.:-]{1,128}")


def unoffered_refusal(name: str, offered) -> str:
    """"" when `name` was offered in this step; otherwise the refusal the model is shown.

    `offered=None` means the caller passed no list (a direct `_dispatch` call, as in unit tests);
    the agent loop always passes one. The advice depends on what the model can actually do: a
    team lead has no search_tools, it delegates.
    """
    if offered is None or name in offered:
        return ""
    if isinstance(name, str) and TOOL_NAME_SHOWN.fullmatch(name):
        head = (f"Refused: '{name}' was not in the tool list offered for this step, so it was "
                "not executed. ")
    else:
        # Not a tool name: the model's text is not repeated back to it.
        head = ("Refused: the tool named in this call was not in the tool list offered for this "
                "step, so it was not executed. ")
    if "search_tools" in offered:
        return head + ("Call one of the offered tools, or use search_tools to load another one "
                       "if your role allows it.")
    if "delegate" in offered:
        return head + ("As the lead you do not run analysis tools: delegate the task to the role "
                       "whose servers include this tool.")
    return head + "Call one of the offered tools."


def tool_result(call_id: str, content: Any, is_error: bool = False) -> dict[str, Any]:
    """One well-formed neutral tool result: `{"id", "content", "is_error"}`."""
    return {"id": str(call_id or ""), "content": "" if content is None else str(content),
            "is_error": bool(is_error)}


def as_tool_result(call: "ToolCall", result: Any) -> dict[str, Any]:
    """Normalise whatever a dispatcher returned into a result bound to `call.id`.

    Both providers index `r["id"]` and `r["content"]` when they build the next request, and a
    tool_use without a matching tool_result is rejected by the API. A refusal once came back as
    `{"is_error", "execution_refused", "text"}` with neither key and crashed the turn with a
    KeyError. The id always comes from the call, never from the dispatcher.
    """
    if not isinstance(result, dict):
        return tool_result(call.id, result, False)
    content = result.get("content")
    if content is None:
        content = result.get("text", "")
    out = tool_result(call.id, content, bool(result.get("is_error")))
    if result.get("cut"):
        # ReTrace cut this output for the model (W2-8): the view offers read_evidence from the
        # flag, never from text in the result, which the target can write.
        out["cut"] = True
    plan_id = result.get("plan_id")
    if isinstance(plan_id, str) and re.fullmatch(r"P-[0-9a-f]{8}", plan_id):
        # The call ran under this runtime plan without its own card (ADR 0008): kept with the
        # result, so the transcript's tool item says so. Providers read only id and content.
        out["plan_id"] = plan_id
    return out


class BaseLLM:
    available = True
    #: Whether calling this provider sends data off the host. The egress gate keys on it, so a new
    #: remote provider that forgets to set it would bypass the gate - which is why
    #: `test_every_remote_provider_declares_itself` exists.
    is_remote = False
    provider_name = "none"
    async def run(self, system: str, history: list[dict], tools: list[dict],
                  on_delta: OnDelta) -> TurnResult:
        raise NotImplementedError
    async def complete(self, system: str, history: list[dict], extra_user: str) -> str:
        raise NotImplementedError

    def served_context(self) -> dict[str, Any]:
        """The context window the model server actually serves, when this provider can tell
        (`LocalLLM` on Ollama, W2-15); {} otherwise."""
        return {}

    async def complete_json(self, system: str, extra_user: str) -> dict[str, Any]:
        """Return a parsed JSON object from the model (tolerant; `{}` when nothing parses).

        This is the TRANSPORT. It is tolerant on purpose - it strips fences and surrounding prose -
        and that tolerance is why it must not be called directly for anything that matters: `{}`
        is indistinguishable from "the model answered with an empty object".

        Use `reforge.llm_schema.structured()` instead. It layers schema validation, a bounded
        corrective retry and a hard failure on top of this, so an unusable reply becomes an error
        rather than an empty result that flows on as data.
        """
        text = await self.complete(system, [], extra_user)
        return _first_json_object(text)


# --------------------------------------------------------------------------

def _model_obj_to_dict(obj: Any) -> dict[str, Any]:
    """Convert SDK usage objects into plain JSON-serializable dicts."""
    if obj is None:
        return {}
    if isinstance(obj, dict):
        return obj
    for meth in ("model_dump", "dict"):
        fn = getattr(obj, meth, None)
        if callable(fn):
            try:
                return dict(fn())
            except Exception:
                pass
    out: dict[str, Any] = {}
    for key in ("input_tokens", "output_tokens", "cache_creation_input_tokens",
                "cache_read_input_tokens", "server_tool_use"):
        if hasattr(obj, key):
            out[key] = getattr(obj, key)
    return out


def _block_text(block: Any) -> str:
    """All the text a content block carries, nested tool_result content and tool inputs included."""
    if not isinstance(block, dict):
        return str(block)
    parts = []
    if isinstance(block.get("text"), str):
        parts.append(block["text"])
    content = block.get("content")
    if isinstance(content, str):
        parts.append(content)
    elif isinstance(content, list):
        parts.extend(_block_text(b) for b in content)
    if "input" in block:
        parts.append(json.dumps(block.get("input"), default=str, ensure_ascii=False))
    return "\n".join(parts)


def _payload_text(system: str, messages: list[dict]) -> str:
    """Everything that would be sent, as one string: what the ledger measures (`payload_chars`,
    `sent_chars`) and what redaction is counted on.

    It includes what the model itself wrote into a call's arguments (Anthropic `tool_use.input`,
    OpenAI `tool_calls[].function.arguments`): a model that read a credential can echo it there.
    The CLASS of a request is decided part by part (`_payload_parts`), never on this string.
    """
    parts = [str(system or "")]
    for message in messages or []:
        content = message.get("content")
        if isinstance(content, str):
            parts.append(content)
        elif isinstance(content, list):
            parts.extend(_block_text(block) for block in content)
        for call in message.get("tool_calls") or []:
            fn = (call or {}).get("function") or {}
            if isinstance(fn.get("arguments"), str):
                parts.append(fn["arguments"])
    return "\n".join(parts)


#: ReTrace's own meta-tools whose result is, by construction, a list of findings or project
#: metadata: classified by content only, not by length (`model_gateway.PART_LISTING`).
_LISTING_TOOLS = frozenset({"findings_review", "project_status"})


def _calls_of(message: dict) -> list[tuple]:
    """(id, name, arguments) of every call in one assistant message, in either provider's shape.
    The arguments are the decoded value (a dict), or the raw string when it is not JSON."""
    out: list[tuple] = []
    content = message.get("content")
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and block.get("type") == "tool_use":
                out.append((str(block.get("id") or ""), str(block.get("name") or ""),
                            block.get("input")))
    for call in message.get("tool_calls") or []:
        fn = (call or {}).get("function") or {}
        raw = fn.get("arguments")
        try:
            args = json.loads(raw) if isinstance(raw, str) else raw
        except (TypeError, ValueError):
            args = raw
        out.append((str((call or {}).get("id") or ""), str(fn.get("name") or ""), args))
    return out


def _string_values(value: Any, out: list[str] | None = None) -> list[str]:
    """Every string in a JSON-like value, decoded (keys included): what the model WROTE into
    its call arguments, without the envelope (`{"a": "x; y"}` is not a C block, and a listing
    written into an argument is judged with its real newlines)."""
    out = [] if out is None else out
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for k, v in value.items():
            _string_values(k, out)
            _string_values(v, out)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _string_values(v, out)
    elif value is not None:
        out.append(str(value))
    return out


def _schema_texts(value: Any, out: list[str] | None = None) -> list[str]:
    """The words of a tool's input schema a model reads: every `description` and `enum` value."""
    out = [] if out is None else out
    if isinstance(value, dict):
        for k, v in value.items():
            if k == "description" and isinstance(v, str):
                out.append(v)
            elif k == "enum" and isinstance(v, list):
                out.extend(str(x) for x in v)
            else:
                _schema_texts(v, out)
    elif isinstance(value, list):
        for v in value:
            _schema_texts(v, out)
    return out


def _tool_spec_text(tool: Any) -> str:
    """A tool spec as text: its name, its description and its schema's words."""
    if not isinstance(tool, dict):
        return str(tool or "")
    return "\n".join([str(tool.get("name") or ""), str(tool.get("description") or "")]
                     + _schema_texts(tool.get("input_schema")))


def _redact_tools(tools: Any) -> Any:
    """`tools` with every description in them redacted (`redact.redact`), as the messages are;
    the same list when nothing changes, so a request without a secret in its tools is sent
    exactly as built."""
    if not tools:
        return tools
    from . import redact as _redact

    def walk(value: Any) -> Any:
        if isinstance(value, dict):
            return {k: (_redact.redact(v) if k == "description" and isinstance(v, str)
                        else walk(v)) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v) for v in value]
        return value

    out = [walk(t) for t in tools]
    return tools if out == list(tools) else out


def _payload_parts(system: str, messages: list[dict], *, target_tail: bool = False,
                   tools: Any = None):
    """The request as parts for the egress gate (`model_gateway.classify_parts`), in either
    provider's message shape (Anthropic blocks, OpenAI messages).

    Tool results are target content (`PART_TARGET`), each one on its own and carrying the name
    of the tool that produced it (its provenance); ReTrace's findings and status listings are
    `PART_LISTING`. A result is bound to the call with its id in the assistant message just
    before it; an id two calls share there names no tool (judged strictly, never a listing).
    The system prompt, the analyst's messages and the model's replies are authored text
    (`PART_AUTHORED`), with every untrusted-data frame inside them split out as target content;
    a call's arguments are authored text as their decoded string values, one per line.
    `target_tail`: the last message is a caller's payload (`complete`, `complete_json`:
    strings, a local-assist context, findings for the report), classified as target content
    whole, as it always was. `tools`: the tool specs sent with the request, authored text one
    tool per part (`tool_spec:<name>`): a description can carry an analyst library item's words
    (batch 26), and the gate judges what is sent, all of it."""
    from .model_gateway import AUTHORED_OUTPUT_TOOLS, PART_LISTING, PART_TARGET, Part, authored_parts

    names: dict[str, str] = {}

    def result_parts(call_id: Any, text: str) -> list["Part"]:
        tool = names.get(str(call_id or ""), "")
        if tool in AUTHORED_OUTPUT_TOOLS:
            # Written by ReTrace or the analyst, never by the target: judged as authored text,
            # any frame inside as target content (`authored_parts`).
            return authored_parts(text, "tool_result:" + tool)
        kind = PART_LISTING if tool in _LISTING_TOOLS else PART_TARGET
        return [Part(kind, text, "tool_result", tool)]

    parts = authored_parts(str(system or ""), "system")
    for tool in tools or []:
        parts.extend(authored_parts(_tool_spec_text(tool),
                                    "tool_spec:" + str((tool or {}).get("name") or "")
                                    if isinstance(tool, dict) else "tool_spec"))
    msgs = list(messages or [])
    tail = msgs.pop() if (target_tail and msgs) else None
    for message in msgs:
        role = str(message.get("role") or "")
        content = message.get("content")
        calls = _calls_of(message) if role == "assistant" else []
        if calls:
            names = {}
            seen: dict[str, int] = {}
            for cid, name, _args in calls:
                seen[cid] = seen.get(cid, 0) + 1
                names[cid] = name if seen[cid] == 1 else ""
        if role == "tool":
            parts.extend(result_parts(message.get("tool_call_id"),
                                      content if isinstance(content, str) else _block_text(content)))
        elif isinstance(content, str):
            parts.extend(authored_parts(content, role or "message"))
        elif isinstance(content, list):
            for block in content:
                if not isinstance(block, dict):
                    parts.extend(authored_parts(str(block), role or "message"))
                elif block.get("type") == "tool_result":
                    parts.extend(result_parts(block.get("tool_use_id"), _block_text(block)))
                elif block.get("type") != "tool_use":
                    parts.extend(authored_parts(_block_text(block), role or "message"))
        for _cid, _name, args in calls:
            parts.extend(authored_parts("\n".join(_string_values(args)), "tool_call"))
    if tail is not None:
        content = tail.get("content")
        parts.append(Part(PART_TARGET, content if isinstance(content, str)
                          else _block_text({"content": content}), "request"))
    return parts


def unique_call_ids(calls: list["ToolCall"], taken: Any = ()) -> list["ToolCall"]:
    """`calls` with every id unique, among themselves and against `taken` (the ids already in the
    history): a repeated id gets a suffix. A local model may number its calls "call_0" every
    step, or give two calls one id; a result must bind to exactly one call (its tool decides how
    the egress gate judges it, and the context view stubs by it). Mutates and returns `calls`."""
    used = {str(t) for t in taken or ()}
    for call in calls or []:
        cid = str(call.id or "") or ("call_" + uuid.uuid4().hex[:8])
        if cid in used:
            n = 2
            while f"{cid}_{n}" in used:
                n += 1
            cid = f"{cid}_{n}"
        call.id = cid
        used.add(cid)
    return calls


def _redact_value(value: Any, redact) -> Any:
    """Every string in a JSON-like value redacted, keys included; structure kept."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {redact(k) if isinstance(k, str) else k: _redact_value(v, redact)
                for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_value(v, redact) for v in value]
    return value


def _redact_block(block: Any, redact) -> Any:
    if not isinstance(block, dict):
        return block
    out = dict(block)
    if isinstance(out.get("text"), str):
        out["text"] = redact(out["text"])
    content = out.get("content")
    if isinstance(content, str):
        # A tool_result carries its text in `content`.
        out["content"] = redact(content)
    elif isinstance(content, list):
        # ... or in a list of blocks.
        out["content"] = [_redact_block(b, redact) for b in content]
    if "input" in out:
        # Anthropic tool_use: the arguments the model wrote.
        out["input"] = _redact_value(out["input"], redact)
    return out


def _apply_redaction(system: str, messages: list[dict]):
    """Redact every part of a request, in the shapes both providers send.

    Handles a plain string, a list of blocks (text, tool_result with string or list content,
    tool_use input) and OpenAI-style `tool_calls[].function.arguments`. The last is for
    LocalLLM, which W1-11 routes through the gateway.
    """
    from . import redact as _redact
    redact = _redact.redact

    out_messages = []
    for message in messages or []:
        out = dict(message)
        content = message.get("content")
        if isinstance(content, str):
            out["content"] = redact(content)
        elif isinstance(content, list):
            out["content"] = [_redact_block(b, redact) for b in content]
        if message.get("tool_calls"):
            calls = []
            for call in message["tool_calls"]:
                call = dict(call or {})
                fn = call.get("function")
                if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                    call["function"] = {**fn, "arguments": _redact_arguments(fn["arguments"],
                                                                             redact)}
                calls.append(call)
            out["tool_calls"] = calls
        out_messages.append(out)
    return redact(str(system or "")), out_messages


def _redact_arguments(arguments: str, redact) -> str:
    """OpenAI arguments are a JSON string: redact its values and re-serialise, so a mask never
    breaks the JSON; text that is not JSON is redacted as text."""
    try:
        parsed = json.loads(arguments)
    except (TypeError, ValueError):
        return redact(arguments)
    return json.dumps(_redact_value(parsed, redact), ensure_ascii=False)


class AnthropicLLM(BaseLLM):
    is_remote = True
    provider_name = "anthropic"

    def __init__(self, model: str | None = None):
        from anthropic import AsyncAnthropic

        from . import model_gateway

        timeout = float(getattr(config, 'LLM_TIMEOUT_S', 120))
        # No redirects, and every request (retries included) passes `attempt_hook`, which checks
        # it goes to the decided destination and records each attempt. The environment's proxy is
        # kept for the cloud API: an HTTPS proxy tunnels TLS to the destination (CONNECT), and a
        # network that requires one has no other way out.
        self._c = AsyncAnthropic(api_key=config.ANTHROPIC_API_KEY or None,
                                 timeout=timeout,
                                 max_retries=int(getattr(config, 'LLM_MAX_RETRIES', 2)),
                                 http_client=model_gateway.http_client(timeout=timeout,
                                                                       trust_env=True))
        # The model this client sends to: a role's bound model (`role_models`), else the
        # install's `anthropic_model`.
        self._model = str(model or config.DEFAULT_MODEL)

    def _guard(self, payload: str, purpose: str, sent: str | None = None,
               parts=None) -> str:
        """Classify, redact and record before anything leaves the host.

        Here rather than at the call sites: a check at the caller is a check the next caller
        forgets. Everything this provider sends passes through this method or does not go.
        Raises model_gateway.EgressDenied, which the caller surfaces rather than swallows.
        """
        from . import model_gateway

        base = str(getattr(getattr(self, "_c", None), "base_url", "") or "https://api.anthropic.com")
        outbound, _decision = model_gateway.guard(
            payload, provider=self.provider_name, model=self._model,
            purpose=purpose, cfg=config, sent=sent, parts=parts,
            endpoint=model_gateway.classify_endpoint(base, provider=self.provider_name))
        return outbound

    @staticmethod
    def _to_messages(history: list[dict]) -> list[dict]:
        out: list[dict[str, Any]] = []
        for m in history:
            if m["role"] == "user":
                c = m["content"]
                # The API rejects empty text blocks ("text content blocks must be non-empty").
                # A user turn is either a plain string or a list of blocks (tool_result). Only guard
                # the plain-string case; never send an empty/whitespace-only string.
                if isinstance(c, str):
                    if not c.strip():
                        continue
                    out.append({"role": "user", "content": c})
                elif c:
                    out.append({"role": "user", "content": c})
            elif m["role"] == "assistant":
                content = []
                text = (m.get("text") or "").strip()
                if text:
                    content.append({"type": "text", "text": text})
                for tc in m.get("tool_calls", []):
                    content.append({"type": "tool_use", "id": tc["id"],
                                    "name": tc["name"], "input": tc["input"]})
                # An assistant turn with neither text nor tool calls carries no information and would
                # otherwise be sent as an empty text block → drop it entirely.
                if content:
                    out.append({"role": "assistant", "content": content})
            elif m["role"] == "tool":
                out.append({"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": r.get("id", ""),
                     "content": r.get("content") or r.get("text") or "(no output)",
                     "is_error": bool(r.get("is_error"))}
                    for r in m["results"]]})
        return out

    async def run(self, system, history, tools, on_delta):
        messages = self._to_messages(history)
        # Classified part by part (`_payload_parts`): a request is as sensitive as its most
        # sensitive part, so a decompilation cannot ride along beside a benign question, and the
        # system prompt and many small tool results do not add up to a "bulk extract".
        # Redacted part by part, then guarded: the decision is made on the payload as it came,
        # and the ledger counts the redactions on exactly what is sent.
        original = _payload_text(system, messages)
        parts = _payload_parts(system, messages, tools=tools)
        system, messages = _apply_redaction(system, messages)
        tools = _redact_tools(tools)
        self._guard(original, purpose="agent_turn", sent=_payload_text(system, messages),
                    parts=parts)
        from .model_gateway import end_send
        try:
            async with self._c.messages.stream(
                    model=self._model, max_tokens=config.MAX_TOKENS, system=system,
                    messages=messages, tools=tools) as stream:
                async for delta in stream.text_stream:
                    await on_delta(delta)
                final = await stream.get_final_message()
        finally:
            end_send()
        text = "".join(b.text for b in final.content if b.type == "text")
        calls = [ToolCall(b.id, b.name, b.input or {}) for b in final.content if b.type == "tool_use"]
        return TurnResult(text, calls, final.stop_reason, _model_obj_to_dict(getattr(final, "usage", None)))

    async def complete(self, system, history, extra_user):
        msgs = self._to_messages(history) + [{"role": "user", "content": (extra_user or "").strip() or "(continue)"}]
        original = _payload_text(system, msgs)
        parts = _payload_parts(system, msgs, target_tail=True)
        system, msgs = _apply_redaction(system, msgs)
        self._guard(original, purpose="completion", sent=_payload_text(system, msgs), parts=parts)
        from .model_gateway import end_send
        try:
            resp = await self._c.messages.create(
                model=self._model, max_tokens=config.MAX_TOKENS, system=system, messages=msgs)
        finally:
            end_send()
        self.last_usage = _model_obj_to_dict(getattr(resp, "usage", None))
        return "".join(b.text for b in resp.content if b.type == "text")


# --------------------------------------------------------------------------
class EmptyReply(RuntimeError):
    """An OpenAI-compatible reply with no choice in it (OpenRouter returns one when the upstream
    provider failed mid-request). Raised, not read as "the model said nothing": an empty answer
    would end the turn as if the model had finished."""


def _first_choice(resp):
    choices = getattr(resp, "choices", None) or []
    if not choices or choices[0] is None or getattr(choices[0], "message", None) is None:
        err = getattr(resp, "error", None)
        code = err.get("code") if isinstance(err, dict) else None
        raise EmptyReply("the provider's reply carried no answer"
                         + (f" (error code {code})" if isinstance(code, int) else ""))
    return choices[0]


class _OpenAICompatLLM(BaseLLM):
    """What every provider speaking the OpenAI chat-completions API shares: the message and tool
    shapes, the egress gate, and the one SDK call a gate decision covers (`_run_sent`,
    `_json_sent`). `LocalLLM` (Ollama, LM Studio, llama.cpp) and `OpenRouterLLM` (a cloud router)
    differ in where they send, what they add to the request (`_opts`) and how they read usage
    (`_usage`), not in how a turn is built or read back.

    Subclasses set `_c` (an `AsyncOpenAI` built on `model_gateway.http_client`), `_model`,
    `_endpoint()`; every method that reaches the network calls `_guarded` first."""
    is_remote = False
    provider_name = "none"

    def _endpoint(self):
        raise NotImplementedError

    def _opts(self) -> dict[str, Any]:
        return {}

    def _note_response(self, resp) -> None:
        """A provider's look at a successful response (LocalLLM: which server answered)."""

    def _usage(self, resp) -> dict[str, Any]:
        return _model_obj_to_dict(getattr(resp, "usage", None))

    def _guarded(self, msgs: list[dict], purpose: str, *, target_tail: bool = False,
                 tools: Any = None, with_tools: bool = False) -> Any:
        """The messages to send, after the model gateway: classified part by part, redacted when
        the request leaves this machine, recorded with its real destination. Raises EgressDenied.

        The same gate as the cloud provider, for the same reason: a check at the call site is the
        check the next call site forgets. Every method below that reaches the network calls this
        first. `target_tail`: the last message is a caller's payload (`_payload_parts`).
        `with_tools` (an agent turn): the tool specs `tools` are judged with the messages and
        redacted with them when the request leaves this machine; returns (messages, tools).
        """
        from . import model_gateway

        endpoint = self._endpoint()
        original = _payload_text("", msgs)
        parts = _payload_parts("", msgs, target_tail=target_tail, tools=tools)
        out, sent_tools = msgs, tools
        if endpoint.off_host:
            _system, out = _apply_redaction("", msgs)
            sent_tools = _redact_tools(tools)
        model_gateway.guard(original, provider=self.provider_name, model=self._model,
                            purpose=purpose, cfg=config, sent=_payload_text("", out),
                            endpoint=endpoint, parts=parts)
        return (out, sent_tools) if with_tools else out

    @staticmethod
    def _to_messages(system: str, history: list[dict]) -> list[dict]:
        out = [{"role": "system", "content": system}]
        for m in history:
            if m["role"] == "user":
                out.append({"role": "user", "content": m["content"]})
            elif m["role"] == "assistant":
                msg = {"role": "assistant", "content": m.get("text") or ""}
                if m.get("tool_calls"):
                    msg["tool_calls"] = [
                        {"id": tc["id"], "type": "function",
                         "function": {"name": tc["name"], "arguments": json.dumps(tc["input"])}}
                        for tc in m["tool_calls"]]
                out.append(msg)
            elif m["role"] == "tool":
                for r in m["results"]:
                    out.append({"role": "tool", "tool_call_id": r.get("id", ""),
                                "content": r.get("content") or r.get("text") or "(no output)"})
        return out

    @staticmethod
    def _to_tools(tools: list[dict]) -> list[dict]:
        return [{"type": "function",
                 "function": {"name": t["name"], "description": t["description"],
                              "parameters": t["input_schema"]}} for t in tools]

    async def _run_sent(self, msgs, local_tools, tools, use_stream, kw, on_delta):
        """`run` after the gateway: the one SDK call (and its stream) the decision covers."""

        if not use_stream:
            resp = await self._c.chat.completions.create(
                model=self._model, messages=msgs,
                tools=local_tools or None,
                tool_choice="auto" if local_tools else None,
                **kw)
            choice = _first_choice(resp)
            msg = choice.message
            text = msg.content or ""
            # Emit the text as a single delta so the UI still streams it visually.
            if text:
                await on_delta(text)

            calls = []
            # Native tool_calls channel (works on capable models).
            for tc in (msg.tool_calls or []):
                try:
                    args = json.loads(tc.function.arguments or "{}")
                except json.JSONDecodeError:
                    args = {}
                calls.append(ToolCall(tc.id or ("call_" + uuid.uuid4().hex[:8]),
                                      tc.function.name, args))

            # Fallback: model wrote the call as text (common with qwen / smaller models).
            dropped: list[ToolCall] = []
            if not calls and text:
                calls, dropped = _salvaged(text, tools)

            stop = "tool_use" if calls else "end"
            self._note_response(resp)
            return TurnResult(text, calls, stop, self._usage(resp), dropped_calls=dropped)

        # Streaming path (opt-in via LOCAL_STREAM=True).
        stream = await self._c.chat.completions.create(
            model=self._model, messages=msgs,
            tools=local_tools or None,
            tool_choice="auto" if local_tools else None,
            stream=True, **kw)
        parts: list[str] = []
        acc: dict[int, dict[str, str]] = {}
        async for chunk in stream:
            if not chunk.choices:
                continue
            delta = chunk.choices[0].delta
            if getattr(delta, "content", None):
                parts.append(delta.content)
                await on_delta(delta.content)
            for tc in (getattr(delta, "tool_calls", None) or []):
                slot = acc.setdefault(tc.index, {"id": "", "name": "", "args": ""})
                if tc.id:
                    slot["id"] = tc.id
                if tc.function:
                    if tc.function.name:
                        slot["name"] += tc.function.name
                    if tc.function.arguments:
                        slot["args"] += tc.function.arguments
        text = "".join(parts)
        calls = []
        for idx in sorted(acc):
            s = acc[idx]
            try:
                args = json.loads(s["args"] or "{}")
            except json.JSONDecodeError:
                args = {}
            calls.append(ToolCall(s["id"] or ("call_" + uuid.uuid4().hex[:8]), s["name"], args))
        dropped = []
        if not calls and text:
            calls, dropped = _salvaged(text, tools)
        stop = "tool_use" if calls else "end"
        return TurnResult(text, calls, stop, dropped_calls=dropped)

    async def _json_sent(self, msgs, opts):
        try:
            resp = await self._c.chat.completions.create(
                model=self._model, messages=msgs,
                response_format={"type": "json_object"}, **opts)
            self.last_usage = self._usage(resp)
            return _first_json_object(_first_choice(resp).message.content or "")
        except Exception:
            try:
                resp = await self._c.chat.completions.create(model=self._model, messages=msgs, **opts)
                self.last_usage = self._usage(resp)
                return _first_json_object(_first_choice(resp).message.content or "")
            except Exception:
                return {}


class LocalLLM(_OpenAICompatLLM):
    """OpenAI-compatible (Ollama, LM Studio, llama.cpp). Non-streamed by default.

    Ollama is detected by its API (`llm_ollama.server_kind`) and spoken to through its native
    `/api/chat`, because its `/v1` endpoint ignores `num_ctx` (W2-15); every other server keeps
    the OpenAI-compatible path (`_OpenAICompatLLM`).

    `is_remote` is False because the provider is not a third-party service by name. Whether a
    request to it is egress is decided per request by its ENDPOINT (`model_gateway.
    classify_endpoint`): loopback stays here; a host in `local_model_hosts` is a declared lab
    machine; anything else is egress like a cloud provider. Every request passes `_guarded`.
    """
    is_remote = False
    provider_name = "local"

    def __init__(self, model: str | None = None):
        from openai import AsyncOpenAI
        # The URL the client is built with is the one classified: a settings change rebuilds
        # the client (`reset()`), so the two cannot drift.
        self._base_url = config.LOCAL_BASE_URL
        from . import model_gateway

        timeout = float(getattr(config, 'LOCAL_TIMEOUT_S', 600))
        # No proxy (`trust_env=False`: HTTP_PROXY or the system proxy would carry a "loopback"
        # payload off the machine in clear) and no redirects (a 307 would re-send the body to
        # wherever it points). `attempt_hook` checks each request against the decision and records
        # SDK retries.
        self._c = AsyncOpenAI(base_url=self._base_url, api_key=config.LOCAL_API_KEY,
                              timeout=timeout,
                              max_retries=int(getattr(config, 'LLM_MAX_RETRIES', 2)),
                              http_client=model_gateway.http_client(timeout=timeout,
                                                                    trust_env=False))
        # A role's bound model (`role_models`), else `local_model`. The Ollama checks
        # (`llm_ollama`: served context, `num_ctx`) are keyed by this model.
        self._model = str(model or config.LOCAL_MODEL)
        # Not known until the first call asks the server (`llm_ollama.server_kind`).
        self._server: str | None = None
        self._server_version = ""

    def served_context(self) -> dict[str, Any]:
        """{configured, served, verified, server, warning} for this client's endpoint and model:
        `served` is Ollama's `/api/ps` `context_length` once a call has been made (W2-15). What an
        eval run records next to its results, so a truncated run cannot pass for a full one."""
        from . import llm_ollama
        return llm_ollama.provider_context(self)

    def _endpoint(self):
        from . import model_gateway
        return model_gateway.classify_endpoint(
            getattr(self, "_base_url", None) or config.LOCAL_BASE_URL,
            getattr(config, "LOCAL_MODEL_HOSTS", None) or [])

    def _note_response(self, resp) -> None:
        from . import llm_ollama
        llm_ollama.note_openai_endpoint(self, resp)

    def _opts(self) -> dict[str, Any]:
        kw: dict[str, Any] = {}
        t = getattr(config, "LOCAL_TEMPERATURE", None)
        if t is not None:
            kw["temperature"] = t
        eb: dict[str, Any] = {}
        ctx = getattr(config, "LOCAL_NUM_CTX", 0)
        if ctx:
            eb["options"] = {"num_ctx": ctx}
        ka = getattr(config, "LOCAL_KEEP_ALIVE", None)
        if ka:
            eb["keep_alive"] = ka
        if eb:
            kw["extra_body"] = eb
        return kw

    async def run(self, system, history, tools, on_delta):
        # Ollama + small models: streaming with tools is unreliable (tool_calls may arrive only
        # on the final chunk, or not at all when the model writes the call as text). We use
        # stream=False by default for local models so we get the complete message at once and can
        # reliably detect both native tool_calls and text-embedded calls.
        use_stream = getattr(config, "LOCAL_STREAM", False)
        kw = self._opts()
        from . import llm_ollama
        # Before the payload's own decision: the detection probe is a request of its own.
        native = await llm_ollama.server_kind(self) == llm_ollama.OLLAMA
        msgs, tools = self._guarded(self._to_messages(system, history), purpose="agent_turn",
                                    tools=tools, with_tools=True)
        local_tools = self._to_tools(tools) if tools else []
        from .model_gateway import end_send
        try:
            if not native:
                return await self._run_sent(msgs, local_tools, tools, use_stream, kw, on_delta)
            text, raw, usage = await llm_ollama.chat(self, msgs, local_tools, stream=use_stream,
                                                     on_delta=on_delta)
        finally:
            end_send()
        if text and not use_stream:
            await on_delta(text)        # one delta, as on /v1, so the UI still shows it
        await llm_ollama.verify_context(self)
        return self._native_turn(text, raw, usage, tools)

    @staticmethod
    def _native_turn(text, raw, usage, tools) -> TurnResult:
        """The TurnResult of a native Ollama reply, built as `_run_sent` builds one from /v1."""
        calls = [ToolCall(cid, name, args) for cid, name, args in raw]
        dropped: list[ToolCall] = []
        if not calls and text:
            calls, dropped = _salvaged(text, tools)
        return TurnResult(text, calls, "tool_use" if calls else "end", usage,
                          dropped_calls=dropped)

    async def complete(self, system, history, extra_user):
        from . import llm_ollama
        native = await llm_ollama.server_kind(self) == llm_ollama.OLLAMA
        msgs = self._guarded(self._to_messages(system, history)
                             + [{"role": "user", "content": extra_user}], purpose="completion",
                             target_tail=True)
        from .model_gateway import end_send
        try:
            if native:
                text, _raw, self.last_usage = await llm_ollama.chat(self, msgs)
            else:
                resp = await self._c.chat.completions.create(model=self._model, messages=msgs,
                                                             **self._opts())
        finally:
            end_send()
        if native:
            await llm_ollama.verify_context(self)
            return text
        llm_ollama.note_openai_endpoint(self, resp)
        self.last_usage = _model_obj_to_dict(getattr(resp, "usage", None))
        return _first_choice(resp).message.content or ""

    async def complete_json(self, system, extra_user):
        """Force JSON output via response_format when the endpoint supports it; else fall back.

        Ollama and LM Studio honour {"type":"json_object"}; some llama.cpp servers reject it, so on
        any error we retry without it and brace-extract the JSON from the reply.
        """
        from . import llm_ollama
        native = await llm_ollama.server_kind(self) == llm_ollama.OLLAMA
        msgs = self._guarded([{"role": "system", "content": system},
                              {"role": "user", "content": extra_user}], purpose="completion_json",
                             target_tail=True)
        opts = self._opts()
        from .model_gateway import end_send
        try:
            if not native:
                return await self._json_sent(msgs, opts)
            result = await self._json_native(msgs)
        finally:
            end_send()          # after the fallback too: it re-sends the same payload
        await llm_ollama.verify_context(self)
        return result

    async def _json_native(self, msgs):
        """`_json_sent` on Ollama's native API: `format: "json"`, then without it, then `{}`."""
        from . import llm_ollama
        for json_format in (True, False):
            try:
                text, _raw, self.last_usage = await llm_ollama.chat(self, msgs,
                                                                     json_format=json_format)
                return _first_json_object(text)
            except Exception:
                continue
        return {}


class OpenRouterLLM(_OpenAICompatLLM):
    """OpenRouter (https://openrouter.ai): one OpenAI-compatible API in front of many models.

    A cloud provider by name (`is_remote`): every request is egress, classified, redacted,
    recorded, and refused under `local_only` and `offline_deterministic`, wherever the base URL
    points. The model id is free-form (`openrouter_model`, e.g. `anthropic/claude-sonnet-4.5`).

    What it adds to each request (`llm_openrouter.request_extras`): `max_tokens` (the output side
    of the pre-call cost bound), the data-handling preference (`openrouter_data_policy`: by
    default only zero-data-retention endpoints of providers that do not collect data) and, with a
    spend ceiling set, `max_price` at the price the bound used. No attribution header is sent:
    OpenRouter's `HTTP-Referer` creates a public app page with usage in public rankings, which
    says who is using ReTrace and how much; a title alone does nothing (docs/app-attribution).
    Its usage carries the exact cost of the call (`usage.cost`, in USD credits), which the
    meter records (`llm_cost.usage_entry`)."""
    is_remote = True
    provider_name = "openrouter"

    def __init__(self, transport=None, model: str | None = None):
        from openai import AsyncOpenAI

        from . import llm_openrouter, model_gateway

        timeout = float(getattr(config, 'LLM_TIMEOUT_S', 120))
        self._base_url = llm_openrouter.BASE_URL
        # Like the Anthropic client: no redirects, every request through `attempt_hook`, and the
        # environment's proxy kept (an HTTPS proxy tunnels TLS to the destination).
        self._http = model_gateway.http_client(timeout=timeout, trust_env=True,
                                               transport=transport)
        self._c = AsyncOpenAI(base_url=self._base_url,
                              api_key=getattr(config, "OPENROUTER_API_KEY", "") or "",
                              timeout=timeout,
                              max_retries=int(getattr(config, 'LLM_MAX_RETRIES', 2)),
                              http_client=self._http)
        self._model = str(model or getattr(config, "OPENROUTER_MODEL", "") or "")
        self.last_usage: dict[str, Any] = {}

    def _endpoint(self):
        from . import model_gateway
        return model_gateway.classify_endpoint(self._base_url, provider=self.provider_name)

    def _opts(self) -> dict[str, Any]:
        from . import llm_openrouter
        return {"max_tokens": int(getattr(config, "MAX_TOKENS", 4096)),
                "extra_body": llm_openrouter.request_extras(self._model, config)}

    def _usage(self, resp) -> dict[str, Any]:
        from . import llm_openrouter
        return llm_openrouter.normalise_usage(_model_obj_to_dict(getattr(resp, "usage", None)))

    def served_context(self) -> dict[str, int]:
        """The context length the model's endpoint list gave (`llm_openrouter.served_context`),
        0 when no listing was read: `llm_context.budget_for` then uses `openrouter_context_tokens`."""
        from . import llm_openrouter
        return {"served": llm_openrouter.served_context(self._model)}

    async def ensure_price(self) -> dict[str, float] | None:
        """The model's price row, fetched once and cached (`llm_openrouter.ensure_price`): what
        the spend ceiling bounds a call with before it is sent."""
        from . import llm_openrouter
        return await llm_openrouter.ensure_price(self)

    async def run(self, system, history, tools, on_delta):
        msgs, tools = self._guarded(self._to_messages(system, history), purpose="agent_turn",
                                    tools=tools, with_tools=True)
        api_tools = self._to_tools(tools) if tools else []
        from .model_gateway import end_send
        try:
            # Not streamed: the complete reply carries the tool calls and the usage with its cost.
            return await self._run_sent(msgs, api_tools, tools, False, self._opts(), on_delta)
        finally:
            end_send()

    async def complete(self, system, history, extra_user):
        msgs = self._guarded(self._to_messages(system, history)
                             + [{"role": "user", "content": (extra_user or "").strip()
                                 or "(continue)"}],
                             purpose="completion", target_tail=True)
        from .model_gateway import end_send
        try:
            resp = await self._c.chat.completions.create(model=self._model, messages=msgs,
                                                         **self._opts())
        finally:
            end_send()
        self.last_usage = self._usage(resp)
        return _first_choice(resp).message.content or ""

    async def complete_json(self, system, extra_user):
        msgs = self._guarded([{"role": "system", "content": system},
                              {"role": "user", "content": extra_user}], purpose="completion_json",
                             target_tail=True)
        from .model_gateway import end_send
        try:
            return await self._json_sent(msgs, self._opts())
        finally:
            end_send()          # after the fallback too: it re-sends the same payload


class NoLLM(BaseLLM):
    """What stands in for a provider that is not configured or could not be built.

    `reason` is the construction failure when there was one ("No module named 'openai'"), so the
    status endpoint, the CLI and a failed turn can say what is actually wrong instead of
    "No LLM configured" - which was shown for a fully configured local provider whose SDK was
    simply not installed in the interpreter running ReTrace.
    """
    is_remote = False
    provider_name = "none"
    available = False

    def __init__(self, reason: str = "", provider: str = ""):
        self.reason = reason
        self.failed_provider = provider

    def problem(self) -> str:
        if not self.reason:
            return ("No LLM configured. Set llm_provider to anthropic, openrouter or local "
                    "(Settings, or `retrace config set`).")
        return provider_install_hint(self.failed_provider, self.reason)

    async def run(self, *a, **k):
        raise RuntimeError(self.problem())

    async def complete(self, *a, **k):
        raise RuntimeError(self.problem())


_SDK_EXTRA = {"openai": "local", "anthropic": "cloud"}   # openrouter uses the openai SDK


def provider_install_hint(provider: str, reason: str) -> str:
    """Turn an import failure into the install line that fixes it."""
    m = re.search(r"No module named '([^']+)'", reason or "")
    if m:
        extra = _SDK_EXTRA.get(m.group(1).split(".")[0])
        if extra:
            return (f"The {provider} provider needs the '{m.group(1)}' package, which is not installed in "
                    f"the interpreter running ReTrace: pip install \"retrace[{extra}]\" (or pip install "
                    f"{m.group(1)}), then restart.")
    return f"The {provider} provider could not be initialised: {reason}"


def provider_problem() -> str:
    """"" when the configured provider is usable; otherwise why it is not (SDK missing, etc.)."""
    if config.LLM_PROVIDER == "none":
        return ""
    inst = get_llm()
    return inst.problem() if isinstance(inst, NoLLM) else ""


_INSTANCE: BaseLLM | None = None            # the configured provider, built on first use
#: Per explicit route: one client per (provider, model) (ADR 0009 item 7). A route without a
#: model is the provider's configured model, so `get_llm("local")` and
#: `get_llm("local", <local_model>)` are the same client.
_ROUTE_INSTANCES: dict[tuple[str, str], BaseLLM] = {}


def _safe_construct(factory, provider: str) -> BaseLLM:
    """Build an LLM backend, degrading to NoLLM if its SDK/deps are missing (never raises here)."""
    try:
        return factory()
    except Exception as exc:  # noqa: BLE001 - e.g. missing 'openai'/'anthropic' package
        import logging
        logging.getLogger("reforge.llm").warning("LLM provider '%s' unavailable: %s", provider, exc)
        return NoLLM(reason=str(exc), provider=provider)


# --------------------------------------------------------------------------- reachability
# `llm_available` used to mean "a provider is configured". With a local model that is the wrong
# question: Ollama installed and not running looks identical to Ollama running, so the UI showed
# no banner and the first turn died with the SDK's "Connection error". The status endpoint now
# asks the local server whether it is there. Cached, because the SPA polls status.
_PROBE_CACHE: dict[str, Any] = {"at": 0.0, "url": "", "ok": None, "error": ""}
_PROBE_TTL_S = 10.0


def model_missing_message(model: str, listing: Any) -> str:
    """"" when `model` is in an OpenAI-style `{"data":[{"id":...}]}` listing, else what to do.

    Ollama running with nothing pulled is the step after "Ollama not running": the server answers,
    the first turn fails with `NotFoundError`. Exact id match, or the untagged name when the
    configured one carries no tag (`qwen3` matches `qwen3:30b`).
    """
    if not isinstance(listing, dict):
        return ""
    # Ollama answers `"data": null` when nothing is pulled - the case this exists for.
    try:
        ids = [str(m.get("id") or m.get("name") or "") for m in (listing.get("data") or [])]
    except (AttributeError, TypeError):
        return ""
    if model in ids or (":" not in model and any(i.split(":")[0] == model for i in ids)):
        return ""
    shown = ", ".join(ids[:6]) if ids else "none"
    return (f"model '{model}' is not on the server (available: {shown}). "
            f"Pull it with `ollama pull {model}` or set `local_model` to one of the available ones.")


def _probe_url(base_url: str, timeout: float) -> tuple[bool, str]:
    """GET <base_url>/models (OpenAI-compatible; Ollama answers it). Blocking; run in a thread.

    Returns (reachable, error). `error` is set while reachable when the configured model is not
    on the server, so the status endpoint can say so before the first turn fails.
    """
    import json as _json
    import urllib.error
    import urllib.request
    url = base_url.rstrip("/") + "/models"

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None                  # a redirect is answered as the HTTP error it is

    # No proxy, no redirect: the probe goes where the URL says, like the provider's own client.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {config.LOCAL_API_KEY or 'x'}"})
        with opener.open(req, timeout=timeout) as resp:  # noqa: S310 - operator-configured URL
            body = resp.read(1 << 20)
        try:
            return True, model_missing_message(config.LOCAL_MODEL, _json.loads(body.decode("utf-8", "replace")))
        except ValueError:
            return True, ""            # reachable, listing not JSON: nothing more to say
    except urllib.error.HTTPError as exc:
        # The server is there; an auth or routing error still means "reachable".
        return True, f"HTTP {exc.code}"
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"


async def local_reachable(timeout: float = 2.0) -> tuple[bool | None, str]:
    """(reachable, error) for the configured provider.

    None when the question does not apply: no provider, or a cloud provider that is not probed
    from the status endpoint (that would be egress on every poll).
    """
    import asyncio as _asyncio
    import time as _time
    if config.LLM_PROVIDER != "local" or not config.LOCAL_BASE_URL:
        return None, ""
    problem = probe_refusal()
    if problem:
        # The endpoint is one no request may reach: do not contact it at all, not even to ask.
        return False, f"not contacted: {problem}"
    now = _time.monotonic()
    if (_PROBE_CACHE["url"] == config.LOCAL_BASE_URL and _PROBE_CACHE["ok"] is not None
            and now - float(_PROBE_CACHE["at"]) < _PROBE_TTL_S):
        return _PROBE_CACHE["ok"], _PROBE_CACHE["error"]
    ok, err = await _asyncio.to_thread(_probe_url, config.LOCAL_BASE_URL, timeout)
    _PROBE_CACHE.update(at=now, url=config.LOCAL_BASE_URL, ok=ok, error=err)
    return ok, err


def probe_refusal() -> str:
    """"" when the reachability probe may contact the local endpoint, else why not: the endpoint
    is refused outright (clear text to an undeclared host) or the profile forbids reaching it."""
    from . import model_gateway

    ep = model_gateway.configured_local_endpoint(config)
    if ep is None:
        return ""
    if ep.refusal:
        return ep.refusal
    profile = model_gateway.active_profile(config)
    if profile is model_gateway.Profile.OFFLINE_DETERMINISTIC:
        return "no model may be called under offline_deterministic"
    if ep.remote and profile is model_gateway.Profile.LOCAL_ONLY:
        return (f"{ep.destination} is not on this machine and local_only refuses it; add it to "
                "local_model_hosts if it is a lab machine you control")
    return ""


def explain_error(exc: BaseException, provider_name: str, model: str | None = None) -> str:
    """The sentence a failed turn shows for a transport failure, naming what to do.

    `APIConnectionError: Connection error.` is what the SDK says when nothing listens on the
    local port. The analyst needs the URL and the likely cause, not the exception class.
    """
    from .model_gateway import EgressDenied

    # The model that failed: a role's or the lead's bound model (`role_models`) when the caller
    # knows it, else the provider's configured one.
    local_model = model or config.LOCAL_MODEL
    router_model = model or getattr(config, 'OPENROUTER_MODEL', '')
    # The send-time check (`model_gateway.attempt_hook`) raises inside the HTTP client, and the
    # SDK reports that as a connection error: name the refusal, not a server that is down.
    cur, depth = exc, 0
    while cur is not None and depth < 8:
        if isinstance(cur, EgressDenied):
            return f"Not sent: {cur}"
        cur, depth = (cur.__cause__ or cur.__context__), depth + 1
    name = type(exc).__name__
    text = str(exc)
    # The native Ollama path (W2-15) raises httpx's own errors: a timeout waiting for the answer
    # is "did not answer", every other transport failure (refused, reset, closed mid-reply) is
    # "not reachable". A connect timeout is the server not being there.
    unreachable = timed_out = False
    try:
        import httpx
        if isinstance(exc, httpx.TransportError):
            timed_out = (isinstance(exc, httpx.TimeoutException)
                         and not isinstance(exc, httpx.ConnectTimeout))
            unreachable = not timed_out
    except ImportError:
        pass
    if unreachable or name in ("APIConnectionError", "ConnectError", "ConnectionError",
                               "ConnectionRefusedError") \
            or "Connection error" in text or "connection refused" in text.lower():
        if provider_name == "local":
            from .model_gateway import display_url
            return (f"The local LLM server at {display_url(config.LOCAL_BASE_URL)} is not reachable. Start it "
                    f"(for Ollama: open the Ollama app or run `ollama serve`), check that the model "
                    f"'{local_model}' is pulled (`ollama list`), then send the message again.")
        return f"The {provider_name} API could not be reached ({text}). Check the network and the proxy settings."
    if timed_out or name in ("APITimeoutError", "ReadTimeout", "TimeoutError"):
        ceiling = config.LOCAL_TIMEOUT_S if provider_name == "local" else config.LLM_TIMEOUT_S
        return (f"The {provider_name} provider did not answer within {ceiling} s. "
                + ("A local model may still be loading its weights: wait and retry, or raise "
                   "`local_timeout_s`." if provider_name == "local" else "Retry, or raise `llm_timeout_s`."))
    if name == "NotFoundError" and provider_name == "openrouter":
        return (f"OpenRouter could not serve the model '{router_model}' "
                f"({text}). Check the model id (author/slug, as on openrouter.ai/models). If the "
                "id is right, no provider of it meets the data policy "
                f"(openrouter_data_policy={getattr(config, 'OPENROUTER_DATA_POLICY', '')}) or the "
                "spend ceiling's max_price: choose another model, or relax the policy.")
    if name == "NotFoundError" and provider_name == "local":
        return (f"The local server does not know the model '{local_model}' ({text}). "
                f"Pull it (`ollama pull {local_model}`) or set `local_model` (or the role's "
                "model) to one that `ollama list` shows.")
    return f"{name}: {text}"


def get_llm(provider: str | None = None, model: str | None = None) -> BaseLLM:
    """The client for `provider` and `model`, built once per pair and cached.

    No provider: the install's configured client (`llm_provider`). A provider without a model:
    that provider's configured model. A model only ever comes from the operator's settings
    (`role_models`), never from a model's own request (ADR 0009 item 3)."""
    global _INSTANCE
    if provider:
        name = str(provider)
        key = (name, str(model or config.model_for(name) or ""))
        if key not in _ROUTE_INSTANCES:
            if name == "anthropic":
                _ROUTE_INSTANCES[key] = (_safe_construct(lambda: AnthropicLLM(model=model),
                                                         "anthropic")
                                         if config.ANTHROPIC_API_KEY else NoLLM())
            elif name == "local":
                _ROUTE_INSTANCES[key] = (_safe_construct(lambda: LocalLLM(model=model), "local")
                                         if config.LOCAL_BASE_URL else NoLLM())
            elif name == "openrouter":
                _ROUTE_INSTANCES[key] = (_safe_construct(lambda: OpenRouterLLM(model=model),
                                                         "openrouter")
                                         if getattr(config, "OPENROUTER_API_KEY", "")
                                         else NoLLM())
            else:
                _ROUTE_INSTANCES[key] = NoLLM()
        return _ROUTE_INSTANCES[key]
    if _INSTANCE is None:
        if config.LLM_PROVIDER == "anthropic":
            _INSTANCE = _safe_construct(AnthropicLLM, "anthropic")
        elif config.LLM_PROVIDER == "local":
            _INSTANCE = _safe_construct(LocalLLM, "local")
        elif config.LLM_PROVIDER == "openrouter":
            _INSTANCE = _safe_construct(OpenRouterLLM, "openrouter")
        else:
            _INSTANCE = NoLLM()
    return _INSTANCE


def reset() -> None:
    """Drop the cached client so the next get_llm() rebuilds from current config."""
    global _INSTANCE
    _INSTANCE = None
    _ROUTE_INSTANCES.clear()
    # What was verified about the old client's server (W2-15) is re-checked by the new one.
    from . import llm_ollama, llm_openrouter
    llm_ollama.reset()
    llm_openrouter.reset()
