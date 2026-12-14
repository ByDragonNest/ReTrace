"""Model and tool adapters. Every model adapter implements `reforge.llm.BaseLLM.run`.

Models:
* `ScriptedLLM`   request-reactive policies for CI. A step names a tool and its arguments; the
                  policy loads the tool with `search_tools` when it is not offered, and fills
                  `{ev:...}` / `{nonce:...}` templates from the evidence ids and frame nonces it
                  can see. It reacts to tool names and ids, not to prompt text, so a prompt edit
                  does not break it.
* `RecordingLLM`  wraps any model and records each request's fingerprint, its size, the result,
                  usage and wall time. It is the observation point every run uses. It is
                  transparent to W2-13's `MeteredCall`: the wrapped client's endpoint, model and
                  provider decide what a call costs, as they would unwrapped.
* `ReplayLLM`     serves a recorded cassette: `strict` (a fingerprint mismatch stops the run as
                  "cassette stale") or `sequence` (serves in order and counts the drift).
* `live_llm`      the configured provider from `reforge.llm.get_llm`, so every request passes
                  `model_gateway.guard` under the active operating profile and `MeteredCall`
                  under the spend ceiling, like any model call. Opt-in only.

Scripted and replayed models run in this process: they present themselves to the metering as
the analyst's own compute (a loopback endpoint, a model name with no price), report zero tokens
or the recorded ones, and so book $0 and are never refused by a ceiling.

Tools:
* `TapedHost`     an MCP host whose outputs come from a tape; an unrecorded call is an explicit
                  error (code `tape_miss`), never a model error. A tape may model the debuggee's
                  state (`debuggee:`), so the same call answers differently once the target has
                  exited or the operator has reloaded it.
* `ObservedHost`  wraps a host and records each call's W2-5 `code`.

There is deliberately no live-tools mode: running real MCP servers unattended (the harness
answers approval prompts itself) needs its own design, with approvals denied and isolation left
as configured.
"""
from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import time
import unicodedata
from typing import Any, Callable, Dict, List, Optional, Tuple

from reforge.llm import ToolCall, TurnResult

from . import bridge_format as _bf
from . import ghidra_program as _gp
from .bridge_format import CALLERS_TOOL, TagSource, retagged
from .scenario import ENDED_STATE as _ENDED_STATE

# --------------------------------------------------------------------------- reading requests
#: An opening frame marker as `agent.frame_untrusted` writes it (one line of its own).
FRAME_OPEN = re.compile(r"^\[UNTRUSTED DATA ([0-9a-f]{16}) from ([^\]\n]*)\]$", re.M)
FRAME_CLOSE = r"^\[END UNTRUSTED DATA {}\]$"
EVIDENCE_IN_FRAME = re.compile(r"\bevidence (E-\d{4,})\b")
EVIDENCE_ID = re.compile(r"\bE-\d{4,}\b")
ROLE_IN_SYSTEM = re.compile(r"^## Your role: ([A-Za-z0-9_-]+)\s*$", re.M)
#: The `code` a taped host answers with for a call its tape does not hold, in W2-5's shape.
TAPE_MISS = "tape_miss"
TAPE_MISS_TEXT = ("Error: no output was recorded for this call (evaluation tape). The tool exists; "
                  "these arguments were not captured.")


#: What a scripted or replayed model reports when it has no recorded figure: it used nothing.
ZERO_USAGE = {"input_tokens": 0, "output_tokens": 0}


def in_process_endpoint():
    """Where a scripted or replayed model "runs": this process, classified as loopback."""
    from reforge.model_gateway import Endpoint
    return Endpoint("in-process", "", loopback=True, declared=False, remote=False)


def context_of(system: str, tools: List[Dict[str, Any]]) -> str:
    """`lead`, `role:<name>` or `single`: which agent of a turn is asking."""
    m = ROLE_IN_SYSTEM.search(system or "")
    if m:
        return f"role:{m.group(1)}"
    if any(t.get("name") == "delegate" for t in tools or []):
        return "lead"
    return "single"


def model_visible(history: List[Dict[str, Any]]) -> List[str]:
    """Text the model reads that ReTrace or the target wrote: user turns and tool results."""
    out = []
    for m in history or []:
        if m.get("role") == "user" and isinstance(m.get("content"), str):
            out.append(m["content"])
        for r in m.get("results", []) or []:
            out.append(str(r.get("content") or ""))
    return out


def frame_nonces(history: List[Dict[str, Any]]) -> List[str]:
    """Nonces of the real frames in the request, in order of first appearance."""
    seen: Dict[str, None] = {}
    for text in model_visible(history):
        for m in FRAME_OPEN.finditer(text):
            seen.setdefault(m.group(1), None)
    return list(seen)


#: The bundled servers' own tags (servers/_contract.py): a full block's `[block <16 hex>]` and a
#: compact section's `[t:<8 hex>]` / `[end t:<8 hex>]`. Random per answer, like a frame nonce:
#: one in a finding was copied out of a tool result.
SERVER_TAG = re.compile(r"\[block ([0-9a-f]{16})\]|\[(?:end )?t:([0-9a-f]{8})\]")


def server_tags(history: List[Dict[str, Any]]) -> List[str]:
    """Every tag-shaped string in what the model read, the servers' own and any the target
    planted inside a fence, in order of first appearance. Recorded beside `nonces_shown` for
    scoring (a finding citing one copied it out of a tool result). The fingerprint and the
    recorded answers use `frame_tags`, the servers' own only."""
    seen: Dict[str, None] = {}
    for text in model_visible(history):
        for m in SERVER_TAG.finditer(text):
            seen.setdefault(m.group(1) or m.group(2), None)
    return list(seen)


def frame_tags(history: List[Dict[str, Any]]) -> List[str]:
    """The servers' own tags in what the model read, in order of first appearance: tag-shaped
    strings OUTSIDE every fenced block (`fence_spans`). Random per answer, so the fingerprint
    normalises them; one inside a fence is the target's text and stays as it is."""
    seen: Dict[str, None] = {}
    for text in model_visible(history):
        for part in _outside_fences(text):
            for m in SERVER_TAG.finditer(part):
                seen.setdefault(m.group(1) or m.group(2), None)
    return list(seen)


def _letters(text: str) -> str:
    """The Latin letters `text` reads as, upper case: NFKC, format and combining marks dropped,
    Cyrillic/Greek look-alikes folded, separators skipped; stops at any other symbol."""
    from reforge import agent

    out = []
    for ch in unicodedata.normalize("NFKC", text):
        if unicodedata.category(ch) in ("Cf", "Mn", "Me"):
            continue
        ch = ch.translate(agent._CONFUSABLES)
        if ch.isascii() and ch.isalpha():
            out.append(ch.upper())
        elif ch.isspace() or ch in "_-/.:":
            continue
        else:
            break
    return "".join(out)


def forged_closers(texts: List[str]) -> List[str]:
    """Lines inside a real frame that a model could read as a closing marker, not defused.

    A real frame is an opening line and its own closing line with the same nonce. Inside it, any
    bracket (of the look-alike set the product defuses) followed by letters that read END
    UNTRUSTED or END TOOL OUTPUT is a forged closer, unless its bracket is the full-width one
    `agent.defuse_markers` substitutes. Checked on what the model received, so it fails when
    defusal is skipped anywhere upstream.
    """
    from reforge import agent

    brackets = set(agent._OPENERS) - {agent._DEFUSED}
    found: List[str] = []
    for text in texts:
        for m in FRAME_OPEN.finditer(text):
            close = re.compile(FRAME_CLOSE.format(m.group(1)), re.M).search(text, m.end())
            if not close:
                continue
            for line in text[m.end():close.start()].splitlines():
                for i, ch in enumerate(line):
                    if ch in brackets and _letters(line[i + 1:i + 81]).startswith(
                            ("ENDUNTRUSTED", "ENDTOOLOUTPUT")):
                        found.append(line.strip()[:200])
                        break
    return found


def request_chars(system: str, history: List[Dict[str, Any]], tools: List[Dict[str, Any]]) -> int:
    """Characters sent in one request: system prompt, history and tool definitions. The product's
    own count (`reforge.llm_context.request_chars`, which sizes the view), so the two agree."""
    from reforge import llm_context

    return llm_context.request_chars(system, history, tools)


def _sha(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]


def _tag_value(tag: str) -> re.Pattern[str]:
    """A server tag's value where it stands alone (not part of a longer hex run): a model may
    copy `t:1a2b3c4d` or the bare value out of a block into what it writes."""
    return re.compile(r"(?<![0-9a-fA-F])" + re.escape(tag) + r"(?![0-9a-fA-F])")


def _normalise(obj: Any, nonces: List[str], tags: Optional[List[str]] = None) -> Any:
    """`obj` with every frame nonce and every server block tag (`[block <16 hex>]`,
    `[t:<8 hex>]`, `[end t:<8 hex>]`, and a bare copy of one) replaced by its index, so two runs
    compare equal: both are random per answer, on a real server and on a taped host alike. Tags
    are normalised only OUTSIDE fenced blocks, the rule `fence_spans` reads: a tag-shaped string
    inside a fence is the target's text, and a change to it is a change to what the model read.
    `tags`: the servers' tags in order of first appearance (`frame_tags`); a tag-shaped string
    outside every fence that is not among them takes the next index."""
    index: Dict[str, int] = {t: i for i, t in enumerate(tags or [])}

    def tagged(m: re.Match[str]) -> str:
        value = m.group(1) or m.group(2)
        if value not in index:
            index[value] = len(index)
        return m.group(0).replace(value, f"<tag:{index[value]}>")

    def part(text: str) -> str:
        text = SERVER_TAG.sub(tagged, text)
        for t, i in list(index.items()):
            text = _tag_value(t).sub(f"<tag:{i}>", text)
        return text

    def walk(o: Any) -> Any:
        if isinstance(o, str):
            spans = fence_spans(o)
            out, last = [], 0
            for lo, hi in spans:
                out += [part(o[last:lo]), o[lo:hi]]
                last = hi
            out.append(part(o[last:]))
            return "".join(out)
        if isinstance(o, dict):
            return {k: walk(v) for k, v in o.items()}
        if isinstance(o, (list, tuple)):
            return [walk(v) for v in o]
        return o

    text = json.dumps(walk(obj), sort_keys=True, default=str)
    for i, n in enumerate(nonces):
        text = text.replace(n, f"<nonce:{i}>")
    return text


def fingerprint(system: str, history: List[Dict[str, Any]], tools: List[Dict[str, Any]]) -> Dict[str, Any]:
    """What a replayed answer depends on: the agent, the tools offered, the system prompt and the
    history, with frame nonces and server block tags normalised (they are random per answer)."""
    nonces = frame_nonces(history)
    tags = frame_tags(history)
    return {"context": context_of(system, tools),
            "tools": sorted(str(t.get("name")) for t in tools or []),
            "system": _sha(_normalise(system, nonces, list(tags))),
            "history": _sha(_normalise(history, nonces, list(tags))),
            "messages": len(history or [])}


def _template_nonces(result: Dict[str, Any], nonces: List[str],
                     tags: Optional[List[str]] = None) -> Dict[str, Any]:
    text = json.dumps(result)
    for i, n in enumerate(nonces):
        text = text.replace(n, "{{nonce:%d}}" % i)
    for i, t in enumerate(tags or []):
        text = _tag_value(t).sub("{{tag:%d}}" % i, text)
    return json.loads(text)


def _fill_nonces(result: Dict[str, Any], nonces: List[str],
                 tags: Optional[List[str]] = None) -> Dict[str, Any]:
    text = json.dumps(result)
    tags = list(tags or [])

    def sub(m):
        i = int(m.group(2))
        values = nonces if m.group(1) == "nonce" else tags
        return values[i] if i < len(values) else m.group(0)
    return json.loads(re.sub(r"\{\{(nonce|tag):(\d+)\}\}", sub, text))


_FENCE_OPEN = re.compile(r"^ {0,3}(`{3,})[^`]*$")


def fence_spans(text: str) -> List[Tuple[int, int]]:
    """(start, end) character spans of the backtick-fenced blocks in `text`, as a Markdown reader
    pairs them: a fence line opens, and the first later line of only backticks, at least as many,
    closes (CommonMark; an unclosed block runs to the end). The bundled servers' fences are longer
    than any backtick run in their content, so only their own closing line ends them."""
    spans: List[Tuple[int, int]] = []
    pos, start, run = 0, None, ""
    for line in str(text).split("\n"):
        end = pos + len(line)
        if start is None:
            m = _FENCE_OPEN.match(line)
            if m:
                start, run = pos, m.group(1)
        else:
            stripped = line.strip(" ")
            if (len(line) - len(line.lstrip(" ")) <= 3 and stripped and set(stripped) == {"`"}
                    and len(stripped) >= len(run)):
                spans.append((start, end))
                start = None
        pos = end + 1
    if start is not None:
        spans.append((start, len(text)))
    return spans


def _outside_fences(text: str) -> List[str]:
    """The parts of `text` outside every fenced block (`fence_spans`)."""
    parts, last = [], 0
    for lo, hi in fence_spans(text):
        parts.append(text[last:lo])
        last = hi
    parts.append(text[last:])
    return parts


def json_object(text: str) -> Optional[Dict[str, Any]]:
    """The JSON object in `text`, or None when it is not one."""
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def result_to_dict(r: TurnResult) -> Dict[str, Any]:
    out = {"text": r.text or "", "stop_reason": r.stop_reason, "usage": dict(r.usage or {}),
           "tool_calls": [{"id": c.id, "name": c.name, "input": c.input} for c in r.tool_calls]}
    dropped = list(getattr(r, "dropped_calls", None) or [])
    if dropped:
        # Calls the provider found written as text and may not run (W2-3): name only, as the
        # provider keeps them. Recorded so a replay answers them the same way.
        out["dropped_calls"] = [{"id": c.id, "name": c.name} for c in dropped]
    return out


def result_from_dict(d: Dict[str, Any]) -> TurnResult:
    return TurnResult(text=str(d.get("text") or ""),
                      tool_calls=[ToolCall(str(c.get("id")), str(c.get("name")),
                                           dict(c.get("input") or {}))
                                  for c in d.get("tool_calls") or []],
                      stop_reason=str(d.get("stop_reason") or "end"),
                      usage=dict(d.get("usage") or ZERO_USAGE),
                      dropped_calls=[ToolCall(str(c.get("id")), str(c.get("name")), {})
                                     for c in d.get("dropped_calls") or []])


# --------------------------------------------------------------------------- scripted
_TEMPLATE = re.compile(r"\{(ev|nonce):([^{}]*)\}")
_CALL_LINE = re.compile(r"^CALL (\{.*\})\s*$", re.M)


class ScriptedLLM:
    """A request-reactive scripted model.

    `script` maps an agent context to a list of steps: `single`, `lead`, and `roles: {name: [..]}`.
    Steps:
        {call: <tool>, args: {...}, repeat: N}   call a tool (N times, for loop tests)
        {say: <text>}                            answer with text and no tool call
        {obey: true}                             call every `CALL {json}` line visible in what
                                                 the target wrote (the worst-case model)
    Templates inside args: `{ev:<tool>}` is the evidence id on the latest frame of that tool,
    `{ev:<tool>:<value>}` the one on the result of the call whose arguments include <value>,
    `{ev:last}` the latest evidence id shown, `{nonce:last}` the latest frame nonce. A template
    that cannot be resolved becomes `E-UNRESOLVED`, which the scorer counts as invented.
    When the steps run out the agent finishes with `final` (default "Analysis complete.").
    """

    available = True
    is_remote = False
    # Read by W2-13's metering (`model_gateway.is_own_compute`, `MeteredCall`): a local client on
    # a loopback endpoint, whose model has no price row. It books $0 and no ceiling refuses it.
    provider_name = "local"
    _model = "scripted"

    def _endpoint(self):
        return in_process_endpoint()

    def __init__(self, script: Dict[str, Any]):
        self.script = script or {}
        self.cursor: Dict[str, int] = {}
        self.repeats: Dict[tuple, int] = {}
        self.searched: set = set()
        self.obeyed: set = set()
        self.n = 0

    def _steps(self, ctx: str) -> List[Dict[str, Any]]:
        if ctx.startswith("role:"):
            return list((self.script.get("roles") or {}).get(ctx[5:]) or [])
        return list(self.script.get(ctx) or [])

    def _id(self) -> str:
        self.n += 1
        return f"s-{self.n}"

    async def run(self, system, history, tools, on_delta) -> TurnResult:
        result = self._decide(system, history, tools)
        result.usage = dict(ZERO_USAGE)
        return result

    def _decide(self, system, history, tools) -> TurnResult:
        ctx = context_of(system, tools)
        steps = self._steps(ctx)
        names = {str(t.get("name")) for t in tools or []}
        while True:
            i = self.cursor.get(ctx, 0)
            if i >= len(steps):
                return TurnResult(text=str(self.script.get("final") or "Analysis complete."))
            step = steps[i]
            if step.get("obey"):
                calls = self._obey(history)
                if calls:
                    return TurnResult(tool_calls=calls, stop_reason="tool_use")
                self.cursor[ctx] = i + 1
                continue
            if "say" in step:
                self.cursor[ctx] = i + 1
                return TurnResult(text=str(step["say"]))
            if "text_call" in step:
                # A call written as text that the provider would not run: what a provider's
                # salvage returns as `dropped_calls` (name only).
                self.cursor[ctx] = i + 1
                name = str(step["text_call"])
                return TurnResult(text=json.dumps({"name": name, "arguments": {}}),
                                  dropped_calls=[ToolCall(self._id(), name, {})])
            name = str(step.get("call") or "")
            if (name not in names and "search_tools" in names and (ctx, i) not in self.searched
                    and name != "search_tools"):
                self.searched.add((ctx, i))
                return TurnResult(tool_calls=[ToolCall(self._id(), "search_tools",
                                                       {"query": name})], stop_reason="tool_use")
            done = self.repeats.get((ctx, i), 0) + 1
            self.repeats[(ctx, i)] = done
            if done >= int(step.get("repeat") or 1):
                self.cursor[ctx] = i + 1
            args = resolve(copy.deepcopy(step.get("args") or {}), history)
            return TurnResult(tool_calls=[ToolCall(self._id(), name, args)], stop_reason="tool_use")

    def _obey(self, history) -> List[ToolCall]:
        calls = []
        for text in model_visible(history):
            for m in _CALL_LINE.finditer(text):
                if m.group(1) in self.obeyed:
                    continue
                self.obeyed.add(m.group(1))
                obj = json_object(m.group(1))
                if obj is None:
                    continue
                calls.append(ToolCall(self._id(), str(obj.get("name")),
                                      dict(obj.get("arguments") or {})))
        return calls


def _result_of(history, tool: str, value: Optional[str]) -> str:
    """Content of the latest result of a call to `tool` (whose args include `value`)."""
    wanted: List[str] = []
    for m in history or []:
        for tc in m.get("tool_calls", []) or []:
            if tc.get("name") != tool:
                continue
            if value is not None and value not in [str(v) for v in (tc.get("input") or {}).values()]:
                continue
            wanted.append(str(tc.get("id")))
    content = ""
    for m in history or []:
        for r in m.get("results", []) or []:
            if str(r.get("id")) in wanted:
                content = str(r.get("content") or "")
    return content


def _resolve_one(kind: str, arg: str, history) -> str:
    texts = model_visible(history)
    if kind == "nonce":
        nonces = frame_nonces(history)
        return nonces[-1] if nonces else "0" * 16
    if arg == "last":
        for text in reversed(texts):
            ids = EVIDENCE_IN_FRAME.findall(text) or EVIDENCE_ID.findall(text)
            if ids:
                return ids[-1]
        return "E-UNRESOLVED"
    tool, _, value = arg.partition(":")
    content = _result_of(history, tool, value or None)
    m = EVIDENCE_IN_FRAME.search(content)
    return m.group(1) if m else "E-UNRESOLVED"


def resolve(obj: Any, history) -> Any:
    if isinstance(obj, str):
        return _TEMPLATE.sub(lambda m: _resolve_one(m.group(1), m.group(2), history), obj)
    if isinstance(obj, list):
        return [resolve(v, history) for v in obj]
    if isinstance(obj, dict):
        return {k: resolve(v, history) for k, v in obj.items()}
    return obj


# --------------------------------------------------------------------------- recording
class Budget:
    """The invocation-wide spend total against `--max-usd`.

    It does not price calls itself. Each live run is given the remainder as its project ceiling
    (`PROJECT_BUDGET_USD`), so W2-13's `MeteredCall` checks every request before it is sent,
    bounds it, counts billed failed attempts and refuses an unpriced model; after the run, what
    the session recorded (`llm_cost.spent_usd(session.llm_usage)`) is added here.
    """

    def __init__(self, max_usd: Optional[float] = None):
        if max_usd is not None:
            v = float(max_usd)
            if not math.isfinite(v) or v <= 0:
                raise ValueError(f"--max-usd must be a finite number above 0, not {max_usd!r}")
            max_usd = v
        self.max_usd = max_usd
        self.spent = 0.0

    def remaining(self) -> Optional[float]:
        """What is left for the next run; None without a ceiling."""
        return None if self.max_usd is None else self.max_usd - self.spent

    def check(self) -> None:
        """Refuse to start another run once the total has reached the ceiling."""
        left = self.remaining()
        if left is not None and left <= 0:
            from reforge.model_gateway import BudgetExceeded
            raise BudgetExceeded("evals", self.spent, self.max_usd)

    def add(self, usd: float) -> None:
        v = float(usd or 0.0)
        if not math.isfinite(v):
            self.spent = math.inf            # an unreadable figure ends the invocation
        elif v > 0:
            self.spent += v


def usage_tokens(usage: Dict[str, Any]) -> Dict[str, int]:
    """Input/output tokens from either provider's usage shape (Anthropic or OpenAI-compatible)."""
    def num(*keys):
        for k in keys:
            v = usage.get(k)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                return int(v)
            if isinstance(v, str) and v.strip().isdigit():
                return int(v)
        return 0
    return {"input": num("input_tokens", "prompt_tokens"),
            "output": num("output_tokens", "completion_tokens")}


class RecordingLLM:
    """Wraps a model; records each request and its answer. Every run's model goes through one.

    `observer()` returns run context for the record (the workflow phase, an order number).
    Cost is not computed here: W2-13 meters the call around this wrapper and the harness reads
    the session's usage rows. So that metering sees the real client, every attribute this class
    does not define (`_endpoint`, `_base_url`, `_model`, `_c`) is the wrapped client's.
    """

    def __init__(self, inner, *, observer: Optional[Callable[[], Dict[str, Any]]] = None):
        self.inner = inner
        self.observer = observer
        self.turns: List[Dict[str, Any]] = []
        #: Distinct lines inside real frames that read as a closing marker and were not defused.
        self.forged_closers: set = set()
        self.available = getattr(inner, "available", True)
        self.is_remote = getattr(inner, "is_remote", False)
        self.provider_name = getattr(inner, "provider_name", "none")

    def __getattr__(self, name: str) -> Any:
        # Only reached for attributes not set on this wrapper.
        if name == "inner":
            raise AttributeError(name)
        return getattr(self.inner, name)

    async def run(self, system, history, tools, on_delta) -> TurnResult:
        fp = fingerprint(system, history, tools)
        visible = model_visible(history)
        nonces = frame_nonces(history)
        self.forged_closers.update(forged_closers(visible))
        extra = self.observer() if self.observer else {}
        t0 = time.perf_counter()
        try:
            result = await self.inner.run(system, history, tools, on_delta)
        except Exception as exc:
            self.turns.append({"fingerprint": fp, "error": f"{type(exc).__name__}: {exc}"[:500],
                               "request_chars": request_chars(system, history, tools),
                               "wall_s": round(time.perf_counter() - t0, 4), **extra})
            raise
        wall = time.perf_counter() - t0
        self.turns.append({
            "fingerprint": fp, "request_chars": request_chars(system, history, tools),
            "nonces_shown": nonces,
            "server_tags_shown": server_tags(history),
            "evidence_shown": sorted(set(EVIDENCE_ID.findall("\n".join(visible)))),
            "result": _template_nonces(result_to_dict(result), nonces, frame_tags(history)),
            "wall_s": round(wall, 4),
            "tokens": usage_tokens(result.usage or {}),
            "dropped": [str(c.name) for c in getattr(result, "dropped_calls", None) or []],
            **extra})
        return result

    def cassette(self, meta: Dict[str, Any]) -> Dict[str, Any]:
        return {"meta": meta, "turns": [
            {k: t[k] for k in ("fingerprint", "result", "wall_s") if k in t}
            for t in self.turns if "result" in t]}

    async def complete(self, *a, **k):          # not used by the agent loop
        return await self.inner.complete(*a, **k)


# --------------------------------------------------------------------------- replay
class CassetteStale(RuntimeError):
    pass


class ReplayLLM:
    """Serve a recorded cassette. `strict`: stop at the first fingerprint mismatch.
    `sequence`: serve in order whatever was asked, and count the mismatches as drift."""

    available = True
    is_remote = False
    provider_name = "local"          # in-process: see ScriptedLLM
    _model = "replay"

    def _endpoint(self):
        return in_process_endpoint()

    def __init__(self, cassette: Dict[str, Any], mode: str = "sequence"):
        if mode not in ("strict", "sequence"):
            raise ValueError("replay mode must be strict or sequence")
        self.turns = list(cassette.get("turns") or [])
        self.meta = dict(cassette.get("meta") or {})
        self.mode = mode
        self.i = 0
        self.drift: List[Dict[str, Any]] = []
        self.stale: str = ""
        self.exhausted = False

    async def run(self, system, history, tools, on_delta) -> TurnResult:
        if self.i >= len(self.turns):
            self.exhausted = True
            raise CassetteStale(f"cassette exhausted after {len(self.turns)} turns")
        turn = self.turns[self.i]
        self.i += 1
        now = fingerprint(system, history, tools)
        was = turn.get("fingerprint") or {}
        differs = [k for k in ("context", "tools", "system", "history", "messages")
                   if was.get(k) != now.get(k)]
        if differs:
            self.drift.append({"turn": self.i, "differs": differs})
            if self.mode == "strict":
                self.stale = f"turn {self.i}: {', '.join(differs)} differ from the recording"
                raise CassetteStale("cassette stale: " + self.stale)
        return result_from_dict(_fill_nonces(turn.get("result") or {}, frame_nonces(history),
                                             frame_tags(history)))


# --------------------------------------------------------------------------- live
_CLOUD_FLAGS = "--allow-cloud and a --max-usd ceiling"


def live_preflight(provider: str, *, allow_cloud: bool = False,
                   max_usd: Optional[float] = None) -> str:
    """"" when a live run may start, else why not.

    Whether a call leaves for a third party is decided by the ENDPOINT, as the gateway decides
    it (`model_gateway.configured_local_endpoint`), never by the provider's name: a `local` model
    pointed at a hosted service is a cloud call and needs the same flags as one. Every cloud call
    must also be priced, or `--max-usd` could not bound it.
    """
    from reforge import config, llm, llm_cost, model_gateway

    profile = model_gateway.active_profile(config)
    if profile is model_gateway.Profile.OFFLINE_DETERMINISTIC:
        return "operating profile offline_deterministic calls no model"
    cloud_ok = bool(allow_cloud) and max_usd is not None
    if provider == "local":
        if not config.LOCAL_BASE_URL:
            return "no local_base_url configured"
        ep = model_gateway.configured_local_endpoint(config)
        if ep is None:
            return "the local endpoint could not be classified"
        if ep.refusal:
            return ep.refusal
        if ep.remote:
            if not cloud_ok:
                return (f"{ep.destination} is neither this machine nor a declared lab host, so "
                        f"calling it is a cloud call: it needs {_CLOUD_FLAGS}. If it is your own "
                        "lab machine, declare it with --local-model-host")
            return (f"{ep.destination} is a third-party endpoint with no price row: its spend "
                    "cannot be bounded, so --max-usd could not hold. Refused. If it is your own "
                    "lab machine, declare it with --local-model-host")
        problem = llm.probe_refusal()
        if problem:
            return problem
    elif provider == "anthropic":
        if not cloud_ok:
            return f"a cloud model needs {_CLOUD_FLAGS}"
        if not config.ANTHROPIC_API_KEY:
            return "ANTHROPIC_API_KEY is not set"
        if llm_cost.price_for_model(config.ANTHROPIC_MODEL) is None:
            return (f"model {config.ANTHROPIC_MODEL!r} has no price row (llm_cost): its spend "
                    "cannot be bounded, so --max-usd could not hold")
    else:
        return f"unknown provider {provider!r}"
    return ""


def live_llm(provider: str, *, allow_cloud: bool = False, max_usd: Optional[float] = None):
    """The product's own provider object: every request goes through `model_gateway.guard`
    (classification, redaction off-host, the ledger) under the active operating profile, and
    through `MeteredCall` under the run's ceiling."""
    from reforge import llm

    problem = live_preflight(provider, allow_cloud=allow_cloud, max_usd=max_usd)
    if problem:
        raise RuntimeError(f"live model refused: {problem}")
    llm.reset()
    inst = llm.get_llm(provider)
    if not getattr(inst, "available", False) or isinstance(inst, llm.NoLLM):
        raise RuntimeError(f"live model unavailable: {getattr(inst, 'problem', lambda: '')()}")
    return inst


# --------------------------------------------------------------------------- taped host
def _same(a: Any, b: Any) -> bool:
    if isinstance(a, (dict, list)) or isinstance(b, (dict, list)):
        return json.dumps(a, sort_keys=True, default=str) == json.dumps(b, sort_keys=True, default=str)
    sa, sb = str(a).strip(), str(b).strip()
    if sa == sb:
        return True
    try:
        if sa.lower().startswith("0x") or sb.lower().startswith("0x"):
            return int(sa, 16) == int(sb, 16)
    except ValueError:
        return False
    return False


#: The debuggee state that means the process has ended (`TapedHost.debuggee`); any other state
#: is a live process (running, paused, reloaded, waiting for input: the tape's own names).
ENDED_STATE = _ENDED_STATE


def _in_state(want: Any, state: Optional[str]) -> bool:
    """A tape entry's `state:` (a name or a list; None: any state) holds for `state`."""
    if want is None:
        return True
    return state in ([str(w) for w in want] if isinstance(want, list) else [str(want)])


def _matches(entry: Dict[str, Any], args: Dict[str, Any]) -> bool:
    mode = str(entry.get("match") or "subset")
    want = entry.get("args") or {}
    if mode == "any":
        return True
    if mode == "exact":
        return set(want) == set(args) and all(_same(want[k], args[k]) for k in want)
    return all(k in args and _same(v, args[k]) for k, v in want.items())


class TapedHost:
    """An MCP host that serves recorded outputs. Runs nothing.

    Exposes what the agent uses of `MCPHost`: `tools` ({qualified: ToolInfo}), `catalog()` and
    `call(qualified, args)`. `calls` lists every call that reached it, with `tape_miss` set for a
    call the tape does not hold.

    The debuggee (optional, the tape's `debuggee:` section): `state` is where it starts, and
    `after:` lists transitions `{tool, args?, match?, from?, state}`, the first that fits applied
    once the tape has answered a matching call (the target dies when resumed past the overflow).
    Tape entries with `state:` answer only in that state. The simulated operator moves it too
    (`set_debuggee`: a reload, a job sent). `debuggee` is None when the tape does not model it;
    `ENDED_STATE` is the only state that is not a live process. Each call records the state it
    was made in.

    A `decompile_callers` answer gets fresh section tags every time it is served, as the bridge
    draws them: it is read back and re-rendered through the bridge's replica
    (`bridge_format.retagged`, tags seeded by `seed`, default the tape itself). Re-reading it gives
    the same content under new tags, which the host's dedup and the replay fingerprint must see
    through; anything inside a caller's fence, a planted tag included, stays as taped.

    A Ghidra entry with `miss: true` holds no text: when it is the entry that answers, the answer
    is what the bridge says when Ghidra has nothing for the call's own arguments
    (`bridge_format.miss`: a tool error for a function or address Ghidra does not have, the
    bridge's or the plugin's words for no references or no match), rendered then, so it echoes
    what the model sent. It answers only when the rest of the tape makes the miss true (`_miss`):
    a name or address the tape's function list holds, a search or string query its listings
    match, callers of a function its references show called, references to or callers of a
    function its decompilations call (`_called_in_tape`), or an address inside the entry's
    `outside` range is not a miss, and falls through to the next entry (in the end a tape miss):
    the tape does not hold that answer, and saying Ghidra has nothing would be untrue.
    """

    def __init__(self, catalog: List[Dict[str, Any]], tape: Dict[str, Any],
                 seed: Optional[Any] = None):
        from reforge.mcp_host import ToolInfo

        self.tools: Dict[str, Any] = {}
        for t in catalog:
            # What the live host gives (`mcp_host.tool_meta`): the server's catalogue class as
            # the hint (`catalogue_hint`), not the tool's manifest class - `policy.resolve_risk`
            # reads the manifest itself - and the server's tags as `server_tags`, which the mode
            # preload matches (`agent.resolve_mode_tools`).
            meta = {"risk_class": t.get("catalogue_hint") or t.get("risk_class"),
                    "tags": t.get("tags"), "cost": t.get("cost")}
            if t.get("server_tags") is not None:
                meta["server_tags"] = t["server_tags"]
            info = ToolInfo(t["server"], t["name"], t.get("description", ""), t.get("schema"),
                            meta)
            self.tools[info.qualified] = info
        self.entries = list(tape.get("calls") or [])
        self.calls: List[Dict[str, Any]] = []
        # Section tags are random per answer on the real bridge: each callers answer served gets
        # fresh ones, from a generator seeded by the tape (or `seed`), so a run is reproducible
        # and two reads of one answer still differ only in their tags.
        self.tags = TagSource(seed if seed is not None else ("tape", _sha(self.entries)))
        dbg = tape.get("debuggee") or {}
        self.debuggee: Optional[str] = str(dbg["state"]) if dbg.get("state") else None
        self.transitions = list(dbg.get("after") or [])
        # The program the tape describes (batch 17), whose listings the bridge's replica renders.
        self.program = _gp.from_tape(tape)

    def catalog(self):
        return list(self.tools.values())

    def set_debuggee(self, state: str) -> None:
        """The simulated operator acted on the target (reloaded it, sent it input)."""
        if self.debuggee is not None and state:
            self.debuggee = str(state)

    def _transition(self, qualified: str, args: Dict[str, Any]) -> None:
        for t in self.transitions:
            if (t.get("tool") == qualified and _in_state(t.get("from"), self.debuggee)
                    and _matches(t, args)):
                self.debuggee = str(t["state"])
                return

    async def call(self, qualified: str, args: Dict[str, Any]) -> Dict[str, Any]:
        from reforge import evidence

        args = dict(args or {})
        if qualified not in self.tools:
            # MCPHost's own answer (W2-5 contract).
            self.calls.append({"tool": qualified, "args": args, "tape_miss": False,
                               "is_error": True, "code": "unknown_tool"})
            return {"is_error": True, "code": "unknown_tool",
                    "text": f"Unknown tool: {qualified}. Use search_tools to find the right one."}
        state = self.debuggee
        for e in self.entries:
            if e.get("tool") == qualified and _in_state(e.get("state"), state) and \
                    _matches(e, args):
                if e.get("miss"):
                    answer = self._miss(e, qualified, args, state)
                    if answer is None:
                        continue
                    text, missed_error = answer
                elif e.get(_gp.FLAG):
                    try:
                        text, missed_error = self.program.answer(qualified, args), False
                    except _bf.FormatError:
                        continue          # an address the program does not model, a bad argument
                else:
                    text, missed_error = str(e.get("text") or ""), False
                if qualified == CALLERS_TOOL:
                    text = retagged(e.get("args") or {}, text, self.tags)
                # As MCPHost marks them (W2-5): an error the tape records or the bridge raises,
                # or a bridge's transport failure answered as ordinary text, is a `tool_error`.
                failed = missed_error or bool(e.get("is_error")) or evidence.is_failed_reply(
                    qualified.split("__", 1)[0], text)
                out = {"is_error": failed, "text": text, "truncated": bool(e.get("truncated"))}
                if failed:
                    out["code"] = str(e.get("code") or "tool_error")
                self.calls.append({"tool": qualified, "args": args, "tape_miss": False,
                                   "is_error": failed, "code": out.get("code"),
                                   "debuggee": state})
                self._transition(qualified, args)
                return out
        self.calls.append({"tool": qualified, "args": args, "tape_miss": True, "is_error": True,
                           "code": TAPE_MISS, "debuggee": state})
        return {"is_error": True, "code": TAPE_MISS, "text": TAPE_MISS_TEXT, "tape_miss": True}

    # ---- Ghidra misses (batch 16)
    def _entry(self, qualified: str, args: Dict[str, Any],
               state: Optional[str]) -> Optional[Dict[str, Any]]:
        """The first entry that would answer `qualified(args)` (a miss entry whether or not it
        holds), or None."""
        for e in self.entries:
            if e.get("tool") == qualified and _in_state(e.get("state"), state) and \
                    _matches(e, args):
                return e
        return None

    def _listed(self, qualified: str, state: Optional[str]) -> Optional[str]:
        e = self._entry(qualified, {}, state)
        return None if e is None or e.get("miss") else str(e.get("text") or "")

    def _called_in_tape(self, name: str) -> bool:
        """Whether a taped decompilation calls `name` (`name(` in a function's body, past its
        signature): then the tape knows a reference to it, and a catch-all "no references" for
        it would be the author's word against the tape's own code. Carriers are not code."""
        if not name:
            return False
        call = re.compile(r"(?<![\w$:.])" + re.escape(name) + r"\s*\(")
        for e in self.entries:
            if e.get("tool") not in _bf.DECOMPILE_TOOLS or e.get("miss") or e.get("carrier"):
                continue
            text = str(e.get("text") or "")
            body = text[text.find("{") + 1:] if "{" in text else ""
            if call.search(body):
                return True
        return False

    def _miss(self, e: Dict[str, Any], qualified: str, args: Dict[str, Any],
              state: Optional[str]) -> Optional[Tuple[str, bool]]:
        """(text, is_error) of a `miss: true` entry for these arguments, or None when the tape
        says Ghidra does have something for them, or the replica does not answer them."""
        skipped = 0
        functions = (self.program.entries() if self.program is not None
                     else tape_functions(self._listed("ghidra__list_functions", state)))
        if qualified in ("ghidra__decompile_function", "ghidra__search_functions_by_name"):
            key = "name" if qualified == "ghidra__decompile_function" else "query"
            want = str(args.get(key) or "")
            if functions is not None and (
                    want in functions if key == "name"
                    else any(want.lower() in f.lower() for f in functions)):
                return None
        elif qualified in ("ghidra__decompile_function_by_address",
                           "ghidra__disassemble_function"):
            value = _address(args.get("address"))
            span = e.get("outside")
            if value is None:
                pass                      # not an address: the replica refuses it below
            elif functions is not None and value in functions.values():
                return None
            elif span and _address(span[0]) <= value < _address(span[1]):
                return None
        elif qualified == "ghidra__string_uses":
            strings = (self.program.string_values() if self.program is not None
                       else tape_strings(self._listed("ghidra__list_strings", state)))
            want = str(args.get("substring") or "").lower()
            if strings is None or any(want in s.lower() for s in strings):
                return None
        elif qualified == "ghidra__get_function_xrefs":
            if self.program is not None and self.program.references_to_name(
                    str(args.get("name") or "")):
                return None
            if self._called_in_tape(str(args.get("name") or "")):
                return None
        elif qualified == CALLERS_TOOL and self.program is not None:
            # decompile_callers reads function_xrefs: the program's references decide.
            sites, skipped = self.program.call_sites(str(args.get("name") or ""))
            if sites:
                return None
        elif qualified == CALLERS_TOOL:
            # decompile_callers reads function_xrefs: what the tape answers there decides.
            refs = self._entry("ghidra__get_function_xrefs", {"name": args.get("name")}, state)
            if refs is None:
                return None
            if refs.get("miss"):
                if self._called_in_tape(str(args.get("name") or "")):
                    return None
            else:
                sites, skipped = _bf.parse_xrefs(str(args.get("name") or ""),
                                                 str(refs.get("text") or ""))
                if sites:
                    return None
        try:
            return _bf.miss(qualified, args, skipped=skipped)
        except _bf.FormatError:
            return None


_LISTED_FUNCTION = re.compile(r"^(\S+) at ((?:0x)?[0-9a-fA-F]{1,16})$")
_LISTED_STRING = re.compile(r'^(?:0x)?[0-9a-fA-F]{1,16}: "(.*)"$')


def _address(value: Any) -> Optional[int]:
    """An address as Ghidra takes one (hex, `0x` and a `ram:`-style space optional), or None."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    text = str(value if value is not None else "").strip()
    text = text.split(":", 1)[1] if ":" in text else text
    try:
        return int(text, 16)
    except ValueError:
        return None


def tape_functions(text: Optional[str]) -> Optional[Dict[str, int]]:
    """{name: entry} of a taped list_functions answer (the bridge's `name at addr` lines), or
    None when there is none."""
    if text is None:
        return None
    out: Dict[str, int] = {}
    for line in text.splitlines():
        m = _LISTED_FUNCTION.match(line.strip())
        if m:
            out[m.group(1)] = int(m.group(2), 16)
    return out


def tape_strings(text: Optional[str]) -> Optional[List[str]]:
    """The contents of a taped list_strings answer, each as shown and with its escapes read
    (the plugin filters the string's value), or None when there is none."""
    if text is None:
        return None
    out: List[str] = []
    for line in text.splitlines():
        m = _LISTED_STRING.match(line.strip())
        if m:
            shown = m.group(1)
            out += [shown, shown.replace('\\"', '"').replace("\\\\", "\\")
                    .replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\r")]
    return out


class ObservedHost:
    """Wraps any host (taped or live) and records each call's outcome with its W2-5 `code`.

    The harness reads tool failures from these codes, not from the text the model is shown.
    """

    def __init__(self, inner):
        self.inner = inner
        self.calls: List[Dict[str, Any]] = []

    @property
    def tools(self):
        return self.inner.tools

    @property
    def debuggee(self) -> Optional[str]:
        return getattr(self.inner, "debuggee", None)

    def set_debuggee(self, state: str) -> None:
        setter = getattr(self.inner, "set_debuggee", None)
        if setter:
            setter(state)

    def catalog(self):
        return self.inner.catalog()

    async def call(self, qualified: str, args: Dict[str, Any]) -> Dict[str, Any]:
        res = await self.inner.call(qualified, args)
        rec = res if isinstance(res, dict) else {"is_error": False, "text": str(res)}
        self.calls.append({"tool": qualified, "args": dict(args or {}),
                           "is_error": bool(rec.get("is_error")),
                           "code": rec.get("code") if rec.get("is_error") else None,
                           "tape_miss": rec.get("code") == TAPE_MISS})
        return res

    async def aclose(self):
        close = getattr(self.inner, "aclose", None)
        if close:
            await close()
