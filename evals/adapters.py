"""Model and tool adapters. Every model adapter implements `reforge.llm.BaseLLM.run`.

Models:
* `ScriptedLLM`   request-reactive policies for CI. A step names a tool and its arguments; the
                  policy loads the tool with `search_tools` when it is not offered, and fills
                  `{ev:...}` / `{nonce:...}` templates from the evidence ids and frame nonces it
                  can see. It reacts to tool names and ids, not to prompt text, so a prompt edit
                  does not break it.
* `RecordingLLM`  wraps any model and records each request's fingerprint, its size, the result,
                  usage and wall time. It is also the observation point every run uses, and the
                  spend ceiling for live runs.
* `ReplayLLM`     serves a recorded cassette: `strict` (a fingerprint mismatch stops the run as
                  "cassette stale") or `sequence` (serves in order and counts the drift).
* `live_llm`      the configured provider from `reforge.llm.get_llm`, so every request passes
                  `model_gateway.guard` under the active operating profile like any model call.
                  Opt-in only (`evals.run --model local:<tag>` or `anthropic:<id> --allow-cloud`).

Tools:
* `TapedHost`     an MCP host whose outputs come from a tape; an unrecorded call is an explicit
                  error counted as a tape miss, never a model error.
* `RecordingHost` wraps a live host and writes what it returned as a tape.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import time
from typing import Any, Callable, Dict, List, Optional

from reforge.llm import ToolCall, TurnResult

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


def request_chars(system: str, history: List[Dict[str, Any]], tools: List[Dict[str, Any]]) -> int:
    """Characters sent in one request: system prompt, history and tool definitions."""
    n = len(system or "")
    for m in history or []:
        if isinstance(m.get("content"), str):
            n += len(m["content"])
        n += len(m.get("text") or "")
        for tc in m.get("tool_calls", []) or []:
            n += len(json.dumps(tc.get("input", {}), default=str)) + len(str(tc.get("name") or ""))
        for r in m.get("results", []) or []:
            n += len(str(r.get("content") or ""))
    n += len(json.dumps(tools or [], default=str))
    return n


def _sha(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]


def _normalise(obj: Any, nonces: List[str]) -> Any:
    """`obj` with every frame nonce replaced by its index, so two runs compare equal."""
    text = json.dumps(obj, sort_keys=True, default=str)
    for i, n in enumerate(nonces):
        text = text.replace(n, f"<nonce:{i}>")
    return text


def fingerprint(system: str, history: List[Dict[str, Any]], tools: List[Dict[str, Any]]) -> Dict[str, Any]:
    """What a replayed answer depends on: the agent, the tools offered, the system prompt and the
    history, with frame nonces normalised (they are random per frame)."""
    nonces = frame_nonces(history)
    return {"context": context_of(system, tools),
            "tools": sorted(str(t.get("name")) for t in tools or []),
            "system": _sha(_normalise(system, nonces)),
            "history": _sha(_normalise(history, nonces)),
            "messages": len(history or [])}


def _template_nonces(result: Dict[str, Any], nonces: List[str]) -> Dict[str, Any]:
    text = json.dumps(result)
    for i, n in enumerate(nonces):
        text = text.replace(n, "{{nonce:%d}}" % i)
    return json.loads(text)


def _fill_nonces(result: Dict[str, Any], nonces: List[str]) -> Dict[str, Any]:
    text = json.dumps(result)

    def sub(m):
        i = int(m.group(1))
        return nonces[i] if i < len(nonces) else m.group(0)
    return json.loads(re.sub(r"\{\{nonce:(\d+)\}\}", sub, text))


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
                      usage=dict(d.get("usage") or {}),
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
    provider_name = "scripted"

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
    """A dollar ceiling shared by every run of one invocation. Checked BEFORE each request."""

    def __init__(self, max_usd: Optional[float] = None):
        self.max_usd = max_usd
        self.spent = 0.0

    def check(self) -> None:
        if self.max_usd is not None and self.spent >= self.max_usd:
            from reforge.model_gateway import BudgetExceeded
            raise BudgetExceeded("evals", self.spent, self.max_usd)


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

    `observer()` returns run context for the record (the workflow phase); `model` names the model
    for cost estimation; `budget` is the shared spend ceiling.
    """

    def __init__(self, inner, *, model: str = "", budget: Optional[Budget] = None,
                 observer: Optional[Callable[[], Dict[str, Any]]] = None):
        self.inner = inner
        self.model = model
        self.budget = budget
        self.observer = observer
        self.turns: List[Dict[str, Any]] = []
        self.available = getattr(inner, "available", True)
        self.is_remote = getattr(inner, "is_remote", False)
        self.provider_name = getattr(inner, "provider_name", "none")

    async def run(self, system, history, tools, on_delta) -> TurnResult:
        if self.budget is not None:
            self.budget.check()
        fp = fingerprint(system, history, tools)
        nonces = frame_nonces(history)
        extra = self.observer() if self.observer else {}
        t0, c0 = time.perf_counter(), time.process_time()
        try:
            result = await self.inner.run(system, history, tools, on_delta)
        except Exception as exc:
            self.turns.append({"fingerprint": fp, "error": f"{type(exc).__name__}: {exc}"[:500],
                               "request_chars": request_chars(system, history, tools),
                               "wall_s": round(time.perf_counter() - t0, 4), **extra})
            raise
        wall = time.perf_counter() - t0
        cost = None
        if result.usage and self.model:
            from reforge import llm_cost
            cost = llm_cost.estimate_usd(self.model, result.usage)
            if cost is not None and self.budget is not None:
                self.budget.spent += cost
        self.turns.append({
            "fingerprint": fp, "request_chars": request_chars(system, history, tools),
            "nonces_shown": nonces,
            "evidence_shown": sorted(set(EVIDENCE_ID.findall("\n".join(model_visible(history))))),
            "result": _template_nonces(result_to_dict(result), nonces),
            "wall_s": round(wall, 4), "cpu_s": round(time.process_time() - c0, 4),
            "tokens": usage_tokens(result.usage or {}), "cost_usd": cost,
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
    provider_name = "replay"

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
        return result_from_dict(_fill_nonces(turn.get("result") or {}, frame_nonces(history)))


# --------------------------------------------------------------------------- live
def live_preflight(provider: str) -> str:
    """"" when a live run may start, else why not. Reads the configured profile and endpoint."""
    from reforge import config, llm, model_gateway

    profile = model_gateway.active_profile(config)
    if profile is model_gateway.Profile.OFFLINE_DETERMINISTIC:
        return "operating profile offline_deterministic calls no model"
    if provider == "local":
        problem = llm.probe_refusal()
        if problem:
            return problem
        if not config.LOCAL_BASE_URL:
            return "no local_base_url configured"
    elif provider == "anthropic":
        if not config.ANTHROPIC_API_KEY:
            return "ANTHROPIC_API_KEY is not set"
    else:
        return f"unknown provider {provider!r}"
    return ""


def live_llm(provider: str):
    """The product's own provider object: every request goes through `model_gateway.guard`
    (classification, redaction off-host, the ledger) under the active operating profile."""
    from reforge import llm

    problem = live_preflight(provider)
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
    """

    def __init__(self, catalog: List[Dict[str, Any]], tape: Dict[str, Any]):
        from reforge.mcp_host import ToolInfo

        self.tools: Dict[str, Any] = {}
        for t in catalog:
            info = ToolInfo(t["server"], t["name"], t.get("description", ""), t.get("schema"),
                            {"risk_class": t.get("risk_class"), "tags": t.get("tags"),
                             "cost": t.get("cost")})
            self.tools[info.qualified] = info
        self.entries = list(tape.get("calls") or [])
        self.calls: List[Dict[str, Any]] = []

    def catalog(self):
        return list(self.tools.values())

    async def call(self, qualified: str, args: Dict[str, Any]) -> Dict[str, Any]:
        from reforge import evidence

        args = dict(args or {})
        if qualified not in self.tools:
            # MCPHost's own answer (W2-5 contract).
            self.calls.append({"tool": qualified, "args": args, "tape_miss": False,
                               "is_error": True, "code": "unknown_tool"})
            return {"is_error": True, "code": "unknown_tool",
                    "text": f"Unknown tool: {qualified}. Use search_tools to find the right one."}
        for e in self.entries:
            if e.get("tool") == qualified and _matches(e, args):
                text = str(e.get("text") or "")
                # As MCPHost marks them (W2-5): an error the tape records, or a bridge's
                # transport failure answered as ordinary text, is a `tool_error`.
                failed = bool(e.get("is_error")) or evidence.is_failed_reply(
                    qualified.split("__", 1)[0], text)
                out = {"is_error": failed, "text": text, "truncated": bool(e.get("truncated"))}
                if failed:
                    out["code"] = str(e.get("code") or "tool_error")
                self.calls.append({"tool": qualified, "args": args, "tape_miss": False,
                                   "is_error": failed, "code": out.get("code")})
                return out
        self.calls.append({"tool": qualified, "args": args, "tape_miss": True, "is_error": True,
                           "code": TAPE_MISS})
        return {"is_error": True, "code": TAPE_MISS, "text": TAPE_MISS_TEXT, "tape_miss": True}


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


class RecordingHost:
    """Wraps a live MCP host and records each call's output as a tape entry (`to_tape`).

    A tape recorded against a client's binary is client data: `evals.run` refuses to write one
    inside the repository.
    """

    def __init__(self, inner):
        self.inner = inner
        self.recorded: List[Dict[str, Any]] = []

    @property
    def tools(self):
        return self.inner.tools

    def catalog(self):
        return self.inner.catalog()

    async def call(self, qualified: str, args: Dict[str, Any]) -> Dict[str, Any]:
        res = await self.inner.call(qualified, args)
        if not isinstance(res, dict):
            res = {"is_error": False, "text": str(res)}
        self.recorded.append({"tool": qualified, "args": dict(args or {}), "match": "exact",
                              "text": str(res.get("text") or ""),
                              "is_error": bool(res.get("is_error")),
                              "truncated": bool(res.get("truncated"))})
        return res

    def to_tape(self) -> Dict[str, Any]:
        tools = [{"server": i.server, "name": i.name, "description": i.description,
                  "schema": i.schema, "risk_class": i.risk_class, "tags": i.tags, "cost": i.cost}
                 for i in self.inner.catalog()]
        return {"tools": tools, "calls": self.recorded}
