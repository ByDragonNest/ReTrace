"""What the model sees of a long investigation (W2-8): the history view, sized to its budget.

`session.messages` only grows. Sent whole, a local model's prompt passed `num_ctx` after about
eight decompilations, and Ollama then dropped the OLDEST messages: the operator's request and the
static baseline went first, and the run lost its objective. Every tool result was also cut to its
first 6,000 characters, with no way to read the rest, so a sink in the second half of a long
function was invisible.

This module builds, each step, the VIEW the model is sent; `session.messages` stays complete for
persistence, audit and resume.

* The budget is the model's real one: the context Ollama serves (W2-15) or `local_num_ctx` for a
  local model, `cloud_context_tokens` for a cloud one, less a reserve for the reply. The cap on
  one tool result and the room kept for recent results are shares of it (`Budget`). Sizes are
  characters turned into tokens at a conservative rate (3 characters a token locally, where
  decompiled C runs close to that), tightened by what the provider reported for an earlier
  step (`calibrate`), never loosened by it.
* Nothing changes while the full request is under half the budget.
* Past that, tool results older than the most recent ones become stubs: the frame's own opening
  and closing markers (same nonce, same evidence id) around the first line, and one line from
  ReTrace saying how much was shortened and that `read_evidence` reads it again. Results with no
  evidence id are shortened to their head; a team lead's role results are never shortened.
* User messages are never removed: the request, the role's brief and the static baseline stay.
  If the stubs are not enough, whole steps (a model turn and its results, never one without the
  other) are left out from the oldest, down to a lower mark so the cut moves in chunks.
* While anything is shortened, a working memory closes the view: step count, what was left out,
  loaded Procmon trace ids, and inside a frame the target line, attack-surface sinks, the call
  sites the xref job located (where to start reading), findings recorded so far with their
  evidence ids, the call-site ledger's runtime queue (batch 22), and the tool and argument of
  each left-out record.
  It is rebuilt every step from the session, never from the history.

Deterministic, no model call: an LLM summary of old turns would be an unverifiable claim. A stub
keeps its evidence id, so what a finding can cite is unchanged (`engine/intake.admit` resolves ids
against the session's evidence, which this module never touches).
"""
from __future__ import annotations

import importlib
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any

log = logging.getLogger("reforge.llm_context")

#: The rate the eval harness reports tokens at (`evals.adapters.request_chars` / 4).
CHARS_PER_TOKEN = 4
#: The rates budget decisions use until a provider has reported a real count (`calibrate`):
#: decompiled C is about 3 characters a token on the Qwen tokenizers, so 4 would let a view the
#: estimate puts at 85 % of `num_ctx` reach about 113 % of it.
LOCAL_CHARS_PER_TOKEN = 3.0
CLOUD_CHARS_PER_TOKEN = 4.0
#: The densest rate used: a lower reported one is taken as this (a rate at or above the default
#: is not believed: a cached prefix not counted).
_RATE_FLOOR = 1.5
#: Shares of the usable context (the context less the reply reserve).
RESULT_SHARE = 0.15     # one tool result, as framed for the model (ceiling: tool_result_max_chars)
KEEP_SHARE = 0.25       # the newest tool results, kept whole
SHAPE_FROM = 0.5        # the full request below this: the view is the history, unchanged
FIT = 0.85              # the shaped request above this: whole old steps are left out ...
REFIT = 0.7             # ... down to this, so the cut moves in chunks, not every step
#: A local reply's reserve: this fraction of the context, at most `max_tokens`.
REPLY_DIVISOR = 8
#: A shortened result without an evidence id keeps this much of its head.
HEAD_CHARS = 300
#: A stub's excerpt: the first line of the data, cut to this.
STUB_LINE_CHARS = 120
#: Working memory: the findings listed (the most recent), the left-out records named, and the
#: frame's ceiling.
WM_FINDINGS = 12
WM_DROPPED = 24
WM_FRAME_CHARS = 2400
#: Located call sites listed as "start here" hints (W25-4, R2-04a).
WM_CALLSITES = 6
#: A cut never ends inside a run of these (a digest, a key, a base64 blob): split across two
#: pieces, each half of a 64-hex secret is shorter than the outbound mask's 40 and passes it.
#: The cut moves out to the run's edge within this window, or else drops the partial run.
_TOKEN_CHAR = re.compile(r"[A-Za-z0-9+/=_-]")
TOKEN_WINDOW = 256

#: A frame as `agent.frame_untrusted` writes it: its opening and closing markers, each on a line
#: of its own. Look-alikes inside the data are defused by the frame, so the first line that
#: matches is ReTrace's.
FRAME_OPEN = re.compile(r"^\[UNTRUSTED DATA ([0-9a-f]{16}) from [^\]\n]*\]$", re.M)
_FRAME_CLOSE = r"^\[END UNTRUSTED DATA {}\]$"
_EVIDENCE_ON_MARKER = re.compile(r" — evidence (E-[0-9]{1,8})(?: —|;|\])")
_EVIDENCE_ID = re.compile(r"E-[0-9]{1,8}")
#: ReTrace's own notes. Their look-alikes inside a frame are defused (`agent._MARKER_TAGS`).
CUT_LINE = "[Cut by ReTrace at "
STUB_NOTE = "[Shortened by ReTrace to save context: "
#: An evidence record whose stored copy had the target's mask look-alikes defused before it was
#: redacted (`agent._gated_mcp_call`): its masks are ReTrace's own.
MASKS_DEFUSED = "masks_defused"
_TRACE_ID = re.compile(r'"trace_id":\s*"(pm-[0-9a-f]{12})"')
_ADDRESS = re.compile(r"0x[0-9a-fA-F]{1,16}")
_SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]")


# --------------------------------------------------------------------------- budget
@dataclass(frozen=True)
class Budget:
    """The model's context in tokens, where the figure came from, and what follows from it."""
    context: int
    source: str                 # served | configured_local | configured_cloud
    reply: int
    result_ceiling: int         # tool_result_max_chars: the operator's ceiling on one result
    chars_per_token: float = LOCAL_CHARS_PER_TOKEN
    #: Characters of target-derived content (tool results, framed blocks) one request may carry,
    #: 0 for no such limit: the egress gate's `model_gateway.TARGET_TOTAL_CHARS` when the profile
    #: withholds code from this provider (`hybrid` and a cloud model). `shape` keeps under it.
    target_chars: int = 0

    @property
    def usable(self) -> int:
        return max(1, self.context - self.reply)

    def tokens(self, chars: int) -> int:
        """`chars` in tokens at this budget's rate."""
        return int(chars / self.chars_per_token)

    @property
    def result_chars(self) -> int:
        """The cap on one tool result shown to the model, in characters."""
        derived = int(self.usable * RESULT_SHARE * self.chars_per_token)
        return max(256, min(self.result_ceiling, derived))

    @property
    def keep_chars(self) -> int:
        """Room for the newest tool results kept whole (at least one result, whatever its size)."""
        return int(self.usable * KEEP_SHARE * self.chars_per_token)


def _int(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError, OverflowError):
        return 0


def budget_for(provider: str | None, llm: Any = None, cfg: Any = None,
               session: Any = None) -> Budget | None:
    """The budget of the model this agent calls, or None when nothing is known (no shaping).

    Local: the context the server serves when it has said (`LocalLLM.served_context`, W2-15),
    never more than `local_num_ctx` (what every request asks for); otherwise `local_num_ctx`.
    Its reply reserve is an eighth of it, at most `max_tokens`. OpenRouter: the context length
    its endpoint list gave for the model (`OpenRouterLLM.served_context`), else
    `openrouter_context_tokens`, a conservative figure: the model behind an OpenRouter id may
    serve far less than a frontier model's 200k. Other cloud providers: `cloud_context_tokens`.
    A cloud budget's reply reserve is `max_tokens` (the provider reserves exactly that). The
    token rate is the session's calibrated one for this provider and model when there is one
    (`calibrate`). Under a profile that withholds code from a cloud provider, `target_chars`
    carries the egress gate's ceiling on target-derived content.
    """
    if cfg is None:
        from . import config as cfg
    ceiling = _int(getattr(cfg, "TOOL_RESULT_MAX_CHARS", 0)) or 6000
    max_tokens = _int(getattr(cfg, "MAX_TOKENS", 0)) or 4096
    local = (provider or getattr(cfg, "LLM_PROVIDER", "")) == "local"
    if local:
        context, source = _int(getattr(cfg, "LOCAL_NUM_CTX", 0)), "configured_local"
        served = _served(llm)
        if served and (not context or served < context):
            context, source = served, "served"
        reply = min(max_tokens, context // REPLY_DIVISOR)
        rate = LOCAL_CHARS_PER_TOKEN
    elif (provider or getattr(cfg, "LLM_PROVIDER", "")) == "openrouter":
        context, source = _int(getattr(cfg, "OPENROUTER_CONTEXT_TOKENS", 0)), "configured_cloud"
        served = _served(llm)
        if served:
            context, source = served, "served"
        reply = min(max_tokens, context // 2)
        rate = CLOUD_CHARS_PER_TOKEN
    else:
        context, source = _int(getattr(cfg, "CLOUD_CONTEXT_TOKENS", 0)), "configured_cloud"
        reply = min(max_tokens, context // 2)
        rate = CLOUD_CHARS_PER_TOKEN
    if not context:
        return None
    calib = session._ctx_calibration if session is not None else None
    if isinstance(calib, dict) and calib.get("key") == _calib_key(provider, cfg,
                                                                  _client_model(llm)):
        rate = min(rate, float(calib.get("chars_per_token") or rate))
    from . import model_gateway
    name = provider or getattr(cfg, "LLM_PROVIDER", "")
    target = (model_gateway.TARGET_TOTAL_CHARS
              if model_gateway.withholds(cfg, name, model_gateway.DataClass.DERIVED_ANALYSIS,
                                         llm)
              else 0)
    return Budget(context=context, source=source, reply=reply, result_ceiling=ceiling,
                  chars_per_token=rate, target_chars=target)


def _served(llm: Any) -> int:
    """The context the provider says its model serves (`served_context`), 0 when unknown."""
    probe = getattr(llm, "served_context", None) if llm is not None else None
    if not callable(probe):
        return 0
    try:
        return _int((probe() or {}).get("served"))
    except Exception:  # noqa: BLE001 - the configured figure stands
        return 0


def _calib_key(provider: str | None, cfg: Any, model: str | None = None) -> str:
    """The provider and model a calibration is for: the model the client sends to when the
    caller knows it (a role's bound model, ADR 0009), else the provider's configured one."""
    provider = provider or getattr(cfg, "LLM_PROVIDER", "")
    if not model:
        attr = {"local": "LOCAL_MODEL", "openrouter": "OPENROUTER_MODEL"}.get(provider,
                                                                            "ANTHROPIC_MODEL")
        model = getattr(cfg, attr, "")
    return f"{provider}:{model}"


def _client_model(llm: Any) -> str:
    model = getattr(llm, "_model", None) if llm is not None else None
    return model if isinstance(model, str) else ""


def calibrate(session: Any, provider: str | None, sent_chars: int,
              usage: dict[str, Any] | None, cfg: Any = None,
              model: str | None = None) -> float | None:
    """Record the characters-per-token rate a provider's own count shows for a request.

    `usage` is what the provider reported (Anthropic `input_tokens`; a local server's
    `prompt_tokens`, Ollama's `prompt_eval_count`). The rate only ever tightens the default:
    a count below the real one (Ollama does not count a prompt prefix it had cached) would make
    the view overflow. The lowest rate seen for the provider and model is kept."""
    if cfg is None:
        from . import config as cfg
    usage = usage if isinstance(usage, dict) else {}
    counted = _int(usage.get("input_tokens") or usage.get("prompt_tokens"))
    if not counted or sent_chars <= 0:
        return None
    default = LOCAL_CHARS_PER_TOKEN if (provider or "") == "local" else CLOUD_CHARS_PER_TOKEN
    # Clamped, not discarded: text denser than the floor (CJK, emoji, escaped bytes the target
    # chose) is real, and dropping the count would put the estimate back at the default.
    rate = max(sent_chars / counted, _RATE_FLOOR)
    if rate >= default:
        return None
    key = _calib_key(provider, cfg, model)
    prev = session._ctx_calibration
    if isinstance(prev, dict) and prev.get("key") == key:
        rate = min(rate, float(prev.get("chars_per_token") or rate))
    session._ctx_calibration = {"key": key, "chars_per_token": round(rate, 3)}
    return rate


def result_cap(session: Any = None) -> int | None:
    """The cap on one framed tool result: the running step's budget, else the configured one."""
    from . import config
    budget = session._ctx_budget if session is not None else None
    if not isinstance(budget, Budget):
        ctx = getattr(session, "_turn_ctx", None) if session is not None else None
        provider = (ctx or {}).get("provider_name") if isinstance(ctx, dict) else None
        budget = budget_for(provider, (ctx or {}).get("llm") if isinstance(ctx, dict) else None)
    if budget is None:
        return getattr(config, "TOOL_RESULT_MAX_CHARS", 0) or None
    return budget.result_chars


def cut_line(evidence_id: str, at: int, total: int) -> str:
    """ReTrace's line after a cut result's frame: where reading on starts, and how."""
    return (f"{CUT_LINE}{at:,} of {total:,} characters: read_evidence with id {evidence_id} "
            f"and offset {at} reads on; grep finds a line.]\n")


# --------------------------------------------------------------------------- token-safe cuts
def _tok(ch: str) -> bool:
    return bool(_TOKEN_CHAR.match(ch))


def safe_bounds(text: str, start: int, end: int, window: int = TOKEN_WINDOW) -> tuple[int, int]:
    """`text[start:end]`'s bounds moved so neither falls inside a run of token characters.

    A bound inside a run moves outwards to the run's edge when that is within `window`; a run
    longer than that is left out of the piece instead (the bound moves inwards past it). So a
    piece holds every run it touches whole or not at all, and a long hex or base64 secret never
    reaches the model as two halves each short enough to pass the outbound mask."""
    n = len(text)
    start = max(0, min(int(start), n))
    end = max(start, min(int(end), n))
    if 0 < start < n and _tok(text[start - 1]) and _tok(text[start]):
        j = start
        while j > 0 and _tok(text[j - 1]) and start - j < window:
            j -= 1
        if j == 0 or not _tok(text[j - 1]):
            start = j
        else:
            while start < n and _tok(text[start]):
                start += 1
    end = max(end, start)
    if start < end < n and _tok(text[end - 1]) and _tok(text[end]):
        k = end
        while k < n and _tok(text[k]) and k - end < window:
            k += 1
        if k == n or not _tok(text[k]):
            end = k
        else:
            while end > start and _tok(text[end - 1]):
                end -= 1
    return start, end


def clip(text: str, limit: int) -> str:
    """`text` cut to about `limit` characters, never inside a run (`safe_bounds`), "…" if cut."""
    text = str(text or "")
    if len(text) <= limit:
        return text
    _s, end = safe_bounds(text, 0, limit)
    return text[:end] + "…"


# --------------------------------------------------------------------------- sizes
def _message_chars(m: dict[str, Any]) -> int:
    n = 0
    if isinstance(m.get("content"), str):
        n += len(m["content"])
    n += len(m.get("text") or "")
    for tc in m.get("tool_calls", []) or []:
        n += len(json.dumps(tc.get("input", {}), default=str)) + len(str(tc.get("name") or ""))
    for r in m.get("results", []) or []:
        n += len(str(r.get("content") or ""))
    return n


def _target_chars(m: dict[str, Any]) -> int:
    """Characters of target-derived content in one message, counted as the egress gate counts
    them (`model_gateway.classify_parts`): every tool result whole, and the untrusted-data frames
    in what the analyst and the model wrote."""
    from .model_gateway import framed_chars
    n = sum(len(str(r.get("content") or "")) for r in m.get("results", []) or [])
    if isinstance(m.get("content"), str):
        n += framed_chars(m["content"])
    return n + framed_chars(str(m.get("text") or ""))


def request_chars(system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> int:
    """Characters of one request: system prompt, history and tool definitions."""
    return (len(system or "") + sum(_message_chars(m) for m in messages or [])
            + len(json.dumps(tools or [], default=str)))


def tokens(chars: int) -> int:
    """`chars` in tokens at the reporting rate (the eval harness's request size / 4)."""
    return chars // CHARS_PER_TOKEN


# --------------------------------------------------------------------------- frames
def _frames(content: str) -> list[tuple[int, int, int, int, str]]:
    """ReTrace's frames in `content`: (open start, open end, close start, close end, nonce)."""
    out = []
    pos = 0
    while True:
        m = FRAME_OPEN.search(content, pos)
        if not m:
            return out
        close = re.compile(_FRAME_CLOSE.format(m.group(1)), re.M).search(content, m.end())
        if not close:
            return out
        out.append((m.start(), m.end(), close.start(), close.end(), m.group(1)))
        pos = close.end()


def evidence_ids_in(content: str) -> list[str]:
    """Evidence ids on the opening markers of the frames in `content` (never from the data)."""
    ids = []
    for o_start, o_end, _c_start, _c_end, _nonce in _frames(content):
        m = _EVIDENCE_ON_MARKER.search(content[o_start:o_end])
        if m:
            ids.append(m.group(1))
    return ids


def _first_line(payload: str) -> str:
    """The first line of a frame's payload that is output: a server frame's own lines (a block
    label, a fence, a tag line) are skipped, so a stub keeps the C signature, not ```c."""
    from .evidence import is_frame_line
    for line in payload.splitlines():
        line = line.strip()
        if line and not is_frame_line(line):
            return clip(line, STUB_LINE_CHARS)
    return ""


def stub(content: str, *, lead: bool = False) -> tuple[str, list[str]]:
    """`content` shortened for an older step: (text, evidence ids it carries).

    A frame keeps its own markers; its data becomes the first line (with an evidence id) or the
    first HEAD_CHARS characters (without one). Text outside the frames is ReTrace's own (the
    parse_artifact header with its trace_id) and stays, except the cut line the stub's note
    replaces. Content with no complete frame is cut to its head. Returns `content` unchanged when
    the stub would not be shorter. `lead`: the note points the team lead to project_status.
    """
    content = str(content or "")
    frames = _frames(content)
    ids: list[str] = []
    again = " project_status lists the current state." if lead else ""
    if not frames:
        if "[UNTRUSTED DATA" in content or len(content) <= HEAD_CHARS * 2:
            return content, ids          # an unparsed frame is never cut through
        return (f"{clip(content, HEAD_CHARS)}\n{STUB_NOTE}{len(content):,} characters.{again}]",
                ids)
    parts: list[str] = []
    pos = 0
    for o_start, o_end, c_start, c_end, _nonce in frames:
        parts.append(content[pos:o_start])
        opening = content[o_start:o_end]
        payload = content[o_end:c_start].strip("\n")
        m = _EVIDENCE_ON_MARKER.search(opening)
        if m:
            eid = m.group(1)
            ids.append(eid)
            note = (f"{STUB_NOTE}{len(payload):,} characters. read_evidence with id {eid} reads "
                    "it again (offset, or grep for a line).]")
            body = _first_line(payload)
            body = body + ("\n…" if body else "…")
        else:
            note = f"{STUB_NOTE}{len(payload):,} characters.{again}]"
            body = clip(payload, HEAD_CHARS)
        if parts[-1] and not parts[-1].endswith("\n"):
            parts.append("\n")
        parts.append(f"{note}\n{opening}\n{body}\n{content[c_start:c_end]}")
        pos = c_end
    parts.append("".join(line for line in content[pos:].splitlines(keepends=True)
                         if not line.startswith(CUT_LINE)))
    out = "".join(parts)
    return (out, ids) if len(out) < len(content) else (content, evidence_ids_in(content))


# --------------------------------------------------------------------------- the view
@dataclass
class View:
    """What one step sends: the messages, and what shaping did to them."""
    messages: list[dict[str, Any]]
    budget: Budget | None
    full_tokens: int = 0            # system + whole history + tools, at the budget's rate
    tokens: int = 0                 # system + view + tools, at the budget's rate
    shaped: bool = False
    stubbed: int = 0
    dropped_steps: int = 0
    dropped_ids: list[str] = field(default_factory=list)
    orphans: int = 0                # results dropped for having no call before them
    #: Some tool output the model was not shown in full (a stub, a left-out step or a result
    #: ReTrace cut, by the result's own `cut` flag): `read_evidence` is offered.
    hidden: bool = False


def _is_lead(session: Any) -> bool:
    return bool(getattr(session, "_lead_mode", False)) and not getattr(session, "active_role",
                                                                       None)


def paired(messages: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """`messages` with every tool result bound to a call just before it: a tool message that does
    not follow a model turn with calls is dropped (a thread saved by an older version could start
    with one; the API refuses it), and a call left without results loses its calls. Returns the
    same list when nothing needed fixing."""
    bad = 0
    out: list[dict[str, Any]] = []
    for k, m in enumerate(messages):
        role = m.get("role")
        if role == "tool":
            prev = out[-1] if out else None
            if not (prev and prev.get("role") == "assistant" and prev.get("tool_calls")):
                bad += 1
                continue
        elif (role == "assistant" and m.get("tool_calls") and k + 1 < len(messages)
              and messages[k + 1].get("role") != "tool"):
            bad += 1
            m = {**m, "tool_calls": []}
        out.append(m)
    return (messages, 0) if not bad else (out, bad)


def _floor_key(session: Any) -> str:
    return str((getattr(session, "active_role", None) or {}).get("name") or "")


def _floor_hint(session: Any, messages: list[dict[str, Any]], budget: Budget) -> int:
    entry = (session._view_floor or {}).get(_floor_key(session))
    if not entry or entry[0] != id(messages) or entry[2] != budget.context:
        return 0                          # another thread, or the budget changed: start over
    return max(0, min(int(entry[1]), len(messages)))


def _set_floor(session: Any, messages: list[dict[str, Any]], floor: int, budget: Budget) -> None:
    session._view_floor[_floor_key(session)] = (id(messages), floor, budget.context)


def reset_floor(session: Any, key: str = "") -> None:
    """Forget where the view's cut was for one agent (a role starting a new thread)."""
    session._view_floor.pop(key, None)


def shape(session: Any, messages: list[dict[str, Any]], *, system: str,
          tools: list[dict[str, Any]], budget: Budget | None, step: int = 0,
          max_steps: int = 0) -> View:
    """The view of `messages` this step sends (module docstring). Never mutates `messages`."""
    messages, orphans = paired(messages)
    fixed = len(system or "") + len(json.dumps(tools or [], default=str))
    sizes = [_message_chars(m) for m in messages]
    full = fixed + sum(sizes)
    cut_shown = any(r.get("cut") for m in messages for r in m.get("results", []) or [])
    est = budget.tokens if budget is not None else tokens
    view = View(messages=messages, budget=budget, full_tokens=est(full), tokens=est(full),
                hidden=cut_shown, orphans=orphans)
    # A second budget, in characters of target content, when the egress gate has one for this
    # provider (`Budget.target_chars`): a request past it is refused, so it is shaped like one
    # past the context.
    cap = budget.target_chars if budget is not None else 0
    tsizes = [_target_chars(m) for m in messages] if cap else [0] * len(messages)
    tfixed = 0
    if cap:
        from .model_gateway import framed_chars
        tfixed = framed_chars(system or "")
    if budget is None or (est(full) <= SHAPE_FROM * budget.usable
                          and (not cap or tfixed + sum(tsizes) <= SHAPE_FROM * cap)):
        return view

    # 1. Older tool results become stubs; the newest stay whole (at least one). A lead's role
    # results are its memory of the delegations and have no evidence id to read them again by.
    names = {str(tc.get("id")): str(tc.get("name") or "")
             for m in messages for tc in m.get("tool_calls", []) or []}
    lead = _is_lead(session)
    slots = [(i, j) for i, m in enumerate(messages) if m.get("role") == "tool"
             for j, _r in enumerate(m.get("results", []) or [])]
    keep, room = set(), budget.keep_chars
    if cap:
        room = min(room, int(cap * KEEP_SHARE))
    for i, j in reversed(slots):
        size = len(str(messages[i]["results"][j].get("content") or ""))
        if keep and size > room:
            break
        keep.add((i, j))
        room -= size
    out = list(messages)
    stubbed = 0
    for i, j in slots:
        r = messages[i]["results"][j]
        if (i, j) in keep or names.get(str(r.get("id"))) == "delegate":
            continue
        text = stub(str(r.get("content") or ""), lead=lead)[0]
        if text == r.get("content"):
            continue
        if out[i] is messages[i]:
            out[i] = {**messages[i], "results": list(messages[i]["results"])}
        out[i]["results"][j] = {**r, "content": text}
        sizes[i] = _message_chars(out[i])
        if cap:
            tsizes[i] = _target_chars(out[i])
        stubbed += 1
    view.stubbed = stubbed
    view.hidden = view.hidden or stubbed > 0

    # 2. Still too large: leave out whole steps, oldest first, user messages always kept.
    first_kept = min((i for i, _j in keep), default=len(out))
    while first_kept > 0 and out[first_kept - 1].get("role") == "assistant":
        first_kept -= 1                       # the kept results' own model turn
    floor = _floor_hint(session, messages, budget)
    while floor < len(out) and out[floor].get("role") == "tool":
        floor += 1                           # a stale hint must not orphan a result
    size = fixed + sum(s for k, s in enumerate(sizes)
                       if k >= floor or out[k].get("role") == "user")
    tsize = tfixed + WM_FRAME_CHARS + sum(t for k, t in enumerate(tsizes)
                                          if k >= floor or out[k].get("role") == "user")

    def drop_one(at: int) -> tuple:
        if out[at].get("role") == "user":
            return 0, 0
        return sizes[at], tsizes[at]

    def over(share: float) -> bool:
        return (est(size + wm_room) > share * budget.usable
                or bool(cap) and tsize > share * cap)

    wm_room = WM_FRAME_CHARS + 800
    if over(FIT):
        while floor < first_kept and over(REFIT):
            d, t = drop_one(floor)
            size, tsize = size - d, tsize - t
            floor += 1
            while floor < first_kept and out[floor].get("role") == "tool":
                d, t = drop_one(floor)       # never a result without its model turn
                size, tsize = size - d, tsize - t
                floor += 1
    _set_floor(session, messages, floor, budget)
    kept = [m for k, m in enumerate(out) if k >= floor or m.get("role") == "user"]
    dropped = [m for m in out[:floor] if m.get("role") != "user"]
    if dropped:
        known = {str(e.get("id")) for e in session.evidence or []}
        ids: list[str] = []
        for m in messages[:floor]:
            for r in m.get("results", []) or []:
                ids.extend(e for e in evidence_ids_in(str(r.get("content") or ""))
                           if e in known and e not in ids)
        view.dropped_steps = sum(1 for m in dropped if m.get("role") == "assistant")
        view.dropped_ids = ids
        view.hidden = True
    view.messages = kept
    if not stubbed and not dropped:
        view.tokens = est(size)
        return view                          # nothing was shortened: no working memory either
    view.shaped = True
    wm = working_memory(session, view, step=step, max_steps=max_steps)
    view.messages = kept + [{"role": "user", "content": wm}]
    view.tokens = est(size + len(wm))
    if view.tokens > FIT * budget.usable:
        log.warning("context view still at %d tokens of %d usable after shaping",
                    view.tokens, budget.usable)
    return view


# --------------------------------------------------------------------------- working memory
WM_HEAD = ("[ReTrace working memory, rebuilt every step from the project because older tool "
           "results above were shortened to save context. Your task is still the request at "
           "the start of this conversation.]")


def trace_ids(session: Any) -> list[str]:
    """Procmon trace ids loaded in this project, read from the load results' evidence, that the
    running agent may see (a role outside the Procmon scope gets none: `team.evidence_allowed`)."""
    from . import team
    out: list[str] = []
    for e in session.evidence or []:
        if not str(e.get("tool_name") or "").endswith("procmon_load_xml"):
            continue
        if team.evidence_allowed(session, e):
            continue
        m = _TRACE_ID.search(str(e.get("raw_excerpt") or ""))
        if m and m.group(1) not in out:
            out.append(m.group(1))
    return out


def located_callsites(session: Any) -> tuple[list[tuple[str, str, str, list[str]]], int]:
    """Call sites the xref job located (`xref_enrich`, the graph's `FUNCTION_CALLS_IMPORT` edges
    carrying call sites) that no recorded dataflow chain names yet and no open finding is located
    at (`untracked_dataflows` lists the chains with no open finding): ([(sink, function, call site,
    evidence ids)], how many more). At most WM_CALLSITES rows, in the order the job wrote them
    (most promising first).

    Sink and function names are the target's text: the caller puts them inside the frame. The
    call site is kept only in ReTrace's own `0x` form; an evidence id only when the record exists
    and the running agent may read it (`team.evidence_allowed`). The project's graph is read only
    when it exists (never created here); any failure answers nothing."""
    from . import team, workspace

    try:
        pid = str(getattr(session, "id", "") or "")
        if not workspace.is_project_id(pid) or workspace.is_deleted(pid):
            return [], 0
        path = workspace.workspace_dir() / pid / "graph.sqlite"
        if not path.is_file():
            return [], 0
        from .evidence_graph import EvidenceGraph

        g = EvidenceGraph(str(path))
        edges = [e for e in g.query_edges("FUNCTION_CALLS_IMPORT")
                 if isinstance(e.get("attrs"), dict) and e["attrs"].get("callsites")]
        if not edges:
            return [], 0
        traced = {_address_value(c.get("callsite")) for c in g.chains()} - {None}
        # A call site an open finding is located at is tracked (batch 21); a rejected one is not.
        traced |= _open_finding_text(session)[0]
        records = {str(e.get("id")): e for e in session.evidence or []}
        labels: dict[str, str] = {}
        rows: list[tuple[str, str, str, list[str]]] = []
        more = 0
        for e in edges:
            attrs = e["attrs"]
            refs = [r for r in (attrs.get("evidence_refs") or []) if isinstance(r, str)
                    and _EVIDENCE_ID.fullmatch(r) and r in records
                    and not team.evidence_allowed(session, records[r])]
            for cs in attrs.get("callsites") or []:
                cs = str(cs or "")
                if not _ADDRESS.fullmatch(cs) or _address_value(cs) in traced:
                    continue
                if len(rows) >= WM_CALLSITES:
                    more += 1
                    continue
                dst = str(e.get("dst") or "")
                if dst not in labels:
                    labels[dst] = str((g.get_node(dst) or {}).get("label") or
                                      dst.split(":", 1)[-1])
                rows.append((labels[dst], str(attrs.get("function") or ""), cs, refs[:2]))
        return rows, more
    except Exception as exc:  # noqa: BLE001 - a hint, never a reason to fail a step
        log.debug("located call sites not read: %s", type(exc).__name__)
        return [], 0


def _address_value(value: Any) -> int | None:
    """An address as a number (`0x00401234`, `0X401234` and `401234h`-free hex alike), or None:
    a chain recorded with `0x00401234` traces the call site the xref job wrote as `0x401234`."""
    text = str(value or "").strip().lower()
    if text.startswith("0x"):
        text = text[2:]
    try:
        return int(text, 16) if text else None
    except ValueError:
        return None


#: ReTrace's own line before the call-site block (outside the frame).
CALLSITE_HINT_HEAD = ("Call sites located by the xref job are listed in the block below: start "
                      "there. Decompile the function, follow the sink's argument back to its "
                      "source, and cite the xref evidence id. A located call site is not a "
                      "vulnerability until that path is shown.")


def callsite_hint_lines(session: Any) -> list[str]:
    """The located call sites as data lines (sink and function names are the target's: the
    caller frames them), [] when there are none."""
    sites, more = located_callsites(session)
    if not sites:
        return []
    lines = ["Located call sites, not yet traced:"]
    lines.extend(f"- {_clip(sink, 40)} called in {_clip(fn, 60) or '?'} at {cs}"
                 + (f" ({', '.join(refs)})" if refs else "")
                 for sink, fn, cs, refs in sites)
    if more:
        lines.append(f"... {more} more located call site(s)")
    return lines


def callsite_hints(session: Any) -> str:
    """ReTrace's line and the framed call-site block, for an answer the model reads from its
    first step (`attack_surface`); "" when the xref job located nothing."""
    from .agent import frame_untrusted

    lines = callsite_hint_lines(session)
    if not lines:
        return ""
    return CALLSITE_HINT_HEAD + frame_untrusted("located_call_sites", "\n".join(lines),
                                                max_chars=WM_FRAME_CHARS, session=session)


def _clip(value: Any, n: int) -> str:
    return clip(" ".join(str(value or "").split()), n)


def _record_line(session: Any, eid: str) -> str:
    """`E-0004 ghidra__decompile_function(parse_record)`: what a left-out record came from. The
    tool name and its key argument are the target's or a model's words: inside the frame only."""
    rec = next((e for e in session.evidence or [] if str(e.get("id")) == eid), {}) or {}
    loc = rec.get("location") if isinstance(rec.get("location"), dict) else {}
    arg = loc.get("function") or loc.get("address") or ""
    return f"- {eid} {safe_tool_label(rec.get('tool_name') or rec.get('source'))}" + (
        f"({_clip(arg, 60)})" if arg else "")


#: The version resource fields the working memory names, in this order (batch 31, A4).
VERSION_FIELDS = ("FileVersion", "ProductVersion", "CompanyName", "ProductName",
                  "OriginalFilename", "PDB")


def version_info_lines(prof: dict[str, Any], *, local: bool = False) -> list[str]:
    """`Version info: FileVersion=...; PDB=...` from the target profile's `version_info`
    (`static_analysis.version_info`), or nothing: a data line, the target's own text, framed by
    the caller. Each value was capped when it was read.

    For a model off the analyst's machine (`local` false) the client's file name
    (`OriginalFilename`) is left out and the PDB path is cut to its file name: a build path can
    name a developer's account and the client's source tree."""
    info = prof.get("version_info") if isinstance(prof, dict) else None
    if not isinstance(info, dict):
        return []
    parts = []
    for key in VERSION_FIELDS:
        value = str(info.get(key) or "")
        if not value or (key == "OriginalFilename" and not local):
            continue
        if key == "PDB" and not local:
            value = re.split(r"[\\/]", value)[-1]
        if value:
            parts.append(f"{key}={_clip(value, 120)}")
    return ["Version info: " + "; ".join(parts)] if parts else []


def working_memory(session: Any, view: View, *, step: int = 0, max_steps: int = 0) -> str:
    """The working memory message: ReTrace's own lines outside the frame (counts, ids in ReTrace's
    format), what the target or a model wrote (file name, sinks, finding titles, tool arguments)
    inside it."""
    from .agent import frame_untrusted

    lines = [WM_HEAD]
    status = []
    if step and max_steps:
        status.append(f"Step {step} of {max_steps}.")
    if view.stubbed:
        status.append(f"Older tool results shortened: {view.stubbed}.")
    if view.dropped_steps:
        status.append(f"Earlier steps not shown: {view.dropped_steps}.")
    if status:
        lines.append(" ".join(status))
    named = view.dropped_ids[-WM_DROPPED:]
    if named:
        lines.append("Evidence from the steps not shown: " + ", ".join(named)
                     + (" and earlier ones" if len(view.dropped_ids) > WM_DROPPED else "")
                     + ". The block below names each one's tool and argument; read_evidence "
                       "reads any of them.")
    traces = trace_ids(session)
    if traces:
        lines.append("Procmon traces loaded: " + ", ".join(f"trace_id={t}" for t in traces)
                     + " (pass it to every procmon tool).")
    leads = len(session.leads or [])
    if leads and not _is_lead(session):
        lines.append(f"Leads awaiting review: {leads} (review_leads lists them).")

    data: list[str] = []
    prof = session.target_profile or {}
    if prof:
        mitig = [m for m in (prof.get("mitigations") or []) if isinstance(m, dict)]
        missing = [str(m.get("name")) for m in mitig if m.get("present") is False and m.get("name")]
        # The placeholder, never the stored file's name: in the owner's third run a model passed
        # the name (or a path it made up from it) and 32 calls failed (batch 31).
        data.append(f'Target: pass "{TARGET_PLACEHOLDER}" as the path for any tool that reads '
                    f"the target file ({_clip(prof.get('format'), 20)} "
                    f"{_clip(prof.get('arch'), 20)})"
                    + (f" (file name: {_clip(prof.get('file'), 80)})" if prof.get("file") else "")
                    + (f"; missing mitigations: {_clip(', '.join(missing), 160)}" if missing else ""))
        data.extend(version_info_lines(prof, local=bool(getattr(session, "_model_local",
                                                                   False))))
    data.extend(target_path_lines(session))
    site_lines = callsite_hint_lines(session)
    if site_lines:
        lines.append(CALLSITE_HINT_HEAD)
    surf = session.attack_surface or {}
    sinks = surf.get("sinks") if isinstance(surf, dict) else None
    if isinstance(sinks, dict) and sinks:
        data.append("Sinks to trace: " + _clip("; ".join(
            f"{k}: {', '.join(str(x) for x in (v or [])[:4])}" for k, v in list(sinks.items())[:8]),
            400))
    findings = list(session.findings or [])
    if findings:
        data.append(f"Findings recorded ({len(findings)}"
                    + (f", the latest {WM_FINDINGS}" if len(findings) > WM_FINDINGS else "") + "):")
        for f in findings[-WM_FINDINGS:]:
            refs = [r for r in (f.get("evidence_refs") or []) if isinstance(r, str)
                    and _EVIDENCE_ID.fullmatch(r)]
            fid = str(f.get("id") or "")
            fid = fid + " " if _FINDING_ID.fullmatch(fid) else ""
            data.append(f"- {fid}[{_clip(f.get('status'), 24)}/{_clip(f.get('severity'), 10)}] "
                        f"{_clip(f.get('title'), 90)} @ {_clip(f.get('location'), 60)}"
                        + (f"; cites {', '.join(refs[:6])}" if refs else "; cites no evidence"))
    else:
        lines.append("No finding recorded yet.")
    queue_rows = runtime_queue_lines(session)
    if queue_rows:
        lines.append(queue_head(session, lead=_is_lead(session)))
        data.extend(queue_rows)
    if named:
        data.append("Not shown, by evidence id:")
        data.extend(_record_line(session, eid) for eid in named)
    # Last: hints, so the frame's cap cuts them before the memory above.
    flows = untracked_dataflow_lines(session)
    if flows:
        lines.append(UNTRACKED_FLOW_HEAD)
    data.extend(flows)
    data.extend(site_lines)
    if not data:
        return "\n".join(lines)
    return "\n".join(lines) + frame_untrusted("working_memory", "\n".join(data),
                                              max_chars=WM_FRAME_CHARS, session=session)


#: What a model that is not on the analyst's own compute (loopback or a declared lab host) is
#: shown instead of the target's paths: an absolute path names the analyst's machine, the
#: client's folders, and the file's original name. The host puts the real path back in place
#: of an argument that is exactly one of these (`agent.fill_placeholders`).
TARGET_PLACEHOLDER = "<project target>"
RUN_PLACEHOLDER = "<run copy>"


def _target_kind(session: Any) -> str:
    prof = getattr(session, "target_profile", None) or {}
    kind = " ".join(str(prof.get(k)) for k in ("format", "arch") if prof.get(k)) or "unknown type"
    sha = str(prof.get("sha256") or "")
    return f"{_SAFE_KIND.sub('_', kind)[:40]}, SHA-256 {sha if _SHA_RE.fullmatch(sha) else 'unknown'}"


_SAFE_KIND = re.compile(r"[^A-Za-z0-9 _.+-]")
_SHA_RE = re.compile(r"[0-9a-f]{64}")


def target_path_lines(session: Any) -> list[str]:
    """The target's absolute path, and its run copy under the program's original name when it
    has one (`artifacts.run_copy`, set on the session as `run_target` once the run turns to the
    debugger or Frida): data lines, framed by the caller (the name is the uploader's).

    For a model off the analyst's own compute (`session._model_local` false, the default) the
    paths are placeholders with the file's type and SHA-256: the host substitutes them."""
    out: list[str] = []
    target = str(getattr(session, "target_path", "") or "")
    run = str(getattr(session, "run_target", "") or "")
    if not getattr(session, "_model_local", False):
        if target:
            out.append(f"Target file: {TARGET_PLACEHOLDER} ({_target_kind(session)}). Pass "
                       f"{TARGET_PLACEHOLDER} as a path argument: ReTrace puts in the real path.")
        if run and run != target:
            out.append(f"Run copy under the program's original name, for x64dbg, Frida or a "
                       f"launch: {RUN_PLACEHOLDER} (same file).")
        return out
    if target:
        out.append(f"Target file (absolute path): {_clip(target, 300)}")
    if run and run != target:
        out.append("Run copy under the program's original name, for x64dbg, Frida or a launch: "
                   + _clip(run, 300))
    return out


#: ReTrace's own line before the untracked dataflows (outside the frame).
UNTRACKED_FLOW_HEAD = ("Recorded source-to-sink dataflows with no open finding are listed in the "
                       "block below: record each as a finding (a HYPOTHESIS with "
                       "missing_validation_steps if it is not proven), or reject it with the "
                       "reason.")
WM_FLOWS = 6
_FINDING_ID = re.compile(r"F-[0-9a-f]{12}")


def _open_finding_text(session: Any) -> tuple[set[int], str]:
    """(addresses named in an open finding's location, the open findings' locations in lower
    case): what an open finding covers."""
    addrs: set[int] = set()
    locs: list[str] = []
    for f in session.findings or []:
        if not isinstance(f, dict) or str(f.get("status") or "").upper() in ("REJECTED",
                                                                            "FALSE_POSITIVE"):
            continue
        loc = str(f.get("location") or "")
        locs.append(loc.lower())
        addrs.update(v for v in (_address_value(a) for a in _ADDRESS.findall(loc)) if v)
    return addrs, "\n".join(locs)


def untracked_dataflows(session: Any) -> tuple[list[tuple[str, str, str, str]], int]:
    """Dataflow chains recorded in the project's graph that no open finding covers (its location
    names the chain's call site, or its function when the chain has no call site): ([(source,
    sink, function, call site)], how many more). In the owner's real run the model traced a live
    candidate three times and never filed it. The graph is read only when it exists."""
    from . import workspace

    try:
        pid = str(getattr(session, "id", "") or "")
        if not workspace.is_project_id(pid) or workspace.is_deleted(pid):
            return [], 0
        path = workspace.workspace_dir() / pid / "graph.sqlite"
        if not path.is_file():
            return [], 0
        from .evidence_graph import EvidenceGraph

        chains = EvidenceGraph(str(path)).chains()
        if not chains:
            return [], 0
        addrs, locs = _open_finding_text(session)
        rows: list[tuple[str, str, str, str]] = []
        more = 0
        for c in chains:
            cs = str(c.get("callsite") or "")
            fn = str(c.get("function") or "")
            value = _address_value(cs) if _ADDRESS.fullmatch(cs) else None
            if value is not None and value in addrs:
                continue
            if value is None and fn and fn.lower() in locs:
                continue
            if len(rows) >= WM_FLOWS:
                more += 1
                continue
            rows.append((str(c.get("source") or ""), str(c.get("sink") or ""), fn,
                         cs if value is not None else ""))
        return rows, more
    except Exception as exc:  # noqa: BLE001 - a hint, never a reason to fail a step
        log.debug("recorded dataflows not read: %s", type(exc).__name__)
        return [], 0


def untracked_dataflow_lines(session: Any) -> list[str]:
    """The untracked dataflows as data lines ("" when none). A chain is named by its ends and its
    function; its call site only when it names no function (a traced call site is no longer a
    call-site hint, `located_callsites`)."""
    rows, more = untracked_dataflows(session)
    if not rows:
        return []
    lines = ["Recorded dataflows with no open finding:"]
    for source, sink, fn, cs in rows:
        where = f" in {_clip(fn, 60)}" if fn else (f" at {cs}" if cs else "")
        lines.append(f"- {_clip(source, 40)} -> {_clip(sink, 40)}{where}")
    if more:
        lines.append(f"... {more} more recorded dataflow(s) with no open finding")
    return lines


def unfiled_addresses(session: Any, limit: int = 5) -> list[str]:
    """Addresses a model's finding's text names (description, evidence, missing steps; rejected
    findings included) that no finding is located at, outside the target's data sections: the
    candidates a model described and never filed.
    Only `0x` values of at least 0x10000 count (a buffer size or an offset is not a call site).
    In ReTrace's own `0x` form, at most `limit`."""
    located: set[int] = set()
    named: list[int] = []
    for f in session.findings or []:
        if not isinstance(f, dict):
            continue
        located.update(v for v in (_address_value(a) for a in
                                   _ADDRESS.findall(str(f.get("location") or ""))) if v)
        if f.get("origin") != "llm":
            continue                 # what an analyzer or the analyst wrote is not a lead lost
        text = " ".join(str(f.get(k) or "") for k in ("description", "evidence", "plain"))
        text += " " + " ".join(str(x) for x in f.get("missing_validation_steps") or []
                               if isinstance(x, str))
        for a in _ADDRESS.findall(text):
            v = _address_value(a)
            if v is not None and v >= 0x10000 and v not in named:
                named.append(v)
    data = _data_address(session)
    return [hex(v) for v in named if v not in located and not data(v)][:limit]


def _data_address(session: Any):
    """A test: is an address inside a section of the target that holds no code (a global
    buffer, a string table)? Only when the image map knows the sections; else nothing is."""
    try:
        from .engine import grounding as _grounding
        img = _grounding.image_map(str(getattr(session, "target_path", "") or ""),
                                   str(getattr(session, "id", "") or ""))
    except Exception:  # noqa: BLE001 - no map: no address is ruled out
        img = None
    regions = [r for r in getattr(img, "regions", ()) or () if r.kind != "header"]
    if not regions:
        return lambda _v: False
    return lambda v: any(r.start <= v < r.end and not r.executable for r in regions)


def safe_tool_label(name: Any) -> str:
    """A tool name as a frame source or a log label: the frame's own alphabet, clipped."""
    return _SAFE_NAME.sub("_", str(name or ""))[:48] or "tool"


# --------------------------------------------------------------------------- the ledger (batch 22)
#: The call-site ledger (`reforge/engine/ledger.py`): every dangerous sink call site and every
#: open HIGH/CRITICAL lead ends with an outcome. Imported by name when used, so an install (or a
#: test) without it simply shows no queue.
LEDGER_MODULE = "reforge.engine.ledger"
#: Runtime-queue items listed wherever the queue is shown (working memory, project_status, the
#: completion check, a role's brief).
QUEUE_SHOWN = 8
_ENTRY_ID = re.compile(r"C-[0-9a-f]{8}")
#: The outcomes the model may record (`settle_callsite`); "open" is where an item starts.
SETTLE_OUTCOMES = ("needs_runtime", "confirmed", "refuted", "blocked", "not_applicable")


def ledger_module() -> Any:
    """The ledger module, or None when this install has none."""
    try:
        return importlib.import_module(LEDGER_MODULE)
    except ImportError:
        return None


#: The settled outcomes: an entry that reaches one of them leaves the runtime queue for good
#: (needs_runtime puts it back on).
SETTLED_OUTCOMES = ("confirmed", "refuted", "blocked", "not_applicable")
_EMPTY_VIEW = {"total": 0, "queue": [], "queued": 0, "blocked": ""}


def read_ledger(session: Any) -> dict[str, Any]:
    """{"total": entries, "queue": [items], "queued": the queue's full length, "blocked": why
    nothing in the project can be checked at runtime now ("" when it can)}, from the ledger's
    `queue_state` and `summary`. Nothing is cached here: the ledger memoises its derivation per
    project (a hit costs well under a millisecond), but a cold read can take seconds, so a step
    reads it once off the event loop (`refresh_ledger`). Empty on any failure: a hint, never a
    reason to fail a step."""
    led = ledger_module()
    if led is None:
        return dict(_EMPTY_VIEW)
    try:
        state = led.queue_state(session) or {}
        queue = [e for e in state.get("items") or [] if isinstance(e, dict)
                 and _ENTRY_ID.fullmatch(str(e.get("id") or ""))]
        queued = max(int(state.get("total") or 0), len(queue))
        blocked = state.get("blocked") if isinstance(state.get("blocked"), str) else ""
        total = int((led.summary(session) or {}).get("total") or 0)
    except Exception as exc:  # noqa: BLE001
        log.debug("ledger not read: %s", type(exc).__name__)
        return dict(_EMPTY_VIEW)
    return {"total": max(total, queued), "queue": queue, "queued": queued, "blocked": blocked}


def refresh_ledger(session: Any) -> dict[str, Any]:
    """Read the ledger for this step (`read_ledger`) and keep it as the step's view: the menu,
    the working memory and the completion check use it. Blocking: call it off the event loop,
    once at the start of each step and after an outcome is recorded."""
    view = read_ledger(session)
    session._ledger_step = view
    return view


def drop_ledger_step(session: Any) -> None:
    """The agent loop ended: its step view is no longer current."""
    session._ledger_step = None


def _ledger_view(session: Any, fresh: bool = False) -> dict[str, Any]:
    """The step's view (`refresh_ledger`), or a fresh read when there is none or `fresh` (a
    caller mid-step, after tools may have changed the findings: off the event loop)."""
    view = None if fresh else getattr(session, "_ledger_step", None)
    return view if isinstance(view, dict) else read_ledger(session)


def runtime_queue(session: Any, fresh: bool = False) -> list[dict[str, Any]]:
    """The ledger's runtime queue (`ledger.queue_state` items): items with a well-formed id."""
    return list(_ledger_view(session, fresh)["queue"])


def queue_length(session: Any, fresh: bool = False) -> int:
    """The runtime queue's full length (0 without a ledger)."""
    return int(_ledger_view(session, fresh)["queued"])


def ledger_total(session: Any, fresh: bool = False) -> int:
    """How many entries the ledger has (0 without one)."""
    return int(_ledger_view(session, fresh)["total"])


def queue_blocked(session: Any, fresh: bool = False) -> str:
    """Why nothing in the project can be checked at runtime now (`ledger.runtime_block`, the
    ledger's fixed wording, only while the queue holds items), else ""."""
    return str(_ledger_view(session, fresh)["blocked"] or "")


def entry_outcome(session: Any, entry_id: str) -> str | None:
    """A ledger entry's effective outcome now (`ledger.entries`), None when the ledger does not
    list it or cannot say. Blocking: off the event loop."""
    led = ledger_module()
    try:
        rows = led.entries(session) if led is not None else []
    except Exception:  # noqa: BLE001 - unknown
        return None
    for e in rows or []:
        if isinstance(e, dict) and e.get("id") == entry_id:
            return str(e.get("outcome") or "") or None
    return None


def describe(item: dict[str, Any]) -> str:
    """One item in ReTrace's own words (`ledger.describe`: its id, canonical sink, address and
    finding id, never a function name); its id alone when the ledger cannot say."""
    led = ledger_module()
    try:
        text = led.describe(item) if led is not None else ""
    except Exception:  # noqa: BLE001
        text = ""
    eid = str(item.get("id") or "")
    return str(text or (eid if _ENTRY_ID.fullmatch(eid) else "an entry"))


#: ReTrace's line after the queue's ids in the working memory, by who reads it and whether the
#: project can run anything (`queue_head`).
QUEUE_HEAD_WORK = ("Check each at runtime and record what you saw, or settle it with "
                   "settle_callsite.")
QUEUE_HEAD_LEAD = "Delegate them: project_status says to which role."
QUEUE_HEAD_BLOCKED = ("Nothing in this project can be checked at runtime now (the block says "
                      "why), and ReTrace counts that for every item: do not settle them one by "
                      "one.")


def queue_head(session: Any, *, lead: bool = False) -> str:
    """ReTrace's line before the framed queue: the count and the ledger ids, nothing else. A team
    lead runs no tool on them: it delegates. Under a project block nobody settles them one by
    one: ReTrace counts the block for each."""
    view = _ledger_view(session)
    ids = [str(e["id"]) for e in view["queue"][:QUEUE_SHOWN]]
    more = view["queued"] - len(ids)
    return (f"Runtime queue: {view['queued']} ledger item(s) still need a runtime outcome ("
            + ", ".join(ids) + (f" and {more} more" if more > 0 else "") + "), listed in the "
            "block below. " + (QUEUE_HEAD_BLOCKED if view["blocked"] else QUEUE_HEAD_LEAD if lead
                               else QUEUE_HEAD_WORK))


def runtime_queue_lines(session: Any, limit: int = QUEUE_SHOWN, fresh: bool = False) -> list[str]:
    """The runtime queue as data lines, for a frame, [] when it is empty: the count, why nothing
    can run now (the ledger's fixed wording), and per item `ledger.describe`, its outcome, the
    function it is in and its reason (the target's or a model's words: framed)."""
    view = _ledger_view(session, fresh)
    queue = view["queue"]
    if not queue:
        return []
    out = [f"Runtime queue: {view['queued']} ledger item(s) that need a runtime outcome:"]
    if view["blocked"]:
        out.append(f"Blocked now: {_clip(view['blocked'], 200)}.")
    from . import runtime_inputs as _inputs
    for e in queue[:limit]:
        fn = f" in {_clip(e.get('function'), 60)}" if e.get("function") else ""
        reason = _clip(e.get("reason"), 120)
        out.append(f"- {describe(e)}: {_clip(e.get('outcome'), 16)}{fn}"
                   + (f"; {reason}" if reason else ""))
        tried = _inputs.queue_line(session, str(e["id"]))
        if tried:
            out.append(tried)             # the input sets already run for it (batch 30)
    if view["queued"] > limit:
        out.append(f"... {view['queued'] - limit} more")
    return out


def queue_block_lines(session: Any, fresh: bool = False) -> list[str]:
    """The block over the whole queue, stated once (batch 22): the count with the ids and why
    nothing can run, no per-item lines (nobody settles them one by one). [] without a block."""
    view = _ledger_view(session, fresh)
    if not (view["queue"] and view["blocked"]):
        return []
    ids = [str(e["id"]) for e in view["queue"][:QUEUE_SHOWN]]
    more = view["queued"] - len(ids)
    return [f"Runtime queue: {view['queued']} ledger item(s): " + ", ".join(ids)
            + (f" and {more} more" if more > 0 else "") + ".",
            f"Blocked now: {_clip(view['blocked'], 200)}."]
