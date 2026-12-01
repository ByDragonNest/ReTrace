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
  one tool result and the room kept for recent results are shares of it (`Budget`).
* Nothing changes while the full request is under half the budget.
* Past that, tool results older than the most recent ones become stubs: the frame's own opening
  and closing markers (same nonce, same evidence id) around the first line, and one line from
  ReTrace saying how much was shortened and that `read_evidence` reads it again. Results with no
  evidence id are shortened to their head. The newest results stay whole.
* User messages are never removed: the request, the role's brief and the static baseline stay.
  If the stubs are not enough, whole steps (a model turn and its results, never one without the
  other) are left out from the oldest, down to a lower mark so the cut moves in chunks.
* While anything is shortened, a working memory closes the view: step count, what was left out,
  loaded Procmon trace ids, and inside a frame the target line, attack-surface sinks, findings
  recorded so far with their evidence ids, and the pending leads. It is rebuilt every step from
  the session, never from the history.

Deterministic, no model call: an LLM summary of old turns would be an unverifiable claim. A stub
keeps its evidence id, so what a finding can cite is unchanged (`engine/intake.admit` resolves ids
against the session's evidence, which this module never touches).
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger("reforge.llm_context")

#: The estimate every size here uses (and the eval harness: `evals.adapters.request_chars`).
CHARS_PER_TOKEN = 4
#: Shares of the usable context (the context less the reply reserve).
RESULT_SHARE = 0.15     # one tool result, as framed for the model (ceiling: tool_result_max_chars)
KEEP_SHARE = 0.25       # the newest tool results, kept whole
SHAPE_FROM = 0.5        # the full request below this: the view is the history, unchanged
FIT = 0.85              # the shaped request above this: whole old steps are left out ...
REFIT = 0.7             # ... down to this, so the cut moves in chunks, not every step
#: The reply's reserve: this fraction of the context, at most `max_tokens`.
REPLY_DIVISOR = 8
#: A shortened result without an evidence id keeps this much of its head.
HEAD_CHARS = 300
#: A stub's excerpt: the first line of the data, cut to this.
STUB_LINE_CHARS = 120
#: Working memory: the findings listed (the most recent), and the frame's ceiling.
WM_FINDINGS = 12
WM_FRAME_CHARS = 2000

#: A frame as `agent.frame_untrusted` writes it: its opening and closing markers, each on a line
#: of its own. Look-alikes inside the data are defused by the frame, so the first line that
#: matches is ReTrace's.
FRAME_OPEN = re.compile(r"^\[UNTRUSTED DATA ([0-9a-f]{16}) from [^\]\n]*\]$", re.M)
_FRAME_CLOSE = r"^\[END UNTRUSTED DATA {}\]$"
_EVIDENCE_ON_MARKER = re.compile(r" — evidence (E-[0-9]{1,8})(?: —|;|\])")
_EVIDENCE_ID = re.compile(r"E-[0-9]{1,8}")
#: ReTrace's line after the frame of a result it cut (`cut_line`).
CUT_LINE = "[Cut by ReTrace at "
_TRACE_ID = re.compile(r'"trace_id":\s*"(pm-[0-9a-f]{12})"')
_SAFE_NAME = re.compile(r"[^A-Za-z0-9_.-]")


# --------------------------------------------------------------------------- budget
@dataclass(frozen=True)
class Budget:
    """The model's context in tokens, where the figure came from, and what follows from it."""
    context: int
    source: str                 # served | configured_local | configured_cloud
    reply: int
    result_ceiling: int         # tool_result_max_chars: the operator's ceiling on one result

    @property
    def usable(self) -> int:
        return max(1, self.context - self.reply)

    @property
    def result_chars(self) -> int:
        """The cap on one tool result shown to the model, in characters."""
        derived = int(self.usable * RESULT_SHARE * CHARS_PER_TOKEN)
        return max(256, min(self.result_ceiling, derived))

    @property
    def keep_chars(self) -> int:
        """Room for the newest tool results kept whole (at least one result, whatever its size)."""
        return int(self.usable * KEEP_SHARE * CHARS_PER_TOKEN)


def _int(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError, OverflowError):
        return 0


def budget_for(provider: Optional[str], llm: Any = None, cfg: Any = None) -> Optional[Budget]:
    """The budget of the model this agent calls, or None when nothing is known (no shaping).

    Local: the context the server serves when it has said (`LocalLLM.served_context`, W2-15),
    never more than `local_num_ctx` (what every request asks for); otherwise `local_num_ctx`.
    Cloud: `cloud_context_tokens`.
    """
    if cfg is None:
        from . import config as cfg
    ceiling = _int(getattr(cfg, "TOOL_RESULT_MAX_CHARS", 0)) or 6000
    max_tokens = _int(getattr(cfg, "MAX_TOKENS", 0)) or 4096
    if (provider or getattr(cfg, "LLM_PROVIDER", "")) == "local":
        context, source = _int(getattr(cfg, "LOCAL_NUM_CTX", 0)), "configured_local"
        served = 0
        probe = getattr(llm, "served_context", None) if llm is not None else None
        if callable(probe):
            try:
                served = _int((probe() or {}).get("served"))
            except Exception:  # noqa: BLE001 - the configured figure stands
                served = 0
        if served and (not context or served < context):
            context, source = served, "served"
    else:
        context, source = _int(getattr(cfg, "CLOUD_CONTEXT_TOKENS", 0)), "configured_cloud"
    if not context:
        return None
    return Budget(context=context, source=source, reply=min(max_tokens, context // REPLY_DIVISOR),
                  result_ceiling=ceiling)


def result_cap(session: Any = None) -> Optional[int]:
    """The cap on one framed tool result: the running step's budget, else the configured one."""
    from . import config
    budget = getattr(session, "_ctx_budget", None) if session is not None else None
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


# --------------------------------------------------------------------------- sizes
def _message_chars(m: Dict[str, Any]) -> int:
    n = 0
    if isinstance(m.get("content"), str):
        n += len(m["content"])
    n += len(m.get("text") or "")
    for tc in m.get("tool_calls", []) or []:
        n += len(json.dumps(tc.get("input", {}), default=str)) + len(str(tc.get("name") or ""))
    for r in m.get("results", []) or []:
        n += len(str(r.get("content") or ""))
    return n


def request_chars(system: str, messages: List[Dict[str, Any]], tools: List[Dict[str, Any]]) -> int:
    """Characters of one request: system prompt, history and tool definitions."""
    return (len(system or "") + sum(_message_chars(m) for m in messages or [])
            + len(json.dumps(tools or [], default=str)))


def tokens(chars: int) -> int:
    return chars // CHARS_PER_TOKEN


# --------------------------------------------------------------------------- frames
def _frames(content: str) -> List[Tuple[int, int, int, int, str]]:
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


def evidence_ids_in(content: str) -> List[str]:
    """Evidence ids on the opening markers of the frames in `content` (never from the data)."""
    ids = []
    for o_start, o_end, _c_start, _c_end, _nonce in _frames(content):
        m = _EVIDENCE_ON_MARKER.search(content[o_start:o_end])
        if m:
            ids.append(m.group(1))
    return ids


def _first_line(payload: str) -> str:
    for line in payload.splitlines():
        line = line.strip()
        if line:
            return line if len(line) <= STUB_LINE_CHARS else line[:STUB_LINE_CHARS] + "…"
    return ""


def stub(content: str) -> Tuple[str, List[str]]:
    """`content` shortened for an older step: (text, evidence ids it carries).

    A frame keeps its own markers; its data becomes the first line (with an evidence id) or the
    first HEAD_CHARS characters (without one). Text outside the frames is ReTrace's own (the
    parse_artifact header with its trace_id) and stays. Content with no complete frame is cut to
    its head. Returns `content` unchanged when the stub would not be shorter.
    """
    from .agent import _cut

    content = str(content or "")
    frames = _frames(content)
    ids: List[str] = []
    if not frames:
        if "[UNTRUSTED DATA" in content or len(content) <= HEAD_CHARS * 2:
            return content, ids          # an unparsed frame is never cut through
        head = _cut(content, HEAD_CHARS)
        return (f"{head}…\n[Shortened by ReTrace to save context: {len(content):,} characters.]",
                ids)
    parts: List[str] = []
    pos = 0
    for o_start, o_end, c_start, c_end, _nonce in frames:
        parts.append(content[pos:o_start])
        opening = content[o_start:o_end]
        payload = content[o_end:c_start].strip("\n")
        m = _EVIDENCE_ON_MARKER.search(opening)
        if m:
            eid = m.group(1)
            ids.append(eid)
            note = (f"[Shortened by ReTrace to save context: {len(payload):,} characters. "
                    f"read_evidence with id {eid} reads it again (offset, or grep for a line).]")
            body = _first_line(payload)
            body = body + ("\n…" if body else "…")
        else:
            note = f"[Shortened by ReTrace to save context: {len(payload):,} characters.]"
            head = _cut(payload, HEAD_CHARS)
            body = head + ("\n…" if len(head) < len(payload) else "")
        if parts[-1] and not parts[-1].endswith("\n"):
            parts.append("\n")
        parts.append(f"{note}\n{opening}\n{body}\n{content[c_start:c_end]}")
        pos = c_end
    # The cut line after a frame says where the shown part stopped; the stub's own note replaces it.
    parts.append("".join(line for line in content[pos:].splitlines(keepends=True)
                         if not line.startswith(CUT_LINE)))
    out = "".join(parts)
    return (out, ids) if len(out) < len(content) else (content, evidence_ids_in(content))


# --------------------------------------------------------------------------- the view
@dataclass
class View:
    """What one step sends: the messages, and what shaping did to them."""
    messages: List[Dict[str, Any]]
    budget: Optional[Budget]
    full_tokens: int = 0            # system + whole history + tools
    tokens: int = 0                 # system + view + tools
    shaped: bool = False
    stubbed: int = 0
    dropped_steps: int = 0
    dropped_ids: List[str] = field(default_factory=list)
    #: Some tool output the model was not shown in full (a stub, a left-out step or a cut frame):
    #: `read_evidence` is offered.
    hidden: bool = False


def _floor_key(session: Any) -> str:
    return str((getattr(session, "active_role", None) or {}).get("name") or "")


def _floor_hint(session: Any, messages: List[Dict[str, Any]]) -> int:
    hints = getattr(session, "_view_floor", None)
    if not isinstance(hints, dict):
        return 0
    entry = hints.get(_floor_key(session))
    if not entry or entry[0] != id(messages):
        return 0
    return max(0, min(int(entry[1]), len(messages)))


def _set_floor(session: Any, messages: List[Dict[str, Any]], floor: int) -> None:
    try:
        hints = getattr(session, "_view_floor", None)
        if not isinstance(hints, dict):
            hints = {}
            session._view_floor = hints
        hints[_floor_key(session)] = (id(messages), floor)
    except AttributeError:
        pass


def reset_floor(session: Any, key: str = "") -> None:
    """Forget where the view's cut was for one agent (a role starting a new thread)."""
    hints = getattr(session, "_view_floor", None)
    if isinstance(hints, dict):
        hints.pop(key, None)


def shape(session: Any, messages: List[Dict[str, Any]], *, system: str,
          tools: List[Dict[str, Any]], budget: Optional[Budget], step: int = 0,
          max_steps: int = 0) -> View:
    """The view of `messages` this step sends (module docstring). Never mutates `messages`."""
    fixed = len(system or "") + len(json.dumps(tools or [], default=str))
    full = fixed + sum(_message_chars(m) for m in messages)
    cut_shown = any(CUT_LINE in str(r.get("content") or "")
                    for m in messages for r in m.get("results", []) or [])
    view = View(messages=messages, budget=budget, full_tokens=tokens(full), tokens=tokens(full),
                hidden=cut_shown)
    if budget is None or tokens(full) <= SHAPE_FROM * budget.usable:
        return view

    # 1. Older tool results become stubs; the newest stay whole (at least one).
    slots = [(i, j) for i, m in enumerate(messages) if m.get("role") == "tool"
             for j, _r in enumerate(m.get("results", []) or [])]
    keep, room = set(), budget.keep_chars
    for i, j in reversed(slots):
        size = len(str(messages[i]["results"][j].get("content") or ""))
        if keep and size > room:
            break
        keep.add((i, j))
        room -= size
    out = list(messages)
    stubbed = 0
    for i, j in slots:
        if (i, j) in keep:
            continue
        r = messages[i]["results"][j]
        text = stub(str(r.get("content") or ""))[0]
        if text == r.get("content"):
            continue
        if out[i] is messages[i]:
            out[i] = {**messages[i], "results": list(messages[i]["results"])}
        out[i]["results"][j] = {**r, "content": text}
        stubbed += 1
    view.messages, view.stubbed = out, stubbed
    view.hidden = view.hidden or stubbed > 0

    # 2. Still too large: leave out whole steps, oldest first, user messages always kept.
    first_kept = min((i for i, _j in keep), default=len(out))
    while first_kept > 0 and out[first_kept - 1].get("role") == "assistant":
        first_kept -= 1                       # the kept results' own model turn
    floor = _floor_hint(session, messages)

    def assemble(at: int):
        kept = [m for k, m in enumerate(out) if k >= at or m.get("role") == "user"]
        return kept, fixed + sum(_message_chars(m) for m in kept)

    kept, size = assemble(floor)
    wm_room = WM_FRAME_CHARS + 600
    if tokens(size + wm_room) > FIT * budget.usable:
        while floor < first_kept and tokens(size + wm_room) > REFIT * budget.usable:
            floor += 1
            while floor < first_kept and out[floor].get("role") == "tool":
                floor += 1                   # never a result without its model turn
            kept, size = assemble(floor)
    while floor < len(out) and out[floor].get("role") == "tool":
        floor += 1                           # a stale hint must not orphan a result either
        kept, size = assemble(floor)
    _set_floor(session, messages, floor)
    dropped = [m for k, m in enumerate(out[:floor]) if m.get("role") != "user"]
    if dropped:
        known = {str(e.get("id")) for e in getattr(session, "evidence", None) or []}
        ids: List[str] = []
        for m in messages[:floor]:
            for r in m.get("results", []) or []:
                ids.extend(e for e in evidence_ids_in(str(r.get("content") or ""))
                           if e in known and e not in ids)
        view.dropped_steps = sum(1 for m in dropped if m.get("role") == "assistant")
        view.dropped_ids = ids
        view.hidden = True
    view.messages = kept
    if not stubbed and not dropped:
        view.tokens = tokens(size)
        return view                          # nothing was shortened: no working memory either
    view.shaped = True
    wm = working_memory(session, view, step=step, max_steps=max_steps)
    view.messages = kept + [{"role": "user", "content": wm}]
    view.tokens = tokens(size + len(wm))
    if view.tokens > FIT * budget.usable:
        log.warning("context view still at %d tokens of %d usable after shaping",
                    view.tokens, budget.usable)
    return view


# --------------------------------------------------------------------------- working memory
WM_HEAD = ("[ReTrace working memory, rebuilt every step from the project because older tool "
           "results above were shortened to save context. Your task is still the request at "
           "the start of this conversation.]")


def trace_ids(session: Any) -> List[str]:
    """Procmon trace ids loaded in this project, read from the load results' evidence."""
    out: List[str] = []
    for e in getattr(session, "evidence", None) or []:
        if not str(e.get("tool_name") or "").endswith("procmon_load_xml"):
            continue
        m = _TRACE_ID.search(str(e.get("raw_excerpt") or ""))
        if m and m.group(1) not in out:
            out.append(m.group(1))
    return out


def _clip(value: Any, n: int) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= n else text[:n] + "…"


def working_memory(session: Any, view: View, *, step: int = 0, max_steps: int = 0) -> str:
    """The working memory message: ReTrace's own lines outside the frame (counts, ids in ReTrace's
    format), what the target or a model wrote (file name, sinks, finding titles) inside it."""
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
    if view.dropped_ids:
        shown = view.dropped_ids[-24:]
        lines.append("Evidence from the steps not shown (read_evidence reads any of them): "
                     + ", ".join(shown) + (" and earlier ones" if len(view.dropped_ids) > 24
                                           else "") + ".")
    traces = trace_ids(session)
    if traces:
        lines.append("Procmon traces loaded: " + ", ".join(f"trace_id={t}" for t in traces)
                     + " (pass it to every procmon tool).")
    leads = len(getattr(session, "leads", None) or [])
    if leads:
        lines.append(f"Leads awaiting review: {leads} (review_leads lists them).")

    data: List[str] = []
    prof = getattr(session, "target_profile", None) or {}
    if prof:
        mitig = [m for m in (prof.get("mitigations") or []) if isinstance(m, dict)]
        missing = [str(m.get("name")) for m in mitig if m.get("present") is False and m.get("name")]
        data.append(f"Target: {_clip(prof.get('file'), 80)} ({_clip(prof.get('format'), 20)} "
                    f"{_clip(prof.get('arch'), 20)})"
                    + (f"; missing mitigations: {_clip(', '.join(missing), 160)}" if missing else ""))
    surf = getattr(session, "attack_surface", None) or {}
    sinks = surf.get("sinks") if isinstance(surf, dict) else None
    if isinstance(sinks, dict) and sinks:
        data.append("Sinks to trace: " + _clip("; ".join(
            f"{k}: {', '.join(str(x) for x in (v or [])[:4])}" for k, v in list(sinks.items())[:8]),
            400))
    findings = list(getattr(session, "findings", None) or [])
    if findings:
        data.append(f"Findings recorded ({len(findings)}"
                    + (f", the latest {WM_FINDINGS}" if len(findings) > WM_FINDINGS else "") + "):")
        for f in findings[-WM_FINDINGS:]:
            refs = [r for r in (f.get("evidence_refs") or []) if isinstance(r, str)
                    and _EVIDENCE_ID.fullmatch(r)]
            data.append(f"- [{_clip(f.get('status'), 24)}/{_clip(f.get('severity'), 10)}] "
                        f"{_clip(f.get('title'), 90)} @ {_clip(f.get('location'), 60)}"
                        + (f"; cites {', '.join(refs[:6])}" if refs else "; cites no evidence"))
    else:
        lines.append("No finding recorded yet.")
    if not data:
        return "\n".join(lines)
    return "\n".join(lines) + frame_untrusted("working_memory", "\n".join(data),
                                              max_chars=WM_FRAME_CHARS, session=session)


def safe_tool_label(name: Any) -> str:
    """A tool name as a frame source or a log label: the frame's own alphabet, clipped."""
    return _SAFE_NAME.sub("_", str(name or ""))[:48] or "tool"
