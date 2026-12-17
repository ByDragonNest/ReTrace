"""A model's message reaches the event stream redacted, as the stored copy is (FU-C1).

A model's text can quote a secret it read in tool output. A role's result was redacted in its
report (`role_end`, the transcript's role item), but the same text had already streamed raw as
`assistant_delta` events, live and in the backlog a tab replays when it opens. The single agent's
(and the lead's) messages streamed raw too, and the transcript served them raw after a reload.

Now each model step's text is released once, when the call returns or fails, redacted whole with
the seam the role's report uses (`agent._evidence_redact`), and the transcript serves the model's
messages through the same seam. A secret split across stream chunks is masked whole.

Scripted models only: no live model call.
"""
from __future__ import annotations

import asyncio
import json

import pytest

from reforge import agent, config
from reforge.llm import ToolCall, TurnResult
from reforge.mcp_host import ToolInfo
from reforge.session import Session
from reforge.tool_registry import ToolRegistry

SECRET = "Hunter2Secret!"
TITLE = "Client-side password check"
#: The role's final message as the model streams it: the secret is split across two chunks, so
#: redacting chunk by chunk would let both halves through.
ROLE_CHUNKS = [f"Recorded '{TITLE}' from E-0001. The tester's passw",
               f"ord={SECRET[:6]}", f"{SECRET[6:]}\nNext: a dynamic trace."]
SINGLE_CHUNKS = ["Done. The login dialog compares password=", SECRET[:4], SECRET[4:],
                 " locally."]


@pytest.fixture()
def api(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from reforge.server import app
    monkeypatch.setattr(config, "WORKSPACE_DIR", tmp_path)
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    with TestClient(app) as c:
        c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
        yield c


class _Host:
    def __init__(self):
        obj = {"type": "object", "properties": {"name": {"type": "string"}}}
        self.infos = [ToolInfo("ghidra", "decompile_function", "Decompile a function.", obj)]

    def catalog(self):
        return self.infos

    @property
    def tools(self):
        return {i.qualified: i for i in self.infos}

    async def call(self, qualified, args):
        return {"is_error": False, "text": "int check(char *p){ return strcmp(p, key) == 0; }"}


class _GoneDebugger(_Host):
    """A host whose x64dbg reports no debuggee loaded."""

    def __init__(self):
        super().__init__()
        self.infos.append(ToolInfo("x64dbg", "x64dbg_state", "Debuggee state.",
                                   {"type": "object", "properties": {}}))

    async def call(self, qualified, args):
        if qualified == "x64dbg__x64dbg_state":
            return {"is_error": False, "text": json.dumps({"state": "no_debuggee",
                                                           "is_alive": False})}
        return await super().call(qualified, args)


async def _stream(delta, chunks):
    for c in chunks:
        await delta(c)
    return "".join(chunks)


class _TeamLLM:
    """The lead delegates to `static`; the role decompiles, then streams a result that quotes a
    credential."""
    available = True

    async def run(self, system, messages, tools, delta):
        if "## Your role: static" in system:
            if not any(m.get("role") == "tool" for m in messages):
                return TurnResult(tool_calls=[ToolCall("r0", "ghidra__decompile_function",
                                                       {"name": "TFORM_LOGIN"})])
            return TurnResult(text=await _stream(delta, ROLE_CHUNKS))
        if not any(m.get("role") == "tool" for m in messages):
            return TurnResult(tool_calls=[ToolCall("l1", "delegate", {
                "role": "static", "task": "Analyse TFORM_LOGIN: where is the password checked?"})])
        return TurnResult(text=await _stream(delta, ["Summary: one hypothesis from the role."]))


class _SingleLLM:
    available = True

    async def run(self, system, messages, tools, delta):
        if not any(m.get("role") == "tool" for m in messages):
            return TurnResult(tool_calls=[ToolCall("s0", "ghidra__decompile_function",
                                                   {"name": "TFORM_LOGIN"})])
        return TurnResult(text=await _stream(delta, SINGLE_CHUNKS))


def _turn(s, llm, mode, monkeypatch, *, live=False):
    """Run one turn. `live`: a tab is attached while it runs (its queue is returned); otherwise
    the events wait in the backlog a tab opening later replays."""
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    monkeypatch.setattr(agent, "get_llm", lambda route=None: llm)
    host = _Host()
    q = s.subscribe() if live else None
    asyncio.run(agent.run_turn(s, host=host, registry=ToolRegistry(host), user_text="Assess",
                               agent_mode=mode))
    return q


def _drain(q):
    out = []
    while not q.empty():
        out.append(q.get_nowait())
    return out


def _shown(events):
    """Every model message the stream carried, one per step that wrote text."""
    return [e["text"] for e in events if e["kind"] == "assistant_delta"]


def _role_window(events):
    kinds = [e["kind"] for e in events]
    return events[kinds.index("role_start") + 1:kinds.index("role_end")]


# --------------------------------------------------------------------------- team mode
@pytest.mark.parametrize("live", [True, False], ids=["live", "replayed"])
def test_a_roles_final_message_is_redacted_on_the_stream_and_in_its_report(monkeypatch, live):
    s = Session(name="team")
    q = _turn(s, _TeamLLM(), "team", monkeypatch, live=live)
    # Live: the tab attached during the turn. Replayed: a tab that opens afterwards gets the
    # backlog.
    events = _drain(q if live else s.subscribe())
    assert events and SECRET not in json.dumps(events, default=str)
    # The role's message is on the stream, inside its run block, whole (the secret was split
    # across chunks) and redacted with the seam its report uses. The scripted role writes its
    # result again when asked whether it is done: one message per step.
    shown = _shown(_role_window(events))
    assert len(shown) == 2 and shown[0] == shown[-1]
    role_text = shown[-1]
    assert "password=[REDACTED" in role_text and TITLE in role_text and "E-0001" in role_text
    assert role_text.replace("[REDACTED]", SECRET) == "".join(ROLE_CHUNKS)
    # The report: the role_end event and the stored copy the transcript is rebuilt from, the same
    # text as the stream showed.
    (end,) = [e for e in events if e["kind"] == "role_end"]
    assert end["summary"] == s.role_reports[-1]["summary"] == role_text.strip()
    from reforge import server
    (item,) = [it for it in server._transcript(s) if it["t"] == "role"]
    assert item["summary"] == end["summary"]
    assert SECRET not in json.dumps(server._transcript(s), default=str)


def test_the_text_of_a_step_reaches_the_stream_before_the_step_ends(monkeypatch):
    s = Session(name="team")
    events = _drain(_turn(s, _TeamLLM(), "team", monkeypatch, live=True))
    window = [e["kind"] for e in _role_window(events)]
    # One delta per step that wrote text, released when the call returned: before its usage
    # row and its assistant_end, as the stream always had it.
    at = [k for k, kind in enumerate(window) if kind == "assistant_delta"]
    assert len(at) == 2
    for k in at:
        assert window[k + 1:k + 3] == ["usage", "assistant_end"]


# --------------------------------------------------------------------------- single agent
def test_the_single_agents_message_is_redacted_live_and_after_a_reload(api, monkeypatch):
    from reforge.server import store

    pid = api.post("/api/projects", json={"name": "single"}).json()["id"]
    s = store.get(pid)
    events = _drain(_turn(s, _SingleLLM(), "single", monkeypatch, live=True))
    raw = "".join(SINGLE_CHUNKS)
    live = _shown(events)
    # A stored project has a fingerprint key: the credential is a keyed fingerprint, the same
    # one live and after a reload.
    assert live and live[-1] == agent._evidence_redact(raw, s)
    assert SECRET not in json.dumps(events, default=str) and "hmac:" in live[-1]
    body = api.get(f"/api/projects/{pid}").json()
    msgs = [it["text"] for it in body["transcript"] if it["t"] == "assistant"]
    assert msgs == live
    assert SECRET not in json.dumps(body["transcript"])


def test_the_external_harness_transcript_is_redacted_too(monkeypatch):
    from reforge import server

    s = Session(name="single")
    _turn(s, _SingleLLM(), "single", monkeypatch)
    for roles in (True, False):
        items = server._transcript(s, roles=roles)
        assert any(it["t"] == "assistant" and "[REDACTED" in it["text"] for it in items)
        assert SECRET not in json.dumps(items, default=str)


def test_a_call_that_fails_mid_stream_shows_what_it_wrote_redacted(monkeypatch):
    class _Broken:
        available = True

        async def run(self, system, messages, tools, delta):
            await _stream(delta, SINGLE_CHUNKS[:3])
            raise RuntimeError("connection reset")

    s = Session(name="broken")
    events = _drain(_turn(s, _Broken(), "single", monkeypatch, live=True))
    (shown,) = _shown(events)
    assert shown.startswith("Done. The login dialog compares password=[REDACTED")
    assert SECRET not in json.dumps(events, default=str)
    assert any(e["kind"] == "error" for e in events)


def test_retrace_s_own_notes_still_reach_the_stream(monkeypatch):
    """The loop's own lines (step limit, loop stop) are not model text and go out as written."""
    class _Chatty:
        available = True

        async def run(self, system, messages, tools, delta):
            n = sum(1 for m in messages if m.get("role") == "tool")
            return TurnResult(tool_calls=[ToolCall(f"c{n}", "ghidra__decompile_function",
                                                   {"name": f"FUN_{n}"})])

    monkeypatch.setattr(config, "MAX_AGENT_STEPS", 2)
    s = Session(name="steps")
    events = _drain(_turn(s, _Chatty(), "single", monkeypatch, live=True))
    assert any("step limit reached" in t for t in _shown(events))


# --------------------------------------------------------------------------- fix round
def test_a_pause_never_shows_the_models_secret_in_the_chat(monkeypatch):
    """M1: the chat message a pause writes is built from the redacted, capped reason and plan
    the pause record keeps, for both kinds of pause."""
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    for kind in ("operator_action", "process_ended"):
        s = Session(name="pause")
        s.mode = "dynamic"
        events = []

        async def emit(k, **data):
            events.append({"kind": k, **data})

        s.emit = emit
        # An exit pauses only when a debugger can be asked (batch 28): it says no debuggee.
        host = _Host() if kind == "operator_action" else _GoneDebugger()
        args = {"reason": f"log in with password={SECRET} first", "kind": kind,
                "next_plan": f"retry with api_key={SECRET} and read the compare"}
        for n in range(2):                  # an unconfirmed exit pauses on the second claim
            asyncio.run(agent._dispatch(s, host, ToolRegistry(host),
                                        ToolCall(f"w{n}", "wait_for_reload", dict(args))))
            if s.awaiting_reload:
                break
        assert s.awaiting_reload, kind
        (shown,) = _shown(events)
        assert "password=[REDACTED" in shown and "api_key=[REDACTED" in shown, shown
        assert SECRET not in json.dumps(events, default=str), kind
        (pause,) = [e for e in events if e["kind"] == "awaiting_reload"]
        assert pause["reason"] in shown and pause["next_plan"] in shown


def test_a_stopped_step_shows_nothing_after_the_stream_is_closed(monkeypatch):
    """L2: /api/stop closes the turn on the stream (stopped, done) before the cancelled task
    unwinds; the text the stopped call had streamed is dropped, so nothing follows `done`."""
    class _Slow:
        available = True

        def __init__(self):
            self.streaming = None

        async def run(self, system, messages, tools, delta):
            await _stream(delta, SINGLE_CHUNKS)
            self.streaming.set()
            await asyncio.sleep(3600)

    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    llm = _Slow()
    monkeypatch.setattr(agent, "get_llm", lambda route=None: llm)
    s = Session(name="stop")
    host = _Host()

    async def scenario():
        llm.streaming = asyncio.Event()
        q = s.subscribe()
        task = asyncio.create_task(agent.run_turn(s, host=host, registry=ToolRegistry(host),
                                                  user_text="Assess", agent_mode="single"))
        s.task = task
        await llm.streaming.wait()
        # What /api/stop does: cancel, then close the turn on the stream at once.
        task.cancel()
        await s.emit("stopped", turn_cancelled=True)
        await s.emit("done")
        with pytest.raises(asyncio.CancelledError):
            await task
        return _drain(q)

    events = asyncio.run(scenario())
    kinds = [e["kind"] for e in events]
    # No model text after the stream was closed (nor before: the stopped call's text is dropped).
    assert "assistant_delta" not in kinds, kinds
    assert "assistant_end" not in kinds[kinds.index("stopped"):], kinds
    assert SECRET not in json.dumps(events, default=str)


def test_a_message_the_redaction_fails_on_is_withheld(monkeypatch, caplog):
    """L1: the transcript never serves a message raw because its redaction raised; it serves
    and keeps a fixed placeholder, and the log names the exception class only."""
    from reforge import server

    s = Session(name="withheld")
    s.messages = [{"role": "user", "content": "Assess"},
                  {"role": "assistant", "text": f"Found password={SECRET} in the dialog."}]
    calls = []

    def boom(text, session=None):
        calls.append(1)
        raise ValueError(f"cannot handle {text}")

    monkeypatch.setattr(agent, "_evidence_redact", boom)
    with caplog.at_level("WARNING", logger="reforge"):
        items = server._transcript(s)
    (msg,) = [it for it in items if it["t"] == "assistant"]
    assert msg["text"] == server.WITHHELD_MESSAGE
    assert SECRET not in caplog.text and "ValueError" in caplog.text
    assert server._transcript(s) == items and len(calls) == 1      # the placeholder is kept


def test_a_secret_added_in_settings_is_masked_in_a_transcript_already_served(monkeypatch):
    """L3: the memo is keyed by the redaction's inputs too, so a key the analyst adds in
    settings is masked in messages served before it was added."""
    from reforge import server

    value = "Zq9rTv7Lm2Kx"
    monkeypatch.setattr(config, "LOCAL_API_KEY", "")
    s = Session(name="settings")
    s.messages = [{"role": "assistant", "text": f"The server answered {value} to the probe."}]
    (before,) = server._transcript(s)
    assert value in before["text"]
    monkeypatch.setattr(config, "LOCAL_API_KEY", value)
    (after,) = server._transcript(s)
    assert value not in after["text"] and "[REDACTED]" in after["text"]


def test_the_redacted_text_memo_is_a_bounded_lru(monkeypatch):
    """L4: at most `_REDACTED_MEMO_MAX` entries per project; the least recently served goes."""
    from reforge import server

    monkeypatch.setattr(server, "_REDACTED_MEMO_MAX", 2)
    real, calls = agent._evidence_redact, []

    def counting(text, session=None):
        calls.append(text)
        return real(text, session)

    monkeypatch.setattr(agent, "_evidence_redact", counting)
    s = Session(name="lru")
    for text in ("first", "second", "first", "third"):
        server._assistant_text(text, s)
    assert calls == ["first", "second", "third"]            # "first" was served from the memo
    assert len(s.__dict__["_redacted_memo"]) == 2
    server._assistant_text("first", s)                      # used recently: still kept
    server._assistant_text("second", s)                     # least recently used: dropped
    assert calls == ["first", "second", "third", "second"]


class _SecretArgsLLM:
    """Decompiles a function named after a credential, then tries to delegate (refused in
    single mode), then finishes."""
    available = True

    async def run(self, system, messages, tools, delta):
        done = sum(1 for m in messages if m.get("role") == "tool")
        if done == 0:
            return TurnResult(tool_calls=[ToolCall("a0", "ghidra__decompile_function",
                                                   {"name": f"password={SECRET}"})])
        if done == 1:
            return TurnResult(tool_calls=[ToolCall("a1", "delegate", {
                "role": "static", "task": f"check api_key={SECRET}"})])
        return TurnResult(text="Done.")


def test_tool_call_arguments_are_redacted_for_display_only(monkeypatch):
    """R1: the `tool_call` event and the transcript's tool card show the arguments redacted;
    the tool receives them, and the model's history keeps them, as the model wrote them."""
    from reforge import server

    received = []

    class _Recording(_Host):
        async def call(self, qualified, args):
            received.append(dict(args))
            return await super().call(qualified, args)

    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    monkeypatch.setattr(agent, "get_llm", lambda route=None: _SecretArgsLLM())
    s = Session(name="args")
    host = _Recording()
    q = s.subscribe()
    asyncio.run(agent.run_turn(s, host=host, registry=ToolRegistry(host), user_text="Assess",
                               agent_mode="single"))
    events = _drain(q)
    calls = {e["tool"]: e["args"] for e in events if e["kind"] == "tool_call"}
    assert calls["ghidra__decompile_function"]["name"].startswith("password=[REDACTED")
    assert calls["delegate"]["task"].startswith("check api_key=[REDACTED")
    assert SECRET not in json.dumps(events, default=str)
    assert received == [{"name": f"password={SECRET}"}]
    # The SPA's transcript draws the delegation as a role item, the harness's as a tool card.
    for roles in (True, False):
        items = server._transcript(s, roles=roles)
        cards = {it["tool"]: it["args"] for it in items if it["t"] == "tool"}
        assert cards["ghidra__decompile_function"]["name"].startswith("password=[REDACTED")
        delegated = (cards["delegate"] if not roles else
                     next(it for it in items if it["t"] == "role"))
        assert delegated["task"].startswith("check api_key=[REDACTED")
        assert SECRET not in json.dumps(items, default=str)
    stored = [tc["input"] for m in s.messages if m.get("role") == "assistant"
              for tc in m.get("tool_calls") or []]
    assert {"name": f"password={SECRET}"} in stored


def test_the_id_tagged_tool_call_event_carries_the_redacted_args(monkeypatch):
    """FU-C1 x FU-C2 integration: `agent._dispatch` tags the call's events with the model's call
    id, and the `tool_call` event it tags is the one whose arguments are redacted. The transcript
    card carries the same id and the same redacted arguments; the harness's card has no id."""
    from reforge import server

    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    monkeypatch.setattr(agent, "get_llm", lambda route=None: _SecretArgsLLM())
    s = Session(name="ids")
    s.persist()     # a stored project, as in the product: its fingerprint key exists from the start
    host = _Host()
    q = s.subscribe()
    asyncio.run(agent.run_turn(s, host=host, registry=ToolRegistry(host), user_text="Assess",
                               agent_mode="single"))
    events = _drain(q)
    (call,) = [e for e in events
               if e["kind"] == "tool_call" and e["tool"] == "ghidra__decompile_function"]
    assert call["tool_call_id"] == "a0"
    assert call["args"]["name"].startswith("password=[REDACTED")
    (dcall,) = [e for e in events if e["kind"] == "tool_call" and e["tool"] == "delegate"]
    assert dcall["tool_call_id"] == "a1" and dcall["args"]["task"].startswith("check api_key=[RED")
    assert SECRET not in json.dumps(events, default=str)
    (card,) = [it for it in server._transcript(s) if it["t"] == "tool"
               and it["tool"] == "ghidra__decompile_function"]
    assert card["id"] == "a0" and card["args"] == call["args"]
    harness = [it for it in server._transcript(s, roles=False, call_ids=False) if it["t"] == "tool"]
    assert harness and all("id" not in it for it in harness)
    assert all(SECRET not in json.dumps(it, default=str) for it in harness)
