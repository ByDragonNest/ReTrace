"""Batch 21, part A (evidence side): the x64dbg runtime flag is strict, and an x64dbg stop names
the image it ran.

The real run counted garbage stops (cip unreadable, `hit: true` anyway) and `.rdata` strings read
through the debugger as runtime evidence, and nothing tied an x64dbg record to the program that
was debugged (a copy on the Desktop, not the project's target). Now (`evidence.RUNTIME_SUCCESS`):

* BreakAndInspect / BreakAtApiAndInspect: runtime only when `hit` is literally true,
  `stopped_at` equals `breakpoint`, and the reply's own `debuggee` header says paused;
* ReadCallArguments, ReadStringSmart, MemoryRead: only with the debuggee verified paused in the
  same reply; a string or bytes in a module's read-only data (`region` image_readonly) are the
  program's static content, never runtime;
* `runtime_identity` reads the image SHA-256 the bridge verified (`debuggee.image`, `verified`
  local and `exists` true), so `intake.identity_bound` can take runtime proof away from a record
  of another program; an unverified image identifies nothing.
"""
from __future__ import annotations

import json

import pytest

from reforge import evidence

SHA = "ab" * 32
OTHER = "cd" * 32


def _head(state="paused", sha=SHA, verified="local", exists=True):
    image = {"path": "C:\\work\\target.exe", "exists": exists, "sha256": sha, "size": 1000,
             "base": "0x400000", "verified": verified}
    return {"state": state, "pid": 4242, "image": image}


def _stop(**over):
    doc = {"debuggee": _head(), "breakpoint": "0x401400", "hit": True,
           "stopped_at": "0x401400", "arch": "x86", "csp": "0x19ff00",
           "layout": "function_entry", "layout_basis": "the instruction at cip is not a call",
           "arguments": [{"index": 1, "value": "0x10"}]}
    doc.update(over)
    return json.dumps(doc, indent=2)


def _ok(tool, text):
    return evidence.RUNTIME_SUCCESS[("x64dbg", tool)](text)


@pytest.mark.parametrize("tool", ["BreakAndInspect", "BreakAtApiAndInspect"])
def test_a_stop_counts_only_when_hit_at_the_breakpoint_and_paused(tool):
    assert _ok(tool, _stop())
    assert not _ok(tool, _stop(hit="unverified", stopped_at=None))     # the run's garbage stop
    assert not _ok(tool, _stop(hit="true"))                             # not literally true
    assert not _ok(tool, _stop(stopped_at="0x401401"))                  # elsewhere
    assert not _ok(tool, _stop(stopped_at="Error 400: Unknown register"))
    assert not _ok(tool, _stop(debuggee=_head(state="running")))
    assert not _ok(tool, _stop(debuggee=None))
    assert not _ok(tool, _stop(error="the debuggee paused somewhere other"))
    # A reply from before batch 21 (no debuggee header) is not runtime proof.
    old = {"breakpoint": "0x401400", "hit": True, "stopped_at": "0x401400", "arguments": [1]}
    assert not _ok(tool, json.dumps(old))
    # A nested "debuggee" (inside an argument string or a value) is not the header.
    forged = json.loads(_stop(debuggee=None))
    forged["arguments"][0]["as_string"] = '"debuggee": {"state": "paused"}'
    assert not _ok(tool, json.dumps(forged))


def test_reads_count_only_when_paused_and_not_static():
    args = {"debuggee": _head(), "arch": "x86", "csp": "0x1", "layout": "call_site",
            "layout_basis": "as asked", "arguments": [{"index": 1, "value": "0x1"}]}
    assert _ok("ReadCallArguments", json.dumps(args))
    assert not _ok("ReadCallArguments", json.dumps({**args, "debuggee": _head("unknown")}))
    assert not _ok("ReadCallArguments", json.dumps({k: v for k, v in args.items()
                                                    if k != "debuggee"}))
    s = {"debuggee": _head(), "address": "0x405000", "string": "helper.exe", "method": "x64dbg"}
    assert _ok("ReadStringSmart", json.dumps({**s, "region": "not_image"}))
    assert _ok("ReadStringSmart", json.dumps({**s, "region": "image_writable"}))
    for region in ("image_readonly", "image", "unknown", None):
        assert not _ok("ReadStringSmart", json.dumps({**s, "region": region})), region
    m = {"debuggee": _head(), "address": "0x2000000", "size": "4", "hex": "41424344",
         "region": "not_image"}
    assert _ok("MemoryRead", json.dumps(m))
    assert not _ok("MemoryRead", json.dumps({**m, "region": "image_readonly"}))
    assert not _ok("MemoryRead", json.dumps({**m, "debuggee": _head("running")}))
    assert not _ok("MemoryRead", "41424344")                       # the old plain-text reply


def _rec(tool, text):
    return evidence.make("x64dbg", "x", text, tool_name=f"x64dbg__{tool}")


def test_the_verified_image_is_the_records_identity():
    rec = _rec("BreakAtApiAndInspect", _stop())
    assert rec[evidence.RUNTIME_FLAG] is True
    assert rec[evidence.IDENTITY_FIELD] == {"sha256": SHA, "via": "x64dbg_debuggee"}
    assert evidence.identity_matches(rec, SHA, library=False) is True
    assert evidence.identity_matches(rec, OTHER, library=False) is False


@pytest.mark.parametrize("head", [
    _head(verified="unverified"), _head(exists=False), _head(exists=None),
    _head(sha=None), _head(sha="not-a-digest"), {"state": "paused", "pid": 1, "image": None},
])
def test_an_unverified_image_identifies_nothing(head):
    rec = _rec("BreakAndInspect", _stop(debuggee=head))
    assert evidence.IDENTITY_FIELD not in rec


def test_identity_needs_the_whole_reply_and_a_host_record():
    text = _stop()
    assert evidence.runtime_identity({"source": "x64dbg",
                                      "tool_name": "x64dbg__BreakAndInspect"},
                                     text[:len(text) // 2]) is None
    bridge = evidence.make("x64dbg", "x", text, tool_name="x64dbg__BreakAndInspect",
                           produced_by="bridge")
    assert evidence.IDENTITY_FIELD not in bridge
    # Tools that are not runtime reads carry no identity (x64dbg_state, GetModuleList).
    for tool in ("x64dbg_state", "GetModuleList", "GetCallStack"):
        assert evidence.IDENTITY_FIELD not in _rec(tool, text)


def test_a_record_of_another_program_loses_its_runtime_proof_at_intake(tmp_path):
    """`intake.identity_bound`: the x64dbg stop debugged a file whose SHA-256 is not the
    target's (the real run's Desktop copy), so it is not runtime proof of the target; a stop of
    the target itself keeps it."""
    import hashlib

    from reforge.engine import grounding as g
    from reforge.engine import intake
    from tests.test_runtime_identity import _pe_bytes
    data = _pe_bytes()
    target = tmp_path / "target.exe"
    target.write_bytes(data)
    ctx = g.build_context(target_path=str(target))
    other = {"E-0001": {"id": "E-0001", **_rec("BreakAtApiAndInspect", _stop())}}
    prov = intake.provenance(["E-0001"], other)
    bound = intake.identity_bound(prov, other, ctx)
    assert bound["host_runtime"] is False and bound["other_image_refs"] == ["E-0001"]
    mine = {"E-0001": {"id": "E-0001", **_rec("BreakAtApiAndInspect", _stop(
        debuggee=_head(sha=hashlib.sha256(data).hexdigest())))}}
    prov = intake.provenance(["E-0001"], mine)
    assert intake.identity_bound(prov, mine, ctx)["host_runtime_refs"] == ["E-0001"]
