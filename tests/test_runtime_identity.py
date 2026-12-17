"""Batch 18, P1-1: runtime proof taken from another program is not CONFIRMED_DYNAMIC.

The Frida server writes the identity of the image it verified and ran (`instrumented:` on line 1,
ahead of the title the model's API names go into and of anything the target wrote; a fixed-size
line: its SHA-256 and whether the project's target is among the loaded modules); the fuzz server
writes the digest of the file triage ran (`sha256:` right after `target:`), equal to the one the
host's per-call record approved. `evidence.runtime_identity` reads them from those fixed positions
only, when the host creates the record, and stores `runtime_identity` on it.

`intake.identity_bound` takes the runtime proof away from the cited host runtime records whose
identity is another program's. When EVERY cited host runtime record carries an identity and none is
the target's, CONFIRMED_DYNAMIC is stored as CONFIRMED_STATIC with a fixed-wording note (LLM
authority) or capped by the gate (deterministic authority). A record without an identity keeps the
name rule; nothing is ever raised.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import types
from pathlib import Path

import pytest

from benchmarks import synth
from reforge import config, evidence
from reforge.engine import adapter, intake
from reforge.engine import grounding as g
from reforge.engine import status as st

pytest.importorskip("mcp.server.fastmcp")

ROOT = Path(__file__).resolve().parent.parent
SERVERS = ROOT / "servers"
_CODE, _RDATA = 0x60000020, 0x40000040
IMPORTS = {"kernel32.dll": ["CreateFileW", "ReadFile", "CreateProcessW"],
           "msvcrt.dll": ["memcpy", "strcpy"]}
OTHER = hashlib.sha256(b"another program").hexdigest()
HOST_EXE = hashlib.sha256(b"rundll32-like host").hexdigest()


def _load(filename: str, name: str):
    sys.path.insert(0, str(SERVERS))
    spec = importlib.util.spec_from_file_location(name, str(SERVERS / filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FRIDA = _load("frida_mcp.py", "frida_srv_b18_identity")


def _pe_bytes(*, dll: bool = False, salt: bytes = b"") -> bytes:
    data = bytearray(synth.build_pe(synth.PESpec(
        dll_characteristics=synth.FULLY_HARDENED, imports=IMPORTS,
        sections=[synth.Section(".text", b"\x90" * 0x600, _CODE),
                  synth.Section(".rdata", b"Ready\x00" + salt, _RDATA)])))
    if dll:
        at = struct.unpack_from("<I", data, 0x3C)[0] + 4 + 18
        struct.pack_into("<H", data, at, struct.unpack_from("<H", data, at)[0] | 0x2000)
    return bytes(data)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------- outputs
def _frida_out(sha: str, *, name: str = "billing.exe", modules=None, checked: str = "all",
               value: str = "cmd.exe /c dir", ident: bool = True) -> str:
    """A trace as the real server renders it (`frida_mcp._format`)."""
    result = {"meta": [{"_meta": "hooked", "api": "CreateProcessW"}],
              "events": [{"api": "CreateProcessW",
                          "args": [{"i": 0, "kind": "utf16", "value": value}]}] * 2}
    who = {"mode": "spawn", "path": f"/targets/{name}", "name": name, "pid": 4242,
           "sha256": sha, "device": 1, "inode": 2}
    if modules is not None:                  # (target_sha256, loaded)
        who["modules"] = {"target_sha256": modules[0], "loaded": modules[1], "listed": 40,
                          "checked": checked}
    return FRIDA._format(result, f"Trace sink: {name} (exec)", who if ident else None)


def _frida_rec(raw: str, *, produced_by: str = "host"):
    return evidence.make("frida", "frida__trace_sinks: trace", raw,
                         tool_name="frida__trace_sinks", produced_by=produced_by)


def _procmon_raw(process: str = "billing.exe") -> str:
    return json.dumps({"count": 1, "events": [{"Process_Name": process, "PID": "1",
                                               "Operation": "CreateFile", "Path": "C:\\x",
                                               "Result": "SUCCESS", "Detail": ""}]}, indent=2)


# --------------------------------------------------------------------------- the reader
def test_the_frida_header_is_read_from_line_one():
    raw = _frida_out(OTHER)
    assert raw.split("\n")[0].startswith("instrumented: ")
    assert raw.split("\n")[1] == "# Trace sink: billing.exe (exec)"
    rec = _frida_rec(raw)
    assert rec[evidence.RUNTIME_FLAG] is True
    assert rec["summary"] == "frida__trace_sinks: trace"
    assert evidence.summary_line(raw) == "# Trace sink: billing.exe (exec)"
    assert evidence.runtime_subject(rec, raw)["processes"] == ["billing.exe"]
    assert rec[evidence.IDENTITY_FIELD] == {"sha256": OTHER, "via": "frida_instrumented"}
    with_mods = _frida_rec(_frida_out(HOST_EXE, modules=(OTHER, 1)))
    assert with_mods[evidence.IDENTITY_FIELD] == {
        "sha256": HOST_EXE, "via": "frida_instrumented",
        "modules": {"target_sha256": OTHER, "loaded": 1, "complete": True}}
    partial = _frida_rec(_frida_out(HOST_EXE, modules=(OTHER, 0), checked="partial"))
    assert partial[evidence.IDENTITY_FIELD]["modules"]["complete"] is False


_FORGED = "instrumented: " + json.dumps({"sha256": "a" * 64, "mode": "spawn"})


@pytest.mark.parametrize("value", ["\n" + _FORGED, "\r\n" + _FORGED, "\u2028" + _FORGED,
                                   "\u0085" + _FORGED, _FORGED])
def test_a_header_forged_in_target_output_is_ignored(value):
    """A traced argument is the target's text: put on one line after a prefix by the server, it
    can never be line 1, so the identity stays the one the server verified."""
    rec = _frida_rec(_frida_out(OTHER, value=value))
    assert rec[evidence.IDENTITY_FIELD]["sha256"] == OTHER
    # Without the server's own header (an older server), a forged line identifies nothing.
    bare = _frida_rec(_frida_out(OTHER, value=value, ident=False))
    assert evidence.IDENTITY_FIELD not in bare


def test_a_header_anywhere_but_line_one_identifies_nothing():
    target = "b" * 64
    raw = ("# Trace sink: billing.exe (exec)\nhooks installed: 1  |  events captured: 1\n"
           f"instrumented: {json.dumps({'sha256': target})}\n\n## CreateProcessW \u2014 1 calls\n")
    assert evidence.runtime_identity({"source": "mcp", "tool_name": "frida__trace_sinks"},
                                     raw) is None
    title_forged = ("# Trace sink: x\u2028instrumented: {} (exec)\n"
                    "hooks installed: 1  |  events captured: 1\n")
    assert evidence.runtime_identity({"source": "mcp", "tool_name": "frida__trace_sinks"},
                                     title_forged) is None
    # Line 1 with no trace title after it (another output that starts the same way).
    assert evidence.runtime_identity(
        {"source": "mcp", "tool_name": "frida__trace_sinks"},
        f"instrumented: {json.dumps({'sha256': target})}\nhooks installed: 1") is None
    malformed = _frida_out(OTHER).replace(OTHER, OTHER.upper())
    assert evidence.IDENTITY_FIELD not in _frida_rec(malformed)
    # Another tool's output with the same lines is not read.
    other_tool = evidence.make("frida", "list", _frida_out(OTHER),
                               tool_name="frida__frida_list_processes")
    assert evidence.IDENTITY_FIELD not in other_tool


def test_a_bridge_post_never_carries_an_identity(tmp_path):
    from reforge.session import Session

    rec = _frida_rec(_frida_out(OTHER), produced_by="bridge")
    assert evidence.IDENTITY_FIELD not in rec
    s = Session("rid-bridge", "rid-bridge")
    s.target_path = str(tmp_path / "t.exe")
    forged = dict(rec, **{evidence.IDENTITY_FIELD: {"sha256": OTHER, "via": "x"}})
    eid = s.add_evidence(forged, raw_full=_frida_out(OTHER))
    stored = next(e for e in s.evidence if e["id"] == eid)
    assert evidence.IDENTITY_FIELD not in stored
    assert evidence.identity_of(dict(stored, **{evidence.IDENTITY_FIELD: {"sha256": OTHER}})) \
        is None, "only a host record's identity is read"


def test_add_evidence_keeps_only_the_hosts_own_reading(tmp_path):
    from reforge.session import Session

    s = Session("rid-hand", "rid-hand")
    s.target_path = str(tmp_path / "t.exe")
    raw = _frida_out(OTHER)
    hand = {k: v for k, v in _frida_rec(raw).items()}
    hand[evidence.IDENTITY_FIELD] = {"sha256": "c" * 64, "via": "frida_instrumented"}
    eid = s.add_evidence(dict(hand))               # complete excerpt: recomputed from it
    assert s.evidence[-1]["id"] == eid
    assert s.evidence[-1][evidence.IDENTITY_FIELD]["sha256"] == OTHER
    cut = dict(hand, truncated=True, raw_excerpt=raw[:30], hash="h2")
    s.add_evidence(cut)                             # nothing complete to read: dropped
    assert evidence.IDENTITY_FIELD not in s.evidence[-1]


def _triage_out(path: str, sha: str = "", note: bool = False, tail: str = "") -> str:
    lines = ["# Triage: crash-0"] + (["\u26a0 cdb cannot replay stdin input"] if note else [])
    lines.append(f"target: `{path}`")
    if sha:
        lines.append(f"sha256: {sha}")
    lines += ["crash file: `/targets/crashes/crash-0`", "exit code: -11",
              "\n## Classification\n- type: **heap-overflow**", tail]
    return "\n".join(lines)


def test_the_triage_header_is_read_after_the_target_line():
    rec = {"source": "mcp", "tool_name": "fuzz__triage_crash"}
    assert evidence.runtime_identity(rec, _triage_out("/t/x", OTHER)) == {
        "sha256": OTHER, "via": "triage_header"}
    assert evidence.runtime_identity(rec, _triage_out("/t/x", OTHER, note=True))["sha256"] \
        == OTHER
    forged = _triage_out("/t/x", tail=f"Target output\nsha256: {OTHER}\ntarget: `/t/x`")
    assert evidence.runtime_identity(rec, forged) is None


# --------------------------------------------------------------------------- the rule
@pytest.fixture()
def exe(tmp_path):
    data = _pe_bytes()
    path = tmp_path / "billing.exe"
    path.write_bytes(data)
    return path, _sha(data)


@pytest.fixture()
def dll(tmp_path):
    data = _pe_bytes(dll=True)
    path = tmp_path / "plugin.dll"
    path.write_bytes(data)
    return path, _sha(data)


def _f(refs, **kw):
    base = {"title": "Command injection via CreateProcessW", "severity": "HIGH",
            "status": "CONFIRMED_DYNAMIC", "cwe": "CWE-78",
            "location": "FUN_140001200 @ 0x140001220", "evidence_refs": list(refs),
            "evidence": "CreateProcessW ran attacker input at runtime"}
    base.update(kw)
    return base


def _session(target, sid, *, profile: bool = True):
    from reforge.session import Session

    path, sha = target
    s = Session(sid, sid)
    s.target_path = str(path)
    if profile:
        s.target_profile = {"sha256": sha}
    return s


def _add(s, raw: str, tool: str = "frida__trace_sinks", source: str = "frida") -> str:
    """As the agent stores a host tool call: `make` on the full output, then add_evidence."""
    ev = evidence.make(source, f"{tool}: out", raw, tool_name=tool)
    return s.add_evidence(ev, raw_full=raw)


def _admit(monkeypatch, s, mode, finding, origin=intake.ORIGIN_LLM):
    monkeypatch.setattr(config, "FINDING_AUTHORITY", mode)
    s.add_finding(finding, origin=origin, tool="llm" if origin == intake.ORIGIN_LLM else "")
    return s.findings[-1]


MODES = ["llm", "deterministic"]


@pytest.mark.parametrize("mode", MODES)
def test_another_programs_trace_caps_a_dynamic_claim(monkeypatch, exe, mode):
    s = _session(exe, f"rid-mis-{mode}")
    eid = _add(s, _frida_out(OTHER))
    f = _admit(monkeypatch, s, mode, _f([eid]))
    assert f["status"] != st.CONFIRMED_DYNAMIC
    reason = f"{adapter.OTHER_IMAGE_RUNTIME} ({eid})"
    if mode == "llm":
        assert f["status"] == st.CONFIRMED_STATIC
        assert f["status_capped_note"] == (
            f"declared {st.CONFIRMED_DYNAMIC}, stored as {st.CONFIRMED_STATIC}: {reason}")
    else:
        assert reason in f["deterministic_review"]["reasons"]
        assert reason in f["status_capped_note"]
    # The report and the validator compute the same verdict (rule 6).
    view = intake.engine_review(_f([eid]) | {"origin": intake.ORIGIN_LLM},
                                known_evidence=s.evidence, grounding=s.grounding_context())
    assert view["status"] == f["status"]
    check = next(c for c in f["deterministic_review"]["grounding"]
                 if c["check"] == g.RUNTIME_RELEVANT)
    assert check["ok"] is None and "ran another program" in check["detail"]


@pytest.mark.parametrize("mode", MODES)
def test_the_targets_own_trace_keeps_a_dynamic_claim(monkeypatch, exe, mode):
    s = _session(exe, f"rid-match-{mode}")
    eid = _add(s, _frida_out(exe[1], name="renamed-copy.exe"))
    f = _admit(monkeypatch, s, mode, _f([eid]))
    assert f["status"] == st.CONFIRMED_DYNAMIC
    assert "status_capped_note" not in f
    check = next(c for c in f["deterministic_review"]["grounding"]
                 if c["check"] == g.RUNTIME_RELEVANT)
    assert check["ok"] is True
    assert check["detail"] == f"{eid} ran an image whose verified SHA-256 is the target's"


@pytest.mark.parametrize("mode", MODES)
def test_the_target_digest_is_read_from_the_file_without_a_profile(monkeypatch, exe, mode):
    s = _session(exe, f"rid-file-{mode}", profile=False)
    mismatch = _add(s, _frida_out(OTHER))
    assert _admit(monkeypatch, s, mode, _f([mismatch]))["status"] != st.CONFIRMED_DYNAMIC
    s2 = _session(exe, f"rid-file2-{mode}", profile=False)
    match = _add(s2, _frida_out(exe[1]))
    assert _admit(monkeypatch, s2, mode, _f([match]))["status"] == st.CONFIRMED_DYNAMIC


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("second", ["match", "no_identity", "procmon"])
def test_one_record_that_is_not_another_programs_keeps_the_claim(monkeypatch, exe, mode,
                                                                  second):
    s = _session(exe, f"rid-mixed-{mode}-{second}")
    other = _add(s, _frida_out(OTHER))
    if second == "match":
        keep = _add(s, _frida_out(exe[1]))
    elif second == "no_identity":
        keep = _add(s, _frida_out(exe[1], ident=False))
    else:
        keep = _add(s, _procmon_raw(), tool="procmon__procmon_query_events", source="procmon")
    f = _admit(monkeypatch, s, mode, _f([other, keep]))
    assert f["status"] == st.CONFIRMED_DYNAMIC
    assert "status_capped_note" not in f
    prov = intake.identity_bound(intake.provenance([other, keep], evidence.index(s.evidence)),
                                 evidence.index(s.evidence), s.grounding_context())
    assert prov["host_runtime_refs"] == [keep] and prov["other_image_refs"] == [other]


@pytest.mark.parametrize("mode", MODES)
def test_a_record_without_an_identity_keeps_todays_rule(monkeypatch, exe, mode):
    s = _session(exe, f"rid-none-{mode}")
    eid = _add(s, _frida_out(OTHER, name="svchost.exe", ident=False))
    pm = _add(s, _procmon_raw("explorer.exe"), tool="procmon__procmon_query_events",
              source="procmon")
    f = _admit(monkeypatch, s, mode, _f([eid, pm]))
    assert f["status"] == st.CONFIRMED_DYNAMIC
    check = next(c for c in f["deterministic_review"]["grounding"]
                 if c["check"] == g.RUNTIME_RELEVANT)
    # Tied as before, by the sink it hooked; nothing is said about another program.
    assert check["ok"] is True and "ran another program" not in check["detail"]
    for rec in s.evidence:
        assert evidence.IDENTITY_FIELD not in rec


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("loaded, checked, kept", [
    (1, "all", True),                       # a loaded module has the target's SHA-256
    (0, "all", False),                      # every module checked: the library was not loaded
    (0, "partial", True),                   # not all checked: not ruled out
    (None, "all", True),                    # no module check: the host's hash says nothing
])
def test_a_library_inside_a_host_process(monkeypatch, dll, mode, loaded, checked, kept):
    s = _session(dll, f"rid-dll-{mode}-{checked}-{loaded}")
    mods = None if loaded is None else (dll[1], loaded)
    eid = _add(s, _frida_out(HOST_EXE, name="host.exe", modules=mods, checked=checked))
    f = _admit(monkeypatch, s, mode, _f([eid], location="plugin.dll"))
    if kept:
        assert f["status"] == st.CONFIRMED_DYNAMIC, f.get("status_capped_note")
    else:
        assert f["status"] != st.CONFIRMED_DYNAMIC
        assert f"{adapter.OTHER_IMAGE_RUNTIME} ({eid})" in f["status_capped_note"]


def _ident(loaded=None, complete=True, against=None, main=HOST_EXE):
    ident = {"sha256": main, "via": "frida_instrumented"}
    if loaded is not None:
        ident["modules"] = {"target_sha256": against, "loaded": loaded, "complete": complete}
    return {"produced_by": "host", evidence.IDENTITY_FIELD: ident}


def test_a_module_match_counts_for_any_kind_of_target():
    """Review fix: an ELF library with an interpreter (libc.so.6, Qt's) reads as an executable
    or as unknown; the main image is listed among the modules too, so a module with the
    target's SHA-256 ties the trace whatever the target's kind."""
    want = OTHER
    for library in (False, True, None):
        assert evidence.identity_matches(_ident(1, against=want), want, library) is True
    # Compared against another digest (the target changed since): no decision from it.
    assert evidence.identity_matches(_ident(0, against=HOST_EXE), want, None) is None
    assert evidence.identity_matches(_ident(0, against=want), want, None) is False
    assert evidence.identity_matches(_ident(0, False, against=want), want, None) is None
    assert evidence.identity_matches(_ident(), want, None) is None, "kind unknown: not decided"
    assert evidence.identity_matches(_ident(), want, False) is False
    assert evidence.identity_matches(_ident(), "", False) is None


def test_a_macho_mismatch_is_no_identity():
    """Review fix (option B): `codesign -s -` changes a Mach-O's SHA-256, and macOS needs it to
    run or instrument a copy; a mismatch on a Mach-O target proves nothing, a match still ties."""
    want = OTHER
    assert evidence.identity_matches(_ident(), want, False, macho=True) is None
    assert evidence.identity_matches(_ident(0, against=want), want, True, macho=True) is None
    assert evidence.identity_matches(_ident(main=want), want, False, macho=True) is True
    assert evidence.identity_matches(_ident(1, against=want), want, True, macho=True) is True


@pytest.mark.parametrize("mode", MODES)
def test_a_status_is_never_raised(monkeypatch, exe, mode):
    s = _session(exe, f"rid-raise-{mode}")
    eid = _add(s, _frida_out(exe[1]))
    f = _admit(monkeypatch, s, mode, _f([eid], status="HYPOTHESIS"))
    assert f["status"] == st.HYPOTHESIS
    s2 = _session(exe, f"rid-raise2-{mode}")
    other = _add(s2, _frida_out(OTHER))
    f = _admit(monkeypatch, s2, mode, _f([other], status="HYPOTHESIS"))
    assert f["status"] == st.HYPOTHESIS and "status_capped_note" not in f


@pytest.mark.parametrize("mode", MODES)
def test_an_analysts_dynamic_claim_follows_the_same_rule(monkeypatch, exe, mode):
    s = _session(exe, f"rid-human-{mode}")
    eid = _add(s, _frida_out(OTHER))
    f = _admit(monkeypatch, s, mode, _f([eid]), origin=intake.ORIGIN_HUMAN)
    assert f["status"] != st.CONFIRMED_DYNAMIC


@pytest.mark.parametrize("mode", MODES)
def test_a_triage_of_another_build_at_the_target_path_caps(monkeypatch, exe, mode):
    """The triaged path is the project's target, but the file there is not the binary the
    project analysed (its SHA-256 differs from the recorded one)."""
    s = _session(exe, f"rid-triage-{mode}")
    eid = _add(s, _triage_out(str(exe[0]), OTHER), tool="fuzz__triage_crash", source="fuzz")
    assert next(e for e in s.evidence if e["id"] == eid)[evidence.RUNTIME_FLAG] is True
    f = _admit(monkeypatch, s, mode, _f([eid], title="Heap overflow", cwe="CWE-122"))
    assert f["status"] != st.CONFIRMED_DYNAMIC
    s2 = _session(exe, f"rid-triage2-{mode}")
    ok = _add(s2, _triage_out(str(exe[0]), exe[1]), tool="fuzz__triage_crash", source="fuzz")
    f = _admit(monkeypatch, s2, mode, _f([ok], title="Heap overflow", cwe="CWE-122"))
    assert f["status"] == st.CONFIRMED_DYNAMIC


def test_without_a_target_digest_the_rule_is_not_applied(exe, tmp_path):
    known = {"E-0001": {"id": "E-0001", **_frida_rec(_frida_out(OTHER))}}
    prov = intake.provenance(["E-0001"], known)
    assert intake.identity_bound(prov, known, None) is prov
    gone = g.build_context(target_path=str(tmp_path / "missing.exe"))
    assert intake.identity_bound(prov, known, gone) is prov
    bound = intake.identity_bound(prov, known, g.build_context(target_path=str(exe[0])))
    assert bound["host_runtime"] is False and bound["other_image_refs"] == ["E-0001"]


# --------------------------------------------------------------------------- target kind
def _macho(filetype: int, order: str = "<") -> bytes:
    magic = b"\xcf\xfa\xed\xfe" if order == "<" else b"\xfe\xed\xfa\xcf"
    return magic + struct.pack(order + "III", 0x0100000C, 0, filetype) + b"\0" * 64


@pytest.mark.parametrize("data, want", [
    (_macho(6), True), (_macho(8), True), (_macho(2), False), (_macho(6, ">"), True),
    (b"\xca\xfe\xba\xbe" + struct.pack(">I", 1) + struct.pack(">IIIII", 0x0100000C, 0, 64, 80, 0)
     + b"\0" * 36 + _macho(6), True),
    (b"\xca\xfe\xba\xbe" + struct.pack(">I", 52) + b"\0" * 64, None),   # a Java class file
    (b"\x7fELF", None), (b"", None),
])
def test_a_macho_library_is_recognised(tmp_path, data, want):
    path = tmp_path / "t"
    path.write_bytes(data)
    assert g.macho_library(str(path)) is want


def test_the_target_kind_comes_from_the_image_map(exe, dll):
    assert g.build_context(target_path=str(exe[0])).target_library() is False
    assert g.build_context(target_path=str(dll[0])).target_library() is True
    assert g.build_context(target_path=str(exe[0])).target_is_macho() is False


def test_an_elf_with_an_interpreter_is_of_unknown_kind(tmp_path):
    """Review fix (3a): ET_DYN with PT_INTERP is a PIE executable or a library that also runs
    (libc.so.6, Qt's): not known, so only a complete module check can rule the target out."""
    import dataclasses

    path = tmp_path / "libQt6Core.so.6"
    path.write_bytes(synth.build_elf(synth.ELFSpec(pie=True)))
    img = g.image_map(str(path))
    assert img is not None and img.elf_dyn
    with_interp = dataclasses.replace(img, library=False)
    ctx = g.build_context(target_path=str(path), image=with_interp)
    assert ctx.target_library() is None
    assert g.build_context(target_path=str(path), image=img).target_library() is True
    exec_img = dataclasses.replace(img, elf_dyn=False, library=False)
    assert g.build_context(target_path=str(path), image=exec_img).target_library() is False
    want = _sha(path.read_bytes())
    known = {"E-0001": {"id": "E-0001", **_frida_rec(_frida_out(HOST_EXE))},
             "E-0002": {"id": "E-0002", **_frida_rec(_frida_out(HOST_EXE, modules=(want, 1)))},
             "E-0003": {"id": "E-0003", **_frida_rec(_frida_out(HOST_EXE, modules=(want, 0)))}}
    assert g.identity_match(known["E-0001"], ctx) is None
    assert g.identity_match(known["E-0002"], ctx) is True
    assert g.identity_match(known["E-0003"], ctx) is False


def test_a_recorded_hash_is_used_only_for_the_same_file_version(exe, tmp_path):
    """Review fix (3c): a static pass that failed, or a target replaced in place, leaves a
    profile hash of another file; it is used only while the file is the version it was taken
    of, otherwise the file is hashed now."""
    from reforge import binary_identity as bi

    version = bi.file_version(str(exe[0]))
    same = g.build_context(target_path=str(exe[0]), target_sha256=OTHER.upper(),
                           target_version=version)
    assert same.target_digest() == OTHER, "recorded for this very version: no re-hash"
    stale = g.build_context(target_path=str(exe[0]), target_sha256=OTHER,
                            target_version=(version[0], version[1], 1, 2, 3))
    assert stale.target_digest() == exe[1]
    unversioned = g.build_context(target_path=str(exe[0]), target_sha256=OTHER)
    assert unversioned.target_digest() == exe[1]
    link = tmp_path / "link.exe"
    link.symlink_to(exe[0])
    assert g.build_context(target_path=str(link)).target_digest() == "", "no final link"


@pytest.mark.parametrize("mode", MODES)
def test_a_stale_profile_hash_does_not_cap_the_targets_own_trace(monkeypatch, exe, mode):
    s = _session(exe, f"rid-stale-{mode}", profile=False)
    s.target_profile = {"sha256": OTHER}          # the hash of the file before it was replaced
    eid = _add(s, _frida_out(exe[1]))
    assert _admit(monkeypatch, s, mode, _f([eid]))["status"] == st.CONFIRMED_DYNAMIC
    s2 = _session(exe, f"rid-stale2-{mode}", profile=False)
    s2.target_profile = {"sha256": OTHER}
    eid = _add(s2, _frida_out(OTHER))             # a trace of the OLD file is another program now
    assert _admit(monkeypatch, s2, mode, _f([eid]))["status"] != st.CONFIRMED_DYNAMIC


@pytest.mark.parametrize("mode", MODES)
def test_a_macho_target_is_not_capped_by_a_mismatch(monkeypatch, tmp_path, mode):
    path = tmp_path / "Parser"
    path.write_bytes(_macho(2))
    target = (path, _sha(path.read_bytes()))
    s = _session(target, f"rid-macho-{mode}")
    assert s.grounding_context().target_is_macho() is True
    eid = _add(s, _frida_out(OTHER, name="Parser"))
    f = _admit(monkeypatch, s, mode, _f([eid], location="Parser"))
    assert f["status"] == st.CONFIRMED_DYNAMIC
    assert intake.identity_bound(intake.provenance([eid], evidence.index(s.evidence)),
                                 evidence.index(s.evidence), s.grounding_context()
                                 )["host_runtime"] is True


# --------------------------------------------------------------------------- the frida server
class _ModScript:
    def __init__(self, paths):
        self.exports_sync = types.SimpleNamespace(modules=lambda: list(paths))

    def on(self, *a):
        pass

    def load(self):
        pass

    def unload(self):
        pass


class _Frida:
    def __init__(self, paths):
        self.paths = paths
        self.procs = []

    def get_local_device(self):
        """frida's API: the process list is the local device's; the frida module has no
        enumerate_processes of its own."""
        return types.SimpleNamespace(
            enumerate_processes=lambda pids=None, scope=None: list(self.procs))

    def spawn(self, argv, cwd=None):
        self.procs.append(types.SimpleNamespace(pid=4242, name="t",
                                                parameters={"path": argv[0]}))
        return 4242

    def attach(self, pid):
        return types.SimpleNamespace(create_script=lambda src: _ModScript(self.paths),
                                     detach=lambda: None)

    def resume(self, pid):
        pass

    def kill(self, pid):
        pass


@pytest.fixture()
def roots(tmp_path, monkeypatch):
    root = tmp_path / "targets"
    root.mkdir()
    monkeypatch.setenv("REFORGE_TARGET_ROOTS", str(root))
    monkeypatch.setattr(FRIDA, "_PROC_EXE", str(tmp_path / "no-proc" / "{pid}"))
    host = root / "host"
    host.write_bytes(b"\x7fELF synthetic host, never executed")
    lib = root / "plugin.so"
    lib.write_bytes(b"\x7fELF synthetic library")
    return root, host, lib


def test_target_modules_counts_the_loaded_copy_of_the_target(roots, tmp_path, monkeypatch):
    _root, host, lib = roots
    copy = tmp_path / "elsewhere" / "plugin-copy.so"
    copy.parent.mkdir()
    shutil.copyfile(lib, copy)
    same_size = tmp_path / "same-size.so"
    same_size.write_bytes(b"\x7fELF synthetic librarz")
    monkeypatch.setattr(FRIDA, "host_record", lambda: {"target": str(lib)})
    paths = [str(host), str(same_size), str(copy), str(tmp_path / "in-shared-cache.dylib")]
    want = _sha(lib.read_bytes())
    assert FRIDA._target_modules(paths) == {"modules": {
        "target_sha256": want, "loaded": 1, "listed": 4, "checked": "all"}}
    assert FRIDA._target_modules([str(host)])["modules"]["loaded"] == 0
    assert FRIDA._target_modules([str(host)], whole=False)["modules"]["checked"] == "partial"


def test_target_modules_keys_each_file_by_its_open_handle(roots, tmp_path, monkeypatch):
    """Code review S3 (batch 28): a stat of the path and the fstat of the handle may key the same
    file differently (Windows: another device and file id through another call). The comparison
    uses the handle's own size and digest, so the loaded copy is still counted."""
    _root, host, lib = roots
    copy = tmp_path / "plugin-copy.so"
    shutil.copyfile(lib, copy)
    monkeypatch.setattr(FRIDA, "host_record", lambda: {"target": str(lib)})
    real_stat = os.stat

    def other_key(p, *a, **k):
        st = real_stat(p, *a, **k)
        fields = list(st)
        fields[1] += 1                       # st_ino
        fields[2] += 1                       # st_dev
        return os.stat_result(fields)

    monkeypatch.setattr(FRIDA.os, "stat", other_key)
    assert FRIDA._target_modules([str(host), str(copy)]) == {"modules": {
        "target_sha256": _sha(lib.read_bytes()), "loaded": 1, "listed": 2, "checked": "all"}}


@pytest.mark.parametrize("path", ["\\\\fileserver\\share\\evil.dll", "//fileserver/share/x.so",
                                  "\\\\.\\GLOBALROOT\\Device\\Mup\\x\\y.dll",
                                  "\\\\?\\UNC\\host\\s\\z.dll"])
def test_a_network_or_device_module_path_is_never_opened(roots, monkeypatch, path):
    """Review fix: the module list is the target process's answer. Opening a UNC path sends the
    machine's credentials to the host it names; it is skipped and the check is partial."""
    _root, host, lib = roots
    monkeypatch.setattr(FRIDA, "host_record", lambda: {"target": str(lib)})
    opened = []
    real_stat = os.stat
    monkeypatch.setattr(FRIDA.os, "stat", lambda p, *a, **k: (opened.append(str(p)),
                                                             real_stat(p, *a, **k))[1])
    out = FRIDA._target_modules([str(host), path])
    assert out["modules"]["checked"] == "partial"
    assert not [p for p in opened if "fileserver" in p or "GLOBALROOT" in p or "UNC" in p]


@pytest.mark.skipif(not os.path.exists("/dev/null"), reason="POSIX device")
def test_a_device_module_is_not_read_and_the_check_is_partial(roots, monkeypatch):
    _root, host, lib = roots
    monkeypatch.setattr(FRIDA, "host_record", lambda: {"target": str(lib)})
    assert FRIDA._target_modules([str(host), "/dev/null"])["modules"]["checked"] == "partial"


def test_target_modules_needs_the_hosts_record_and_a_list(roots, monkeypatch):
    _root, host, lib = roots
    monkeypatch.setattr(FRIDA, "host_record", lambda: None)
    assert FRIDA._target_modules([str(lib)]) == {}
    monkeypatch.setattr(FRIDA, "host_record", lambda: {"target": str(lib)})
    assert FRIDA._target_modules(None) == {}


def test_the_module_list_call_is_bounded_in_time(monkeypatch):
    """Review fix: the target process answers the module list; one that never answers costs
    MODULES_RPC_TIMEOUT and leaves the check partial (no list)."""
    import threading
    import time

    release = threading.Event()
    slow = types.SimpleNamespace(exports_sync=types.SimpleNamespace(
        modules=lambda: release.wait(10) or ["/t/x"]))
    monkeypatch.setattr(FRIDA, "MODULES_RPC_TIMEOUT", 0.2)
    t0 = time.monotonic()
    assert FRIDA._loaded_module_paths(slow) == (None, False)
    assert time.monotonic() - t0 < 2
    release.set()
    fast = types.SimpleNamespace(exports_sync=types.SimpleNamespace(modules=lambda: ["/t/x"]))
    assert FRIDA._loaded_module_paths(fast) == (["/t/x"], True)
    monkeypatch.setattr(FRIDA, "MODULES_LISTED_MAX", 1)
    many = types.SimpleNamespace(exports_sync=types.SimpleNamespace(modules=lambda: ["/a", "/b"]))
    assert FRIDA._loaded_module_paths(many) == (["/a"], False)
    broken = types.SimpleNamespace()
    assert FRIDA._loaded_module_paths(broken) == (None, False)


def test_a_trace_of_a_host_process_reports_the_library_and_retrace_reads_it(roots,
                                                                         monkeypatch):
    _root, host, lib = roots
    monkeypatch.setattr(FRIDA, "_frida", lambda: (_Frida([str(host), str(lib)]), None))
    monkeypatch.setattr(FRIDA, "host_record", lambda: {"target": str(lib)})
    fn = getattr(FRIDA.trace_sinks, "fn", FRIDA.trace_sinks)
    out = fn(target=str(host), spawn=True, duration=0)
    header = json.loads(out.split("\n")[0].split(": ", 1)[1])
    assert header["sha256"] == _sha(host.read_bytes())
    assert header["modules"] == {"target_sha256": _sha(lib.read_bytes()), "loaded": 1,
                                 "listed": 2, "checked": "all"}
    ident = evidence.runtime_identity({"source": "mcp", "tool_name": "frida__trace_sinks"}, out)
    assert ident["modules"] == {"target_sha256": _sha(lib.read_bytes()), "loaded": 1,
                                "complete": True}


def test_a_long_custom_title_cannot_push_the_identity_out(roots, monkeypatch):
    """Review fix (MUST 1): `trace_custom_apis` puts the model's API names in the title. Eight
    long names (C++ mangled ones in honest use) made line 1 longer than the reader took, and a
    trace of another program confirmed the target. The identity is line 1 now, the title line
    2, and each name in the title is capped."""
    _root, host, _lib = roots
    monkeypatch.setattr(FRIDA, "_frida", lambda: (_Frida([]), None))
    monkeypatch.setattr(FRIDA, "host_record", lambda: None)
    fn = getattr(FRIDA.trace_custom_apis, "fn", FRIDA.trace_custom_apis)
    apis = ",".join(["_ZN" + "Q" * 5000 + str(i) for i in range(12)])
    out = fn(target=str(host), apis=apis, duration=0, spawn=True)
    lines = out.split("\n")
    assert lines[0].startswith("instrumented: ") and len(lines[0]) < 600
    assert lines[1].startswith("# Trace custom: ") and len(lines[1]) < 1200
    assert "(+4 more)" in lines[1]
    ident = evidence.runtime_identity({"source": "mcp", "tool_name": "frida__trace_custom_apis"},
                                      out)
    assert ident == {"sha256": _sha(host.read_bytes()), "via": "frida_instrumented"}
    # The engine reads it even when the title itself is far longer than any cap.
    result = {"meta": [{"_meta": "hooked", "api": "x"}],
              "events": [{"api": "x", "args": [{"i": 0, "kind": "ansi", "value": "v"}]}]}
    who = {"mode": "spawn", "pid": 1, "sha256": OTHER, "device": 1, "inode": 2,
           "path": "/t/h", "name": "h"}
    raw = FRIDA._format(result, "Trace custom: " + "A" * 9000 + " in h", who)
    assert len(raw.split("\n")[1]) > 4000
    assert evidence.runtime_identity({"source": "mcp", "tool_name": "frida__trace_custom_apis"},
                                     raw)["sha256"] == OTHER


def test_line_one_has_a_fixed_maximum_size(roots, tmp_path, monkeypatch):
    """Review fix (MUST 2): long, astral module paths and a long signing identity (target
    controlled) went into the identity line and could push it past the server's CAP. Line 1
    carries numbers, digests and fixed words only."""
    _root, _host, lib = roots
    want = _sha(lib.read_bytes())
    seg = "\U0001F600" * 60
    paths = []
    for i in range(8):
        d = tmp_path / f"c{i}" / seg / seg
        d.mkdir(parents=True)
        p = d / ("\U0001F600" * 50)
        shutil.copyfile(lib, p)
        paths.append(str(p))
    monkeypatch.setattr(FRIDA, "host_record", lambda: {"target": str(lib)})
    mods = FRIDA._target_modules(paths)
    assert mods["modules"]["loaded"] == 8
    who = {"mode": "attach", "pid": 2 ** 31, "sha256": OTHER, "device": 2 ** 63,
           "inode": 2 ** 63, "path": paths[0] * 4, "name": "\U0001F600" * 4000,
           "signing": {"identifier": "\ufffd" * 5000, "team_id": "\ufffd" * 5000,
                       "verified": False}, **mods}
    result = {"meta": [], "events": [{"api": "x", "args": []}]}
    raw = FRIDA._format(result, "Trace sink: h (exec)", who)
    line = raw.split("\n")[0]
    assert len(line) < 600 and "\\ud83d" not in line and "path" not in line
    assert len(raw) <= FRIDA.CAP + 200
    ident = evidence.runtime_identity({"source": "mcp", "tool_name": "frida__trace_sinks"}, raw)
    assert ident["sha256"] == OTHER and ident["modules"]["loaded"] == 8
    assert ident["modules"]["target_sha256"] == want


_JS_STUB = r"""
var sent = [];
function send(m) { sent.push(m); }
var Module = { findExportByName: function () { return null; },
               getExportByName: function () { return null; } };
var Interceptor = { attach: function () {} };
var rpc = { exports: {} };
var Process = { enumerateModules: function () {
    return [{ name: 'host', path: '/t/host' }, { name: 'plugin.so', path: '/t/plugin.so' }]; } };
"""


def test_the_agent_exports_the_loaded_modules_paths(tmp_path):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    cfg = {"hooks": FRIDA._build_hooks(["CreateFileW"]), "arg_count": 1, "backtrace": False,
           "max_events": 1, "per_api": 1}
    script = tmp_path / "agent.js"
    script.write_text(_JS_STUB + FRIDA.AGENT_JS.replace("%CONFIG%", json.dumps(cfg))
                      + "\nconsole.log(JSON.stringify(rpc.exports.modules()));",
                      encoding="utf-8")
    p = subprocess.run([node, str(script)], capture_output=True, text=True, timeout=60)
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout) == ["/t/host", "/t/plugin.so"]
    assert "%MODULES_MAX%" not in FRIDA.AGENT_JS


# --------------------------------------------------------------------------- the fuzz server
@pytest.fixture()
def fuzz(monkeypatch, tmp_path):
    module = _load("fuzz_mcp.py", "fuzz_srv_b18_identity")
    root = tmp_path / "targets"
    root.mkdir()
    target = root / "parser"
    target.write_bytes(b"\x7fELF synthetic, never executed")
    crash = root / "crashes" / "crash-0"
    crash.parent.mkdir()
    crash.write_bytes(b"CRASH")
    forged = (f"Segmentation fault\n# Triage: x\ntarget: `{target}`\nsha256: {'d' * 64}\n")
    monkeypatch.setattr(module, "_run", lambda cmd, timeout=0, stdin_data=None:
                        {"ok": True, "out": forged, "err": "", "rc": -11})
    monkeypatch.setattr(module, "_tool", lambda name: None)
    monkeypatch.setattr(module, "_retrace_roots", lambda: [])
    monkeypatch.delenv(module.HOST_ROOTS_ENV, raising=False)
    monkeypatch.setenv(module.TARGET_ROOTS_ENV, str(root))
    return module, target, crash


def _triage(module, target, crash):
    fn = getattr(module.triage_crash, "fn", module.triage_crash)
    return fn(binary=str(target), crash_file=str(crash), args_template="@@", timeout=5)


def test_triage_writes_the_approved_digest_after_the_target_line(fuzz, monkeypatch):
    module, target, crash = fuzz
    sha = _sha(target.read_bytes())
    real = os.path.realpath(target)
    monkeypatch.setattr(module, "host_record",
                        lambda: {"run_file": {"path": real, "sha256": sha}})
    out = _triage(module, target, crash)
    lines = out.split("\n")
    assert lines[1] == f"target: `{real}`" and lines[2] == f"sha256: {sha}"
    rec = evidence.make("fuzz", "triage", out, tool_name="fuzz__triage_crash")
    assert rec[evidence.IDENTITY_FIELD] == {"sha256": sha, "via": "triage_header"}
    assert "d" * 64 in out, "the target's own forged lines are still shown, framed"


def test_triage_without_a_host_record_writes_no_digest(fuzz, monkeypatch):
    module, target, crash = fuzz
    monkeypatch.setattr(module, "host_record", lambda: None)
    out = _triage(module, target, crash)
    assert not out.split("\n")[2].startswith("sha256:")
    rec = evidence.make("fuzz", "triage", out, tool_name="fuzz__triage_crash")
    assert evidence.IDENTITY_FIELD not in rec, "the target's forged sha256 line is not read"


# --------------------------------------------------------------------------- what is said about it
def test_the_model_is_told_to_trace_the_targets_own_image(monkeypatch, exe):
    """Review fix (SHOULD 7): a cited trace of another program is not runtime proof in the
    advice the model gets either."""
    from reforge import agent

    s = _session(exe, "rid-gap")
    eid = _add(s, _frida_out(OTHER))
    f = _admit(monkeypatch, s, "llm", _f([eid]))
    gaps = agent._evidence_gaps(s, f, {"tool": [eid], "missing": [], "not_tool": []})
    assert gaps[0].startswith("a runtime record of the target's own image")
    assert agent._host_runtime_cited(s, f) is False
    s2 = _session(exe, "rid-gap2")
    ok = _add(s2, _frida_out(exe[1]))
    f2 = _admit(monkeypatch, s2, "llm", _f([ok]))
    assert agent._host_runtime_cited(s2, f2) is True
    assert not any("runtime record" in gap for gap in agent._evidence_gaps(
        s2, f2, {"tool": [ok], "missing": [], "not_tool": []}))


def test_the_export_does_not_count_another_programs_trace_as_proof(monkeypatch, exe):
    """Review fix (SHOULD 8): the hand-off bundle and Markdown name the mismatch."""
    from reforge import raw_export

    s = _session(exe, "rid-export")
    other = _add(s, _frida_out(OTHER))
    own = _add(s, _frida_out(exe[1]))
    _admit(monkeypatch, s, "llm", _f([other]))
    by_id = {e["id"]: e for e in raw_export.build_bundle(s)["evidence"]}
    assert by_id[other]["counts_as_runtime_proof"] is False
    assert by_id[other]["ran_another_program"] is True
    assert by_id[other]["image_sha256"] == OTHER
    assert by_id[own]["counts_as_runtime_proof"] is True
    assert by_id[own]["ran_another_program"] is False
    md = raw_export.build_markdown(s)
    assert "of another program: the SHA-256 the tool verified is not the target's" in md
