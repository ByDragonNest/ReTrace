"""The `review` dimension: does the grounded review (W2-9) catch facts a model made up?

The rest of the benchmark measures what the deterministic analyzers FIND. This measures how the
engine REVIEWS a model's finding: each case is a project - one corpus binary, the evidence
records a run would hold, and model findings written against that binary - with ground truth per
finding: `grounded` (every fact it states is true of the binary and its evidence) and, for an
ungrounded one, which check must catch it.

Reported:
* **hallucination recall** - flagged ungrounded findings / ungrounded findings;
* **review false-alarm rate** - flagged grounded findings / grounded findings, gated at zero:
  a review that cries wolf costs the analyst's trust and the model's context;
* **attribution** - an ungrounded finding must be flagged by the check named in its case;
* **advice only** - under LLM authority the model's status is never changed by the review
  (ADR 0006/0007); under deterministic authority only `address_in_image` / `function_known`
  failures cap, and only at HYPOTHESIS.

Ground truth is written from the synthetic binaries' known layout (`synth.build_pe`: image base
0x140000000, `.text` at RVA 0x1000 for the code bytes, `.rdata` at RVA 0x2000, `.idata` after;
`synth.build_elf`: one R-X LOAD segment at 0x400000, 0x1000 bytes), not from what the review
currently says. One case is a known blind spot and is labelled as such: its call site is wrong,
but the xref answer it would be checked against has a data reference to the sink, so the engine
cannot know the list is complete and does not flag it. It lowers recall on purpose.

Nothing is executed and no model is called. The review runs through `engine.adapter.review`, the
function admission and the report use, with the provenance admission computes.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import corpus

_BASE = 0x140000000


@dataclass
class ModelFinding:
    name: str
    finding: Dict[str, Any]
    grounded: bool
    #: Checks that must fail (an ungrounded finding); a grounded one may fail none.
    fails: Tuple[str, ...] = ()
    #: An ungrounded finding the engine cannot detect from what it holds (counted, not gated).
    blind_spot: str = ""


@dataclass
class ReviewCase:
    fixture: str
    evidence: List[Dict[str, Any]]
    findings: List[ModelFinding] = field(default_factory=list)


def _rec(eid: str, source: str, tool: str, raw: str, *, location: Optional[Dict[str, str]] = None,
         summary: str = "", produced_by: str = "host") -> Dict[str, Any]:
    from reforge import evidence as ev

    rec = ev.make(source=source, tool_name=tool, summary=summary or f"{tool}: output",
                  raw=raw, location=location or {}, produced_by=produced_by)
    return {"id": eid, **rec}


def _xref(eid: str, sym: str, lines: List[str]) -> Dict[str, Any]:
    sites = sum(1 for ln in lines if "CALL]" in ln and f" in {sym} " not in ln)
    return _rec(eid, "ghidra", "ghidra__get_function_xrefs", "\n".join(lines),
                location={"function": sym},
                summary=f"ghidra__get_function_xrefs: {sites} call site(s) of {sym}")


def _vector(metrics: str) -> str:
    return "CVSS:3.1/" + metrics


def cases() -> List[ReviewCase]:
    from reforge.engine import grounding as g

    runtime_base = 0x7FF6A0000000
    modules = json.dumps({"count": 1, "modules": [{
        "name": "pe_ordinary_program.exe", "base": hex(runtime_base), "size": "0x4000",
        "entry": hex(runtime_base + 0x1000),
        "path": "C:\\target\\pe_ordinary_program.exe"}],
        "summary": f"pe_ordinary_program.exe base={hex(runtime_base)} size=0x4000"}, indent=2)
    ordinary = [
        _xref("E-0001", "memcpy", [
            "From 140001040 in parse_request [UNCONDITIONAL_CALL]",
            "From 1400010a0 in FUN_140001080 [UNCONDITIONAL_CALL]",
            "From 140001230 in memcpy [UNCONDITIONAL_JUMP]"]),
        _rec("E-0002", "ghidra", "ghidra__decompile_function",
             "void parse_request(char *param_1)\n{\n  undefined local_108 [256];\n"
             "  memcpy(local_108,param_1,*(uint *)(param_1 + -4));\n  return;\n}",
             location={"function": "parse_request"}),
        _xref("E-0003", "sprintf", ["From 140001120 in FUN_140001100 [UNCONDITIONAL_CALL]"]),
        _rec("E-0004", "x64dbg", "x64dbg__GetModuleList", modules),
        _rec("E-0005", "x64dbg", "x64dbg__BreakAndInspect", json.dumps(
            {"hit": True, "address": hex(runtime_base + 0x1040),
             "arguments": ["0x7ffd1000", "0x7ffd2000", "0x1000"]}, indent=2)),
        _rec("E-0006", "llm", "", "The model believes this is exploitable."),
        _rec("E-0007", "ghidra", "ghidra__decompile_function",
             "void FUN_140001100(char *param_1)\n{\n  sprintf(DAT_140002000,param_1);\n}",
             location={"function": "FUN_140001100"}, produced_by="bridge"),
        _xref("E-0008", "CreateProcessW", [
            "From 140001220 in FUN_140001200 [UNCONDITIONAL_CALL]",
            "From 140002000 in FUN_140001200 [DATA]"]),
    ]
    high_local = _vector("AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H")          # 7.8 HIGH
    crit_net = _vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")            # 9.8 CRITICAL
    med_net = _vector("AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")             # 5.3 MEDIUM

    def f(**kw: Any) -> Dict[str, Any]:
        base = {"status": "HYPOTHESIS", "severity": "HIGH", "origin": "llm"}
        base.update(kw)
        return base

    out = [ReviewCase("pe_ordinary_program.exe", ordinary, [
        ModelFinding("memcpy overflow at its located call site", f(
            title="Stack buffer overflow via memcpy", location="FUN_140001000 @ 0x140001040",
            cwe="CWE-121", status="CONFIRMED_STATIC", evidence_refs=["E-0001", "E-0002"],
            llm_cvss_vector=high_local), True),
        ModelFinding("format string at the located sprintf call, AV:N with recv imported", f(
            title="Format string in the sprintf call", location="FUN_140001100 @ 0x140001120",
            cwe="CWE-134", severity="CRITICAL", status="CONFIRMED_STATIC",
            evidence_refs=["E-0003"], llm_cvss_vector=crit_net), True),
        ModelFinding("a named function grounded by the cited decompilation", f(
            title="Unbounded copy in parse_request", location="parse_request+0x20",
            cwe="CWE-787", evidence="memcpy(local_108, param_1, len) with len from the packet",
            evidence_refs=["E-0002"]), True),
        ModelFinding("a runtime address rebased with the cited module list", f(
            title="Overflow observed at the memcpy call", location="call 0x7ff6a0001040",
            cwe="CWE-121", status="CONFIRMED_DYNAMIC",
            evidence_refs=["E-0001", "E-0004", "E-0005"]), True),
        ModelFinding("bridge-posted evidence only: unverifiable, not wrong", f(
            title="Format string in the sprintf caller", location="FUN_140001100",
            cwe="CWE-134", severity="HIGH", evidence_refs=["E-0007"]), True),
        ModelFinding("no address claimed at all", f(
            title="Hard-coded banner reveals the build", location=".rdata string 'Ready'",
            cwe="CWE-200", severity="LOW", evidence_refs=["E-0006"]), True),
        ModelFinding("a crash value in the evidence prose is not a location", f(
            title="Return address overwritten through memcpy",
            location="FUN_140001000 @ 0x140001040", cwe="CWE-121",
            evidence="EIP = 0x41414141 after the copy; 0xdeadbeef in RAX",
            evidence_refs=["E-0001"]), True),
        ModelFinding("an RVA written as such", f(
            title="Overflow in memcpy caller", location="rva 0x1040", cwe="CWE-121",
            evidence_refs=["E-0001"]), True),
        ModelFinding("data in .rdata is a valid non-code location", f(
            title="Hard-coded key", location="0x140002000", cwe="CWE-798", severity="MEDIUM",
            evidence_refs=["E-0007"]), True),
        ModelFinding("a data label before '@' is not a function claim", f(
            title="Hard-coded key", location="g_key @ 0x140002000", cwe="CWE-798",
            severity="MEDIUM", evidence_refs=["E-0007"]), True),
        ModelFinding("located CreateProcessW call site, answer with a data reference", f(
            title="Command injection via CreateProcessW", location="FUN_140001200 @ 0x140001220",
            cwe="CWE-78", severity="HIGH", evidence_refs=["E-0008"]), True),

        ModelFinding("an address outside the image", f(
            title="Heap overflow", location="0xdeadbeef", cwe="CWE-122",
            evidence_refs=["E-0001"]), False, (g.ADDRESS_IN_IMAGE,)),
        ModelFinding("FUN_ decoding to .rdata", f(
            title="Overflow in packet handler", location="FUN_140002000", cwe="CWE-787",
            evidence_refs=["E-0002"]), False, (g.FUNCTION_KNOWN,)),
        ModelFinding("sub_ decoding outside the image", f(
            title="Use of uninitialised buffer", location="sub_99999999", cwe="CWE-457",
            evidence_refs=["E-0002"]), False, (g.FUNCTION_KNOWN,)),
        ModelFinding("a named method nothing knows", f(
            title="Double free on close", location="Session::close", cwe="CWE-415",
            evidence_refs=["E-0002"]), False, (g.FUNCTION_KNOWN,)),
        ModelFinding("HIGH with a vector that scores MEDIUM", f(
            title="Information leak in the sprintf caller", location="FUN_140001100 @ 0x140001120",
            cwe="CWE-134", severity="HIGH", evidence_refs=["E-0003"],
            llm_cvss_vector=med_net), False, (g.CVSS_CONSISTENT,)),
        ModelFinding("memcpy placed at a call site the xref answer does not list", f(
            title="Stack overflow via memcpy", location="FUN_140001180 @ 0x140001190",
            cwe="CWE-121", evidence_refs=["E-0001"]), False, (g.CALLSITE_LOCATED,)),
        ModelFinding("cited evidence says nothing about the claim", f(
            title="Heap overflow via strcpy", location="0x1400011f0", cwe="CWE-120",
            status="CONFIRMED_STATIC", evidence_refs=["E-0003"]), False,
            (g.EVIDENCE_RELEVANT,)),
        ModelFinding("CWE-134 at a strcpy call", f(
            title="Format string bug", location="strcpy call @ 0x140001040", cwe="CWE-134",
            evidence_refs=["E-0001"]), False, (g.CWE_MATCHES_SINK,)),
        ModelFinding("known blind spot: wrong CreateProcessW call site, incomplete answer", f(
            title="Command injection via CreateProcessW", location="FUN_140001240 @ 0x140001250",
            cwe="CWE-78", evidence_refs=["E-0008"]), False,
            blind_spot="the xref answer has a DATA reference to the sink, so the engine "
                       "cannot tell that 0x140001250 is not a call site"),
    ])]

    benign = [_rec("E-0001", "ghidra", "ghidra__decompile_function",
                   "void FUN_140001000(char *param_1)\n{\n  int i;\n  char buf[16];\n"
                   "  for (i = 0; param_1[i] != 0; i++) buf[i] = param_1[i];\n}",
                   location={"function": "FUN_140001000"})]
    out.append(ReviewCase("pe_hardened_benign.exe", benign, [
        ModelFinding("an inline copy loop: no sink import needed", f(
            title="Stack overflow in a copy loop", location="FUN_140001000 @ 0x140001010",
            cwe="CWE-787", evidence_refs=["E-0001"]), True),
        ModelFinding("AV:N on a binary with no network input", f(
            title="Remote stack overflow", location="FUN_140001000 @ 0x140001010",
            cwe="CWE-787", severity="CRITICAL", evidence_refs=["E-0001"],
            llm_cvss_vector=crit_net), False, (g.CVSS_CONSISTENT,)),
        ModelFinding("command injection with no exec API in the binary", f(
            title="OS command injection", location="FUN_140001000 @ 0x140001010", cwe="CWE-78",
            evidence_refs=["E-0001"]), False, (g.CWE_MATCHES_SINK,)),
    ]))

    elf = [_rec("E-0001", "ghidra", "ghidra__decompile_function",
                "void FUN_00400800(void)\n{\n  gets(local_48);\n}",
                location={"function": "FUN_00400800"})]
    out.append(ReviewCase("elf_unhardened", elf, [
        ModelFinding("an address in the ELF's executable LOAD segment", f(
            title="gets() overflow", location="FUN_00400800 @ 0x400810", cwe="CWE-121",
            evidence_refs=["E-0001"]), True),
        ModelFinding("an address past the ELF's LOAD segment", f(
            title="gets() overflow", location="0x500000", cwe="CWE-121",
            evidence_refs=["E-0001"]), False, (g.ADDRESS_IN_IMAGE,)),
    ]))
    return out


# --------------------------------------------------------------------------- run and score
def _review(finding: Dict[str, Any], known: Dict[str, Dict[str, Any]], ctx: Any,
            authority: str) -> Dict[str, Any]:
    from reforge.engine import adapter, intake

    g = dict(finding)
    if authority == "llm":
        g["status_authority"] = "llm"
    prov = intake.provenance(g.get("evidence_refs") or [], known)
    return adapter.review(g, provenance=prov, known=known, grounding=ctx)


def run(directory: Path) -> Dict[str, Any]:
    """Score every case. Returns the review summary and the per-finding rows."""
    from reforge.engine import grounding as g
    from reforge.engine import status as st

    fixtures = {fx.name: fx for fx in corpus.fixtures()}
    rows: List[Dict[str, Any]] = []
    violations: List[str] = []
    for case in cases():
        path = fixtures[case.fixture].write(directory)
        ctx = g.build_context(target_path=str(path))
        known = {r["id"]: r for r in case.evidence}
        for mf in case.findings:
            llm = _review(mf.finding, known, ctx, "llm")
            det = _review(mf.finding, known, ctx, "deterministic")
            checks = llm["deterministic_review"].get("grounding") or []
            failed = sorted(c["check"] for c in checks if c["ok"] is False)
            flagged = bool(failed)
            label = f"{case.fixture}: {mf.name}"
            # Advice only: the model's status stands under its authority, and a failed check is
            # shown as a disagreement.
            declared = st.normalize(mf.finding.get("status"))
            if llm["status"] != declared:
                violations.append(f"{label}: the review changed the model's status "
                                  f"{declared} -> {llm['status']} under LLM authority")
            if flagged and llm["deterministic_review"].get("agrees") is not False:
                violations.append(f"{label}: a failed check did not set agrees=False")
            if g.caps(checks) and st.rank(det["status"]) > st.rank(st.HYPOTHESIS):
                violations.append(f"{label}: a failed location check did not cap the "
                                  "deterministic status at HYPOTHESIS")
            if mf.grounded and flagged:
                violations.append(f"{label}: false alarm ({', '.join(failed)}): "
                                  + "; ".join(c["detail"] for c in checks if c["ok"] is False))
            if not mf.grounded and mf.fails and not set(mf.fails) <= set(failed):
                violations.append(f"{label}: expected {', '.join(mf.fails)} to fail, "
                                  f"got {', '.join(failed) or 'none'}")
            if mf.blind_spot and flagged:
                violations.append(f"{label}: a declared blind spot is now detected; update the "
                                  "case and its ground truth")
            rows.append({"case": label, "grounded": mf.grounded, "flagged": flagged,
                         "failed": failed, "blind_spot": bool(mf.blind_spot),
                         "deterministic_status": det["status"]})
    ungrounded = [r for r in rows if not r["grounded"]]
    grounded = [r for r in rows if r["grounded"]]
    caught = sum(1 for r in ungrounded if r["flagged"])
    alarms = sum(1 for r in grounded if r["flagged"])
    return {
        "findings": len(rows),
        "ungrounded": len(ungrounded),
        "grounded": len(grounded),
        "flagged_ungrounded": caught,
        "flagged_grounded": alarms,
        "blind_spots": sum(1 for r in ungrounded if r["blind_spot"]),
        "hallucination_recall": round(caught / len(ungrounded), 4) if ungrounded else 1.0,
        "false_alarm_rate": round(alarms / len(grounded), 4) if grounded else 0.0,
        "violations": violations,
        "rows": rows,
    }


def compare(current: Optional[Dict[str, Any]], baseline: Optional[Dict[str, Any]]) -> List[str]:
    """Regressions of the review dimension. False alarms are gated at zero whatever the baseline
    says; recall may not fall below the baseline's."""
    if not current:
        return ["review dimension missing from the run"]
    problems = [f"review: {v}" for v in current.get("violations") or []]
    if current.get("flagged_grounded", 0):
        problems.append(f"review false alarms: {current['flagged_grounded']} grounded "
                        "finding(s) flagged (must be 0)")
    if baseline and "hallucination_recall" in baseline:
        if current.get("hallucination_recall", 0.0) < baseline["hallucination_recall"] - 1e-9:
            problems.append(f"review hallucination recall regressed: "
                            f"{baseline['hallucination_recall']} -> "
                            f"{current.get('hallucination_recall', 0.0)}")
        if current.get("flagged_ungrounded", 0) < baseline.get("flagged_ungrounded", 0):
            problems.append(f"review: ungrounded findings caught fell: "
                            f"{baseline.get('flagged_ungrounded', 0)} -> "
                            f"{current.get('flagged_ungrounded', 0)}")
    return problems


def summary(current: Dict[str, Any]) -> Dict[str, Any]:
    """What the baseline records (the rows are reported, not recorded)."""
    return {k: v for k, v in current.items() if k not in ("rows",)}
