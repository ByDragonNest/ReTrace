"""Offline static triage — no LLM required.

Deterministic first pass over a target binary: hashes, printable strings, PE imports and sections,
entropy/packing corroboration, exploit-mitigation audit, third-party component fingerprinting and
weak-crypto scanning.

The attack surface this produces is expressed in one model only — **dangerous sinks and untrusted
input sources** (``reforge/sinks.py``), each tagged with the CWE it can lead to. There is no
behavioural capability taxonomy here: "does this program inject into other processes / persist /
keylog" is a malware-classification question, and ReTrace does not answer it. The question here is
"can untrusted input reach an operation that breaks this program".
"""
import hashlib
import math
import os
import re
from typing import Any, Dict, List

from . import hardening
from . import sinks
from . import libs
from . import cryptosec
from . import winsurface
from .engine import schema as _schema

try:
    import pefile  # optional; richer analysis when present
    _HAVE_PEFILE = True
except Exception:
    _HAVE_PEFILE = False

#: The report-level coverage limit a packing finding carries (`report_pt` prints it in the
#: executive summary and section 7B, and does not call the result clean while it stands).
PACKING_COVERAGE_GAP = (_schema.REPORT_COVERAGE_LIMIT + "the binary appears packed or obfuscated, "
                        "so its code, imports and strings may not have been visible to static "
                        "analysis. Unpack it and re-run the analysis before treating the absence "
                        "of leads as a result.")

# Below this, a file is too small to contain a packed program: whatever the entropy says, there
# is not enough of it to be evidence. Chosen as one page; the smallest real packed PE is orders of
# magnitude larger.
_MIN_PACKING_EVIDENCE_BYTES = 4096


#: Section bytes whose entropy is measured in full, per file; past it, a sample of each section.
_ENTROPY_BUDGET = 64 * 1024 * 1024
_ENTROPY_SAMPLE = 64 * 1024


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in freq if c)


def _strings(data: bytes, min_len: int = 5) -> List[str]:
    out = []
    out += [m.decode("ascii", "ignore") for m in
            re.findall(rb"[\x20-\x7e]{%d,}" % min_len, data)]
    out += [m.decode("utf-16-le", "ignore") for m in
            re.findall((rb"(?:[\x20-\x7e]\x00){%d,}" % min_len), data)]
    return out


def _pe_profile(data: bytes) -> Dict[str, Any]:
    if not _HAVE_PEFILE:
        return {"pefile": False}
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
    except Exception as exc:
        return {"pefile": True, "error": str(exc)}
    machine = pe.FILE_HEADER.Machine
    # One machine table for the whole product (`hardening`), so the report's Format / Arch row
    # and its mitigations heading cannot disagree.
    arch = hardening.pe_arch(machine)
    sections = []
    # Section headers can all point at the same raw bytes (hundreds of them, a hostile file):
    # each raw range is measured once, and past _ENTROPY_BUDGET bytes measured a section's
    # entropy is read from its first _ENTROPY_SAMPLE bytes.
    measured: Dict[Any, float] = {}
    spent = 0
    for s in pe.sections:
        try:
            key = (s.get_PointerToRawData_adj(), s.SizeOfRawData)
        except Exception:  # noqa: BLE001
            key = None
        if key is None or key not in measured:
            raw = s.get_data()
            if spent + len(raw) > _ENTROPY_BUDGET:
                raw = raw[:_ENTROPY_SAMPLE]
            spent += len(raw)
            value = round(_entropy(raw), 2)
            if key is not None:
                measured[key] = value
        else:
            value = measured[key]
        sections.append({"name": s.Name.rstrip(b"\x00").decode("ascii", "ignore"),
                         "vsize": s.Misc_VirtualSize, "rawsize": s.SizeOfRawData,
                         "entropy": value})
    imports = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        for imp in entry.imports:
            if imp.name:
                imports.append(imp.name.decode("ascii", "ignore"))
    ts = getattr(pe.FILE_HEADER, "TimeDateStamp", 0)
    return {"pefile": True, "arch": arch, "sections": sections, "imports": sorted(set(imports)),
            "timestamp": ts, "import_count": len(set(imports)), "_pe": pe}


def _guarded(what: str, gaps: List[str], fn, *args):
    """`fn(*args)`, or None with a coverage gap naming `what` when it raises."""
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001 - a reader's failure must not cost the baseline
        gaps.append(f"{what} failed on this file ({type(exc).__name__}); its results are not "
                    "in this report.")
        return None


def _read(what: str, gaps: List[str], applies: Any, read, judge):
    """(result, findings) of a reader and its finding builder when `applies`, else (None, []);
    (None, []) with a coverage gap when either raises."""
    if not applies:
        return None, []
    try:
        result = read()
        return result, judge(result)
    except Exception as exc:  # noqa: BLE001 - a reader's failure must not cost the baseline
        gaps.append(f"{what} failed on this file ({type(exc).__name__}); its results are not "
                    "in this report.")
        return None, []


def analyze(path: str) -> Dict[str, Any]:
    if not os.path.isfile(path):
        return {"error": f"File not found: {path}"}
    with open(path, "rb") as fh:
        data = fh.read()
    md5 = hashlib.md5(data).hexdigest()
    sha256 = hashlib.sha256(data).hexdigest()
    is_pe = data[:2] == b"MZ"
    overall_entropy = round(_entropy(data), 2)

    pe: Dict[str, Any] = _pe_profile(data) if is_pe else {"pefile": False}
    # The parsed image, handed to the W4-5 readers so they do not parse it again; never returned.
    pe_obj = pe.pop("_pe", None)
    imports: List[str] = list(pe.get("imports") or [])
    # A ReTrace finding is a *vulnerability lead*, not an inventory of which APIs a program imports.
    # "CreateFile / sprintf / LoadLibrary are present" is attack-surface mapping — it is not a
    # vulnerability and it drowns the report in noise. So the offline seed does NOT emit
    # sink-presence findings. Those live in `attack_surface` below purely as investigation targets
    # for the static/dynamic phase; only a demonstrated source→sink path (via Ghidra xrefs) or an
    # observed runtime behaviour (x64dbg/procmon) becomes an actual finding.
    findings: List[Dict[str, Any]] = []

    # packing heuristic — corroboration required (a lone high-entropy .rsrc is usually just
    # compressed media/icons, NOT packing; flagging it MEDIUM on every installer was a false
    # positive). Whole-image high entropy, or a high-entropy *code/data* (non-resource) section,
    # combined with a tiny import table, is the real signal.
    packed_signals = []
    whole_image_high = overall_entropy >= 7.2
    if whole_image_high:
        packed_signals.append(f"overall entropy {overall_entropy}")
    _RESOURCE_SECTIONS = (".rsrc", ".rdata", ".reloc", ".pdata")
    high_ent_code = [s for s in pe.get("sections", [])
                     if s["entropy"] >= 7.2 and s["name"].lower() not in _RESOURCE_SECTIONS]
    high_ent_rsrc = [s for s in pe.get("sections", [])
                     if s["entropy"] >= 7.2 and s["name"].lower() in _RESOURCE_SECTIONS]
    if high_ent_code:
        packed_signals.append("high-entropy code/data sections: "
                              + ", ".join(s["name"] for s in high_ent_code))
    tiny_imports = is_pe and pe.get("pefile") and pe.get("import_count", 99) <= 8
    if tiny_imports:
        packed_signals.append(f"only {pe.get('import_count')} imports")
    # A packing claim is a claim about a *program*. If the image could not be parsed - a truncated
    # stub, a certificate, a compressed blob that happens to start with MZ - then there is no
    # program to call packed, and high entropy says only "these bytes are dense". Reporting it
    # anyway was a measured false positive: benchmarks/corpus.py `malformed_header_only.bin`, a
    # 514-byte MZ stub, scored MEDIUM "Likely packed / obfuscated" at precision 0.975.
    parsed_image = (bool(pe.get("pefile")) and not pe.get("error")) if is_pe else True
    enough_bytes = len(data) >= _MIN_PACKING_EVIDENCE_BYTES
    can_assess_packing = parsed_image and enough_bytes

    # A packing *finding* needs at least two corroborating signals, or whole-image high entropy.
    # It is INFO, an INDICATOR and carries no CWE: packing blocks analysis, it is not a weakness in
    # the client's software. As a MEDIUM HYPOTHESIS it sat among the unconfirmed vulnerability
    # leads of the report and the dashboard. As an observation it must still stop the report from
    # reading as a clean result, so it carries a report-level coverage gap
    # (`schema.REPORT_COVERAGE_LIMIT`, read by `report_pt.report_view`) and a recommendation.
    if can_assess_packing and (whole_image_high or len(packed_signals) >= 2):
        findings.insert(0, {
            "title": "Likely packed / obfuscated", "severity": "INFO", "status": "INDICATOR",
            "vuln_type": "packing", "evidence_source": "static entropy/section analysis",
            "evidence_type": "byte entropy", "description": "; ".join(packed_signals)
                + ". Not a vulnerability by itself, but it limits what static analysis can see: "
                  "the import table and strings may describe the packer stub rather than the "
                  "program. Unpack before deeper static analysis (whole-image entropy also rises "
                  "on firmware, installers and compressed payloads: identify the packer first).",
            "coverage_gaps": [PACKING_COVERAGE_GAP],
            "recommendation": "Unpack the binary (or obtain an unpacked build), then re-run "
                              "static analysis: until then the absence of findings in the code "
                              "says little about the program.",
        })
    elif can_assess_packing and high_ent_rsrc:
        # lone compressed-resource entropy: keep it as a low-noise indicator, not a MEDIUM finding.
        findings.append({
            "title": "High-entropy resource section (informational)", "severity": "INFO",
            "status": "INDICATOR", "vuln_type": "packing",
            "evidence_source": "static entropy/section analysis", "evidence_type": "byte entropy",
            "evidence_bundle": {"isolated_only": True},
            "description": "High entropy in " + ", ".join(s["name"] for s in high_ent_rsrc)
                + " (typically compressed icons/media/resources). Not packing by itself; noted for "
                  "completeness. Corroborate with import-table size / entry-point stub before "
                  "concluding the binary is packed.",
        })

    is_elf = data[:4] == b"\x7fELF"
    target = {
        "file": os.path.basename(path), "path": path, "size": len(data),
        "format": "PE" if is_pe else "ELF" if is_elf else "non-PE",
        "arch": hardening.elf_arch(data) if is_elf else pe.get("arch", "?"),
        "md5": md5, "sha256": sha256, "entropy": overall_entropy,
        "import_count": pe.get("import_count", 0), "pefile": pe.get("pefile", False),
    }
    hard = hardening.audit(path)
    if hard.get("findings"):
        findings = hard["findings"] + findings   # mitigation gaps first — they frame exploitability
    # Sink/source inventory: kept ONLY as attack-surface context (where to point Ghidra/x64dbg),
    # never as findings. Presence of a dangerous sink is not a vulnerability.
    attack = sinks.inventory(imports)
    # Each reader below runs guarded: one that fails on a hostile input becomes a coverage gap in
    # the report, and the rest of the baseline (mitigations, other readers) is kept.
    gaps: List[str] = []
    libsres = _guarded("Component fingerprinting and the lifecycle table", gaps,
                       libs.audit, path) or {}
    if libsres.get("findings"):
        findings = findings + libsres["findings"]
    crypto = cryptosec.scan(data, imports)
    if crypto.get("findings"):
        findings = findings + crypto["findings"]
    # Windows load surface (W4-5): imports looked up in the application directory first. A lead
    # for the ACL check, an INFO indicator at most; only for an image that parsed.
    parsed_pe = is_pe and pe.get("pefile") and not pe.get("error")
    surface, extra = _read("The Windows load-surface reader", gaps, parsed_pe,
                           lambda: winsurface.load_surface(data, pe_obj), winsurface.findings)
    findings = findings + extra
    # Kernel-driver IOCTL surface (W4-5): one HYPOTHESIS per METHOD_NEITHER code of a dispatch.
    # `ioctl_surface` assesses only a native-subsystem image that creates a device object.
    ioctl, extra = _read("The kernel IOCTL scan", gaps, parsed_pe,
                         lambda: winsurface.ioctl_surface(data, pe_obj), winsurface.ioctl_findings)
    findings = findings + extra
    # ELF library search path (W4-5): a relative, empty or world-writable RPATH/RUNPATH element.
    search, extra = _read("The ELF library-search-path reader", gaps, is_elf,
                          lambda: hardening.elf_search_paths(data), hardening.search_path_findings)
    findings = findings + extra
    report = _render_report(target, pe, findings, hard, attack, libsres, crypto, surface, ioctl,
                            search, gaps)
    n_sinks = sum(len(v) for v in (attack.get("sinks") or {}).values())
    summary = (f"{target['format']} {target['arch']}, {len(findings)} findings, "
               f"{n_sinks} dangerous sinks, {len(attack.get('sources') or {})} input sources")
    raw_strings = _strings(data, min_len=6)
    attack_surface = {
        "sinks": attack.get("sinks", {}),
        "sources": attack.get("sources", {}),
        "note": "Attack surface / investigation targets — NOT vulnerabilities. Presence of these "
                "APIs only tells the analyst where to point static (Ghidra xrefs / source→sink) and "
                "dynamic (x64dbg) analysis. A finding is recorded only once a path is demonstrated.",
    }
    return {"target": target, "findings": findings, "hardening": hard,
            "attack_surface": attack_surface, "load_surface": surface or {},
            "ioctl_surface": ioctl or {}, "library_search_path": search or {},
            "analysis_gaps": gaps,
            "strings": raw_strings[:2000], "imports": pe.get("imports", []),
            "sections": pe.get("sections", []),
            "report_markdown": report, "summary": summary}


def _render_report(target, pe, findings, hard=None, attack=None, libsres=None, crypto=None,
                   surface=None, ioctl=None, search=None, gaps=None) -> str:
    L = ["# Static Triage Report — " + target["file"], "",
         "*Offline analysis (no LLM).*", "",
         "## Target profile", "",
         f"- File: `{target['file']}`  ({target['size']} bytes)",
         f"- Format / Arch: {target['format']} / {target['arch']}",
         f"- MD5: `{target['md5']}`", f"- SHA256: `{target['sha256']}`",
         f"- Overall entropy: {target['entropy']}",
         f"- Imports: {target['import_count']}" if target["pefile"] else "- Imports: (pefile not installed)",
         ""]
    if hard and "text" in hard:
        L += [hard["text"], ""]
    if attack and "text" in attack:
        L += [attack["text"], ""]
    if libsres and "text" in libsres:
        L += [libsres["text"], ""]
    if crypto and "text" in crypto:
        L += [crypto["text"], ""]
    if surface:
        L += [winsurface.render(surface), ""]
    if ioctl and ioctl.get("applicable"):
        L += [winsurface.render_ioctls(ioctl), ""]
    if search and (search.get("entries") or search.get("coverage_gap")):
        L += [hardening.render_search_paths(search), ""]
    if gaps:
        L += ["## Coverage gaps", ""] + [f"- {g}" for g in gaps] + [""]
    if pe.get("sections"):
        L += ["## Sections", "", "| name | vsize | raw | entropy |", "|---|---|---|---|"]
        L += [f"| {s['name']} | {s['vsize']} | {s['rawsize']} | {s['entropy']} |" for s in pe["sections"]]
        L += [""]
    L += ["## Findings", ""]
    if not findings:
        L += ["No notable static indicators detected.", ""]
    for f in findings:
        L += [f"### [{f['severity']}/{f['status']}] {f['title']}",
              f"- {f.get('description','')}",
              f"- Evidence: {f.get('evidence_source','')} ({f.get('evidence_type','')})", ""]
    L += ["## Recommendation", "",
          "The dangerous sinks and input sources above are leads, not defects. Resolve the real "
          "call sites (Ghidra xrefs) and trace each sink argument back to an untrusted source "
          "before recording a finding; confirm dynamically (x64dbg) before promoting it to "
          "CONFIRMED. If the binary is packed, unpack it first — the import table is unreliable "
          "on packed samples.", ""]
    return "\n".join(L)
