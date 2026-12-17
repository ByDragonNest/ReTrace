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
import atexit
import hashlib
import json
import logging
import math
import os
import re
import subprocess
import sys
import threading
from typing import Any

from . import cryptosec, hardening, libs, sinks, winsurface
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


#: Printable strings kept in a result (`strings`).
MAX_STRINGS = 2000


def _strings(data: bytes, min_len: int = 5, limit: "int | None" = None) -> "list[str]":
    """The ASCII printable runs of `data`, then its UTF-16LE ones; the first `limit` of them.
    Stops matching at `limit`: collecting every run first cost fifteen times the file size in
    memory (20 MB of short runs: 292 MB) for a result cut to 2,000 strings (P2-4)."""
    out: list[str] = []
    for rx, codec in ((rb"[\x20-\x7e]{%d,}" % min_len, "ascii"),
                      (rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, "utf-16-le")):
        for m in re.finditer(rx, data):
            if limit is not None and len(out) >= limit:
                return out
            out.append(m.group().decode(codec, "ignore"))
    return out


def _section_length(section, size: int) -> "int | None":
    """`len(section.get_data())` without copying the bytes, or None: pefile slices the image
    from the adjusted raw pointer for SizeOfRawData bytes, never past PointerToRawData +
    SizeOfRawData, and the slice stops at the end of the image (`size` bytes)."""
    try:
        start = section.get_PointerToRawData_adj()
        end = min(start + section.SizeOfRawData,
                  section.PointerToRawData + section.SizeOfRawData, size)
    except Exception:  # noqa: BLE001 - a section pefile cannot place: read it as before
        return None
    return max(0, end - start)


def _pe_profile(data: bytes) -> dict[str, Any]:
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
    measured: dict[Any, float] = {}
    spent = 0
    for s in pe.sections:
        try:
            key = (s.get_PointerToRawData_adj(), s.SizeOfRawData)
        except Exception:  # noqa: BLE001
            key = None
        if key is None or key not in measured:
            # Past the budget only the sample is copied out of the image: copying each whole
            # section first cost (sections x file size), 2,048 sections over 64 MB took 6 s.
            full = _section_length(s, len(data)) if key is not None else None
            if full is not None and spent + full > _ENTROPY_BUDGET:
                raw = s.get_data(length=min(_ENTROPY_SAMPLE, s.SizeOfRawData))
            else:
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


#: The StringFileInfo keys kept in `version_info` (batch 31, A4), and each value's cap.
VERSION_KEYS = ("FileVersion", "ProductVersion", "CompanyName", "ProductName",
                "OriginalFilename")
VERSION_VALUE_MAX = 120
#: At most this many version tables and debug entries are read: a hostile file can declare
#: thousands.
_VERSION_TABLES_MAX = 8


def _version_text(raw: Any) -> str:
    """A version resource value as one printable line of at most VERSION_VALUE_MAX characters:
    the target's own text, shown to a model inside a frame."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw or "")
    text = "".join(ch if ch.isprintable() else " " for ch in text.replace("\x00", ""))
    return " ".join(text.split())[:VERSION_VALUE_MAX]


def version_info(pe_obj: Any, gaps: list[str]) -> dict[str, str]:
    """{FileVersion, ProductVersion, CompanyName, ProductName, OriginalFilename, PDB}: what the
    PE's version resource and its CodeView debug entry say, each present key a capped line. The
    lead and its roles read it from the working memory instead of hunting for it (the owner's
    third run spent delegations on it). The two directories are read apart, each guarded
    (`_guarded`, a coverage gap in `gaps`): a crafted debug directory does not cost the version
    resource, nor the other way round."""
    out: dict[str, str] = dict(_guarded("The version resource reader", gaps, _version_strings,
                                        pe_obj) or {})
    pdb = _guarded("The debug directory reader", gaps, _pdb_path, pe_obj)
    if pdb:
        out["PDB"] = pdb
    return out


def _version_strings(pe_obj: Any) -> dict[str, str]:
    """The StringFileInfo keys of VERSION_KEYS from the version resource."""
    pe_obj.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
    out: dict[str, str] = {}
    for info in (getattr(pe_obj, "FileInfo", None) or [])[:_VERSION_TABLES_MAX]:
        for entry in (info or [])[:_VERSION_TABLES_MAX]:
            if getattr(entry, "Key", b"") != b"StringFileInfo":
                continue
            for table in (getattr(entry, "StringTable", None) or [])[:_VERSION_TABLES_MAX]:
                for key in VERSION_KEYS:
                    value = (table.entries or {}).get(key.encode("ascii"))
                    if key not in out and value:
                        text = _version_text(value)
                        if text:
                            out[key] = text
    return out


def _pdb_path(pe_obj: Any) -> str:
    """The first CodeView entry's PDB path from the debug directory, "" when none."""
    pe_obj.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"]])
    for debug in (getattr(pe_obj, "DIRECTORY_ENTRY_DEBUG", None) or [])[:_VERSION_TABLES_MAX]:
        pdb = getattr(getattr(debug, "entry", None), "PdbFileName", None)
        text = _version_text(pdb) if pdb else ""
        if text:
            return text
    return ""


def _guarded(what: str, gaps: list[str], fn, *args):
    """`fn(*args)`, or None with a coverage gap naming `what` when it raises."""
    try:
        return fn(*args)
    except Exception as exc:  # noqa: BLE001 - a reader's failure must not cost the baseline
        gaps.append(f"{what} failed on this file ({type(exc).__name__}); its results are not "
                    "in this report.")
        return None


def _read(what: str, gaps: list[str], applies: Any, read, judge):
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


def analyze(path: str) -> dict[str, Any]:
    if not os.path.isfile(path):
        return {"error": f"File not found: {path}"}
    with open(path, "rb") as fh:
        data = fh.read()
    md5 = hashlib.md5(data).hexdigest()
    sha256 = hashlib.sha256(data).hexdigest()
    is_pe = data[:2] == b"MZ"
    overall_entropy = round(_entropy(data), 2)

    pe: dict[str, Any] = _pe_profile(data) if is_pe else {"pefile": False}
    # The parsed image, handed to the W4-5 readers so they do not parse it again; never returned.
    pe_obj = pe.pop("_pe", None)
    imports: list[str] = list(pe.get("imports") or [])
    # A ReTrace finding is a *vulnerability lead*, not an inventory of which APIs a program imports.
    # "CreateFile / sprintf / LoadLibrary are present" is attack-surface mapping — it is not a
    # vulnerability and it drowns the report in noise. So the offline seed does NOT emit
    # sink-presence findings. Those live in `attack_surface` below purely as investigation targets
    # for the static/dynamic phase; only a demonstrated source→sink path (via Ghidra xrefs) or an
    # observed runtime behaviour (x64dbg/procmon) becomes an actual finding.
    findings: list[dict[str, Any]] = []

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
    # Each reader below runs guarded: one that fails on a hostile input becomes a coverage gap in
    # the report, and the rest of the baseline (mitigations, other readers) is kept.
    gaps: list[str] = []
    parsed_pe = is_pe and pe.get("pefile") and not pe.get("error")
    version = version_info(pe_obj, gaps) if parsed_pe else None
    if version:
        target["version_info"] = version
    hard = hardening.audit(path)
    if hard.get("findings"):
        findings = hard["findings"] + findings   # mitigation gaps first — they frame exploitability
    # Sink/source inventory: kept ONLY as attack-surface context (where to point Ghidra/x64dbg),
    # never as findings. Presence of a dangerous sink is not a vulnerability.
    attack = sinks.inventory(imports)
    libsres = _guarded("Component fingerprinting and the lifecycle table", gaps,
                       libs.audit, path) or {}
    if libsres.get("findings"):
        findings = findings + libsres["findings"]
    crypto = cryptosec.scan(data, imports)
    if crypto.get("findings"):
        findings = findings + crypto["findings"]
    # Windows load surface (W4-5): imports looked up in the application directory first. A lead
    # for the ACL check, an INFO indicator at most; only for an image that parsed.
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
    raw_strings = _strings(data, min_len=6, limit=MAX_STRINGS)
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
            "strings": raw_strings[:MAX_STRINGS], "imports": pe.get("imports", []),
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


# --------------------------------------------------------------------------- the bounded pass
# `analyze` reads every target, hostile or not, before any model or analyst looks at it. Run in
# the caller's process it had no wall-clock limit (threat-model T-2): a reader looping on a
# crafted header held a worker thread, and its memory, until the server stopped, and a thread
# cannot be cancelled. `analyze_bounded` runs it in a child process (`_static_worker.py`) that is
# killed at its deadline; every caller goes through it.

log = logging.getLogger("reforge.static_analysis")

#: The deadline and memory cap when the settings cannot be read (`settings.Settings`
#: `static_analysis_timeout_s`, `static_analysis_max_memory_mb`, same defaults).
DEFAULT_DEADLINE_S = 600
DEFAULT_MEMORY_MB = 4096
#: Passes at once when the settings cannot be read (`static_analysis_max_parallel`).
DEFAULT_MAX_PARALLEL = 1
#: The most bytes of the child's answer read. A real result is a few MB at most (2,000 strings,
#: the findings, the report); past this the answer is refused and the child killed.
MAX_RESULT_BYTES = 64 * 1024 * 1024
#: The child's script, from the same tree as this module, so it runs this code.
_WORKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_static_worker.py")
#: The child's exit statuses with a meaning (`_static_worker`).
_ORPHANED, _OUT_OF_MEMORY, _BAD_REQUEST = 70, 71, 72
#: Children running now, killed if this process exits first (`_kill_running`).
_CHILDREN: set[subprocess.Popen[bytes]] = set()
_CHILDREN_LOCK = threading.Lock()

#: The keys of a result of `analyze` and the type of each; an answer of any other shape is
#: refused. The list keys also fix the type of their items.
_RESULT_SHAPE: dict[str, type] = {
    "target": dict, "findings": list, "hardening": dict, "attack_surface": dict,
    "load_surface": dict, "ioctl_surface": dict, "library_search_path": dict,
    "analysis_gaps": list, "strings": list, "imports": list, "sections": list,
    "report_markdown": str, "summary": str}
_ITEM_TYPE: dict[str, type] = {"findings": dict, "sections": dict, "analysis_gaps": str,
                               "strings": str, "imports": str}

_ATTACK_SURFACE_NOTE = ("Attack surface / investigation targets — NOT vulnerabilities. Presence "
                        "of these APIs only tells the analyst where to point static (Ghidra xrefs "
                        "/ source→sink) and dynamic (x64dbg) analysis. A finding is recorded only "
                        "once a path is demonstrated.")


def limits() -> tuple[int, int]:
    """(deadline in seconds, memory cap in MB, 0 for none) of the bounded pass, from the
    settings (`REFORGE_STATIC_ANALYSIS_TIMEOUT_S`, `REFORGE_STATIC_ANALYSIS_MAX_MEMORY_MB` in the
    environment), else the defaults."""
    try:
        from . import config
        s = config.SETTINGS
        return int(s.static_analysis_timeout_s), int(s.static_analysis_max_memory_mb)
    except Exception:  # noqa: BLE001 - no settings in this process: the shipped defaults
        return DEFAULT_DEADLINE_S, DEFAULT_MEMORY_MB


def max_parallel() -> int:
    """How many bounded passes may run at once (`static_analysis_max_parallel`), else 1."""
    try:
        from . import config
        return max(1, int(config.SETTINGS.static_analysis_max_parallel))
    except Exception:  # noqa: BLE001 - no settings in this process: one at a time
        return DEFAULT_MAX_PARALLEL


class _Slots:
    """At most `max_parallel()` children at once, process-wide. The limit is read at each
    acquire, so a settings change applies to the next pass."""

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self.running = 0

    def __enter__(self) -> "_Slots":
        with self._cond:
            while self.running >= max_parallel():
                self._cond.wait()
            self.running += 1
        return self

    def __exit__(self, *exc: object) -> None:
        with self._cond:
            self.running -= 1
            self._cond.notify_all()


_SLOTS = _Slots()


def _file_key(path: str) -> tuple[Any, ...] | None:
    """What identifies the file's content without reading it: device, inode, size and both
    change times (any write moves the status-change time). None when it cannot be read."""
    try:
        st = os.stat(path)
    except (OSError, ValueError):
        return None
    return (os.path.realpath(path), st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns,
            st.st_ctime_ns)


class _Results:
    """The last few finished passes, by `_file_key`: the agent's baseline, the artifact
    overview and the binary heuristics read the same upload, and one pass serves all three. A
    stopped pass is not kept (the next caller tries again). Each hit is a fresh copy."""

    def __init__(self, size: int = 8) -> None:
        self._lock = threading.Lock()
        self._size = size
        self._items: dict[tuple[Any, ...], str] = {}

    def get(self, key: tuple[Any, ...] | None) -> dict[str, Any] | None:
        if key is None:
            return None
        with self._lock:
            text = self._items.pop(key, None)
            if text is None:
                return None
            self._items[key] = text            # most recent last
        return json.loads(text)

    def put(self, key: tuple[Any, ...] | None, result: dict[str, Any]) -> None:
        if key is None:
            return
        text = json.dumps(result)
        with self._lock:
            self._items.pop(key, None)
            self._items[key] = text
            while len(self._items) > self._size:
                self._items.pop(next(iter(self._items)))

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


_RESULTS = _Results()


def _child_env() -> dict[str, str]:
    """The child's whole environment: no credential, token or REFORGE_* value of this process.
    Windows needs its system folder to start an interpreter at all."""
    env = {"PATH": os.defpath}
    if os.name == "nt":
        for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP"):
            if os.environ.get(key):
                env[key] = os.environ[key]
    return env


def _kill(proc: subprocess.Popen[bytes]) -> None:
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        pass


@atexit.register
def _kill_running() -> None:
    """A pass still running when this process exits is killed (its child also exits by itself
    when its standard input closes, `_static_worker._watch_server`)."""
    with _CHILDREN_LOCK:
        running = list(_CHILDREN)
    for proc in running:
        if proc.poll() is None:
            _kill(proc)


def _well_formed(result: Any) -> bool:
    """True for an answer shaped like a result of `analyze`: every key, each of its type, or
    the single "error" text of a file that went away."""
    if not isinstance(result, dict):
        return False
    if set(result) == {"error"}:
        return isinstance(result["error"], str)
    if set(result) != set(_RESULT_SHAPE):
        return False
    if not all(isinstance(result[k], kind) for k, kind in _RESULT_SHAPE.items()):
        return False
    return all(isinstance(item, kind) for k, kind in _ITEM_TYPE.items() for item in result[k])


def _how(code: int | None) -> str:
    import signal
    if code == _OUT_OF_MEMORY:
        return "memory"
    if isinstance(code, int) and code < 0:
        if -code == getattr(signal, "SIGXCPU", None):
            return "cpu"
        return f"killed by signal {-code}"
    return f"exit status {code}"


def _run_child(path: str, deadline: int, memory_mb: int) -> tuple[dict[str, Any] | None, str]:
    """(the child's analysis, "") or (None, why it has none): "timeout", "memory", "cpu",
    "oversize", "malformed", or a short account of a crash. Never raises; returns at the
    deadline at the latest (plus the kill), and leaves no thread blocked behind."""
    request = json.dumps({"path": path, "budget": deadline, "memory_mb": memory_mb,
                          "sys_path": [p for p in sys.path if isinstance(p, str)]}).encode()
    try:
        # `-I`: no PYTHON* variable, user site or script folder in the child's import path; the
        # worker sets it to this process's own (`_static_worker._import_path`).
        proc = subprocess.Popen([sys.executable, "-I", _WORKER], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                env=_child_env(), close_fds=True)
    except (OSError, ValueError) as exc:
        return None, f"could not be started ({type(exc).__name__})"
    with _CHILDREN_LOCK:
        _CHILDREN.add(proc)
    chunks: list[bytes] = []
    oversize = threading.Event()

    def feed() -> None:
        # In its own thread: a child that never reads cannot block the caller on a full pipe.
        try:
            if proc.stdin is not None:
                proc.stdin.write(request + b"\n")
                proc.stdin.flush()
        except (OSError, ValueError):
            pass                       # the child is gone: its exit status says why

    def read() -> None:
        size = 0
        try:
            while proc.stdout is not None:
                chunk = proc.stdout.read1(1024 * 1024)
                if not chunk:
                    return
                size += len(chunk)
                if size > MAX_RESULT_BYTES:
                    oversize.set()
                    _kill(proc)        # at once: nothing more of it would be read
                    return
                chunks.append(chunk)
        except (OSError, ValueError):
            pass

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    threading.Thread(target=feed, daemon=True).start()
    try:
        try:
            proc.wait(timeout=deadline)
        except subprocess.TimeoutExpired:
            _kill(proc)
            return None, "timeout"
        reader.join(30)
        if oversize.is_set():
            return None, "oversize"
    finally:
        if proc.poll() is None:
            _kill(proc)
        for pipe in (proc.stdin, proc.stdout):
            try:
                if pipe:
                    pipe.close()
            except OSError:
                pass
        with _CHILDREN_LOCK:
            _CHILDREN.discard(proc)
    raw = b"".join(chunks)
    if not raw:
        return None, _how(proc.returncode)
    try:
        answer = json.loads(raw.decode("utf-8"))
    except ValueError:
        return None, "malformed"
    if not isinstance(answer, dict):
        return None, "malformed"
    if "ok" in answer and set(answer) == {"ok"}:
        return (answer["ok"], "") if _well_formed(answer["ok"]) else (None, "malformed")
    error, detail = answer.get("error"), answer.get("detail")
    if error == "memory":
        return None, "memory"
    if error == "crash" and isinstance(detail, str) and detail.isidentifier():
        return None, f"failed with {detail}"
    if error == "import" and isinstance(detail, str):
        return None, "could not load its readers (" + detail.replace("\n", " ")[:300] + ")"
    return None, "malformed"


def _reason(why: str, deadline: int, memory_mb: int) -> str:
    if why == "timeout":
        return (f"did not finish within {deadline} s and was stopped (its process was killed; "
                "static_analysis_timeout_s sets the deadline)")
    if why == "memory":
        return (f"passed its memory cap of {memory_mb} MB and was stopped "
                "(static_analysis_max_memory_mb sets the cap)")
    if why == "cpu":
        return "passed its CPU-time limit and was stopped"
    if why == "oversize":
        return (f"produced a result larger than {MAX_RESULT_BYTES // (1024 * 1024)} MB, which "
                "was not read")
    if why == "malformed":
        return "returned a malformed result, which was not used"
    return f"ended without a result ({why})"


def _head(path: str) -> bytes:
    """The first four bytes of the regular file at `path`, or b"" (never blocks on a FIFO)."""
    import stat as _stat
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    except (OSError, ValueError):
        return b""
    try:
        if not _stat.S_ISREG(os.fstat(fd).st_mode):
            return b""
        return os.read(fd, 4)
    except OSError:
        return b""
    finally:
        os.close(fd)


def _gap_result(path: str, why: str, deadline: int, memory_mb: int) -> dict[str, Any]:
    """The result of a pass that was stopped: the file's identity, no reader's output, and one
    coverage gap that says why (in `analysis_gaps` and the report, as a failed reader's is)."""
    from . import binary_identity
    head = _head(path)
    fmt = "PE" if head[:2] == b"MZ" else "ELF" if head == b"\x7fELF" else "non-PE"
    sha256, _version = binary_identity.file_digest(path)
    try:
        size = os.path.getsize(path)
    except OSError:
        size = 0
    gap = (f"Static analysis {_reason(why, deadline, memory_mb)}. None of its results "
           "(mitigations, components, weak crypto, load surface, attack surface, strings) are "
           "in this report: analyse the binary in Ghidra, or raise the limit and run the "
           "analysis again.")
    target = {"file": os.path.basename(path), "path": path, "size": size, "format": fmt,
              "arch": "?", "md5": "", "sha256": sha256, "entropy": None, "import_count": 0,
              "pefile": False}
    report = "\n".join([
        "# Static Triage Report — " + target["file"], "", "*Offline analysis (no LLM).*", "",
        "## Target profile", "", f"- File: `{target['file']}`  ({size} bytes)",
        f"- Format: {fmt}", f"- SHA256: `{sha256 or 'not read'}`", "",
        "## Coverage gaps", "", f"- {gap}", ""])
    return {"target": target, "findings": [], "hardening": {},
            "attack_surface": {"sinks": {}, "sources": {}, "note": _ATTACK_SURFACE_NOTE},
            "load_surface": {}, "ioctl_surface": {}, "library_search_path": {},
            "analysis_gaps": [gap], "strings": [], "imports": [], "sections": [],
            "report_markdown": report, "summary": f"{fmt}, static analysis stopped ({why})",
            "stopped": why, "stopped_reason": _reason(why, deadline, memory_mb)}


def stopped_note(res: dict[str, Any]) -> str:
    """One sentence for a caller of `analyze_bounded` whose pass was stopped (`stopped` set):
    no findings then means "not analysed", never "nothing found". Empty when it finished."""
    if not isinstance(res, dict) or not res.get("stopped"):
        return ""
    reason = str(res.get("stopped_reason") or f"ended without a result ({res['stopped']})")
    return (f"Static analysis {reason}: the file was not analysed, so the absence of findings "
            "is not a clean result.")


def _mask_known_secrets(result: Any) -> Any:
    """`result` with every secret this process knows (provider keys, the access token: the
    redaction's `_known_secrets`) masked in each of its strings. In this process the analysis
    masks them in the text it redacts; the child has none of them to mask (it never loads the
    settings), so the server does it here, in every string, which is a superset."""
    from . import redact
    secrets = [s for s in redact._known_secrets() if s]
    if not secrets:
        return result

    def walk(value: Any) -> Any:
        if isinstance(value, str):
            for secret in secrets:
                if secret in value:
                    value = value.replace(secret, redact._MASK)
            return value
        if isinstance(value, list):
            return [walk(v) for v in value]
        if isinstance(value, dict):
            return {k: walk(v) for k, v in value.items()}
        return value

    return walk(result)


def analyze_bounded(path: str, *, deadline_s: int | None = None,
                    memory_mb: int | None = None) -> dict[str, Any]:
    """`analyze(path)`, run in a child process killed at the deadline: the entry point of every
    caller (the agent's baseline, the static job, `/api/analyze`, the artifact overview, the
    binary heuristics). The same result as `analyze` when the pass finishes. When it is stopped
    (deadline, memory cap, CPU limit, crash, an oversize or malformed answer) the result keeps
    the file's identity, has no findings, and carries a coverage gap saying why, with
    `stopped` naming the cause and `stopped_reason` saying it in words (`stopped_note`); the
    project goes on. Never raises.

    At most `static_analysis_max_parallel` children run at once (a caller waits for a slot
    before its deadline starts), and a finished pass is reused while the file is unchanged
    (`_file_key`): the upload's overview, its heuristics and the agent's baseline share one."""
    if not os.path.isfile(path):
        return {"error": f"File not found: {path}"}
    deadline, cap = limits()
    deadline = max(1, int(deadline if deadline_s is None else deadline_s))
    cap = max(0, int(cap if memory_mb is None else memory_mb))
    key = _file_key(path)
    result = _RESULTS.get(key)
    if result is not None:
        return _mask_known_secrets(result)
    with _SLOTS:
        # Another caller may have analysed the same file while this one waited for a slot.
        result = _RESULTS.get(key)
        if result is not None:
            return _mask_known_secrets(result)
        result, why = _run_child(path, deadline, cap)
    if result is not None:
        # Kept only when the file did not change while it was read.
        if key is not None and _file_key(path) == key:
            _RESULTS.put(key, result)
        return _mask_known_secrets(result)
    log.warning("static analysis stopped (%s)", why if why in (
        "timeout", "memory", "cpu", "oversize", "malformed") else "crash")
    return _gap_result(path, why, deadline, cap)
