"""Third-party component fingerprinting for binary vulnerability auditing.

Detects embedded library version banners (OpenSSL, zlib, libpng, curl, SQLite, ...)
from the raw bytes of a binary. Each detected component is a lead toward *known* CVEs
(CWE-1395, dependency on a vulnerable third-party component). Identification is offline only.
A keyword search ("openssl 1.1.1") returns CVEs for every version of the library, which is noise,
not evidence, so there is no CVE search here. What there is: a small dated table of fixed-in
versions and end-of-life branches (`data/component_lifecycle.json`, W4-5), matched by version
range. A component on an end-of-life branch, or below a fixed-in version the table lists, is a
MEDIUM HYPOTHESIS naming those advisories and the table's date; anything else stays a LOW
inventory lead, because the table is not complete. Full version-range matching lives in the
`sbom` MCP server (Grype / OSV), which takes these components as input.

Detection is signature-based (version strings), so it's high-precision but not exhaustive:
statically-linked code with stripped banners won't be seen. Banners are searched in the raw bytes
and in the file's UTF-16LE text runs (Windows resources store strings that way), so the static
baseline and the sbom server's `detect_components` see the same components.

Every input is bounded, because the target is attacker-shaped: at most MAX_READ_BYTES are read,
at most WIDE_TEXT_BUDGET bytes of UTF-16 text are narrowed, each pattern stops after
MAX_MATCHES_PER_PATTERN matches, and at most MAX_VERSIONS_PER_LIBRARY versions per library and
MAX_COMPONENTS components are kept. Hitting any bound sets `truncated` and says why.
"""
import bisect
import datetime
import functools
import json
import os
import re
from array import array
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

# (display name, compiled byte-regex with a version group, lookup name for sbom's cve_lookup)
_PATTERNS = [
    # The letter suffix runs to two letters on 1.0.2 (1.0.2za .. 1.0.2zi): one letter would read
    # 1.0.2zd as 1.0.2z, below the fixed-in version of an advisory it is not affected by.
    ("OpenSSL",        rb"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})(?![a-z])", "openssl"),
    ("LibreSSL",       rb"LibreSSL (\d+\.\d+\.\d+)",      "libressl"),
    ("mbedTLS",        rb"[Mm]bed ?TLS (\d+\.\d+\.\d+)",  "mbedtls"),   # "mbed TLS 2.x", "Mbed TLS 3.x"
    ("wolfSSL",        rb"wolfSSL (\d+\.\d+\.\d+)",       "wolfssl"),
    ("zlib",           rb"(?:in|de)flate (\d+\.\d+(?:\.\d+)?) Copyright", "zlib"),  # 1.3 has two parts
    ("zlib",           rb"zlib version (\d+\.\d+\.\d+)",  "zlib"),
    ("libpng",         rb"libpng version (\d+\.\d+\.\d+)", "libpng"),
    ("libcurl",        rb"libcurl/(\d+\.\d+\.\d+)",       "curl"),
    ("curl",           rb"\bcurl/(\d+\.\d+\.\d+)",        "curl"),
    ("SQLite",         rb"SQLite (?:version )?(\d+\.\d+\.\d+)", "sqlite"),
    ("PCRE2",          rb"PCRE2? (\d+\.\d+)",             "pcre"),
    ("libexpat",       rb"expat_(\d+\.\d+\.\d+)",         "expat"),
    ("libxml2",        rb"libxml2 (\d+\.\d+\.\d+)",       "libxml2"),
    ("bzip2",          rb"bzip2-(\d+\.\d+\.\d+)",         "bzip2"),
    ("libssh2",        rb"libssh2[_/](\d+\.\d+\.\d+)",    "libssh2"),
    ("OpenSSH",        rb"OpenSSH_(\d+\.\d+(?:p\d+)?)",   "openssh"),
    ("nginx",          rb"nginx/(\d+\.\d+\.\d+)",         "nginx"),
    ("libjpeg-turbo",  rb"libjpeg-turbo version (\d+\.\d+\.\d+)", "libjpeg-turbo"),
    ("FreeType",       rb"FreeType (\d+\.\d+\.\d+)",      "freetype"),
    ("Lua",            rb"Lua (\d+\.\d+\.\d+)",           "lua"),
    ("zstd",           rb"Zstandard v?(\d+\.\d+\.\d+)",   "zstd"),
    ("Boost",          rb"Boost (\d+\.\d+\.\d+)",         "boost"),
    ("Qt",             rb"Qt (\d+\.\d+\.\d+)",            "qt"),
    ("libtiff",        rb"LIBTIFF, Version (\d+\.\d+\.\d+)", "libtiff"),
    ("c-ares",         rb"c-ares (\d+\.\d+\.\d+)",        "c-ares"),
]
#: Every `\d+` of the table is compiled as at most six digits that must end there: an unbounded
#: run used to be read whole (int() of thousands of digits raises, and the static baseline was
#: lost), and "OpenSSL 3.0.13abc" backtracked to "3.0.1".
_DIGITS = rb"\d{1,6}(?![0-9])"
_COMPILED = [(name, re.compile(rx.replace(rb"\d+", _DIGITS)), kw) for name, rx, kw in _PATTERNS]


#: Bytes of the target read for fingerprinting; the rest of a larger file is not scanned.
MAX_READ_BYTES = 200 * 1024 * 1024
#: Total UTF-16LE text narrowed to ASCII and scanned, across all runs.
WIDE_TEXT_BUDGET = 32 * 1024 * 1024
#: Narrowed text is scanned in chunks of about this size, so memory stays flat.
WIDE_CHUNK = 1024 * 1024
#: Characters shared by two chunks cut from one long run, so a banner on the cut is still seen.
_WIDE_OVERLAP = 128
MAX_MATCHES_PER_PATTERN = 4096
MAX_VERSIONS_PER_LIBRARY = 8
MAX_COMPONENTS = 128

try:
    # Possessive (Python 3.11+). The plain greedy `{6,}` keeps a backtracking entry per character:
    # one 20 MB run of "A\0" cost about 730 MB inside the regex engine.
    _WIDE_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){6,}+")
except re.error:
    # Python 3.10 has no possessive repeats: bound each match instead. A run longer than 4096
    # characters is then read as consecutive pieces, and a banner across a piece boundary is missed.
    _WIDE_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){6,4096}")


#: Bytes of printable context kept on each side of a banner (`context`): 40 bytes in all.
CONTEXT_BYTES = 20


def _context(text: bytes, start: int, end: int, wide: bool = False) -> str:
    """The banner with up to CONTEXT_BYTES printable bytes on each side, non-printables as `.`.
    In narrowed UTF-16 text the context stays inside the banner's own run (runs are joined with
    a newline, which a run never contains), so text from elsewhere in the file is not shown."""
    lo, hi = max(0, start - CONTEXT_BYTES), min(len(text), end + CONTEXT_BYTES)
    if wide:
        lo = max(lo, text.rfind(b"\n", 0, start) + 1)
        nl = text.find(b"\n", end)
        hi = min(hi, nl if nl >= 0 else hi)
    return "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in text[lo:hi])


class _WideChunk(bytes):
    """A chunk of narrowed UTF-16 text that knows where each of its pieces came from: piece `i`
    starts at position `starts[i]` in the chunk and at file offset `offsets[i]`."""
    starts: "array[int]"
    offsets: "array[int]"

    def file_offset(self, pos: int) -> int:
        i = max(bisect.bisect_right(self.starts, pos) - 1, 0)
        return self.offsets[i] + 2 * (pos - self.starts[i])


def _wide_chunks(data: bytes, notes: List[str]) -> Iterator[bytes]:
    """UTF-16LE printable runs of `data`, narrowed to ASCII and joined into ~WIDE_CHUNK chunks.
    Each chunk is a `_WideChunk`: a position in it maps back to a file offset."""
    buf: List[bytes] = []
    # Compact (8 bytes a piece): an adversarial file holds millions of short runs.
    starts, offsets = array("q"), array("q")

    def chunk() -> bytes:
        out = _WideChunk(b"\n".join(buf))
        out.starts, out.offsets = starts, offsets
        return out

    size = used = 0
    for m in _WIDE_RUN.finditer(data):
        start, chars = m.start(), (m.end() - m.start()) // 2
        while chars > 0:
            if used >= WIDE_TEXT_BUDGET:
                notes.append(f"UTF-16 text beyond {WIDE_TEXT_BUDGET // (1024 * 1024)} MB "
                             "was not scanned")
                if buf:
                    yield chunk()
                return
            take = min(chars, WIDE_CHUNK, WIDE_TEXT_BUDGET - used)
            starts.append(size)
            offsets.append(start)
            buf.append(data[start:start + 2 * take:2])     # every other byte: the ASCII half
            size += take + 1
            used += take
            if size >= WIDE_CHUNK:
                yield chunk()
                buf, starts, offsets, size = [], array("q"), array("q"), 0
            if take == chars:
                break
            step = max(take - _WIDE_OVERLAP, 1)
            start += 2 * step
            chars -= step
    if buf:
        yield chunk()


def scan(data: bytes) -> Dict[str, Any]:
    """Detected components plus whether a bound cut the result short.

    Returns {"components": [{library, version, keyword, offset, encoding, match, context}],
    "truncated": bool, "notes": [...]}. Components are deduplicated by (library, version); each
    keeps its first banner: `offset` is the file offset of its first byte (in the raw bytes, or of
    its first UTF-16LE character when `encoding` is "utf-16le"), `match` the banner and `context`
    the banner with up to 20 printable bytes on each side."""
    seen = set()
    per_library: Dict[str, int] = {}
    out: List[Dict[str, Any]] = []
    notes: List[str] = []
    capped: set = set()

    def feed(blob: bytes, locate: Callable[[int], int], encoding: str) -> bool:
        """Scan one blob; False once the component cap is reached. `locate` maps a position in
        the blob to a file offset."""
        for name, rx, kw in _COMPILED:
            if name in capped:
                continue
            for n, m in enumerate(rx.finditer(blob)):
                if n >= MAX_MATCHES_PER_PATTERN:
                    notes.append(f"{name}: more than {MAX_MATCHES_PER_PATTERN} banner matches; "
                                 "the rest were not read")
                    break
                ver = m.group(1).decode("ascii", "ignore")
                key = (name, ver)
                if key in seen:
                    continue
                if per_library.get(name, 0) >= MAX_VERSIONS_PER_LIBRARY:
                    capped.add(name)
                    notes.append(f"{name}: more than {MAX_VERSIONS_PER_LIBRARY} distinct versions; "
                                 "only the first are listed")
                    break
                if len(out) >= MAX_COMPONENTS:
                    notes.append(f"more than {MAX_COMPONENTS} components; only the first are listed")
                    return False
                seen.add(key)
                per_library[name] = per_library.get(name, 0) + 1
                out.append({"library": name, "version": ver, "keyword": kw,
                            "offset": locate(m.start()), "encoding": encoding,
                            "match": m.group(0).decode("ascii", "replace"),
                            "context": _context(blob, m.start(), m.end(),
                                                wide=encoding != "ascii")})
        return True

    if feed(data, lambda pos: pos, "ascii"):
        for chunk in _wide_chunks(data, notes):
            if not feed(chunk, chunk.file_offset, "utf-16le"):
                break
    notes = list(dict.fromkeys(notes))
    return {"components": out, "truncated": bool(notes), "notes": notes}


def fingerprint(data: bytes) -> List[Dict[str, Any]]:
    """Return detected components: [{library, version, keyword}], deduped and bounded (`scan`)."""
    return scan(data)["components"]


def scan_file(path: str, limit: int = MAX_READ_BYTES) -> Dict[str, Any]:
    """`scan` on the first `limit` bytes of `path`; never reads more than limit + 1 bytes.
    Raises OSError when the file cannot be read."""
    # The file's own size first: `read(limit)` reserves all of `limit` (200 MB) before it
    # reads, for a 2 KB file too, which an address-space cap counts (P2-4). A file that grew
    # since the stat is read on, still never past `limit`.
    try:
        size = os.stat(path).st_size
    except (OSError, ValueError):
        size = limit
    with open(path, "rb") as fh:
        data = fh.read(min(limit, max(size, 0)))
        rest, got = [], len(data)
        while got < limit:
            chunk = fh.read(min(limit - got, 1024 * 1024))
            if not chunk:
                break
            rest.append(chunk)
            got += len(chunk)
        if rest:
            data += b"".join(rest)
        more = bool(fh.read(1))
    res = scan(data)
    if more:
        res["notes"].insert(0, f"only the first {limit // (1024 * 1024)} MB of the file were scanned")
        res["truncated"] = True
    return res


def _banner_location(c: Dict[str, Any]) -> str:
    if c.get("offset") is None:
        return "embedded version strings"
    wide = " (UTF-16LE)" if c.get("encoding") == "utf-16le" else ""
    return f"embedded version banner{wide}, file offset 0x{c['offset']:X}"


def _banner_evidence(c: Dict[str, Any]) -> str:
    """What was read and where: the banner, its file offset and 40 bytes of context."""
    if c.get("offset") is None:
        return f"Version banner found in the binary: {c['library']} {c['version']}."
    wide = " in UTF-16LE text" if c.get("encoding") == "utf-16le" else ""
    context = str(c.get("context") or "").replace("`", "'")
    return (f"Version banner '{c.get('match')}' at file offset 0x{c['offset']:X} "
            f"({c['offset']}){wide}. Context: `…{context}…`.")


# --------------------------------------------------------------------------- lifecycle table
LIFECYCLE_PATH = Path(__file__).resolve().parent / "data" / "component_lifecycle.json"
_VERSION = re.compile(r"(\d{1,9}(?:\.\d{1,9}){0,7})([a-z]{0,3})(?:p(\d{1,6}))?$")
#: Past this age the table's verdicts are flagged for re-checking (they are not withheld).
STALE_AFTER_DAYS = 180


def version_key(version: str) -> Optional[Tuple[Tuple[int, ...], Tuple[int, str]]]:
    """An orderable key for the version strings the banners carry: numeric parts, then an
    OpenSSL-style letter suffix ordered by length and then alphabetically (1.0.2k < 1.0.2zd).
    None when the string is not of that shape (it is then never matched): at most eight
    dot-separated groups of at most nine digits, and a suffix of at most three letters."""
    text = str(version or "").strip()
    if len(text) > 80:
        return None
    m = _VERSION.match(text)
    if not m:
        return None
    nums = tuple(int(p) for p in m.group(1).split("."))
    while len(nums) > 1 and nums[-1] == 0:   # 1.3 == 1.3.0
        nums = nums[:-1]
    return nums, (len(m.group(2)), m.group(2))


@functools.lru_cache(maxsize=1)
def lifecycle_table() -> Dict[str, Any]:
    """The dated fixed-in / end-of-life table shipped with the package. A missing or unreadable
    table is an empty one with an `error`: every component is then `known: False` and the
    audit says why, instead of the static baseline failing."""
    try:
        with open(LIFECYCLE_PATH, encoding="utf-8") as fh:
            table = json.load(fh)
        datetime.date.fromisoformat(table["table_date"])
        if not isinstance(table.get("components"), dict):
            raise ValueError("no components object")
        return table
    except Exception as exc:  # noqa: BLE001 - a broken table must not cost the baseline
        return {"table_date": "", "components": {},
                "error": f"the component lifecycle table could not be read "
                         f"({type(exc).__name__}): no end-of-life or fixed-in verdict was made"}


def _in_range(key, rng: Dict[str, str]) -> bool:
    lo = version_key(rng["introduced"]) if rng.get("introduced") else None
    hi = version_key(rng["fixed"])
    return hi is not None and (lo is None or lo <= key) and key < hi


def lifecycle(keyword: str, version: str, table: Optional[Dict[str, Any]] = None,
              today: Optional[datetime.date] = None) -> Dict[str, Any]:
    """What the table says about one component version: {known, table_date, age_days, stale,
    branch, eol, end_of_life, advisories: [{id, summary, fixed}]}. `end_of_life` is judged
    against the table's date, not today's, so a verdict does not change between two runs of one
    table; `stale` says the table is older than STALE_AFTER_DAYS (re-check the verdict)."""
    table = table or lifecycle_table()
    date = table.get("table_date") or ""
    entry = (table.get("components") or {}).get(keyword)
    key = version_key(version)
    age = table_age_days(today, table) if date else None
    out: Dict[str, Any] = {"known": bool(entry) and key is not None, "table_date": date,
                           "age_days": age, "stale": age is not None and age > STALE_AFTER_DAYS,
                           "branch": "", "eol": "", "end_of_life": False, "advisories": []}
    if not out["known"]:
        return out
    nums = key[0]
    best = None
    for b in entry.get("branches") or []:
        bn = tuple(int(p) for p in b["branch"].split("."))
        padded = nums + (0,) * max(0, len(bn) - len(nums))
        if padded[:len(bn)] == bn and (best is None or len(bn) > len(best[0])):
            best = (bn, b)
    if best:
        out["branch"], out["eol"] = best[1]["branch"], best[1]["eol"]
        out["end_of_life"] = best[1]["eol"] < date
    for adv in entry.get("advisories") or []:
        for rng in adv["affected"]:
            if _in_range(key, rng):
                out["advisories"].append({"id": adv["id"], "summary": adv.get("summary", ""),
                                          "fixed": rng["fixed"]})
                break
    return out


def table_age_days(today: Optional[datetime.date] = None,
                   table: Optional[Dict[str, Any]] = None) -> Optional[int]:
    """Days from the table's date to `today` (the clock when not given); None without a date."""
    try:
        date = datetime.date.fromisoformat((table or lifecycle_table())["table_date"])
    except (KeyError, TypeError, ValueError):
        return None
    return ((today or _today()) - date).days


def _today() -> datetime.date:
    """The date the table's age is measured to (a seam for tests; the verdicts never use it)."""
    return datetime.date.today()


def stale_note(table_date: str, age_days: Optional[int]) -> str:
    return (f"ReTrace's offline component table is dated {table_date}, {age_days} days old: "
            "re-check its end-of-life and fixed-in verdicts against the upstream sources it "
            "lists, and update the table.")


def _lifecycle_note(c: Dict[str, Any], life: Dict[str, Any]) -> str:
    parts = []
    if life["end_of_life"]:
        parts.append(f"the {c['library']} {life['branch']} branch reached end of life on "
                     f"{life['eol']}: no further security fixes are published for it")
    if life["advisories"]:
        parts.append("version " + c["version"] + " is below the fixed-in version of " + "; ".join(
            f"{a['id']} ({a['summary']}, fixed in {a['fixed']})" for a in life["advisories"]))
    text = ("Per ReTrace's offline component table of " + life["table_date"] + ", "
            + ", and ".join(parts) + ".")
    if life.get("stale"):
        text += (f" The offline table dated {life['table_date']} is {life['age_days']} days "
                 "old: re-check.")
    return text


def audit(path: str) -> Dict[str, Any]:
    """Offline component identification for the static baseline. Each component is an inventory
    lead (LOW, CWE-1395); one the lifecycle table shows end-of-life or below a fixed-in version
    is a MEDIUM HYPOTHESIS naming those advisories."""
    try:
        scanned = scan_file(path)
    except OSError as e:
        return {"error": f"cannot read file: {e}"}
    components = scanned["components"]
    findings = []
    for c in components:
        life = lifecycle(c.get("keyword", ""), c["version"])
        c["lifecycle"] = life
        flagged = life["end_of_life"] or bool(life["advisories"])
        sev = "MEDIUM" if flagged else "LOW"
        desc = (f"Third-party component detected: {c['library']} {c['version']}. "
                "Check the CVEs that affect this exact version (a version-range match such as "
                "OSV or the vendor's advisories, not a keyword search).")
        evidence = _banner_evidence(c)
        if flagged:
            note = _lifecycle_note(c, life)
            desc = f"{desc} {note}"
            evidence = f"{evidence} {note}"
        elif life["known"]:
            supported = (f" Its {life['branch']} branch is supported until {life['eol']}."
                         if life["branch"] else "")
            desc = (f"{desc} No advisory in ReTrace's offline table of {life['table_date']} "
                    f"covers this version.{supported} The table is small and not a CVE feed: "
                    "this is not evidence that the version is safe.")
        finding = {
            "title": f"Third-party library: {c['library']} {c['version']}",
            "severity": sev, "status": "HYPOTHESIS", "vuln_type": "third_party_component",
            "cwe": "CWE-1395", "location": _banner_location(c),
            "potential_severity": sev,
            "evidence_source": "version banner", "evidence_type": "string signature",
            "evidence": evidence,
            # One banner is one fingerprint read from the bytes: an inventory lead (INDICATOR),
            # stated rather than inferred from the offset in `location`, which would otherwise
            # read as a located call site. A version the dated table places on an end-of-life
            # branch or below a fixed-in version is a HYPOTHESIS: the banner in its context plus
            # a published version range, still short of reachability.
            "evidence_bundle": ({"string_context": True} if flagged else {"isolated_only": True}),
            "missing_validation_steps": [
                "corroborate the component with a second independent fingerprint",
                "confirm code reachability and whether untrusted input reaches the vulnerable code",
                "separate identification / version match / CVE match / exploitability",
            ],
            "plain": ("The program includes a component from other developers at an outdated version. "
                      "If security issues are known for that version, the program may 'inherit' them "
                      "even if its own code is well written — but this must be verified for this build."),
            "description": desc,
            "impact": ("If the vulnerable code is reachable from untrusted input, this dependency may "
                       "expose the binary to the component's known issues (RCE, DoS, memory disclosure "
                       "or a cryptographic bypass). A library CVE is NOT automatically an application "
                       "RCE: reachability and exploitability require validation."),
            "recommendation": "Compare the version against the latest upstream and known CVEs (NVD); "
                              "update to the fixed release or apply the vendor's patches; "
                              "if the library is statically linked, recompile with the updated version.",
        }
        if flagged:
            finding["missing_validation_steps"] = [
                "confirm the banner is the linked code's and not a leftover string (a second "
                "fingerprint: symbols, function bytes)",
                "the vulnerable code path is reachable from untrusted input in this program",
                "no vendor back-port of the fix (distribution or vendor builds keep the version "
                "string)",
            ]
        findings.append(finding)
    res = {"components": components, "findings": findings,
           "truncated": scanned["truncated"], "notes": scanned["notes"]}
    table = lifecycle_table()
    age = table_age_days(None, table)
    if table.get("error"):
        res["lifecycle_note"] = table["error"] + "."
    elif age is not None and age > STALE_AFTER_DAYS:
        res["lifecycle_note"] = stale_note(table["table_date"], age)
    res["text"] = render(res)
    return res


def render(res: Dict[str, Any]) -> str:
    if "error" in res:
        return f"Library fingerprint: {res['error']}"
    comps = res.get("components", [])
    cut = ("\n\nTruncated: " + "; ".join(res.get("notes") or []) + "."
           if res.get("truncated") else "")
    if not comps:
        return ("## Third-party components\n\nNo known version banner detected "
                "(possible static linking with banners stripped)." + cut)
    L = ["## Third-party components", "", "| Library | Version | Offline table |", "|---|---|---|"]
    for c in comps:
        life = c.get("lifecycle") or {}
        verdict = []
        if life.get("end_of_life"):
            verdict.append(f"branch {life['branch']} end of life {life['eol']}")
        if life.get("advisories"):
            verdict.append(", ".join(a["id"] for a in life["advisories"]))
        if not verdict:
            verdict.append("no advisory listed" if life.get("known") else "not in the table")
        L.append(f"| {c['library']} | {c['version']} | {'; '.join(verdict)} |")
    L += ["", f"{len(comps)} components detected from version banners (offline). Match each "
              "version against known CVEs by version range (the sbom server's cve_lookup, or the "
              "vendor's advisories).", ""]
    if cut:
        L += [cut.strip(), ""]
    if res.get("lifecycle_note"):
        L += [res["lifecycle_note"], ""]
    return "\n".join(L)
