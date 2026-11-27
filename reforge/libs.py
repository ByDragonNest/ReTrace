"""Third-party component fingerprinting for binary vulnerability auditing.

Detects embedded library version banners (OpenSSL, zlib, libpng, curl, SQLite, ...)
from the raw bytes of a binary. Each detected component is a lead toward *known* CVEs
(CWE-1395, dependency on a vulnerable third-party component). Identification is offline only:
there is no CVE lookup here. A keyword search ("openssl 1.1.1") returns CVEs for every version of
the library, which is noise, not evidence. Version-range matching lives in the `sbom` MCP server
(Grype / OSV), which takes these components as input.

Detection is signature-based (version strings), so it's high-precision but not exhaustive:
statically-linked code with stripped banners won't be seen. Banners are searched in the raw bytes
and in the file's UTF-16LE text runs (Windows resources store strings that way), so the static
baseline and the sbom server's `detect_components` see the same components.

Every input is bounded, because the target is attacker-shaped: at most MAX_READ_BYTES are read,
at most WIDE_TEXT_BUDGET bytes of UTF-16 text are narrowed, each pattern stops after
MAX_MATCHES_PER_PATTERN matches, and at most MAX_VERSIONS_PER_LIBRARY versions per library and
MAX_COMPONENTS components are kept. Hitting any bound sets `truncated` and says why.
"""
import re
from typing import Any, Dict, Iterator, List

# (display name, compiled byte-regex with a version group, lookup name for sbom's cve_lookup)
_PATTERNS = [
    ("OpenSSL",        rb"OpenSSL (\d+\.\d+\.\d+[a-z]?)", "openssl"),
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
_COMPILED = [(name, re.compile(rx), kw) for name, rx, kw in _PATTERNS]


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


def _wide_chunks(data: bytes, notes: List[str]) -> Iterator[bytes]:
    """UTF-16LE printable runs of `data`, narrowed to ASCII and joined into ~WIDE_CHUNK chunks."""
    buf: List[bytes] = []
    size = used = 0
    for m in _WIDE_RUN.finditer(data):
        start, chars = m.start(), (m.end() - m.start()) // 2
        while chars > 0:
            if used >= WIDE_TEXT_BUDGET:
                notes.append(f"UTF-16 text beyond {WIDE_TEXT_BUDGET // (1024 * 1024)} MB "
                             "was not scanned")
                if buf:
                    yield b"\n".join(buf)
                return
            take = min(chars, WIDE_CHUNK, WIDE_TEXT_BUDGET - used)
            buf.append(data[start:start + 2 * take:2])     # every other byte: the ASCII half
            size += take + 1
            used += take
            if size >= WIDE_CHUNK:
                yield b"\n".join(buf)
                buf, size = [], 0
            if take == chars:
                break
            step = max(take - _WIDE_OVERLAP, 1)
            start += 2 * step
            chars -= step
    if buf:
        yield b"\n".join(buf)


def scan(data: bytes) -> Dict[str, Any]:
    """Detected components plus whether a bound cut the result short.

    Returns {"components": [{library, version, keyword}], "truncated": bool, "notes": [...]}.
    Components are deduplicated by (library, version)."""
    seen = set()
    per_library: Dict[str, int] = {}
    out: List[Dict[str, Any]] = []
    notes: List[str] = []
    capped: set = set()

    def feed(blob: bytes) -> bool:
        """Scan one blob; False once the component cap is reached."""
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
                out.append({"library": name, "version": ver, "keyword": kw})
        return True

    if feed(data):
        for chunk in _wide_chunks(data, notes):
            if not feed(chunk):
                break
    notes = list(dict.fromkeys(notes))
    return {"components": out, "truncated": bool(notes), "notes": notes}


def fingerprint(data: bytes) -> List[Dict[str, Any]]:
    """Return detected components: [{library, version, keyword}], deduped and bounded (`scan`)."""
    return scan(data)["components"]


def scan_file(path: str, limit: int = MAX_READ_BYTES) -> Dict[str, Any]:
    """`scan` on the first `limit` bytes of `path`; never reads more than limit + 1 bytes.
    Raises OSError when the file cannot be read."""
    with open(path, "rb") as fh:
        data = fh.read(limit)
        more = bool(fh.read(1))
    res = scan(data)
    if more:
        res["notes"].insert(0, f"only the first {limit // (1024 * 1024)} MB of the file were scanned")
        res["truncated"] = True
    return res


def audit(path: str) -> Dict[str, Any]:
    """Offline component identification for the static baseline. Each component becomes a
    HYPOTHESIS lead (CWE-1395); no CVE is attached here."""
    try:
        scanned = scan_file(path)
    except OSError as e:
        return {"error": f"cannot read file: {e}"}
    components = scanned["components"]
    findings = []
    for c in components:
        sev = "LOW"
        desc = (f"Third-party component detected: {c['library']} {c['version']}. "
                "Check the CVEs that affect this exact version (a version-range match such as "
                "OSV or the vendor's advisories, not a keyword search).")
        findings.append({
            "title": f"Third-party library: {c['library']} {c['version']}",
            "severity": sev, "status": "HYPOTHESIS", "vuln_type": "third_party_component",
            "cwe": "CWE-1395", "location": "embedded version strings",
            "potential_severity": sev,
            "evidence_source": "version banner", "evidence_type": "string signature",
            "evidence": f"Version banner found in the binary: {c['library']} {c['version']}"
                        + (f" — match: '{c.get('match')}'." if c.get("match") else "."),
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
        })
    res = {"components": components, "findings": findings,
           "truncated": scanned["truncated"], "notes": scanned["notes"]}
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
    L = ["## Third-party components", "", "| Library | Version |", "|---|---|"]
    for c in comps:
        L.append(f"| {c['library']} | {c['version']} |")
    L += ["", f"{len(comps)} components detected from version banners (offline). Match each "
              "version against known CVEs by version range (the sbom server's cve_lookup, or the "
              "vendor's advisories).", ""]
    if cut:
        L += [cut.strip(), ""]
    return "\n".join(L)
