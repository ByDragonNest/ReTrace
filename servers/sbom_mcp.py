"""MCP server: SBOM generation and CVE matching for third-party components.

Component identification (`detect_components`) uses `reforge.libs.scan_file`, the same detector
the static baseline runs (raw bytes and UTF-16 text, bounded), so the model and the deterministic
path see the same components.
CVE matching is by version range, never by keyword: a keyword query for "openssl 1.1.1" returns
CVEs for every OpenSSL version ever. Syft produces CPEs and PURLs, and Grype/OSV match them against
version ranges, so you get "this exact version is affected" instead of "this library has had CVEs
at some point".

Falls back to the OSV.dev API when Grype is unavailable.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from collections import defaultdict
from typing import Annotated, Any

from pydantic import Field

# Resolve external tools without depending on the PATH the MCP client happened to inherit.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _out
from _contract import NAME_CAP, ToolError, offload, one_line, target_block
from _reforge_locator import ensure_reforge, missing_reforge_message
from _toolpath import missing_message as _tool_missing
from _toolpath import resolve as _tool

_REFORGE_ROOT, _TRIED = ensure_reforge()

from mcp.server.fastmcp import FastMCP

try:
    from reforge.libs import scan_file as _scan_file
    _IMPORT_ERROR = ""
except Exception as _e:  # noqa: BLE001
    _scan_file = None
    _IMPORT_ERROR = str(_e)

mcp = FastMCP("sbom")
CAP = 14000
SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "negligible": 0, "unknown": 0}


def _cap(s: str) -> str:
    return s[:CAP] + "\n…(truncated)" if len(s) > CAP else s


#: syft's and grype's own limit, in total for one tool call. It stays below the host's
#: `timeout_seconds` for these tools (manifests/sbom.json, 660 s), so this server's message, not
#: the host's, says what happened.
MAX_TIMEOUT = 600
Timeout = Annotated[int, Field(ge=10, le=MAX_TIMEOUT,
                               description="Seconds the scanner may run in total (10-600).")]


#: syft and grype each check for a newer release of themselves on every run unless told not to.
#: That is an outbound call nobody asked for; the vulnerability-DB update is a separate setting
#: (GRYPE_DB_AUTO_UPDATE) and is described by the manifest's `network` class.
_NO_SELF_UPDATE = {"SYFT_CHECK_FOR_APP_UPDATE": "false", "GRYPE_CHECK_FOR_APP_UPDATE": "false"}


def _run(cmd: list[str], timeout: int = 300) -> dict[str, Any]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace",
                           env={**os.environ, **_NO_SELF_UPDATE})
        return {"ok": p.returncode == 0, "out": p.stdout, "err": p.stderr, "rc": p.returncode}
    except FileNotFoundError:
        return {"ok": False, "err": f"not found: {cmd[0]}"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "err": f"timeout after {timeout}s", "timeout": True}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "err": str(e)}


# The contracts of the vulnerability-path tools (W4-4): described, bounded arguments.
TargetPath = Annotated[str, Field(
    min_length=1, max_length=4096, description="Absolute path of the binary to fingerprint.")]
#: The most vulnerabilities cve_lookup lists per call.
MAX_CVE_PAGE = 100


@mcp.tool()
def detect_components(path: TargetPath) -> str:
    """Use first for third-party code: fingerprint the libraries a binary embeds (OpenSSL, zlib,
    libpng, curl, SQLite, mbedTLS, libssh2, ...) and their versions from version banners,
    offline. Statically linked libraries are a common source of the highest-severity findings:
    nobody patches what they forgot they bundled.
    Returns: one line per component (library, version) with the exact cve_lookup call for it.
    A version is a lead, not a finding.
    Next: cve_lookup on each component, then show the vulnerable code is reachable before
    reporting a CVE."""
    if _scan_file is None:
        raise ToolError(missing_reforge_message("detect_components", _TRIED, _IMPORT_ERROR))
    if not os.path.isfile(path):
        raise ToolError(f"file not found: {path}. Pass the project target's path (the "
                        "placeholder ReTrace shows as Target).")
    try:
        res = _scan_file(path)
    except OSError as e:
        raise ToolError(f"Cannot read {os.path.basename(path)} for fingerprinting: {e}.") from None
    found = res["components"]
    cut = ("\nTruncated: " + "; ".join(res["notes"]) + "." if res["truncated"] else "")
    if not found:
        return ("No version banner recognised.\n"
                "That does not mean there are no dependencies: many libraries leave no banner. "
                "Try `generate_sbom` (Syft), which uses more techniques, or look for the symbols "
                "in the decompiler." + cut)
    lines = [f"# Components detected in {one_line(os.path.basename(path), NAME_CAP)} "
             f"({len(found)})\n"]
    for c in sorted(found, key=lambda c: (c["library"].lower(), c["version"])):
        lib, ver = one_line(c["library"], NAME_CAP), one_line(c["version"], 64)
        lines.append(f"- **{lib}** {ver}  "
                     f"(`cve_lookup(product=\"{one_line(c['keyword'], NAME_CAP)}\", "
                     f"version=\"{ver}\")`)")
    lines.append("\nEach is identified by a version string only. `cve_lookup` matches by version "
                 "range; a CVE for the version is still a candidate until the vulnerable code is "
                 "shown to be reachable.")
    if cut:
        lines.append(cut)
    return _out.cap("\n".join(lines), CAP, "the components above are in name order")


@mcp.tool()
@offload
def generate_sbom(path: str, output_path: str = "", timeout: Timeout = 300) -> str:
    """Generate a CycloneDX SBOM with Syft. Syft detects far more than version banners: package
    metadata, .NET assemblies, Go module info, embedded archives. Requires syft on PATH
    (https://github.com/anchore/syft)."""
    if not os.path.exists(path):
        raise ToolError(f"path not found: {path}. Pass the project target's path (the "
                        "placeholder ReTrace shows as Target).")
    syft = _tool("syft")
    if not syft:
        raise ToolError(_tool_missing("syft",
            "Download syft_<version>_windows_amd64.zip from "
            "https://github.com/anchore/syft/releases\n"
            "Without syft use `detect_components`, which needs no external tool."))
    budget = max(10, min(int(timeout), MAX_TIMEOUT))
    deadline = time.monotonic() + budget
    r = _run([syft, "scan", f"file:{path}", "-o", "cyclonedx-json"], budget)
    remaining = int(deadline - time.monotonic())
    if not r["ok"] and not r.get("timeout") and remaining >= 5:
        # syft before 0.80 has no `scan` subcommand; the retry gets what is left of the budget.
        r = _run([syft, f"file:{path}", "-o", "cyclonedx-json"], remaining)
    if not r["ok"]:
        if r.get("timeout"):
            raise ToolError(f"syft did not finish within {budget}s. Retry with a larger `timeout` "
                            f"(up to {MAX_TIMEOUT}), or use `detect_components`.")
        raise ToolError(f"Syft: error: {one_line(r.get('err', ''), 800)}")
    try:
        sbom = json.loads(r["out"])
    except json.JSONDecodeError:
        raise ToolError("Syft: non-JSON output. "
                        + target_block(r["out"], "Syft's output", 1500, keep="head")) from None

    comps = sbom.get("components", []) or []
    if output_path:
        try:
            with open(output_path, "w", encoding="utf-8") as fh:
                json.dump(sbom, fh, indent=2)
        except OSError as e:
            raise ToolError(f"error writing the SBOM to {output_path}: {e}. Choose a writable "
                            "output_path, or leave it empty to only list the components.") from None
    lines = [f"# SBOM: {one_line(os.path.basename(path), NAME_CAP)} — {len(comps)} components"]
    if output_path:
        lines.append(f"written to `{one_line(output_path, 400)}`")
    # Syft reads names, versions and purls out of the target (package metadata, assembly and
    # module info): one line each, capped, so a component cannot forge a row or a heading.
    for c in comps[:100]:
        purl = one_line(c.get("purl", "") or "", 300)
        lines.append(f"- {one_line(c.get('name', '?'), NAME_CAP)} "
                     f"{one_line(c.get('version', '?'), 64)}"
                     + (f"  `{purl}`" if purl else ""))
    if len(comps) > 100:
        lines.append(f"…{len(comps) - 100} more")
    lines.append("\nNow `scan_vulnerabilities` for the CVE matching.")
    return _cap("\n".join(lines))


@mcp.tool()
@offload
def scan_vulnerabilities(path: str, min_severity: str = "medium", timeout: Timeout = 300) -> str:
    """Match the components of a binary against known CVEs using Grype, which matches on version
    RANGES rather than keywords, so the false-positive rate is far lower than an NVD keyword search.
    min_severity: negligible|low|medium|high|critical. Requires grype on PATH."""
    if not os.path.exists(path):
        raise ToolError(f"path not found: {path}. Pass the project target's path (the "
                        "placeholder ReTrace shows as Target).")
    grype = _tool("grype")
    if not grype:
        raise ToolError(_tool_missing("grype",
            "Download grype_<version>_windows_amd64.zip from "
            "https://github.com/anchore/grype/releases\n"
            "Fallback with nothing to install: `detect_components` + `cve_lookup`."))
    budget = max(10, min(int(timeout), MAX_TIMEOUT))
    r = _run([grype, f"file:{path}", "-o", "json"], budget)
    if r.get("timeout"):
        raise ToolError(f"grype did not finish within {budget}s (its first run downloads the "
                        f"database). Retry with a larger `timeout` (up to {MAX_TIMEOUT}), or use "
                        "`detect_components` + `cve_lookup`.")
    combined = (r.get("out") or "") + (r.get("err") or "")

    # Grype fails loudly and unhelpfully when its vulnerability DB is missing or unreachable.
    # That is by far the most common setup problem, so translate it instead of dumping the log.
    if "database does not exist" in combined or "failed to load vulnerability db" in combined:
        offline = "403" in combined or "no such host" in combined or "timeout" in combined
        raise ToolError("Grype has no vulnerability database.\n\n"
                "Download it with:  `grype db update`  (the first time takes a few minutes)\n"
                "Check with:       `grype db status`\n\n"
                + ("⚠ The download was BLOCKED by the network (HTTP 403 / host unreachable). "
                   "In a corporate environment the Anchore DB endpoint is often filtered by the proxy.\n"
                   "  - behind a proxy: set HTTPS_PROXY and retry\n"
                   "  - closed network: download the DB from a machine with access and copy it into the\n"
                   "    cache (`grype db status` shows the path), then set\n"
                   "    GRYPE_DB_AUTO_UPDATE=false so it does not retry on every scan\n"
                   if offline else
                   "If the command fails, check connectivity and the proxy.\n")
                + "\nMeanwhile `detect_components` works with no network and no database.")

    if not r["ok"] and not r.get("out"):
        raise ToolError(f"Grype: error: {one_line(r.get('err') or '', 800)}")
    try:
        data = json.loads(r["out"])
    except json.JSONDecodeError:
        raise ToolError("Grype: non-JSON output. " + target_block(
            r.get("out") or r.get("err", ""), "Grype's output", 1500, keep="head")) from None

    floor = SEV_ORDER.get(min_severity.lower(), 2)
    matches = []
    for m in data.get("matches", []) or []:
        vuln = m.get("vulnerability", {})
        sev = (vuln.get("severity") or "unknown").lower()
        if SEV_ORDER.get(sev, 0) < floor:
            continue
        art = m.get("artifact", {})
        # The package name and version are read from the target; the rest from grype's
        # database. Every field is one line and capped before it is printed.
        matches.append({
            "id": one_line(vuln.get("id", "?"), 60),
            "severity": one_line(sev, 20),
            "package": one_line(art.get("name", "?"), NAME_CAP),
            "version": one_line(art.get("version", "?"), 64),
            "fixed_in": one_line(", ".join(str(v) for v in (vuln.get("fix", {}) or {}).get(
                "versions", []) or []) or "n/d", 200),
            "cvss": one_line(next((str(c.get("metrics", {}).get("baseScore"))
                                   for c in (vuln.get("cvss") or []) if c.get("metrics")),
                                  "n/d"), 20),
            "desc": one_line(vuln.get("description") or "", 200),
        })
    if not matches:
        return (f"No vulnerability of severity >= {min_severity}.\n"
                "Note: Grype only finds what has an identifiable component. "
                "On a statically linked binary it may see nothing: always cross-check "
                "with `detect_components`.")
    matches.sort(key=lambda x: -SEV_ORDER.get(x["severity"], 0))
    by_pkg: dict[str, list[dict]] = defaultdict(list)
    for m in matches:
        by_pkg[f"{m['package']} {m['version']}"].append(m)

    lines = [f"# CVE note — {len(matches)} (severity >= {min_severity})\n"]
    for pkg, items in sorted(by_pkg.items(), key=lambda kv: -SEV_ORDER.get(kv[1][0]["severity"], 0)):
        lines.append(f"## {pkg} — {len(items)} CVE")
        fixed = {i["fixed_in"] for i in items if i["fixed_in"] != "n/d"}
        if fixed:
            lines.append(f"_Remediation: update to {', '.join(sorted(fixed)[:5])}_")
        for i in items[:15]:
            lines.append(f"  - **{i['id']}** [{i['severity']}] CVSS {i['cvss']} — {i['desc']}")
        if len(items) > 15:
            lines.append(f"  …{len(items) - 15} more")
    return _cap("\n".join(lines))


@mcp.tool()
@offload
def check_sbom_setup() -> str:
    """Report whether syft and grype are installed, their versions, and the state and AGE of the
    grype vulnerability database.

    Database age matters more than it looks: grype only reports what is in its local DB, so a stale
    database silently produces false negatives. On a vulnerability assessment that means telling a
    client a component is clean when a CVE was published last week."""
    lines = ["# SBOM / CVE tooling status\n"]

    syft = _tool("syft")
    if syft:
        v = _run([syft, "version"], 30)
        ver = ""
        for line in (v.get("out") or "").splitlines():
            if line.lower().startswith("version:"):
                ver = line.split(":", 1)[1].strip()
        lines.append(f"✅ **syft** {ver or ''} — `{syft}`")
    else:
        lines.append("❌ **syft** is not installed\n"
                     "   Linux/macOS: `curl -sSfL https://raw.githubusercontent.com/anchore/syft/"
                     "main/install.sh | sh -s -- -b /usr/local/bin`\n"
                     "   Windows: download the zip from https://github.com/anchore/syft/releases")

    grype = _tool("grype")
    if not grype:
        lines.append("\n❌ **grype** is not installed\n"
                     "   Same method as syft, repo https://github.com/anchore/grype\n"
                     "   Without grype there is still `detect_components` + `cve_lookup` (OSV), which "
                     "work but cover less.")
        return _cap("\n".join(lines))

    v = _run([grype, "version"], 30)
    ver = ""
    for line in (v.get("out") or "").splitlines():
        if line.lower().startswith("version:"):
            ver = line.split(":", 1)[1].strip()
    lines.append(f"\n✅ **grype** {ver or ''} — `{grype}`")

    st = _run([grype, "db", "status"], 60)
    out = (st.get("out") or "") + (st.get("err") or "")
    lines.append("\n## Vulnerability database")
    if "does not exist" in out or "invalid" in out.lower():
        lines.append("❌ **missing or invalid** — no scan is possible.\n"
                     "   Run: `grype db update`")
        if "403" in out or "no such host" in out:
            lines.append("   ⚠ download blocked by the network: see the proxy notes in the README.")
    else:
        built = ""
        for line in out.splitlines():
            ls = line.strip()
            if ls.lower().startswith("built:"):
                built = ls.split(":", 1)[1].strip()
            if ls.lower().startswith(("path:", "schema:", "status:")):
                lines.append(f"   {ls}")
        if built:
            age_note = ""
            try:
                import datetime as _dt
                b = _dt.datetime.fromisoformat(built.replace("Z", "+00:00"))
                days = (_dt.datetime.now(_dt.timezone.utc) - b).days
                if days > 7:
                    age_note = (f"\n   ⚠ **DB is {days} days old.** Update it with "
                                "`grype db update`: a stale DB produces silent false "
                                "negatives, that is, components reported clean that are not.")
                else:
                    age_note = f"\n   ✅ up to date ({days} days ago)"
            except Exception:  # noqa: BLE001
                pass
            lines.append(f"   Built: {built}{age_note}")

    lines.append("\n---\n**A reminder of the limits.** syft and grype were built for containers and "
                 "ecosystems with a package manager. On a single statically linked Windows "
                 ".exe they may find nothing: that is a normal result, not an error. "
                 "Always cross-check with `detect_components`, which works on the version banners "
                 "inside the binary.")
    return _cap("\n".join(lines))


@mcp.tool()
def cve_lookup(product: Annotated[str, Field(
                   min_length=1, max_length=200,
                   description="Package name as detect_components' lookup gives it, e.g. "
                               "'openssl', 'zlib', 'curl'.")],
               version: Annotated[str, Field(
                   min_length=1, max_length=100,
                   description="Exact version, e.g. '1.1.1k'.")],
               ecosystem: Annotated[str, Field(
                   max_length=60, pattern=r"^[A-Za-z0-9][A-Za-z0-9.:_ -]*$|^$",
                   description="OSV ecosystem: empty for C/C++ libraries; else e.g. 'PyPI', "
                               "'npm', 'Go', 'Maven', 'NuGet', 'crates.io', 'Debian:12'.")] = "",
               offset: Annotated[int, Field(
                   ge=0, le=100_000,
                   description="Vulnerabilities to skip: 0 first, then the offset a "
                               "truncation marker names.")] = 0,
               limit: Annotated[int, Field(
                   ge=1, le=MAX_CVE_PAGE,
                   description=f"Vulnerabilities per page (1-{MAX_CVE_PAGE}).")] = 15) -> str:
    """Which known vulnerabilities affect this exact version of a component: OSV.dev filters by
    affected version range, unlike a keyword search. The product name and version leave this
    machine (api.osv.dev).
    Returns: a count, then per vulnerability its id, aliases (CVE ids), CVSS vector or score and
    a one-line summary; a last `…(truncated: ...; call again with offset=N)` line when there are
    more.
    Next: for a relevant CVE, show that the vulnerable function is present and reachable in the
    binary (decompiler, reach) before reporting it."""
    try:
        import urllib.error
        import urllib.request
    except ImportError:
        raise ToolError("urllib is unavailable in this Python; cve_lookup cannot run.") from None
    payload: dict[str, Any] = {"version": version, "package": {"name": product}}
    if ecosystem:
        payload["package"]["ecosystem"] = ecosystem
    req = urllib.request.Request(
        "https://api.osv.dev/v1/query",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode())
    except Exception as e:  # noqa: BLE001
        raise ToolError(f"OSV: query failed: {e}\n"
                        "Connectivity to api.osv.dev is required. Alternatively use Grype offline "
                        "with a pre-downloaded DB.") from None

    vulns = data.get("vulns", []) or []
    if not vulns:
        return (f"OSV: no known vulnerability for {product} {version}.\n"
                "⚠ OSV covers package-manager ecosystems well; for statically linked "
                "C/C++ libraries the coverage is partial. Cross-check with Grype and with "
                "the upstream changelog.")
    offset, limit = max(0, int(offset)), max(1, min(int(limit), MAX_CVE_PAGE))
    lines = [f"# {one_line(product, NAME_CAP)} {one_line(version, 100)} — {len(vulns)} "
             "vulnerabilities (OSV)\n"]
    if offset >= len(vulns):
        lines.append(_out.past_the_end(offset, len(vulns), "vulnerabilities"))
    for v in vulns[offset:offset + limit]:
        sev = "n/a"
        for s in v.get("severity", []) or []:
            if str(s.get("type", "")).startswith("CVSS"):
                sev = one_line(s.get("score", "n/d"), 120)
        aliases = ", ".join(one_line(a, 40) for a in (v.get("aliases", []) or [])[:4])
        lines.append(f"- **{one_line(v.get('id'), 60)}** {f'({aliases})' if aliases else ''} "
                     f"[{sev}]")
        summary = one_line(v.get("summary") or v.get("details") or "", 220)
        if summary:
            lines.append(f"    {summary}")
    shown = len(vulns[offset:offset + limit])
    if offset + shown < len(vulns):
        lines.append("\n" + _out.more(offset, shown, len(vulns), "vulnerabilities"))
    return _out.cap("\n".join(lines), CAP, "lower limit")


if __name__ == "__main__":
    mcp.run()
