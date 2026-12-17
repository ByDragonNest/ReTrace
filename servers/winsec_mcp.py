"""MCP server for Windows deployment-misconfiguration auditing around an executable.

This is the highest-yield category on a VA of a Windows application, and it is invisible to
static binary analysis: the bug is not in the code, it is in how the code is installed. Writable
install directory, unquoted service path, weak service DACL, missing signature, DLL search-order
hijacking. All deterministic, all fast, all trivially understood by the client reading the report.

Requires Windows for the ACL/service checks (icacls, sc, PowerShell). The static DLL-hijack and
signature checks work anywhere.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from typing import Annotated, Any

from mcp.server.fastmcp import FastMCP
from pydantic import AliasChoices, Field

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _out  # noqa: E402
from _contract import (  # noqa: E402
    NAME_CAP,
    ToolError,
    closing_fence,
    is_network_path,
    offload,
    one_line,
    refuse_network_path,
    target_block,
)
from _reforge_locator import ensure_reforge, missing_reforge_message  # noqa: E402
from _toolpath import powershell as _powershell_exe  # noqa: E402
from _toolpath import system32 as _system32  # noqa: E402

_REFORGE_ROOT, _TRIED = ensure_reforge()
try:
    # The static load-surface reading (which DLLs the loader looks up on the search path) is the
    # engine's, `reforge.winsurface`: one implementation for this server and the offline path.
    from reforge import winsurface as _winsurface
    _IMPORT_ERROR = ""
except Exception as _e:  # noqa: BLE001
    _winsurface = None
    _IMPORT_ERROR = str(_e)

mcp = FastMCP("winsec")
CAP = 12000
IS_WIN = sys.platform.startswith("win")

# Principals that should never hold write access to a privileged binary or its directory.
UNTRUSTED = [
    "Everyone", "BUILTIN\\Users", "Users", "NT AUTHORITY\\Authenticated Users",
    "Authenticated Users", "BUILTIN\\Guests", "Guests", "NT AUTHORITY\\INTERACTIVE",
    "INTERACTIVE", "Authenticated users",
    # Localised names of Everyone and Users as icacls prints them on an Italian Windows install.
    # Input the tool must recognise, not text it emits.
    "Tutti", "Utenti",
]
# icacls permission tokens that grant write or control.
DANGEROUS_RIGHTS = ["(F)", "(M)", "(W)", "(WD)", "(AD)", "(WDAC)", "(WO)", "(DC)", "(DE)"]

# DLLs resolved from KnownDLLs: never hijackable via search order (`reforge.winsurface`).
KNOWN_DLLS = _winsurface.KNOWN_DLLS if _winsurface else frozenset()


def _cap(s: str) -> str:
    return s[:CAP] + "\n…(truncated)" if len(s) > CAP else s


#: The most characters of one path, principal or service field a report prints. Each comes from
#: the machine under audit (a file name an installer chose, a service another product
#: registered, a certificate subject): one line each, so none can forge a row or a heading.
PATH_CAP = 400
#: The most characters of icacls's own output a report shows.
RAW_ACL_CAP = 4000
#: The most weak ACL entries an acl_audit report lists (all are in icacls's output below them).
WEAK_ACE_ROWS = 20
#: Characters a block adds around its content (label, fences, end line; a cut note).
_BLOCK_ROOM = 700


def _capped(text: str, hint: str, limit: int = 0) -> str:
    """`text` within `limit` (CAP by default) with the shared truncation marker; a cut that lands
    inside a code fence closes the fence first, so the marker is not read as the tool's text."""
    limit = limit or CAP
    out = _out.cap(text, limit - 20, hint)
    if out == text:
        return text
    head, _sep, marker = out.rpartition("\n")
    closer = closing_fence(head)
    return f"{head}\n{closer}\n{marker}" if closer else out


def _text(value: Any, cap: int = PATH_CAP) -> str:
    return one_line(value if value is not None else "", cap)


def _need_windows(what: str) -> ToolError:
    return ToolError(f"{what} requires Windows (current platform: {sys.platform}). "
                     "Run this MCP server on the test machine.")


#: Wall-clock budgets of the walks that run one icacls (or sc) per object. Each stays below the
#: host's `timeout_seconds` for its tool (manifests/winsec.json); when one runs out, the report
#: says how far it got instead of the host abandoning the whole call.
INSTALL_DIR_BUDGET = 200
SERVICE_BUDGET = 400


def _section(part) -> str:
    """One part of a composite report: a part that cannot run says why, the others still run.
    `part` is a lambda that calls the tool, so the call stays visible to the manifest scan."""
    try:
        return part()
    except ToolError as e:
        return f"(not available: {e})"


def _run(cmd: list[str], timeout: int = 60) -> dict[str, Any]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           errors="replace")
        return {"ok": True, "out": p.stdout or "", "err": p.stderr or "", "rc": p.returncode}
    except FileNotFoundError:
        return {"ok": False, "err": f"executable not found: {cmd[0]}"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "err": f"timeout after {timeout}s"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "err": str(e)}


def _run_system(name: str, args: list[str], timeout: int = 60) -> dict[str, Any]:
    """Run the Windows system tool `name` (icacls, sc) from the host's absolute
    `%SystemRoot%\\System32` (`_toolpath.system32`), never by bare name: CreateProcess would
    look in the current folder first, where an analysed `icacls.exe` may sit. Off Windows
    nothing is started and the answer is the one a missing tool always gave (every tool that
    needs these refuses off Windows before getting here)."""
    if not IS_WIN:
        return {"ok": False, "err": f"executable not found: {name}"}
    exe, why = _system32(name)
    if not exe:
        return {"ok": False, "err": why}
    return _run([exe, *args], timeout)


def _need_system_tools(*names: str) -> None:
    """Refuse up front when a system tool a walk needs cannot be started: one failed icacls per
    object would otherwise end as "no object is writable", a clean report from a check that
    never ran."""
    for name in names:
        exe, why = _system32(name)
        if not exe:
            raise ToolError(f"{why} Nothing was audited.")


def _powershell(script: str, timeout: int = 90) -> dict[str, Any]:
    # Windows PowerShell at its fixed place under the host's SystemRoot, else pwsh judged by
    # `_toolpath` (never a plain PATH search: on Windows it tries the current folder first).
    exe = _powershell_exe()
    if not exe:
        return {"ok": False, "err": (
            "PowerShell not found (looked for %SystemRoot%\\System32\\WindowsPowerShell"
            "\\v1.0\\powershell.exe, then pwsh; set PWSH_PATH to the absolute path of pwsh)")}
    return _run([exe, "-NoProfile", "-NonInteractive", "-Command", script], timeout)


#: Every character PowerShell accepts as a single quote. Doubling only the ASCII one leaves
#: U+2018..U+201B free to close the literal: PowerShell treats them as the same delimiter.
_PS_SINGLE_QUOTES = "'\u2018\u2019\u201a\u201b"


def _ps_quote(value: str) -> str:
    """`value` as a PowerShell single-quoted literal, safe to splice into a -Command script.

    Paths and device names reach these scripts from the model, and the model reads them out of the
    target: a name like `x'; iex(...); '` would otherwise end the literal and run as a command.
    Inside single quotes PowerShell expands nothing, and a doubled quote is a literal quote."""
    text = str(value).replace("\x00", "")
    for q in _PS_SINGLE_QUOTES:
        text = text.replace(q, q + q)
    return "'" + text + "'"


def _parse_icacls(output: str, target: str = "") -> list[dict[str, str]]:
    """icacls prints `PATH PRINCIPAL:(FLAGS)(RIGHTS)` on the first line, then indented
    continuation lines holding only `PRINCIPAL:(RIGHTS)`.

    The path is stripped by matching the known target rather than by regex: both Windows paths
    and principals may contain spaces and backslashes (`C:\\Program Files\\x.exe`,
    `NT AUTHORITY\\SYSTEM`), so no positional heuristic is reliable.
    """
    entries = []
    # `[^:]+` would stop at the drive-letter colon, so normalise the path away first.
    prefixes = []
    if target:
        t = target.rstrip("\\/")
        prefixes = [t, t + "\\", os.path.abspath(t)]
    for line in output.splitlines():
        raw = line.strip()
        if not raw or raw.lower().startswith("successfully") or "processed file" in raw.lower():
            continue
        for p in prefixes:
            if p and raw.startswith(p):
                raw = raw[len(p):].strip()
                break
        m = re.search(r"(.+?):(\([^)]*\)(?:\([^)]*\))*)\s*$", raw)
        if not m:
            continue
        principal = m.group(1).strip()
        # Residual drive-letter path (target not matched, e.g. icacls echoed a different case).
        principal = re.sub(r'^[A-Za-z]:[\\/].*?\s+(?=\S+\\|\S+$)', "", principal).strip()
        if not principal:
            continue
        entries.append({"principal": principal, "rights": m.group(2)})
    return entries


def _is_untrusted(principal: str) -> bool:
    p = principal.strip().upper()
    return any(p == u.upper() or p.endswith("\\" + u.upper().split("\\")[-1])
               for u in UNTRUSTED)


def _has_write(rights: str) -> list[str]:
    return [r for r in DANGEROUS_RIGHTS if r in rights.upper()]


def _audit_acl(target: str, timeout: int = 60) -> dict[str, Any]:
    r = _run_system("icacls", [target], timeout=max(1, int(timeout)))
    if not r.get("ok"):
        return {"error": r.get("err")}
    findings = []
    for e in _parse_icacls(r["out"], target):
        if _is_untrusted(e["principal"]):
            bad = _has_write(e["rights"])
            if bad:
                findings.append({"principal": e["principal"], "rights": e["rights"],
                                 "granted": bad})
    return {"path": target, "raw": r["out"].strip(), "weak_aces": findings}


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------
@mcp.tool()
def acl_audit(path: str) -> str:
    """Check the DACL of a file or directory for write access granted to untrusted principals
    (Users, Everyone, Authenticated Users). If a low-privileged user can overwrite a binary that
    runs elevated — or any file in its directory — that is a direct privilege escalation,
    typically CWE-732."""
    return _acl_report(path, RAW_ACL_CAP, CAP)


def _acl_report(path: str, raw_cap: int, budget: int) -> str:
    """acl_audit's report within `budget` characters: at most WEAK_ACE_ROWS weak entries, then
    icacls's own output in a block sized from what is left (at most `raw_cap`), so no cap ever
    cuts the block open."""
    refuse_network_path(path)
    if not IS_WIN:
        raise _need_windows("acl_audit")
    if not os.path.exists(path):
        raise ToolError(f"path not found: {path}. Pass the absolute path of a file or directory.")
    res = _audit_acl(path)
    if "error" in res:
        raise ToolError(f"icacls error: {_text(res['error'], 600)}")
    lines = [f"# ACL: {_text(path)}"]
    weak = res["weak_aces"]
    if weak:
        lines.append("\n🔴 **WEAK PERMISSIONS** — CWE-732 (Incorrect Permission Assignment)")
        for f in weak[:WEAK_ACE_ROWS]:
            lines.append(f"  - `{_text(f['principal'], NAME_CAP)}` has {', '.join(f['granted'])} "
                         f"→ {_text(f['rights'], 200)}")
        if len(weak) > WEAK_ACE_ROWS:
            lines.append(f"  …and {len(weak) - WEAK_ACE_ROWS} more weak entries (in the ACL below)")
        lines.append("\nImpact: if the target runs with higher privileges than whoever holds "
                     "these permissions, it is a direct privilege escalation.")
    else:
        lines.append("\n✅ No untrusted principal has write permission.")
    # icacls echoes the path and every principal: its text goes in a block (a bare fence under
    # ReTrace's host), not in a <details> element a `</details>` in a file name would close.
    room = budget - len("\n".join(lines)) - _BLOCK_ROOM
    raw_shown = max(200, min(raw_cap, room))
    lines.append("\n" + target_block(res["raw"], "Full ACL as icacls printed it", raw_shown,
                                     keep="head"))
    return _capped("\n".join(lines), "call acl_audit on the one path")


@mcp.tool()
@offload
def install_dir_audit(directory: str, max_items: int = 400) -> str:
    """Walk an installation directory and report every file and subdirectory whose ACL grants write
    access to untrusted principals. This is the check that finds 'any user can replace the EXE that
    the service runs as SYSTEM'. Run it against the whole install root, not just the main binary."""
    return _install_dir_audit(directory=directory, max_items=max_items)


def _install_dir_audit(directory: str, max_items: int = 400) -> str:
    refuse_network_path(directory, "directory")
    if not IS_WIN:
        raise _need_windows("install_dir_audit")
    _need_system_tools("icacls")
    if not os.path.isdir(directory):
        raise ToolError(f"directory not found: {directory}. Pass the absolute path of the "
                        "installation directory.")

    weak: list[dict[str, Any]] = []
    checked = 0
    deadline = time.monotonic() + INSTALL_DIR_BUDGET
    out_of_time = False
    for root, dirs, files in os.walk(directory):
        for name in list(dirs) + files:
            if checked >= max_items:
                break
            remaining = deadline - time.monotonic()
            if remaining < 1:
                out_of_time = True
                break
            target = os.path.join(root, name)
            checked += 1
            res = _audit_acl(target, timeout=min(60, remaining))
            if res.get("weak_aces"):
                weak.append({"path": target, "aces": res["weak_aces"],
                             "executable": name.lower().endswith((".exe", ".dll", ".sys",
                                                                  ".ocx", ".cpl", ".scr"))})
        if checked >= max_items or out_of_time:
            break

    lines = [f"# Install directory audit: {_text(directory)}",
             f"objects analysed: {checked}"]
    if out_of_time:
        lines.append(f"⚠ Stopped after {INSTALL_DIR_BUDGET}s with the walk incomplete: re-run on "
                     "a subdirectory (the one holding the executables first).")
    if not weak:
        lines.append("\n✅ No object is writable by untrusted principals.")
        return "\n".join(lines)

    execs = [w for w in weak if w["executable"]]
    others = [w for w in weak if not w["executable"]]
    lines.append(f"\n🔴 {len(weak)} objects with weak permissions "
                 f"({len(execs)} executables/libraries)")
    if execs:
        lines.append("\n## Overwritable executables and libraries — top priority")
        lines.append("_Replaceable by an unprivileged user: if the binary runs "
                     "with higher privileges, that is an immediate privilege escalation (CWE-732)._")
        for w in execs[:60]:
            who = ", ".join(f"{_text(a['principal'], NAME_CAP)}{''.join(a['granted'])}"
                            for a in w["aces"])
            lines.append(f"  - `{_text(w['path'])}`  ←  {who}")
    if others:
        lines.append(f"\n## Other writable objects ({len(others)})")
        for w in others[:60]:
            who = ", ".join(_text(a["principal"], NAME_CAP) for a in w["aces"])
            lines.append(f"  - `{_text(w['path'])}`  ←  {who}")
        lines.append("\nNon-executable files count too: config, .ini, .json read by an "
                     "elevated process are untrusted input.")
    return _cap("\n".join(lines))


@mcp.tool()
@offload
def service_audit(service_name: str = "") -> str:
    """Audit Windows services for the classic privesc primitives: unquoted service path with spaces
    (CWE-428), binary or binary directory writable by untrusted users, and a service DACL that lets
    non-admins reconfigure the service. Empty service_name audits every service, which is slower
    but is how you find the ones belonging to your target."""
    return _service_audit(service_name=service_name)


def _service_audit(service_name: str = "") -> str:

    if not IS_WIN:
        raise _need_windows("service_audit")

    ps = r"""
    $svcs = Get-CimInstance Win32_Service | Select-Object Name,DisplayName,PathName,StartMode,StartName,State
    $svcs | ForEach-Object {
        "{0}|{1}|{2}|{3}|{4}" -f $_.Name,$_.PathName,$_.StartMode,$_.StartName,$_.State
    }
    """
    deadline = time.monotonic() + SERVICE_BUDGET
    # The unquoted-path check needs no tool; the ACL and DACL checks do. A tool that cannot be
    # started is said in the report instead of passing for "nothing found".
    unavailable = {name: why for name, (exe, why) in
                   (("icacls", _system32("icacls")), ("sc", _system32("sc"))) if not exe}
    r = _powershell(ps)
    if not r.get("ok"):
        raise ToolError(f"PowerShell error: {_text(r.get('err'), 600)}")

    rows = []
    for line in r["out"].splitlines():
        parts = line.strip().split("|")
        if len(parts) >= 5 and parts[0]:
            rows.append({"name": parts[0], "path": parts[1], "start": parts[2],
                         "account": parts[3], "state": parts[4]})
    if service_name:
        rows = [x for x in rows if service_name.lower() in x["name"].lower()
                or service_name.lower() in (x["path"] or "").lower()]
        if not rows:
            return f"no service matches '{_text(service_name, NAME_CAP)}'"

    findings = []
    audited = 0
    for svc in rows:
        if deadline - time.monotonic() < 65:
            break
        audited += 1
        path = (svc["path"] or "").strip()
        if not path:
            continue
        privileged = (svc["account"] or "").lower() in (
            "localsystem", "nt authority\\system", "nt authority\\localservice",
            "nt authority\\networkservice", ".\\localsystem")

        # Unquoted path containing spaces, only if it is not already quoted.
        exe = path
        if not path.startswith('"'):
            m = re.match(r"^(.*?\.exe)(\s|$)", path, re.I)
            if m:
                exe = m.group(1)
                if " " in exe:
                    findings.append({
                        "service": svc["name"], "type": "unquoted_path",
                        "cwe": "CWE-428 (Unquoted Search Path)",
                        "detail": path, "privileged": privileged,
                    })
        else:
            m = re.match(r'^"([^"]+)"', path)
            exe = m.group(1) if m else path

        exe = os.path.expandvars(exe.strip().strip('"'))
        if is_network_path(exe):
            findings.append({"service": svc["name"], "type": "network_image_path",
                             "cwe": "CWE-427", "detail": exe, "privileged": privileged,
                             "note": ("image path is not a local drive path (a network or "
                                      "object-manager path); not opened")})
            continue
        if os.path.isfile(exe):
            acl = _audit_acl(exe, timeout=20)
            if acl.get("weak_aces"):
                findings.append({"service": svc["name"], "type": "writable_binary",
                                 "cwe": "CWE-732", "detail": exe,
                                 "aces": acl["weak_aces"], "privileged": privileged})
            d = os.path.dirname(exe)
            dacl = _audit_acl(d, timeout=20)
            if dacl.get("weak_aces"):
                findings.append({"service": svc["name"], "type": "writable_dir",
                                 "cwe": "CWE-732", "detail": d,
                                 "aces": dacl["weak_aces"], "privileged": privileged})

        sd = _run_system("sc", ["sdshow", svc["name"]], timeout=20)
        if sd.get("ok") and sd["out"]:
            sddl = sd["out"].strip()
            # WD = Everyone, BU = Users, AU = Authenticated Users with write/control rights.
            for sid, label in (("WD", "Everyone"), ("BU", "Users"), ("AU", "Authenticated Users")):
                for ace in re.findall(r"\(A;[^)]*;([^;]*);[^;]*;[^;]*;" + sid + r"\)", sddl):
                    if any(r in ace for r in ("WP", "DT", "WD", "WO", "SD", "CC", "GA", "GW")):
                        findings.append({"service": svc["name"], "type": "weak_service_dacl",
                                         "cwe": "CWE-732", "detail": f"{label}: {ace}",
                                         "sddl": sddl, "privileged": privileged})

    lines = [f"# Service audit ({audited} of {len(rows)} analysed)"]
    if audited < len(rows):
        lines.append(f"⚠ Stopped after {SERVICE_BUDGET}s: pass a service_name to audit the "
                     "target's own services.")
    checks = {"icacls": "writable service binaries and folders", "sc": "service DACLs"}
    for name, why in unavailable.items():
        lines.append(f"⚠ {checks[name]} NOT checked: {one_line(why, 400)}")
    if not findings:
        lines.append("\n✅ No misconfiguration detected"
                     + (" in the checks that ran." if unavailable else "."))
        return "\n".join(lines)

    crit = [f for f in findings if f.get("privileged")]
    lines.append(f"\n🔴 {len(findings)} problems ({len(crit)} on privileged services)")
    for f in findings:
        flag = " **[SYSTEM/privilegiato]**" if f.get("privileged") else ""
        lines.append(f"\n## {_text(f['service'], NAME_CAP)} — {f['type']}{flag}\n{f['cwe']}\n"
                     f"  `{_text(f['detail'])}`")
        if f["type"] == "unquoted_path":
            lines.append("  If there is a writable directory along the path, Windows tries to "
                         "run `C:\\Program.exe` before the real binary.")
        for a in f.get("aces", []):
            lines.append(f"  - {_text(a['principal'], NAME_CAP)} → {', '.join(a['granted'])}")
    return _cap("\n".join(lines))


#: The tool contract (W4-4) of the PE checks: the analysed file is `path`.
_TargetPE = Annotated[str, Field(
    min_length=1, max_length=4096,
    description="Absolute local path of the PE file: the project target's path (the "
                "placeholder ReTrace shows as Target), or another PE of the project (a network "
                "path is refused).")]


@mcp.tool()
def dll_hijack_candidates(path: _TargetPE) -> str:
    """Use on a Windows executable or DLL: static DLL search-order hijacking analysis (CWE-427).
    Lists the imported and delay-loaded DLLs that are not KnownDLLs and not in System32, so the
    loader searches the application directory first, where an attacker may plant a DLL.
    Nothing runs.
    Returns: the candidate DLLs, riskiest first, each with its verdict; low-risk ones last.
    Next: acl_audit on the application directory to confirm an unprivileged user can write
    there; procmon_dll_hijack_candidates for the runtime view."""
    refuse_network_path(path)
    if not os.path.isfile(path):
        raise ToolError(f"file not found: {path}. Pass the project target's path (the "
                        "placeholder ReTrace shows as Target).")
    if _winsurface is None:
        raise ToolError(missing_reforge_message("dll_hijack_candidates", _TRIED, _IMPORT_ERROR))
    try:
        import pefile
    except ImportError:
        raise ToolError("pefile is not installed. Install it with: pip install pefile") from None
    try:
        pe = pefile.PE(path, fast_load=False)
    except Exception as e:  # noqa: BLE001
        raise ToolError(f"PE parsing error: {e}. Check that this is a valid PE file.") from None

    imports: list[dict[str, Any]] = _winsurface.dll_imports(pe)

    app_dir = os.path.dirname(os.path.abspath(path))
    sys32 = os.environ.get("SystemRoot", r"C:\Windows") + r"\System32"

    rows = []
    for imp in imports:
        if imp["class"] == _winsurface.API_SET:
            # Mapped through the API set schema: no file of that name is ever looked for.
            rows.append({"dll": imp["dll"], "kind": imp["kind"], "risk": 0,
                         "verdict": "API set, resolved by the loader's schema (never searched)"})
            continue
        if imp["class"] == _winsurface.PATH_NAME:
            # A name with a path in it is read from the target: joined to a directory it could
            # name a share (an NTLM leak when checked), so it is never opened.
            rows.append({"dll": imp["dll"], "kind": imp["kind"], "risk": 1,
                         "verdict": "name contains a path (not looked up on the search path; "
                                    "not checked on disk)"})
            continue
        in_known = imp["class"] == _winsurface.KNOWN_DLL
        in_sys32 = os.path.isfile(os.path.join(sys32, imp["dll"])) if IS_WIN else None
        in_appdir = os.path.isfile(os.path.join(app_dir, imp["dll"]))
        if in_known:
            verdict, risk = "protected by KnownDLLs", 0
        elif in_appdir:
            verdict, risk = "present in the app dir (check the dir's ACL!)", 2
        elif in_sys32 is True:
            verdict, risk = "resolved from System32", 1
        elif in_sys32 is False:
            verdict, risk = "NOT in System32 → searched in the app dir", 3
        else:
            verdict, risk = "unknown (not on Windows)", 1
        if imp["kind"] == "delay-import" and risk >= 1:
            risk += 1
            verdict += " + delay-load"
        rows.append({"dll": imp["dll"], "kind": imp["kind"], "verdict": verdict, "risk": risk})

    rows.sort(key=lambda r: -r["risk"])
    high = [r for r in rows if r["risk"] >= 2]

    shown_dir = _text(app_dir)
    lines = [f"# DLL hijacking candidates: {_text(os.path.basename(path), NAME_CAP)}",
             f"app dir: `{shown_dir}`", f"{len(rows)} imported DLLs"]
    if not IS_WIN:
        lines.append("\n⚠ Not on Windows: presence in System32 cannot be checked, "
                     "so the verdict is partial.")
    if high:
        lines.append(f"\n🔴 {len(high)} candidates (CWE-427 Uncontrolled Search Path)")
        for r in high:
            lines.append(f"  - **{_text(r['dll'], NAME_CAP)}** [{r['kind']}] — {r['verdict']}")
        lines.append("\n⚠ A candidate is exploitable ONLY if the search directory is writable. "
                     f"Confirm with: `acl_audit('{shown_dir}')`. Without that confirmation it is a "
                     "false positive and must not be reported.")
    else:
        lines.append("\n✅ No obvious candidate: every DLL is a KnownDLL or lives in System32.")

    low_rows = [r for r in rows if r["risk"] < 2]
    if low_rows:
        # Plain rows, one DLL each: no <details> element a name could close.
        lines.append(f"\nLow-risk DLLs ({len(low_rows)}):")
        lines.extend(f"  - {_text(r['dll'], NAME_CAP)} — {r['verdict']}" for r in low_rows)
    return _capped("\n".join(lines), "the low-risk DLLs are listed last")


@mcp.tool()
def signature_check(path: _TargetPE) -> str:
    """Use to check the target's Authenticode signature: present, valid, trusted chain,
    timestamped, and which certificate signed it. An unsigned or badly signed binary means
    tampering cannot be detected, which makes a 'replace the binary' finding trivially
    exploitable. Nothing runs.
    Returns: the signature status and signer, certificate expiry and timestamp; off Windows,
    only whether a signature is embedded (the chain is not checked).
    Next: acl_audit on the binary and its directory, to see who can replace it."""
    refuse_network_path(path)
    if not os.path.isfile(path):
        raise ToolError(f"file not found: {path}. Pass the project target's path (the "
                        "placeholder ReTrace shows as Target).")
    with open(path, "rb") as fh:
        if fh.read(2) != b"MZ":
            raise ToolError("Authenticode applies to PE files only (this is not a PE). "
                            "For an ELF check the distribution package signature instead "
                            "(rpm --checksig / dpkg-sig) or any detached signatures.")
    if not IS_WIN:
        try:
            import pefile
            pe = pefile.PE(path, fast_load=True)
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]])
            sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
            if sec.VirtualAddress == 0 or sec.Size == 0:
                return ("🔴 **No embedded Authenticode signature** (CWE-347).\n"
                        "The binary is unsigned: tampering cannot be detected.")
            return (f"Embedded signature present ({sec.Size} bytes).\n"
                    "⚠ Not on Windows: the VALIDITY of the chain cannot be checked here. "
                    "Re-run on Windows for the full verdict.")
        except ImportError:
            raise ToolError("pefile is not installed and this is not Windows: cannot verify. "
                            "Install it with: pip install pefile") from None
        except Exception as e:  # noqa: BLE001
            raise ToolError(f"could not read the signature directory: {e}") from None

    ps = (f"$s = Get-AuthenticodeSignature -LiteralPath {_ps_quote(path)}; "
          "\"$($s.Status)|$($s.StatusMessage)|$($s.SignerCertificate.Subject)|"
          "$($s.SignerCertificate.NotAfter)|$($s.TimeStamperCertificate.Subject)\"")
    r = _powershell(ps)
    if not r.get("ok"):
        raise ToolError(f"PowerShell error: {_text(r.get('err'), 600)}")
    parts = (r["out"].strip().splitlines() or [""])[0].split("|")
    status = parts[0] if parts else "Unknown"
    # Every field after the status is the certificate's: whoever signed the binary chose the
    # subject, so each is one line and capped.
    parts = [_text(p) for p in parts]
    status = parts[0] if parts else "Unknown"
    lines = [f"# Signature: {_text(os.path.basename(path), NAME_CAP)}", f"status: **{status}**"]
    if status == "Valid":
        lines.append("✅ Valid signature and trusted chain.")
    elif status == "NotSigned":
        lines.append("🔴 **Unsigned** — CWE-347 (Improper Verification of Cryptographic "
                     "Signature). No integrity guarantee.")
    else:
        lines.append(f"🔴 Signature problem: {parts[1] if len(parts) > 1 else ''}")
    if len(parts) > 2 and parts[2]:
        lines.append(f"\nsigner: {parts[2]}")
    if len(parts) > 3 and parts[3]:
        lines.append(f"certificate expiry: {parts[3]}")
    if len(parts) > 4:
        lines.append(f"timestamp: {parts[4] or '⚠ missing — the signature expires with the certificate'}")
    return _cap("\n".join(lines))


# The contract of full_deployment_audit (W4-4). The analysed file is `path`, as on every other
# vulnerability-path tool; `exe_path`, its earlier name, is still accepted from a direct MCP
# caller for one release (pydantic validation alias), and is not advertised.
_DeployPath = Annotated[str, Field(
    min_length=1, max_length=4096, validation_alias=AliasChoices("path", "exe_path"),
    description="Absolute local path of the installed executable (a network path is refused).")]
_InstallDir = Annotated[str, Field(
    max_length=4096,
    description="Install directory to audit; empty for the directory that holds the "
                "executable.")]
_ServiceName = Annotated[str, Field(
    max_length=256, pattern=r"^[^\\/\r\n\x00]*$",
    description="Windows service name (as `sc query` shows it) whose configuration and DACL to "
                "audit; empty to skip the service checks.")]


@mcp.tool()
@offload
def full_deployment_audit(path: _DeployPath, install_dir: _InstallDir = "",
                          service_name: _ServiceName = "") -> str:
    """START HERE for the deployment side of an installed Windows application: the local
    privilege-escalation checklist in one call (signature, DLL search-order hijacking, ACL of the
    binary and of its install directory, and the service when named).
    Returns: one numbered section per check; a check that could not run says why, the others
    still run. ACL and service checks need Windows and are skipped elsewhere, said so.
    Next: acl_audit, install_dir_audit or service_audit on what a section flags, to get the
    detail for the finding."""
    refuse_network_path(path, "path")
    if install_dir:
        refuse_network_path(install_dir, "install_dir")
    if not os.path.isfile(path):
        raise ToolError(f"file not found: {path}. Pass the project target's path (the "
                        "placeholder ReTrace shows as Target).")
    install_dir = install_dir or os.path.dirname(os.path.abspath(path))
    blocks = [f"# Deployment audit: {one_line(os.path.basename(path), NAME_CAP)}\n",
              "## 1. Signature\n" + _section(lambda: signature_check(path)),
              "\n## 2. DLL hijacking (static)\n" + _section(lambda: dll_hijack_candidates(path))]
    if IS_WIN:
        blocks.append("\n## 3. ACL of the binary\n" + _section(lambda: acl_audit(path)))
        blocks.append("\n## 4. ACL of the install directory\n"
                      + _section(lambda: _install_dir_audit(install_dir, max_items=250)))
        if service_name:
            blocks.append("\n## 5. Service\n" + _section(lambda: _service_audit(service_name)))
    else:
        blocks.append("\n⚠ ACL/service checks skipped: not on Windows.")
    return _capped("\n".join(blocks), "run the checks one at a time: signature_check, "
                                      "dll_hijack_candidates, acl_audit, install_dir_audit")


if __name__ == "__main__":
    mcp.run()
