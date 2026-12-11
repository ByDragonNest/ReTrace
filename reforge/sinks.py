"""Dangerous-sink and input-source inventory for binary vulnerability auditing.

Given a list of imported/known symbols, classify them into vulnerability-relevant
SINK classes (each CWE-tagged) and INPUT SOURCES (taint origins). This maps the
attack surface: where untrusted data can enter, and the risky operations it might
reach. Reachability (source -> sink) is then confirmed with Ghidra xrefs by the agent.

Presence of a sink is NOT a vulnerability by itself, so findings are HYPOTHESIS:
they tell the analyst where to look.
"""
import hashlib
import re
from typing import Any, Dict, FrozenSet, Iterable, List, NamedTuple, Optional, Tuple

# --- sink classes: klass -> (cwe, severity-if-reachable, note) ----------------
_PLAIN = {
    "mem_copy":  "The program copies data into a memory area without checking that it fits: "
                 "if the incoming data is larger than expected it can 'overflow' and make "
                 "the program behave unexpectedly, up to running commands chosen by an attacker.",
    "format":    "The program uses externally supplied text as a printing 'template': an attacker "
                 "can exploit it to read or write the program's memory.",
    "unbounded": "The program reads data from the outside with no length limit: input that is "
                 "too long can crash it or hijack its control flow.",
    "exec":      "The program launches other programs or commands: if an attacker controls what "
                 "gets launched (or replaces the launched file), they can make the computer run "
                 "whatever they want.",
    "load":      "The program loads additional components (DLLs) without specifying a safe path: "
                 "an attacker can plant a fake one and have it loaded instead of the real one.",
    "alloc_int": "The program computes how much memory to reserve: a wrong calculation can reserve "
                 "a space that is too small and lead to exploitable memory errors.",
    "file":      "The program opens files using a path that can come from the outside: without "
                 "checks, an attacker can read or write files it shouldn't.",
}

_CLASS = {
    "mem_copy":   ("CWE-120", "HIGH",   "Copy into a buffer with no size check → overflow (CWE-121/787).",
                   "Stack/heap overwrite: crash (DoS) and, absent /GS+DEP+ASLR, arbitrary code execution."),
    "format":     ("CWE-134", "HIGH",   "Non-literal format string → arbitrary memory read/write.",
                   "Information disclosure (%x/%s) and arbitrary write (%n) → memory corruption and potential RCE."),
    "unbounded":  ("CWE-120", "HIGH",   "Input read with no length limit → overflow.",
                   "Destination buffer overflow: DoS and possible code execution."),
    "exec":       ("CWE-78",  "CRITICAL","Command/process execution → command injection if the argument is controllable; untrusted search path if the path is relative (CWE-426/427).",
                   "Arbitrary code execution in the process context (RCE) or hijacking of the launched binary/DLL."),
    "load":       ("CWE-427", "HIGH",   "Library loading → DLL side-loading if the path is not absolute/validated.",
                   "Loading of a malicious DLL planted in the search order → arbitrary code execution."),
    "alloc_int":  ("CWE-190", "MEDIUM", "Allocation with a computed size → integer overflow/underflow in the size (CWE-190/680).",
                   "Undersized buffer followed by an out-of-bounds write → heap corruption."),
    "file":       ("CWE-22",  "MEDIUM", "File opened with a controllable path → path traversal/arbitrary write.",
                   "Reading/writing files outside the intended directory → disclosure or tampering."),
}

# --- the catalogue: one table for the engine and every server (W4-2) ----------------------------
# Every API ReTrace treats as a dangerous sink, a privilege operation or an input source, once.
# The deterministic engine (`inventory()` below, the grounded review, source_to_sink) and the MCP
# servers reach, attack_surface, frida and the Ghidra bridge all read THIS table, so a sink the
# engine raises is a sink every server checks, with the same class and CWE.
#
# Spelling: names as an import table or a hook shows them. `Name[AW]` is the Win32 pair NameA and
# NameW, `Name[W]` a W-only export. Lookup ignores case, leading underscores, an `imp_` prefix and
# the Win32 A/W suffix (`_candidates`); `lookup()` also ignores an `@...` decoration.
#
# Two columns per class:
#   engine     - the deterministic inventory raises a lead on these (`_SINKS` / `_SOURCES`).
#   catalogue  - the servers and the review check these; the engine raises no lead on them.
# Moving a name from `catalogue` to `engine` changes the engine's lead volume: run
# `python3 -m benchmarks.run --baseline benchmarks/baseline.json` before and after.

#: Sink classes: class -> (engine spellings, catalogue-only spellings).
_SINK_TABLE: Dict[str, Tuple[str, str]] = {
    "mem_copy": (
        "strcpy strcpyn strcat strncat lstrcpy[AW] lstrcat[AW] lstrcpyn[AW] wcscpy wcscat stpcpy "
        "strlcat memcpy memmove CopyMemory RtlCopyMemory sprintf vsprintf swprintf wsprintf[AW] "
        "strncpy StrCpy[W] StrCat[W]",
        "bcopy wcsncpy _mbscpy"),
    "format": (
        "printf fprintf vprintf vfprintf snprintf _snprintf vsnprintf _vsnprintf syslog wprintf",
        "FormatMessage[AW]"),
    "unbounded": ("gets scanf sscanf fscanf", ""),
    "exec": (
        "system _wsystem popen _popen _spawnv _spawnve _spawnl execl execv execve execvp WinExec "
        "CreateProcess[AW] CreateProcessAsUser[AW] ShellExecute[AW] ShellExecuteEx[AW]",
        "execlp execle execvpe posix_spawn posix_spawnp _wpopen _wexecv _wspawnv "
        "CreateProcessWithLogon[W] CreateProcessWithToken[W]"),
    "load": ("LoadLibrary[AW] LoadLibraryEx[AW] LoadModule dlopen",
             "LoadPackagedLibrary LdrLoadDll"),
    "alloc_int": ("malloc calloc realloc alloca _alloca HeapAlloc LocalAlloc GlobalAlloc VirtualAlloc",
                  ""),
    "file": ("fopen _wfopen open _open OpenFile CreateFile[AW]",
             # fopen_s only adds error reporting: the path is as controllable as fopen's.
             "fopen_s _wfopen_s _sopen_s _wsopen_s open64 freopen"),
    # Not an input vector (attack_surface's "File / parsing" reads `file`, not this): a privileged
    # delete, move or copy through a path a user can redirect is its own bug class.
    "file_manage": ("", "DeleteFile[AW] MoveFile[AW] MoveFileEx[AW] CopyFile[AW]"),
    "temp_file": ("", "GetTempFileName[AW] GetTempPath[AW] tmpnam mktemp"),
    # Not `load` or `exec` (engine/grounding.py reads both columns of those two classes).
    "search_path": ("", "SetCurrentDirectory[AW]"),
    "registry_write": ("", "RegSetValueEx[AW] RegSetValue[AW] RegCreateKeyEx[AW]"),
    # Only OleLoadFromStream and CoGetInstanceFromFile are exports. IPersistStreamInit (an
    # interface), BinaryFormatter (a .NET class) and ReadObject (a method) never match an import
    # table: they match only a symbol name (debug symbols, a managed method list, a hook by name).
    "deserialization": ("", "OleLoadFromStream CoGetInstanceFromFile IPersistStreamInit "
                            "BinaryFormatter ReadObject"),
    "dyn_resolve": ("", "GetProcAddress LdrGetProcedureAddress dlsym dlvsym"),
    "free": ("", "free HeapFree"),
    # Page protection only. VirtualAllocEx, WriteProcessMemory and CreateRemoteThread were here:
    # they are the injection triple, which says what the binary does to another process, not
    # where its own input breaks it.
    "mem_protect": ("", "VirtualProtect mprotect NtProtectVirtualMemory"),
    "weak_crypto": ("", "MD5Init MD5_Init SHA1_Init RC4 DES_set_key EVP_des_cbc"),
    "crypto_api": ("", "CryptCreateHash CryptDeriveKey CryptEncrypt BCryptOpenAlgorithmProvider"),
    "weak_random": ("", "rand srand"),
    "net_send": ("", "send sendto WSASend WSASendTo"),
    # OpenProcessToken is not here: nearly every Windows program reads its own token.
    "privilege": ("", "ImpersonateLoggedOnUser ImpersonateNamedPipeClient SetThreadToken "
                      "AdjustTokenPrivileges LogonUser[AW] DuplicateTokenEx"),
    "drop_privilege": ("", "RevertToSelf setuid seteuid setgid"),
    "msg_filter": ("", "ChangeWindowMessageFilter ChangeWindowMessageFilterEx"),
}

#: Role, CWE and a one-line reason for the classes beyond the engine's seven (which take theirs
#: from `_CLASS`).
_EXTRA_CLASS: Dict[str, Tuple[str, str, str]] = {
    "temp_file": ("sink", "CWE-377", "Temporary file with a predictable name or in a shared "
                  "directory → pre-creation, race or hijack (CWE-377/367)."),
    "registry_write": ("sink", "CWE-15", "Writes a registry setting → if the key or value comes "
                       "from input, the attacker controls configuration that other code trusts."),
    "deserialization": ("sink", "CWE-502", "Rebuilds objects from a byte stream → attacker-chosen "
                        "types or data can reach code execution."),
    "dyn_resolve": ("sink", "CWE-470", "Resolves a function by name at run time → an "
                    "input-influenced name selects the code that runs."),
    "free": ("sink", "CWE-415", "Releases memory → a second free or a use after free on an error "
             "path corrupts the heap (CWE-415/416)."),
    "file_manage": ("sink", "CWE-59", "Deletes, moves or copies a file by path → in a privileged "
                    "process, a path a user can redirect (link, junction, mount point) deletes or "
                    "overwrites a file the user could not (CWE-59/22)."),
    "search_path": ("sink", "CWE-427", "Changes the current directory, which is on the library and "
                    "program search path → a later relative LoadLibrary or CreateProcess can pick "
                    "a planted file."),
    "mem_protect": ("sink", "CWE-693", "Changes page protection → memory that is writable and "
                    "executable defeats DEP."),
    "net_send": ("sink", "CWE-319", "Sends data over a socket → what leaves matters: a secret in "
                 "cleartext (CWE-319), or memory past the intended length (CWE-200)."),
    "weak_crypto": ("sink", "CWE-327", "A broken or risky primitive (MD5, SHA-1, RC4, DES) → weak "
                    "if it protects integrity, secrecy or authentication."),
    "crypto_api": ("sink", "CWE-327", "Crypto API call → the algorithm, key and IV passed at the "
                   "call site decide whether it is weak: read or trace the arguments before "
                   "claiming CWE-327."),
    "weak_random": ("sink", "CWE-338", "Non-cryptographic random generator → predictable when its "
                    "output protects a secret."),
    "privilege": ("privilege", "CWE-269", "Token, impersonation or identity change → a mistake here "
                  "is a direct privilege escalation."),
    "drop_privilege": ("privilege", "CWE-273", "Drops an impersonation or an identity → check the "
                       "return value is checked and that it runs on every path, error paths "
                       "included (CWE-273/252)."),
    "msg_filter": ("privilege", "CWE-284", "Lets lower-integrity processes send this window "
                   "messages (UIPI) → every message let in is input from a less trusted process "
                   "(CWE-284/269)."),
}

#: Input sources (taint origins): class -> (description, engine spellings, catalogue-only
#: spellings). No CWE of their own. The description is what the engine's findings print.
_SOURCE_TABLE: Dict[str, Tuple[str, str, str]] = {
    "cmdline": ("command-line arguments", "GetCommandLine[AW]",
                # `__getmainargs` was in the engine's list under a key that never matched (lookup
                # strips leading underscores); making it match is a lead-volume change.
                "__getmainargs __wgetmainargs CommandLineToArgv[W] getopt getopt_long"),
    "env": ("environment variables", "GetEnvironmentVariable[AW] getenv",
            "secure_getenv _wgetenv ExpandEnvironmentStrings[AW] GetEnvironmentStrings[AW]"),
    "socket": ("network (socket)", "recv recvfrom WSARecv WSARecvFrom accept",
               "socket bind listen connect accept4 recvmsg WSAStartup WSASocket[AW] WSAAccept "
               "WSAConnect socketpair"),
    "http_client": ("network (HTTP client)", "InternetReadFile",
                    "InternetOpen[AW] InternetOpenUrl[AW] HttpSendRequest[AW] WinHttpOpen "
                    "WinHttpSendRequest WinHttpReceiveResponse URLDownloadToFile[AW] "
                    "curl_easy_perform curl_easy_setopt"),
    "file_input": ("file", "ReadFile fread read fgets", ""),
    "console": ("console/stdin", "ReadConsole[AW]", ""),
    "registry_read": ("system registry", "RegQueryValueEx[AW] RegGetValue[AW]",
                      "RegOpenKeyEx[AW] RegOpenKey[AW] RegQueryValue[AW] RegEnumKeyEx[AW] "
                      "RegEnumValue[AW] SHGetValue[AW]"),
    "ioctl": ("IOCTL (driver/device)", "DeviceIoControl", ""),
    "gui": ("GUI input", "GetWindowText[AW]", ""),
    "pipe": ("named pipe or mailslot", "",
             "CreateNamedPipe[AW] ConnectNamedPipe CallNamedPipe[AW] TransactNamedPipe "
             "CreateMailslot[AW] mkfifo"),
    # Not mmap: it maps a private file or anonymous memory far more often than shared memory,
    # and MAP_SHARED is an argument an import list cannot show; shm_open is the shared case.
    "shared_memory": ("shared memory", "",
                      "CreateFileMapping[AW] OpenFileMapping[AW] MapViewOfFile shmget shmat "
                      "shm_open"),
    "rpc_com": ("RPC or COM", "",
                "RpcServerListen RpcServerUseProtseq[AW] RpcServerUseProtseqEp[AW] "
                "RpcServerRegisterIf RpcServerRegisterIf2 RpcServerRegisterIfEx "
                "CoRegisterClassObject CoCreateInstance CoInitializeSecurity"),
    # The receiving side: where another process's messages enter. Sending (SendMessage,
    # PostMessage), registering a message id and installing a hook are not input.
    "window_msg": ("window messages", "",
                   "GetMessage[AW] PeekMessage[AW] DispatchMessage[AW] DdeInitialize[AW]"),
}

#: Engine sources whose finding text predates the class description (the engine prints it).
_ENGINE_SOURCE_TEXT: Dict[str, str] = {"internetreadfile": "network (WinINet)"}

#: The category names attack_surface and frida took before the catalogue, still accepted: each
#: stands for the catalogue classes listed.
ALIASES: Dict[str, Tuple[str, ...]] = {
    "memory_copy": ("mem_copy", "unbounded"),
    "format_string": ("format",),
    "command_exec": ("exec",),
    "library_load": ("load",),
    "file_ops": ("file", "file_manage", "temp_file"),
    "registry": ("registry_read", "registry_write"),
    "network": ("socket", "http_client"),
    "ipc": ("pipe", "shared_memory", "rpc_com", "window_msg"),
    "crypto": ("weak_crypto", "crypto_api", "weak_random"),
    "memory_protection": ("mem_protect",),
}

ROLES = ("sink", "privilege", "source")


class Entry(NamedTuple):
    """One API under one class, with every exported spelling of it."""
    key: str                    # lookup key: lowercase, no leading underscore, no A/W suffix
    klass: str
    role: str                   # sink | privilege | source
    cwe: str                    # "" for a source
    engine: bool                # the deterministic inventory raises a lead on it
    exports: Tuple[str, ...]    # exported names, as a hook or an import table shows them


class ClassInfo(NamedTuple):
    role: str
    cwe: str
    label: str                  # sinks: what the class risks; sources: what the input is
    engine: bool                # the engine raises leads on (part of) this class


_SPELLING = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(?:\[(AW|A|W)\])?")


def _spell(token: str) -> Tuple[str, Tuple[str, ...]]:
    m = _SPELLING.fullmatch(token)
    if not m:
        raise ValueError(f"bad catalogue spelling: {token!r}")
    stem, suffixes = m.group(1), m.group(2) or ""
    exports = tuple(stem + s for s in suffixes) if suffixes else (stem,)
    return stem.lower().lstrip("_"), exports


def _build() -> Tuple[Dict[str, ClassInfo], Dict[str, Entry], List[str]]:
    classes: Dict[str, ClassInfo] = {}
    entries: Dict[str, Entry] = {}
    conflicts: List[str] = []       # a key under two classes or two tiers (a test keeps it empty)

    def add(klass: str, role: str, cwe: str, engine: bool, spellings: str) -> None:
        for token in spellings.split():
            key, exports = _spell(token)
            old = entries.get(key)
            if old is None:
                entries[key] = Entry(key, klass, role, cwe, engine, exports)
            elif old.klass != klass or old.engine != engine:
                conflicts.append(f"{token}: {old.klass}/{'engine' if old.engine else 'catalogue'}"
                                 f" and {klass}/{'engine' if engine else 'catalogue'}")
            else:
                entries[key] = old._replace(
                    exports=old.exports + tuple(e for e in exports if e not in old.exports))

    for klass, (eng, extra) in _SINK_TABLE.items():
        if klass in _CLASS:
            role, cwe, label = "sink", _CLASS[klass][0], _CLASS[klass][2]
        else:
            role, cwe, label = _EXTRA_CLASS[klass]
        classes[klass] = ClassInfo(role, cwe, label, bool(eng.split()))
        add(klass, role, cwe, True, eng)
        add(klass, role, cwe, False, extra)
    for klass, (desc, eng, extra) in _SOURCE_TABLE.items():
        classes[klass] = ClassInfo("source", "", desc, bool(eng.split()))
        add(klass, "source", "", True, eng)
        add(klass, "source", "", False, extra)
    return classes, entries, conflicts


#: class -> ClassInfo, and lookup key -> Entry: the whole catalogue.
CLASSES, CATALOGUE, _CONFLICTS = _build()

# --- the engine tier: what `inventory()` raises leads on ------------------------------------------
#: sink key -> class (the engine column of the seven `_CLASS` classes).
_SINKS: Dict[str, str] = {e.key: e.klass for e in CATALOGUE.values()
                          if e.engine and e.role == "sink"}
#: source key -> description: the taint origins the engine knows.
_SOURCES: Dict[str, str] = {e.key: _ENGINE_SOURCE_TEXT.get(e.key, _SOURCE_TABLE[e.klass][0])
                            for e in CATALOGUE.values() if e.engine and e.role == "source"}


def _version() -> str:
    h = hashlib.sha256()
    for key in sorted(CATALOGUE):
        h.update(repr(tuple(CATALOGUE[key])).encode("utf-8"))
    for klass in sorted(CLASSES):
        h.update(repr((klass,) + tuple(CLASSES[klass])).encode("utf-8"))
    return "sinks-" + h.hexdigest()[:10]


#: Changes whenever an entry or a class changes. The servers print it, so a result says which
#: catalogue it was checked against.
CATALOGUE_VERSION = _version()


def _candidates(sym: str) -> List[str]:
    s = sym.strip().lower()
    s = s.lstrip("_")
    if s.startswith("imp_"):
        s = s[4:]
    out = {s}
    if s and s[-1] in ("a", "w"):     # Win32 ANSI/Wide variants
        out.add(s[:-1])
    return list(out)


def _match(sym: str, table: Dict[str, Any]):
    for c in _candidates(sym):
        if c in table:
            return table[c]
    return None


def inventory(symbols: List[str]) -> Dict[str, Any]:
    """Classify symbols into CWE-tagged sink classes and input sources."""
    sink_hits: Dict[str, set] = {}
    source_hits: Dict[str, str] = {}
    for sym in symbols or []:
        if not isinstance(sym, str):
            continue
        # The names may come from the model (`attack_surface`): what is echoed back (titles,
        # evidence, the table) is the name it matched on, without the whitespace around it, so a
        # name padded with newlines cannot reshape the rendered table or the finding's text.
        sym = sym.strip()
        if not sym:
            continue
        klass = _match(sym, _SINKS)
        if klass:
            sink_hits.setdefault(klass, set()).add(sym)
        src = _match(sym, _SOURCES)
        if src:
            source_hits[sym] = src

    findings = []
    src_ctx = ""
    if source_hits:
        src_ctx = (" Untrusted input sources present in the binary: "
                   + ", ".join(f"{s} ({d})" for s, d in sorted(source_hits.items())) + ".")
    have_source = bool(source_hits)
    for klass, apis in sink_hits.items():
        cwe, potential_sev, note, impact = _CLASS[klass]
        api_list = ", ".join(sorted(apis))
        # Presence in the import table is *attack surface*, not a vulnerability. The severity that
        # matters — the one in `_CLASS` — is the worst case IF the sink is reachable from untrusted
        # input with the control absent. Until a source→sink path is demonstrated (by the agent via
        # xrefs, or dynamically), the finding ships at a low *presence* severity so it cannot inflate
        # the report's CRITICAL/HIGH counts on every ordinary binary. The worst case is preserved in
        # `potential_severity`, and the evidence_bundle tells the engine what is (and isn't) known so
        # the status is capped at INDICATOR (sink only) / HYPOTHESIS (sink + a plausible source).
        presence_sev = "LOW" if have_source else "INFO"
        bundle = {"sink": True}
        if have_source:
            bundle["source"] = True          # a plausible taint origin co-occurs → worth checking
        else:
            bundle["isolated_only"] = True    # sink symbol alone, no source in view
        findings.append({
            "title": f"{klass} sink present ({api_list})",
            "severity": presence_sev, "potential_severity": potential_sev,
            "status": "HYPOTHESIS", "vuln_type": klass, "cwe": cwe,
            "location": "import table / symbols",
            "evidence_source": "import table", "evidence_type": "symbol inventory",
            "evidence_bundle": bundle,
            "evidence": f"Imported APIs in the \u00ab{klass}\u00bb class: {api_list}." + src_ctx,
            "plain": _PLAIN.get(klass, ""),
            "description": note + f" Presence alone is not a vulnerability (attack surface only; "
                                  f"worst case if reachable: {potential_sev}): the call sites must be "
                                  "checked, and whether the arguments derive from an untrusted source.",
            "impact": impact,
            "recommendation": "1) Locate every call site with xrefs; 2) decompile and trace each "
                              "sink argument back to its source; 3) verify reachability from "
                              "external input and the absence of validation/limits; 4) mark CONFIRMED "
                              "only with a demonstrated (static) or observed (dynamic) source→sink path.",
        })
    return {"sinks": {k: sorted(v) for k, v in sink_hits.items()},
            "sources": source_hits, "findings": findings, "text": render(sink_hits, source_hits)}


def render(sink_hits: Dict[str, set], source_hits: Dict[str, str]) -> str:
    L = ["## Attack surface — sinks & sources", ""]
    if sink_hits:
        L += ["**Dangerous sinks** (presence != vulnerability: reachability must be verified):", "",
              "| Class | CWE | Severity | APIs found |", "|---|---|---|---|"]
        for klass, apis in sorted(sink_hits.items()):
            cwe, sev, _, _ = _CLASS[klass]
            L.append(f"| {klass} | {cwe} | {sev} | {', '.join(sorted(apis))} |")
        L.append("")
    else:
        L += ["No known dangerous sinks among the provided symbols.", ""]
    if source_hits:
        srcs = sorted({f"{s} ({why})" for s, why in source_hits.items()})
        L += ["**Input sources** (taint origins): " + ", ".join(srcs), ""]
    else:
        L += ["No known input sources among the provided symbols.", ""]
    if sink_hits and source_hits:
        L += ["→ For each sink, use xrefs to trace whether an argument traces back to one of these "
              "sources: that is the source→sink path to confirm.", ""]
    return "\n".join(L)


# --- public names (the grounded review classifies symbols with the same tables) -------------
SINKS = _SINKS
SOURCES = _SOURCES
match = _match


# --- the catalogue, as the servers read it ----------------------------------------------------
def lookup(sym: str) -> Optional[Entry]:
    """The catalogue entry a symbol names, or None. Takes import-table, ELF and Ghidra spellings:
    `CreateProcessW`, `__imp_CreateProcessW`, `_CreateProcessW@40`, `strcpy@GLIBC_2.2.5`,
    `KERNEL32.DLL::CreateFileW`."""
    if not isinstance(sym, str):
        return None
    s = sym.strip().rsplit("::", 1)[-1].lstrip("_")
    if s[:4].lower() == "imp_":
        s = s[4:].lstrip("_")         # __imp__strcpy (x86 import thunk) -> strcpy
    s = s.split("@", 1)[0]
    return _match(s, CATALOGUE) if s else None


def entries(*, roles: Iterable[str] = ROLES, klass: Optional[str] = None,
            engine: Optional[bool] = None) -> List[Entry]:
    """Catalogue entries, sorted by key, filtered by role, class and tier."""
    wanted = set(roles)
    return [e for _k, e in sorted(CATALOGUE.items())
            if e.role in wanted and (klass is None or e.klass == klass)
            and (engine is None or e.engine == engine)]


def keys(klass: str, *, engine: Optional[bool] = None) -> FrozenSet[str]:
    """The lookup keys of one class (optionally one tier)."""
    return frozenset(e.key for e in entries(klass=klass, engine=engine))


def exports(klass: str) -> List[str]:
    """Every exported spelling in one class, in table order (what a hook needs)."""
    out: List[str] = []
    for e in CATALOGUE.values():
        if e.klass == klass:
            out.extend(x for x in e.exports if x not in out)
    return out


def resolve_classes(names: Iterable[str]) -> Tuple[List[str], List[str]]:
    """(catalogue classes, unknown names) for class names and the legacy category names in
    `ALIASES`, in the order given, without duplicates."""
    classes: List[str] = []
    unknown: List[str] = []
    for raw in names:
        name = str(raw).strip()
        if not name:
            continue
        found = (name,) if name in CLASSES else ALIASES.get(name)
        if not found:
            unknown.append(name)
            continue
        classes.extend(c for c in found if c not in classes)
    return classes, unknown


def describe(entry: Entry) -> str:
    """A short tag for one entry: `exec, CWE-78` for an engine sink, `input source: socket` for a
    source. A catalogue-only sink or privilege operation gets no CWE (`free: context, not a lead`):
    shown a CWE beside an import, a model writes the finding; the engine raises no lead on these."""
    if entry.role == "source":
        return f"input source: {entry.klass}"
    if not entry.engine:
        return f"{entry.klass}: context, not a lead"
    return f"{entry.klass}, {entry.cwe}"
