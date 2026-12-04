# Binary vulnerability-research methodology (ReTrace built-in)

Original, concise reference for auditing **benign** binaries for vulnerabilities and
misconfigurations. Shipped inside ReTrace; add your own reference books (PDF/TXT/MD) to your
knowledge directory (REFORGE_KNOWLEDGE_DIR) to extend the search. One checklist per
vulnerability class sits next to this file (checklists/; the vuln_checklist tool).

## Overall workflow
1. Recon: format/arch, imports/exports, strings, sections, entropy.
2. Hardening audit (DEP/NX, ASLR/PIE, stack canary/GS, CFG, SafeSEH, RELRO). Missing mitigations
   raise the exploitability of every memory bug found later.
3. Attack surface: enumerate dangerous sinks (exec, memory copy, format, alloc, file, library load)
   and input sources (argv, env, files, sockets, registry, IOCTL).
4. Reachability: for each sink, find call sites (xrefs), decompile the caller, and trace whether the
   sink arguments derive from an untrusted source. A source->sink path is a candidate vulnerability.
5. Confirmation: dynamically confirm with the debugger (breakpoint on the sink, inspect arguments).
6. Severity: combine the bug class with the mitigation profile and the reachability.
7. Report: per finding — class, CWE, location, root cause, reachability, mitigations, PoC, fix.

## Source -> sink reasoning
A vulnerability needs untrusted data to reach a dangerous operation. Sources: command line,
environment, files, network, registry, IPC/IOCTL, GUI fields. Sinks: see classes below. Trace the
data flow: rename variables semantically, follow each argument backward to its origin, note any
validation/sanitization on the path. No reachable source = lower priority.

## Command / process execution — CWE-78 (and CWE-426/427)
Look for: system, popen, exec*, WinExec, CreateProcess*, ShellExecute*. Risk when the command line
or program path is built from untrusted input (injection), or when the program/library path is
relative or unqualified (untrusted search path -> CWE-426; DLL side-loading -> CWE-427).
Trace: decompile the caller; is lpApplicationName/lpCommandLine attacker-influenced or a relative
path? Confirm dynamically: break on the API, read the path/command argument actually passed.

## Memory copy / overflow — CWE-120 / CWE-121 / CWE-787
Look for: strcpy, strcat, sprintf, gets, scanf("%s"), memcpy with a non-constant length, fixed stack
buffers filled in a loop without bounds. Trace: where does the size/source come from? Is the
destination a fixed-size stack/global buffer? Severity is much higher with no stack canary (/GS) and
no DEP/ASLR. Confirm: break before the copy, inspect source length vs destination size.

## Format string — CWE-134
Look for: printf/fprintf/syslog/sprintf where the format argument is a variable, not a literal.
A user-controlled format enables memory read (%x/%s) and write (%n). Trace the format argument to
its origin.

## Integer overflow/underflow — CWE-190 / CWE-680
Look for: allocation sizes computed by multiplication/addition (malloc(n*size), HeapAlloc with a
computed length), length subtractions on unsigned values. An overflow yields an undersized buffer
followed by an out-of-bounds write. Trace the arithmetic feeding the allocation/copy length.

## Path traversal / arbitrary file — CWE-22
Look for: fopen/CreateFile/open with a path built from untrusted input without canonicalization or
"../" filtering. Trace the filename argument; check for sanitization.

## Untrusted search path / DLL side-loading — CWE-426 / CWE-427
Look for: LoadLibrary with a non-absolute name, CreateProcess with a relative application name,
SetDllDirectory/AddDllDirectory misuse, missing SafeDllSearchMode. The attacker plants a malicious
DLL/EXE earlier in the search order. Confirm with the debugger which path is actually resolved.

## Weak cryptography — CWE-327 / CWE-328 / CWE-326
Look for: MD5/SHA1 for security, DES/3DES/RC4/RC2/Blowfish, ECB mode, small keys, insecure RNG
(rand/srand for keys/nonces -> CWE-338). Confirm the algorithm is used for a security purpose, not a
mere checksum.

## Hardcoded secrets — CWE-798 / CWE-321
Look for: embedded private keys, API/cloud tokens, passwords, connection strings, hardcoded crypto
keys/IVs, and secrets obfuscated with a key that ships in the same binary (CWE-257). The string
is a lead; the proof is its use (xref it to the logon, connect or decrypt call). Never expose the
full secret in a report (redact) and say what it grants.

## Thick clients (a client of a server or database) — CWE-603 / 89 / 798 / 319
A client that talks to its server or straight to a database is trusted by nobody but itself. Ask
four questions. What does the client decide that the server should (login, roles, licence,
supervisor overrides: CWE-603/602)? Which secrets does it carry (database accounts, connection
strings, keys: CWE-798/257)? What SQL does it build, and with which account (CWE-89/566)? How does
it talk to the server (cleartext or TLS without validation: CWE-319/295)? The proof is the code:
the compare and the branch it guards, the logon call the credential reaches, the statement builder
and its execute call, the send call and its buffer. A string or an import alone is a lead.

## Deployment and configuration — CWE-732 / 276 / 428 / 427 / 256
The install is part of the attack surface: a directory, binary, DLL, config file, service or
registry key that a standard user can change and that a more privileged process or another user
then loads or trusts. Every permission claim names the exact right and principal (WD, AU, BU with
W, M, F, GA). Cleartext credentials in configuration files are read completely, including
secondary sections and commented lines.

## Lifetime, races, IPC and drivers — CWE-416 / 367 / 306 / 502 / 781
Use after free: a freed object whose pointer survives and is used on another path. Races: a check
and a use of the same path name in a process more privileged than whoever can write the
directory. IPC: pipes, sockets, COM and RPC endpoints a standard user can reach without the server
checking who is calling. Deserialization: a stream that selects the types it creates. Drivers:
IOCTL handlers that trust lengths and pointers from user buffers on a device any user can open.

## Severity of logic and deployment flaws
Memory mitigations do not change these. Severity follows what the flaw exposes (data, functions,
code execution in a privileged process) and who can reach it (anyone on the network, a user with
the client, a local standard user). The exploitability tool gives each class a severity and, once
reachable, per-metric CVSS guidance; set each metric from what was demonstrated and justify all
eight.

## Mitigation-aware severity
- No DEP/NX: shellcode in stack/heap becomes viable.
- No ASLR/PIE: fixed addresses simplify ROP/ret2libc.
- No stack canary/GS: classic stack overflows are not detected at runtime.
- No CFG/SafeSEH: indirect-call / SEH-overwrite control-flow hijacks are easier.
A memory-corruption bug in a binary with none of these is typically high/critical; the same bug with
all of them enabled may be only a denial-of-service.

## Recommended external references (user-provided, not bundled)
The Art of Software Security Assessment; Practical Binary Analysis; A Bug Hunter's Diary;
Hacking: The Art of Exploitation; The Shellcoder's Handbook; Windows internals references; and
fuzzing literature. Place them as PDFs in your knowledge directory to enrich the methodology
search.
