---
key: overview
title: Audit workflow
family: workflow
scoring: workflow
aliases: [workflow, audit, all]
---
# overview: the vulnerability audit workflow
1. Recon (format/arch, imports, strings) + hardening_audit of the file on disk.
2. attack_surface on the imports: identify sink classes and input sources.
3. For each sink: xref to the call sites → decompile the caller → trace the arguments.
4. Check whether an argument traces back to an untrusted source (source→sink).
5. A client of a server or database: also check what the client decides, which secrets it holds, and how it talks to the server (thick-client classes below).
6. Dynamic confirmation with the debugger (BreakAtApiAndInspect / BreakAndInspect).
7. Severity: exploitability(vuln_class, reachable, controllable) gives a severity and, once reachable, per-metric CVSS guidance.
8. add_finding with CWE, real location, root cause, reachability, remediation.
