---
key: buffer_overflow
title: Stack or global buffer overflow
family: native
scoring: memory
mitigations: [/GS, DEP/NX]
cwe: [CWE-121, CWE-120, CWE-242, CWE-676]
aliases: [overflow, bof, stack_overflow, stack_buffer_overflow]
severity: MEDIUM
cvss: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
cvss_basis: >-
  A crafted file or argument the user opens (AV:L/UI:R) giving code execution (C/I/A:H).
  AV:N/UI:N when the input arrives over the network; AC:H when exploitation needs a mitigation
  bypass you could not show; only A:H (a crash) when the stack canary stops it.
---
# buffer_overflow: stack or global buffer overflow (CWE-121, CWE-120)
- Sink: strcpy/strcat/sprintf/gets/scanf(%s)/memcpy(variable len) (CWE-120/121/787).
- Decompile the caller: is the destination a fixed-size stack/global buffer?
- Where does the length/source come from? Is there a bounds check?
- Severity ↑↑ if /GS and DEP/ASLR are missing (see hardening_audit).
- Confirm: BreakAndInspect before the copy; compare source length vs destination size.
