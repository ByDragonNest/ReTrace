---
key: buffer_overflow
title: Stack or global buffer overflow
family: native
scoring: memory
mitigations: [/GS, DEP/NX]
cwe: [CWE-121, CWE-120, CWE-242, CWE-676]
aliases: [overflow, bof, stack_overflow, stack_buffer_overflow]
severity: MEDIUM
cvss:
  MEDIUM:
    vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"
    when: "a crash is all you showed (or the stack canary stops it)"
  HIGH:
    vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
    when: "you showed control of execution from input the user opens"
  CRITICAL:
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    when: "that input also arrives over the network with no user action"
cvss_basis:
  "AV": "L for a file or argument the user opens; N when the input arrives over the network"
  "UI": "R when a user must open the input; N when it arrives on its own"
  "AC": "H when exploitation needs a mitigation bypass or heap layout you could not show"
  "C/I/A": "H only when you showed control of execution; a crash alone is A:H"
---
# buffer_overflow: stack or global buffer overflow (CWE-121, CWE-120)
- Sink: strcpy/strcat/sprintf/gets/scanf(%s)/memcpy(variable len) (CWE-120/121; a heap destination is out_of_bounds, CWE-122/787).
- Decompile the caller: is the destination a fixed-size stack/global buffer?
- Where does the length/source come from? Is there a bounds check?
- Severity ↑↑ if /GS and DEP/ASLR are missing (see hardening_audit).
- Confirm: BreakAndInspect before the copy; compare source length vs destination size.
