---
key: out_of_bounds
title: Heap overflow and out-of-bounds read or write
family: native
scoring: memory
mitigations: [DEP/NX]
cwe: [CWE-122, CWE-787, CWE-125, CWE-126, CWE-127, CWE-129, CWE-131]
aliases: [heap_overflow, heap_buffer_overflow, oob, oob_read, oob_write, out_of_bounds_read,
          out_of_bounds_write]
severity: MEDIUM
cvss:
  MEDIUM:
    vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"
    when: "a crash is all you showed"
  HIGH:
    vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
    when: "you showed a write you control (or a read of secrets) from input the user opens"
  CRITICAL:
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    when: "that input also arrives over the network with no user action"
cvss_basis:
  "AV": "L for a file or argument the user opens; N when the input arrives over the network"
  "UI": "R when a user must open the input; N when it arrives on its own"
  "AC": "H when exploitation needs a mitigation bypass or heap layout you could not show"
  "C/I/A": "a read past the end is C:H/I:N/A:H; a write is C/I/A:H only with control of execution"
---
# out_of_bounds: heap overflow, out-of-bounds read or write (CWE-122, CWE-787, CWE-125)
- Look for: memcpy/memmove/CopyMemory or indexed stores into a heap buffer (malloc, HeapAlloc, new, LocalAlloc) whose size and copied length come from different places.
- A length, count or index read from the input (a header field, a record count) used without a check against the buffer size; off-by-one loops (i <= size).
- A read past the end (memcpy from the buffer, an indexed load) is CWE-125: disclosure or a crash.
- Static proof: the allocation size, the length or index and its origin, and the missing or wrong check in the decompiled code; read the comparison in the assembly (signed or unsigned).
- Confirm: break before the copy and compare the length with the allocation size; a crash under page heap is the clearest proof.
