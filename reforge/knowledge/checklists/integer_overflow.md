---
key: integer_overflow
title: Integer overflow or wraparound in a size
family: native
scoring: memory
mitigations: [/GS, DEP/NX]
cwe: [CWE-190, CWE-191, CWE-680, CWE-681]
aliases: [intoverflow, integer, wraparound, underflow]
severity: MEDIUM
cvss:
  MEDIUM:
    vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"
    when: "the wrapped size causes only a crash"
  HIGH:
    vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
    when: "you showed the wrapped size corrupting memory you control, from input the user opens"
  CRITICAL:
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    when: "that input also arrives over the network with no user action"
cvss_basis:
  "AV": "L for a file or argument the user opens; N when the input arrives over the network"
  "UI": "R when a user must open the input; N when it arrives on its own"
  "C/I/A": "scored by the memory corruption the overflow causes, not by the arithmetic"
---
# integer_overflow: a computed size that wraps (CWE-190, CWE-680)
- Look for computed alloc sizes (malloc(n*size), HeapAlloc with a computed length) (CWE-190/680).
- Subtractions on unsigned values, multiplications without overflow checks.
- A size overflow → undersized buffer → downstream OOB write.
- Check signed vs unsigned comparisons in the assembly (JL/JG are signed, JB/JA unsigned).
- Confirm: break on the allocation and read the size for a large count or length in the input.
