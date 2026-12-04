---
key: integer_overflow
title: Integer overflow or wraparound in a size
family: native
scoring: memory
mitigations: [/GS, DEP/NX]
cwe: [CWE-190, CWE-191, CWE-680, CWE-681]
aliases: [intoverflow, integer, wraparound, underflow]
severity: MEDIUM
cvss: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
cvss_basis: >-
  The overflow is scored by the memory corruption it causes: a crafted input the user opens
  (AV:L/UI:R) giving code execution. AV:N/UI:N for network input; A:H only when the result is
  a crash.
---
# integer_overflow: a computed size that wraps (CWE-190, CWE-680)
- Look for computed alloc sizes (malloc(n*size), HeapAlloc with a computed length) (CWE-190/680).
- Subtractions on unsigned values, multiplications without overflow checks.
- A size overflow → undersized buffer → downstream OOB write.
- Check signed vs unsigned comparisons in the assembly (JL/JG are signed, JB/JA unsigned).
- Confirm: break on the allocation and read the size for a large count or length in the input.
