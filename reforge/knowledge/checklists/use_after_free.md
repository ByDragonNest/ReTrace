---
key: use_after_free
title: Use after free and double free
family: native
scoring: memory
mitigations: [DEP/NX]
cwe: [CWE-416, CWE-415, CWE-825, CWE-761]
aliases: [uaf, double_free, dangling_pointer]
severity: MEDIUM
cvss: "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H"
cvss_basis: >-
  A crafted input the user opens (AV:L/UI:R); AC:H because the freed memory must be reoccupied
  with attacker data. AV:N/UI:N for network input; AC:L when the reallocation is deterministic;
  A:H only when it is a crash.
---
# use_after_free: memory used after it is freed (CWE-416, CWE-415)
- Look for: free/delete/Release/HeapFree of an object whose pointer stays in a structure, global, list or callback and is used later.
- Error paths that free and then fall through to the normal cleanup (double free, CWE-415); reference counts decremented twice.
- Delphi and C++: Free without clearing the reference (FreeAndNil), a destructor reached twice, an owner and a list both freeing the same object.
- Static proof: the free site, the surviving pointer (not set to NULL), and the path from the free to the later use, with the input or event that takes it.
- Confirm: break on the free and note the pointer, then break on the use and show the same pointer; page heap turns the use into a crash.
