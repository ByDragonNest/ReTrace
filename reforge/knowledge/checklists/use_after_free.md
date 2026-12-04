---
key: use_after_free
title: Use after free and double free
family: native
scoring: memory
mitigations: [DEP/NX]
cwe: [CWE-416, CWE-415, CWE-825, CWE-761]
aliases: [uaf, double_free, dangling_pointer]
severity: MEDIUM
cvss:
  MEDIUM:
    vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"
    when: "a crash is all you showed"
  HIGH:
    vector: "CVSS:3.1/AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H"
    when: "you showed the freed object reoccupied with your data, from input the user opens"
  CRITICAL:
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    when: "the reallocation is deterministic and the input arrives over the network with no user action"
cvss_basis:
  "AV": "L for a file or argument the user opens; N when the input arrives over the network"
  "UI": "R when a user must open the input; N when it arrives on its own"
  "AC": "H unless you showed the reallocation is deterministic"
  "C/I/A": "H only when you showed control of execution; a crash alone is A:H"
---
# use_after_free: memory used after it is freed (CWE-416, CWE-415)
- Look for: free/delete/Release/HeapFree of an object whose pointer stays in a structure, global, list or callback and is used later.
- Error paths that free and then fall through to the normal cleanup (double free, CWE-415); reference counts decremented twice.
- Delphi and C++: Free without clearing the reference (FreeAndNil), a destructor reached twice, an owner and a list both freeing the same object.
- Static proof: the free site, the surviving pointer (not set to NULL), and the path from the free to the later use, with the input or event that takes it.
- Confirm: break on the free and note the pointer, then break on the use and show the same pointer; page heap turns the use into a crash.
