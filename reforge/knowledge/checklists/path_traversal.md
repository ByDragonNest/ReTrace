---
key: path_traversal
title: File path built from input
family: native
scoring: intrinsic
cwe: [CWE-22, CWE-23, CWE-36, CWE-73]
aliases: [traversal, directory_traversal, arbitrary_file, zip_slip]
severity: MEDIUM
cvss:
  LOW:
    vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"
    when: "the path comes from a local file and reaches little"
  MEDIUM:
    vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
    when: "a user who can send the request reads files outside the intended directory"
cvss_basis:
  "AV": "N when the path arrives in a request; L when it comes from a local file"
  "I": "H when the path is written or deleted, not only read"
---
# path_traversal: file paths built from input (CWE-22)
- Sink: fopen/CreateFile/open/DeleteFile/MoveFile or archive extraction with a path from untrusted input (CWE-22).
- Missing canonicalization / '../' filtering? Trace the filename argument.
- A check that can be bypassed: absolute paths, drive letters, UNC paths, forward slashes, a prefix check before canonicalization (GetFullPathName).
- Static proof: the input, the path construction, the missing or bypassable check and the file operation.
- Confirm: break on CreateFileW and read the resolved path for an input containing ..\
