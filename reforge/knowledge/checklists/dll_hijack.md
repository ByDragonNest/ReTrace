---
key: dll_hijack
title: Library or program loaded through a search path
family: deployment
scoring: intrinsic
cwe: [CWE-427, CWE-426]
aliases: [dll, side_loading, dll_side_loading, dll_search_order, search_path,
          untrusted_search_path, dll_planting]
severity: HIGH
cvss:
  MEDIUM:
    vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:L"
    when: "the loading process runs with the planting user's own rights"
  HIGH:
    vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H"
    when: "a standard user plants a library that runs in another user's or a privileged process"
cvss_basis:
  "UI": "N when a service loads it on its own"
  "AV": "N when the planted file can come from a share or a download folder"
---
# dll_hijack: library or program loaded through a search path (CWE-427, CWE-426)
- LoadLibrary with a non-absolute name; CreateProcess with a relative application name (CWE-426/427).
- Safe: an absolute path, LOAD_LIBRARY_SEARCH_SYSTEM32 or SetDefaultDllDirectories, a KnownDLL.
- SafeDllSearchMode/SetDllDirectory? An attacker plants a module earlier in the search order.
- A finding needs a location earlier in the search order that a standard user can write: the application directory, the current directory, or a PATH entry.
- Confirm with the debugger which path actually gets resolved, or with Procmon (NAME NOT FOUND before SUCCESS).
- Severity: whose process loads it (a service or another user's: privilege escalation).
