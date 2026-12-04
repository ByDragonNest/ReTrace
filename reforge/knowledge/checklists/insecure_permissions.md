---
key: insecure_permissions
title: Objects a standard user can change
family: deployment
scoring: intrinsic
cwe: [CWE-732, CWE-276, CWE-279, CWE-281]
aliases: [permissions, weak_permissions, weak_acl, acl, dacl, writable_install_dir,
          insecure_default_permissions, file_permissions]
severity: HIGH
cvss:
  MEDIUM:
    vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L"
    when: "the writable object is data that grants little"
  HIGH:
    vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    when: "a standard user replaces code or configuration a privileged process runs"
cvss_basis:
  "UI": "R when it runs only once someone starts the program"
  "C/I/A": "follow what the writable object grants"
---
# insecure_permissions: objects a standard user can change (CWE-732, CWE-276)
- Where: install directory, executables and DLLs, config files, service binaries, scheduled-task targets, HKLM keys a privileged process reads, named objects (pipes, sections) the code creates.
- Deployment: acl_audit / install_dir_audit output granting Everyone (WD), Authenticated Users (AU) or Users (BU) write, modify or full control (W, M, F, GA, GW).
- Code: CreateDirectory/CreateFile/CreateNamedPipe/RegCreateKeyEx with a NULL DACL or an SDDL string granting WD/AU/BU write (D:(A;;GA;;;WD)); SetSecurityInfo/SetNamedSecurityInfo widening an object.
- Proof: the exact right and principal, and what consumes the object with more privilege (a service, an elevated installer, another user's session).
- Not a finding: a user-writable location that only that same user's unprivileged process reads.
- Runtime: a Procmon trace of the privileged process opening or loading from the location.
