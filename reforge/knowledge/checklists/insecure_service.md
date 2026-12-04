---
key: insecure_service
title: Service configuration a user can abuse
family: deployment
scoring: intrinsic
cwe: [CWE-428]
aliases: [service, unquoted_service_path, unquoted_path, weak_service_permissions,
          service_permissions]
severity: HIGH
cvss:
  MEDIUM:
    vector: "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H"
    when: "the payload runs only at a reboot or service start a user cannot trigger"
  HIGH:
    vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    when: "a standard user gets code run by the service account"
cvss_basis:
  "UI": "R when the payload waits for a restart someone else does"
  "C/I/A": "H for a LocalSystem service; lower for a restricted account"
---
# insecure_service: service configuration a user can abuse (CWE-428)
- Unquoted ImagePath with spaces (C:\Program Files\Vendor App\svc.exe) where a user can write one of the intermediate directories (CWE-428).
- Service DACL granting users SERVICE_CHANGE_CONFIG, WRITE_DAC or WRITE_OWNER; a service binary, its directory or the DLLs and plugins it loads writable by users (insecure_permissions, CWE-732).
- Code side: CreateService/ChangeServiceConfig with an unquoted path; a service that loads plugins or scripts from a user-writable directory or takes commands over IPC (insecure_ipc).
- Proof: service_audit output with the service name, account, start type, the path or DACL entry, and the writable location with its ACL.
- Not a finding: an unquoted path whose every intermediate directory only administrators can write.
