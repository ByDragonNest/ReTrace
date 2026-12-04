---
key: insecure_ipc
title: Local IPC endpoint without authentication
family: native
scoring: intrinsic
cwe: [CWE-306, CWE-284, CWE-287]
aliases: [ipc, named_pipe, pipe, local_socket, rpc, com, missing_authentication]
severity: HIGH
cvss:
  MEDIUM:
    vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L"
    when: "the commands reach only limited data or functions"
  HIGH:
    vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    when: "a local user's command is carried out by a privileged process"
cvss_basis:
  "AV/PR": "L/L for any local user; N/N when the endpoint is a network socket"
  "C/I/A": "follow what the accepted commands can actually do"
---
# insecure_ipc: local IPC endpoints without authentication (CWE-306, CWE-284)
- Where: named pipes (CreateNamedPipe), sockets (bind on 0.0.0.0 or 127.0.0.1), COM/DCOM servers, RPC interfaces, shared memory sections, mailslots, WM_COPYDATA to a privileged window.
- Look for: the security descriptor (NULL DACL, SDDL granting WD/AU/BU, none on a pipe served by SYSTEM); no client check (ImpersonateNamedPipeClient, RpcImpersonateClient, a token or PID check).
- Follow the dispatcher that parses the message: which commands run programs, write files, change settings or return data.
- Static proof: the endpoint with its DACL or bind address, the dispatcher, and the privileged action one message reaches.
- Runtime: the endpoint and its DACL on the running system; one benign message and its effect (the operator sends it).
