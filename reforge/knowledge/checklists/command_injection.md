---
key: command_injection
title: OS command or program built from input
family: native
scoring: exec
cwe: [CWE-78, CWE-77, CWE-88]
aliases: [command, exec, os_command_injection, cmd_injection, argument_injection]
severity: HIGH
cvss:
  HIGH:
    vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    when: "a local user supplies the input and you showed a command run"
  CRITICAL:
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    when: "the input arrives over the network without an account"
cvss_basis:
  "AV/PR": "L/L for a local user's input; N/N for network input without an account"
  "C/I/A": "follow the rights of the process that runs the command"
---
# command_injection: commands or programs built from input (CWE-78)
- Sink: system/popen/exec*/WinExec/CreateProcess*/ShellExecute* (CWE-78).
- decompile_callers of the sink; does the command/path argument derive from untrusted input?
- Relative/unquoted path → untrusted search path (CWE-426/427): see dll_hijack.
- Argument injection (CWE-88): input becomes an extra option of a fixed program (a leading - or a quote).
- Confirm: BreakAtApiAndInspect('kernel32.dll','CreateProcessA') and read lpApplicationName/lpCommandLine.
- Finding: CWE-78 (or 426/427), with the real command string as evidence.
