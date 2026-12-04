---
key: format_string
title: Uncontrolled format string
family: native
scoring: memory
mitigations: [/GS, DEP/NX]
cwe: [CWE-134]
aliases: [fmt, format]
severity: MEDIUM
cvss:
  MEDIUM:
    vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"
    when: "a crash is all you showed"
  HIGH:
    vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
    when: "you showed a %n write or a %s read of secrets from input the user opens"
  CRITICAL:
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    when: "that format also arrives over the network with no user action"
cvss_basis:
  "AV": "L for a file or argument the user opens; N when the input arrives over the network"
  "UI": "R when a user must open the input; N when it arrives on its own"
  "C/I": "a %x/%s read is C:H, a %n write is I:H; C:H/I:N/A:H when the platform refuses %n"
---
# format_string: format argument from input (CWE-134)
- Sink: printf/fprintf/syslog/sprintf with a NON-literal format (CWE-134).
- Trace the format argument back to its origin: is it controllable?
- Impact: read (%x/%s) and write (%n) of memory.
- Not a finding: a variable that always points to a constant format chosen by the program.
- Confirm: break on the call and read the format argument after an input containing %x.
