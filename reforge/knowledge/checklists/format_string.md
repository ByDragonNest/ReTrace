---
key: format_string
title: Uncontrolled format string
family: native
scoring: memory
mitigations: [/GS, DEP/NX]
cwe: [CWE-134]
aliases: [fmt, format]
severity: MEDIUM
cvss: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
cvss_basis: >-
  A crafted input the user opens (AV:L/UI:R); %n gives a write (I:H), %x/%s a read (C:H).
  AV:N/UI:N when the format arrives over the network; C:H/I:N/A:H when the platform refuses %n.
---
# format_string: format argument from input (CWE-134)
- Sink: printf/fprintf/syslog/sprintf with a NON-literal format (CWE-134).
- Trace the format argument back to its origin: is it controllable?
- Impact: read (%x/%s) and write (%n) of memory.
- Not a finding: a variable that always points to a constant format chosen by the program.
- Confirm: break on the call and read the format argument after an input containing %x.
