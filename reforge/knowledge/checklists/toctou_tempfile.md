---
key: toctou_tempfile
title: Check-to-use race and insecure temporary files
family: native
scoring: intrinsic
cwe: [CWE-367, CWE-377, CWE-379, CWE-59, CWE-362]
aliases: [toctou, race, race_condition, tempfile, temp_file, insecure_temp_file, symlink,
          link_following]
severity: MEDIUM
cvss: "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N"
cvss_basis: >-
  A local user wins a race (AV:L/AC:H/PR:L) and replaces what the program uses (I:H).
  C:H/I:H/A:H (high) when the program runs privileged and executes or trusts the replaced file.
---
# toctou_tempfile: race between check and use, predictable temporary files (CWE-367, CWE-377)
- Look for: GetFileAttributes/access/stat or a signature check, then CreateFile/LoadLibrary/CreateProcess/MoveFile on the same path name.
- Temporary files: GetTempFileName/tmpnam/mktemp or a fixed name in %TEMP% or a shared directory, opened without CREATE_NEW / O_EXCL; a file written, checked, then executed (an update).
- It matters when the process is more privileged than whoever can write the directory: a service, an elevated updater, another user's session.
- Static proof: both operations on the same name, the directory, and who can write it; no handle-based use between them.
- Runtime: a Procmon trace showing the check and the use as separate opens of the path.
- Not a finding: a per-user temp file used only by that user's unprivileged process; work on an already-open handle.
