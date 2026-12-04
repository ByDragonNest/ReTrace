---
key: client_side_auth
title: Security decision made on the client
family: thick_client
scoring: intrinsic
cwe: [CWE-603, CWE-602, CWE-285, CWE-807]
aliases: [client_auth, client_side_authentication, client_side_check, client_side_authorization,
          client_side_enforcement, auth_bypass, authentication_bypass, licence_check,
          license_check]
severity: HIGH
cvss: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
cvss_basis: >-
  A user with the client (PR:L) skips or patches the check and reaches the server's data or
  functions (AV:N, C/I:H). PR:N when no account is needed; C/I:L when the check guards a small
  part of the data; AV:L and a lower impact when it gates only a local feature (a licence).
---
# client_side_auth: authentication or authorisation decided on the client (CWE-603, CWE-602)
- Where: login, supervisor or override prompts, licence and registration, role-based menus and buttons, feature flags the server sends and only the UI enforces.
- Look for: a compare (strcmp, CompareText, memcmp, a hash compare) whose result picks the branch that grants access; a flag or role byte set after the check and read elsewhere; a password hash or role fetched from the server and judged by the client.
- Static proof: the check in decompiled code, where both compared values come from (typed input vs a constant, a local file, a value the server returned), the branch that grants access, and xrefs from the flag it sets to the code that relies on it.
- Not a finding: the client only forwards the credential and the server decides; a check that guards nothing the server would refuse.
- Runtime: break on the compare and show the privileged action succeeds when the result is flipped (benign action only), or that the server accepts the request without the check.
