---
key: client_side_auth
title: Security decision made on the client
family: thick_client
scoring: intrinsic
cwe: [CWE-603, CWE-602, CWE-285, CWE-807]
aliases: [client_auth, client_side_authentication, client_side_check, client_side_authorization,
          client_side_enforcement, auth_bypass, authentication_bypass]
severity: HIGH
cvss:
  LOW:
    vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N"
    when: "the check gates only a local feature (a licence) and no server trusts its result"
  MEDIUM:
    vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N"
    when: "skipping the check reaches a small part of the server's data"
  HIGH:
    vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    when: "you showed skipping the check reaches the server's data or functions"
cvss_basis:
  "PR": "L for a user with the client; N when no account is needed"
  "AV": "N when the server acts on the result; L when only the local program does"
---
# client_side_auth: authentication or authorisation decided on the client (CWE-603, CWE-602)
- Where: login, supervisor or override prompts, licence and registration, role-based menus and buttons, feature flags the server sends and only the UI enforces.
- Look for: a compare (strcmp, CompareText, memcmp, a hash compare) whose result picks the branch that grants access; a flag or role byte set after the check and read elsewhere; a password hash or role fetched from the server and judged by the client.
- Static proof: the check in decompiled code, where both compared values come from (typed input vs a constant, a local file, a value the server returned), the branch that grants access, and xrefs from the flag it sets to the code that relies on it.
- Not a finding: the client only forwards the credential and the server decides; a check that guards nothing the server would refuse.
- Licence or registration checks: a bypass that only unlocks the local program is LOW (business risk, CWE-603); it is this class's severity only when a server trusts the result (it serves data or features because the client says it is licensed).
- Runtime: break on the compare and show the privileged action succeeds when the result is flipped (benign action only), or that the server accepts the request without the check.
