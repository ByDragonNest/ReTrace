---
key: hardcoded_secret
title: Credentials or keys recoverable from the client
family: thick_client
scoring: intrinsic
cwe: [CWE-798, CWE-259, CWE-321, CWE-257, CWE-547]
aliases: [secret, secrets, hardcoded_credentials, hardcoded_password, recoverable_credentials,
          embedded_credentials, hardcoded_key, credentials]
severity: HIGH
cvss: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
cvss_basis: >-
  Anyone holding a copy of the client (PR:L: it ships to every user) logs on to the server or
  decrypts the data the key protects (AV:N, C/I:H). PR:N when the binary is public; A:H when the
  account can delete or lock data.
---
# hardcoded_secret: credentials or keys recoverable from the client (CWE-798, CWE-321, CWE-257)
- Private keys, API/cloud tokens, passwords, connection strings (User Id=, Password=, PWD=, user/pass@host:port/service), hardcoded keys/IVs (CWE-798/321).
- Use crypto_secrets_scan and the strings, then xref each candidate to its use: the call it reaches (logon, connect, decrypt, an HTTP authorization header) is the proof.
- Obfuscated or "encrypted" with a key in the same binary is still recoverable (CWE-257): show the decode routine (XOR loop, Base64, a custom cipher) and its key next to the logon.
- Not a finding: a prompt or label ("Password: "), a placeholder, a public key, a test value nothing uses.
- Do NOT expose the full secret in the report (redacted); say what it grants.
- Runtime: break on the logon or connect call and read the credential argument.
