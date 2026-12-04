---
key: weak_crypto
title: Broken or misused cryptography
family: thick_client
scoring: intrinsic
cwe: [CWE-327, CWE-328, CWE-326, CWE-338, CWE-916, CWE-330]
aliases: [crypto, weak_cryptography, broken_crypto, weak_hash, weak_random, insecure_random]
severity: MEDIUM
cvss:
  LOW:
    vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
    when: "the primitive protects data of limited value"
  MEDIUM:
    vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"
    when: "you showed protected data recoverable with effort"
cvss_basis:
  "AV": "L for data stored locally"
  "I": "H when the primitive is a signature or a token"
---
# weak_crypto: broken or misused cryptography (CWE-327, CWE-328, CWE-338)
- MD5/SHA1 for security, DES/3DES/RC4/RC2/Blowfish, ECB, insecure RNG (CWE-327/328/338).
- Stored passwords as unsalted fast hashes (CWE-916); rand/srand or GetTickCount for keys, tokens or nonces (CWE-338).
- Confirm the algorithm serves a security purpose (not a checksum): xref the call to what its result protects.
- Use crypto_secrets_scan on the file for the inventory; a library that contains an algorithm is not a use of it.
- A fixed key or IV in the binary is a hardcoded_secret as well.
