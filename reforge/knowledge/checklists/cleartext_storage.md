---
key: cleartext_storage
title: Credentials stored in cleartext or weakly protected
family: deployment
scoring: intrinsic
cwe: [CWE-256, CWE-260, CWE-312, CWE-313, CWE-522]
aliases: [plaintext_password, cleartext_password, password_in_config, config_secret,
          stored_credentials, insufficiently_protected_credentials]
severity: MEDIUM
cvss: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
cvss_basis: >-
  Any local user who can read the file or key (AV:L/PR:L) obtains the credential (C:H). I:H
  (high) when the credential grants write access; AV:N/PR:N when the file sits on a share
  everyone can read.
---
# cleartext_storage: credentials stored in cleartext or weakly protected (CWE-256, CWE-312)
- Where: INI/XML/JSON config next to the executable or in ProgramData, the registry (HKLM/HKCU\Software\<vendor>), "remember me" files, logs and crash dumps.
- Look for: WritePrivateProfileString/RegSetValueEx with a password field; GetPrivateProfileString/RegQueryValueEx read straight into a logon call; Base64 or XOR "encryption".
- Read config files completely, including secondary sections and commented lines.
- Proof: the file or key, the value (redacted), the code that reads it into the logon, and who can read the location (its ACL).
- Not a finding: DPAPI (CryptProtectData) or the Windows credential manager; a value that is not a secret.
