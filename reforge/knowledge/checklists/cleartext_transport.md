---
key: cleartext_transport
title: Sensitive data sent without protection
family: thick_client
scoring: intrinsic
cwe: [CWE-319, CWE-523, CWE-295, CWE-297, CWE-757]
aliases: [cleartext, cleartext_transmission, plaintext, no_tls, unencrypted_channel,
          certificate_validation, tls_validation]
severity: MEDIUM
cvss:
  LOW:
    vector: "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
    when: "the exposed data is of limited value"
  MEDIUM:
    vector: "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
    when: "a capture shows credentials or session data readable and alterable on the path"
cvss_basis:
  "AV/AC": "A/H for an attacker on the same segment or a compromised hop; N when the traffic crosses the internet"
  "I": "N when the protocol cannot be altered in transit"
---
# cleartext_transport: sensitive data sent without protection (CWE-319, CWE-295)
- Where: logon and sync traffic of a thick client; http:// and ftp:// URLs; raw sockets (send/WSASend) carrying credentials; database protocols with encryption off; Telnet, FTP, LDAP simple bind on 389.
- Look for: WinHttpOpenRequest without WINHTTP_FLAG_SECURE, HttpOpenRequest without INTERNET_FLAG_SECURE, INTERNET_DEFAULT_HTTP_PORT, an Authorization: Basic header the client builds.
- TLS with validation off is CWE-295: SECURITY_FLAG_IGNORE_* options, a certificate callback that always accepts, CURLOPT_SSL_VERIFYPEER 0.
- Static proof: the call that sends, the buffer it sends with the credential or session data in it, and no TLS on that connection.
- Runtime: a capture of a logon (transport_security_audit) shows the credential readable; cite the frame numbers.
- Not a finding: public data; traffic inside TLS or an encrypted tunnel; a URL that carries no secret.
