---
key: client_sql
title: SQL built or trusted on the client
family: thick_client
scoring: intrinsic
cwe: [CWE-89, CWE-566, CWE-943, CWE-564]
aliases: [sql_injection, sqli, sql, client_side_sql, direct_database_access]
severity: HIGH
cvss:
  MEDIUM:
    vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
    when: "the client's database account may only read"
  HIGH:
    vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    when: "you showed a user sending their own SQL with an account that may write"
cvss_basis:
  "PR": "L for a user with the client; N when the statement runs before logon"
  "C/I/A": "follow what the client's database account may do"
---
# client_sql: SQL built or trusted on the client (CWE-89, CWE-566)
- Where: two-tier clients that talk straight to the database (OCI, ODBC, ADO, BDE, dbExpress, FireDAC, JDBC, an embedded SQLite).
- Look for: statement text built with sprintf/strcat/Format/string concatenation from a field, a filter or a file; a prepare or execute call with no bind call before it.
- Also: a WHERE clause that alone limits rows to the user's own, while the database account the client uses can read everything (CWE-566).
- Static proof: the builder with the input reaching the statement unescaped and the execute call it feeds; or the account and the client-only row filter.
- Not a finding: constant text with bound variables (OCIBindByName, SQLBindParameter, parameters on a query component).
- Runtime: break on the prepare or execute call and read the statement text after a quote in the input field.
