# Vendored JSON schemas (test data only)

`tests/test_sarif_cyclonedx_validity.py` validates ReTrace's SARIF and CycloneDX exports against
these official schemas, offline. They are test data: `tests/` is not packaged
(`[tool.setuptools.packages.find]` excludes `tests*`), so nothing here is shipped and no
`package-data` entry is needed.

The files are byte-for-byte copies of the published schemas. Do not edit them; to update one,
download it again from the source below and record the new SHA-256 here (the test checks it).

| File | Source | SHA-256 | Licence |
|---|---|---|---|
| `sarif-schema-2.1.0.json` | https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json (SARIF 2.1.0 Errata 01, OASIS Standard) | `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e` | OASIS copyright notice below |
| `bom-1.5.schema.json` | https://github.com/CycloneDX/specification, tag `1.5`, `schema/bom-1.5.schema.json` | `067f7824b08653839ea050ae9e09ca48375eadc2652b0e2a299476e7db90335b` | Apache License 2.0 (`LICENSE-CycloneDX.txt`) |
| `spdx.schema.json` | same repository and tag, `schema/spdx.schema.json` (referenced by `bom-1.5.schema.json`) | `4f6e2b05c05d26a4f2dc5879fbc2fca94b0a28db46289d0c51345621b71cfbfc` | Apache License 2.0 (`LICENSE-CycloneDX.txt`) |
| `jsf-0.82.schema.json` | same repository and tag, `schema/jsf-0.82.schema.json` (referenced by `bom-1.5.schema.json`) | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` | Apache License 2.0 (`LICENSE-CycloneDX.txt`) |

Downloaded 2026-12-03.

## SARIF 2.1.0 schema: OASIS notice

The SARIF schema is part of the OASIS Standard "Static Analysis Results Interchange Format
(SARIF) Version 2.1.0" (Errata 01). It is copied here unmodified, with the notice the standard
requires on copies:

Copyright © OASIS Open 2023. All Rights Reserved.

All capitalized terms in the following text have the meanings assigned to them in the OASIS
Intellectual Property Rights Policy (the "OASIS IPR Policy"). The full Policy may be found at the
OASIS website: https://www.oasis-open.org/policies-guidelines/ipr/

This document and translations of it may be copied and furnished to others, and derivative works
that comment on or otherwise explain it or assist in its implementation may be prepared, copied,
published, and distributed, in whole or in part, without restriction of any kind, provided that
the above copyright notice and this section are included on all such copies and derivative
works. However, this document itself may not be modified in any way, including by removing the
copyright notice or references to OASIS, except as needed for the purpose of developing any
document or deliverable produced by an OASIS Technical Committee (in which case the rules
applicable to copyrights, as set forth in the OASIS IPR Policy, must be followed) or as required
to translate it into languages other than English.

The limited permissions granted above are perpetual and will not be revoked by OASIS or its
successors or assigns.

This document and the information contained herein is provided on an "AS IS" basis and OASIS
DISCLAIMS ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT THE
USE OF THE INFORMATION HEREIN WILL NOT INFRINGE ANY OWNERSHIP RIGHTS OR ANY IMPLIED WARRANTIES OF
MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE. OASIS AND ITS MEMBERS WILL NOT BE LIABLE FOR
ANY DIRECT, INDIRECT, SPECIAL OR CONSEQUENTIAL DAMAGES ARISING OUT OF ANY USE OF THIS DOCUMENT OR
ANY PART THEREOF.

## CycloneDX schemas

The CycloneDX JSON schemas state in their `$comment` that they are "published under the terms of
the Apache License 2.0"; `LICENSE-CycloneDX.txt` is the licence file of the CycloneDX
specification repository at tag `1.5` (Copyright OWASP Foundation). The repository has no
`NOTICE` file at that tag.
