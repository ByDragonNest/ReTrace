---
key: deserialization
title: Deserialization of untrusted data
family: native
scoring: intrinsic
cwe: [CWE-502, CWE-915]
aliases: [unsafe_deserialization, insecure_deserialization, serialization, object_injection]
severity: HIGH
cvss:
  MEDIUM:
    vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H"
    when: "a crash is all you showed"
  HIGH:
    vector: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
    when: "you showed code run through a crafted file the user opens"
cvss_basis:
  "AV": "L for a file or argument the user opens; N when the input arrives over the network"
  "UI": "R when a user must open the input; N when it arrives on its own"
  "C/I/A": "H only when you showed a type or gadget that runs code"
---
# deserialization: untrusted data turned into objects (CWE-502)
- Loaders: .NET BinaryFormatter/SoapFormatter/NetDataContractSerializer/LosFormatter, Java ObjectInputStream, Delphi ReadComponent of a component stream, Python pickle, PHP unserialize, MFC CArchive with runtime classes, COM persistent streams.
- Also: a parser that restores class names, function pointers, callbacks or file paths from the data.
- Static proof: the source (file, socket, registry, clipboard) reaching the loader without a type allowlist or a signature check, and a type or callback the stream can choose.
- Not a finding: plain data parsed into fixed structures (that is out_of_bounds or integer_overflow, if anything); input signed and verified before loading.
- Runtime: break on the loader and show the type names the stream selects.
