# Reconstructing a Ghidra database before analysis (ReTrace built-in)

Generic recipes for making a decompiler database trustworthy enough to hunt vulnerabilities in.
Reconstruction is a means: stop when the code the investigation needs reads correctly.

## Reconstruction: measure first
Count before and after every step: functions; functions still unnamed (FUN_) against named ones;
undefined bytes left in executable sections; xrefs to each sink recon listed; strings with no
xrefs. An imported sink with zero xrefs usually means code was not disassembled, or the calls go
through a table the analysis did not resolve: it is not evidence that the sink is unused. Report
the numbers; a step that changed nothing is reported as such.

## Reconstruction: identify the toolchain
- Delphi or C++Builder: sections CODE/DATA/BSS or .itext, Borland or Embarcadero strings, System
  and SysUtils unit names, class names in RTTI, form resources starting with TPF0, the DVCLAL and
  PACKAGEINFO resources.
- MSVC: a Rich header, `.?AV` RTTI type descriptors, vcruntime/msvcrt imports.
- MinGW or GCC: `__mingw` and `_Unwind_` symbols, an .eh_frame section.
- Go: a pclntab section or `runtime.` strings and a Go build ID. Rust: `.rs` paths in panic
  strings, `core::` and `alloc::` symbols.
- .NET: a CLR (COR20) header. Use a .NET decompiler; Ghidra shows only the loader stub.
- Packed: few imports, a high-entropy section, a stub entry point. Unpacking for its own sake is
  out of scope: ask the operator for an unpacked build or a memory dump of the running client.

## Reconstruction: Delphi and C++Builder
- Calling convention: 32-bit Delphi passes the first three arguments in EAX, EDX and ECX, then
  the stack (64-bit Delphi uses the Microsoft x64 convention). Ghidra's default hides these
  arguments: set the register convention on every function you read, or read the assembly.
- Strings: AnsiString and UnicodeString keep a length and a reference count before the
  characters, short strings a length byte; a decompiled char pointer may point at the payload.
- Names: IDR (Interactive Delphi Reconstructor) recovers class, method and event-handler names
  from the RTTI and the form resources and exports them (IDC or map); the dhrake scripts import
  that export into Ghidra. Import and export steps in a GUI go to the operator.
- Where to start: event handlers (TForm1.ButtonLoginClick) are where user actions enter; list them
  per form. Each class's virtual method table names the class and its parent. Data access units
  (DB, DBTables, ADODB, FireDAC, dbExpress, OCI wrappers) show where SQL and logons happen.

## Reconstruction: C++ with MSVC RTTI
Enable the Windows x86 PE RTTI analyzer, then run the RecoverClassesFromRTTIScript script: it
creates classes, virtual function tables and this-call methods from the type descriptors. Apply
Function ID databases for the C runtime and common libraries so library code is named and can be
skipped. Name each virtual call by its table slot before tracing data through it.

## Reconstruction: Go and Rust
Go keeps function names in the pclntab even in stripped builds; recent Ghidra versions and
community scripts restore them. Go strings are pointer plus length, not NUL-terminated, so string
xrefs may be missing until the slices are defined. Rust: demangle the symbols; panic messages
name source files and lines, which locate the parsing code.

## Reconstruction: code that was not disassembled
Code reached only through tables (virtual method tables, message maps, event tables, switch
tables, callbacks handed to the OS) may be missing. Disassemble at the targets of pointers in
.data or .rdata that point into code, create functions there, and only then run broader passes
(the aggressive instruction finder) on ranges you checked. Recount the sink xrefs afterwards.

## Reconstruction: what to hand back
The toolchain and how sure you are, the metrics before and after, the steps applied, the steps
left to the operator (exact menu paths and files), and the functions renamed with security
meaning: input parsing, authentication, data access, cryptography, process and file operations.
