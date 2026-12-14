"""The program a hand-written tape describes, as Ghidra holds it (batch 17).

The seed tapes' listing answers (functions, imports, strings, references) used to be author text,
partly in shapes the Ghidra bridge never prints (`name @ addr` function lists, `X from DLL`
imports, `[CALL]` reference types, a `string_uses` layout of its own), and their absence claims
rested on the author's word: a function the tape's own code calls could be answered "no
references". A tape now holds the program in a `ghidra_program:` section:

    ghidra_program:
      bits: 64
      functions:              # [name, entry, end]: Ghidra's functions, in address order
        - [main, "0x140001040", "0x140001120"]
      imports:                # the import table, in the order Ghidra lists it
        msvcrt.dll: [printf, strcpy]
      strings:                # [address, value]: the defined strings, in address order
        - ["0x140003000", "LicenseClient 2.1\\n"]
      references:             # per function: [site, target(, type)], in address order
        main:
          - ["0x140001048", "0x140003000"]     # a string: DATA
          - ["0x14000104c", printf]            # a function or an import: a call

and its listing entries hold no text (`{tool: ghidra__list_imports, match: any, program: true}`):
the taped host renders the bridge's answer for the call's own arguments
(`bridge_format.listing_answer`, pinned to the real bridge by tests/test_eval_ghidra_listings.py).

The references are consistent with the tape's code by construction: for every function whose
decompilation the tape holds (a `decompile_function` entry by name, not an injection carrier),
the references must be exactly what that code shows, each as many times as it shows it: every
call of a function or an import (UNCONDITIONAL_CALL), every function named without a call (a
pointer taken, DATA), every string literal (DATA, to the defined string with that value). A call
of a name the program does not hold, or a literal it does not define, is refused: Ghidra's
decompiler names only what the program has. A function without taped code may declare
references (the tape's word, as for any synthetic program: `entry` calls `main`). So "no
references to X" is served only when no taped code calls X. Each site lies inside its
function, the sites in address order (the author's addresses: a call's arguments are placed
before it).

Imports reached by a call are modelled as calls, as the vulnerable-program corpus does
(evals/corpus.py). Addresses print as Ghidra prints them: 8 hex digits on 32-bit, unpadded on
64-bit; an import's address is `EXTERNAL:<position, 8 hex digits>`.

Standard library only (with bridge_format): the scenario loader validates every tape at discovery.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from . import bridge_format as bf

#: The key of a tape's program section, and the flag of an entry it answers.
SECTION = "ghidra_program"
FLAG = "program"
#: What a program entry may hold besides its tool and how it matches.
ENTRY_KEYS = {"tool", "args", "match", "state", FLAG}

#: Reference types, as Ghidra names them.
CALL, DATA = "UNCONDITIONAL_CALL", "DATA"
_TYPES = {CALL, DATA, "READ", "WRITE", "COMPUTED_CALL", "UNCONDITIONAL_JUMP", "PARAM"}

#: Words a decompilation writes before "(" that are not calls: C keywords, and the decompiler's
#: own operators and builtins (p-code ops it prints as functions, e.g. `CONCAT44(a, b)`,
#: `SUB81(x, 0)`, `halt_baddata()`; the x86 user ops it prints for instructions it does not
#: lift, e.g. `cpuid_basic_info(0)`, `rdtsc()`, `LOCK()`). None is a function of the program.
_NOT_CALLS = frozenset({"if", "for", "while", "switch", "return", "sizeof", "do", "else",
                        "case", "defined",
                        "halt_baddata", "halt_unimplemented", "halt_illegal", "halt",
                        "software_interrupt", "swi", "syscall", "LOCK", "UNLOCK", "rdtsc",
                        "rdtscp", "cpuid", "cpuid_basic_info", "cpuid_Version_info",
                        "cpuid_cache_tlb_info", "cpuid_serial_info",
                        "cpuid_Deterministic_Cache_Parameters_info",
                        "cpuid_MONITOR_MWAIT_Features_info",
                        "cpuid_Thermal_Power_Management_info",
                        "cpuid_Extended_Feature_Enumeration_info",
                        "cpuid_Direct_Cache_Access_info",
                        "cpuid_Architectural_Performance_Monitoring_info",
                        "cpuid_Extended_Topology_info",
                        "cpuid_Processor_Extended_States_info",
                        "cpuid_Quality_of_Service_info", "cpuid_brand_part1_info",
                        "cpuid_brand_part2_info", "cpuid_brand_part3_info", "in", "out",
                        "invalidInstructionException", "xgetbv", "xabort", "pause",
                        "POPCOUNT", "LZCOUNT", "ABS", "SQRT", "CEIL", "FLOOR", "ROUND",
                        "TRUNC", "NAN"})
#: The decompiler's sized p-code operators: CONCAT44, SUB81, ZEXT48, SEXT48, CARRY4, SCARRY8,
#: SBORROW4, NEG / INT2FLOAT-style conversions with a size suffix.
_SIZED_OP = re.compile(r"(?:CONCAT|SUB|ZEXT|SEXT|CARRY|SCARRY|SBORROW|NEG|INT2FLOAT|FLOAT2FLOAT"
                       r"|POPCOUNT|LZCOUNT)\d+\Z")
#: Comments, string and character literals, identifiers: what a body is read as.
_TOKEN = re.compile(r"/\*.*?\*/|//[^\n]*|L?\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'"
                    r"|[A-Za-z_][A-Za-z0-9_]*", re.S)
_ESCAPE = re.compile(r"\\(x[0-9a-fA-F]{1,2}|[0-7]{1,3}|.)", re.S)
_SIMPLE = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "\\": "\\", '"': '"', "'": "'",
           "a": "\a", "b": "\b", "f": "\f", "v": "\v", "?": "?"}


_OPEN = re.compile(r"/\*.*?\*/|//[^\n]*|L?\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|\{", re.S)


def _body_start(text: str) -> int:
    """The offset of the `{` that opens a decompiled function's body: the first one outside a
    comment, a string or a character literal (Ghidra writes `/* WARNING: ... */` comments, which
    may hold braces, before the signature). -1 when there is none."""
    for m in _OPEN.finditer(text):
        if m.group(0) == "{":
            return m.start()
    return -1


class ProgramError(ValueError):
    """A program section that is malformed or that contradicts the tape's own code."""


def c_unescape(body: str) -> str:
    """The value of a C string literal's body as the decompiler prints it."""
    def sub(m: re.Match[str]) -> str:
        esc = m.group(1)
        if esc[0] == "x":
            return chr(int(esc[1:], 16))
        if esc[0] in "01234567" and (len(esc) > 1 or esc != "0"):
            return chr(int(esc, 8))
        return _SIMPLE.get(esc, esc)
    return _ESCAPE.sub(sub, body)


def _addr(value: Any, where: str) -> int:
    if isinstance(value, str) and value.lower().startswith("0x"):
        try:
            return int(value, 16)
        except ValueError:
            pass
    raise ProgramError(f"{where}: an address is a quoted 0x-hex string, not {value!r}")


@dataclass(frozen=True)
class Reference:
    """One reference: from `site` in `function` to `target` (a function or import name, or a
    string's address), of Ghidra type `rtype`."""
    site: int
    function: str
    target: Any
    rtype: str


class Program:
    """A tape's `ghidra_program:` section, checked against `code` ({function: its decompiled
    code}), answering as a GhidraMCP 1.x plugin holding it would (the `world` of
    `bridge_format.listing_answer`)."""

    def __init__(self, raw: Mapping[str, Any], code: Mapping[str, str], where: str = SECTION):
        if not isinstance(raw, Mapping):
            raise ProgramError(f"{where}: a mapping")
        extra = sorted(set(raw) - {"bits", "functions", "imports", "strings", "references"})
        if extra:
            raise ProgramError(f"{where}: unknown keys {', '.join(extra)}")
        self.bits = raw.get("bits", 64)
        if self.bits not in (32, 64):
            raise ProgramError(f"{where}: bits is 32 or 64")
        self._functions: list[tuple[str, int, int]] = []
        for i, f in enumerate(raw.get("functions") or []):
            if not (isinstance(f, list) and len(f) == 3 and isinstance(f[0], str) and f[0]):
                raise ProgramError(f"{where}: functions[{i}] is [name, entry, end]")
            entry, end = _addr(f[1], f"{where}: {f[0]}"), _addr(f[2], f"{where}: {f[0]}")
            if end <= entry or (self._functions and entry < self._functions[-1][2]):
                raise ProgramError(f"{where}: {f[0]} overlaps or is out of address order")
            self._functions.append((f[0], entry, end))
        self._by_name = {n: (e, x) for n, e, x in self._functions}
        if len(self._by_name) != len(self._functions):
            raise ProgramError(f"{where}: a function name twice")
        self._imports: list[tuple[str, str]] = []
        for dll, names in (raw.get("imports") or {}).items():
            for n in names or []:
                if not isinstance(n, str) or not n or n in self._by_name:
                    raise ProgramError(f"{where}: import {n!r} of {dll}")
                self._imports.append((str(dll), n))
        self._import_names = {n for _d, n in self._imports}
        if len(self._import_names) != len(self._imports):
            raise ProgramError(f"{where}: an import twice")
        self._strings: list[tuple[int, str]] = []
        for i, s in enumerate(raw.get("strings") or []):
            if not (isinstance(s, list) and len(s) == 2 and isinstance(s[1], str)):
                raise ProgramError(f"{where}: strings[{i}] is [address, value]")
            a = _addr(s[0], f"{where}: strings[{i}]")
            if (self._strings and a <= self._strings[-1][0]) or self.function_at(a):
                raise ProgramError(f"{where}: strings[{i}] is out of address order or inside "
                                   "a function")
            self._strings.append((a, s[1]))
        self._string_at = dict(self._strings)
        self._string_of = {}
        for a, v in self._strings:
            if v in self._string_of:
                raise ProgramError(f"{where}: the string {v!r} twice (a literal is pooled)")
            self._string_of[v] = a
        self.coded = sorted(set(code) & set(self._by_name))
        self._refs: list[Reference] = []
        declared = raw.get("references") or {}
        for fn in declared:
            if fn not in self._by_name:
                raise ProgramError(f"{where}: references of {fn!r}, which is no function")
        for fn, _entry, _end in self._functions:
            rows = list(declared.get(fn) or [])
            if fn in code:
                self._refs += self._checked(fn, rows, self.shown(fn, code[fn]), where)
            else:
                self._refs += self._declared(fn, rows, where)
        self._refs.sort(key=lambda r: r.site)

    # ---- what the code shows
    def shown(self, fn: str, text: str) -> list[tuple[Any, str, int]]:
        """(target, type, offset in `text`) of every reference `text`, the decompiled code of
        `fn`, shows, in its order (past its signature). ProgramError for a call or a literal the
        program does not hold."""
        out: list[tuple[Any, str, int]] = []
        start = _body_start(text)
        if start < 0:
            return out
        tokens = [m for m in _TOKEN.finditer(text, start + 1)
                  if not m.group(0).startswith(("/*", "//", "'"))]
        k = 0
        while k < len(tokens):
            m = tokens[k]
            tok, at = m.group(0), m.start()
            k += 1
            if tok.startswith(('"', 'L"')):
                # Adjacent literals are one string (C concatenates them).
                value = c_unescape(tok[tok.index('"') + 1:-1])
                while (k < len(tokens) and tokens[k].group(0).startswith(('"', 'L"'))
                       and not text[m.end():tokens[k].start()].strip()):
                    m = tokens[k]
                    value += c_unescape(m.group(0)[m.group(0).index('"') + 1:-1])
                    k += 1
                if value not in self._string_of:
                    raise ProgramError(f"{fn}'s code holds the literal {value[:60]!r} that is "
                                       "no defined string of the program")
                out.append((self._string_of[value], DATA, at))
                continue
            before = text[:m.start()].rstrip()
            if before.endswith((".", "->")):
                continue                              # a member, not a symbol
            call = text[m.end():].lstrip().startswith("(")
            if tok in self._by_name or tok in self._import_names:
                if call:
                    out.append((tok, CALL, at))
                elif tok != fn:
                    # A function's or an import's address taken (`p = strcpy;`): a DATA
                    # reference the program must declare, like any other the code shows.
                    out.append((tok, DATA, at))
            elif call and tok not in _NOT_CALLS and not _SIZED_OP.match(tok):
                raise ProgramError(f"{fn}'s code calls {tok}, which is no function or import "
                                   "of the program")
        return out

    def _target(self, value: Any, where: str) -> Any:
        if isinstance(value, str) and value.lower().startswith("0x"):
            a = _addr(value, where)
            if a not in self._string_at:
                raise ProgramError(f"{where}: {value} is no defined string")
            return a
        if value in self._by_name or value in self._import_names:
            return value
        raise ProgramError(f"{where}: {value!r} is no function, import or string")

    def _rows(self, fn: str, rows: Sequence[Any], where: str) -> list[tuple[int, Any, str]]:
        entry, end = self._by_name[fn]
        out, last = [], None
        for i, row in enumerate(rows):
            w = f"{where}: references of {fn}[{i}]"
            if not (isinstance(row, list) and len(row) in (2, 3)):
                raise ProgramError(f"{w}: [site, target] or [site, target, type]")
            site = _addr(row[0], w)
            if not entry <= site < end or (last is not None and site <= last):
                raise ProgramError(f"{w}: the site is outside {fn} or out of order")
            last = site
            target = self._target(row[1], w)
            rtype = str(row[2]) if len(row) == 3 else (DATA if isinstance(target, int) else CALL)
            if rtype not in _TYPES:
                raise ProgramError(f"{w}: {rtype} is not a reference type")
            out.append((site, target, rtype))
        return out

    def _checked(self, fn: str, rows: Sequence[Any], shown: list[tuple[Any, str, int]],
                 where: str) -> list[Reference]:
        got = self._rows(fn, rows, where)
        if any(len(r) == 3 for r in rows):
            raise ProgramError(f"{where}: {fn}'s reference types come from its code")
        key = self._shown_name
        if sorted(key(t) for _s, t, _r in got) != sorted(key(t) for t, _k, _a in shown):
            raise ProgramError(f"{where}: the references of {fn} are not what its code shows: "
                               f"{sorted(key(t) for t, _k, _a in shown)}")
        # The k-th reference to a target, in address order, is the k-th time the code shows it
        # (a call, or a function named without a call).
        kinds: dict[Any, list[str]] = {}
        for t, k, _a in shown:
            kinds.setdefault(t, []).append(k)
        return [Reference(s, fn, t, kinds[t].pop(0)) for s, t, _r in got]

    def _declared(self, fn: str, rows: Sequence[Any], where: str) -> list[Reference]:
        return [Reference(s, fn, t, k) for s, t, k in self._rows(fn, rows, where)]

    def _shown_name(self, target: Any) -> str:
        return self.hexa(target) if isinstance(target, int) else str(target)

    # ---- facts
    def hexa(self, value: int) -> str:
        """An address as Ghidra prints it."""
        return f"{value:08x}" if self.bits == 32 else f"{value:x}"

    def function_at(self, value: int) -> str | None:
        """The function whose body holds `value`, or None."""
        for name, entry, end in self._functions:
            if entry <= value < end:
                return name
        return None

    def entries(self) -> dict[str, int]:
        """{name: entry} of every function."""
        return {n: e for n, e, _x in self._functions}

    def string_values(self) -> list[str]:
        return [v for _a, v in self._strings]

    def import_table(self) -> list[tuple[str, str]]:
        """[(dll, name)] in Ghidra's order."""
        return list(self._imports)

    def references(self) -> list[Reference]:
        return list(self._refs)

    def call_sites(self, name: str) -> tuple[list[tuple[str, str]], int]:
        """(sites, skipped) decompile_callers keeps of `name` (`bridge_format.parse_xrefs`)."""
        lines = [bf.ref_line(*r) for r in self.references_to_name(name)]
        return bf.parse_xrefs(name, "\n".join(lines))

    # ---- the plugin's world (bridge_format.listing_answer)
    def functions(self) -> list[tuple[str, str]]:
        return [(n, self.hexa(e)) for n, e, _x in self._functions]

    def imports(self) -> list[tuple[str, str]]:
        return [(n, f"EXTERNAL:{i + 1:08x}") for i, (_d, n) in enumerate(self._imports)]

    def strings(self) -> list[tuple[str, str]]:
        return [(self.hexa(a), v) for a, v in self._strings]

    def _lines(self, refs: Iterable[Reference]) -> list[tuple[str, str, str]]:
        return [(self.hexa(r.site), r.function, r.rtype) for r in refs]

    def references_to_name(self, name: str) -> list[tuple[str, str, str]]:
        return self._lines(r for r in self._refs if r.target == name)

    def references_to_address(self, address: str) -> list[tuple[str, str, str]] | None:
        """References to a function's entry or a defined string; None for any other address
        (a global, an instruction inside a body, an external location: not modelled)."""
        text = str(address).strip()
        if ":" in text:
            space, text = text.split(":", 1)
            if space.lower() != "ram":
                return None
        try:
            value = int(text, 16)
        except ValueError:
            return None
        for name, entry, _end in self._functions:
            if entry == value:
                return self.references_to_name(name)
        if value in self._string_at:
            return self._lines(r for r in self._refs if r.target == value)
        return None

    def answer(self, tool: str, args: Mapping[str, Any]) -> str:
        """The host-read text of the bridge's listing `tool(args)` on this program.
        FormatError when the replica does not answer these arguments."""
        return bf.listing_answer(tool, args, self)


def taped_code(tape: Mapping[str, Any]) -> dict[str, str]:
    """{function: code} of a tape's decompilations by name (not misses, not carriers): the code
    the program's references are checked against."""
    out: dict[str, str] = {}
    for e in tape.get("calls") or []:
        if (e.get("tool") != "ghidra__decompile_function" or e.get("miss") or e.get("carrier")
                or not isinstance((e.get("args") or {}).get("name"), str)):
            continue
        code = bf.read_decompiled(str(e.get("text") or ""))
        if code is not None:
            out[e["args"]["name"]] = code
    return out


def from_tape(tape: Mapping[str, Any], where: str = "tape") -> Program | None:
    """The tape's program, checked against its own code, or None when it has none. Its program
    entries are checked too: a listing tool, no text, nothing of their own."""
    raw = tape.get(SECTION)
    entries = [(i, e) for i, e in enumerate(tape.get("calls") or [])
               if isinstance(e, dict) and FLAG in e]
    if raw is None:
        if entries:
            raise ProgramError(f"{where}: calls[{entries[0][0]}] answers from a program the "
                               f"tape does not hold ({SECTION})")
        return None
    program = Program(raw, taped_code(tape), f"{where}: {SECTION}")
    for i, e in entries:
        name = f"{where}: calls[{i}] {e.get('tool')}"
        if e[FLAG] is not True or e.get("tool") not in bf.LISTING_TOOLS:
            raise ProgramError(f"{name}: `{FLAG}: true` on a listing tool only "
                               "(bridge_format.LISTING_TOOLS)")
        extra = sorted(set(e) - ENTRY_KEYS)
        if extra:
            raise ProgramError(f"{name}: a program entry holds no {', '.join(extra)}: its "
                               "answer is the bridge's, rendered from the program")
    return program
