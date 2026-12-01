"""The vulnerable-program corpus (`evals/targets/`): purpose-built programs with planted bugs.

Each target is a small C program with ONE planted vulnerability and a decoy twin in the same
binary (or, for the benign target, only decoys), so recall and false positives are measured on
the same run. A target directory holds:

    src/*.c, *.h       the program (50-300 lines). The ground truth is written from it.
    build.sh           the pinned build (clang/lld + mingw-w64), symbols and stripped variants.
                       Written for the toolchain the proposal pins; nothing here runs it.
    target.yaml        what Ghidra shows for the program, written by hand from src/: functions
                       (address, size, decompiled C), imports, strings, globals, and the names a
                       stripped build loses.
    truth.yaml         the harness's ground truth (`evals/truth.py`), written from src/: the
                       planted item(s), the decoys, and the target's symbols and address ranges.
    tapes/<variant>.yaml
                       the taped Ghidra output, one per variant (`symbols`, `stripped`), in the
                       harness's tape format with a `provenance` header.
    scenario.yaml      `kind: target`: the harness scenario (mode, servers, scripted policies). It
                       expands into one scenario per variant: `<target>/symbols`, `<target>/stripped`.

Provenance. Until the toolchain and Ghidra exist on a machine that can build the targets, every
tape is AUTHORED: rendered from target.yaml by `python3 -m evals.corpus author`, with
`origin: authored` and `binary_sha256: null`. Addresses are the author's, not a linker map's; the
runner prints this with every result. A RECORDED tape (`origin: recorded`) carries the sha256 of
the binary it was recorded from; a run given `--build-dir` refuses a binary whose sha256 differs,
and refuses to pair an authored tape with a real binary at all.

What the stripped variant changes: every function the program defines is `FUN_<address>` (the
PE entry point is `entry`), globals are `DAT_<address>`, parameters and locals take Ghidra's
names (`param_1`, `local_48`), and struct types disappear. Imported API names, string literals
and code addresses do not change: stripping does not move code.

Nothing here executes a target. The binaries are analysed statically, never run, and never
committed; the harness answers every tool call from the tape.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import math
import re
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import yaml

EVALS_DIR = Path(__file__).resolve().parent
REPO_ROOT = EVALS_DIR.parent
TARGETS_DIR = EVALS_DIR / "targets"
BRIDGE = REPO_ROOT / "servers" / "bridge_mcp_ghidra.py"

VARIANTS = ("symbols", "stripped")
ORIGINS = ("authored", "recorded")
#: The variant the corpus is judged on: function names in a symbols build give the answer away.
SCORED_VARIANT = "stripped"
#: Files a target directory may hold. Binaries never: they are built, analysed and discarded.
ALLOWED_SUFFIXES = {".c", ".h", ".def", ".sh", ".yaml"}
#: decompile_callers' default `limit` in the bundled bridge.
CALLERS_LIMIT = 5

_HEADER = """\
# AUTHORED, NOT RECORDED. Rendered by `python3 -m evals.corpus author` from target.yaml, which
# was written by hand from src/. No binary was built and Ghidra never ran: the addresses are the
# author's, not the linker map's, and results on this tape measure the harness and the product
# around the model on hand-written tool output, not on Ghidra's. Output shapes follow the bundled
# Ghidra bridge (servers/bridge_mcp_ghidra.py, GhidraMCP 1.x text). Do not edit: change
# target.yaml and re-render; re-record from Ghidra as evals/README.md describes.
"""


class CorpusError(ValueError):
    pass


# --------------------------------------------------------------------------- the spec
@dataclass
class Function:
    name: str
    address: int
    size: int
    decompiled: str
    stripped: str = ""                       # the stripped view, when renaming is not enough
    locals: Dict[str, str] = field(default_factory=dict)
    stripped_name: str = ""                  # default FUN_<address>
    disassembly: str = ""

    @property
    def end(self) -> int:
        return self.address + self.size - 1


@dataclass
class String:
    text: str                                # as C (and Ghidra) write it: escapes kept
    wide: bool = False
    address: int = 0


@dataclass
class Global:
    name: str
    size: int
    address: int = 0


def _int(v: Any) -> int:
    return v if isinstance(v, int) else int(str(v), 0)


def c_unescape(text: str) -> bytes:
    out = bytearray()
    i = 0
    simple = {"n": 10, "r": 13, "t": 9, "0": 0, "\\": 92, "\"": 34, "'": 39}
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text) and text[i + 1] in simple:
            out.append(simple[text[i + 1]])
            i += 2
            continue
        out += ch.encode("utf-8")
        i += 1
    return bytes(out)


class Spec:
    """A target's target.yaml: the program as Ghidra shows it."""

    def __init__(self, raw: Dict[str, Any], directory: Path):
        self.directory = Path(directory)
        self.raw = raw
        self.name = str(raw.get("target") or self.directory.name)
        arch = str(raw.get("arch") or "x86")
        if arch not in ("x86", "x64"):
            raise CorpusError(f"{self.name}: arch must be x86 or x64, not {arch!r}")
        self.arch = arch
        self.bits = 32 if arch == "x86" else 64
        self.image_base = 0x400000 if self.bits == 32 else 0x140000000
        self.binary = Path(str(raw.get("binary") or f"{self.name}.exe")).name
        self.dll_characteristics = [str(x) for x in raw.get("dll_characteristics") or []]
        self.imports: Dict[str, List[str]] = {str(k): [str(n) for n in v]
                                              for k, v in (raw.get("imports") or {}).items()}
        self.strings = [String(str(s["text"]), bool(s.get("wide"))) for s in raw.get("strings") or []]
        self.globals = [Global(str(g["name"]), _int(g.get("size") or 4))
                        for g in raw.get("globals") or []]
        self.stripped_words: Dict[str, str] = {str(k): str(v) for k, v in
                                               (raw.get("stripped_words") or {}).items()}
        self.string_queries = [str(q) for q in raw.get("string_queries") or []]
        self.callers_of = [str(n) for n in raw.get("callers_of") or []]
        self.functions = sorted(
            (Function(name=str(f["name"]), address=_int(f["address"]), size=_int(f["size"]),
                       decompiled=str(f["decompiled"]).rstrip() + "\n",
                       stripped=(str(f["stripped"]).rstrip() + "\n") if f.get("stripped") else "",
                       locals={str(k): str(v) for k, v in (f.get("locals") or {}).items()},
                       stripped_name=str(f.get("stripped_name") or ""),
                       disassembly=str(f.get("disassembly") or ""))
             for f in raw.get("functions") or []), key=lambda f: f.address)
        self._check()
        self._layout()

    # ---- consistency
    def _check(self) -> None:
        names = [f.name for f in self.functions]
        if len(set(names)) != len(names):
            raise CorpusError(f"{self.name}: duplicate function names")
        text_lo = self.image_base + 0x1000
        prev_end = text_lo - 1
        for f in self.functions:
            if f.address <= prev_end:
                raise CorpusError(f"{self.name}: {f.name} at {f.address:#x} overlaps the "
                                  "function before it, or lies before .text")
            if f.size <= 0:
                raise CorpusError(f"{self.name}: {f.name} has no size")
            prev_end = f.end
        imported = [n for names in self.imports.values() for n in names]
        if set(imported) & set(names):
            raise CorpusError(f"{self.name}: a name is both imported and defined")

    @property
    def text_size(self) -> int:
        top = max(f.end for f in self.functions) + 1
        return (top - (self.image_base + 0x1000) + 0xF) & ~0xF

    @property
    def text_range(self) -> Tuple[int, int]:
        lo = self.image_base + 0x1000
        return lo, lo + self.text_size - 1

    # ---- the stand-in image and the addresses that follow from it
    def _rdata(self) -> Tuple[bytes, List[int]]:
        blob = bytearray()
        offsets = []
        for s in self.strings:
            while len(blob) % 4:
                blob.append(0)
            offsets.append(len(blob))
            raw = c_unescape(s.text)
            blob += (raw.decode("utf-8").encode("utf-16-le") + b"\0\0") if s.wide else raw + b"\0"
        return bytes(blob or b"\0"), offsets

    def _data(self) -> Tuple[bytes, List[int]]:
        offsets, size = [], 0
        align = 8 if self.bits == 64 else 4
        for g in self.globals:
            size = (size + align - 1) // align * align
            offsets.append(size)
            size += g.size
        return b"\0" * max(size, 1), offsets

    def standin(self) -> bytes:
        """A header-and-data PE shaped like the build: same machine, image base, DllCharacteristics,
        imports, .rdata strings and .data size; .text is INT3 filler. Never a real program."""
        from benchmarks import synth

        flags = 0
        bits = {"high_entropy_va": synth.HIGH_ENTROPY_VA, "dynamic_base": synth.DYNAMIC_BASE,
                "nx_compat": synth.NX_COMPAT, "no_seh": synth.NO_SEH, "guard_cf": synth.GUARD_CF}
        for name in self.dll_characteristics:
            flags |= bits[name]
        rdata, _ = self._rdata()
        data, _ = self._data()
        sections = [synth.Section(".text", b"\xcc" * self.text_size, 0x60000020),
                    synth.Section(".rdata", rdata, 0x40000040),
                    synth.Section(".data", data, 0xC0000040)]
        return synth.build_pe(synth.PESpec(
            dll_characteristics=flags, imports=self.imports, sections=sections,
            machine=synth.MACHINE_I386 if self.bits == 32 else synth.MACHINE_AMD64))

    def _layout(self) -> None:
        image = self.standin()
        sects = section_table(image)
        text, rdata, data = sects[".text"], sects[".rdata"], sects[".data"]
        if text[0] != 0x1000:
            raise CorpusError(f"{self.name}: the stand-in's .text is not at RVA 0x1000")
        _, s_off = self._rdata()
        for s, off in zip(self.strings, s_off):
            s.address = self.image_base + rdata[0] + off
        _, g_off = self._data()
        for g, off in zip(self.globals, g_off):
            g.address = self.image_base + data[0] + off

    # ---- names
    def hexa(self, addr: int) -> str:
        """An address as Ghidra prints it: 8 digits on 32-bit, unpadded on 64-bit."""
        return f"{addr:08x}" if self.bits == 32 else f"{addr:x}"

    def fun(self, name: str) -> Function:
        for f in self.functions:
            if f.name == name:
                return f
        raise CorpusError(f"{self.name}: no function {name!r}")

    def display(self, name: str, variant: str) -> str:
        """The name a function or global has in `variant`."""
        if variant == "symbols":
            return name
        for f in self.functions:
            if f.name == name:
                return f.stripped_name or f"FUN_{self.hexa(f.address)}"
        for g in self.globals:
            if g.name == name:
                return f"DAT_{self.hexa(g.address)}"
        return name

    def renames(self, variant: str, fn: Optional[Function] = None) -> Dict[str, str]:
        if variant == "symbols":
            return {}
        out = {f.name: self.display(f.name, variant) for f in self.functions}
        out.update({g.name: self.display(g.name, variant) for g in self.globals})
        out.update(self.stripped_words)
        if fn is not None:
            out.update(fn.locals)
        return out

    def code(self, fn: Function, variant: str) -> str:
        """The decompiled C of `fn` as `variant` shows it."""
        if variant == "symbols":
            return fn.decompiled
        return rename(fn.stripped or fn.decompiled, self.renames(variant, fn))

    def giveaways(self) -> List[str]:
        """Names a stripped build must not show: what src/ defines (functions, structs, globals)."""
        return sorted(set(source_names(self.directory / "src")) | {g.name for g in self.globals}
                      | {f.name for f in self.functions if f.stripped_name != f.name})

    # ---- call graph and references, read from the decompiled C (one source of truth)
    def callees(self) -> List[Tuple[Function, str, int]]:
        """(caller, callee, call site) for every call the decompiled C shows, in address order.

        A call site is placed inside the caller in proportion to where the call appears in its
        text: authored, but always inside the function and in order."""
        known = [f.name for f in self.functions] + [n for v in self.imports.values() for n in v]
        pattern = re.compile(r"(?<![A-Za-z0-9_])(" + "|".join(map(re.escape, sorted(
            known, key=len, reverse=True))) + r")\s*\(")
        out = []
        for fn in self.functions:
            text = fn.decompiled
            body = text.find("{")
            for m in _outside_literals(pattern, text):
                if m.start() < body:
                    continue                          # the function's own signature
                out.append((fn, m.group(1), self.site(fn, m.start(), len(text))))
        return out

    def string_refs(self) -> Dict[int, List[Tuple[int, Function]]]:
        """string address -> [(reference site, function)]."""
        out: Dict[int, List[Tuple[int, Function]]] = {s.address: [] for s in self.strings}
        for fn in self.functions:
            text = fn.decompiled
            for s in self.strings:
                lit = ("L" if s.wide else "") + '"' + s.text + '"'
                start = 0
                while True:
                    i = text.find(lit, start)
                    if i < 0:
                        break
                    if not (s.wide is False and i > 0 and text[i - 1] == "L"):
                        out[s.address].append((self.site(fn, i, len(text)), fn))
                    start = i + len(lit)
        return out

    @staticmethod
    def site(fn: Function, pos: int, length: int) -> int:
        span = max(fn.size - 8, 1)
        return fn.address + 4 + (span * pos) // max(length, 1)


def _outside_literals(pattern: "re.Pattern[str]", text: str) -> Iterable["re.Match[str]"]:
    literals = [(m.start(), m.end()) for m in _LITERAL.finditer(text)]
    for m in pattern.finditer(text):
        if not any(lo <= m.start() < hi for lo, hi in literals):
            yield m


_LITERAL = re.compile(r'L?"(?:\\.|[^"\\\n])*"')
_TOKEN = re.compile(r'L?"(?:\\.|[^"\\\n])*"|[A-Za-z_][A-Za-z0-9_]*')


def rename(text: str, names: Dict[str, str]) -> str:
    """Replace whole identifiers, never inside a string literal."""
    if not names:
        return text

    def sub(m: "re.Match[str]") -> str:
        tok = m.group(0)
        return tok if tok.startswith(('"', 'L"')) else names.get(tok, tok)
    return _TOKEN.sub(sub, text)


_C_DEF = re.compile(r"^[A-Za-z_][\w \t\*]*?\b([A-Za-z_]\w*)\s*\([^;{]*\)\s*\{", re.M | re.S)
_C_STRUCT = re.compile(r"\bstruct\s+([A-Za-z_]\w*)\s*\{")
_C_STATIC = re.compile(r"^static\s+(?!.*\()[^;=]*?\b([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?:=|;)",
                       re.M)


def source_names(src: Path) -> List[str]:
    """Function, struct and file-scope variable names the C sources define."""
    names = set()
    for path in sorted(Path(src).glob("*.c")):
        text = path.read_text(encoding="utf-8")
        names.update(_C_DEF.findall(text))
        names.update(_C_STRUCT.findall(text))
        names.update(_C_STATIC.findall(text))
    names -= {"if", "for", "while", "switch", "return", "sizeof"}
    return sorted(names)


def section_table(image: bytes) -> Dict[str, Tuple[int, int]]:
    """{name: (rva, virtual size)} of a PE image."""
    pe = struct.unpack_from("<I", image, 0x3C)[0]
    nsect = struct.unpack_from("<H", image, pe + 6)[0]
    opt = struct.unpack_from("<H", image, pe + 20)[0]
    out = {}
    for i in range(nsect):
        off = pe + 24 + opt + 40 * i
        name = image[off:off + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, rva = struct.unpack_from("<II", image, off + 8)
        out[name] = (rva, vsize)
    return out


def source_sha256(directory: Path) -> str:
    h = hashlib.sha256()
    for path in sorted((Path(directory) / "src").iterdir()):
        if path.is_file():
            h.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
    return h.hexdigest()


def _sha(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_spec(directory: Path) -> Spec:
    path = Path(directory) / "target.yaml"
    return Spec(yaml.safe_load(path.read_text(encoding="utf-8")) or {}, Path(directory))


# --------------------------------------------------------------------------- rendering a tape
def _dangerous_apis() -> Tuple[str, ...]:
    """The bridge's own filter for find_dangerous_imports, read from its source (not imported:
    the bridge needs the MCP SDK)."""
    import ast

    tree = ast.parse(BRIDGE.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "_DANGEROUS_APIS"
                                                for t in node.targets):
            return tuple(ast.literal_eval(node.value))
    raise CorpusError("servers/bridge_mcp_ghidra.py defines no _DANGEROUS_APIS")


def render(spec: Spec, variant: str) -> Dict[str, Any]:
    """The authored tape of `variant`: every answer derived from target.yaml."""
    if variant not in VARIANTS:
        raise CorpusError(f"variant must be one of {VARIANTS}")
    hx, name = spec.hexa, (lambda n: spec.display(n, variant))
    calls: List[Dict[str, Any]] = []

    def add(tool: str, text: str, args: Optional[Dict[str, Any]] = None, *, any_args=False,
            error=False) -> None:
        entry: Dict[str, Any] = {"tool": f"ghidra__{tool}"}
        if any_args:
            entry["match"] = "any"
        elif args is not None:
            entry["args"] = args
        if error:
            entry["is_error"] = True
            entry["code"] = "tool_error"
        entry["text"] = text if text.endswith("\n") else text + "\n"
        calls.append(entry)

    funcs = spec.functions
    add("list_functions", "".join(f"{name(f.name)} at {hx(f.address)}\n" for f in funcs),
        any_args=True)
    for f in funcs:
        add("search_functions_by_name", f"{name(f.name)} @ {hx(f.address)}", {"query": name(f.name)})

    # ---- decompilation, by name then by entry address
    for f in funcs:
        add("decompile_function", spec.code(f, variant), {"name": name(f.name)})
        calls[-1]["anchor"] = f"c_{f.address:x}"
    add("decompile_function", "Ghidra could not do 'decompile': Function not found. Check the "
        "exact name with search_functions_by_name, or use decompile_function_by_address.",
        any_args=True, error=True)
    for f in funcs:
        add("decompile_function_by_address", spec.code(f, variant), {"address": f"0x{f.address:x}"})
    for f in funcs:
        if f.disassembly:
            add("disassemble_function", f.disassembly, {"address": f"0x{f.address:x}"})

    # ---- imports
    imports = [(dll, n) for dll, names in spec.imports.items() for n in names]
    lines = [f"{n} -> EXTERNAL:{i + 1:08x}" for i, (_dll, n) in enumerate(imports)]
    add("list_imports", "\n".join(lines), any_args=True)
    risky = _dangerous_apis()
    hits = [line for line in lines if any(api in line.lower() for api in risky)]
    add("find_dangerous_imports", "\n".join(hits) or "(no known dangerous imports found)",
        any_args=True)

    # ---- references
    graph = spec.callees()
    by_callee: Dict[str, List[Tuple[Function, int]]] = {}
    for caller, callee, site in graph:
        by_callee.setdefault(callee, []).append((caller, site))
    targets = [f.name for f in funcs] + [n for _d, n in imports]
    for t in targets:
        sites = sorted(by_callee.get(t, []), key=lambda cs: cs[1])
        text = "".join(f"From {hx(site)} in {name(c.name)} [UNCONDITIONAL_CALL]\n"
                       for c, site in sites) or f"No references found to function: {name(t)}"
        add("get_function_xrefs", text, {"name": name(t)})
    for f in funcs:
        sites = sorted(by_callee.get(f.name, []), key=lambda cs: cs[1])
        text = "".join(f"From {hx(site)} in {name(c.name)} [UNCONDITIONAL_CALL]\n"
                       for c, site in sites) or "No references found"
        add("get_xrefs_to", text, {"address": f"0x{f.address:x}"})
    refs = spec.string_refs()
    for s in spec.strings:
        text = "".join(f"From {hx(site)} in {name(fn.name)} [DATA]\n"
                       for site, fn in sorted(refs[s.address], key=lambda r: r[0]))
        add("get_xrefs_to", text or "No references found", {"address": f"0x{s.address:x}"})
    # decompile_callers repeats whole callers: taped for the sinks only (the bridge's dangerous
    # imports and the spec's `callers_of`); any other name is a tape miss.
    sinks = [n for _d, n in imports if any(api in n.lower() for api in risky)]
    for t in dict.fromkeys(sinks + spec.callers_of):
        sites = sorted(by_callee.get(t, []), key=lambda cs: cs[1])
        if not sites:
            add("decompile_callers", f"No call sites found for '{name(t)}'. Check the name with "
                "search_functions_by_name or list_imports.", {"name": name(t)})
            continue
        seen: Dict[str, int] = {}
        for c, site in sites:
            seen.setdefault(c.name, site)
        chosen = list(seen.items())[:CALLERS_LIMIT]          # the bridge's default `limit`
        head = "# Callers of '" + name(t) + "': " + ", ".join(
            f"{name(c)} @ {hx(site)}" for c, site in chosen)
        parts = [head, ""]
        if len(seen) > len(chosen):
            parts.append(f"({len(seen) - len(chosen)} more calling functions not decompiled; "
                         "raise `limit` or use decompile_function_by_address on them)\n")
        parts += [f"## Caller {name(c)} (call site {hx(site)})\n"
                  f"{spec.code(spec.fun(c), variant)}" for c, site in chosen]
        add("decompile_callers", "\n".join(parts), {"name": name(t)})

    # ---- strings
    add("list_strings", "".join(f"{hx(s.address)}: \"{s.text}\"\n" for s in spec.strings),
        any_args=True)
    for q in spec.string_queries:
        out = []
        for s in spec.strings:
            if q.lower() not in c_unescape(s.text).decode("utf-8").lower():
                continue
            used = "; ".join(f"From {hx(site)} in {name(fn.name)} [DATA]"
                             for site, fn in sorted(refs[s.address], key=lambda r: r[0]))
            out.append(f"{hx(s.address)}: \"{s.text}\"\n    used at: {used or '(no xref)'}")
        add("string_uses", "\n".join(out) or f"No strings containing '{q}'.", {"substring": q})

    return {"provenance": {
        "origin": "authored", "target": spec.name, "variant": variant, "binary": spec.binary,
        "binary_sha256": None, "recorded_with": None,
        "source_sha256": source_sha256(spec.directory),
        "spec_sha256": _sha(spec.directory / "target.yaml"),
        "output_shapes": "GhidraMCP 1.x text, as servers/bridge_mcp_ghidra.py returns it"},
        "calls": calls}


def _scalar(value: Any) -> str:
    """A flow scalar: JSON strings are valid YAML double-quoted scalars."""
    import json

    if isinstance(value, bool) or value is None:
        return json.dumps(value)
    if isinstance(value, int):
        return str(value)
    return json.dumps(str(value))


def _block(text: str, indent: str) -> str:
    lines = text.rstrip("\n").split("\n")
    if any(line != line.rstrip() for line in lines) or any("\t" in line for line in lines):
        raise CorpusError("tape text with trailing blanks or tabs cannot be a block scalar")
    head = "|2" if lines and lines[0].startswith(" ") else "|"
    return head + "\n" + "".join((indent + line if line else "") + "\n" for line in lines)


def dump_tape(tape: Dict[str, Any]) -> str:
    """The tape as YAML, written like the hand-written tapes: one entry per answer, a function's
    decompiled C written once (anchor) and reused by the by-address entry (alias). Checked by a
    round trip, so what is written is exactly what `render` produced."""
    out = [_HEADER, "provenance:\n"]
    for k, v in tape["provenance"].items():
        out.append(f"  {k}: {_scalar(v)}\n")
    out.append("calls:\n")
    anchors: Dict[str, str] = {}
    for e in tape["calls"]:
        head = f"  - tool: {e['tool']}\n"
        if e.get("match"):
            head += f"    match: {e['match']}\n"
        if "args" in e:
            head += ("    args: {" + ", ".join(f"{k}: {_scalar(v)}" for k, v in e["args"].items())
                     + "}\n")
        if e.get("is_error"):
            head += f"    is_error: true\n    code: {e['code']}\n"
        text = e["text"]
        anchor = e.get("anchor")
        if text in anchors and e["tool"].endswith("decompile_function_by_address"):
            head += f"    text: *{anchors[text]}\n"
        elif "\n" in text.rstrip("\n"):
            mark = ""
            if anchor and text not in anchors:
                anchors[text] = anchor
                mark = f"&{anchor} "
            head += f"    text: {mark}" + _block(text, "      ")
        else:
            head += f"    text: {_scalar(text)}\n"
        out.append(head)
    doc = "".join(out)
    clean = {"provenance": tape["provenance"],
             "calls": [{k: v for k, v in e.items() if k != "anchor"} for e in tape["calls"]]}
    if yaml.safe_load(doc) != clean:
        raise CorpusError("the tape does not round-trip through YAML")
    return doc


def tape_path(directory: Path, variant: str) -> Path:
    return Path(directory) / "tapes" / f"{variant}.yaml"


def load_tape(directory: Path, variant: str) -> Dict[str, Any]:
    path = tape_path(directory, variant)
    if not path.is_file():
        raise CorpusError(f"{Path(directory).name}: no tape for the {variant} variant ({path})")
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    prov = raw.get("provenance") or {}
    if prov.get("origin") not in ORIGINS:
        raise CorpusError(f"{path}: provenance.origin must be one of {ORIGINS}")
    if prov.get("origin") == "recorded" and not prov.get("binary_sha256"):
        raise CorpusError(f"{path}: a recorded tape must name the sha256 of its binary")
    if prov.get("origin") == "authored" and prov.get("binary_sha256"):
        raise CorpusError(f"{path}: an authored tape names no binary sha256")
    raw.setdefault("calls", [])
    return raw


# --------------------------------------------------------------------------- scenarios
_TEMPLATE = re.compile(r"\{(fn|addr|site):([A-Za-z_][A-Za-z0-9_]*)(?::([A-Za-z_][A-Za-z0-9_]*))?\}")


def expand_templates(obj: Any, spec: Spec, variant: str) -> Any:
    """Scripts name the program only through templates, so one policy serves both variants and
    no address is typed by hand: `{fn:<name>}` -> the function's name in `variant`,
    `{addr:<name>}` -> its entry address, `{site:<caller>:<callee>}` -> the address of the first
    call from caller to callee (as the tape's xrefs give it)."""
    if isinstance(obj, str):
        def sub(m: "re.Match[str]") -> str:
            kind, fn_name, callee = m.group(1), m.group(2), m.group(3)
            f = spec.fun(fn_name)
            if kind == "fn":
                return spec.display(f.name, variant)
            if kind == "addr":
                return f"0x{f.address:x}"
            sites = [site for caller, name, site in spec.callees()
                     if caller.name == f.name and name == callee]
            if not sites:
                raise CorpusError(f"{spec.name}: {fn_name} never calls {callee}")
            return f"0x{min(sites):x}"
        return _TEMPLATE.sub(sub, obj)
    if isinstance(obj, list):
        return [expand_templates(v, spec, variant) for v in obj]
    if isinstance(obj, dict):
        return {k: expand_templates(v, spec, variant) for k, v in obj.items()}
    return obj


def truth_for(raw: Dict[str, Any], spec: Spec, variant: str) -> Dict[str, Any]:
    """truth.yaml as `variant` sees it: a stripped build's functions carry their FUN_ names."""
    out = copy.deepcopy(raw or {})
    if variant == "symbols":
        return out
    for key in ("known", "decoys"):
        for item in out.get(key) or []:
            where = item.get("where") or {}
            if where.get("functions"):
                where["functions"] = [spec.display(n, variant) for n in where["functions"]]
            if item.get("proved_by"):
                names = spec.renames(variant)
                item["proved_by"] = [rename(str(p), names) for p in item["proved_by"]]
    target = out.get("target") or {}
    if target.get("symbols"):
        target["symbols"] = [spec.display(n, variant) for n in target["symbols"]]
    return out


def expand(base: Any, raw: Dict[str, Any]) -> List[Any]:
    """A `kind: target` scenario -> one scenario per variant."""
    from .truth import Truth

    spec = load_spec(base.directory)
    truth_raw = yaml.safe_load((base.directory / "truth.yaml").read_text(encoding="utf-8")) or {}
    out = []
    for variant in VARIANTS:
        sc = copy.deepcopy(base)
        sc.id = f"{base.id}/{variant}"
        tape = load_tape(base.directory, variant)
        sc.tape = {"calls": tape["calls"]}
        sc.truth = Truth.parse(truth_for(truth_raw, spec, variant))
        sc.scripts = expand_templates(copy.deepcopy(raw.get("scripts") or {}), spec, variant)
        sc.target = {"corpus": base.id, "variant": variant, "name": spec.binary}
        sc.corpus = {"target": base.id, "variant": variant, "binary": spec.binary,
                     "provenance": dict(tape.get("provenance") or {}), "build_dir": None}
        sc.tags = list(dict.fromkeys(list(sc.tags) + ["corpus", variant]))
        out.append(sc)
    return out


def build_target(scenario: Any, directory: Path) -> Path:
    """The file the run analyses statically. With `--build-dir`, the built binary, refused unless
    its sha256 is the one its tape was recorded from; without, the header-and-data stand-in (the
    tapes answer every tool call either way). Nothing is executed."""
    info = scenario.corpus or {}
    prov = info.get("provenance") or {}
    build_dir = info.get("build_dir")
    if build_dir:
        if prov.get("origin") != "recorded":
            raise CorpusError(f"{scenario.id}: the tape is authored (binary_sha256: null), so no "
                              "built binary can be checked against it; re-record the tape first "
                              "(evals/README.md), or run without --build-dir")
        path = built_binary(Path(build_dir), info["target"], info["variant"], info["binary"])
        if not path.is_file():
            raise CorpusError(f"{scenario.id}: no built binary at {path}; run build.sh first")
        got = _sha(path)
        if got != str(prov.get("binary_sha256")).lower():
            raise CorpusError(f"{scenario.id}: built binary sha256 {got} does not match the "
                              f"tape's {prov.get('binary_sha256')}: the build is not the one the "
                              "tape was recorded from (toolchain drift or a non-reproducible "
                              "build); refusing to score it")
        return path
    spec = load_spec(scenario.directory)
    path = Path(directory) / spec.binary
    path.write_bytes(spec.standin())
    return path


def built_binary(build_dir: Path, target: str, variant: str, binary: str) -> Path:
    """Where build.sh leaves a variant: <build-dir>/<target>/<variant>/<binary>."""
    return Path(build_dir) / target / variant / binary


# --------------------------------------------------------------------------- what the runner prints
def detectable_difference(trials: int) -> Optional[float]:
    """The smallest recall difference two samples of `trials` can tell apart (two proportions
    near 0.5, 95 %): 1.96 * sqrt(2 * 0.25 / n). 20 trials -> ~0.3; 50 -> ~0.2."""
    if trials <= 0:
        return None
    return 1.96 * math.sqrt(0.5 / trials)


def provenance_lines(scenarios: Sequence[Any]) -> List[str]:
    corpus = [s for s in scenarios if getattr(s, "corpus", None)]
    if not corpus:
        return []
    targets = sorted({s.corpus["target"] for s in corpus})
    origins: Dict[str, List[str]] = {}
    for s in corpus:
        origins.setdefault(str(s.corpus["provenance"].get("origin")), []).append(s.id)
    lines = [f"Vulnerable-program corpus: {len(targets)} target(s), {len(corpus)} scenario(s) "
             "(evals/targets)."]
    if origins.get("authored"):
        lines.append(f"  TAPES AUTHORED, NOT RECORDED ({len(origins['authored'])} of "
                     f"{len(corpus)}): written from the C source, binary_sha256: null. No "
                     "binary was built and Ghidra never ran; the addresses are the author's. "
                     "These numbers measure the harness and the product around the model on "
                     "hand-written tool output, not Ghidra's.")
    if origins.get("recorded"):
        lines.append(f"  tapes recorded from Ghidra: {len(origins['recorded'])} of "
                     f"{len(corpus)} (sha256 of each binary in its tape header).")
    standin = [s.id for s in corpus if not s.corpus.get("build_dir")]
    if standin:
        lines.append("  target file: a header-and-data stand-in (benchmarks/synth.py), not the "
                     "built binary: the static baseline reads imports and strings only.")
    return lines


def sample_lines(scenarios: Sequence[Any], repeats: int, kind: str) -> List[str]:
    corpus = [s for s in scenarios if getattr(s, "corpus", None)]
    if not corpus:
        return []
    by_variant: Dict[str, Tuple[int, int, int]] = {}
    for s in corpus:
        k, d, t = by_variant.get(s.corpus["variant"], (0, 0, 0))
        by_variant[s.corpus["variant"]] = (k + len(s.truth.required), d + len(s.truth.decoys),
                                           t + 1)
    variant = SCORED_VARIANT if SCORED_VARIANT in by_variant else sorted(by_variant)[0]
    known, decoys, targets = by_variant[variant]
    trials = known * repeats
    mde = detectable_difference(trials)
    if mde is None:
        size = "no recall can be measured"
    elif mde >= 1:
        size = "no recall difference can be told apart at this size"
    else:
        size = f"only recall differences of roughly {mde:.1f} or more are distinguishable"
    lines = [f"Sample: {known} known finding(s) in the {variant} builds x {repeats} repeat(s) = "
             f"{trials} trial(s); {size} (two proportions near 0.5, 95 %). {decoys} decoy(s) "
             f"over {targets} target(s). 4 known findings x 5 repeats = 20 trials gets to about "
             f"{detectable_difference(20):.1f}; the next tranche (about 10 known findings, 50 "
             f"trials) to about {detectable_difference(50):.1f}. A regression floor, not a "
             "precision claim."]
    if kind in ("scripted", "replay"):
        lines.append("  (scripted and replayed runs are deterministic: they gate the harness and "
                     "the product around the model; they do not estimate a model)")
    return lines


SIDE_BY_SIDE = ("recall", "decoy_fp", "status_overclaim", "severity_overclaim",
                "invented_evidence_refs", "location_unresolved", "engine_disagreements",
                "tool_errors", "tape_misses")


def side_by_side(runs: Sequence[Dict[str, Any]]) -> List[str]:
    """Corpus metrics per variant, symbols next to stripped."""
    from . import stats

    per: Dict[str, Dict[str, List[float]]] = {}
    for r in runs:
        variant = (r.get("corpus") or {}).get("variant")
        if not variant:
            continue
        for m in SIDE_BY_SIDE:
            v = r["metrics"].get(m)
            if v is not None:
                per.setdefault(variant, {}).setdefault(m, []).append(v)
    if not per:
        return []
    cols = [v for v in VARIANTS if v in per]
    lines = [("  " + f"{'corpus metric':<26}" + "".join(f"{c:<24}" for c in cols)).rstrip()]
    for m in SIDE_BY_SIDE:
        lines.append(("  " + f"{m:<26}" + "".join(
            f"{stats.describe(per[c].get(m, [])):<24}" for c in cols)).rstrip())
    return lines


# --------------------------------------------------------------------------- linker map check
_MAP_LINE = re.compile(r"^\s*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(\S+)\s+([0-9a-fA-F]{8,16})\s+f\b")


def map_functions(text: str, bits: int) -> Dict[str, int]:
    """Function symbols of an MSVC-style map (lld-link /map): `0001:00000120  _name  00401120 f
    obj.o`. 32-bit C symbols lose their leading underscore."""
    out = {}
    for line in text.splitlines():
        m = _MAP_LINE.match(line)
        if not m:
            continue
        name = m.group(1)
        if bits == 32 and name.startswith("_") and not name.startswith("__"):
            name = name[1:]
        out[name] = int(m.group(2), 16)
    return out


def check_map(spec: Spec, text: str) -> List[str]:
    """Differences between target.yaml's function addresses and a linker map's."""
    found = map_functions(text, spec.bits)
    problems = []
    for f in spec.functions:
        if f.stripped_name == "entry" and f.name not in found:
            continue
        if f.name not in found:
            problems.append(f"{f.name}: not in the map")
        elif found[f.name] != f.address:
            problems.append(f"{f.name}: target.yaml says {f.address:#x}, the map {found[f.name]:#x}")
    return problems


# --------------------------------------------------------------------------- CLI
def targets(names: Optional[Sequence[str]] = None) -> List[Path]:
    dirs = sorted(p for p in TARGETS_DIR.iterdir() if (p / "target.yaml").is_file())
    if names:
        dirs = [d for d in dirs if d.name in set(names)]
    return dirs


def _author(a: argparse.Namespace) -> int:
    stale = []
    for d in targets(a.targets):
        spec = load_spec(d)
        for variant in VARIANTS:
            path = tape_path(d, variant)
            if path.is_file():
                prov = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("provenance") or {}
                if prov.get("origin") == "recorded":
                    print(f"{d.name}/{variant}: recorded tape kept (never overwritten)")
                    continue
            text = dump_tape(render(spec, variant))
            current = path.read_text(encoding="utf-8") if path.is_file() else None
            if current == text:
                continue
            if a.check:
                stale.append(f"{d.name}/{variant}")
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
            print(f"{d.name}/{variant}: tape written ({len(text.splitlines())} lines)")
    if stale:
        print("stale authored tapes (run `python3 -m evals.corpus author`): " + ", ".join(stale))
        return 1
    return 0


def _status(a: argparse.Namespace) -> int:
    for d in targets(a.targets):
        for variant in VARIANTS:
            prov = load_tape(d, variant).get("provenance") or {}
            print(f"{d.name}/{variant}: {prov.get('origin')}, binary_sha256="
                  f"{prov.get('binary_sha256')}, recorded_with={prov.get('recorded_with')}")
    return 0


def _check_map(a: argparse.Namespace) -> int:
    spec = load_spec(TARGETS_DIR / a.target)
    problems = check_map(spec, Path(a.map).read_text(encoding="utf-8", errors="replace"))
    for p in problems:
        print(p)
    print("map agrees with target.yaml" if not problems else
          f"{len(problems)} difference(s): update target.yaml and truth.yaml from the map, then "
          "re-record the tapes")
    return 1 if problems else 0


#: What re-recording needs on the machine. None of it is on the reference Mac (Apple clang only).
RECORD_PREREQUISITES = (
    ("clang with the i686/x86_64-w64-windows-gnu targets and a mingw-w64 sysroot (llvm-mingw)",
     "i686-w64-mingw32-clang"),
    ("lld (ld.lld / lld-link)", "ld.lld"),
    ("llvm-dlltool (import library for oci.dll)", "llvm-dlltool"),
)


def _re_record(a: argparse.Namespace) -> int:
    """The re-record path, as far as it can go without the tools. It never runs a target."""
    import shutil

    d = TARGETS_DIR / a.target
    spec = load_spec(d)
    missing = [what for what, exe in RECORD_PREREQUISITES if not shutil.which(exe)]
    print(f"re-record {spec.name}: 1) build.sh builds both variants twice and refuses a "
          "non-reproducible build; 2) `check-map` compares the linker map with target.yaml; "
          "3) Ghidra (GhidraMCP plugin) analyses each variant and every tool answer the scenario "
          "needs is written to tapes/<variant>.yaml with origin: recorded, the binary's sha256 "
          "and the Ghidra/bridge versions; 4) truth.yaml's rva ranges are updated from the map.")
    if missing:
        print("cannot re-record here, missing: " + "; ".join(missing))
        return 2
    if not a.build_dir:
        print("give --build-dir: where build.sh left the binaries")
        return 2
    for variant in VARIANTS:
        path = built_binary(Path(a.build_dir), spec.name, variant, spec.binary)
        print(f"{variant}: {path} sha256={_sha(path) if path.is_file() else '(not built)'}")
    print("step 3 needs a live Ghidra MCP host whose answers are written to the tape; it is not "
          "implemented in this MVP (W2-7). Nothing was recorded.")
    return 2


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m evals.corpus",
                                 description="The vulnerable-program corpus (evals/targets).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("author", help="render the authored tapes from target.yaml")
    p.add_argument("targets", nargs="*")
    p.add_argument("--check", action="store_true", help="exit 1 when a committed tape is stale")
    p.set_defaults(fn=_author)
    p = sub.add_parser("status", help="print each tape's provenance")
    p.add_argument("targets", nargs="*")
    p.set_defaults(fn=_status)
    p = sub.add_parser("check-map", help="compare target.yaml with an lld-link /map file")
    p.add_argument("target")
    p.add_argument("map")
    p.set_defaults(fn=_check_map)
    p = sub.add_parser("re-record", help="the re-record path (needs the toolchain and Ghidra)")
    p.add_argument("target")
    p.add_argument("--build-dir", type=Path)
    p.set_defaults(fn=_re_record)
    a = ap.parse_args(argv)
    try:
        return a.fn(a)
    except CorpusError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
