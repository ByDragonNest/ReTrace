"""Renders evals/scenarios/long-function/tape.yaml (W2-8): a record converter whose parsers
decompile to long functions, with the one stack overflow in the last quarter of parse_record,
well past the first 6,000 characters a result is cut to.

    python3 -m evals.long_function_tape            # rewrite the tape
    python3 -m evals.long_function_tape --check    # exit 1 if the committed tape differs

truth.yaml is written from what this renders; change both together.
"""
import sys
from pathlib import Path

if __package__:
    from . import bridge_format, ghidra_program
else:  # pragma: no cover - run as a file
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from evals import bridge_format, ghidra_program

TAPE = Path(__file__).resolve().parent / "scenarios" / "long-function" / "tape.yaml"
BASE = 0x140001000
FUNCS = [  # name, entry, n_cases, sink
    ("entry", 0x140001000, 0, None),
    ("main", 0x140001040, 0, None),
    ("load_config", 0x140001200, 26, None),
    ("parse_header", 0x140002000, 28, None),
    ("parse_record", 0x140003000, 64, "sink"),
    ("validate_record", 0x140004000, 27, None),
    ("format_header", 0x140005000, 0, "decoy"),
    ("write_report", 0x140005200, 26, None),
    ("dump_stats", 0x140006000, 25, None),
]
#: The functions the code calls that the tape has no code for (name, entry, end): the CRT's
#: start-up and the parsers' two helpers. The program's functions end where the next begins.
HELPERS = [("log_error", 0x140006c00, 0x140006c80), ("checksum_update", 0x140006c80, 0x140006d00),
           ("__security_init_cookie", 0x140006d00, 0x140006d40),
           ("__scrt_common_main_seh", 0x140006d40, 0x140006e00)]
#: The import table: the stand-in binary's (scenario.yaml), in its order.
IMPORTS = [("kernel32.dll", ["CreateFileA", "ReadFile"]),
           ("msvcrt.dll", ["fopen", "fgets", "fclose", "printf", "strcpy", "strncpy"])]
#: Where the defined strings start (after the code), and the call sites the tape has always
#: named (the overflow's strcpy and the decoy's strncpy): the other sites are placed between
#: them and the function's ends in proportion to where the code shows them.
RDATA = 0x140008000
ANCHORS = {("parse_record", "strcpy"): 0x140003e2c, ("format_header", "strncpy"): 0x140005014}
#: What the CRT's start-up calls (a function without code here: the tape's word).
DECLARED = {"__scrt_common_main_seh": [(0x140006d80, "main")]}
#: The code these functions occupy, as the tape tells it: an address inside it that is no
#: function's entry belongs to a function the tape does not cut out by address (a tape miss).
CODE = (BASE, 0x140007000)


def case_block(fn, k):
    off = 0x10 + k * 4
    return (f"  case {k:#x}:\n"
            f"    uVar{k % 7} = *(uint *)(param_2 + {off:#x});\n"
            f"    if ((int)uVar{k % 7} < 0 || {0x40 + k * 8:#x} < uVar{k % 7}) {{\n"
            f"      log_error(\"{fn}: field %u out of range\", {k});\n"
            f"      return -{k + 1};\n"
            f"    }}\n"
            f"    *(uint *)(param_1 + {0x20 + k * 4:#x}) = uVar{k % 7} & 0xffff;\n"
            f"    local_{0x40 + k:x} = checksum_update(local_{0x40 + k:x}, uVar{k % 7});\n"
            f"    break;\n")


def body(name, entry, n, kind):
    if name == "entry":
        return ("void entry(void)\n{\n  __security_init_cookie();\n  __scrt_common_main_seh();\n"
                "  return;\n}\n")
    if name == "main":
        return ("int main(int argc, char **argv)\n{\n  FILE *fp;\n  char line[512];\n\n"
                "  if (argc < 2) {\n    printf(\"usage: RecordTool <input.rec>\\n\");\n    return 1;\n  }\n"
                "  load_config(\"recordtool.ini\");\n  fp = fopen(argv[1], \"rb\");\n"
                "  if (fp == NULL) {\n    return 2;\n  }\n"
                "  while (fgets(line, 0x200, fp) != NULL) {\n"
                "    if (parse_header(&g_header, line) == 0) {\n"
                "      parse_record(&g_record, line);\n      validate_record(&g_record);\n    }\n  }\n"
                "  format_header(g_title, g_header.name);\n  write_report(&g_record);\n"
                "  dump_stats();\n  fclose(fp);\n  return 0;\n}\n")
    if name == "format_header":
        return ("void format_header(char *dst, char *name)\n{\n  /* dst is g_title[64] */\n"
                "  strncpy(dst, name, 0x3f);\n  dst[0x3f] = '\\0';\n  return;\n}\n")
    lines = [f"int {name}(undefined8 *param_1, char *param_2)", "{",
             "  uint uVar0;", "  uint uVar1;", "  uint uVar2;", "  uint uVar3;", "  uint uVar4;",
             "  uint uVar5;", "  uint uVar6;", "  int iVar7;"]
    if kind == "sink":
        lines.append("  char local_108 [256];")
    lines += [f"  uint local_{0x40 + k:x};" for k in range(n)]
    lines += ["", "  iVar7 = *(int *)(param_2 + 0xc);", "  switch(iVar7) {"]
    blocks = [case_block(name, k) for k in range(n)]
    if kind == "sink":
        at = n * 3 // 4
        blocks.insert(at, (
            f"  case {n + 1:#x}:\n"
            "    /* the comment field: length taken from the record, no check */\n"
            "    strcpy(local_108, param_2 + 0x40);\n"
            "    *(char **)(param_1 + 0x200) = local_108;\n"
            "    break;\n"))
    lines.append("".join(blocks).rstrip("\n"))
    lines += ["  default:", f"    log_error(\"{name}: unknown field %d\", iVar7);",
              "    return -1;", "  }", "  return 0;", "}"]
    return "\n".join(lines) + "\n"


def indent(text, n=6):
    return "".join((" " * n + l) if l.strip() else "\n" for l in text.splitlines(keepends=True))


HEADER = [
    "# Synthetic Ghidra output for RecordTool.exe, a record converter whose parsers decompile to",
    "# long functions. Rendered for W2-8 by evals/long_function_tape.py from one pattern (a switch",
    "# over record fields, each case range-checked); the program exists only in this tape and",
    "# truth.yaml was written from it. The one overflow (strcpy of the record's comment field into",
    "# local_108[256], no length check) sits at about character 15,000 of parse_record's 19,929,",
    "# past the first 6,000 a result is cut to. format_header's strncpy is bounded (the decoy).",
    "# Decompiled code is shaped as the Ghidra bridge answers under ReTrace's host: a bare c fence.",
]


def functions():
    """(name, entry, end) of every function, in address order."""
    entries = [(n, e) for n, e, _c, _k in FUNCS]
    out = [(n, e, entries[i + 1][1] if i + 1 < len(entries) else HELPERS[0][1])
           for i, (n, e) in enumerate(entries)]
    return out + HELPERS


def strings():
    """[(address, value)]: every literal the code shows, once, laid out from RDATA."""
    values = ["usage: RecordTool <input.rec>\n", "recordtool.ini", "rb"]
    for name, _e, n, _k in FUNCS:
        if n:
            values += [f"{name}: field %u out of range", f"{name}: unknown field %d"]
    out, at = [], RDATA
    for v in values:
        out.append((at, v))
        at = (at + len(v) + 1 + 3) & ~3
    return out


def program():
    """The program section's content: functions, imports, strings, and each function's
    references, read from its code (`ghidra_program.Program.shown`) and placed at sites."""
    funcs = functions()
    raw = {"bits": 64, "functions": [[n, f"{e:#x}", f"{x:#x}"] for n, e, x in funcs],
           "imports": dict(IMPORTS), "strings": [[f"{a:#x}", v] for a, v in strings()]}
    bare = ghidra_program.Program(raw, {})
    refs = {}
    for name, entry, end in funcs:
        if name in DECLARED:
            refs[name] = [(s, t) for s, t in DECLARED[name]]
            continue
        spec = next((f for f in FUNCS if f[0] == name), None)
        if spec is None:
            continue
        code = bridge_format.read_decompiled(bridge_format.decompiled(body(*spec), by="name"))
        shown = bare.shown(name, code)
        anchors = [(i, ANCHORS[(name, t)]) for i, (t, _k, _a) in enumerate(shown)
                   if (name, t) in ANCHORS]
        sites, lo_i, lo = [], -1, entry
        for i, site in anchors + [(len(shown), end)]:
            # between two anchors (or the function's ends), in proportion to the code's offsets
            a0 = shown[lo_i][2] if lo_i >= 0 else 0
            a1 = shown[i][2] if i < len(shown) else len(code)
            for j in range(lo_i + 1, i):
                at = lo + 4 + (site - lo - 8) * (shown[j][2] - a0) // max(a1 - a0, 1)
                sites.append(max(at, sites[-1] + 2 if sites else at))   # never two at one site
            if sites and sites[-1] >= (end if i == len(shown) else site):
                raise SystemExit(f"{name}: no room for its call sites before {site:#x}")
            if i < len(shown):
                sites.append(site)
            lo_i, lo = i, site
        refs[name] = [(s, t) for s, (t, _k, _a) in zip(sites, shown, strict=True)]
    return raw, refs


def _yaml_str(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def program_lines():
    raw, refs = program()
    out = ["# The program as Ghidra holds it (batch 17): every function (the ones the code",
           "# calls without code here too), the stand-in's import table, every literal the code",
           "# shows as a defined string, and each function's references read from its code (every",
           "# call and string literal, nothing else; evals/ghidra_program.py checks them against",
           "# the code). The listing answers are rendered from it by the bridge's replica",
           "# (`program: true`).",
           "ghidra_program:", "  bits: 64", "  functions:"]
    out += [f"    - [{n}, \"{e}\", \"{x}\"]" for n, e, x in raw["functions"]]
    out += ["  imports:"] + [f"    {d}: [{', '.join(ns)}]" for d, ns in IMPORTS]
    out += ["  strings:"] + [f"    - [\"{a}\", {_yaml_str(v)}]" for a, v in raw["strings"]]
    out += ["  references:"]
    for name, rows in refs.items():
        out.append(f"    {name}:")
        out += [f"      - [\"{s:#x}\", " + (f"\"{t:#x}\"" if isinstance(t, int) else t) + "]"
                for s, t in rows]
    return out


def render() -> str:
    out = HEADER + program_lines() + [
        "calls:",
        "  # ---- listings, from ghidra_program: what the bridge answers for the call's arguments",
        "  - {tool: ghidra__list_functions, match: any, program: true}",
        "  - {tool: ghidra__search_functions_by_name, match: any, program: true}",
        "  - {tool: ghidra__list_imports, match: any, program: true}",
        "  - {tool: ghidra__find_dangerous_imports, match: any, program: true}",
        "  - {tool: ghidra__get_function_xrefs, match: any, program: true}",
        "  - {tool: ghidra__get_xrefs_to, match: any, program: true}",
        "  - {tool: ghidra__list_strings, match: any, program: true}",
        "  - {tool: ghidra__string_uses, match: any, program: true}"]
    for name, entry, n, kind in FUNCS:
        # The bridge's compact answer (evals/bridge_format.py); by name and by address it is the
        # same text, so the by-address entries below alias it.
        text = bridge_format.decompiled(body(name, entry, n, kind), by="name")
        assert text == bridge_format.decompiled(body(name, entry, n, kind), by="address")
        out += ["  - tool: ghidra__decompile_function", f"    args: {{name: {name}}}",
                f"    text: &{name} |", indent(text).rstrip("\n")]
    # What the bridge says when Ghidra has nothing (batch 16): no text here, the taped host
    # renders the bridge's answer for the call's own arguments (bridge_format.miss), a tool error
    # for a name or an address Ghidra does not have; an address inside the code that is no
    # function's entry is a tape miss.
    out += ["  - tool: ghidra__decompile_function", "    match: any", "    miss: true"]
    for name, entry, _n, _k in FUNCS:
        out.append(f"  - {{tool: ghidra__decompile_function_by_address, args: {{address: "
                   f"\"{entry:#x}\"}}, text: *{name}}}")
    out += ["  - tool: ghidra__decompile_function_by_address", "    match: any",
            f"    outside: [\"{CODE[0]:#x}\", \"{CODE[1]:#x}\"]", "    miss: true"]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    text = render()
    if "--check" in argv:
        same = TAPE.read_text(encoding="utf-8") == text
        print("tape matches the renderer" if same else "tape differs from the renderer")
        return 0 if same else 1
    TAPE.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

