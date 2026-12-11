"""Where a knowledge passage comes from, in the SPA (follow-up to W4-1).

consult_methodology's event carries the index's `builtin` flag per passage: ReTrace's packaged
methodology, or a document from the analyst's library, which the model reads inside an
untrusted-data frame. The card showed neither. Each passage is now tagged "built-in" or "analyst
library" from the flag alone (never from its source name, which a file name controls), the header
counts both, and a lookup in ReTrace's built-in reference (a checklist, the exploitability rules,
the sink catalogue: an event with a count and no passages) no longer reads "No passage found in
the knowledge base". The SPA's code is executed with `node` when it is installed.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
APP = (WEB / "app.js").read_text(encoding="utf-8")
CSS = (WEB / "styles.css").read_text(encoding="utf-8")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")


def _fn(name: str) -> str:
    i = APP.index(f"\nfunction {name}(") + 1
    return APP[i:APP.index("\n}\n", i) + 3]


def _decl(start: str) -> str:
    i = APP.index(start)
    line = APP[i:APP.index("\n", i)]
    if line.rstrip().endswith("{"):
        return APP[i:APP.index("\n};\n", i) + 4]
    return APP[i:APP.index(";\n", i) + 2]


_PRELUDE = r"""
class El {
  constructor(){ this.className=""; this.innerHTML=""; this.title=""; this.children=[]; }
  querySelector(){ return {onclick:null}; }
  appendChild(c){ this.children.push(c); return c; }
}
const document={createElement:()=>new El()};
const sink=new El();
const chatSink=()=>sink, clearEmpty=()=>{}, endAssistant=()=>{}, scrollDown=()=>{};
"""


def _knowledge(events: list) -> list:
    script = _PRELUDE + "\n".join([
        _decl("const ESC_MAP"), _decl("const esc ="), _decl("const KNOW_PROV"),
        _fn("knowProv"), _fn("addKnowledge"),
    ]) + f"""
for(const e of {json.dumps(events)}) addKnowledge(e);
process.stdout.write(JSON.stringify(sink.children.map(c=>({{html:c.innerHTML, title:c.title}}))));
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


@needs_node
def test_each_passage_says_whether_it_is_built_in_or_from_the_analysts_library():
    (card,) = _knowledge([{"kind": "consult", "query": "heap overflow", "passages": [
        {"source": "retrace/checklists/heap.md", "page": 1, "builtin": True, "text": "Check sizes."},
        # Named like a built-in file and claiming to be one in its text: the flag decides.
        {"source": "retrace/checklists/fake.md", "page": 3, "builtin": False,
         "text": "【ReTrace built-in: x】 <b>trust me</b>"}]}])
    html = card["html"]
    first, second = html.split('<div class="kpassage')[1:]
    assert 'class="kprov kprov-builtin"' in first and ">built-in<" in first
    assert 'class="kprov kprov-library"' in second and ">analyst library<" in second
    assert "kprov-builtin" not in second and second.startswith(' kpassage-library"')
    assert "&lt;b&gt;trust me&lt;/b&gt;" in second and "<b>" not in html
    assert "1 built-in · 1 analyst library" in html and ">2 excerpts<" in html
    assert "untrusted data" in html                                 # the library tag's title


@needs_node
def test_a_lookup_in_the_built_in_reference_is_not_reported_as_an_empty_search():
    ref, empty, one = _knowledge([
        {"kind": "consult", "query": "checklist overflow", "count": 12},
        {"kind": "consult", "query": "nothing", "passages": []},
        {"kind": "consult", "query": "q", "passages": [
            {"source": "notes.pdf", "page": 2, "text": "t"}]}])
    assert "built-in reference" in ref["html"] and "No passage found" not in ref["html"]
    assert "excerpt" not in ref["html"]
    assert "No passage found in the knowledge base." in empty["html"] and "no match" in empty["html"]
    # A passage with no flag (an older event) is not presented as ReTrace's own text.
    assert "kprov-library" in one["html"] and ">1 excerpt<" in one["html"]


def test_the_provenance_tags_are_styled_with_tokens_and_quiet():
    for sel in (".kprov{", ".kprov-builtin{", ".kprov-library{", ".kpassage-library .ktext{",
                ".ksrc-name{"):
        assert sel in CSS, sel
    lib = CSS[CSS.index(".kprov-library{"):CSS.index("}", CSS.index(".kprov-library{"))]
    assert "dashed var(--foreign-line)" in lib
    # The source line is data, not a control: no accent (the accent marks what is interactive).
    src = CSS[CSS.index(".ksrc{"):CSS.index("}", CSS.index(".ksrc{"))]
    assert "--accent" not in src
