"""Batch 26 SPA: the analyst library (skills and roles), contract docs/proposals/2026-12-16-batch26-contract.md.

What has to hold:
- A Library view, reached from the left navigation, the command palette and Settings. Tabs
  Skills, Roles and Matrix; a scope filter (install, and the open project); rows with name, a
  scope badge, the current version, who edited it last and when, and the use count from
  GET /api/library/usage. A Missing panel lists the names the model asked for that do not exist,
  each with "Create skill", which opens the editor with the name filled in.
- The editor: front matter as fields bounded like the server's grammar, with counters; the body
  as Markdown with a byte counter capped at 16 KB; for a role a servers checklist (configured
  servers only), a step limit, a skills multi-select and no model field, only a line pointing at
  Team & models. A save note. PUT {"text", "note"?} to the install or the project path. A 422
  lists the server's messages inline, the English-only refusal among them.
- When the project and the install both have an item of a name, the UI says which one wins here.
- History: number, author, time and note per version; a line diff of any version against the
  current one, escaped; "Restore this version" and Delete, each confirmed first.
- The matrix: role x skill, computed from both sides; a skill with no roles is seen by every role.
- Team & models lists library roles as rows.
- Everything is escaped, every input labelled, nothing inline (CSP), English only.

The JavaScript runs in node against stubbed fetch answers shaped like the contract. Where the
contract leaves an answer's shape open, the shapes assumed here are those listed in LIB_SHAPES.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
APP = (WEB / "app.js").read_text(encoding="utf-8")
CSS = (WEB / "styles.css").read_text(encoding="utf-8")
HTML = (WEB / "index.html").read_text(encoding="utf-8")
PALETTE = (WEB / "palette.js").read_text(encoding="utf-8")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")

#: Markup a stored item, the server or a model can put in any field.
PAYLOAD = '"><img src=x onerror=alert(1)><script>alert(2)</script>'


def _block(start: str) -> str:
    i = APP.index(start)
    if start.startswith(("function", "async function", "class")):
        return APP[i:APP.index("\n}\n", i) + 3]
    return APP[i:APP.index(";\n", i) + 2]


#: The whole library section, without the event wiring at its end (it needs a real page).
_LIB = APP[APP.index("/* ---------- library (batch 26)"):APP.index("/* Library wiring:")]

_BASE = "\n".join(_block(s) for s in (
    "const ESC_MAP", "const esc =", "function icon(", "class ApiError", "async function api(",
    "function apiAnnounces(", "function apiStatusLine(", "function apiErrorText(",
    "function apiErrorHtml(", "function mbList(", "function mbMsgsHtml(",
)) + "\n" + _LIB

#: The answers, shaped like the contract (and LIB_SHAPES where it leaves the shape open).
_HARNESS = r"""
const apiProblem = (e) => e;
let sessionId = "P1";
let routes = {}, sent = [], confirmAnswer = true, confirms = [], switched = [], teamOpened = [];
function confirm(msg){ confirms.push(msg); return confirmAnswer; }
function switchTab(v){ switched.push(v); if(v === "library") loadLibrary(); }   // as the app's
function openTeamModels(tab){ teamOpened.push(tab); }
async function fetch(path, init){
  const method = ((init && init.method) || "GET").toUpperCase();
  sent.push({method, path, body: init && init.body ? JSON.parse(init.body) : null});
  const a = routes[method + " " + path] || {status: 404, body: {error: {code: "not_found", message: "Not Found"}}};
  const body = typeof a.body === "string" ? a.body : JSON.stringify(a.body);
  return {ok: a.status >= 200 && a.status < 300, status: a.status, statusText: a.statusText || "",
          text: async () => body};
}
class Headers { constructor(){ this.h = {}; } has(k){ return k in this.h; } set(k, v){ this.h[k] = v; } }
function el(id){
  return {id, value:"", hidden:true, innerHTML:"", textContent:"", disabled:false, attrs:{}, classList:{toggle(){}, contains(){ return false; }},
          setAttribute(k, v){ this.attrs[k] = String(v); }, removeAttribute(k){ delete this.attrs[k]; },
          focus(){ document.activeElement = this; }};
}
const els = {libBody: el("libBody"), activeProj: el("activeProj")};
els.activeProj.textContent = "Sample assessment";
/* The panes are not separate elements here, so every paint goes through #libBody; any other id
   drawn in it answers, so the focus can be followed. */
const document = {activeElement:null, getElementById(id){
  if(els[id]) return els[id];
  if(id === "libList" || id === "libDetail") return null;
  return els.libBody.innerHTML.includes(`id="${id}"`) ? el(id) : null;
}};
function $(sel){ return sel.startsWith("#") ? (els[sel.slice(1)] || null) : null; }

const SHA = (c) => c.repeat(64);
const LIMITS = {classes:["bof", "buffer_overflow", "insecure_ipc", "ioctl_validation", "overflow", "use_after_free"],
  desc_max:200, body_max_bytes:16384, note_max:200, max_steps_max:40, max_steps_default:25,
  reserved_role_names:["lead", "*", "single"]};
const ROWS = [
  {kind:"skill", scope:"install", name:"delphi-strings", description:"Delphi string types and where they fool the decompiler.",
   version:3, sha256:SHA("c"), author:"alice", updated_at:"2026-12-15T09:12:44Z", roles:["static"], classes:["buffer_overflow"],
   shadowed:false, loadable:true},
  {kind:"skill", scope:"install", name:"ipc-pipes", description:"Named pipe ACLs.", version:1, sha256:SHA("1"), author:"alice",
   updated_at:"2026-12-10T16:01:02Z", roles:[], classes:["insecure_ipc"], shadowed:true, loadable:true},
  {kind:"skill", scope:"project", name:"ipc-pipes", description:"The client's pipe protocol.", version:2, sha256:SHA("2"), author:"bob",
   updated_at:"2026-12-16T07:30:00Z", roles:["dynamic"], classes:[], shadowed:false, loadable:true},
  {kind:"skill", scope:"install", name:"heap-notes", description:"", version:1, sha256:SHA("3"), author:"carol",
   updated_at:"2026-12-01T10:00:00Z", roles:[], classes:[], shadowed:false, loadable:true},
  {kind:"skill", scope:"install", name:"broken-skill", description:"", version:2, sha256:SHA("4"), author:"carol",
   updated_at:"2026-12-02T10:00:00Z", roles:[], classes:[], shadowed:false, loadable:false},
  {kind:"role", scope:"install", name:"protocol", description:"Reverses the client's wire protocol.", version:2, sha256:SHA("d"), author:"alice",
   updated_at:"2026-12-14T11:00:00Z", servers:["ghidra"], max_steps:30, skills:["delphi-strings"], shadowed:false, loadable:true},
];
const ERRORS = ["install skill broken-skill: version 2 does not match its recorded SHA-256"];
const ITEMS = {items:ROWS, errors:ERRORS, project:"P1", limits:LIMITS};
const INSTALL_ITEMS = {items:ROWS.filter(x => x.scope === "install").map(x => ({...x, shadowed:false})), errors:ERRORS, project:null, limits:LIMITS};
const DELETED = {items:[
  {kind:"skill", scope:"install", name:"old-notes", description:"", version:4, sha256:SHA("5"), author:"alice",
   updated_at:"2026-12-11T12:00:00Z", deleted:true},
  {kind:"role", scope:"project", name:"gone-role", description:"", version:1, sha256:SHA("6"), author:"bob",
   updated_at:"2026-12-12T12:00:00Z", deleted:true}]};
const USAGE = {items:[{kind:"skill", scope:"install", name:"delphi-strings", count:7, withheld_count:3},
                     {kind:"skill", scope:"project", name:"ipc-pipes", count:2}],
               missing:[{name:"com_marshalling", count:3}, {name:"rpc-auth", count:5}]};
const ROLES = {roles:[
  {name:"recon", origin:"built-in", skills:[]}, {name:"static", origin:"built-in", skills:[]},
  {name:"dynamic", origin:"built-in", skills:["heap-notes"]},
  {name:"protocol", origin:"analyst library (install)", skills:["delphi-strings"], scope:"install", version:2}]};
const SERVERS = [{name:"ghidra"}, {name:"x64dbg"}, {name:"reach"}];
const TEXT3 = '---\nname: delphi-strings\ndescription: "Delphi string types and where they fool the decompiler."\nroles: ["static"]\nclasses: ["buffer_overflow"]\n---\n# Delphi strings\nAnsiString has a length prefix.\nCheck the assembly.\n';
const TEXT1 = '---\nname: delphi-strings\ndescription: "Delphi strings."\n---\n# Delphi strings\nShortString is 255 bytes.\nCheck the assembly.\n';
const DETAIL = {kind:"skill", scope:"install", name:"delphi-strings", version:3, text:TEXT3, sha256:SHA("c"), deleted:false,
  front:{name:"delphi-strings", description:"Delphi string types and where they fool the decompiler.", roles:["static"], classes:["buffer_overflow"]},
  versions:[
    {version:1, author:"alice", created_at:"2026-12-14T08:00:00Z", note:"first draft", sha256:SHA("a")},
    {version:2, author:"bob", created_at:"2026-12-14T09:30:00Z", note:"", sha256:SHA("b")},
    {version:3, author:"alice", created_at:"2026-12-15T09:12:44Z", note:"AnsiString prefix", sha256:SHA("c")}]};
const ROLE_TEXT = '---\nname: protocol\ndescription: "Reverses the client\'s wire protocol."\nservers: ["ghidra", "procmon"]\nmax_steps: 30\nskills: ["delphi-strings", "gone-skill"]\n---\nYou reverse the wire protocol.\n';
const ROLE_DETAIL = {kind:"role", scope:"install", name:"protocol", version:2, text:ROLE_TEXT, sha256:SHA("d"), deleted:false,
  front:{name:"protocol", description:"Reverses the client's wire protocol.", servers:["ghidra", "procmon"], max_steps:30,
         skills:["delphi-strings", "gone-skill"]},
  versions:[{version:1, author:"alice", created_at:"2026-12-13T08:00:00Z", note:"", sha256:SHA("e")},
            {version:2, author:"alice", created_at:"2026-12-14T11:00:00Z", note:"", sha256:SHA("d")}]};
function serve(project){
  const q = project ? "?project=P1" : "";
  routes["GET /api/library" + q] = {status:200, body: project ? ITEMS : INSTALL_ITEMS};
  routes["GET /api/library?deleted=1" + (project ? "&project=P1" : "")] = {status:200,
    body:{items: project ? DELETED.items : DELETED.items.filter(x => x.scope === "install")}};
  routes["GET /api/library/usage" + q] = {status:200, body: USAGE};
  routes["GET /api/roles"] = {status:200, body: ROLES};
  routes["GET /api/servers"] = {status:200, body: SERVERS};
  routes["GET /api/library/install/skill/delphi-strings"] = {status:200, body: DETAIL};
  routes["GET /api/library/install/role/protocol"] = {status:200, body: ROLE_DETAIL};
  routes["GET /api/library/install/skill/delphi-strings/versions/1"] = {status:200,
    body:{version:1, text:TEXT1, author:"alice", created_at:"2026-12-14T08:00:00Z", note:"first draft", sha256:SHA("a")}};
}
/* A loaded state, without the network. */
function loaded(project){
  const st = libFresh(project ? "P1" : null, "Sample assessment");
  const L = project ? ITEMS : INSTALL_ITEMS;
  st.items = L.items; st.errors = L.errors; st.limits = L.limits;
  st.deleted = project ? DELETED.items : DELETED.items.filter(x => x.scope === "install");
  st.usage = USAGE; st.roles = ROLES.roles;
  st.servers = SERVERS.map(s => s.name); st.loading = false;
  _lib = st;
  return st;
}
const out = {};
"""


def _run(code: str):
    res = subprocess.run([NODE, "-e", _BASE + _HARNESS + code], capture_output=True, text=True,
                         timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


def _node(script: str):
    return _run(script + "\nprocess.stdout.write(JSON.stringify(out));")


def _async(script: str):
    """The script runs in an async function: awaits on the stubbed routes."""
    return _run("(async () => {\n" + script + "\n})().then(() => process.stdout.write(JSON.stringify(out)))"
                ".catch(e => { console.error((e && e.stack) || e); process.exit(1); });")


def _rows(html: str) -> list[str]:
    return re.findall(r'data-lib="open" data-scope="(\w+)" data-kind="(\w+)" data-name="([^"]+)"', html)


# =========================================================================== reaching the view
def test_the_view_is_reached_from_the_navigation_the_palette_and_settings():
    assert re.search(r'<button class="nav-item" data-view="library">.*?<span>Library</span></button>', HTML)
    assert '<section id="view-library" class="view scroll">' in HTML and 'id="libBody"' in HTML
    assert 'if(name==="library") loadLibrary();' in APP
    assert 'go("library", "Open library"' in PALETTE
    assert 'run: () => openLibrary("skill")' in PALETTE and 'run: () => openLibrary("role")' in PALETTE
    # Settings is a view since batch 27: its sub-navigation and its Library section link here.
    settings = HTML[HTML.index('<section id="view-settings"'):HTML.index('<div id="setBar"')]
    assert 'id="openLibrary"' in settings and "Open the library" in settings
    assert '$("#openLibrary")' in APP and 'data-set-link="library"' in settings
    assert 'else if(t.dataset.setLink === "library") openLibrary();' in APP
    # The library view follows the project when the project changes under it.
    assert 'if($("#view-library").classList.contains("active")) loadLibrary();' in APP
    assert '<symbol id="i-library"' in HTML


@needs_node
def test_the_list_shows_name_scope_version_editor_and_uses_and_filters_by_scope_and_text():
    out = _async(r"""
serve(true);
await loadLibrary();
const st = _lib;
out.gets = sent.map(s => s.method + " " + s.path);
out.all = libListHtml(st);
st.scope = "install"; out.install = _rows(libListHtml(st));
st.scope = "project"; out.project = _rows(libListHtml(st));
st.scope = "all"; st.filter = "PIPE"; out.filtered = _rows(libListHtml(st));
st.filter = "decompiler"; out.byDesc = _rows(libListHtml(st));
st.filter = "zzz"; out.none = libListHtml(st);
st.filter = ""; st.tab = "role"; out.roles = _rows(libListHtml(st));
out.toolbar = libToolbarHtml(st);
out.body = els.libBody.innerHTML;
function _rows(html){ return [...html.matchAll(/data-lib="open" data-scope="(\w+)" data-kind="(\w+)" data-name="([^"]+)"/g)].map(m => m.slice(1).join("/")); }
""")
    assert out["gets"] == ["GET /api/library?project=P1", "GET /api/library/usage?project=P1", "GET /api/roles",
                           "GET /api/library?deleted=1&project=P1"]
    html = out["all"]
    assert _rows(html) == [("install", "skill", "broken-skill"), ("install", "skill", "delphi-strings"),
                           ("install", "skill", "heap-notes"), ("project", "skill", "ipc-pipes"),
                           ("install", "skill", "ipc-pipes")]
    row = html[html.index('data-name="delphi-strings"'):html.index('data-name="heap-notes"')]
    assert '<span class="lib-scope" data-scope="install">install</span>' in row
    assert '<td class="num mono">v3</td>' in row
    assert '<span class="mono">alice</span>' in row and ">2026-12-15 09:12<" in row
    assert 'title="2026-12-15T09:12:44Z"' in row
    assert ('<td class="num mono">7 <span class="lib-withheld" title="3 loads withheld">withheld 3</span></td></tr>'
            in row), "the use count from /api/library/usage, and withheld_count when present"
    assert "Delphi string types and where they fool the decompiler." in row
    # The pair of ipc-pipes says which one wins here.
    proj = html[html.index('data-scope="project" data-kind="skill" data-name="ipc-pipes"'):]
    assert "wins here" in proj.split("</tr>")[0] and "overridden here" in proj.split("</tr>")[1]
    assert out["install"] == ["install/skill/broken-skill", "install/skill/delphi-strings", "install/skill/heap-notes",
                              "install/skill/ipc-pipes"]
    assert out["project"] == ["project/skill/ipc-pipes"]
    assert out["filtered"] == ["project/skill/ipc-pipes", "install/skill/ipc-pipes"]
    assert out["byDesc"] == ["install/skill/delphi-strings"]
    assert "No skills match the filter." in out["none"]
    assert out["roles"] == ["install/role/protocol"]
    # Tabs, scope filter and text filter are labelled controls.
    tb = out["toolbar"]
    assert 'role="tablist"' in tb and tb.count('role="tab"') == 3
    assert 'role="radiogroup" aria-labelledby="libScopeL"' in tb and 'id="libScopeL"' in tb
    assert "Project: Sample assessment" in tb
    assert '<label class="sr-only" for="libFilter">' in tb
    assert 'aria-controls="libPanel"' in tb and 'id="libPanel"' in out["body"]


@needs_node
def test_without_a_project_only_the_install_is_listed_and_the_project_scope_is_off():
    out = _async(r"""
sessionId = null;
serve(false);
await loadLibrary();
out.gets = sent.map(s => s.method + " " + s.path);
out.toolbar = libToolbarHtml(_lib);
out.prec = libPrecedence(_lib, "install", "skill", "ipc-pipes");
await libNew("skill", "");
out.scope = _lib.detail.form.scope;
out.editor = libDetailHtml(_lib);
_lib.detail.form.name = "x-skill"; _lib.detail.form.scope = "project";
_lib.detail.show = true;
out.errs = libFieldErrors(_lib, _lib.detail);
""")
    assert out["gets"] == ["GET /api/library", "GET /api/library/usage", "GET /api/roles", "GET /api/library?deleted=1"]
    assert re.search(r'id="libScope-project" name="libScope" value="project" disabled', out["toolbar"])
    assert "Project (none open)" in out["toolbar"]
    assert out["prec"] == ""
    assert out["scope"] == "install"
    assert re.search(r'id="libNewScope-project" name="libNewScope" value="project" disabled', out["editor"])
    assert out["errs"]["scope"] == "No project is open: save it for the install, or open a project."


# =========================================================================== missing names
@needs_node
def test_the_missing_panel_lists_names_by_count_and_creates_a_skill_with_the_name_filled_in():
    out = _async(r"""
const st = loaded(true);
out.html = libListHtml(st);
st.tab = "role"; out.roleTab = libListHtml(st); st.tab = "skill";
out.none = libMissingHtml({...st, usage:{items:[], missing:[]}});
await libNew("skill", "com_marshalling");
out.form = st.detail.form;
out.isNew = st.detail.isNew;
out.tab = st.tab;
out.body = els.libBody.innerHTML;
out.focus = document.activeElement ? document.activeElement.id : null;
""")
    html = out["html"]
    panel = html[html.index('<section class="lib-missing"'):]
    assert 'aria-labelledby="libMissH"' in panel and '<h3 id="libMissH"' in panel
    assert panel.index("rpc-auth") < panel.index("com_marshalling"), "most asked first"
    assert '<span class="lib-miss-n" title="asked 5 times">5×</span>' in panel
    assert ('<button class="btn-sm" type="button" data-lib="new" data-kind="skill" data-name="com_marshalling" '
            'aria-label="Create skill com_marshalling">') in panel
    assert "Create skill</button>" in panel
    assert "lib-missing" not in out["roleTab"], "the Missing panel belongs to skills"
    assert out["none"] == ""
    assert out["isNew"] and out["tab"] == "skill"
    assert out["form"]["name"] == "com_marshalling" and out["form"]["kind"] == "skill"
    assert out["form"]["scope"] == "project", "a name asked for in a project defaults to the project"
    assert 'id="libName" class="field-in mono" type="text" value="com_marshalling"' in out["body"]
    assert "Create skill</button>" in out["body"] or "Create skill<" in out["body"]


# =========================================================================== PUT bodies
@needs_node
def test_put_bodies_for_both_kinds_and_both_scopes():
    out = _async(r"""
serve(true);
await loadLibrary();
const st = _lib;
routes["PUT /api/library/install/skill/kernel-ioctl"] = {status:200, body:{kind:"skill", scope:"install", name:"kernel-ioctl", version:1, sha256:SHA("1")}};
routes["PUT /api/projects/P1/library/skill/kernel-ioctl"] = {status:200, body:{kind:"skill", scope:"project", name:"kernel-ioctl", version:1, sha256:SHA("2")}};
routes["PUT /api/library/install/role/wire"] = {status:200, body:{kind:"role", scope:"install", name:"wire", version:1, sha256:SHA("3")}};
routes["PUT /api/projects/P1/library/role/wire"] = {status:200, body:{kind:"role", scope:"project", name:"wire", version:1, sha256:SHA("4")}};
const puts = [];
for(const scope of ["install", "project"]){
  await libNew("skill", "kernel-ioctl");
  Object.assign(st.detail.form, {scope, description:'IOCTL input "buffers": what to check', roles:["static", "dynamic"],
    classes:"ioctl_validation, CWE-787", body:"# IOCTL\nMETHOD_NEITHER buffers are user pointers.\n", note:scope === "install" ? "first" : ""});
  sent = [];
  await libSave();
  puts.push(sent.find(s => s.method === "PUT"));
  await libNew("role", "wire");
  Object.assign(st.detail.form, {scope, description:"Wire protocol", servers:["ghidra", "x64dbg"], max_steps:"18",
    skills:["delphi-strings"], body:"You map the wire protocol.", note:"v1"});
  sent = [];
  await libSave();
  puts.push(sent.find(s => s.method === "PUT"));
}
out.puts = puts;
out.note = st.note;
out.after = sent.map(s => s.method + " " + s.path);
// A role with no step limit and no skills; a skill with no roles or classes.
out.bare = [libText({kind:"role", name:"r", description:"", servers:[], max_steps:" ", skills:[], body:"B", note:""}),
            libText({kind:"skill", name:"sk", description:"d", roles:[], classes:" ", body:"", note:""})];
""")
    puts = out["puts"]
    assert [p["path"] for p in puts] == ["/api/library/install/skill/kernel-ioctl", "/api/library/install/role/wire",
                                          "/api/projects/P1/library/skill/kernel-ioctl", "/api/projects/P1/library/role/wire"]
    assert all(p["method"] == "PUT" for p in puts)
    skill_text = ('---\nname: kernel-ioctl\ndescription: "IOCTL input \\"buffers\\": what to check"\n'
                  'roles: ["static", "dynamic"]\nclasses: ["ioctl_validation", "CWE-787"]\n---\n'
                  '# IOCTL\nMETHOD_NEITHER buffers are user pointers.\n')
    role_text = ('---\nname: wire\ndescription: "Wire protocol"\nservers: ["ghidra", "x64dbg"]\nmax_steps: 18\n'
                 'skills: ["delphi-strings"]\n---\nYou map the wire protocol.')
    assert puts[0]["body"] == {"text": skill_text, "note": "first"}
    assert puts[2]["body"] == {"text": skill_text}, "an empty note is left out"
    assert puts[1]["body"] == puts[3]["body"] == {"text": role_text, "note": "v1"}
    assert "model" not in role_text
    assert out["note"] == "Saved the project role wire as version 1."
    # After a save: the list again, then the item.
    assert out["after"][-1] == "GET /api/library/project/role/wire?project=P1"
    assert "GET /api/library?project=P1" in out["after"]
    assert out["bare"][0] == '---\nname: r\ndescription: ""\nservers: []\n---\nB'
    assert out["bare"][1] == '---\nname: sk\ndescription: "d"\n---\n'


@needs_node
def test_the_form_is_filled_from_the_servers_front_matter_and_written_back_as_yaml():
    out = _node(r"""
const st = loaded(true);
const item = {...DETAIL, text:'---\nname: delphi-strings\ndescription: "x"\n---\nline 1\n\n---\nnot front matter\n',
  front:{name:"delphi-strings", description:'quote " colon: hash # done', roles:["static"], classes:["CWE-79", "bof"]}};
out.form = libFormFrom("skill", "install", "delphi-strings", item);
out.role = libFormFrom("role", "install", "protocol", ROLE_DETAIL);
out.bare = libFormFrom("role", "project", "r", {...ROLE_DETAIL, front:{name:"r", description:"d"}, text:"---\nname: r\n---\nB"});
out.empty = libFormFrom("skill", "project", "new-one", null);
out.text = libText({...out.form, kind:"skill"});
out.noParser = typeof libParseText;
""")
    f = out["form"]
    assert f["description"] == 'quote " colon: hash # done' and f["roles"] == ["static"]
    assert f["classes"] == "CWE-79, bof"
    assert f["body"] == "line 1\n\n---\nnot front matter\n", "only the first front matter is cut off"
    assert out["role"]["servers"] == ["ghidra", "procmon"] and out["role"]["max_steps"] == "30"
    assert out["bare"]["servers"] == [] and out["bare"]["max_steps"] == "" and out["bare"]["body"] == "B"
    assert out["empty"]["name"] == "new-one" and out["empty"]["body"] == ""
    assert out["text"].startswith('---\nname: delphi-strings\ndescription: "quote \\" colon: hash # done"\n'
                                  'roles: ["static"]\nclasses: ["CWE-79", "bof"]\n---\n')
    assert out["noParser"] == "undefined", "the front matter is the server's to parse"


def test_one_rule_set_the_servers_limits():
    section = APP[APP.index("/* ---------- library (batch 26)"):APP.index("/* Library wiring:")]
    for gone in ("LIB_CLASS_RE", "LIB_DESC_MAX", "LIB_BODY_MAX", "LIB_NOTE_MAX", "LIB_STEPS_DEFAULT",
                 "function libParseText", "function libUnquote", "function libFlowList"):
        assert gone not in section, gone
    for read in ("lim.desc_max", "lim.body_max_bytes", "lim.note_max", "lim.max_steps_max",
                 "st.limits.max_steps_default", "lim.classes.includes(c)", "st.limits.reserved_role_names"):
        assert read in section, read


# =========================================================================== bounds and counters
@needs_node
def test_bounds_and_counters_follow_the_grammar_and_nothing_is_sent_past_them():
    out = _async(r"""
const st = loaded(true);
st.roles = [...st.roles, {name:"driver", origin:"analyst-defined", skills:[]}];   // a role file: no version
const errs = (kind, patch) => {
  const d = {isNew:true, form:{...libFormFrom(kind, "project", "", null), ...patch}};
  return libFieldErrors(st, d);
};
out.skillNames = ["ab", "a", "A-b", "a b", "a".repeat(48), "a".repeat(49), "1abc", "ok_name-2", "delphi-strings", "ipc-pipes"]
  .map(n => errs("skill", {name:n}).name || "");
out.roleNames = ["r", "lead", "static", "a".repeat(32), "a".repeat(33), "Wire", "wire", "single", "driver", "kernel", "protocol"]
  .map(n => errs("role", {name:n}).name || "");
out.desc = [errs("skill", {name:"ok", description:"d".repeat(200)}).description || "", errs("skill", {name:"ok", description:"d".repeat(201)}).description];
out.body = [errs("skill", {name:"ok", body:"b".repeat(16384)}).body || "", errs("skill", {name:"ok", body:"b".repeat(16384) + "é"}).body,
            errs("skill", {name:"ok", body:"é".repeat(8192)}).body || "", errs("skill", {name:"ok", body:"é".repeat(8193)}).body];
out.classes = errs("skill", {name:"ok", classes:"buffer_overflow, bof, CWE-787, Bad Class, CWE-0, heap_spray"}).classes;
out.classesOk = errs("skill", {name:"ok", classes:"overflow, CWE-1"}).classes || "";
out.steps = ["", "1", "40", "41", "0", "-3", "2.5", "abc"].map(v => errs("role", {name:"ok", max_steps:v}).max_steps || "");
out.servers = errs("role", {name:"ok", servers:["ghidra", "procmon"]}).servers;
out.note = errs("skill", {name:"ok", note:"n".repeat(201)}).note;
out.counter = [libCounter("libDescN", 200, 200), libCounter("libDescN", 201, 200), libCounter("libBodyInN", 16385, 16384, "bytes")];
// The editor shows the counters on the labels' line, and a save past a bound sends nothing.
await libNew("skill", "big");
st.detail.form.body = "x".repeat(16385);
st.detail.form.description = "d".repeat(201);
out.editorBefore = libDetailHtml(st);
sent = [];
await libSave();
out.sent = sent.length;
out.editorAfter = els.libBody.innerHTML;
""")
    assert out["skillNames"][0] == "" and out["skillNames"][4] == "" and out["skillNames"][7] == ""
    for i in (1, 2, 3, 5, 6):
        assert out["skillNames"][i].startswith("2 to 48 characters"), i
    assert out["skillNames"][8] == ""      # an install skill of the name: a project one may exist
    assert out["skillNames"][9] == "The project already has a skill named ipc-pipes: open it to save a new version."
    r = out["roleNames"]
    assert r[0] == "" and r[3] == "" and r[6] == ""
    assert r[1] == "lead is reserved: choose another name." and r[7] == "single is reserved: choose another name."
    assert r[2] == "static is already a role (built-in): a library role cannot take its name."
    assert r[8] == "driver is already a role (analyst-defined): a library role cannot take its name.", "a role file"
    assert r[9] == "", "a checklist alias is a fine role name"
    assert r[10] == "", "a library role (it has a version) is not a role file: the install's protocol may have a project twin"
    assert r[4].startswith("1 to 32 characters") and r[5].startswith("1 to 32 characters")
    assert out["desc"] == ["", "At most 200 characters (201 now)."]
    assert out["body"][0] == "" and out["body"][2] == "", "16 KB exactly, in bytes"
    assert out["body"][1] == "At most 16,384 bytes (16,386 now)." and out["body"][3] == "At most 16,384 bytes (16,386 now)."
    assert out["classes"] == "Not a checklist key, alias or CWE-n: Bad, Class, CWE-0, heap_spray."
    assert out["classesOk"] == ""
    assert out["steps"][:3] == ["", "", ""] and all(out["steps"][3:])
    assert out["steps"][3] == "A whole number from 1 to 40, or empty for the default (25)."
    assert out["servers"] == "Not configured on this install: procmon. Uncheck to save."
    assert out["note"] == "At most 200 characters (201 now)."
    assert out["counter"][0] == '<span id="libDescN" class="lib-count">200 / 200</span>'
    assert out["counter"][1] == '<span id="libDescN" class="lib-count over">201 / 200</span>'
    assert out["counter"][2] == '<span id="libBodyInN" class="lib-count over">16,385 / 16,384 bytes</span>'
    before = out["editorBefore"]
    assert '<span id="libNameN" class="lib-count">3 / 48</span>' in before
    assert 'maxlength="48"' in before and 'maxlength="200"' in before
    assert 'aria-describedby="libBodyInN libBodyInH libBodyInE"' in before
    assert '<p id="libBodyInE" class="lib-err"></p>' in before, "no error shown before a save is tried"
    assert out["sent"] == 0, "past a bound nothing is sent"
    after = out["editorAfter"]
    assert '<p id="libBodyInE" class="lib-err">At most 16,384 bytes (16,385 now).</p>' in after
    assert re.search(r'id="libDesc"[^>]*aria-invalid="true"', after)


# =========================================================================== 422 and other refusals
@needs_node
def test_a_422_lists_the_servers_messages_inline_including_the_english_only_refusal():
    out = _async(r"""
serve(true);
await loadLibrary();
const st = _lib;
routes["PUT /api/projects/P1/library/skill/regole"] = {status:422, body:{detail:[
  "Library text must be in English", "description: at most 200 characters", %PAYLOAD%]}};
await libNew("skill", "regole");
st.detail.form.body = "Controlla il buffer prima di copiarlo.";
await libSave();
out.err = st.detail.saveError;
out.html = els.libBody.innerHTML;
out.focus = document.activeElement ? document.activeElement.id : null;
routes["PUT /api/library/install/skill/regole"] = {status:403, body:{error:{code:"forbidden", message:"Forbidden"}}};
st.detail.form.scope = "install";
await libSave();
out.forbidden = st.detail.saveError;
routes["PUT /api/projects/P1/library/skill/regole"] = {status:403, body:{error:{code:"forbidden", message:"Forbidden"}}};
st.detail.form.scope = "project";
await libSave();
out.forbiddenProject = st.detail.saveError;
""".replace("%PAYLOAD%", json.dumps(PAYLOAD)))
    assert out["err"]["head"] == "Not saved. The server refused it."
    assert out["err"]["items"][:2] == ["Library text must be in English", "description: at most 200 characters"]
    html = out["html"]
    box = html[html.index('id="libSaveErr"') - 40:]
    assert 'role="alert"' in box
    assert "<li>Library text must be in English</li>" in box
    assert "<li>description: at most 200 characters</li>" in box
    assert "<img" not in html and "<script>" not in html and "&lt;img src=x" in html
    assert out["focus"] == "libSaveErr", "the refusal takes the focus"
    assert out["forbidden"]["items"] == ["Your role cannot write the install's library (settings:write)."]
    assert out["forbiddenProject"]["items"] == ["Your role cannot write this project's library (project:write)."]


# =========================================================================== precedence
@needs_node
def test_the_ui_says_which_of_two_same_named_items_wins_in_this_project():
    out = _async(r"""
const st = loaded(true);
out.project = libPrecedence(st, "project", "skill", "ipc-pipes");
out.install = libPrecedence(st, "install", "skill", "ipc-pipes");
out.alone = libPrecedence(st, "install", "skill", "delphi-strings");
// Creating a project item over an install one says so before saving.
await libNew("skill", "delphi-strings");
out.newDetail = libDetailHtml(st);
""")
    assert out["project"] == ("The install also has a skill named ipc-pipes (version 1). In this project, this "
                              "project's skill wins; other projects use the install's.")
    assert out["install"] == ("This project has its own skill named ipc-pipes (version 2): it wins in this project. "
                              "Other projects use this install skill.")
    assert out["alone"] == ""
    assert ('<p id="libPrec" class="lib-prec">The install also has a skill named delphi-strings (version 3). '
            "In this project, this project&#39;s skill wins") in out["newDetail"]


# =========================================================================== editor details
@needs_node
def test_the_role_editor_offers_configured_servers_skills_and_no_model_field():
    out = _async(r"""
sessionId = null;
serve(false);
await loadLibrary();
await libOpen("install", "role", "protocol");
const st = _lib;
out.gets = sent.map(s => s.method + " " + s.path);
out.form = st.detail.form;
out.html = libDetailHtml(st);
""")
    assert "GET /api/servers" in out["gets"] and "GET /api/library/install/role/protocol" in out["gets"]
    f = out["form"]
    assert f["servers"] == ["ghidra", "procmon"] and f["max_steps"] == "30"
    assert f["skills"] == ["delphi-strings", "gone-skill"]
    html = out["html"]
    servers = html[html.index('id="libServers"'):html.index("</fieldset>", html.index('id="libServers"'))]
    assert '<legend class="lib-l">Servers</legend>' in servers
    assert re.findall(r'data-lib-list="libServers" value="([^"]+)"', servers) == ["ghidra", "x64dbg", "reach", "procmon"]
    assert re.search(r'value="ghidra" checked', servers) and not re.search(r'value="x64dbg" checked', servers)
    assert '<span class="mono">procmon</span> <span class="lib-tag lib-tag-off">not configured</span>' in servers
    skills = html[html.index('id="libSkills"'):]
    assert re.findall(r'data-lib-list="libSkills" value="([^"]+)"', skills) == [
        "delphi-strings", "heap-notes", "ipc-pipes", "gone-skill"]
    assert "not in the library" in skills
    assert 'id="libSteps"' in html and 'type="number" min="1" max="40" step="1"' in html and 'placeholder="25"' in html
    assert not re.search(r">\s*Model\s*<", html), "no model field"
    assert not re.search(r'id="lib[^"]*[Mm]odel', html)
    assert "No model here: a role's model is bound in Team &amp; models, never in its text." in html
    assert '<button class="btn-link" type="button" data-lib="team">Open Team &amp; models</button>' in html
    assert 'id="libName" class="field-in mono" type="text" value="protocol"' in html and "readonly" in html
    assert "Save as version 3" in html
    assert 'role="tablist"' in html and "History <span class=\"f-tab-n\">2</span>" in html


@needs_node
def test_the_skill_editor_lists_roles_and_classes_and_every_control_is_labelled():
    out = _async(r"""
serve(true);
await loadLibrary();
await libOpen("install", "skill", "delphi-strings");
out.html = libDetailHtml(_lib);
await libNew("role", "");
out.roleHtml = libDetailHtml(_lib);
""")
    for html in (out["html"], out["roleHtml"]):
        ids = re.findall(r'<(?:input|textarea|select)\b[^>]*\bid="([^"]+)"', html)
        assert ids
        for i in ids:
            assert f'for="{i}"' in html or re.search(rf'<label[^>]*><input[^>]*id="{i}"', html), i
        # Checkboxes and radios sit inside their label.
        for box in re.findall(r'<input type="(?:checkbox|radio)"[^>]*>', html):
            assert html[html.index(box) - 60:html.index(box)].rfind("<label") != -1, box
    html = out["html"]
    roles = html[html.index('id="libRoles"'):]
    assert re.findall(r'data-lib-list="libRoles" value="([^"]+)"', roles) == ["dynamic", "protocol", "recon", "static"]
    assert re.search(r'value="static" checked', roles)
    assert "None checked: every role sees it." in roles
    assert 'id="libClasses" class="field-in mono" type="text" list="libClassList" value="buffer_overflow"' in html
    assert 'id="libBodyIn"' in html and "# Delphi strings\nAnsiString has a length prefix." in html


# =========================================================================== history, diff, restore, delete
@needs_node
def test_history_lists_versions_and_the_diff_is_escaped():
    out = _async(r"""
serve(true);
await loadLibrary();
const st = _lib;
await libOpen("install", "skill", "delphi-strings", "history");
out.hist = libDetailHtml(st);
sent = [];
await libShowDiff(1);
out.diffGet = sent.map(s => s.method + " " + s.path);
out.diff = libDetailHtml(st);
// The same version again folds it away.
await libShowDiff(1);
out.closed = st.detail.diff;
out.ops = libDiff("a\nb\nc", "a\nx\nc\nd");
out.same = libDiffHtml(libDiff("a\nb", "a\nb"), "Version 1 → current (version 2)");
out.esc = libDiffHtml(libDiff("safe", "safe\n" + %PAYLOAD%), "v");
const many = Array.from({length:40}, (_, i) => "line " + i);
const changed = [...many]; changed[20] = "changed";
out.fold = libDiffHtml(libDiff(many.join("\n"), changed.join("\n")), "v");
const big = Array.from({length:2000}, (_, i) => "a" + i).join("\n"), big2 = Array.from({length:2000}, (_, i) => "b" + i).join("\n");
const ops = libDiff(big, big2);
out.big = [ops.length, ops.filter(o => o.op === "-").length, ops.filter(o => o.op === "+").length];
""".replace("%PAYLOAD%", json.dumps(PAYLOAD)))
    hist = out["hist"]
    rows = re.findall(r'<tr class="[^"]*"><td class="num mono">(\d+)', hist)
    assert rows == ["3", "2", "1"], "newest first"
    assert '3 <span class="lib-tag lib-tag-cur">current</span>' in hist
    assert '<td class="mono">bob</td>' in hist and '>2026-12-14 09:30<' in hist
    assert "<td class=\"lib-vnote\">first draft</td>" in hist and "no note" in hist
    assert f'title="{"a" * 64}">{"a" * 12}</td>' in hist
    assert hist.count('data-lib="diff"') == 2, "no compare on the current version"
    assert 'aria-label="Compare version 1 with the current one"' in hist
    assert out["diffGet"] == ["GET /api/library/install/skill/delphi-strings/versions/1"]
    diff = out["diff"]
    assert "Version 1 → current (version 3)" in diff
    assert '<tr class="lib-d-del"><td class="lib-d-n">3</td><td class="lib-d-n"></td>' in diff
    assert "ShortString is 255 bytes." in diff and "AnsiString has a length prefix." in diff
    assert 'aria-pressed="true"' in diff
    assert 'data-lib="restore" data-n="1"' in diff and "Restore this version" in diff
    assert "Saved as version 4; nothing in the history changes." in diff
    assert out["closed"] is None
    assert [(o["op"], o["a"], o["b"], o["text"]) for o in out["ops"]] == [
        (" ", 1, 1, "a"), ("-", 2, None, "b"), ("+", None, 2, "x"), (" ", 3, 3, "c"), ("+", None, 4, "d")]
    assert "no difference." in out["same"]
    esc = out["esc"]
    assert "<img" not in esc and "<script>" not in esc
    assert '<td class="lib-d-t">&quot;&gt;&lt;img src=x onerror=alert(1)&gt;&lt;script&gt;alert(2)&lt;/script&gt;</td>' in esc
    assert '+<span class="sr-only"> added</span>' in esc
    fold = out["fold"]
    assert "17 unchanged lines" in fold and "16 unchanged lines" in fold
    assert out["big"] == [4000, 2000, 2000], "past the cell budget: removed then added, never a hang"


@needs_node
def test_restore_and_delete_ask_first_and_send_the_contracts_requests():
    out = _async(r"""
serve(true);
await loadLibrary();
const st = _lib;
await libOpen("install", "skill", "delphi-strings", "history");
await libShowDiff(1);
routes["POST /api/library/install/skill/delphi-strings/restore"] = {status:200, body:{kind:"skill", scope:"install", name:"delphi-strings", version:4, sha256:SHA("f")}};
routes["DELETE /api/library/install/skill/delphi-strings"] = {status:200, body:{deleted:true}};
confirmAnswer = false; sent = [];
await libRestore(1);
await libDelete();
out.refused = sent.map(s => s.method + " " + s.path);
out.asked = confirms.slice();
confirmAnswer = true; sent = [];
await libRestore(1);
out.restore = sent.filter(s => s.method === "POST");
out.restoreNote = st.note;
out.view = st.detail.view;
sent = [];
await libDelete();
out.del = sent.filter(s => s.method === "DELETE").map(s => s.path);
out.detail = st.detail;
out.delNote = st.note;
// A refused restore stays on the history, in words.
await libOpen("install", "skill", "delphi-strings", "history");
routes["POST /api/library/install/skill/delphi-strings/restore"] = {status:409, body:{error:{code:"conflict", message:"version changed"}}};
await libRestore(2);
out.histErr = libDetailHtml(st);
""")
    assert out["refused"] == [], "nothing is sent without confirmation"
    assert out["asked"][0] == ("Restore version 1 of the install skill delphi-strings? It is saved as version 4; "
                               "every earlier version stays in the history.")
    assert out["asked"][1] == ("Delete the install skill delphi-strings? Runs stop seeing it at once. "
                               "Its 3 versions stay on disk.")
    assert out["restore"] == [{"method": "POST", "path": "/api/library/install/skill/delphi-strings/restore",
                               "body": {"version": 1, "note": "Restored from version 1"}}]
    assert out["restoreNote"] == "Restored version 1 of the skill delphi-strings as version 4."
    assert out["view"] == "history"
    assert out["del"] == ["/api/library/install/skill/delphi-strings"]
    assert out["detail"] is None
    assert out["delNote"] == "Deleted the install skill delphi-strings; its versions are kept."
    assert "Not restored." in out["histErr"] and "version changed" in out["histErr"]


@needs_node
def test_project_items_use_the_project_paths_for_reading_and_writing():
    out = _async(r"""
serve(true);
await loadLibrary();
const st = _lib;
routes["GET /api/library/project/skill/ipc-pipes?project=P1"] = {status:200, body:{kind:"skill", scope:"project", name:"ipc-pipes",
  version:2, text:'---\nname: ipc-pipes\ndescription: "x"\n---\nb\n', sha256:SHA("9"), deleted:false,
  front:{name:"ipc-pipes", description:"x", roles:["dynamic"]},
  versions:[{version:1, author:"bob", created_at:"2026-12-15T07:00:00Z", note:"", sha256:SHA("8")},
            {version:2, author:"bob", created_at:"2026-12-16T07:30:00Z", note:"", sha256:SHA("9")}]}};
routes["GET /api/library/project/skill/ipc-pipes/versions/1?project=P1"] = {status:200, body:{version:1, text:"old", author:"bob", created_at:"", note:"", sha256:SHA("8")}};
routes["POST /api/projects/P1/library/skill/ipc-pipes/restore"] = {status:200, body:{version:3}};
routes["DELETE /api/projects/P1/library/skill/ipc-pipes"] = {status:200, body:{deleted:true}};
sent = [];
await libOpen("project", "skill", "ipc-pipes");
out.html = libDetailHtml(st);
await libShowDiff(1);
await libRestore(1);
await libDelete();
out.paths = sent.filter(s => s.method !== "GET" || s.path.includes("ipc-pipes")).map(s => s.method + " " + s.path);
""")
    assert out["paths"][:2] == ["GET /api/library/project/skill/ipc-pipes?project=P1",
                                "GET /api/library/project/skill/ipc-pipes/versions/1?project=P1"]
    assert "POST /api/projects/P1/library/skill/ipc-pipes/restore" in out["paths"]
    assert "DELETE /api/projects/P1/library/skill/ipc-pipes" in out["paths"]
    assert '<span class="lib-scope" data-scope="project">project</span>' in out["html"]
    assert "this project&#39;s skill wins" in out["html"]
    assert "2 loads in this project" in out["html"]


# =========================================================================== matrix
@needs_node
def test_the_matrix_is_computed_from_both_sides():
    out = _node(r"""
const st = loaded(true);
out.mx = libMatrix(st);
out.html = libMatrixHtml(st);
const inst = loaded(false);
out.instMx = libMatrix(inst);
out.empty = libMatrixHtml({...inst, items:[]});
""")
    mx = out["mx"]
    assert mx["roles"] == ["dynamic", "protocol", "recon", "static"]
    assert mx["skills"] == ["delphi-strings", "heap-notes", "ipc-pipes"]
    c = mx["cells"]
    # delphi-strings names static; protocol lists it: both sides count.
    assert c["static"]["delphi-strings"] == "skill" and c["protocol"]["delphi-strings"] == "role"
    assert c["recon"]["delphi-strings"] == "" and c["dynamic"]["delphi-strings"] == ""
    # heap-notes names no role: every role sees it; dynamic also lists it.
    assert c["recon"]["heap-notes"] == "all" and c["dynamic"]["heap-notes"] == "role"
    # In this project ipc-pipes is the project's, which names dynamic only.
    assert c["dynamic"]["ipc-pipes"] == "skill" and c["static"]["ipc-pipes"] == ""
    # Across the install, ipc-pipes names no role.
    assert out["instMx"]["cells"]["static"]["ipc-pipes"] == "all"
    html = out["html"]
    assert '<caption class="sr-only">Skill visibility per role</caption>' in html
    assert '<th scope="row" class="lib-mx-role mono">static</th>' in html
    assert 'title="static sees delphi-strings: the skill&#39;s roles list names this role"' in html
    assert '<span class="sr-only">not visible</span>' in html
    assert "Read-only." in html and "<input" not in html and "<button" not in html
    assert "No skills yet" in out["empty"]


@needs_node
def test_a_role_that_lists_a_skill_which_also_names_it_is_both():
    out = _node(r"""
const st = loaded(true);
st.items = [...st.items, {kind:"role", scope:"project", name:"static-plus", description:"", version:1, author:"a",
  updated_at:"", servers:[], max_steps:20, skills:["delphi-strings"], shadowed:false, loadable:true}];
st.items[0] = {...st.items[0], roles:["static", "static-plus"]};
out.cells = libMatrix(st).cells;
""")
    assert out["cells"]["static-plus"]["delphi-strings"] == "both"
    assert out["cells"]["static-plus"]["heap-notes"] == "all"


# =========================================================================== fix round: errors, deleted
@needs_node
def test_listing_errors_are_listed_above_the_rows_and_unloadable_items_are_marked_and_kept_out_of_the_matrix():
    out = _node(r"""
const st = loaded(true);
out.body = libBodyHtml(st);
out.mx = libMatrix(st);
out.mxHtml = libMatrixHtml(st);
// A project item that is not loaded does not win: the install's stays in force.
st.items = st.items.map(x => x.scope === "project" && x.name === "ipc-pipes" ? {...x, loadable:false} : x);
out.mx2 = libMatrix(st).cells;
out.prec = libPrecedence(st, "project", "skill", "ipc-pipes");
out.list2 = libListHtml(st);
const clean = loaded(true); clean.errors = [];
out.clean = libBodyHtml(clean);
""")
    body = out["body"]
    i_prob, i_rows = body.index('id="libProblems"'), body.index('class="data-tbl lib-tbl"')
    assert i_prob < i_rows, "the problems come above the rows"
    assert ("<li class=\"mono\">install skill broken-skill: version 2 does not match its recorded SHA-256</li>" in body)
    assert ">Not loaded: 1 problem</h3>" in body
    row = body[body.index('data-name="broken-skill"'):]
    row = row[:row.index("</tr>")]
    assert ('<span class="lib-tag lib-tag-bad" title="A run cannot use it: see the problems listed above the rows." '
            'aria-describedby="libProblems">not loaded</span>') in row
    assert body.count(">not loaded</span>") == 1, "only the item the server could not load"
    assert "broken-skill" not in out["mx"]["skills"]
    assert "Items marked not loaded are left out" in out["mxHtml"]
    assert out["mx2"]["static"]["ipc-pipes"] == "all", "the install's ipc-pipes (no roles) applies again"
    assert out["prec"].startswith("This project's skill ipc-pipes is not loaded")
    proj = out["list2"][out["list2"].index('data-scope="project" data-kind="skill" data-name="ipc-pipes"'):]
    proj = proj[:proj.index("</tr>")]
    assert ">not loaded</span>" in proj and ">wins here</span>" not in proj
    assert 'id="libProblems"' not in out["clean"]


@needs_node
def test_shadowed_comes_from_the_listing():
    out = _node(r"""
const st = loaded(true);
out.list = libListHtml(st);
""")
    inst = out["list"][out["list"].index('data-scope="install" data-kind="skill" data-name="ipc-pipes"'):]
    inst = inst[:inst.index("</tr>")]
    assert ">overridden here</span>" in inst
    delphi = out["list"][out["list"].index('data-name="delphi-strings"'):]
    assert ">overridden here</span>" not in delphi[:delphi.index("</tr>")]


@needs_node
def test_deleted_items_are_a_collapsed_section_that_opens_history_and_restore_undeletes():
    out = _async(r"""
serve(true);
await loadLibrary();
const st = _lib;
out.list = libListHtml(st);
st.tab = "role"; out.roles = libListHtml(st); st.tab = "skill";
st.scope = "project"; out.projOnly = libListHtml(st); st.scope = "all";
const versions = [{version:3, author:"alice", created_at:"2026-12-09T10:00:00Z", note:"", sha256:SHA("a")},
                  {version:4, author:"alice", created_at:"2026-12-10T10:00:00Z", note:"x", sha256:SHA("5")}];
routes["GET /api/library/install/skill/old-notes"] = {status:200, body:{kind:"skill", scope:"install", name:"old-notes",
  version:4, sha256:SHA("5"), deleted:true, author:"alice", created_at:"", updated_at:"2026-12-11T12:00:00Z", versions,
  text:'---\nname: old-notes\ndescription: "d"\n---\nbody\n', front:{name:"old-notes", description:"d"}}};
routes["POST /api/library/install/skill/old-notes/restore"] = {status:200, body:{kind:"skill", scope:"install", name:"old-notes", version:5, sha256:SHA("6"), deleted:false}};
await libOpen("install", "skill", "old-notes", "history");
out.detail = libDetailHtml(st);
confirms = []; sent = [];
await libRestore(4);
out.asked = confirms.slice();
out.posts = sent.filter(s => s.method === "POST").map(s => [s.path, s.body]);
// A new item whose name a deleted item holds: saving continues it.
st.detail = {isNew:true, kind:"skill", scope:"install", name:"", form:{...libFormFrom("skill", "install", "old-notes", null)}};
out.nameNote = libNameNote(st, st.detail);
""")
    lst = out["list"]
    assert '<details class="lib-deleted" id="libDeleted">' in lst, "collapsed by default"
    assert "<span>Deleted</span> <span class=\"f-tab-n\">1</span>" in lst
    assert '<caption class="sr-only">Deleted skills</caption>' in lst
    assert '<th scope="row" class="mono lib-del-name">old-notes</th>' in lst
    assert ('data-lib="open-deleted" data-scope="install" data-kind="skill" data-name="old-notes" '
            'aria-label="History of the deleted skill old-notes">History</button>') in lst
    assert "gone-role" not in lst and "gone-role" in out["roles"]
    assert 'id="libDeleted"' not in out["projOnly"], "the scope filter applies"
    d = out["detail"]
    assert '<span class="lib-tag lib-tag-del">deleted</span>' in d
    assert 'data-lib="delete"' not in d and 'id="libV-edit"' not in d, "a deleted item is read and restored, not edited"
    assert ('<button id="libRestoreCur" class="btn-sm" type="button" data-lib="restore" data-n="4">') in d
    assert d.index('id="libRestoreCur"') < d.index('class="data-tbl lib-hist"'), "the restore comes before the versions"
    assert 'data-lib="diff" data-n="3"' in d, "an older version can be compared and restored instead"
    assert out["asked"] == ["Restore version 4 of the deleted install skill old-notes? It is saved as version 5; every "
                            "earlier version stays in the history. This undeletes it: runs see it again."]
    assert out["posts"] == [["/api/library/install/skill/old-notes/restore", {"version": 4, "note": "Restored from version 4"}]]
    assert out["nameNote"] == ("A deleted install skill has this name: saving adds version 5 to its history and brings it back.")


@needs_node
def test_open_library_with_a_new_kind_waits_for_the_limits():
    out = _async(r"""
serve(true);
_lib = null;
await openLibrary("role");
out.limits = !!_lib.limits;
out.isNew = _lib.detail.isNew && _lib.detail.form.kind === "role";
out.editor = libDetailHtml(_lib);
""")
    assert out["limits"] and out["isNew"]
    assert 'max="40"' in out["editor"] and "Not lead, *, single, and not the name of a role file." in out["editor"]


# =========================================================================== escaping
@needs_node
def test_every_field_is_escaped():
    out = _async(r"""
const P = %PAYLOAD%;
const st = loaded(true);
st.items = [{kind:"skill", scope:"install", name:P, description:P, version:P, author:P, updated_at:P, roles:[P], classes:[P],
             shadowed:false, loadable:true},
            {kind:"skill", scope:"project", name:P + "2", description:P, version:1, author:P, updated_at:P, roles:[P], classes:[P],
             shadowed:false, loadable:false},
            {kind:"role", scope:"project", name:P, description:P, version:1, author:P, updated_at:P, servers:[P], max_steps:3, skills:[P],
             shadowed:false, loadable:true}];
st.errors = [P];
st.deleted = [{kind:"skill", scope:"install", name:P, description:P, version:1, author:P, updated_at:P, deleted:true}];
st.limits = {...st.limits, classes:[P]};
st.usage = {items:[{kind:"skill", scope:"install", name:P, count:1, withheld_count:1}], missing:[{name:P, count:2}]};
st.roles = [{name:P, origin:"built-in", skills:[P]}];
st.servers = [P];
st.projectName = P;
st.note = P;
st.loadErrors = [{what:P, err:new ApiError(500, "x", P, "GET", "/api/library")}];
out.toolbar = libToolbarHtml(st);
out.list = libListHtml(st);
st.tab = "role"; out.roles = libListHtml(st); st.tab = "skill";
out.matrix = libMatrixHtml(st);
out.body = libBodyHtml(st);
const text = '---\nname: x\ndescription: ' + JSON.stringify(P) + '\nroles: [' + JSON.stringify(P) + ']\nclasses: [' + JSON.stringify(P) + ']\n---\n' + P;
st.detail = {scope:"install", kind:"skill", name:P, isNew:false, loading:false, view:"edit", show:true, busy:false,
  item:{kind:"skill", scope:"install", name:P, version:2, text, deleted:false, front:{name:P, description:P, roles:[P], classes:[P]}, versions:[{version:1, author:P, created_at:P, note:P, sha256:P},
    {version:2, author:P, created_at:P, note:P, sha256:P}]},
  form:null, saveError:{head:P, items:[P]}, histError:{head:P, items:[P]},
  diff:{n:1, text:P + "\nold"}};
st.detail.form = libFormFrom("skill", "install", P, st.detail.item);
out.editor = libDetailHtml(st);
st.detail.view = "history";
out.history = libDetailHtml(st);
const roleText = '---\nname: x\ndescription: "d"\nservers: [' + JSON.stringify(P) + ']\nskills: [' + JSON.stringify(P) + ']\n---\n' + P;
const roleItem = {...st.detail.item, kind:"role", text:roleText, front:{name:P, description:P, servers:[P], skills:[P], max_steps:3}};
st.detail = {...st.detail, kind:"role", view:"edit", item:roleItem, form:libFormFrom("role", "install", P, roleItem)};
out.roleEditor = libDetailHtml(st);
st.detail = {...st.detail, item:{...roleItem, deleted:true}};
out.deletedHistory = libDetailHtml(st);
st.detail = {scope:"install", kind:"skill", name:P, loading:false, loadError:new ApiError(500, "x", P, "GET", "/x")};
out.loadError = libDetailHtml(st);
out.prec = libPrecedence({...st, items:[{kind:"skill", scope:"install", name:P, version:P}]}, "project", "skill", P);
""".replace("%PAYLOAD%", json.dumps(PAYLOAD)))
    for key, html in out.items():
        if key == "prec":
            continue
        assert "<img" not in html and "<script>" not in html, key
        assert 'onerror=alert(1)"' not in html, key
        assert "&lt;img src=x onerror=alert(1)&gt;" in html or "&quot;&gt;" in html, key
    # The precedence line is text: it is escaped where it is drawn (libDetailHtml above).
    assert PAYLOAD in out["prec"]


# =========================================================================== Team & models
@needs_node
def test_team_and_models_lists_library_roles_as_rows():
    from tests.test_ui_batch24 import _node as mb_node
    out = mb_node(r"""
const lib = {roles:[...ROLES.roles,
  {name:"protocol", description:"Reverses the wire protocol.", origin:"analyst library (install)", sha256:"d".repeat(64),
   code_reading:true, bindable:true, skills:["delphi-strings"],
   binding:{provider:"openrouter", model:"anthropic/claude-sonnet-4.5", class:"cloud", fallback:null, ref:"inherit", source:"install"}}]};
const ms = {install:{role_models:{}, role_fallbacks:{}}, project:null, errors:[], warnings:[],
  lead:{provider:"openrouter", model:"anthropic/claude-sonnet-4.5", class:"cloud", source:"install"},
  roles:[...lib.roles, {name:"client-proto", description:"This project's own.", origin:"analyst library (project)",
    sha256:"e".repeat(64), code_reading:false, bindable:true, skills:[],
    binding:{provider:"openrouter", model:"anthropic/claude-sonnet-4.5", class:"cloud", fallback:null, ref:"inherit", source:"install"}}]};
const st = loaded(ms, SETTINGS, lib);
out.keys = st.keys;
const v = mbView(st);
out.protocol = mbRowHtml(st, v, "protocol", st.keys.indexOf("protocol"), {});
out.client = mbRowHtml(st, v, "client-proto", st.keys.indexOf("client-proto"), {});
out.recon = mbRowHtml(st, v, "recon", st.keys.indexOf("recon"), {});
st.install.rows["client-proto"].provider = "openrouter";
st.install.rows["client-proto"].model = "anthropic/claude-haiku-4.5";
out.body = mbInstallBody(st);
""")
    assert out["keys"] == ["lead", "*", "recon", "static", "protocol", "client-proto"]
    assert '<span class="mb-origin">analyst library (install)</span>' in out["protocol"]
    assert '<span class="mb-reads">reads code</span>' in out["protocol"]
    assert '<label class="sr-only" for="mbM4">Model for protocol</label>' in out["protocol"]
    assert '<span class="mb-origin">analyst library (project)</span>' in out["client"]
    assert "not installed" not in out["client"]
    assert "mb-origin" not in out["recon"], "a built-in role carries no origin tag"
    assert out["body"]["role_models"] == {"client-proto": "openrouter:anthropic/claude-haiku-4.5"}


# =========================================================================== CSP, tokens, owner rules
def test_the_library_keeps_to_the_csp_the_tokens_and_the_owner_rules():
    section = APP[APP.index("/* ---------- library (batch 26)"):APP.index("/* ---------- settings (batch 27)")]
    assert not re.search(r"""\sstyle\s*=\s*["'\\$]""", section)
    assert not re.search(r"""\son[a-z]+\s*=\s*["'\\]""", section)
    assert "typeof" not in section, "no typeof guards for same-file symbols"
    assert not re.search(r"esc\((?:[^()]|\([^()]*\))*\)\.slice\(", section)
    view = HTML[HTML.index('<section id="view-library"'):HTML.index("</section>", HTML.index('<section id="view-library"'))]
    assert "style=" not in view and not re.search(r"\son[a-z]+=", view)
    for token in ("--diff-add:", "--diff-del:", "--vis-yes:"):
        assert token in CSS
    for rule in (".lib-grid{", ".lib-count.over{", ".lib-d-add{", ".lib-d-del{", ".lib-mx-tag[data-why=\"all\"]{",
                 ".lib-scope[data-scope=\"project\"]{", ".lib-prec:empty{"):
        assert rule in CSS, rule


def test_the_library_text_is_english():
    from tests.test_localization_a11y import _IT_WORD
    section = APP[APP.index("/* ---------- library (batch 26)"):APP.index("/* ---------- settings (batch 27)")]
    strings = re.findall(r'"((?:[^"\\\n]|\\.){12,})"|`([^`]{12,})`', section)
    words = " ".join(a or b for a, b in strings)
    assert not _IT_WORD.search(words), _IT_WORD.search(words)
