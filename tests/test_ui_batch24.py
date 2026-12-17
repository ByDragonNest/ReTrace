"""Batch 24 SPA: a model per role (ADR 0009, owner decisions D1-D4), the "Team & models" screen.

What has to hold:
- One row for the lead, one for `*` (the default) and one per role from GET /api/roles. Each row
  edits a reference (provider inherit/local/anthropic/openrouter plus a model name bounded like the
  server's grammar, `^[A-Za-z0-9._:/@+-]{1,120}$`), shows the class badge (local, lab, cloud) the
  server decided, a fallback editor and the "reads code" flag.
- A fallback is offered only in the same family as the model it backs (local with local, cloud with
  cloud); a change of model that would leave a fallback of the other family drops it and says so.
- The Install tab saves through POST /api/settings with `role_models` and `role_fallbacks`; the
  Project tab through PUT /api/projects/{pid}/model_settings, whose body replaces the whole
  override: only the fields the project sets, and {"clear": true} when it sets none or "Clear
  override" is pressed. The project tab says which values come from the install
  and which from the project.
- The server's warnings and errors are shown as the server wrote them; a 422 lists each message.
- The classes come from what the server resolved: model_settings' `lead` and `roles`, and
  GET /api/roles; a class it did not decide is marked provisional.
- The model chip in the top bar says "<profile> · <lead's model>" and "project" when the project
  overrides the install; it opens the screen. Before any model call the cost badge stays hidden,
  so the two never name the same thing twice.
- A role block shows the class it ran in and "fallback used" when a usage row carries
  `fallback_from`.
- Everything is escaped, every input labelled, nothing inline (CSP).

The JavaScript runs in node against stubbed fetch answers shaped like the batch 24 contract.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.test_batch24_role_models import env  # noqa: F401 - a fixture: real role reports

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "reforge" / "web"
APP = (WEB / "app.js").read_text(encoding="utf-8")
CSS = (WEB / "styles.css").read_text(encoding="utf-8")
HTML = (WEB / "index.html").read_text(encoding="utf-8")
PALETTE = (WEB / "palette.js").read_text(encoding="utf-8")
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")

#: Markup a role file, a stored setting, the server or a model can put in any field.
PAYLOAD = '"><img src=x onerror=alert(1)><script>alert(2)</script>'


def _block(start: str) -> str:
    i = APP.index(start)
    if start.startswith(("function", "async function", "class")):
        return APP[i:APP.index("\n}\n", i) + 3]
    return APP[i:APP.index(";\n", i) + 2]


#: The whole Team & models section, without the event wiring at its end (it needs a real DOM).
_MB = APP[APP.index("/* ---------- team & models"):APP.index("/* Team & models wiring:")]

_BASE = "\n".join(_block(s) for s in (
    "const ESC_MAP", "const esc =", "function icon(", "class ApiError", "async function api(",
    "function apiAnnounces(", "function apiStatusLine(", "function apiErrorText(",
    "function apiErrorHtml(", "const USAGE_PROVIDER", "function usageName(", "function usageWho(",
    "function usageNum(", "function usageFallbackFrom(", "const RUN_CLASSES", "function runBinding(",
)) + "\n" + _MB

_HARNESS = r"""
const apiProblem = (e) => e;
let sessionId = "P1", usageConfigured = {provider:"openrouter", model:"anthropic/claude-sonnet-4.5"};
let routes = {}, sent = [], confirmAnswer = true, chipRenders = 0;
function confirm(){ return confirmAnswer; }
async function fetch(path, init){
  const method = ((init && init.method) || "GET").toUpperCase();
  sent.push({method, path, body: init && init.body ? JSON.parse(init.body) : null});
  const a = routes[method + " " + path] || {status: 404, body: ""};
  const body = typeof a.body === "string" ? a.body : JSON.stringify(a.body);
  return {ok: a.status >= 200 && a.status < 300, status: a.status, statusText: a.statusText || "",
          text: async () => body};
}
class Headers { constructor(){ this.h = {}; } has(k){ return k in this.h; } set(k, v){ this.h[k] = v; } }
function el(id){
  return {id, value:"", hidden:true, innerHTML:"", textContent:"", title:"", disabled:false, attrs:{},
          setAttribute(k, v){ this.attrs[k] = String(v); }, removeAttribute(k){ delete this.attrs[k]; },
          focus(){ document.activeElement = this; }, style:{}};
}
const els = {};
for(const id of ["mbBody", "mbFoot", "teamModelsModal", "activeProj", "modelChip", "costBadge"]) els[id] = el(id);
els.activeProj.textContent = "Sample assessment";
const document = {activeElement:null, body:{style:{}}, getElementById(id){ return els[id] || null; }};
function $(sel){ return sel.startsWith("#") ? (els[sel.slice(1)] || null) : null; }
function renderCostBadge(){ chipRenders++; }
function runRepaintAll(){}

const ROLES = {roles:[
  {name:"recon", description:"Maps the attack surface.", origin:"built-in", sha256:"a".repeat(64), code_reading:false,
   binding:{provider:"openrouter", model:"anthropic/claude-sonnet-4.5", class:"cloud", fallback:null, ref:"inherit", source:"install"}},
  {name:"static", description:"Decompiles functions.", origin:"built-in", sha256:"b".repeat(64), code_reading:true,
   binding:{provider:"local", model:"qwen3:8b", class:"lab", fallback:{provider:"local", model:"qwen3:4b", class:"lab"},
            ref:"local:qwen3:8b", source:"install"}},
]};
const SETTINGS = {provider_resolved:"openrouter", openrouter_model:"anthropic/claude-sonnet-4.5",
  operating_profile:"hybrid", role_models:{static:"local:qwen3:8b"}, role_fallbacks:{static:"local:qwen3:4b"}};
function loaded(ms, settings, roles){
  const st = mbFresh(ms === undefined ? null : "P1", "Sample assessment", ms === undefined ? "install" : "project");
  st.loading = false;
  return mbFromLoaded(st, settings || SETTINGS, roles || ROLES, ms || null);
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


# =========================================================================== editors and bounds
@needs_node
def test_the_model_field_is_bounded_like_the_servers_grammar():
    out = _node(r"""
out.ok = mbModelError("local", "qwen3:8b");
out.slash = mbModelError("openrouter", "anthropic/claude-sonnet-4.5");
out.at = mbModelError("anthropic", "claude-sonnet-4-5@20250929");
out.max = mbModelError("local", "m".repeat(120));
out.long = mbModelError("local", "m".repeat(121));
out.empty = mbModelError("anthropic", "   ");
out.space = mbModelError("local", "qwen3 8b");
out.markup = mbModelError("local", "<b>x</b>");
out.inherit = mbModelError("inherit", "");
out.parse = ["inherit", "", "local:qwen3:8b", "openrouter:anthropic/claude-sonnet-4.5", "anthropic:", "acme:m",
  "local:" + "m".repeat(121), "local:a b", "nonsense"].map(mbParse);
out.ref = [mbRef("local", " qwen3:8b "), mbRef("inherit", "x"), mbRef("anthropic", "claude-sonnet-4-5")];
""")
    assert out["ok"] == out["slash"] == out["at"] == out["max"] == out["inherit"] == ""
    assert "120" in out["long"] and "121" in out["long"]
    assert out["empty"] == "Enter the model name."
    assert "no spaces" in out["space"] and out["markup"]
    assert out["parse"] == [{"provider": "inherit", "model": ""}, {"provider": "inherit", "model": ""},
                            {"provider": "local", "model": "qwen3:8b"},
                            {"provider": "openrouter", "model": "anthropic/claude-sonnet-4.5"},
                            None, None, None, None, None]
    assert out["ref"] == ["local:qwen3:8b", "inherit", "anthropic:claude-sonnet-4-5"]


@needs_node
def test_one_row_each_for_lead_default_and_every_role_with_labelled_bounded_inputs():
    out = _node(r"""
const st = loaded();
out.keys = st.keys;
out.html = mbBodyHtml(st);
out.foot = mbFootHtml(st);
""")
    assert out["keys"] == ["lead", "*", "recon", "static"]
    html = out["html"]
    assert html.count('<tr data-mb-row="') == 4
    # Every select and text input has a label naming the row; text inputs carry the grammar's bound.
    ids = re.findall(r'<(?:select|input)[^>]*\bid="(mbF?[PM]\d+)"', html)
    assert len(ids) == 16
    for i in ids:
        assert f'<label class="sr-only" for="{i}">' in html, i
    assert html.count('maxlength="120"') == 8
    assert 'for="mbM0">Model for lead<' in html and 'for="mbFP1">Fallback provider for * (default)<' in html
    assert 'aria-describedby="mbME2"' in html and 'id="mbME2"' in html
    # The roles' own flags and the server's class: static reads code and runs in the lab.
    static = html[html.index('data-mb-row="3"'):]
    assert '<span class="mb-reads">reads code</span>' in static
    assert 'data-class="lab"' in static and "decided by the server" in static
    recon = html[html.index('data-mb-row="2"'):html.index('data-mb-row="3"')]
    assert '<span class="mb-na">no</span>' in recon
    # recon inherits: its model field is disabled and says what it inherits.
    assert re.search(r'id="mbM2"[^>]*placeholder="anthropic/claude-sonnet-4\.5"[^>]*disabled', recon)
    assert "via install" in recon
    # The owner's rules, in plain words, on the screen.
    for words in ("all local or all cloud", "each role may use a different model",
                  "fallback stays in the same family", "16 GB"):
        assert words in html
    assert 'role="tablist"' in html and 'aria-controls="mbPanel"' in html and 'role="tabpanel"' in html
    assert 'id="mbPersist"' in out["foot"] and "Save for the install" in out["foot"]


@needs_node
def test_a_class_before_the_server_decides_is_marked_provisional():
    out = _node(r"""
out.cloud = mbClass("anthropic", "claude-sonnet-4-5", null);
out.local = mbClass("local", "qwen3:8b", null);
out.server = mbClass("local", "qwen3:8b", {provider:"local", model:"qwen3:8b", class:"lab"});
out.other = mbClass("local", "qwen3:14b", {provider:"local", model:"qwen3:8b", class:"lab"});
out.none = mbClass("none", "", null);
out.html = mbClassHtml(out.local);
""")
    assert out["cloud"]["cls"] == "cloud" and out["cloud"]["sure"] is False
    assert out["local"]["text"] == "local or lab" and out["local"]["sure"] is False
    assert out["server"] == {"cls": "lab", "text": "lab", "sure": True,
                             "title": "lab: decided by the server from the endpoint."}
    assert out["other"]["sure"] is False, "the server's class is for the model it named"
    assert out["none"]["text"] == "no model"
    assert 'class="egress-badge unsure"' in out["html"] and 'data-class="local"' in out["html"]


# =========================================================================== same-family fallbacks
@needs_node
def test_only_same_family_fallbacks_are_offered():
    out = _node(r"""
out.local = mbFallbackOptions("local");
out.cloud = mbFallbackOptions("cloud");
out.none = mbFallbackOptions("");
out.kept = mbFallbackOptions("cloud", "local");
const st = loaded();
const v = mbView(st), errs = {};
const opts = (html, id) => [...html.split(`id="${id}"`)[1].split("</select>")[0].matchAll(/value="([^"]+)"/g)].map(m => m[1]);
out.staticFb = opts(mbRowHtml(st, v, "static", 3, errs), "mbFP3");     // local:qwen3:8b
out.reconFb = opts(mbRowHtml(st, v, "recon", 2, errs), "mbFP2");       // inherits OpenRouter
""")
    assert out["local"] == ["none", "local"]
    assert out["cloud"] == ["none", "anthropic", "openrouter"]
    assert out["none"] == ["none"]
    assert out["kept"] == ["none", "anthropic", "openrouter", "local"], "a stored mismatch stays visible"
    assert out["staticFb"] == ["none", "local"]
    assert out["reconFb"] == ["none", "anthropic", "openrouter"]


@needs_node
def test_a_model_change_drops_a_fallback_of_the_other_family_and_says_so():
    out = _node(r"""
const st = loaded();
const i = st.keys.indexOf("static");
mbSetProvider(st, i, "anthropic");
st.install.rows.static.model = "claude-sonnet-4-5";
out.row = st.install.rows.static;
out.note = st.dropped.static;
out.html = mbRowHtml(st, mbView(st), "static", i, {});
// The default changes family: every inheriting row's fallback is checked too.
const st2 = loaded(undefined, {...SETTINGS, role_models:{}, role_fallbacks:{recon:"anthropic:claude-sonnet-4-5"}});
mbSetProvider(st2, st2.keys.indexOf("*"), "local");
out.recon = st2.install.rows.recon.fb;
out.reconNote = st2.dropped.recon;
""")
    assert out["row"]["fb"] == "none" and out["row"]["fbModel"] == ""
    assert out["note"] == "Fallback local:qwen3:4b removed: it was local and the model is now cloud."
    assert "removed: it was local" in out["html"]
    assert out["recon"] == "none" and "it was cloud and the model is now local" in out["reconNote"]


@needs_node
def test_the_checks_before_saving_state_the_owners_rules():
    out = _node(r"""
const st = loaded();
st.installProfile = "frontier";
out.mixed = mbChecks(st);                         // static local, the rest cloud
st.installProfile = "hybrid";
out.hybrid = mbChecks(st);
st.installProfile = "local_only";
out.localOnly = mbChecks(st);
st.installProfile = "frontier";
st.install.rows.static.provider = "openrouter"; st.install.rows.static.model = "x/y";
out.crossFb = mbChecks(st);
""")
    assert len(out["mixed"]) == 1 and out["mixed"][0].startswith("Outside hybrid a run is all local or all cloud.")
    assert "Local: static, static fallback." in out["mixed"][0]
    assert out["hybrid"] == []
    assert out["localOnly"][0].startswith("The local_only profile refuses a cloud model: lead, * (default), recon")
    assert any("The fallback of static is local but its model is cloud" in c for c in out["crossFb"])


# =========================================================================== request bodies
@needs_node
def test_the_install_tab_posts_role_models_and_role_fallbacks():
    out = _async(r"""
routes["GET /api/settings"] = {status:200, body:SETTINGS};
routes["GET /api/roles"] = {status:200, body:ROLES};
routes["GET /api/projects/P1/model_settings"] = {status:404, body:{detail:"Not Found"}};
routes["POST /api/settings"] = {status:200, body:{...SETTINGS, warnings:["static and lead: two local models on 127.0.0.1; each switch reloads a model on this machine."]}};
sessionId = null;
await openTeamModels("install");
const st = _mb;
out.before = mbInstallBody(st);
st.install.rows.lead = {provider:"local", model:"qwen3:8b", fb:"local", fbModel:"qwen3:4b", unread:[]};
st.install.rows.recon.provider = "inherit";
st.install.persist = true;
sent = [];
await mbSave();
out.sent = sent;
out.note = st.note;
out.html = els.mbBody.innerHTML;
""")
    assert out["before"] == {"role_models": {"static": "local:qwen3:8b"},
                             "role_fallbacks": {"static": "local:qwen3:4b"}, "persist": False}
    post = out["sent"][0]
    assert post["method"] == "POST" and post["path"] == "/api/settings"
    assert post["body"] == {"role_models": {"lead": "local:qwen3:8b", "static": "local:qwen3:8b"},
                            "role_fallbacks": {"lead": "local:qwen3:4b", "static": "local:qwen3:4b"},
                            "persist": True}
    assert out["note"] == "Saved for the install and in the settings file."
    assert "each switch reloads a model on this machine" in out["html"], "the memory note is shown"


@needs_node
def test_a_field_error_is_shown_and_nothing_is_sent():
    out = _async(r"""
routes["GET /api/settings"] = {status:200, body:SETTINGS};
routes["GET /api/roles"] = {status:200, body:ROLES};
sessionId = null;
await openTeamModels("install");
_mb.install.rows.lead = {provider:"anthropic", model:"claude sonnet", fb:"anthropic", fbModel:"", unread:[]};
sent = [];
await mbSave();
out.sent = sent;
out.html = els.mbBody.innerHTML;
""")
    assert out["sent"] == []
    assert re.search(r'id="mbM0"[^>]*aria-invalid="true"', out["html"])
    assert re.search(r'id="mbFM0"[^>]*aria-invalid="true"', out["html"])
    assert "no spaces" in out["html"] and "Enter the model name." in out["html"]


_MS = r"""
const MS = {install:{operating_profile:"hybrid", role_models:{static:"local:qwen3:8b"}, role_fallbacks:{static:"local:qwen3:4b"}},
  project:{operating_profile:"local_only", role_models:{lead:"local:qwen3:8b"}},
  effective:{profile:"local_only", role_models:{lead:"local:qwen3:8b"}, role_fallbacks:{static:"local:qwen3:4b"},
    source:{profile:"project", role_models:"project", role_fallbacks:"install"}},
  warnings:["static: the role will not see decompiler or disassembly output"], errors:[]};
routes["GET /api/settings"] = {status:200, body:SETTINGS};
routes["GET /api/roles"] = {status:200, body:ROLES};
routes["GET /api/projects/P1/model_settings"] = {status:200, body:MS};
"""


@needs_node
def test_the_project_tab_says_where_each_value_comes_from_and_puts_what_the_project_sets():
    out = _async(_MS + r"""
await openTeamModels("project");
const st = _mb;
out.tab = st.tab;
out.html = els.mbBody.innerHTML;
out.foot = els.mbFoot.innerHTML;
out.body0 = mbProjectBody(st);
// The project now takes its fallbacks too, and its profile back from the install.
st.project.ownFallbacks = true;
st.project.rows.lead.fb = "local"; st.project.rows.lead.fbModel = "qwen3:4b";
st.project.profile = "";
routes["PUT /api/projects/P1/model_settings"] = {status:200, body:{...MS, warnings:[], project:{role_models:{lead:"local:qwen3:8b"}}}};
sent = [];
await mbSave();
out.put = sent[0];
out.note = st.note;
""")
    assert out["tab"] == "project"
    html = out["html"]
    assert 'id="mbOverride" checked' in html
    assert "In force now" in html and "as the server holds it" in html
    # Per cell: the lead's model from the project, its fallback from the install.
    lead = html[html.index('data-mb-row="0"'):html.index('data-mb-row="1"')]
    assert lead.index('mb-src-project">project<') < lead.index('mb-src-install">install<')
    assert re.search(r'name="mbOwnModels" value="project" checked', html)
    assert re.search(r'name="mbOwnFallbacks" value="install" checked', html)
    assert '<option value="local_only" selected>' in html
    assert "Clear override" in html and 'id="mbClear" class="btn-sm" type="button">' in html
    assert "Save for this project" in out["foot"] and "mbPersist" not in out["foot"]
    assert out["body0"] == {"operating_profile": "local_only", "role_models": {"lead": "local:qwen3:8b"}}
    put = out["put"]
    assert put["method"] == "PUT" and put["path"] == "/api/projects/P1/model_settings"
    # The body replaces the whole override: the profile, back to the install's, is not sent.
    assert put["body"] == {"role_models": {"lead": "local:qwen3:8b"},
                           "role_fallbacks": {"lead": "local:qwen3:4b",
                                              "static": "local:qwen3:4b"}}
    assert out["note"] == "Saved for this project."


@needs_node
def test_turning_the_override_on_starts_from_the_install_and_off_clears_it():
    out = _node(r"""
const st = loaded({install:{role_models:{}, role_fallbacks:{}}, project:null,
  effective:{profile:"hybrid", role_models:{}, role_fallbacks:{}, source:{profile:"install", role_models:"install", role_fallbacks:"install"}},
  warnings:[], errors:[]});
out.none = mbProjectBody(st);
st.project.override = true;
out.onlyOn = mbProjectBody(st);                     // nothing the project sets: nothing to send
st.project.profile = "local_only";
out.profile = mbProjectBody(st);
const had = loaded({install:{}, project:{role_models:{lead:"local:q"}}, effective:{}, warnings:[], errors:[]});
had.project.override = false;
out.off = mbProjectBody(had);
""")
    assert out["none"] is None and out["onlyOn"] is None
    assert out["profile"] == {"operating_profile": "local_only"}
    assert out["off"] == {"clear": True}


@needs_node
def test_clear_override_sends_clear_and_asks_first():
    out = _async(_MS + r"""
await openTeamModels("project");
routes["PUT /api/projects/P1/model_settings"] = {status:200, body:{...MS, project:null,
  effective:{...MS.effective, profile:"hybrid", source:{profile:"install", role_models:"install", role_fallbacks:"install"}}}};
confirmAnswer = false; sent = [];
await mbClearOverride();
out.declined = sent.length;
confirmAnswer = true;
await mbClearOverride();
out.put = sent.find(s => s.method === "PUT");
out.note = _mb.note;
out.override = _mb.project.override;
""")
    assert out["declined"] == 0
    assert out["put"] == {"method": "PUT", "path": "/api/projects/P1/model_settings", "body": {"clear": True}}
    assert out["note"] == "Override cleared: this project follows the install."


# =========================================================================== warnings, errors, 422
@needs_node
def test_a_422_lists_each_message_and_keeps_the_form():
    out = _async(_MS + r"""
await openTeamModels("project");
routes["PUT /api/projects/P1/model_settings"] = {status:422, body:{detail:[
  "Outside hybrid a run is all local or all cloud: lead is local, static is cloud.",
  "static: a fallback must be in the same family as its primary. " + PAY]}};
_mb.project.rows.lead.model = "qwen3:14b";
await mbSave();
out.html = els.mbBody.innerHTML;
out.err = _mb.saveError;
out.kept = _mb.project.rows.lead.model;
// The install route: a broken binding is a 422 with its list, anything else a 400 sentence.
mbShowTab("install");
routes["POST /api/settings"] = {status:422, body:{error:{code:"invalid_model_settings", message:"a; b"},
  detail:["lead: a cloud reference under local_only", "static: the fallback crosses families"]}};
await mbSave();
out.e422 = _mb.saveError;
out.installHtml = els.mbBody.innerHTML;
routes["POST /api/settings"] = {status:400, body:{detail:"invalid settings: max_agent_steps: must be >= 0"}};
await mbSave();
out.e400 = _mb.saveError;
routes["POST /api/settings"] = {status:403, body:{error:{code:"forbidden", message:"settings:write required"}}};
await mbSave();
out.e403 = _mb.saveError;
""".replace("PAY", json.dumps(PAYLOAD)))
    assert out["err"]["head"] == "Not saved: the server refused it."
    assert len(out["err"]["items"]) == 2
    html = out["html"]
    box = html[html.index('id="mbSaveErr"'):]
    assert 'role="alert"' in html[html.index('<div class="mb-msgs mb-err" id="mbSaveErr"'):][:80]
    assert box.count("<li>") >= 2 and "lead is local, static is cloud." in box
    assert "<img" not in html and "&lt;img src=x" in html
    assert out["kept"] == "qwen3:14b", "the analyst's edit survives the refusal"
    assert out["e422"] == {"tab": "install", "head": "Not saved: the server refused it.",
                           "items": ["lead: a cloud reference under local_only",
                                     "static: the fallback crosses families"]}
    assert "<li>lead: a cloud reference under local_only</li>" in out["installHtml"]
    assert out["e400"]["items"] == ["invalid settings: max_agent_steps: must be >= 0"]
    assert out["e403"]["items"] == ["Your role cannot change model settings (settings:write)."]


@needs_node
def test_the_servers_warnings_and_errors_are_shown_escaped():
    out = _node(r"""
const st = loaded({install:{}, project:null, effective:{profile:"hybrid"},
  warnings:["static: the role will not see decompiler or disassembly output", PAY, {msg:"object " + PAY}],
  errors:["stored role_models could not be read " + PAY]});
st.tab = "project";
out.project = mbBodyHtml(st);
st.tab = "install";
out.install = mbBodyHtml(st);
""".replace("PAY", json.dumps(PAYLOAD)))
    for html in (out["project"], out["install"]):    # no override: the install's messages too
        assert "The server warns" in html and "The server reports these errors" in html
        assert "the role will not see decompiler or disassembly output" in html
        assert "<img" not in html and "<script>" not in html and "&lt;script&gt;" in html
        assert "object &quot;&gt;&lt;img" in html


@needs_node
def test_the_hybrid_code_reading_warning_is_on_the_row():
    out = _node(r"""
const st = loaded(undefined, {...SETTINGS, role_models:{}, role_fallbacks:{}});   // static inherits cloud
out.hybrid = mbRowHtml(st, mbView(st), "static", 3, {});
st.installProfile = "frontier";
out.frontier = mbRowHtml(st, mbView(st), "static", 3, {});
out.recon = (st.installProfile = "hybrid", mbRowHtml(st, mbView(st), "recon", 2, {}));
""")
    assert "will not see decompiler or disassembly output" in out["hybrid"]
    assert '<span class="mb-flag">no code</span>' in out["hybrid"]
    assert "decompiler" not in out["frontier"] and "decompiler" not in out["recon"]


# =========================================================================== the chip
@needs_node
def test_the_chip_names_the_profile_and_the_leads_model():
    out = _node(r"""
const cfgOr = {provider:"openrouter", model:"anthropic/claude-sonnet-4.5"};
const cfgLocal = {provider:"local", model:"qwen3:8b"};
out.cloud = mbChipParts({effective:{profile:"frontier", role_models:{}}, project:null}, cfgOr, "");
out.local = mbChipParts({effective:{profile:"local_only", role_models:{"*":"local:qwen3:8b"}}, project:null}, cfgOr, "");
out.bound = mbChipParts({effective:{profile:"hybrid", role_models:{lead:"anthropic:claude-sonnet-4-5"}},
  project:{role_models:{lead:"anthropic:claude-sonnet-4-5"}}}, cfgLocal, "");
out.noProject = mbChipParts(null, cfgLocal, "local_only");
out.offline = mbChipParts({effective:{profile:"offline_deterministic"}}, {provider:"none", model:""}, "");
out.none = mbChipParts(null, {provider:"none", model:""}, "frontier");
out.hidden = mbChipParts(null, {provider:"", model:""}, "");
out.dirty = mbChipParts({effective:{profile:"frontier", role_models:{lead:"local:" + "q"}}}, {provider:"openrouter", model:PAY}, "");
out.dirty2 = mbChipParts(null, {provider:"openrouter", model:PAY}, "frontier");
mbChipState = {pid:"P1", ms:{effective:{profile:"frontier", role_models:{}}, project:{operating_profile:"frontier"}}};
renderModelChip();
out.chip = {html:els.modelChip.innerHTML, label:els.modelChip.attrs["aria-label"], hidden:els.modelChip.hidden,
  title:els.modelChip.title};
""".replace("PAY", json.dumps(PAYLOAD)))
    assert out["cloud"]["text"] == "cloud · anthropic/claude-sonnet-4.5" and not out["cloud"]["override"]
    assert out["local"]["text"] == "local · qwen3:8b"
    assert "from the default (*)" in out["local"]["title"]
    assert out["bound"]["text"] == "hybrid · claude-sonnet-4-5 · project" and out["bound"]["override"]
    assert "This project overrides the install's model settings." in out["bound"]["title"]
    assert out["noProject"]["text"] == "local · qwen3:8b"
    assert out["offline"]["text"] == "offline · no model"
    assert out["none"]["text"] == "cloud · no model"
    assert out["hidden"]["hidden"] is True
    assert out["dirty"]["text"] == "cloud · q"
    assert "<" not in out["dirty2"]["text"] and '"' not in out["dirty2"]["text"]
    chip = out["chip"]
    assert chip["hidden"] is False
    assert chip["html"] == ('<span class="mb-chip-prof" data-profile="frontier">cloud</span>'
                            '<span class="mb-chip-model">anthropic/claude-sonnet-4.5</span>'
                            '<span class="mb-chip-ovr">project</span>')
    assert chip["label"].startswith("Team and models. Profile frontier") and "project override active" in chip["label"]
    assert chip["title"].endswith("Open Team & models")


def test_the_chip_and_the_screen_are_wired():
    chip = re.search(r'<button id="modelChip"[^>]*>', HTML).group(0)
    assert 'aria-controls="teamModelsModal"' in chip and 'aria-haspopup="dialog"' in chip
    assert 'aria-label="Team and models"' in chip and 'type="button"' in chip
    # Next to the cost badge, and not the cost badge.
    assert HTML.index('id="modelChip"') < HTML.index('id="costBadge"')
    assert 'class="mb-chip"' in chip and "cost-badge" not in chip
    modal = HTML[HTML.index('<div id="teamModelsModal"'):]
    modal = modal[:modal.index("<div id=\"palette\"")]
    assert 'role="dialog" aria-modal="true" aria-labelledby="teamModelsTitle"' in modal
    assert 'id="closeTeamModels" class="x" type="button" aria-label="Close"' in modal
    # Settings is a view since batch 27: its sub-navigation and its Team & models section open it.
    settings = HTML[HTML.index('<section id="view-settings"'):HTML.index('<div id="setBar"')]
    assert 'id="openTeamModels"' in settings and "Team &amp; models" in settings
    assert 'data-set-link="team"' in settings and 'aria-controls="teamModelsModal"' in settings
    assert 'label: "Open Team & models"' in PALETTE and 'openTeamModels(sessionId ? "project" : "install")' in PALETTE
    wiring = APP[APP.index("/* Team & models wiring:"):]
    wiring = wiring[:wiring.index("\n}\n")]
    assert 'openTeamModels(sessionId ? "project" : "install")' in wiring
    assert '$("#openTeamModels")' in wiring and "closeModal(modal)" in wiring
    assert "ArrowLeft" in wiring and "ArrowRight" in wiring
    # Refreshed when a project opens, when none is, and when the install's model changes.
    opened = _block("async function openProject(")
    assert "refreshModelChip(id)" in opened
    assert "refreshModelChip(null)" in _block("function deselectProject(")
    assert "renderModelChip()" in _block("function renderModel(")
    # Before any call the cost badge would name the configured model: the chip already does.
    badge = _block("function renderCostBadge(")
    assert '!usageNum(usageLast.calls) && chip && !chip.hidden' in badge


@needs_node
def test_the_cost_badge_waits_for_a_call_while_the_chip_shows_the_model():
    base = "\n".join(_block(s) for s in (
        "const ESC_MAP", "const esc =", "function fmtUsd(", "const USAGE_PROVIDER", "function usageName(",
        "function usageWho(", "function usageNum(", "function usageCalls(", "function usageModelsText(",
        "function usageCostText(", "function costBadgeParts(", "function renderCostBadge(",
    ))
    script = base + r"""
const badge = {hidden:true, innerHTML:"", title:""}, chip = {hidden:false};
const $ = (s) => s === "#costBadge" ? badge : s === "#modelChip" ? chip : null;
function usagePanelHtml(){ return ""; }
let usageConfigured = {provider:"local", model:"qwen3:8b"}, usageLast = {};
const out = {};
renderCostBadge(); out.noCalls = badge.hidden;
chip.hidden = true; renderCostBadge(); out.noChip = [badge.hidden, badge.innerHTML];
chip.hidden = false; usageLast = {calls:2, estimated_cost_usd:null, local_calls:2, models:[{provider:"local", model:"qwen3:8b", calls:2}],
  latest:{provider:"local", model:"qwen3:8b"}};
renderCostBadge(); out.calls = [badge.hidden, badge.innerHTML];
process.stdout.write(JSON.stringify(out));
"""
    res = subprocess.run([NODE, "-e", script], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    out = json.loads(res.stdout)
    assert out["noCalls"] is True
    assert out["noChip"][0] is False and "local · qwen3:8b" in out["noChip"][1], "batch 23 unchanged without the chip"
    assert out["calls"][0] is False and "2 calls, not priced" in out["calls"][1]


# =========================================================================== role blocks
def _real_role_reports(env):
    """Two `role_end` reports as `team.run_role` writes them (a scripted team turn, no model):
    a role on a declared lab host, and a role whose model timed out and whose fallback of the
    same family answered."""
    import httpx

    from reforge import config as _config
    from tests.test_batch24_role_models import LOCAL, Fake, _clients, _session, _turn
    env.setattr(_config, "LOCAL_BASE_URL", "http://gpu.lab.internal:11434/v1")
    env.setattr(_config, "LOCAL_MODEL_HOSTS", ["gpu.lab.internal"])
    lead = Fake("local", LOCAL, {"lead": [
        {"call": "delegate", "args": {"role": "static", "task": "Read FUN_00401000."}}]})
    primary = Fake("local", "qwen3:14b", fail=[httpx.ReadTimeout("slow")])
    backup = Fake("local", "qwen3:4b", {"role:static": [{"say": "Nothing found."}]})
    _clients(env, lead, primary, backup)
    s = _session(role_models={"static": "local:qwen3:14b"},
                 role_fallbacks={"static": "local:qwen3:4b"})
    _turn(s)
    fired = s.role_reports[-1]
    lead2 = Fake("local", LOCAL, {"lead": [
        {"call": "delegate", "args": {"role": "recon", "task": "Map the imports."}}]})
    recon = Fake("local", "qwen3:14b", {"role:recon": [{"say": "Imports mapped."}]})
    _clients(env, lead2, recon)
    s = _session(role_models={"recon": "local:qwen3:14b"})
    _turn(s)
    return json.loads(json.dumps(fired, default=str)), json.loads(json.dumps(s.role_reports[-1],
                                                                             default=str))


@needs_node
def test_a_role_block_shows_its_class_and_a_fallback(env):
    """Built from real `role_end` reports (`model_binding`, `fallback_calls`), not from a shape
    the UI guessed."""
    fired, lab = _real_role_reports(env)
    assert fired["fallback_calls"] == 1 and fired["model_binding"]["class"] == "lab"
    assert lab["fallback_calls"] == 0 and lab["model_binding"]["class"] == "lab"
    out = _node(r"""
out.fired = runBinding(FIRED, null, "");
out.lab = runBinding(LAB, null, "");
out.cloud = runBinding({models:[{provider:"anthropic", model:"claude-sonnet-4-5", calls:1}, {provider:"openrouter", model:"x/y", calls:1}]}, null, "");
out.server = runBinding({models:[{provider:"local", model:"qwen3:8b", calls:1}]}, {provider:"local", model:"qwen3:8b", class:"lab"}, "");
out.otherModel = runBinding({models:[{provider:"local", model:"qwen3:14b", calls:1}]}, {provider:"local", model:"qwen3:8b", class:"lab"}, "");
out.hostile = runBinding({model_binding:{provider:"local", model:"m" + PAY, class:"<b>", fallback:{provider:"local", model:PAY}}, fallback_calls:2, models:[]}, null, "");
out.live = runBinding(null, null, "local:qwen3:8b");
out.none = runBinding(null, null, "");
""".replace("FIRED", json.dumps(fired)).replace("LAB", json.dumps(lab))
       .replace("PAY", json.dumps(PAYLOAD)))
    assert out["fired"] == {"cls": "lab", "fallback": True, "from": "local:qwen3:14b",
                            "to": "local:qwen3:4b"}
    assert out["lab"] == {"cls": "lab", "fallback": False, "from": "", "to": ""}
    assert out["cloud"]["cls"] == "cloud"
    assert out["server"]["cls"] == "lab" and out["otherModel"]["cls"] == ""
    assert out["hostile"]["cls"] == "", "a class that is none of the three is not shown"
    assert out["hostile"]["fallback"] is True
    assert "<" not in out["hostile"]["from"] + out["hostile"]["to"]
    assert out["live"] == {"cls": "", "fallback": True, "from": "local:qwen3:8b", "to": ""}
    assert out["none"] == {"cls": "", "fallback": False, "from": "", "to": ""}


def test_the_role_block_badges_are_text_and_in_the_head():
    create = _block("function runCreate(")
    assert '<span class="egress-badge run-class" hidden></span><span class="run-fb" hidden></span>' in create
    paint = _block("function runPaint(")
    assert "cls.textContent=bind.cls" in paint and 'fb.textContent=bind.fallback ? "fallback used" : ""' in paint
    assert "innerHTML" not in paint.split("const bind=")[1].split("const live=")[0]
    usage = _block("function renderUsage(")
    assert "usageFallbackFrom(last.fallback_from)" in usage and "runLive.fbLive=fbFrom" in usage
    assert "Fallback used: ${fbFrom} failed; ${usageWho(last.provider, last.model)} answered." in usage


# =========================================================================== escaping, a11y, CSP
@needs_node
def test_every_string_from_a_role_a_setting_or_the_project_is_escaped():
    out = _node(r"""
const roles = {roles:[{name:PAY, description:PAY, code_reading:true, binding:{provider:"local", model:PAY, class:PAY}}]};
const st = loaded({install:{role_models:{[PAY]:"local:" + PAY, lead:PAY}, role_fallbacks:{lead:PAY}},
  project:{role_models:{lead:"inherit"}}, effective:{profile:PAY, source:{profile:PAY}}, warnings:[PAY], errors:[PAY]},
  {...SETTINGS, operating_profile:PAY, openrouter_model:PAY}, roles);
st.projectName = PAY;
st.tab = "install";
out.install = mbBodyHtml(st);
st.tab = "project";
out.project = mbBodyHtml(st) + mbFootHtml(st);
out.unread = st.install.rows.lead.unread;
""".replace("PAY", json.dumps(PAYLOAD)))
    for html in (out["install"], out["project"]):
        assert "<img" not in html and "<script>" not in html
        assert "&lt;img src=x onerror=alert(1)&gt;" in html
        assert not re.search(r"""\sstyle\s*=|\son[a-z]+\s*=\s*["']""", html)
    assert out["unread"] == ["model", "fallback"]
    assert "The stored model and fallback could not be read: shown as inherit." in out["install"]


def test_the_new_code_keeps_to_the_csp_and_the_design_tokens():
    section = _MB + APP[APP.index("/* Team & models wiring:"):][:6000]
    assert not re.search(r"""\sstyle\s*=\s*["'\\$]""", section)
    assert not re.search(r"""\son[a-z]+\s*=\s*["'\\]""", section)
    assert "eval(" not in section and "new Function" not in section
    # The egress tones are aliases of tested status pairs, in the theme-independent block.
    root = CSS[CSS.index(":root{"):CSS.index("\n}", CSS.index(":root{"))]
    for tok, val in (("--egress-local", "var(--ok)"), ("--egress-lab", "var(--sev-low)"),
                     ("--egress-cloud", "var(--gate)"), ("--egress-local-soft", "var(--ok-soft)"),
                     ("--egress-lab-soft", "var(--low-soft)"), ("--egress-cloud-soft", "var(--gate-soft)")):
        assert re.search(re.escape(tok) + r":" + re.escape(val) + ";", root), tok
    for sel in (".egress-badge[data-class=\"local\"]{", ".egress-badge[data-class=\"lab\"]{",
                ".egress-badge[data-class=\"cloud\"]{", ".egress-badge.unsure{", ".mb-chip{",
                ".mb-chip-prof{", ".mb-chip-ovr{", ".modal-card.mb-card{", ".mb-tbl tbody th.mb-key{",
                ".mb-msgs.mb-err{", ".mb-msgs.mb-warn{", ".run-fb{", ".mb-src-project{"):
        assert sel in CSS, sel
    # The cloud tone is gate: worth noticing, never the deny (error) tone.
    cloud = CSS[CSS.index('.egress-badge[data-class="cloud"]{'):]
    assert "--deny" not in cloud[:cloud.index("}")]


def test_the_screen_is_english_only():
    """The text the screen builds, scanned for the Italian words the guard knows."""
    from tests.test_localization_a11y import _ITALIAN
    assert not _ITALIAN.search(_MB)


@needs_node
def test_the_classes_and_the_chip_use_what_the_server_resolved_for_the_project():
    out = _node(r"""
const lead = {provider:"local", model:"qwen3:8b", class:"local", ref:"local:qwen3:8b", source:"role", scope:"project",
  fallback:{provider:"local", model:"qwen3:4b", class:"local", ref:"local:qwen3:4b"}};
const ms = {install:{operating_profile:"local_only", role_models:{}, role_fallbacks:{}},
  project:{operating_profile:null, role_models:{lead:"local:qwen3:8b", "*":"local:gpt-oss:20b"}, role_fallbacks:{lead:"local:qwen3:4b"}},
  effective:{profile:"local_only", role_models:{lead:"local:qwen3:8b", "*":"local:gpt-oss:20b"}, role_fallbacks:{lead:"local:qwen3:4b"},
    source:{profile:"install", role_models:"project", role_fallbacks:"project"}},
  warnings:[], errors:[], lead,
  roles:[{name:"recon", description:"Maps.", code_reading:false,
    binding:{provider:"local", model:"gpt-oss:20b", class:"lab", ref:"inherit", source:"default", scope:"project", fallback:null}}]};
// GET /api/roles failed: the rows come from model_settings' roles.
const st = mbFresh("P1", "Sample assessment", "project"); st.loading = false;
mbFromLoaded(st, {...SETTINGS, role_models:{}, role_fallbacks:{}}, undefined, ms);
out.keys = st.keys;
const v = mbView(st);
out.lead = mbRowHtml(st, v, "lead", 0, {});
out.star = mbRowHtml(st, v, "*", 1, {});
out.runBinding = mbRoleBinding("recon");
out.chip = mbChipParts(ms, {provider:"openrouter", model:"anthropic/claude-sonnet-4.5"}, "frontier");
out.chipNone = mbChipParts({...ms, lead:{provider:"none", model:"", class:"local", source:"install"}}, {}, "");
""")
    assert out["keys"] == ["lead", "*", "recon"]
    lead = out["lead"]
    assert '<span class="egress-badge" data-class="local"' in lead          # decided, solid
    assert lead.count('data-class="local"') == 2, "the fallback's class too"
    assert '<span class="egress-badge" data-class="lab"' in out["star"], "* ends at the model recon resolved"
    assert out["runBinding"]["class"] == "lab"
    assert out["chip"]["text"] == "local · qwen3:8b · project"
    assert "bound to the lead" in out["chip"]["title"]
    assert out["chipNone"]["model"] == "no model"



# =========================================================================== fix round
@needs_node
def test_a_model_name_with_credentials_is_refused_and_never_shown():
    out = _node(r"""
out.url = mbModelError("openrouter", "https://api.example/m");
out.user = mbModelError("local", "admin:pw@gpu");
out.ok = mbModelError("openrouter", "anthropic/claude-sonnet-4.5");
out.parsed = mbParse("openrouter:user:secret@host/m");
out.parsedOk = mbParse("local:qwen3:8b");
""")
    assert out["url"] == out["user"] == ("A model name, not a URL: no scheme (://) and no "
                                         "user:password@.")
    assert out["ok"] == ""
    assert out["parsed"] is None, "a stored reference with credentials is not read back"
    assert out["parsedOk"] == {"provider": "local", "model": "qwen3:8b"}


@needs_node
def test_a_role_the_key_grammar_refuses_says_it_runs_on_the_default():
    out = _node(r"""
const roles = {roles:[...ROLES.roles, {name:"Crypto Review", description:"d", origin:"custom",
  sha256:"c".repeat(64), code_reading:false, bindable:false,
  binding:{provider:"openrouter", model:"anthropic/claude-sonnet-4.5", class:"cloud", fallback:null, ref:"inherit", source:"install"}}]};
const st = loaded(undefined, SETTINGS, roles);
const i = st.keys.indexOf("Crypto Review");
out.has = i >= 0;
out.html = i >= 0 ? mbRowHtml(st, mbView(st), "Crypto Review", i, {}) : "";
out.bindable = [mbBindable("lead"), mbBindable("*"), mbBindable("static"), mbBindable("Crypto Review")];
if(i >= 0){ st.install.rows["Crypto Review"].provider = "anthropic";
             st.install.rows["Crypto Review"].model = "claude-sonnet-4-5"; }
out.maps = mbInstallBody(st);
""")
    assert out["bindable"] == [True, True, True, False]
    assert out["has"], "the role is listed, with its note"
    assert "it runs on the * binding" in out["html"]
    assert "disabled" in out["html"]
    assert "Crypto Review" not in json.dumps(out["maps"]), "never sent: the server answers 422"
