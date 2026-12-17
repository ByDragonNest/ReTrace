"""Batch 27 SPA: the Settings view, contract docs/proposals/2026-12-17-batch27-contract.md (UI).

What has to hold:
- Settings is a view in the left navigation, not a modal. The gear, the command palette and the
  "Settings" links in other screens (Team & models, the library editor, a case file) open it.
- A sticky sub-navigation (Models & keys, Operating profile, Team & models, Safety & approvals,
  Analysis, Tools, Reports, Access, Library, Security, Advanced) and a search that filters the
  fields by label, help and key.
- Every field from GET /api/settings/schema: a label, one help line, a control of its type, the
  "changed from default" dot with Reset, the source badge (`env: VAR` read-only, `profile`
  explained), the relaxation marker and the restart marker.
- Models & keys: provider cards; per provider the key status ("Key saved", "Key from
  environment", "No key"), a password input never prefilled, Remove and Test connection. No part
  of a key is ever shown, and a key typed is in no DOM text or attribute after it is saved.
- Operating profile: four cards, the one in force marked; widening asks first.
- The save bar: N changes, Review (the diff from /api/settings/preview, relaxations marked, an
  explicit confirm), Discard, Save. A 422's messages appear on the fields they name.
- Security: the config folder, "outside the source folder", the secrets file mode, the commit
  guard with its command; copies of the key store left outside the protected folder, in red.
- A field the API does not change (`writable` false) is disabled and says where to set it; a
  credential-shaped value (`withheld`, value null) is hidden, never crashes the view, has no
  "changed" dot and no Reset. A 409 `relaxation_unconfirmed` reopens the review on its keys, and
  only the review's explicit confirm sends `confirm_relaxation`.
- Everything escaped, every control labelled, nothing inline (CSP), English only.

The JavaScript runs in node against stubbed fetch answers shaped like the contract. Where the
contract leaves a detail open, the assumptions are listed in SET_SHAPES below. The tests at the
end build their answers from the real backend (settings.schema, config.current_settings,
config.secrets_status and the security route) in a temporary config folder.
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

#: Where the contract leaves the shape open, what this UI assumes (listed in the report too).
SET_SHAPES = {
    "schema": "GET /api/settings/schema answers a JSON list of field objects",
    "type": "a field's `type` is bool | int | float | str | list | dict; `enum` present means a choice",
    "env_var": "every field names its variable in `env_var`; the UI never derives it",
    "writable": "`writable` false: the API refuses a change (API_READ_ONLY, or set by the environment)",
    "withheld": "`withheld` true: a credential-shaped value, sent as null, whatever the field's type",
    "post": "POST /api/settings and the preview take {<schema key>: value, ..., persist: bool}",
    "errors": "422 detail and preview errors are strings `key: message` (settings.describe_errors)",
    "relaxes": "a field's `relaxes` says its current value is more permissive than its default",
    "provider_key": "the provider field is `llm_provider`, the profile `operating_profile`",
    "secrets_file_mode": "a display string such as 0600, null when there is no key store yet",
    "hook_active": "true, false, or null when git is not available or this is not a checkout",
    "leftovers": "GET /api/settings/security lists stray copies as path strings (fix27b)",
    "relaxation_409": "POST /api/settings answers 409 {error:{code:relaxation_unconfirmed}, relaxed:[keys]}",
}

#: Markup a server answer or a stored value could carry in any field.
PAYLOAD = '"><img src=x onerror=alert(1)><script>alert(2)</script>'
#: An invented key, split so no scanner sees it whole (tests/test_no_secret_literals.py).
SECRET = ("sk-ant-" "api03-Q7xZ9wVbN2mK4pL8rT6yU1iO3aS5dF0gH")


def _block(start: str) -> str:
    i = APP.index(start)
    if start.startswith(("function", "async function", "class")):
        return APP[i:APP.index("\n}\n", i) + 3]
    return APP[i:APP.index(";\n", i) + 2]


#: The settings section, without its event wiring (that needs a real page).
_SET = APP[APP.index("/* ---------- settings (batch 27)"):APP.index("/* Settings wiring:")]
_WIRING = APP[APP.index("/* Settings wiring:"):APP.index('$("#themeToggle").addEventListener')]
_STATIC_IDS = sorted(set(re.findall(r'\sid="([^"]+)"', HTML)))
#: The elements index.html starts hidden.
_HIDDEN_IDS = sorted(set(re.findall(r'<[a-z]+\s[^>]*?\bid="([^"]+)"[^>]*?\shidden[\s>]', HTML)))
_NAV_GO = re.findall(r'data-set-go="(\w+)"', HTML)

_BASE = "\n".join(_block(s) for s in (
    "const ESC_MAP", "const esc =", "function icon(", "class ApiError", "async function api(",
    "function apiAnnounces(", "function apiStatusLine(", "function apiErrorText(", "function apiErrorHtml(",
)) + "\n" + _SET

_HARNESS = r"""
const apiProblem = (e) => e;
let mbStatusProfile = "", _reviewerAsked = true, _reviewerName = "x";
let routes = {}, sent = [], confirmAnswer = true, confirms = [], switched = [], teamOpened = [], libOpened = 0;
let applied = [];
function confirm(msg){ confirms.push(msg); return confirmAnswer; }
function switchTab(v){ switched.push(v); if(v === "settings") loadSettings(); }   // as the app's
function openTeamModels(tab){ teamOpened.push(tab); }
function openLibrary(){ libOpened++; }
function renderModel(p, m){ applied.push(["model", p, m]); }
function renderSafety(m){ applied.push(["safety", m]); }
function closeModal(el){ el.hidden = true; }
async function fetch(path, init){
  const method = ((init && init.method) || "GET").toUpperCase();
  sent.push({method, path, body: init && init.body ? JSON.parse(init.body) : null});
  const a = routes[method + " " + path] || {status: 404, body: {error: {code: "not_found", message: "Not Found"}}};
  const r = typeof a === "function" ? a(init) : a;
  const body = typeof r.body === "string" ? r.body : JSON.stringify(r.body);
  return {ok: r.status >= 200 && r.status < 300, status: r.status, statusText: r.statusText || "", text: async () => body};
}
class Headers { constructor(){ this.h = {}; } has(k){ return k in this.h; } set(k, v){ this.h[k] = v; } }
const STATIC = new Set(__STATIC__);
const els = {};
let clock = 0;
function mk(id){
  let html = "";
  return {id, value:"", hidden:false, stamp:0, get innerHTML(){ return html; }, set innerHTML(v){ html = String(v); this.stamp = ++clock; },
          textContent:"", disabled:false, checked:false, className:"", attrs:{},
          dataset:{}, classList:{set:new Set(), toggle(c, on){ on ? this.set.add(c) : this.set.delete(c); }, contains(c){ return this.set.has(c); }},
          setAttribute(k, v){ this.attrs[k] = String(v); }, removeAttribute(k){ delete this.attrs[k]; },
          focus(){ document.activeElement = this; }, scrollIntoView(){ this.scrolled = true; }};
}
for(const id of STATIC) els[id] = mk(id);
for(const id of __HIDDEN__) els[id].hidden = true;
const navButtons = __NAVGO__.map(g => { const b = mk("nav-" + g); b.dataset.setGo = g; return b; });
const document = {activeElement:null, body:{style:{}},
  getElementById(id){
    if(STATIC.has(id)) return els[id];
    const drawn = Object.values(els).some(e => String(e.innerHTML).includes(`id="${id}"`));
    if(!drawn) return null;
    return els[id] || (els[id] = mk(id));
  },
  querySelectorAll(sel){ return sel === "[data-set-go]" ? navButtons : []; }};
function $(sel){ return sel.startsWith("#") ? document.getElementById(sel.slice(1)) : null; }

/* One field of each kind the schema can describe, and the cards. */
const F = (key, group, type, value, def, extra) => Object.assign({key, group, label:key.replace(/_/g, " "), help:`Help for ${key}.`,
  type, default:def, value, source:"default", relaxes:false, restart:false, advanced:false, writable:true,
  env_var:"REFORGE_" + key.toUpperCase()}, extra || {});
const SCHEMA = [
  F("llm_provider", "models", "str", "openrouter", "auto", {label:"Provider", enum:["auto", "anthropic", "openrouter", "local", "none"], source:"file"}),
  F("anthropic_model", "models", "str", "claude-sonnet-4-5", "claude-sonnet-4-5", {label:"Model"}),
  F("openrouter_model", "models", "str", "deepseek/deepseek-chat-v3.1", "anthropic/claude-sonnet-4.5", {label:"Model", source:"file"}),
  F("openrouter_data_policy", "models", "str", "zdr", "zdr", {label:"Data policy", enum:["zdr", "deny_data_collection", "account_default"]}),
  F("openrouter_context_tokens", "models", "int", 32000, 32000, {label:"Context window (tokens)", min:4096}),
  F("local_model", "models", "str", "qwen3:8b", "qwen3:8b", {label:"Model"}),
  F("local_base_url", "models", "str", "http://127.0.0.1:11434/v1", "http://127.0.0.1:11434/v1", {label:"Base URL"}),
  F("local_model_hosts", "models", "list", [], [], {label:"Local model hosts"}),
  F("local_temperature", "models", "float", 0.2, 0.2, {label:"Temperature", min:0, max:2, advanced:true}),
  F("prompt_profile", "models", "str", "auto", "auto", {label:"Prompt profile", enum:["auto", "full", "compact"]}),
  F("role_models", "models", "dict", {}, {}, {label:"Model per role", advanced:true}),
  F("project_budget_usd", "models", "float", 0, 0, {label:"Spend ceiling per project (USD)", min:0}),
  F("operating_profile", "profile", "str", "hybrid", "frontier", {label:"Operating profile", enum:["offline_deterministic", "local_only", "hybrid", "frontier"], source:"file"}),
  F("safety_mode", "safety", "str", "autonomous", "assisted", {label:"Safety mode", enum:["safe", "assisted", "autonomous"], source:"file", relaxes:true}),
  F("approval_timeout_minutes", "safety", "int", 30, 30, {label:"Approval timeout (minutes)", min:1, max:1440}),
  F("max_agent_steps", "analysis", "int", 40, 40, {label:"Step limit", min:0}),
  F("team_role_max_steps", "analysis", "int", null, null, {label:"Team role step limit", min:0, nullable:true}),
  F("max_run_minutes", "analysis", "int", 480, 240, {label:"Time limit per run (minutes)", min:0, source:"env", writable:false}),
  F("agent_mode", "analysis", "str", "single", "single", {label:"Agent mode", enum:["single", "team"]}),
  F("tool_call_timeout", "tools", "int", 120, 120, {label:"Tool call timeout (s)", min:1}),
  F("analyst_name", "reports", "str", "", "", {label:"Your name"}),
  F("report_use_llm_enrichment", "reports", "bool", false, false, {label:"Model enrichment in reports"}),
  F("auth_required", "access", "bool", true, true, {label:"Sign-in required", restart:true, writable:false}),
  F("auth_trust_localhost", "access", "bool", false, true, {label:"Trust localhost", source:"profile", writable:false}),
  F("allowed_hosts", "access", "list", [], [], {label:"Allowed hosts", writable:false}),
  F("cors_allow_origins", "access", "list", null, [], {label:"CORS origins", restart:true, writable:false, withheld:true}),
  F("local_keep_alive", "models", "str", null, "", {label:"Keep alive", withheld:true}),
  F("oidc_role_map", "advanced", "dict", {}, {}, {label:"OIDC role map", advanced:true, writable:false}),
  F("verbose", "advanced", "bool", false, false, {label:"Verbose logging", restart:true}),
  F("log_level", "advanced", "str", "INFO", "INFO", {label:"Log level", enum:["DEBUG", "INFO", "WARNING", "ERROR"], restart:true, advanced:true}),
];
const SETTINGS = {provider_resolved:"openrouter", local_model:"qwen3:8b", openrouter_model:"deepseek/deepseek-chat-v3.1",
  anthropic_model:"claude-sonnet-4-5", operating_profile:"hybrid", safety_mode:"autonomous",
  settings_file:"/Users/analyst/Library/Application Support/ReTrace/settings.json",
  local_endpoint_problem:"", local_model_hosts_warning:"", project_budget_problem:"", settings_unreadable:[], mcp_catalogue_problem:""};
const SECRETS = {anthropic_api_key:{set:true, source:"store"}, openrouter_api_key:{set:true, source:"env"},
  local_api_key:{set:false, source:null}};
const SECURITY = {config_dir:"/Users/analyst/Library/Application Support/ReTrace", secrets_file_mode:"0600",
  in_source_tree:false, hook_active:false, hook_command:"sh scripts/install_git_hooks.sh", leftovers:[]};
function serve(over){
  over = over || {};
  routes["GET /api/settings/schema"] = {status:200, body: over.schema || SCHEMA};
  routes["GET /api/settings"] = {status:200, body: over.settings || SETTINGS};
  routes["GET /api/secrets"] = {status:200, body: over.secrets || SECRETS};
  routes["GET /api/settings/security"] = {status:200, body: over.security || SECURITY};
}
/* A field's error line as the page shows it now: from its row repainted alone, or from the last
   full drawing of the section that holds it, whichever is newer. */
function errOf(key){
  const id = "setE-" + key, own = els[id];
  let best = own ? {stamp: own.stamp, html: own.innerHTML} : {stamp: -1, html: ""};
  for(const e of Object.values(els)){
    const m = String(e.innerHTML).match(new RegExp(`id="${id}">(.*?)</p>`));
    if(m && e.stamp > best.stamp) best = {stamp: e.stamp, html: m[1]};
  }
  return best.html;
}
/* Every text the page holds: what a key must never be found in. */
function pageText(){
  return Object.values(els).map(e => [e.innerHTML, e.textContent, e.value, JSON.stringify(e.attrs)].join("\n")).join("\n");
}
const out = {};
"""


def _harness() -> str:
    return (_HARNESS.replace("__STATIC__", json.dumps(_STATIC_IDS))
            .replace("__NAVGO__", json.dumps(_NAV_GO)).replace("__HIDDEN__", json.dumps(_HIDDEN_IDS)))


def _run(code: str):
    res = subprocess.run([NODE, "-e", _BASE + _harness() + code], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout)


def _async(script: str):
    return _run("(async () => {\n" + script + "\n})().then(() => process.stdout.write(JSON.stringify(out)))"
                ".catch(e => { console.error((e && e.stack) || e); process.exit(1); });")


def _row(html: str, key: str) -> str:
    """The markup of one field row: from its id to the next row's."""
    start = html.index(f'id="setF-{key}"')
    end = html.find(' id="setF-', start + 10)
    return html[start:html.rfind("<div", 0, end) if end > 0 else len(html)]


# =========================================================================== the view and the way in
def test_settings_is_a_view_and_the_modal_is_gone():
    assert "settingsModal" not in HTML and "settingsModal" not in APP
    for gone in ("setPersist\").checked=false", "closeSettings2", "Save in config.py", "ensureAnalystNameField",
                 "anthropic_key_masked", "openrouter_key_masked"):
        assert gone not in APP and gone not in HTML, gone
    assert re.search(r'<button class="nav-item" data-view="settings">.*?<span>Settings</span>', HTML)
    assert 'if(name==="settings") loadSettings();' in APP
    view = HTML[HTML.index('<section id="view-settings"'):HTML.index("</section>\n  </div>\n</main>")]
    assert 'aria-labelledby="setTitle"' in view and '<h2 id="setTitle">Settings</h2>' in view
    # The sub-navigation, in the contract's order: groups, the two links, Security.
    nav = view[view.index('<nav class="set-nav"'):view.index("</nav>")]
    assert 'aria-label="Settings sections"' in nav
    labels = re.findall(r"<span>([^<]+)</span>", nav)
    assert labels == ["Models &amp; keys", "Operating profile", "Team &amp; models", "Safety &amp; approvals", "Analysis",
                      "Tools (MCP servers)", "Reports", "Access", "Library", "Security", "Advanced"]
    assert 'id="openTeamModels"' in nav and 'aria-controls="teamModelsModal"' in nav and 'id="openLibrary"' in nav
    for g in ("models", "profile", "safety", "analysis", "tools", "reports", "access", "security", "advanced"):
        assert f'data-set-go="{g}" aria-controls="setSec-{g}"' in nav
        assert f'<section id="setSec-{g}" class="set-sec" aria-labelledby="setH-{g}">' in view
        assert f'id="setH-{g}" tabindex="-1"' in view
    # The search is labelled and has its shortcut; the cards are labelled radio groups.
    assert 'id="setSearch"' in view and 'aria-label="Filter settings by name, help or key"' in view
    assert 'aria-keyshortcuts="/"' in view
    assert 'id="setProviders" class="set-cards set-prov-cards" role="radiogroup" aria-labelledby="setProvL"' in view
    assert 'id="setProfiles" class="set-cards set-prof-cards" role="radiogroup" aria-labelledby="setProfL"' in view
    # The bar: count, persist choice, Review, Discard, Save (with its icon and shortcut).
    bar = view[view.index('<div id="setBar"'):]
    assert 'role="region" aria-label="Unsaved settings" hidden' in bar
    assert '<label class="check"><input type="checkbox" id="setPersist"> Until restart only</label>' in bar
    assert re.search(r'<button id="saveSettings" class="solid-btn" type="button"[^>]*><svg', bar)
    assert 'id="setReview"' in bar and 'id="setDiscard"' in bar
    review = HTML[HTML.index('<div id="setReviewModal"'):HTML.index("<!-- Team & models (batch 24")]
    assert 'role="dialog" aria-modal="true" aria-labelledby="setReviewTitle"' in review
    assert 'id="closeSetReview" class="x" type="button" aria-label="Close"' in review
    assert 'id="setConfirm"' in review and 'id="setReviewSave"' in review
    assert "style=" not in view + review and not re.search(r"\son[a-z]+=", view + review)


def test_every_old_entry_point_opens_the_view():
    # The gear, the palette, the Team & models and Library links, and the "Settings" links.
    assert '$("#settingsBtn").addEventListener("click", () => openSettings());' in _WIRING
    assert 'run: () => openSettings() }' in PALETTE
    for section in ("models", "profile", "security"):
        assert f'run: () => openSettings("{section}") }}' in PALETTE
    assert "openSettings." in PALETTE.split("*/")[0], "the palette's dependency list names it"
    assert 'const t = e.target.closest("[data-open-settings]");' in _WIRING
    assert "openSettings(t.dataset.openSettings, t.dataset.settingsKey);" in _WIRING
    assert 'if(modal) closeModal(modal);' in _WIRING
    # The screens that said "in Settings" now link there.
    assert APP.count('data-open-settings="') >= 4
    assert 'data-open-settings="reports" data-settings-key="analyst_name">Settings</button>' in APP
    assert 'data-open-settings="analysis" data-settings-key="team_role_max_steps">Settings</button>' in APP
    assert 'data-open-settings="models">Settings</button>' in APP
    assert 'data-open-settings="profile">Settings</button>' in APP
    # The links out of the view.
    assert 'else if(t.dataset.setLink === "team") openTeamModels("install");' in _WIRING
    assert 'else if(t.dataset.setLink === "library") openLibrary();' in _WIRING
    assert 'else if(t.dataset.setLeft) setGo("security");' in _WIRING, "the red badge in the head jumps to Security"


@needs_node
def test_the_palette_commands_and_the_links_open_the_view_where_they_point():
    palette = PALETTE[PALETTE.index("function paletteCommands"):PALETTE.index("/* ---------- index")]
    # Batch 29: the palette offers Stop and summarise only with a project open (none here).
    out = _async("let sessionId = null;\n" + palette + r"""
serve();
const opened = [];
const realOpen = openSettings;
openSettings = async (s, k) => { opened.push([s ?? null, k ?? null]); };
for(const c of paletteCommands().filter(c => c.label.startsWith("Open settings"))) c.run();
out.palette = opened;
openSettings = realOpen;
await openSettings("security");
out.switched = switched.slice();
out.focused = document.activeElement && document.activeElement.id;
out.current = navButtons.filter(b => b.attrs["aria-current"] === "true").map(b => b.dataset.setGo);
await openSettings(null, "analyst_name");
out.focusedField = document.activeElement && document.activeElement.id;
await openSettings(null, "local_temperature");     // advanced: shown first
out.advanced = _set.showAdvanced;
out.focusedAdv = document.activeElement && document.activeElement.id;
await openSettings(null, "auth_required");         // read-only: a disabled control takes no focus
out.focusedRo = document.activeElement && document.activeElement.id;
""")
    assert out["palette"] == [[None, None], ["models", None], ["profile", None], ["security", None]]
    assert out["switched"] == ["settings"]
    assert out["focused"] == "setH-security" and out["current"] == ["security"]
    assert out["focusedField"] == "setI-analyst_name"
    assert out["advanced"] is True and out["focusedAdv"] == "setI-local_temperature"
    assert out["focusedRo"] == "setH-access"


# =========================================================================== fields from the schema
@needs_node
def test_every_field_type_renders_from_the_schema_with_label_help_default_and_bounds():
    out = _async(r"""
serve();
await loadSettings();
out.gets = sent.map(s => s.method + " " + s.path);
out.html = Object.fromEntries(["setG-models", "setG-safety", "setG-analysis", "setG-tools", "setG-reports", "setG-access", "setG-advanced"]
  .map(id => [id, els[id].innerHTML]));
out.adv = els["setG-advanced"].innerHTML;
_set.showAdvanced = true; setRender();
out.advShown = els["setG-advanced"].innerHTML;
out.models = els["setG-models"].innerHTML;
out.where = els.setWhere.innerHTML;
""")
    assert sorted(out["gets"]) == sorted(["GET /api/settings/schema", "GET /api/settings", "GET /api/secrets",
                                          "GET /api/settings/security"])
    h = out["html"]
    models, analysis, reports, access = h["setG-models"], h["setG-analysis"], h["setG-reports"], h["setG-access"]
    # str: a text input with its value, a label for it, the help line, the key and the default.
    row = _row(models, "local_base_url")
    assert '<label class="set-f-l" id="setL-local_base_url" for="setI-local_base_url">Base URL</label>' in row
    assert '<input id="setI-local_base_url" class="field-in mono set-in" type="text"' in row
    assert 'value="http://127.0.0.1:11434/v1"' in row
    assert 'aria-describedby="setH-local_base_url setE-local_base_url"' in row
    assert '<p class="set-f-help" id="setH-local_base_url">Help for local_base_url.' in row
    assert '<code class="set-f-key">local_base_url</code>' in row and "default <code>http://127.0.0.1:11434/v1</code>" in row
    # The model fields carry examples, as a datalist and in the help line.
    row = _row(models, "openrouter_model")
    assert 'list="setDl-openrouter_model"' in row and '<datalist id="setDl-openrouter_model">' in row
    assert "<code>deepseek/deepseek-chat-v3.1</code>" in row
    # int with bounds; float with bounds and step any; a nullable int empty.
    row = _row(models, "openrouter_context_tokens")
    assert 'type="number" step="1" inputmode="numeric" min="4096"' in row and 'value="32000"' in row
    assert "<span>at least 4096</span>" in row
    row = _row(out["models"], "local_temperature")
    assert 'step="any" inputmode="decimal" min="0" max="2"' in row and "<span>0 to 2</span>" in row
    row = _row(analysis, "team_role_max_steps")
    assert 'value=""' in row and "default <code>(none)</code>" in row
    # A short choice is a labelled segmented control; a long one a select.
    row = _row(models, "prompt_profile")
    assert '<span class="set-f-l" id="setL-prompt_profile">Prompt profile</span>' in row
    assert 'role="radiogroup" aria-labelledby="setL-prompt_profile"' in row
    assert 'name="setI-prompt_profile" value="auto" id="setI-prompt_profile" checked' in row
    row = _row(models, "openrouter_data_policy")
    assert '<select id="setI-openrouter_data_policy" class="field-in mono set-in"' in row
    assert '<option value="zdr" selected>zdr</option>' in row and '<option value="account_default">' in row
    # bool: a labelled switch.
    row = _row(reports, "report_use_llm_enrichment")
    assert ('<button id="setI-report_use_llm_enrichment" class="set-sw" type="button" role="switch" aria-checked="false"' in row)
    assert 'for="setI-report_use_llm_enrichment"' in row and ">Off</span>" in row
    assert 'role="switch" aria-checked="true"' in _row(access, "auth_required")
    # list: comma-separated; dict: JSON in a textarea (advanced, shown on request).
    assert 'placeholder="comma-separated" value=""' in _row(models, "local_model_hosts")
    # An advanced field outside the Advanced section waits for "Show advanced"; that section's own show.
    assert 'id="setF-local_temperature"' not in models and 'id="setF-local_temperature"' in out["models"]
    row = _row(out["adv"], "oidc_role_map")
    assert '<textarea id="setI-oidc_role_map" class="field-in mono set-in set-dict" rows="3"' in row and ">{}</textarea>" in row
    # The provider's fields sit in its block, with its key; the rest under Model behaviour.
    m = out["models"]
    assert m.index('id="setProv-anthropic"') < m.index('id="setF-anthropic_model"') < m.index('id="setProv-openrouter"')
    assert m.index('id="setK-openrouter_api_key"') < m.index('id="setF-openrouter_model"') < m.index('id="setProv-local"')
    assert m.index("Model behaviour") < m.index('id="setF-prompt_profile"')
    assert '<span class="badge badge-ok">in use</span>' in m[m.index('id="setProv-openrouter"'):m.index('id="setProv-local"')]
    # Every control has a label pointing at it, or a label it names.
    for key in re.findall(r'id="setF-(\w+)"', "".join(h.values()) + out["advShown"]):
        assert f'id="setL-{key}"' in "".join(h.values()) + out["advShown"], key
    assert "Settings and keys are stored in <code>/Users/analyst/Library/Application Support/ReTrace</code>" in out["where"]


@needs_node
def test_the_search_filters_by_label_help_and_key():
    out = _async(r"""
serve();
await loadSettings();
setSearch("TIMEOUT");
out.timeout = {hidden: Object.fromEntries(["models", "profile", "team", "safety", "analysis", "tools", "reports", "access", "library", "security", "advanced"]
  .map(g => [g, els["setSec-" + g].hidden])), safety: els["setG-safety"].innerHTML, tools: els["setG-tools"].innerHTML,
  navSafety: els["setN-safety"].innerHTML, navModels: els["setN-models"].innerHTML};
setSearch("Help for analyst_name");
out.byHelp = els["setG-reports"].innerHTML;
setSearch("oidc_role");
out.byKey = els["setG-advanced"].innerHTML;
setSearch("commit guard");
out.security = els["setSec-security"].hidden;
out.models = els["setSec-models"].hidden;
out.navSecurity = els["setN-security"].innerHTML;
setSearch("api key");
out.keys = {nav: els["setN-models"].innerHTML, html: els["setG-models"].innerHTML};
setSearch("zz<b>q");
out.none = {hidden: els.setNone.hidden, text: els.setNone.textContent, html: els.setNone.innerHTML};
setSearch("");
out.back = els["setSec-models"].hidden || els["setSec-security"].hidden;
out.noneBack = els.setNone.hidden;
""")
    t = out["timeout"]
    assert t["hidden"] == {"models": True, "profile": True, "team": True, "safety": False, "analysis": True,
                           "tools": False, "reports": True, "access": True, "library": True, "security": True,
                           "advanced": True}
    assert 'id="setF-approval_timeout_minutes"' in t["safety"] and 'id="setF-safety_mode"' not in t["safety"]
    assert 'id="setF-tool_call_timeout"' in t["tools"]
    assert t["navSafety"] == '1<span class="sr-only"> matching</span>' and t["navModels"] == ""
    assert 'id="setF-analyst_name"' in out["byHelp"] and 'id="setF-report_use_llm_enrichment"' not in out["byHelp"]
    assert 'id="setF-oidc_role_map"' in out["byKey"], "an advanced field is found by the search"
    assert out["security"] is False and out["models"] is True
    assert out["navSecurity"] == '1<span class="sr-only"> matching</span>'
    assert out["keys"]["nav"] == '3<span class="sr-only"> matching</span>'
    assert out["keys"]["html"].count('class="set-key"') == 3 and 'id="setF-' not in out["keys"]["html"]
    assert out["none"]["hidden"] is False and "zz<b>q" in out["none"]["text"] and out["none"]["html"] == ""
    assert out["back"] is False and out["noneBack"] is True


@needs_node
def test_markers_changed_dot_reset_source_relaxes_restart_and_unsaved():
    out = _async(r"""
serve();
await loadSettings();
const g = (id) => els[id].innerHTML;
out.safety = _row(g("setG-safety"), "safety_mode");
out.access = g("setG-access");
out.orModel = _row(g("setG-models"), "openrouter_model");
out.plain = _row(g("setG-models"), "local_base_url");
out.provMeta = g("setProvMeta");
// An edit: unsaved, changed from default, counted in the bar and the navigation.
setEdit("local_base_url", "http://gpu-box.lan:11434/v1");
out.after = {cls: document.getElementById("setF-local_base_url").className, dot: document.getElementById("setD-local_base_url").innerHTML,
  marks: document.getElementById("setM-local_base_url").innerHTML, reset: document.getElementById("setX-local_base_url").innerHTML,
  bar: els.setBar.hidden, n: els.setBarN.innerHTML, nav: els["setN-models"].innerHTML, badge: [els.setNavBadge.hidden, els.setNavBadge.textContent]};
setToggle("verbose");
out.restart = els.setBarN.innerHTML;
out.switchNow = document.getElementById("setC-verbose").innerHTML;
setToggle("auth_required");                      // read-only: nothing happens
out.roToggle = [Object.keys(_set.pending).includes("auth_required"), els.setBarN.innerHTML];
// Reset: the default, and the change is no longer pending (the value in force was the default).
setReset("local_base_url");
out.reset = {pending: Object.keys(_set.pending), ctl: document.getElementById("setC-local_base_url").innerHTML,
  x: document.getElementById("setX-local_base_url").innerHTML, focus: document.activeElement.id};
// Reset of a saved non-default value is a pending change back to the default.
setReset("openrouter_model");
out.resetSaved = _set.pending.openrouter_model;
out.n2 = els.setBarN.innerHTML;
function _row(html, key){ const s = html.indexOf(`id="setF-${key}"`), e = html.indexOf(' id="setF-', s + 10); return html.slice(s, e > 0 ? html.lastIndexOf("<div", e) : undefined); }
""")
    s = out["safety"]
    assert '<span class="set-dot" title="Changed from default"><span class="sr-only">Changed from default.</span></span>' in s
    assert '<span class="badge set-src" title="Saved in the settings file">file</span>' in s
    assert '<span class="badge set-relax" title="More permissive than the shipped default">relaxes</span>' in s
    assert 'data-set-reset="safety_mode" aria-label="Reset Safety mode to its default"' in s
    assert 'title="Reset to the default: assisted"' in s
    assert 'name="setI-safety_mode" value="autonomous" checked' in s
    trust = _row(out["access"], "auth_trust_localhost")
    assert '<span class="badge set-src set-src-prof" title="Set by the deployment profile' in trust
    assert "Set by the deployment profile: on a team install it overrides the saved value." in trust
    assert '<span class="badge set-restart" title="Takes effect after ReTrace restarts">restart</span>' in _row(out["access"], "auth_required")
    assert "class=\"set-dot\"" not in out["plain"] and "data-set-reset" not in out["plain"] and "set-src" not in out["plain"]
    assert "class=\"set-dot\"" in out["orModel"] and "data-set-reset" in out["orModel"]
    # The provider card set has the same markers on its line.
    assert '<code class="set-f-key">llm_provider</code>' in out["provMeta"] and "data-set-reset=\"llm_provider\"" in out["provMeta"]
    a = out["after"]
    assert a["cls"] == "set-f is-changed is-pending" and "set-dot" in a["dot"]
    assert '<span class="badge set-unsaved">unsaved</span>' in a["marks"] and 'data-set-reset="local_base_url"' in a["reset"]
    assert a["bar"] is False and a["n"] == "<strong>1 change</strong>"
    assert a["nav"] == '1<span class="sr-only"> unsaved</span>' and a["badge"] == [False, "1"]
    assert out["restart"] == "<strong>2 changes</strong><span>1 needs a restart</span>"
    assert 'role="switch" aria-checked="true"' in out["switchNow"]
    assert out["roToggle"] == [False, "<strong>2 changes</strong><span>1 needs a restart</span>"]
    r = out["reset"]
    assert r["pending"] == ["verbose"] and 'value="http://127.0.0.1:11434/v1"' in r["ctl"] and r["x"] == ""
    assert r["focus"] == "setI-local_base_url"
    assert out["resetSaved"] == "anthropic/claude-sonnet-4.5" and out["n2"].startswith("<strong>2 changes</strong>")


@needs_node
def test_an_env_field_is_read_only_and_names_its_variable():
    # The variable comes from the schema's `env_var` (a historical alias included), never derived
    # from the key: this one is deliberately not REFORGE_<KEY>.
    out = _async(r"""
serve({schema: SCHEMA.map(f => f.key === "operating_profile" ? {...f, source:"env", writable:false}
  : f.key === "max_run_minutes" ? {...f, env_var:"RETRACE_RUN_MINUTES"} : f)});
await loadSettings();
const html = els["setG-analysis"].innerHTML;
const s = html.indexOf('id="setF-max_run_minutes"'), e = html.indexOf(' id="setF-', s + 10);
out.row = html.slice(s, html.lastIndexOf("<div", e));
setEdit("max_run_minutes", "0");
out.pending = Object.keys(_set.pending);
out.choose = setChoose("operating_profile", "local_only");
out.cards = els.setProfiles.innerHTML;
out.pending2 = Object.keys(_set.pending);
""")
    row = out["row"]
    assert "REFORGE_MAX_RUN_MINUTES" not in row
    assert 'title="Set by the environment variable RETRACE_RUN_MINUTES: read-only here"' in row
    assert "env: RETRACE_RUN_MINUTES</span>" in row and '<use href="#i-lock"/>' in row
    assert "Read-only: set by RETRACE_RUN_MINUTES in the environment. Change or unset it there, then restart." in row
    assert "Read-only here:" not in row, "an env field keeps its own note"
    assert re.search(r'<input id="setI-max_run_minutes"[^>]* disabled>', row)
    assert "data-set-reset" not in row, "no Reset for a value the environment sets"
    assert "class=\"set-dot\"" in row, "it still says the value is not the default"
    assert out["pending"] == [] and out["choose"] is False and out["pending2"] == []
    assert out["cards"].count('aria-disabled="true"') == 4


@needs_node
def test_the_steps_warning_and_the_running_configuration_problems_are_kept():
    out = _async(r"""
serve({settings: {...SETTINGS, local_endpoint_problem: "the endpoint is not reachable", project_budget_problem: "unreadable ceiling",
  settings_unreadable: ["cors_allow_origins"]}});
await loadSettings();
out.before = els["setG-analysis"].innerHTML.includes('<p id="setStepsNote" class="set-note set-note-warn" role="status" hidden>');
setEdit("max_agent_steps", "0");
out.note = [document.getElementById("setStepsNote").hidden, document.getElementById("setStepsNote").innerHTML];
setEdit("project_budget_usd", "25");
out.note2 = document.getElementById("setStepsNote").innerHTML;
out.problems = [els.setProblems.hidden, els.setProblems.innerHTML];
""")
    assert out["before"] is True
    assert out["note"][0] is False
    assert "With no step limit, runs continue until the model stops" in out["note"][1]
    assert "No spend ceiling is set: set project_budget_usd." in out["note"][1]
    assert "No spend ceiling" not in out["note2"]
    hidden, html = out["problems"]
    assert hidden is False
    assert "<strong>Local model endpoint</strong><span>the endpoint is not reachable</span>" in html
    assert "<strong>Spend ceiling</strong><span>unreadable ceiling</span>" in html
    assert "run on their defaults: cors_allow_origins." in html


# =========================================================================== saving
@needs_node
def test_save_goes_through_the_preview_and_a_relaxation_needs_an_explicit_confirm():
    out = _async(r"""
serve();
routes["POST /api/settings/preview"] = {status:200, body:{changes:[
  {key:"local_base_url", from:"http://127.0.0.1:11434/v1", to:"http://gpu-box.lan:11434/v1", relaxes:false},
  {key:"openrouter_data_policy", from:"zdr", to:"account_default", relaxes:true}], errors:[],
  warnings:["openrouter_data_policy: the account's privacy settings decide"]}};
routes["POST /api/settings"] = {status:200, body:{...SETTINGS, provider_resolved:"local", operating_profile:"local_only", safety_mode:"assisted"}};
await loadSettings();
setEdit("local_base_url", "http://gpu-box.lan:11434/v1");
setEdit("openrouter_data_policy", "account_default");
await setSave();
out.preview = sent.filter(s => s.path === "/api/settings/preview").map(s => s.body);
out.posted = sent.filter(s => s.method === "POST" && s.path === "/api/settings").length;
out.reviewOpen = !els.setReviewModal.hidden;
out.review = els.setReviewBody.innerHTML;
out.confirmShown = !els.setConfirmWrap.hidden;
out.saveDisabled = els.setReviewSave.disabled;
_set.confirmed = true; setPaintReview(_set);
out.saveAfterConfirm = els.setReviewSave.disabled;
await setConfirmSave();
out.post = sent.filter(s => s.method === "POST" && s.path === "/api/settings").map(s => s.body);
out.closed = els.setReviewModal.hidden;
out.pending = Object.keys(_set.pending);
out.msg = [els.setMsg.textContent, els.setMsg.className];
out.applied = applied;
out.profile = mbStatusProfile;
out.reviewer = [_reviewerAsked, _reviewerName];
out.reloads = sent.filter(s => s.path === "/api/settings/schema").length;
out.bar = els.setBar.hidden;
""")
    assert out["preview"] == [{"local_base_url": "http://gpu-box.lan:11434/v1", "openrouter_data_policy": "account_default",
                               "persist": True}]
    assert out["posted"] == 0, "nothing is written before the review is confirmed"
    assert out["reviewOpen"] is True and out["confirmShown"] is True
    r = out["review"]
    assert "<strong>2 changes</strong><span>saved to the settings file</span>" in r
    assert '<span class="set-rv-relaxn">1 relaxation</span>' in r
    assert "the account&#39;s privacy settings decide" in r
    # The relaxation comes first and is marked.
    assert r.index("openrouter_data_policy</code>") < r.index("local_base_url</code>")
    assert '<tr class="is-relax"><th scope="row"><span class="set-rv-l">Data policy</span><code>openrouter_data_policy</code></th>' in r
    assert '<code class="set-v-from">zdr</code>' in r and '<code class="set-v-to">account_default</code>' in r
    assert "This change relaxes the posture" in r
    assert out["saveDisabled"] is True and out["saveAfterConfirm"] is False
    assert out["post"] == [{"local_base_url": "http://gpu-box.lan:11434/v1", "openrouter_data_policy": "account_default",
                            "persist": True, "confirm_relaxation": True}], "sent only after the explicit confirm"
    assert out["closed"] is True and out["pending"] == [] and out["bar"] is True
    assert out["msg"] == ["2 changes saved.", "set-msg is-ok"]
    assert ["model", "local", "qwen3:8b"] in out["applied"] and ["safety", "assisted"] in out["applied"]
    assert out["profile"] == "local_only" and out["reviewer"] == [False, None]
    assert out["reloads"] == 2


@needs_node
def test_a_plain_change_saves_without_the_review_and_until_restart_sends_persist_false():
    out = _async(r"""
serve();
routes["POST /api/settings/preview"] = {status:200, body:{changes:[{key:"verbose", from:false, to:true, relaxes:false}], errors:[], warnings:[]}};
routes["POST /api/settings"] = {status:200, body:SETTINGS};
await loadSettings();
setToggle("verbose");
_set.persist = false;
await setSave();
out.review = els.setReviewModal.hidden;
out.post = sent.filter(s => s.method === "POST").map(s => [s.path, s.body]);
out.msg = els.setMsg.textContent;
// Review always opens, even with nothing to confirm; Discard asks and clears.
setEdit("analyst_name", "Jane Rossi");
routes["POST /api/settings/preview"] = {status:200, body:{changes:[{key:"analyst_name", from:"", to:"Jane Rossi", relaxes:false}], errors:[], warnings:[]}};
await setReviewChanges();
out.reviewOpen = !els.setReviewModal.hidden;
out.confirmHidden = els.setConfirmWrap.hidden;
out.reviewSave = els.setReviewSave.disabled;
els.setReviewModal.hidden = true;
confirmAnswer = false; setDiscard();
out.kept = Object.keys(_set.pending);
confirmAnswer = true; setDiscard();
out.discarded = [Object.keys(_set.pending), confirms.at(-1), els.setMsg.textContent];
""")
    assert out["review"] is True
    assert out["post"] == [["/api/settings/preview", {"verbose": True, "persist": False}],
                           ["/api/settings", {"verbose": True, "persist": False}]], "no confirm_relaxation without the box"
    assert out["msg"] == "1 change applied until restart. Restart ReTrace for verbose to take effect."
    assert out["reviewOpen"] is True and out["confirmHidden"] is True and out["reviewSave"] is False
    assert out["kept"] == ["analyst_name"]
    assert out["discarded"] == [[], "Discard 1 unsaved change?", "1 change discarded."]


@needs_node
def test_a_422_and_preview_errors_appear_on_the_fields_they_name():
    out = _async(r"""
serve();
routes["POST /api/settings/preview"] = {status:200, body:{changes:[
  {key:"local_base_url", from:"a", to:"b", relaxes:false}, {key:"max_agent_steps", from:40, to:900, relaxes:false}], errors:[], warnings:[]}};
routes["POST /api/settings"] = {status:422, body:{detail:[
  "local_base_url: plain http:// to a host that is not declared is refused",
  "max_agent_steps: Input should be less than or equal to 500",
  "the configuration is partly unreadable"]}};
await loadSettings();
setEdit("local_base_url", "http://gpu-box.lan/v1");
setEdit("max_agent_steps", "900");
await setSave();
out.err = errOf("local_base_url");
out.row = els["setG-models"].innerHTML;
out.steps = errOf("max_agent_steps");
out.msg = els.setMsg.textContent;
out.bar = els.setBarN.innerHTML;
out.pending = Object.keys(_set.pending).sort();
out.focus = document.activeElement.id;
// Editing the field clears its message.
setEdit("max_agent_steps", "50");
out.cleared = errOf("max_agent_steps");
// The preview's own errors block the save in the review.
routes["POST /api/settings/preview"] = {status:200, body:{changes:[{key:"max_agent_steps", from:40, to:50, relaxes:false}],
  errors:["max_agent_steps: refused by the team profile"], warnings:[]}};
await setSave();
out.reviewOpen = !els.setReviewModal.hidden;
out.reviewSave = els.setReviewSave.disabled;
out.review = els.setReviewBody.innerHTML;
out.inline = errOf("max_agent_steps");
// A client-side parse error stops the save before any request.
els.setReviewModal.hidden = true;
const n = sent.length;
setEdit("role_models", "{not json");
await setSave();
out.local = [sent.length - n, els.setMsg.textContent, errOf("role_models")];
""")
    assert out["err"] == "<span>plain http:// to a host that is not declared is refused</span>"
    assert re.search(r'<input id="setI-local_base_url"[^>]*aria-invalid="true"', out["row"])
    assert 'class="set-f is-changed is-pending has-err"' in out["row"]
    assert out["steps"] == "<span>Input should be less than or equal to 500</span>"
    assert out["msg"] == ("Not saved: the server refused 3 changes. See the fields marked. "
                          "the configuration is partly unreadable")
    assert '<span class="set-bar-err">2 fields refused</span>' in out["bar"]
    assert out["pending"] == ["local_base_url", "max_agent_steps"], "a refused save keeps the changes"
    assert out["focus"] == "setI-local_base_url"
    assert out["cleared"] == ""
    assert out["reviewOpen"] is True and out["reviewSave"] is True
    assert "The server refuses these changes:" in out["review"] and "refused by the team profile" in out["review"]
    assert out["inline"] == "<span>refused by the team profile</span>"
    assert out["local"][0] == 0 and out["local"][1] == "Correct the fields marked first."
    assert "Not a JSON object" in out["local"][2]


# =========================================================================== keys
@needs_node
def test_key_status_save_remove_and_test_never_show_the_key():
    out = _async(r"""
serve();
await loadSettings();
const m = () => els["setG-models"].innerHTML;
out.before = m();
out.cards = els.setProviders.innerHTML;
// Save: the value goes once to PUT, the input is cleared at once, the status is read again.
let putSeen = null;
routes["PUT /api/secrets/local_api_key"] = (init) => { putSeen = JSON.parse(init.body); return {status:200, body:{ok:true}}; };
routes["GET /api/secrets"] = {status:200, body:{...SECRETS, local_api_key:{set:true, source:"store"}}};
document.getElementById("setKI-local_api_key").value = __SECRET__;
await setKeySave("local_api_key");
out.put = putSeen;
out.inputAfter = document.getElementById("setKI-local_api_key").value;
out.after = m();
out.leak = pageText().includes(__SECRET__) || pageText().includes(__SECRET__.slice(-4) + "<") || pageText().includes("…" + __SECRET__.slice(-4));
out.gets = sent.filter(s => s.path === "/api/secrets").length;
// An empty input asks for the key and sends nothing.
const n = sent.length;
await setKeySave("anthropic_api_key");
out.empty = [sent.length - n, document.getElementById("setKM-anthropic_api_key") && m()];
// A refused key: the server's words, never the value.
routes["PUT /api/secrets/anthropic_api_key"] = {status:422, body:{detail:["value: a key has no whitespace"]}};
document.getElementById("setKI-anthropic_api_key").value = "sk-ant with space";
await setKeySave("anthropic_api_key");
out.refused = m();
out.refusedLeak = pageText().includes("sk-ant with space");
// Remove asks first; declined sends nothing.
confirmAnswer = false;
await setKeyRemove("anthropic_api_key");
out.declined = sent.filter(s => s.method === "DELETE").length;
confirmAnswer = true;
routes["DELETE /api/secrets/anthropic_api_key"] = {status:200, body:{ok:true}};
routes["GET /api/secrets"] = {status:200, body:{...SECRETS, anthropic_api_key:{set:false, source:null}}};
await setKeyRemove("anthropic_api_key");
out.removed = [sent.filter(s => s.method === "DELETE").map(s => s.path), confirms.at(-1), m()];
// Test connection: one POST, the detail shown.
routes["POST /api/secrets/openrouter_api_key/test"] = {status:200, body:{ok:false, detail:"401 from openrouter.ai: invalid key"}};
await setKeyTest("openrouter_api_key");
out.test = [sent.at(-1).method + " " + sent.at(-1).path, sent.at(-1).body, m()];
""".replace("__SECRET__", json.dumps(SECRET)))
    b = out["before"]
    # Status words, never a fragment; the input never prefilled.
    assert '<span class="set-key-st" data-src="store"><svg class="ic ic-sm" aria-hidden="true"><use href="#i-key"/></svg>Key saved</span>' in b
    assert ">Key from environment</span>" in b and ">No key</span>" in b
    for name in ("anthropic_api_key", "openrouter_api_key", "local_api_key"):
        tag = re.search(rf'<input id="setKI-{name}"[^>]*>', b).group(0)
        assert 'type="password"' in tag and "value=" not in tag
        # No password manager offers to save or fill it (new-password invites a generator).
        assert 'autocomplete="off" data-1p-ignore data-lpignore="true" data-bwignore' in tag
        assert "new-password" not in tag
        assert f'<label class="set-f-l" for="setKI-{name}">API key</label>' in b
    assert 'placeholder="Paste a new key to replace it"' in b
    # An environment key: no input, no Remove; Test still works.
    env = b[b.index('id="setK-openrouter_api_key"'):b.index('id="setF-openrouter_model"')]
    assert re.search(r'<input id="setKI-openrouter_api_key"[^>]* disabled>', env)
    assert re.search(r'data-set-secret="remove" data-name="openrouter_api_key" disabled', env)
    assert 'data-set-secret="test" data-name="openrouter_api_key">Test connection' in env
    assert re.search(r'data-set-secret="remove" data-name="local_api_key" disabled', b), "nothing saved, nothing to remove"
    assert "Most local servers ignore the key" in b
    # The provider cards say the same, and nothing more.
    assert '<span class="set-card-k" data-src="env">' in out["cards"] and ">Key from environment</span>" in out["cards"]
    assert out["put"] == {"value": SECRET}
    assert out["inputAfter"] == "" and out["leak"] is False
    assert "Local key saved. It is not shown again." in out["after"]
    assert '<span class="set-key-st" data-src="store">' in out["after"][out["after"].index('id="setK-local_api_key"'):]
    assert out["gets"] == 2
    assert out["empty"][0] == 0 and "Paste the key first." in out["empty"][1]
    assert "Not saved: value: a key has no whitespace" in out["refused"] and out["refusedLeak"] is False
    assert out["declined"] == 0
    paths, asked, html = out["removed"]
    assert paths == ["/api/secrets/anthropic_api_key"] and asked.startswith("Remove the saved Anthropic key?")
    assert "Anthropic key removed." in html
    assert ">No key</span>" in html[html.index('id="setK-anthropic_api_key"'):html.index('id="setF-anthropic_model"')]
    call, body, html = out["test"]
    assert call == "POST /api/secrets/openrouter_api_key/test" and body is None
    assert '<p class="set-key-msg is-err" id="setKM-openrouter_api_key" role="status">Connection failed: 401 from openrouter.ai: invalid key</p>' in html


# =========================================================================== cards
@needs_node
def test_provider_and_profile_cards_mark_the_one_in_force_and_widening_asks_first():
    out = _async(r"""
serve();
await loadSettings();
out.prov = els.setProviders.innerHTML;
out.prof = els.setProfiles.innerHTML;
// Narrowing does not ask.
out.narrow = [setChoose("operating_profile", "local_only"), confirms.length, _set.pending.operating_profile, document.activeElement.id];
// Widening asks; declined, nothing changes.
confirmAnswer = false;
out.declined = [setChoose("operating_profile", "frontier"), confirms.at(-1), _set.pending.operating_profile];
confirmAnswer = true;
out.accepted = [setChoose("operating_profile", "frontier"), _set.pending.operating_profile];
out.prof2 = els.setProfiles.innerHTML;
setChoose("llm_provider", "local");
out.prov2 = els.setProviders.innerHTML;
out.n = els.setBarN.innerHTML;
""")
    prov = out["prov"]
    assert re.findall(r'data-value="(\w+)"', prov) == ["auto", "anthropic", "openrouter", "local", "none"]
    assert ('<div class="set-card is-on is-saved" id="setCard-llm_provider-openrouter" role="radio" aria-checked="true" '
            'tabindex="0" aria-describedby="setCD-llm_provider-openrouter"') in prov
    assert prov.count('role="radio"') == 5 and prov.count('tabindex="-1"') == 4
    assert "An API key, a model and a data policy. Requests leave this machine." in prov
    assert '<span class="egress-badge" data-class="cloud">cloud</span>' in prov
    assert '<span class="set-card-tag">in force</span>' in prov
    prof = out["prof"]
    assert re.findall(r'data-value="(\w+)"', prof) == ["offline_deterministic", "local_only", "hybrid", "frontier"]
    for line in ("Nothing leaves this machine: no model is called at all.",
                 "Nothing leaves this machine: models run here or on a lab host you declared.",
                 "Minimised, redacted context may reach a cloud provider; raw bytes and decompiled code stay here.",
                 "Cloud models may receive decompiled code and tool output, redacted and recorded in the ledger."):
        assert line in prof
    assert 'id="setCard-operating_profile-hybrid" role="radio" aria-checked="true"' in prof
    assert out["narrow"] == [True, 0, "local_only", "setCard-operating_profile-local_only"]
    ok, asked, still = out["declined"]
    assert ok is False and still == "local_only"
    assert asked.startswith("Widen the operating profile from local_only to frontier?")
    assert out["accepted"] == [True, "frontier"]
    assert 'class="set-card is-on" id="setCard-operating_profile-frontier"' in out["prof2"]
    assert 'class="set-card is-saved" id="setCard-operating_profile-hybrid"' in out["prof2"]
    assert 'class="set-card is-on" id="setCard-llm_provider-local"' in out["prov2"]
    assert out["n"] == "<strong>2 changes</strong>"


# =========================================================================== security
@needs_node
def test_the_security_section_says_where_things_are_and_whether_git_guards_them():
    out = _async(r"""
serve();
await loadSettings();
out.off = els.setSecurity.innerHTML;
serve({security:{...SECURITY, hook_active:true}});
await loadSettings();
out.on = els.setSecurity.innerHTML;
serve({security:{...SECURITY, hook_active:null, in_source_tree:true, secrets_file_mode:null}});
await loadSettings();
out.none = els.setSecurity.innerHTML;
out.noneHead = els.setWhere.innerHTML;
serve({security:{...SECURITY, secrets_file_mode:"0644"}});
await loadSettings();
out.open = els.setSecurity.innerHTML;
out.nav = [els.setNavLeft.hidden, els.setNavLeft.innerHTML];
out.head = els.setWhere.innerHTML;
""")
    off = out["off"]
    assert "<dt>Config folder</dt><dd><code>/Users/analyst/Library/Application Support/ReTrace</code>" in off
    assert ">outside the source folder</span>" in off and 'class="badge badge-ok"' in off
    assert "<dt>Settings file</dt><dd><code>/Users/analyst/Library/Application Support/ReTrace/settings.json</code></dd>" in off
    assert "<dt>Secrets file mode</dt><dd><code>0600</code><span class=\"set-sec-note\">readable by your user only</span></dd>" in off
    assert ">outside the source folder</span>" in out["head"] and out["nav"] == [True, ""]
    assert ">not active</span>" in off and '<code id="setHookCmd">sh scripts/install_git_hooks.sh</code>' in off
    assert 'data-set-copy="hook"' in off
    assert ">active</span>" in out["on"] and "setHookCmd" not in out["on"]
    assert ">git not available or not a git checkout</span>" in out["none"] and ">inside the source folder</span>" in out["none"]
    assert 'class="badge badge-deny"' in out["none"] and ">inside the source folder</span>" in out["noneHead"]
    # No key store yet: no mode to show, and no claim about who can read it.
    assert "no key store yet" in out["none"] and "readable by your user only" not in out["none"]
    assert "outside the source folder" not in out["noneHead"]
    # Any other mode is not private, and says so.
    assert "<code>0644</code>" in out["open"] and ">not private</span>" in out["open"]
    assert "readable by your user only" not in out["open"]


# =========================================================================== read-only and withheld
@needs_node
def test_a_field_the_api_does_not_change_is_disabled_and_says_where_to_set_it():
    out = _async(r"""
serve();
await loadSettings();
out.access = els["setG-access"].innerHTML;
setEdit("allowed_hosts", "evil.example");
setToggle("auth_required");
setReset("auth_trust_localhost");
out.pending = Object.keys(_set.pending);
""")
    a = out["access"]
    for key in ("auth_required", "auth_trust_localhost", "allowed_hosts"):
        row = _row(a, key)
        assert re.search(rf'id="setI-{key}"[^>]* disabled>', row), key
        assert ("Read-only here: set it in settings.json, the environment or <code>retrace config set</code>." in row), key
        assert "data-set-reset" not in row, key
        assert f"<span>env <code>REFORGE_{key.upper()}</code></span>" in row, "the variable that would set it"
        assert re.search(rf'<div class="set-f[^"]* is-ro[^"]*" id="setF-{key}"', a), key
    assert '<span class="badge set-src set-src-ro" title="Read-only here: set it in settings.json, the environment or `retrace config set`.">' in _row(a, "auth_required")
    # Changed from default is still said (the dot), but there is nothing to reset here.
    assert 'class="set-dot"' in _row(a, "auth_trust_localhost")
    assert out["pending"] == [], "no edit, toggle or reset reaches a read-only field"


@needs_node
def test_a_withheld_value_of_any_type_is_hidden_never_crashes_and_has_no_dot_or_reset():
    out = _async(r"""
const W = (k, type, def, extra) => F(k, "reports", type, null, def, Object.assign({withheld:true}, extra || {}));
serve({schema: [...SCHEMA, W("w_bool", "bool", false), W("w_int", "int", 3, {min:1}), W("w_dict", "dict", {}),
  W("w_enum", "str", "a", {enum:["a", "b"]}), W("w_adv", "str", "", {advanced:true}),
  W("w_env", "str", "", {source:"env", writable:false, env_var:"REFORGE_W_ENV"})]});
await loadSettings();
out.html = ["setG-models", "setG-access", "setG-reports"].map(id => els[id].innerHTML).join("");
out.dirty = Object.values(_set.byKey).filter(f => f.withheld).map(f => setChanged(_set, f));
setEdit("local_keep_alive", "5m");
setReset("w_int");
setToggle("w_bool");
out.pending = Object.keys(_set.pending);
setSearch("keep alive");
out.found = els["setG-models"].innerHTML.includes('id="setF-local_keep_alive"');
""")
    h = out["html"]
    assert out["dirty"] == [False] * 8 and out["pending"] == [] and out["found"] is True
    for key in ("cors_allow_origins", "local_keep_alive", "w_bool", "w_int", "w_dict", "w_enum", "w_adv"):
        row = _row(h, key)
        assert (f'<input id="setI-{key}" class="field-in mono set-in set-withheld" type="text" value="" placeholder="hidden"' in row), key
        assert re.search(rf'id="setI-{key}"[^>]* disabled>', row), key
        assert f'<label class="set-f-l" id="setL-{key}" for="setI-{key}">' in row, key
        assert "Hidden: the value looks like a credential. Edit settings.json." in row, key
        assert 'class="set-dot"' not in row and "data-set-reset" not in row, key
        assert '<span class="badge set-hidden"' in row and "Read-only here:" not in row, key
    assert "null" not in _row(h, "cors_allow_origins").split("set-f-ctl")[1]
    env = _row(h, "w_env")
    assert "Hidden: the value looks like a credential. Read-only: set by REFORGE_W_ENV in the environment." in env
    assert "Edit settings.json" not in env


@needs_node
def test_a_409_reopens_the_review_on_the_keys_it_names_and_only_the_confirm_sends_it():
    out = _async(r"""
serve();
routes["POST /api/settings/preview"] = {status:200, body:{changes:[
  {key:"local_base_url", from:"http://127.0.0.1:11434/v1", to:"http://gpu-box.lan:11434/v1", relaxes:false},
  {key:"analyst_name", from:"", to:"Ada", relaxes:false}], errors:[], warnings:[]}};
routes["POST /api/settings"] = (init) => JSON.parse(init.body).confirm_relaxation === true
  ? {status:200, body:SETTINGS}
  : {status:409, body:{error:{code:"relaxation_unconfirmed", message:"confirm the relaxation"}, relaxed:["local_base_url", "local_model_hosts"]}};
await loadSettings();
setEdit("local_base_url", "http://gpu-box.lan:11434/v1");
setEdit("analyst_name", "Ada");
await setSave();                                   // the preview saw no relaxation: straight to POST
out.first = sent.filter(s => s.method === "POST" && s.path === "/api/settings").map(s => s.body);
out.open = !els.setReviewModal.hidden;
out.review = els.setReviewBody.innerHTML;
out.confirmShown = !els.setConfirmWrap.hidden;
out.blocked = els.setReviewSave.disabled;
out.msg = els.setMsg.textContent;
out.pending = Object.keys(_set.pending).sort();
_set.confirmed = true; setPaintReview(_set);
await setConfirmSave();
out.second = sent.filter(s => s.method === "POST" && s.path === "/api/settings").map(s => s.body).at(-1);
out.done = [Object.keys(_set.pending), _set.relaxed, els.setMsg.textContent];
""")
    assert out["first"] == [{"local_base_url": "http://gpu-box.lan:11434/v1", "analyst_name": "Ada", "persist": True}]
    assert out["open"] is True and out["confirmShown"] is True and out["blocked"] is True
    r = out["review"]
    assert '<tr class="is-relax is-flagged"><th scope="row"><span class="set-rv-l">Base URL</span><code>local_base_url</code></th>' in r
    assert '<tr class=""><th scope="row"><span class="set-rv-l">Your name</span>' in r
    assert r.index("local_base_url</code></th>") < r.index("analyst_name</code></th>"), "the flagged key first"
    assert "The server counts these changes as relaxing the posture: <code>local_base_url</code>, <code>local_model_hosts</code>." in r
    assert "Also counted as relaxations: <code>local_model_hosts</code>." in r
    assert '<span class="set-rv-relaxn">1 relaxation</span>' in r
    assert out["msg"] == "Not saved: confirm the relaxations first (local_base_url, local_model_hosts)."
    assert out["pending"] == ["analyst_name", "local_base_url"], "nothing is lost"
    assert out["second"] == {"local_base_url": "http://gpu-box.lan:11434/v1", "analyst_name": "Ada", "persist": True,
                             "confirm_relaxation": True}
    assert out["done"] == [[], [], "2 changes saved."]


@needs_node
def test_copies_left_outside_the_protected_folder_are_red_in_the_nav_the_head_and_security():
    out = _async(r"""
serve({security:{...SECURITY, leftovers:["/Users/analyst/src/ReTrace/.reforge_secrets.json", "/Users/analyst/src/ReTrace/settings.json"]}});
await loadSettings();
out.nav = [els.setNavLeft.hidden, els.setNavLeft.innerHTML];
out.head = els.setWhere.innerHTML;
out.sec = els.setSecurity.innerHTML;
serve({security:{...SECURITY, leftovers:["/Users/analyst/state/.reforge_harness_token"]}});
await loadSettings();
out.one = [els.setNavLeft.innerHTML, els.setWhere.innerHTML];
setSearch("leftovers");
out.search = els["setSec-security"].hidden;
""")
    hidden, badge = out["nav"]
    assert hidden is False and badge == '2<span class="sr-only"> copies outside the protected folder</span>'
    head, sec = out["head"], out["sec"]
    assert ('<button class="badge badge-deny set-left-badge" type="button" data-set-left="1" aria-controls="setSec-security">' in head
            and "2 copies left outside the protected folder</button>" in head)
    assert "outside the source folder" not in head and "outside the source folder" not in sec
    assert sec.index('id="setLeftovers"') < sec.index('<dl class="set-dl">'), "the copies come first"
    for path in ("/Users/analyst/src/ReTrace/.reforge_secrets.json", "/Users/analyst/src/ReTrace/settings.json"):
        assert f"<li><code>{path}</code></li>" in sec
    assert "This copy is outside the protected folder and could be committed. Move or delete it, then restart." in sec
    assert out["one"][0] == '1<span class="sr-only"> copy outside the protected folder</span>'
    assert "1 copy left outside the protected folder" in out["one"][1]
    assert out["search"] is False


# =========================================================================== the real backend's answers
@pytest.fixture()
def real(tmp_path, monkeypatch):
    """GET answers built by the real backend in a temporary config folder: the schema (with an
    environment variable set, a credential-shaped list and string written by hand), the running
    configuration, the key status and the security route."""
    from fastapi.testclient import TestClient

    from reforge import auth, config, secret_store, server
    from reforge import settings as settings_mod

    for var in secret_store.ENV_VARS.values():
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(config, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(config, "SECRETS_FILE", tmp_path / ".reforge_secrets.json")
    monkeypatch.setattr(config, "SETTINGS_FILE", tmp_path / "settings.json")
    monkeypatch.setattr(config, "STATE_ROOT", tmp_path)
    saved = (config.SETTINGS, dict(config._secrets))
    auth.atomic_write_json(tmp_path / ".reforge_secrets.json", {"auth_token": config.AUTH_TOKEN})
    config._apply_secrets({"auth_token": config.AUTH_TOKEN})
    # Values a hand may have written into settings.json; the writer would refuse them.
    effective = settings_mod.Settings(cors_allow_origins=["https://" "ghp_" + "Z" * 36 + ".example"],
                                      local_keep_alive="sk-or-" "v1-" + "a" * 48)
    monkeypatch.setattr(config, "SETTINGS", effective)
    config._export()
    try:
        with TestClient(server.app) as c:
            c.headers.update({"X-Reforge-Token": config.AUTH_TOKEN})
            answers = {"settings": c.get("/api/settings").json(), "secrets": c.get("/api/secrets").json(),
                       "security": c.get("/api/settings/security").json()}
            (tmp_path / ".reforge_secrets.json").unlink()
            answers["security_no_store"] = c.get("/api/settings/security").json()
    finally:
        config.SETTINGS = saved[0]
        config._apply_secrets(saved[1])
        config._export()
    answers["schema"] = settings_mod.schema(effective, tmp_path, environ={"REFORGE_TOOL_CALL_TIMEOUT": "90"})
    # `leftovers` arrives with fix27b; until then the route does not send it.
    for key in ("security", "security_no_store"):
        answers[key].setdefault("leftovers", [])
    return answers


@needs_node
def test_the_real_schema_renders_read_only_withheld_and_env_rows(real):
    schema = real["schema"]
    ro = [f["key"] for f in schema if not f["writable"]]
    withheld = [f["key"] for f in schema if f.get("withheld")]
    from reforge.settings import API_READ_ONLY
    assert set(ro) == set(API_READ_ONLY) | {"tool_call_timeout"}, "the API's read-only list, plus the env one"
    assert {"cors_allow_origins", "local_keep_alive"} <= set(withheld)
    assert all(f["value"] is None for f in schema if f.get("withheld"))
    out = _async(r"""
const REAL = __REAL__;
serve({schema: REAL.schema, settings: REAL.settings, secrets: REAL.secrets, security: REAL.security});
await loadSettings();
_set.showAdvanced = true; setRender();
out.errors = _set.loadErrors.length;
out.html = ["models", "profile", "safety", "analysis", "tools", "reports", "access", "advanced"].map(g => els["setG-" + g].innerHTML).join("");
out.cards = [els.setProviders.innerHTML.split('role="radio"').length - 1, els.setProfiles.innerHTML.split('role="radio"').length - 1];
out.sec = els.setSecurity.innerHTML;
out.head = els.setWhere.innerHTML;
serve({schema: REAL.schema, settings: REAL.settings, secrets: REAL.secrets, security: REAL.security_no_store});
await loadSettings();
out.secNoStore = els.setSecurity.innerHTML;
""".replace("__REAL__", json.dumps(real)))
    h = out["html"]
    assert out["errors"] == 0 and out["cards"] == [5, 4]
    cards = {"llm_provider", "operating_profile"}
    for f in schema:
        if f["key"] not in cards:
            assert f'id="setF-{f["key"]}"' in h, f["key"]
    for key in ro:
        if key in cards:
            continue
        row = _row(h, key)
        assert re.search(rf'id="setI-{key}"[^>]* disabled>', row), key
        assert "data-set-reset" not in row, key
        assert ("Read-only here: set it in settings.json" in row or "Read-only: set by" in row or "Hidden:" in row), key
    # The whole Access section is read-only here.
    access = [f["key"] for f in schema if f["group"] == "access"]
    assert access and set(access) <= set(ro)
    for key in ("cors_allow_origins", "local_keep_alive"):
        row = _row(h, key)
        assert 'placeholder="hidden"' in row and "Hidden: the value looks like a credential. Edit settings.json." in row
        assert 'class="set-dot"' not in row
    for secret in ("ghp_" + "Z" * 36, "sk-or-" "v1-" + "a" * 48):
        assert secret not in h
    env = _row(h, "tool_call_timeout")
    assert "env: REFORGE_TOOL_CALL_TIMEOUT</span>" in env and re.search(r'id="setI-tool_call_timeout"[^>]* disabled>', env)
    # Security, as the route answers it: the store written 0600, then no store at all.
    assert real["security"]["secrets_file_mode"] == "0600" and real["security_no_store"]["secrets_file_mode"] is None
    assert "readable by your user only" in out["sec"] and f"<code>{real['security']['config_dir']}</code>" in out["sec"]
    assert "no key store yet" in out["secNoStore"] and "readable by your user only" not in out["secNoStore"]
    assert ">outside the source folder</span>" in out["head"]


# =========================================================================== escaping
@needs_node
def test_everything_the_server_says_is_escaped():
    out = _async(r"""
const P = __PAYLOAD__;
const bad = SCHEMA.map(f => ({...f, label: f.label + P, help: f.help + P}));
bad.push({key:"x_payload", group:"reports", label:P, help:P, type:"str", default:P, value:P, source:"default", relaxes:false, restart:false, advanced:false, writable:true, env_var:P});
bad.push({key:"y_payload", group:"reports", label:"Choice", help:"h", type:"str", enum:[P, "b"], default:P, value:"b", source:"default", relaxes:false, restart:false, advanced:false, writable:true, env_var:"REFORGE_Y"});
bad.push({key:"z_payload", group:"reports", label:"Read-only", help:"h", type:"str", default:"", value:"v", source:"default", relaxes:false, restart:false, advanced:false, writable:false, env_var:P});
serve({schema: bad, settings: {...SETTINGS, settings_file: P, local_endpoint_problem: P, settings_unreadable: [P]},
       security: {...SECURITY, config_dir: P, secrets_file_mode: P, hook_command: P, leftovers: [P]}});
routes["POST /api/settings/preview"] = {status:200, body:{changes:[{key:"x_payload", from:P, to:P + "2", relaxes:true}], errors:[P], warnings:[P]}};
routes["POST /api/secrets/anthropic_api_key/test"] = {status:200, body:{ok:true, detail:P}};
await loadSettings();
setSearch(P); setSearch("");
setEdit("x_payload", "z");
await setSave();
await setKeyTest("anthropic_api_key");
routes["POST /api/settings"] = {status:422, body:{detail:["x_payload: " + P, P]}};
_set.review = null;
await setCommit(_set);
routes["POST /api/settings"] = {status:409, body:{error:{code:"relaxation_unconfirmed", message:P}, relaxed:["x_payload", P]}};
await setCommit(_set, false);
out.review409 = els.setReviewBody.innerHTML;
out.html = Object.values(els).map(e => e.innerHTML).join("\n");
out.parts = {review: els.setReviewBody.innerHTML, security: els.setSecurity.innerHTML, where: els.setWhere.innerHTML,
  problems: els.setProblems.innerHTML, reports: els["setG-reports"].innerHTML, models: els["setG-models"].innerHTML,
  msg: els.setMsg.textContent};
""".replace("__PAYLOAD__", json.dumps(PAYLOAD)))
    html = out["html"]
    assert "<img" not in html and "<script" not in html
    escaped = "&quot;&gt;&lt;img src=x onerror=alert(1)&gt;"
    for name, part in out["parts"].items():
        if name != "msg":
            assert escaped in part, f"the payload did not reach {name}: the check would prove nothing"
    # In a label, a help line, an option, a default, a value, a diff, an error and a test detail.
    rep = out["parts"]["reports"]
    assert f'<option value="{escaped}' in rep and f'value="{escaped}' in rep and f"default <code>{escaped}" in rep
    assert f'<code class="set-v-from">{escaped}' in out["parts"]["review"]
    assert f"Connection works: {escaped}" in out["parts"]["models"]
    assert PAYLOAD in out["parts"]["msg"], "textContent carries it as text"
    assert f"<code>{escaped}" in out["review409"], "a key a 409 names is escaped too"
    assert f"<li><code>{escaped}" in out["parts"]["security"], "and a leftover path"
    assert f"env <code>{escaped}" in rep, "and a read-only field's variable"


# =========================================================================== CSP, tokens, owner rules, English
def test_the_settings_code_keeps_to_the_csp_the_tokens_and_the_owner_rules():
    section = _SET + _WIRING
    assert not re.search(r"""\sstyle\s*=\s*["'\\$]""", section)
    assert not re.search(r"""\son[a-z]+\s*=\s*["'\\]""", section)
    # Value checks (a string, an object) are fine; a guard on whether a symbol exists is not.
    assert not re.search(r"""typeof\s+[\w.]+\s*[!=]==?\s*["'](?:function|undefined)""", section), \
        "no typeof guards for same-file symbols"
    assert not re.search(r"esc\((?:[^()]|\([^()]*\))*\)\.slice\(", section)
    assert ".innerHTML = " in section and "textContent" in section
    for token in ("--set-changed:", "--set-pending:", "--set-relax:", "--set-error:", "--set-error-line:",
                  "--on-set-error:", "--set-nav-w:", "--set-ctl-w:"):
        assert token in CSS, token
    for rule in (".set-layout{", ".set-nav-i[aria-current=\"true\"]{", ".set-f.is-pending{", ".set-f.has-err{",
                 ".set-relax{", ".set-card.is-on{", ".set-sw[aria-checked=\"true\"] .set-sw-knob{", ".set-bar{",
                 ".set-rv-tbl tr.is-relax{", ".set-dl{", ".set-nav-alert{", ".set-left{", ".set-rv-tbl tr.is-flagged{",
                 ".set-hidden{", ".set-src-ro{"):
        assert rule in CSS, rule
    # Keys: never a value attribute on the password input, never a masked fragment.
    assert 'type="password" autocomplete="off" data-1p-ignore data-lpignore="true" data-bwignore' in _SET
    assert "new-password" not in _SET
    assert "masked" not in _SET


def test_the_settings_text_is_english():
    from tests.test_localization_a11y import _IT_WORD
    strings = re.findall(r'"((?:[^"\\\n]|\\.){12,})"|`([^`]{12,})`', _SET + _WIRING)
    words = " ".join(a or b for a, b in strings)
    assert not _IT_WORD.search(words), _IT_WORD.search(words)
    view = HTML[HTML.index('<section id="view-settings"'):HTML.index("</section>\n  </div>\n</main>")]
    assert not _IT_WORD.search(re.sub(r"<[^>]+>", " ", view))
