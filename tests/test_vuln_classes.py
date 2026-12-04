"""W4-1: vulnerability-class coverage.

The checklists left the code: one Markdown file per class in `reforge/knowledge/checklists/`,
shipped in the wheel with the rest of the built-in methodology. Each file is also the class's
taxonomy (key, CWE ids, aliases, default severity, a CVSS starting point), so `vuln_checklist`,
`exploitability` and `consult_methodology` read the same source. The classes GPI reports on thick
clients and deployments (CWE-603, 798, 319, 732, 427) and the native ones the old list missed
(heap, use after free, races, IPC, deserialization, IOCTL) are covered.

These tests pin: the taxonomy is well formed and unambiguous; every former key and alias still
resolves; each class's CVSS starting point agrees with its default severity; the CVSS starting
point never becomes a stored score by itself (ADR 0007: the model owns the vector, ReTrace
estimates none); the built-in methodology is found from an installed package with no analyst
directory; the roles name valid keys and get the tool to look them up.
"""
from __future__ import annotations

import asyncio
import fnmatch
import json
import re
from pathlib import Path

try:
    import tomllib                      # 3.11+
except ModuleNotFoundError:          # 3.10: the backport, in the dev extra
    import tomli as tomllib  # type: ignore[no-redef]

import pytest

from reforge import agent, config, evidence, knowledge, team
from reforge.engine import cvss
from reforge.llm import ToolCall, TurnResult
from reforge.session import Session

PKG = Path(agent.__file__).resolve().parent
ROOT = PKG.parent
CLASSES = knowledge.vuln_classes()
HUNTABLE = {k: c for k, c in CLASSES.items() if c.scoring != "workflow"}

#: The classes the backlog targets (W4-1), and the class each must resolve to.
TARGET_CWES = {"CWE-603": "client_side_auth", "CWE-798": "hardcoded_secret",
               "CWE-319": "cleartext_transport", "CWE-732": "insecure_permissions",
               "CWE-427": "dll_hijack", "CWE-121": "buffer_overflow"}

#: What `_handle_vuln_checklist` accepted before W4-1 (its key list and alias table).
LEGACY = {
    "command_injection": "command_injection", "buffer_overflow": "buffer_overflow",
    "format_string": "format_string", "integer_overflow": "integer_overflow",
    "path_traversal": "path_traversal", "dll_hijack": "dll_hijack",
    "weak_crypto": "weak_crypto", "hardcoded_secret": "hardcoded_secret",
    "exploitability_triage": "exploitability_triage", "overview": "overview",
    "cwe_78": "command_injection", "command": "command_injection", "exec": "command_injection",
    "overflow": "buffer_overflow", "bof": "buffer_overflow", "stack_overflow": "buffer_overflow",
    "cwe_121": "buffer_overflow", "cwe_120": "buffer_overflow", "fmt": "format_string",
    "cwe_134": "format_string", "intoverflow": "integer_overflow", "cwe_190": "integer_overflow",
    "traversal": "path_traversal", "cwe_22": "path_traversal", "dll": "dll_hijack",
    "side_loading": "dll_hijack", "cwe_427": "dll_hijack", "cwe_426": "dll_hijack",
    "crypto": "weak_crypto", "cwe_327": "weak_crypto", "cwe_328": "weak_crypto",
    "secret": "hardcoded_secret", "secrets": "hardcoded_secret", "cwe_798": "hardcoded_secret",
}


def _run(coro):
    return asyncio.run(coro)


# --------------------------------------------------------------------------- the taxonomy
def test_every_checklist_file_is_a_class_named_after_its_file():
    files = sorted(p.stem for p in knowledge.CHECKLIST_DIR.glob("*.md"))
    assert files == sorted(CLASSES), "a checklist file failed to load or two share a key"
    assert len(HUNTABLE) >= 20
    for key, c in CLASSES.items():
        assert c.title and c.lines, key
        assert c.source == f"retrace/checklists/{key}.md"


@pytest.mark.parametrize("key", sorted(HUNTABLE))
def test_every_class_has_cwes_a_severity_and_a_valid_cvss_starting_point(key):
    c = HUNTABLE[key]
    assert c.cwe and all(re.fullmatch(r"CWE-\d{1,4}", w) for w in c.cwe), c.cwe
    assert c.severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    assert c.cvss_basis, "the starting point says why each metric has its value"
    v = cvss.parse(c.cvss)
    assert cvss.vector(v) == c.cvss, "written canonically, as the engine prints it"
    if c.scoring == "memory":
        assert c.mitigations, "a memory class names the mitigations exploitability weighs"
    else:
        # The suggestion and the verdict agree: a HIGH class does not suggest a MEDIUM vector.
        assert cvss.band(cvss.score(v)) == c.severity, (key, cvss.score(v))


def test_no_cwe_or_alias_names_two_classes():
    owner = {}
    for c in CLASSES.values():
        for name in (c.key, *c.aliases, *(w.lower().replace("-", "_") for w in c.cwe)):
            assert owner.setdefault(name, c.key) == c.key, (name, owner[name], c.key)


@pytest.mark.parametrize("asked,key", sorted(LEGACY.items()))
def test_every_former_key_and_alias_still_resolves(asked, key):
    assert knowledge.resolve_class(asked) == key


@pytest.mark.parametrize("cwe,key", sorted(TARGET_CWES.items()))
def test_the_target_cwes_resolve_in_every_spelling(cwe, key):
    n = cwe.split("-")[1]
    for spelling in (cwe, cwe.lower(), f"cwe_{n}", f"CWE {n}", f"{cwe}: something the model wrote"):
        assert knowledge.resolve_class(spelling) == key, spelling
    assert cwe in CLASSES[key].cwe


def test_an_unknown_class_resolves_to_nothing():
    for asked in ("", "banana", "cwe-99999", "CWE-1"):
        assert knowledge.resolve_class(asked) is None, asked


# --------------------------------------------------------------------------- vuln_checklist
def test_the_tool_description_lists_every_class_key():
    desc = agent.VULN_CHECKLIST["description"]
    for key in HUNTABLE:
        assert re.search(rf"(?<![a-z_]){key}(?![a-z_])", desc), key
    assert "CWE id" in desc


def test_a_cwe_id_returns_that_classes_checklist():
    s = Session("w41", "w41")
    out = _run(agent._handle_vuln_checklist(s, {"vuln_class": "CWE-603"}))
    assert out.startswith("Checklist — client_side_auth (CWE-603")
    assert "Static proof" in out and "Not a finding" in out and "Runtime" in out
    assert "Default severity HIGH" in out and "exploitability(vuln_class='client_side_auth'" in out


def test_an_unknown_class_says_so_and_lists_the_keys():
    s = Session("w41", "w41")
    out = _run(agent._handle_vuln_checklist(s, {"vuln_class": "banana"}))
    assert out.startswith("No checklist matches that class")
    assert "Checklist — overview" in out
    for key in HUNTABLE:
        assert key in out.split("Available classes")[1], key
    plain = _run(agent._handle_vuln_checklist(s, {}))
    assert plain.startswith("Checklist — overview") and "No checklist matches" not in plain


def test_the_checklists_name_only_registered_debugger_functions():
    """The x64dbg names the model reads must be ones the server registers (W2-12); the names the
    checklists use are the ones the former in-code checklists used."""
    text = json.dumps(agent._CHECKLISTS)
    for name in ("BreakAtApiAndInspect", "BreakAndInspect", "ReadCallArguments"):
        assert name in text
    assert list(agent._CHECKLISTS)[0] == "overview"


# --------------------------------------------------------------------------- exploitability
def _verdict(**args):
    s = Session("w41", "w41")
    return _run(agent._handle_exploitability(s, args))


def _severity(text):
    return text.split("Proposed severity: **", 1)[1].split("**", 1)[0]


def _suggested(text):
    m = re.search(r"CVSS starting point \(a suggestion, not a score\): (\S+) \(([\d.]+)\)", text)
    return (m.group(1), float(m.group(2))) if m else None


def test_a_client_side_check_gets_its_class_verdict_and_a_cvss_starting_point():
    out = _verdict(vuln_class="client_side_auth", reachable="yes", controllable="yes")
    assert _severity(out) == "HIGH"
    assert "generic verdict" not in out and "intrinsic severity of the class" in out
    assert "- CWE: CWE-603" in out
    vec, score = _suggested(out)
    assert vec == CLASSES["client_side_auth"].cvss
    assert score == cvss.score(cvss.parse(vec))
    assert "cvss_rationale" in out and "a HYPOTHESIS gets no cvss_vector" in out


@pytest.mark.parametrize("cwe,key", sorted(TARGET_CWES.items()))
def test_every_target_cwe_gets_a_class_verdict(cwe, key):
    out = _verdict(vuln_class=cwe, reachable="yes", controllable="unknown")
    assert f"class: {key}" in out and "generic verdict" not in out
    assert _suggested(out)[0] == CLASSES[key].cvss


def test_an_unreachable_flaw_gets_no_vector():
    out = _verdict(vuln_class="CWE-732", reachable="no")
    assert _severity(out) == "LOW" and _suggested(out) is None


def test_an_unknown_class_stays_generic_without_a_vector():
    out = _verdict(vuln_class="something new", reachable="yes")
    assert _severity(out) == "MEDIUM" and "generic verdict" in out
    assert _suggested(out) is None and "- CWE:" not in out


def test_a_dll_hijack_is_no_longer_scored_as_remote_code_execution():
    """It was in the exec set: controllable meant CRITICAL. Planting a library is a local attack."""
    out = _verdict(vuln_class="dll_hijack", reachable="yes", controllable="yes")
    assert _severity(out) == "HIGH" and "AV:L" in _suggested(out)[0]


def _mitigations(**missing):
    names = {"dep": "DEP / NX", "aslr": "ASLR (DYNAMICBASE)", "gs": "Stack canary (/GS)"}
    return [{"name": label, "present": not missing.get(key, False), "detail": ""}
            for key, label in names.items()]


def test_a_heap_class_is_not_raised_by_a_missing_stack_canary():
    s = Session("w41", "w41")
    s.target_profile = {"mitigations": _mitigations(gs=True)}
    args = {"reachable": "yes", "controllable": "no"}
    heap = _run(agent._handle_exploitability(s, {"vuln_class": "out_of_bounds", **args}))
    stack = _run(agent._handle_exploitability(s, {"vuln_class": "buffer_overflow", **args}))
    assert _severity(heap) == "MEDIUM" and "does not stop a heap or lifetime bug" in heap
    assert _severity(stack) == "HIGH"
    s.target_profile = {"mitigations": _mitigations(dep=True)}
    uaf = _run(agent._handle_exploitability(s, {"vuln_class": "CWE-416", **args}))
    assert _severity(uaf) == "HIGH" and "class: use_after_free" in uaf


# --------------------------------------------------------------------------- ADR 0007
class _Model:
    available = True

    def __init__(self, script):
        self.script = list(script)
        self.requests = []

    async def run(self, system, history, tools, on_delta):
        self.requests.append([t["name"] for t in tools])
        if self.script:
            return TurnResult("", [self.script.pop(0)], "tool_use", {})
        return TurnResult("Done.", [], "end", {})


class _Host:
    def catalog(self):
        return []

    async def call(self, qualified, args):
        return {"is_error": False, "text": "ok"}


async def _no_static(session):
    return None


def _turn(monkeypatch, session, script, provider="anthropic"):
    from reforge.tool_registry import ToolRegistry
    monkeypatch.setattr(config, "LLM_PROVIDER", provider)
    monkeypatch.setattr(config, "FINDING_AUTHORITY", "llm")
    monkeypatch.setattr(config, "SAFETY_MODE", "autonomous")
    monkeypatch.setattr(agent, "_ensure_static", _no_static)
    model = _Model(script)
    monkeypatch.setattr(agent, "get_llm", lambda route=None: model)
    monkeypatch.setattr(config, "MAX_AGENT_STEPS", len(script) + 1)
    host = _Host()
    _run(agent.run_turn(session, host=host, registry=ToolRegistry(host), user_text=""))
    return model


def _results(session):
    return [r for m in session.messages for r in m.get("results", []) or []]


def test_the_cvss_suggestion_never_becomes_a_score_by_itself(monkeypatch):
    """ADR 0007 rule 7: exploitability suggests a vector; only a vector the model writes into
    add_finding is stored. A finding recorded after the suggestion, without a vector, has none."""
    s = Session("w41", "w41")
    eid = s.add_evidence(evidence.make("ghidra", "decompiled login", "if (cmp == 0) grant();",
                                       tool_name="ghidra__decompile_function"))
    finding = {"title": "Supervisor override decided on the client", "severity": "HIGH",
               "status": "CONFIRMED", "cwe": "CWE-603", "location": "login_check",
               "plain": "The program decides locally.", "description": "Local compare.",
               "evidence_refs": [eid]}
    _turn(monkeypatch, s, [
        ToolCall("c1", "exploitability", {"vuln_class": "CWE-603", "reachable": "yes",
                                          "controllable": "yes"}),
        ToolCall("c2", "add_finding", finding)])
    verdict = _results(s)[0]["content"]
    assert "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N" in verdict
    assert len(s.findings) == 1
    f = s.findings[0]
    assert not f.get("cvss_vector") and not f.get("cvss_score"), f
    assert not f.get("llm_cvss_vector")


# --------------------------------------------------------------------------- the knowledge base
def _kb(tmp_path, analyst=None):
    kb = knowledge.KnowledgeBase(analyst or (tmp_path / "absent"), builtin=knowledge.BUILTIN_DIR)
    kb.build()
    return kb


def test_the_built_in_methodology_is_found_without_an_analyst_directory(tmp_path):
    kb = _kb(tmp_path)
    assert kb.sources and all(src.startswith("retrace/") for src in kb.sources)
    hit = kb.search("client side authentication compare branch server", 3)[0]
    assert hit["source"] == "retrace/checklists/client_side_auth.md"
    assert "key:" not in hit["text"] and "cvss:" not in hit["text"], "front matter is not a passage"
    assert kb.search("cleartext credentials TLS", 3)[0]["source"].startswith("retrace/")


def test_the_reconstruct_roles_query_finds_a_recipe(tmp_path):
    """W0-3 took the engagement-derived notes out; the role's query found nothing."""
    prompt = team.load_roles()["reconstruct"]["prompt"]
    queries = re.findall(r'"(reconstruction [a-z+#]+)"', prompt)
    assert queries, prompt
    kb = _kb(tmp_path)
    for q in queries:
        top = kb.search(q, 1)[0]
        assert top["source"] == "retrace/reconstruction.md", q
        assert "Delphi" in top["text"] and "EAX, EDX and ECX" in top["text"]


def test_markdown_is_cut_at_headings():
    text = "# Title\n\nIntro that is long enough to stand alone as a passage, " + "x" * 80 + "\n\n" \
           "## First\n" + "first " * 30 + "\n## Second\n" + "second " * 30
    parts = knowledge.KnowledgeBase._split_markdown(text)
    assert [p.splitlines()[0] for p in parts] == ["# Title", "## First", "## Second"]


def test_analyst_books_are_indexed_beside_the_built_in_text_and_copies_are_not(tmp_path):
    mine = tmp_path / "books"
    mine.mkdir()
    (mine / "notes.md").write_text("# Notes\nOur own procedure for auditing thick clients that "
                                   "embed an OCI logon with a fixed schema account.\n" * 3,
                                   encoding="utf-8")
    shipped = knowledge.BUILTIN_DIR / "vuln_research_methodology.md"
    (mine / "vuln_research_methodology.md").write_bytes(shipped.read_bytes())
    kb = _kb(tmp_path, mine)
    assert "notes.md" in kb.sources
    assert "vuln_research_methodology.md" not in kb.sources, "an old copy is indexed twice"
    assert "retrace/vuln_research_methodology.md" in kb.sources
    assert kb._cache_path() != knowledge.KnowledgeBase(mine)._cache_path()
    assert kb._cache_path().resolve().is_relative_to(Path(config.STATE_ROOT).resolve())


def test_get_kb_includes_the_built_in_methodology(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "KNOWLEDGE_DIR", tmp_path / "nothing-here")
    monkeypatch.setattr(knowledge, "_KB", None)
    hits = knowledge.get_kb().search("unquoted service path", 2)
    assert hits and hits[0]["source"] == "retrace/checklists/insecure_service.md"
    monkeypatch.setattr(knowledge, "_KB", None)


def test_consult_methodology_answers_from_the_package(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "KNOWLEDGE_DIR", tmp_path / "nothing-here")
    monkeypatch.setattr(knowledge, "_KB", None)
    monkeypatch.setattr(agent, "get_kb", knowledge.get_kb)
    out = _run(agent._handle_consult(Session("w41", "w41"), {"query": "use after free"}))
    assert "No methodology passages found" not in out
    assert "retrace/checklists/use_after_free.md" in out
    monkeypatch.setattr(knowledge, "_KB", None)


# --------------------------------------------------------------------------- packaging
def test_the_built_in_methodology_ships_in_the_wheel():
    """The methodology lived in `knowledge/`, outside the package: a wheel had none, and
    consult_methodology answered "No methodology passages found" on every installed copy."""
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    patterns = data["tool"]["setuptools"]["package-data"]["reforge"]
    assert knowledge.BUILTIN_DIR.is_relative_to(PKG)
    shipped = [p.relative_to(PKG).as_posix() for p in knowledge.BUILTIN_DIR.rglob("*.md")]
    assert "knowledge/vuln_research_methodology.md" in shipped
    assert "knowledge/reconstruction.md" in shipped
    assert len([p for p in shipped if p.startswith("knowledge/checklists/")]) == len(CLASSES)
    for rel in shipped:
        assert any(fnmatch.fnmatch(rel, pat) for pat in patterns), rel
    assert not (ROOT / "knowledge" / "vuln_research_methodology.md").exists() or \
        not _tracked("knowledge/vuln_research_methodology.md")


def _tracked(path):
    import subprocess
    out = subprocess.run(["git", "ls-files", "--error-unmatch", path], cwd=ROOT,
                         capture_output=True, text=True)
    return out.returncode == 0


# --------------------------------------------------------------------------- roles
_KEY_WORD = re.compile(r"(?<![A-Za-z0-9_])[a-z]+(?:_[a-z]+)*(?![A-Za-z0-9_])")
#: The lists after "vuln_checklist(<key>)" in a role prompt, up to the sentence's end.
_KEY_LIST = re.compile(r"(?:Native code|A client of a server or database|proves each class): ([a-z_, \n]+)\.")


def _named_keys(prompt):
    return {w for w in _KEY_WORD.findall(prompt) if w in CLASSES}


def test_every_key_a_role_lists_is_a_class():
    checked = 0
    for name, role in team.load_roles().items():
        for listing in _KEY_LIST.findall(role["prompt"]):
            for key in re.split(r"[,\s]+", listing.strip()):
                assert key in HUNTABLE, (name, key)
                checked += 1
    assert checked >= 20, "the role prompts no longer list the class keys"


def test_every_class_is_some_roles_job():
    roles = team.load_roles()
    named = {}
    for name, role in roles.items():
        for key in _named_keys(role["prompt"]):
            named.setdefault(key, set()).add(name)
    assert set(HUNTABLE) <= set(named), sorted(set(HUNTABLE) - set(named))
    assert {"client_side_auth", "client_sql", "hardcoded_secret",
            "cleartext_transport"} <= {k for k, r in named.items() if "static" in r}
    assert {"insecure_permissions", "insecure_service", "dll_hijack",
            "cleartext_storage"} <= {k for k, r in named.items() if "deployment" in r}


@pytest.mark.parametrize("role", ["static", "deployment", "dynamic"])
def test_a_role_that_names_classes_is_given_the_checklist_on_a_local_model(role, monkeypatch):
    """A small model told to call vuln_checklist must be able to: the local meta set leaves the
    tool out, so the role brings it (front matter `meta_tools`)."""
    from reforge.tool_registry import ToolRegistry
    monkeypatch.setattr(config, "LLM_PROVIDER", "local")
    s = Session("w41", "w41")
    s.mode = "static"
    s.active_role = team.load_roles()[role]
    assert "vuln_checklist" in s.active_role["prompt"]
    names = [t["name"] for t in agent.build_tools(s, ToolRegistry(_Host()), provider="local")]
    assert "vuln_checklist" in names


def test_a_local_static_role_looks_up_a_class_by_cwe(monkeypatch):
    s = Session("w41", "w41")
    s.mode = "static"
    s.active_role = team.load_roles()["static"]
    model = _turn(monkeypatch, s, [ToolCall("c1", "vuln_checklist", {"vuln_class": "CWE-319"})],
                  provider="local")
    assert "vuln_checklist" in model.requests[0]
    reply = _results(s)[0]
    assert not reply["is_error"], reply["content"]
    assert "Checklist — cleartext_transport" in reply["content"]
