"""Local methodology knowledge base (#1) and the vulnerability-class taxonomy (W4-1).

Indexes ReTrace's built-in methodology and the analyst's reference PDFs/notes and lets the agent
consult them during an investigation. Pure-Python BM25 over per-page chunks, cached to disk so
startup is cheap. No cloud, no heavy deps beyond a PDF text extractor.

Two roots are indexed:
- the built-in methodology, `reforge/knowledge/` inside the package (so an installed wheel has
  it): the methodology text, the reconstruction recipes and one checklist per vulnerability class
  (`checklists/<class>.md`). Its passages are labelled `retrace/<file>`;
- the analyst's own books and notes: REFORGE_KNOWLEDGE_DIR (`knowledge/` next to the package by
  default), a folder of .pdf/.txt/.md files, labelled by their path in that folder.
Each result is returned with its source file and page for citation.

The checklists are also the class taxonomy (`vuln_classes`, `resolve_class`): the key, the CWE ids
and aliases a class answers to, its default severity and the per-severity CVSS guidance
`exploitability` offers once a flaw is reachable (never a score: `unscored_starting_point`).
One file per class, so a checklist and its class cannot diverge.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import re
import threading
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import config

log = logging.getLogger("reforge.knowledge")

#: ReTrace's own methodology, shipped inside the package (declared in pyproject package-data).
BUILTIN_DIR = Path(__file__).resolve().parent / "knowledge"
CHECKLIST_DIR = BUILTIN_DIR / "checklists"
#: Prefix of every built-in passage's source label: a citation says whose text it is.
BUILTIN_SOURCE = "retrace"
#: Where an analyst file whose first path component is BUILTIN_SOURCE is filed instead: a label
#: never claims to be ReTrace's text (provenance is the chunk's `builtin` flag in any case).
ANALYST_NAMESPACE = "library"
#: Part of the index signature: a change in how documents are cut must not reuse an old cache.
_INDEX_VERSION = "3"
_EXTS = (".pdf", ".txt", ".md")
_FRONT_MATTER = re.compile(r"\A---[ \t]*\r?\n.*?\r?\n---[ \t]*(?:\r?\n|\Z)", re.S)
#: A Markdown ATX heading: one to six '#', a space, then text (not "#include", not "#!/bin/sh").
_HEADING = re.compile(r"#{1,6} \S")
_FENCE = re.compile(r"\s{0,3}(```|~~~)")
_WORD = re.compile(r"[a-z0-9]{2,}")
_STOP = set("the a an of to and or in on for is are be as by with from this that it at "
            "we you it's its can will may use used using into when how what which".split())


def _tok(text: str) -> list[str]:
    return [w for w in _WORD.findall((text or "").lower()) if w not in _STOP]


class _Chunk:
    __slots__ = ("source", "page", "text", "tf", "length", "builtin")

    def __init__(self, source: str, page: int, text: str, builtin: bool = False):
        self.source = source
        self.page = page
        self.text = text
        #: ReTrace's own text (the package's knowledge directory), not the analyst's library: the
        #: label a passage is shown under follows this flag, never the source string.
        self.builtin = bool(builtin)
        toks = _tok(text)
        self.tf = Counter(toks)
        self.length = len(toks)


def _resolved(path: Path) -> Path:
    try:
        return path.resolve()
    except OSError:
        return path.absolute()


def _front_matter_end(text: str) -> int:
    """Where a leading YAML front-matter block ends, or 0 when the text has none: a document
    that merely opens with a '---' rule keeps its first section."""
    match = _FRONT_MATTER.match(text)
    if not match:
        return 0
    try:
        import yaml
        meta = yaml.safe_load(text[:match.end()].strip()[3:-3])
    except Exception:  # noqa: BLE001
        return 0
    return match.end() if isinstance(meta, dict) else 0


def _digest(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


class KnowledgeBase:
    """BM25 over the analyst's directory and, when given, the built-in methodology (`builtin`).

    `get_kb()` passes BUILTIN_DIR; a KnowledgeBase built with a directory alone indexes only that
    directory, as before W4-1."""

    def __init__(self, directory: Path, builtin: Path | None = None):
        self.dir = Path(directory)
        self.builtin = Path(builtin) if builtin is not None else None
        self.chunks: list[_Chunk] = []
        self.df: Counter = Counter()
        self.avgdl = 0.0
        self.loaded = False
        self.sources: list[str] = []

    # --- building / caching --------------------------------------------
    def _cache_path(self) -> Path:
        """Where the derived BM25 index is cached.

        Under STATE_ROOT, never next to the documents. The knowledge directory is shipped with the
        product (and may be read-only, or on a share), so a derived index written into it
        contaminated the source tree and the release artifact. The cache key includes the resolved
        knowledge directory so two configured directories cannot collide.
        See docs/adr/0001-config-and-secrets.md.
        """
        cache_dir = Path(config.STATE_ROOT) / "cache"
        cache_dir.mkdir(parents=True, exist_ok=True)
        roots = [str(_resolved(r)) for r, _ in self._roots()] or [str(_resolved(self.dir))]
        key = hashlib.sha256("\n".join(roots).encode("utf-8")).hexdigest()[:16]
        return cache_dir / f"knowledge-index-{key}.json"

    def _roots(self) -> list[tuple[Path, str]]:
        """(directory, source-label prefix) in index order: the built-in methodology first, then
        the analyst's directory unless it is the built-in one."""
        roots: list[tuple[Path, str]] = []
        if self.builtin is not None and self.builtin.is_dir():
            roots.append((self.builtin, BUILTIN_SOURCE + "/"))
        if self.dir.is_dir() and not any(_resolved(self.dir) == _resolved(r) for r, _ in roots):
            roots.append((self.dir, ""))
        return roots

    def _files(self) -> list[tuple[Path, str]]:
        """(file, source label) for every indexable document. An analyst file inside the built-in
        directory, or with the same bytes as a built-in file (a copy of the methodology left in
        the old `knowledge/` folder), is not indexed twice.

        A symbolic link, and a file whose resolved path leaves its root (through a linked
        directory), is skipped: the analyst root indexes what is in it, nothing it points at. An
        analyst path whose first component is "retrace" is filed under ANALYST_NAMESPACE."""
        return [(f, label) for f, label, _builtin in self._documents()]

    def _documents(self) -> list[tuple[Path, str, bool]]:
        """`_files` with each document's provenance: True for ReTrace's built-in text."""
        out: list[tuple[Path, str, bool]] = []
        builtin = _resolved(self.builtin) if self.builtin is not None else None
        shipped: dict[int, set] = {}      # size -> digests of the built-in files of that size
        for root, prefix in self._roots():
            real_root = _resolved(root)
            for f in sorted(root.glob("**/*")):
                if f.suffix.lower() not in _EXTS or f.is_symlink() or not f.is_file():
                    continue
                if not _resolved(f).is_relative_to(real_root):
                    log.warning("knowledge file outside its folder skipped: %s", f.name)
                    continue
                rel = f.relative_to(root).as_posix()
                if prefix:
                    shipped.setdefault(f.stat().st_size, set()).add(_digest(f))
                    out.append((f, prefix + rel, True))
                    continue
                if builtin is not None and (_resolved(f).is_relative_to(builtin) or (
                        # Only a file of a shipped file's size is read: books are large.
                        f.stat().st_size in shipped
                        and _digest(f) in shipped[f.stat().st_size])):
                    continue
                if rel.split("/", 1)[0].lower() == BUILTIN_SOURCE:
                    rel = f"{ANALYST_NAMESPACE}/{rel}"
                out.append((f, rel, False))
        return out

    def _signature(self) -> str:
        h = hashlib.md5()
        h.update(_INDEX_VERSION.encode())
        for f, label in self._files():
            st = f.stat()
            h.update(label.encode("utf-8", errors="ignore"))
            h.update(str(st.st_size).encode())
            h.update(str(st.st_mtime_ns).encode())
        return h.hexdigest()

    def build(self) -> None:
        if not self._roots():
            log.info("knowledge dir '%s' is missing and no built-in methodology was given; "
                     "the KB is empty", self.dir)
            self.loaded = True
            return
        cache = self._cache_path()
        sig = self._signature()
        if cache.is_file():
            try:
                data = json.loads(cache.read_text(encoding="utf-8"))
                if data.get("sig") == sig:
                    self._load_cached(data)
                    log.info("KB loaded from cache: %d chunks, %d documents", len(self.chunks), len(self.sources))
                    return
            except Exception:
                pass
        self._index_files()
        self._persist(sig)

    def _index_files(self) -> None:
        for f, source, builtin in self._documents():
            try:
                pages = self._extract(f)
            except Exception as exc:
                log.warning("extraction failed for %s: %s", f.name, exc)
                continue
            self.sources.append(source)
            markdown = f.suffix.lower() == ".md"
            for pageno, text in pages:
                for piece in (self._split_markdown(text) if markdown else self._split(text)):
                    if len(piece) >= 120:
                        self.chunks.append(_Chunk(source, pageno, piece, builtin))
        self._finalize()
        log.info("KB indexed: %d chunks from %d documents", len(self.chunks), len(self.sources))

    @staticmethod
    def _clean_text(text: str) -> str:
        text = (text or "").replace("\x00", " ")
        text = re.sub(r"[ \t]+", " ", text)
        text = re.sub(r"\n{3,}", "\n\n", text)
        return text.strip()

    @staticmethod
    def _extract(path: Path) -> list[tuple[int, str]]:
        if path.suffix.lower() in (".txt", ".md"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            if path.suffix.lower() == ".md":
                # Front matter is metadata (a checklist's taxonomy), not a passage to cite; only
                # a leading block that is YAML, so a document opening with a rule keeps it.
                text = text[_front_matter_end(text):]
            return [(1, KnowledgeBase._clean_text(text))]
        from pypdf import PdfReader  # lazy; only needed for PDFs
        reader = PdfReader(str(path))
        if getattr(reader, "is_encrypted", False):
            try:
                reader.decrypt("")
            except Exception:
                log.warning("encrypted PDF cannot be read without a password: %s", path.name)
        out: list[tuple[int, str]] = []
        for i, page in enumerate(reader.pages, start=1):
            try:
                out.append((i, KnowledgeBase._clean_text(page.extract_text() or "")))
            except Exception:
                out.append((i, ""))
        chars = sum(len(t) for _, t in out)
        empty = sum(1 for _, t in out if not t)
        if out and (chars < 1000 or empty / max(len(out), 1) > 0.7):
            fallback = KnowledgeBase._extract_pdf_with_pymupdf(path)
            if sum(len(t) for _, t in fallback) > chars:
                log.info("PyMuPDF fallback used for %s", path.name)
                return fallback
            log.warning("PDF has little extractable text: %s (%d empty pages of %d)",
                        path.name, empty, len(out))
        return out

    @staticmethod
    def _extract_pdf_with_pymupdf(path: Path) -> list[tuple[int, str]]:
        try:
            import fitz  # type: ignore
        except Exception:
            return []
        try:
            doc = fitz.open(str(path))
        except Exception:
            return []
        out: list[tuple[int, str]] = []
        try:
            for i, page in enumerate(doc, start=1):
                try:
                    out.append((i, KnowledgeBase._clean_text(page.get_text("text") or "")))
                except Exception:
                    out.append((i, ""))
        finally:
            doc.close()
        return out

    @staticmethod
    def _split(text: str, size: int = 1100, overlap: int = 150) -> list[str]:
        text = KnowledgeBase._clean_text(text)
        if len(text) <= size:
            return [text] if text else []
        out, i = [], 0
        while i < len(text):
            out.append(text[i:i + size])
            i += size - overlap
        return out

    @staticmethod
    def _split_markdown(text: str, size: int = 1100) -> list[str]:
        """Cut a Markdown document at its headings, so a passage is one section (a class, a
        recipe) rather than a window across two. A long section is windowed as `_split` does;
        a section too short to stand alone (a title) is joined to the next one."""
        sections: list[str] = []
        current: list[str] = []
        fenced = False
        for line in KnowledgeBase._clean_text(text).split("\n"):
            if _FENCE.match(line):
                fenced = not fenced
            elif (not fenced and _HEADING.match(line)
                  and len("\n".join(current).strip()) >= 120):
                sections.append("\n".join(current).strip())
                current = []
            current.append(line)
        if "\n".join(current).strip():
            sections.append("\n".join(current).strip())
        out: list[str] = []
        for sec in sections:
            out.extend(KnowledgeBase._split(sec, size=size))
        return out

    def _finalize(self) -> None:
        self.df = Counter()
        total = 0
        for c in self.chunks:
            total += c.length
            for term in c.tf:
                self.df[term] += 1
        self.avgdl = (total / len(self.chunks)) if self.chunks else 0.0
        self.loaded = True

    # --- persistence ----------------------------------------------------
    def _persist(self, sig: str) -> None:
        try:
            path = self._cache_path()
            payload = {"sig": sig, "sources": self.sources,
                       "chunks": [{"s": c.source, "p": c.page, "t": c.text, "b": c.builtin}
                                  for c in self.chunks]}
            path.write_text(json.dumps(payload), encoding="utf-8")
        except Exception as exc:
            log.warning("KB cache not saved: %s", exc)
            return
        # One index is current: those of a folder no longer configured (or of an older
        # signature scheme) are derived data nobody reads again.
        for stale in path.parent.glob("knowledge-index-*.json"):
            if stale.name != path.name:
                try:
                    stale.unlink()
                except OSError:
                    pass

    def _load_cached(self, data: dict) -> None:
        self.sources = data.get("sources", [])
        self.chunks = [_Chunk(c["s"], c["p"], c["t"], bool(c.get("b")))
                       for c in data.get("chunks", [])]
        self._finalize()

    # --- search (BM25) --------------------------------------------------
    def search(self, query: str, k: int = 4) -> list[dict]:
        if not self.chunks:
            return []
        q = [t for t in _tok(query) if t in self.df]
        if not q:
            return []
        n = len(self.chunks)
        idf = {t: math.log(1 + (n - self.df[t] + 0.5) / (self.df[t] + 0.5)) for t in set(q)}
        k1, b = 1.5, 0.75
        scored = []
        for c in self.chunks:
            score = 0.0
            for t in q:
                f = c.tf.get(t, 0)
                if f:
                    denom = f + k1 * (1 - b + b * c.length / (self.avgdl or 1))
                    score += idf[t] * (f * (k1 + 1)) / denom
            if score > 0:
                scored.append((score, c))
        scored.sort(key=lambda s: -s[0])
        return [{"source": c.source, "page": c.page, "text": c.text, "builtin": c.builtin}
                for _, c in scored[:k]]


_KB: KnowledgeBase | None = None
_KB_LOCK = threading.Lock()


def get_kb() -> KnowledgeBase:
    """The process's knowledge base, built on first use. Building reads every document, so an
    async caller runs this in a thread (`asyncio.to_thread`); the lock keeps two first callers
    from building it twice."""
    global _KB
    if _KB is None:
        with _KB_LOCK:
            if _KB is None:
                kb = KnowledgeBase(config.KNOWLEDGE_DIR, builtin=BUILTIN_DIR)
                kb.build()
                _KB = kb
    return _KB


def peek_kb() -> KnowledgeBase | None:
    """The knowledge base if it is built, without building it (a status probe must not block)."""
    return _KB


# --------------------------------------------------------------------------- the class taxonomy
#: How `exploitability` scores a class (agent._handle_exploitability):
#:   memory     the bug class, raised by the missing mitigations the class lists;
#:   exec       command or process execution: raised when the argument is controllable;
#:   intrinsic  what the flaw exposes and who can reach it: the class's own default severity;
#:   workflow   not a vulnerability class (the overview, the triage steps).
SCORINGS = ("memory", "exec", "intrinsic", "workflow")
#: Who is briefed to hunt a family (roles/*.md name the keys; the overview groups them).
FAMILIES = {"workflow": "Workflow", "native": "Native code",
            "thick_client": "Thick client (a client of a server or database)",
            "deployment": "Deployment and configuration"}
SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
#: Missing mitigations `exploitability` weighs for a memory class (agent._mitigation_key labels).
MITIGATIONS = ("/GS", "DEP/NX")


@dataclass(frozen=True)
class VulnClass:
    """One checklist file: its taxonomy (front matter) and its checklist lines (body)."""
    key: str
    title: str
    family: str
    scoring: str
    cwe: tuple[str, ...]
    aliases: tuple[str, ...]
    severity: str
    #: CVSS guidance per verdict severity, lowest first: (severity, vector, when it fits).
    cvss: tuple[tuple[str, str, str], ...]
    #: What moves each metric: (metric label, text).
    cvss_basis: tuple[tuple[str, str], ...]
    mitigations: tuple[str, ...]
    lines: tuple[str, ...]
    source: str


def _norm(name: Any) -> str:
    return re.sub(r"[\s\-./]+", "_", str(name or "").strip().lower()).strip("_")


def _tuple(meta: dict[str, Any], key: str) -> tuple[str, ...]:
    value = meta.get(key) or ()
    if isinstance(value, str):
        value = (value,)
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(str(v).strip() for v in value if str(v).strip())


def _cvss_entries(value: Any, name: str) -> tuple[tuple[str, str, str], ...]:
    """`cvss:` as {SEVERITY: {vector, when}} -> ((severity, vector, when), ...) lowest first. An
    entry whose vector does not parse, or whose score falls in another band than its key, is
    dropped (logged): the guidance offered for a verdict must reach that verdict."""
    from .engine import cvss as _cvss
    if not isinstance(value, dict):
        return ()
    out = []
    for sev, entry in value.items():
        sev = str(sev).strip().upper()
        if sev not in SEVERITIES or not isinstance(entry, dict):
            continue
        try:
            parsed = _cvss.parse(str(entry.get("vector") or ""))
        except _cvss.CvssError as exc:
            log.warning("checklist %s: %s CVSS guidance ignored: %s", name, sev, exc)
            continue
        if _cvss.band(_cvss.score(parsed)) != sev:
            log.warning("checklist %s: %s CVSS guidance ignored: it scores %s", name, sev,
                        _cvss.score(parsed))
            continue
        out.append((sev, _cvss.vector(parsed), " ".join(str(entry.get("when") or "").split())))
    out.sort(key=lambda e: SEVERITIES.index(e[0]))
    return tuple(out)


def _load_class(path: Path) -> VulnClass | None:
    """A checklist file, or None (logged) when it cannot be read as one: a broken file must not
    take the other classes with it."""
    try:
        import yaml
        text = path.read_text(encoding="utf-8")
        match = _FRONT_MATTER.match(text)
        if not match:
            raise ValueError("no front matter")
        front = text[:match.end()].strip()
        meta = yaml.safe_load(front[3:-3]) or {}
        if not isinstance(meta, dict):
            raise ValueError("front matter is not a mapping")
    except Exception as exc:  # noqa: BLE001
        log.warning("checklist %s ignored: %s", path.name, exc)
        return None
    key = _norm(meta.get("key") or path.stem)
    lines = tuple(ln.strip()[2:].strip() if ln.strip().startswith("- ") else ln.strip()
                  for ln in text[match.end():].splitlines()
                  if ln.strip() and not ln.lstrip().startswith("#"))
    severity = str(meta.get("severity") or "").strip().upper()
    scoring = str(meta.get("scoring") or "intrinsic").strip().lower()
    family = str(meta.get("family") or "native").strip().lower()
    return VulnClass(
        key=key,
        title=str(meta.get("title") or key).strip(),
        family=family if family in FAMILIES else "native",
        scoring=scoring if scoring in SCORINGS else "intrinsic",
        cwe=tuple(c.upper() for c in _tuple(meta, "cwe")),
        aliases=tuple(_norm(a) for a in _tuple(meta, "aliases")),
        severity=severity if severity in SEVERITIES else "",
        cvss=_cvss_entries(meta.get("cvss"), path.name),
        cvss_basis=tuple((str(k).strip(), " ".join(str(v).split()))
                         for k, v in (meta.get("cvss_basis") or {}).items()
                         if str(k).strip() and str(v).strip())
        if isinstance(meta.get("cvss_basis"), dict) else (),
        mitigations=tuple(m for m in _tuple(meta, "mitigations") if m in MITIGATIONS),
        lines=lines,
        source=f"{BUILTIN_SOURCE}/checklists/{path.name}",
    )


@lru_cache(maxsize=1)
def vuln_classes() -> dict[str, VulnClass]:
    """Every built-in checklist by key: workflow first (the overview leading), then by family
    and key."""
    found = [c for c in (_load_class(p) for p in sorted(CHECKLIST_DIR.glob("*.md"))) if c]
    order = list(FAMILIES)
    found.sort(key=lambda c: (order.index(c.family), c.key != "overview", c.key))
    return {c.key: c for c in found}


@lru_cache(maxsize=1)
def _alias_index() -> dict[str, str]:
    index: dict[str, str] = {}
    for c in vuln_classes().values():
        for name in (c.key, *c.aliases, *(_norm(w) for w in c.cwe)):
            index.setdefault(name, c.key)
    return index


_CWE_IN_TEXT = re.compile(r"\bcwe[\s_\-]?(\d{1,4})\b", re.I)


def resolve_class(name: Any) -> str | None:
    """The checklist key a model's `vuln_class` names: a key, an alias, or a CWE id ("CWE-603",
    "cwe_603", or one inside a phrase such as "CWE-603 client check"). None when nothing
    matches: the caller says so instead of guessing."""
    raw = str(name or "")
    index = _alias_index()
    norm = _norm(raw)
    if norm in index:
        return index[norm]
    for m in _CWE_IN_TEXT.finditer(raw):
        hit = index.get(f"cwe_{int(m.group(1))}")
        if hit:
            return hit
    return None


def exact_class(name: Any) -> str | None:
    """The checklist key `name` is, as a whole: a key, an alias or a CWE id a checklist lists
    (no CWE id inside a phrase). What an analyst skill's `classes:` may name (batch 26)."""
    return _alias_index().get(_norm(name)) if str(name or "").strip() else None


def checklist_name_taken(name: Any) -> bool:
    """Whether `vuln_checklist(name)` already answers with a built-in checklist. An analyst
    skill may not take such a name (batch 26): built-in checklists are found first, so the skill
    could never be loaded."""
    return resolve_class(name) is not None


# --------------------------------------------------------------------------- checklists missed
#: The shape a requested checklist key must have to be recorded as missing: what `_norm` leaves
#: of a class name, at most MISS_KEY_WORDS words of at most MISS_WORD_CHARS characters each. A
#: request of any other shape (a sentence, a quoted string, anything long enough to carry what
#: the target holds) is only counted (`malformed`), never stored.
MISS_KEY = re.compile(r"[a-z0-9]+(?:_[a-z0-9]+){0,5}")
MISS_KEY_CHARS = 48
MISS_WORD_CHARS = 20
#: Distinct keys kept per project; asks for a key beyond them are counted (`dropped`).
MISSES_MAX = 50
#: Ceiling of each counter, so a stored project cannot carry an absurd number.
MISS_COUNT_MAX = 1_000_000


def miss_key(asked: Any) -> str | None:
    """The checklist key a model asked for, as it is recorded when no checklist matches it, or
    None when the request does not have a key's shape (`MISS_KEY`) or holds what looks like a
    secret: redaction (`redact.redact`, ingest profile) is run on the request as written, before
    any lowercasing, and a request it changes is never stored (`AKIA...` is caught only in
    capitals)."""
    from . import redact
    raw = str(asked or "")
    try:
        if redact.redact(raw, profile="ingest") != raw:
            return None
    except Exception:  # noqa: BLE001 - what cannot be checked is not stored
        return None
    key = _norm(raw)
    if (not key or len(key) > MISS_KEY_CHARS or not MISS_KEY.fullmatch(key)
            or any(len(w) > MISS_WORD_CHARS for w in key.split("_"))):
        return None
    return key


def load_misses(raw: Any) -> dict[str, Any]:
    """The project's record of checklists the model asked for and ReTrace does not have:
    {"keys": {key: times asked}, "malformed": n, "dropped": n}. A stored record is not trusted:
    keys of another shape are left out, counts are bounded integers, at most MISSES_MAX keys."""
    raw = raw if isinstance(raw, dict) else {}

    def count(v: Any) -> int:
        return (min(int(v), MISS_COUNT_MAX)
                if isinstance(v, int) and not isinstance(v, bool) and v > 0 else 0)

    keys: dict[str, int] = {}
    stored = raw.get("keys") if isinstance(raw.get("keys"), dict) else {}
    for k, v in stored.items():
        if len(keys) >= MISSES_MAX:
            break
        if isinstance(k, str) and miss_key(k) == k and count(v):
            keys[k] = count(v)
    return {"keys": keys, "malformed": count(raw.get("malformed")),
            "dropped": count(raw.get("dropped"))}


def note_miss(record: Any, asked: Any) -> dict[str, Any]:
    """`record` (as `load_misses` reads it) with one more request for a checklist that does not
    exist: its key counted, or the request counted as `malformed` or `dropped`."""
    out = load_misses(record)
    key = miss_key(asked)
    if key is None:
        out["malformed"] = min(out["malformed"] + 1, MISS_COUNT_MAX)
    elif key in out["keys"]:
        out["keys"][key] = min(out["keys"][key] + 1, MISS_COUNT_MAX)
    elif len(out["keys"]) < MISSES_MAX:
        out["keys"][key] = 1
    else:
        out["dropped"] = min(out["dropped"] + 1, MISS_COUNT_MAX)
    return out


# --------------------------------------------------------------------------- CVSS guidance guard
#: The eight CVSS 3.1 base metrics a rationale must cover for a guidance vector to be scored.
_BASE_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def rationale_complete(rationale: Any) -> bool:
    """True when `cvss_rationale` gives a non-empty line for each of the eight base metrics."""
    if not isinstance(rationale, dict):
        return False
    have = {str(k).strip().upper(): str(v or "").strip() for k, v in rationale.items()
            if isinstance(k, str) and k.isascii()}
    return all(have.get(m) for m in _BASE_METRICS)


def finding_classes(finding: Any) -> list[str]:
    """The class keys a finding names through its `vuln_type` and each CWE id it carries."""
    if not isinstance(finding, dict):
        return []
    keys: list[str] = []
    names = [finding.get("vuln_type")]
    names += [f"CWE-{int(m.group(1))}" for m in _CWE_IN_TEXT.finditer(str(finding.get("cwe")
                                                                       or ""))]
    for name in names:
        key = resolve_class(name) if name else None
        if key and key not in keys and vuln_classes()[key].scoring != "workflow":
            keys.append(key)
    return keys


def class_starting_point(vector_text: Any, finding: Any) -> str | None:
    """The key of the finding's class whose CVSS guidance `vector_text` reproduces exactly, or
    None.

    The classes compared are the ones the finding names (vuln_type, CWE ids). A finding that names
    none is not compared: the guidance vectors include the common ones (9.8 for unauthenticated
    network code execution), and a vector is held back only as the guidance of the class it was
    offered for. Under LLM authority such a vector is scored only with a rationale for all eight
    metrics (`rationale_complete`): copied as offered, it is ReTrace's suggestion, not the
    model's assessment of the evidence (ADR 0007 rule 7)."""
    from .engine import cvss as _cvss
    try:
        wanted = _cvss.vector(_cvss.parse(vector_text))
    except _cvss.CvssError:
        return None
    classes = vuln_classes()
    for key in finding_classes(finding):
        if any(vec == wanted for _sev, vec, _when in classes[key].cvss):
            return key
    return None


#: The reason given wherever a guidance vector is left unscored.
STARTING_POINT_UNSCORED = "Not scored: class starting point, not adjusted to evidence"


def unscored_starting_point(finding: Any, vector_text: Any) -> str | None:
    """`class_starting_point` for a finding whose rationale does not cover all eight metrics:
    the class key when its vector must not be scored, None otherwise."""
    if isinstance(finding, dict) and rationale_complete(finding.get("cvss_rationale")):
        return None
    return class_starting_point(vector_text, finding)
