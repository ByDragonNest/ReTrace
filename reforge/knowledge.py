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
and aliases a class answers to, its default severity and the CVSS starting point that
`vuln_checklist` and `exploitability` use. One file per class, so a checklist and its class
cannot diverge.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import config

log = logging.getLogger("reforge.knowledge")

#: ReTrace's own methodology, shipped inside the package (declared in pyproject package-data).
BUILTIN_DIR = Path(__file__).resolve().parent / "knowledge"
CHECKLIST_DIR = BUILTIN_DIR / "checklists"
#: Prefix of every built-in passage's source label: a citation says whose text it is.
BUILTIN_SOURCE = "retrace"
#: Part of the index signature: a change in how documents are cut must not reuse an old cache.
_INDEX_VERSION = "2"
_EXTS = (".pdf", ".txt", ".md")
_FRONT_MATTER = re.compile(r"\A---[ \t]*\r?\n.*?\r?\n---[ \t]*(?:\r?\n|\Z)", re.S)
_WORD = re.compile(r"[a-z0-9]{2,}")
_STOP = set("the a an of to and or in on for is are be as by with from this that it at "
            "we you it's its can will may use used using into when how what which".split())


def _tok(text: str) -> List[str]:
    return [w for w in _WORD.findall((text or "").lower()) if w not in _STOP]


class _Chunk:
    __slots__ = ("source", "page", "text", "tf", "length")

    def __init__(self, source: str, page: int, text: str):
        self.source = source
        self.page = page
        self.text = text
        toks = _tok(text)
        self.tf = Counter(toks)
        self.length = len(toks)


def _resolved(path: Path) -> Path:
    try:
        return path.resolve()
    except OSError:
        return path.absolute()


def _digest(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return ""


class KnowledgeBase:
    """BM25 over the analyst's directory and, when given, the built-in methodology (`builtin`).

    `get_kb()` passes BUILTIN_DIR; a KnowledgeBase built with a directory alone indexes only that
    directory, as before W4-1."""

    def __init__(self, directory: Path, builtin: Optional[Path] = None):
        self.dir = Path(directory)
        self.builtin = Path(builtin) if builtin is not None else None
        self.chunks: List[_Chunk] = []
        self.df: Counter = Counter()
        self.avgdl = 0.0
        self.loaded = False
        self.sources: List[str] = []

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

    def _roots(self) -> List[Tuple[Path, str]]:
        """(directory, source-label prefix) in index order: the built-in methodology first, then
        the analyst's directory unless it is the built-in one."""
        roots: List[Tuple[Path, str]] = []
        if self.builtin is not None and self.builtin.is_dir():
            roots.append((self.builtin, BUILTIN_SOURCE + "/"))
        if self.dir.is_dir() and not any(_resolved(self.dir) == _resolved(r) for r, _ in roots):
            roots.append((self.dir, ""))
        return roots

    def _files(self) -> List[Tuple[Path, str]]:
        """(file, source label) for every indexable document. An analyst file inside the built-in
        directory, or with the same bytes as a built-in file (a copy of the methodology left in
        the old `knowledge/` folder), is not indexed twice."""
        out: List[Tuple[Path, str]] = []
        builtin = _resolved(self.builtin) if self.builtin is not None else None
        shipped: Dict[int, set] = {}      # size -> digests of the built-in files of that size
        for root, prefix in self._roots():
            for f in sorted(root.glob("**/*")):
                if f.suffix.lower() not in _EXTS or not f.is_file():
                    continue
                if prefix:
                    shipped.setdefault(f.stat().st_size, set()).add(_digest(f))
                elif builtin is not None and (_resolved(f).is_relative_to(builtin) or (
                        # Only a file of a shipped file's size is read: books are large.
                        f.stat().st_size in shipped
                        and _digest(f) in shipped[f.stat().st_size])):
                    continue
                out.append((f, prefix + f.relative_to(root).as_posix()))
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
        for f, source in self._files():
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
                        self.chunks.append(_Chunk(source, pageno, piece))
        self._finalize()
        log.info("KB indexed: %d chunks from %d documents", len(self.chunks), len(self.sources))

    @staticmethod
    def _clean_text(text: str) -> str:
        text = (text or "").replace("\x00", " ")
        text = re.sub(r"[ \t]+", " ", text)
        text = re.sub(r"\n{3,}", "\n\n", text)
        return text.strip()

    @staticmethod
    def _extract(path: Path) -> List[Tuple[int, str]]:
        if path.suffix.lower() in (".txt", ".md"):
            text = path.read_text(encoding="utf-8", errors="ignore")
            if path.suffix.lower() == ".md":
                # Front matter is metadata (a checklist's taxonomy), not a passage to cite.
                text = _FRONT_MATTER.sub("", text, count=1)
            return [(1, KnowledgeBase._clean_text(text))]
        from pypdf import PdfReader  # lazy; only needed for PDFs
        reader = PdfReader(str(path))
        if getattr(reader, "is_encrypted", False):
            try:
                reader.decrypt("")
            except Exception:
                log.warning("encrypted PDF cannot be read without a password: %s", path.name)
        out: List[Tuple[int, str]] = []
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
    def _extract_pdf_with_pymupdf(path: Path) -> List[Tuple[int, str]]:
        try:
            import fitz  # type: ignore
        except Exception:
            return []
        try:
            doc = fitz.open(str(path))
        except Exception:
            return []
        out: List[Tuple[int, str]] = []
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
    def _split(text: str, size: int = 1100, overlap: int = 150) -> List[str]:
        text = KnowledgeBase._clean_text(text)
        if len(text) <= size:
            return [text] if text else []
        out, i = [], 0
        while i < len(text):
            out.append(text[i:i + size])
            i += size - overlap
        return out

    @staticmethod
    def _split_markdown(text: str, size: int = 1100) -> List[str]:
        """Cut a Markdown document at its headings, so a passage is one section (a class, a
        recipe) rather than a window across two. A long section is windowed as `_split` does;
        a section too short to stand alone (a title) is joined to the next one."""
        sections: List[str] = []
        current: List[str] = []
        for line in KnowledgeBase._clean_text(text).split("\n"):
            if line.startswith("#") and len("\n".join(current).strip()) >= 120:
                sections.append("\n".join(current).strip())
                current = []
            current.append(line)
        if "\n".join(current).strip():
            sections.append("\n".join(current).strip())
        out: List[str] = []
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
            payload = {"sig": sig, "sources": self.sources,
                       "chunks": [{"s": c.source, "p": c.page, "t": c.text} for c in self.chunks]}
            self._cache_path().write_text(json.dumps(payload), encoding="utf-8")
        except Exception as exc:
            log.warning("KB cache not saved: %s", exc)

    def _load_cached(self, data: dict) -> None:
        self.sources = data.get("sources", [])
        self.chunks = [_Chunk(c["s"], c["p"], c["t"]) for c in data.get("chunks", [])]
        self._finalize()

    # --- search (BM25) --------------------------------------------------
    def search(self, query: str, k: int = 4) -> List[Dict]:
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
        return [{"source": c.source, "page": c.page, "text": c.text} for _, c in scored[:k]]


_KB: Optional[KnowledgeBase] = None


def get_kb() -> KnowledgeBase:
    global _KB
    if _KB is None:
        _KB = KnowledgeBase(config.KNOWLEDGE_DIR, builtin=BUILTIN_DIR)
        _KB.build()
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
    cwe: Tuple[str, ...]
    aliases: Tuple[str, ...]
    severity: str
    cvss: str
    cvss_basis: str
    mitigations: Tuple[str, ...]
    lines: Tuple[str, ...]
    source: str


def _norm(name: Any) -> str:
    return re.sub(r"[\s\-./]+", "_", str(name or "").strip().lower()).strip("_")


def _tuple(meta: Dict[str, Any], key: str) -> Tuple[str, ...]:
    value = meta.get(key) or ()
    if isinstance(value, str):
        value = (value,)
    if not isinstance(value, (list, tuple)):
        return ()
    return tuple(str(v).strip() for v in value if str(v).strip())


def _load_class(path: Path) -> Optional[VulnClass]:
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
        cvss=str(meta.get("cvss") or "").strip(),
        cvss_basis=" ".join(str(meta.get("cvss_basis") or "").split()),
        mitigations=tuple(m for m in _tuple(meta, "mitigations") if m in MITIGATIONS),
        lines=lines,
        source=f"{BUILTIN_SOURCE}/checklists/{path.name}",
    )


@lru_cache(maxsize=1)
def vuln_classes() -> Dict[str, VulnClass]:
    """Every built-in checklist by key: workflow first (the overview leading), then by family
    and key."""
    found = [c for c in (_load_class(p) for p in sorted(CHECKLIST_DIR.glob("*.md"))) if c]
    order = list(FAMILIES)
    found.sort(key=lambda c: (order.index(c.family), c.key != "overview", c.key))
    return {c.key: c for c in found}


@lru_cache(maxsize=1)
def _alias_index() -> Dict[str, str]:
    index: Dict[str, str] = {}
    for c in vuln_classes().values():
        for name in (c.key, *c.aliases, *(_norm(w) for w in c.cwe)):
            index.setdefault(name, c.key)
    return index


_CWE_IN_TEXT = re.compile(r"\bcwe[\s_\-]?(\d{1,4})\b", re.I)


def resolve_class(name: Any) -> Optional[str]:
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
