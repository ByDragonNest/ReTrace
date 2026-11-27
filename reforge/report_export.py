"""Export a Markdown report to HTML or PDF, and the Markdown dialect both exporters read.

HTML is dependency-free. PDF uses xhtml2pdf (pip install xhtml2pdf); if it is missing the caller
gets a clear error instead of a crash. Word is `report_docx.to_docx`, the one DOCX exporter; it
reads the same dialect through the helpers below, so a construct renders the same way in all
three formats.

The dialect is the subset `report_pt` and `raw_export` emit:
- blocks, read line by line: `#`..`####` headings, `>` callouts, `-`/`*` lists (nested by
  indentation), `| tables |`, `---` rules, and fenced code blocks (``` at the start of a line,
  closed by a line of ```; an unclosed fence is not a block);
- inline: `code`, **bold**, *italic*, and links to http(s) URLs (`safe_href`) or to a heading on
  the same page (`[text](#slug)`).
- two escapes, both GFM's: `\\|` is a `|` inside a table cell (rows are split only on a `|` with
  no backslash before it), and a backslash before the first character of a line that would open
  a block (`#`, `>`, `|`, `-`, `+`, `*`, `=`, `_`, `<`, `~`, `[`, `:`) prints that character as
  text.
  `report_pt` writes the first in every cell (`escape_cell`) and the second at the start of each
  line of multi-line prose it did not write (`lead_escape`). No other backslash is special, so a
  Windows path such as `..\\..\\a.dll` prints as written.

There is no placeholder: each block is parsed from the source lines, and inline markup is
tokenised per line, so nothing in the input can be mistaken for the renderer's own bookkeeping.
"""
import io
import re
from typing import List, NamedTuple, Optional, Tuple

_PRINT_CSS = """
@page { size: A4; margin: 1.9cm; }
body { font-family: 'Helvetica','Arial',sans-serif; font-size: 10.5px; color: #1b1f27; line-height: 1.5; }
h1 { font-size: 20px; color: #2b2150; border-bottom: 3px solid #8B7DF7; padding-bottom: 6px; margin-bottom: 2px; }
h2 { font-size: 15px; color: #3a2f7a; margin-top: 20px; border-bottom: 1px solid #d8d4ee; padding-bottom: 3px; }
h3 { font-size: 12.5px; color: #4b3fb0; margin-top: 14px; }
h4 { font-size: 11.5px; color: #222; margin-top: 12px; margin-bottom: 3px; }
p { margin: 5px 0; }
em { color: #6b7180; font-style: italic; }
code { font-family: 'Courier New',monospace; background: #f0eff8; padding: 1px 4px; border-radius: 3px; font-size: 9.5px; }
pre { background: #f6f5fb; border: 1px solid #ddd; padding: 8px; border-radius: 4px; font-size: 9.5px; }
table { border-collapse: collapse; width: 100%; margin: 8px 0; }
th, td { border: 1px solid #cfcadf; padding: 4px 8px; text-align: left; font-size: 9.8px; vertical-align: top; }
th { background: #ece9fb; color: #2b2150; }
ul, ol { margin: 5px 0; padding-left: 20px; } li { margin: 2px 0; }
hr { border: 0; border-top: 1px solid #cfcadf; margin: 12px 0; }
blockquote.callout { margin: 9px 0; padding: 9px 13px; background: #f3f1fc; border-left: 4px solid #8B7DF7;
  border-radius: 0 5px 5px 0; }
blockquote.callout p { margin: 0; }
"""


_ESC_MAP = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}
# A link target is accepted only as http(s)://host[:port][/?#rest], where the host is letters,
# digits, dots and hyphens (or a bracketed IPv6 literal), the port is at most 65535, the rest is
# printable ASCII, and none of " < > ` \ | appears anywhere. The SPA's HREF_OK and safeHref()
# use the same pattern (anchored there, fullmatch here). re.A keeps case folding ASCII-only, as
# JavaScript's /i does without /u.
_HREF_OK = re.compile(r"https?://(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::([0-9]{1,5}))?(?:[/?#][\x21-\x7e]*)?",
                      re.I | re.A)
_HREF_BAD = re.compile(r"[\"<>`\\|]")
#: A link to a heading of the same document: `#` and slug characters only (`slugify`).
_FRAGMENT_OK = re.compile(r"#[a-z0-9_-]+", re.A)


def _esc(s: str) -> str:
    """The one escaping rule, shared with the SPA's esc(): & < > " ' become entities, so the
    result is safe both as text and inside a quoted attribute."""
    return re.sub(r"[&<>\"']", lambda m: _ESC_MAP[m.group(0)], s)


def safe_href(url: str) -> "str | None":
    """Return `url` escaped for an href attribute, or None when it is not a plain http(s) link."""
    url = url or ""
    m = _HREF_OK.fullmatch(url)
    if not m or _HREF_BAD.search(url) or (m.group(1) and int(m.group(1)) > 65535):
        return None
    return _esc(url)


def slugify(text: str) -> str:
    """GitHub-style heading slug. The one implementation; report_pt imports it for TOC links."""
    s = (text or "").strip().lower()
    s = re.sub(r"[^\w\s-]", "", s)
    return re.sub(r"[\s_]+", "-", s).strip("-")


# ---------------------------------------------------------------- the dialect: writer side
#: The characters that open a block when they start a line, in GFM or in these exporters.
LEAD_ESCAPABLE = "#>|-+*=_<~[:"
_LEAD_OPEN = re.compile(r"^(\s*)([#>|\-+*=_<~\[:])")
_LEAD_ESC = re.compile(r"^(\s*)\\([#>|\-+*=_<~\[:])")

#: **bold**: what both exporters render as bold, and what `disarm_emphasis` takes apart.
BOLD_RE = re.compile(r"\*\*([^*]+)\*\*")
#: *italic*: a `*` followed by a non-space, then text with no `*` and no line break ending in a
#: non-space that is not a backslash, then a `*`. This is every pair CommonMark could render as
#: emphasis (it also needs the opener left-flanking and the closer right-flanking) and a little
#: more, so `char *buf, int *len` is not italic but `*Verified*` is.
EM_RE = re.compile(r"(?<!\\)\*(?=[^\s*])([^*\n]*?[^\s*\\])\*")


def escape_cell(text: str) -> str:
    """`text` for a table cell: every `|` written as `\\|`. A row is split only on a `|` with no
    backslash before it, so after this nothing in the text can end the cell; `split_row` gives
    the text back exactly."""
    return (text or "").replace("|", "\\|")


def lead_escape(line: str) -> str:
    """One line of prose with a backslash before a first character that would open a block (a
    heading, a callout, a table row or delimiter row (GFM lets a table interrupt a paragraph), a
    list item, a rule or setext underline, an HTML block, a fence or a link definition), so the
    line is read as text. Indentation is kept."""
    m = _LEAD_OPEN.match(line or "")
    return f"{m.group(1)}\\{line[m.end(1):]}" if m else (line or "")


def disarm_emphasis(text: str) -> str:
    """Text whose `**...**` and `*...*` pairs can no longer render as bold or italic, in these
    exporters or in a CommonMark reader: the asterisks of each pair become U+2217 (`∗`), which
    reads the same. A `*` that pairs with nothing (`char *buf`) is kept byte for byte."""
    t = BOLD_RE.sub("∗∗\\1∗∗", text or "")
    while True:
        nxt = EM_RE.sub("∗\\1∗", t)
        if nxt == t:
            return t
        t = nxt


# ---------------------------------------------------------------- the dialect: reader side
_FENCE_OPEN = re.compile(r"^```(\w*)[ \t]*$")
_FENCE_CLOSE = re.compile(r"^```[ \t]*$")


def fenced_block(lines, i):
    """When `lines[i]` opens a fenced code block, `(its lines, the index after the closing
    fence)`; otherwise None.

    A fence of three backticks at the start of a line, closed by a line of three backticks; an
    unclosed fence is not a block (W1-8 review S1/S2). The lines in between are code: the caller
    prints them as they are, never as Markdown.
    """
    if not _FENCE_OPEN.match(lines[i].rstrip("\r")):
        return None
    for j in range(i + 1, len(lines)):
        if _FENCE_CLOSE.match(lines[j].rstrip("\r")):
            return lines[i + 1:j], j + 1
    return None


_CELL_SEP = re.compile(r"(?<!\\)\|")
_SEP_ROW = re.compile(r"^\|[\s:|-]+\|$")


def is_row(text: str) -> bool:
    """A table row: starts with `|` and ends with a `|` that is not escaped."""
    t = (text or "").strip()
    return len(t) >= 2 and t.startswith("|") and t.endswith("|") and not t.endswith("\\|")


def is_table_start(lines, i) -> bool:
    """`lines[i]` is a header row and the next line its delimiter row."""
    return (is_row(lines[i]) and i + 1 < len(lines)
            and bool(_SEP_ROW.match(lines[i + 1].strip())))


def split_row(text: str) -> List[str]:
    """A table row's cells: split on every `|` with no backslash before it, each cell stripped
    and its `\\|` read back as `|`."""
    inner = (text or "").strip()[1:-1]
    return [c.strip().replace("\\|", "|") for c in _CELL_SEP.split(inner)]


def fit_row(cells, width: int):
    """A table row fitted to the header's `width`.

    Extra cells (a `|` an author did not escape) are joined back into the last cell instead of
    being dropped: dropping them used to cut the real cells off the end of the row, silently, so
    the Word document lost a recommendation or a status while showing forged text in its place.
    A short row is padded.
    """
    cells = list(cells)
    if width <= 0:
        return []
    if len(cells) > width:
        cells = cells[:width - 1] + [" | ".join(cells[width - 1:])]
    return cells + [""] * (width - len(cells))


def lead_unescape(line: str) -> "Tuple[str, str] | None":
    """For a line written by `lead_escape`: (the literal prefix, the rest to read inline);
    otherwise None."""
    m = _LEAD_ESC.match(line)
    return (m.group(1) + m.group(2), line[m.end():]) if m else None


class Token(NamedTuple):
    """One run of inline text and how it is shown."""
    text: str
    bold: bool = False
    italic: bool = False
    code: bool = False
    href: Optional[str] = None      # validated, unescaped: an http(s) URL or "#slug"
    link: int = -1                  # which link the run belongs to (adjacent links stay apart)


_INLINE_RE = re.compile(r"`(?P<code>[^`]+)`|\[(?P<text>[^\]]+)\]\((?P<url>[^)]+)\)")


def _link_target(url: str) -> Optional[str]:
    if url.startswith("#"):
        return url if _FRAGMENT_OK.fullmatch(url) else None
    return url if safe_href(url) is not None else None


def _emphasis(text: str, href: Optional[str] = None, link: int = -1) -> List[Token]:
    out: List[Token] = []

    def italics(part: str, bold: bool) -> None:
        pos = 0
        for m in ([] if bold else EM_RE.finditer(part)):
            if m.start() > pos:
                out.append(Token(part[pos:m.start()], href=href, link=link))
            out.append(Token(m.group(1), italic=True, href=href, link=link))
            pos = m.end()
        if pos < len(part) or (bold and part):
            out.append(Token(part[pos:], bold=bold, href=href, link=link))

    pos = 0
    for m in BOLD_RE.finditer(text):
        italics(text[pos:m.start()], False)
        italics(m.group(1), True)
        pos = m.end()
    italics(text[pos:], False)
    return [t for t in out if t.text]


def inline_tokens(text: str, _link: int = -1, _href: Optional[str] = None) -> List[Token]:
    """`text` (one line) as tokens: code spans first (their content is literal), then links,
    then bold and italic in the text between them. A link whose target is refused stays as its
    literal text, URL included."""
    text = text or ""
    out: List[Token] = []
    buf, pos, links = "", 0, 0
    while True:
        m = _INLINE_RE.search(text, pos)
        if m is None:
            break
        if m.group("code") is not None:
            out += _emphasis(buf + text[pos:m.start()], _href, _link)
            out.append(Token(m.group("code"), code=True, href=_href, link=_link))
            buf, pos = "", m.end()
            continue
        href = None if _href is not None else _link_target(m.group("url"))
        if href is None:
            # Not a link: keep the "[" as text and read on from the next character, so a code
            # span inside the refused text is still a code span.
            buf += text[pos:m.start() + 1]
            pos = m.start() + 1
            continue
        out += _emphasis(buf + text[pos:m.start()], _href, _link)
        links += 1
        out += inline_tokens(m.group("text"), _link=links, _href=href)
        buf, pos = "", m.end()
    out += _emphasis(buf + text[pos:], _href, _link)
    return out


def plain_text(text: str) -> str:
    """The text a reader sees of one line of inline Markdown (markup removed)."""
    return "".join(t.text for t in inline_tokens(text))


# ---------------------------------------------------------------- HTML
_CONTROLS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _inline_html(text: str) -> str:
    html: List[str] = []
    current = -2
    for tok in inline_tokens(text):
        if tok.link != current:
            if current >= 0:
                html.append("</a>")
            if tok.link >= 0 and tok.href:
                if tok.href.startswith("#"):
                    html.append(f'<a href="{_esc(tok.href)}">')
                else:
                    html.append(f'<a href="{_esc(tok.href)}" target="_blank" '
                                f'rel="noopener noreferrer">')
            current = tok.link
        s = _esc(tok.text)
        if tok.code:
            s = f"<code>{s}</code>"
        else:
            if tok.italic:
                s = f"<em>{s}</em>"
            if tok.bold:
                s = f"<strong>{s}</strong>"
        html.append(s)
    if current >= 0:
        html.append("</a>")
    return "".join(html)


def _para_html(line: str) -> str:
    lead = lead_unescape(line)
    if lead is not None:
        return _esc(lead[0]) + _inline_html(lead[1])
    return _inline_html(line)


def _indent(prefix: str) -> int:
    return len(prefix.expandtabs(4))


def md_to_html_fragment(src: str) -> str:
    """The report's Markdown as an HTML fragment (no <html>/<body>)."""
    lines = _CONTROLS.sub("", src or "").split("\n")
    html: List[str] = []
    para: List[str] = []
    items: List[str] = []           # the open list, as one string so a nested list stays inside
    depth: List[int] = []           # its item's <li>; the indentation of each open level
    used: dict = {}

    def flush_p() -> None:
        if para:
            html.append("<p>" + "<br>".join(para) + "</p>")
            para.clear()

    def close_list() -> None:
        if depth:
            items.append("</li></ul>" * len(depth))
            depth.clear()
            html.append("".join(items))
            items.clear()

    def list_item(indent: int, content: str) -> None:
        if depth and indent > depth[-1]:
            items.append("<ul>")
            depth.append(indent)
        else:
            while len(depth) > 1 and indent < depth[-1]:
                items.append("</li></ul>")
                depth.pop()
            if depth:
                items.append("</li>")
            else:
                items.append("<ul>")
                depth.append(indent)
        items.append("<li>" + _inline_html(content))

    def heading_id(text: str) -> str:
        # Unique, as HTML requires; the first heading with a slug keeps it, which is the one
        # the report's table of contents points at (`report_pt._toc`, same `slugify`).
        base = slugify(plain_text(text)) or "section"
        n = used.get(base, 0)
        used[base] = n + 1
        return base if n == 0 else f"{base}-{n}"

    i = 0
    while i < len(lines):
        line = lines[i].rstrip("\r")
        t = line.strip()
        block = fenced_block(lines, i)
        if block is not None:
            flush_p(); close_list()
            code, i = block
            html.append("<pre><code>" + _esc("\n".join(c.rstrip("\r") for c in code).rstrip())
                        + "</code></pre>")
            continue
        if is_table_start(lines, i):
            flush_p(); close_list()
            head = split_row(t)
            i += 2
            rows = []
            while i < len(lines) and is_row(lines[i]):
                rows.append(fit_row(split_row(lines[i]), len(head)))
                i += 1
            html.append("<table><thead><tr>"
                        + "".join(f"<th>{_inline_html(h)}</th>" for h in head)
                        + "</tr></thead><tbody>"
                        + "".join("<tr>" + "".join(f"<td>{_inline_html(c)}</td>" for c in r)
                                  + "</tr>" for r in rows)
                        + "</tbody></table>")
            continue
        mh = re.match(r"^(#{1,4})\s+(.*)$", line)
        if mh:
            flush_p(); close_list()
            n = len(mh.group(1))
            html.append(f'<h{n} id="{_esc(heading_id(mh.group(2)))}">'
                        f"{_inline_html(mh.group(2))}</h{n}>")
            i += 1
            continue
        if t.startswith(">"):     # callout
            flush_p(); close_list()
            buf = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                buf.append(_inline_html(re.sub(r"^\s*>\s?", "", lines[i].rstrip("\r"))))
                i += 1
            html.append(f"<blockquote class='callout'>{'<br>'.join(buf)}</blockquote>")
            continue
        ml = re.match(r"^(\s*)[-*]\s+(.*)$", line)
        if ml:
            flush_p()
            list_item(_indent(ml.group(1)), ml.group(2))
            i += 1
            continue
        if re.match(r"^\s*(---|___)\s*$", line):
            flush_p(); close_list(); html.append("<hr>"); i += 1
            continue
        if t == "":
            flush_p(); close_list(); i += 1
            continue
        close_list()
        para.append(_para_html(line))
        i += 1
    flush_p(); close_list()
    return "\n".join(html)


def to_html(md: str, title: str = "ReTrace Report") -> str:
    return (f"<!doctype html><html><head><meta charset='utf-8'><title>{_esc(title)}</title>"
            f"<style>{_PRINT_CSS}</style></head><body>{md_to_html_fragment(md)}</body></html>")


_EMOJI_PDF = {"✅": "Yes", "❌": "No", "⚠": "!", "🔬": "", "🎯": "", "⟳": "", "⏹": "", "📚": "", "🧩": "", "💬": "", "⚑": "", "📁": ""}


def _for_pdf(md: str) -> str:
    for k, v in _EMOJI_PDF.items():
        md = md.replace(k, v)
    return md


def to_pdf(md: str, title: str = "ReTrace Report") -> Tuple[bytes, str]:
    try:
        from xhtml2pdf import pisa
    except ImportError:
        return b"", "PDF export unavailable — install the optional dependency: pip install xhtml2pdf"
    out = io.BytesIO()
    pisa.CreatePDF(to_html(_for_pdf(md), title), dest=out, encoding="utf-8")
    return out.getvalue(), ""
