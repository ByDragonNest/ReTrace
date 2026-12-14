"""Export a Markdown report to HTML or PDF, and the Markdown dialect both exporters read.

HTML is dependency-free. PDF uses xhtml2pdf (pip install xhtml2pdf); if it is missing the caller
gets a clear error instead of a crash. Word is `report_docx.to_docx`, the one DOCX exporter; it
reads the same dialect through the helpers below, so a construct renders the same way in all
three formats.

The dialect is the subset `report_pt` and `raw_export` emit:
- blocks, read line by line: `#`..`####` headings, `>` callouts, `-`/`*` lists (nested by
  indentation), `| tables |`, `---` rules, and fenced code blocks (a run of N >= 3 backticks or
  tildes at the start of a line, closed by a line of at least N of the same character, as in
  CommonMark and the SPA; an unclosed fence is not a block);
- inline: `code`, **bold**, *italic* (found with code spans and links masked, in one linear
  pass), and links to http(s) URLs (`safe_href`) or to a heading on the same page
  (`[text](#slug)`). A link is made only when its text is its URL (or MITRE's page for
  `CWE-n`); any other prints as "text (URL)" with only the URL linked, so no link text can
  claim a destination it does not have (W1-10 review S4);
- two escapes, both GFM's: `\\|` is a `|` inside a table cell (rows are split only on a `|`
  with no backslash before it), and a backslash before the first character of a line that would
  open a block (`#`, `>`, `|`, `-`, `+`, `*`, `=`, `_`, `<`, `~`, `[`, `:`, or an ordered-list
  marker) prints that character as text; a run of backslashes there reads as in CommonMark.
  `report_pt` writes the first in every cell (`escape_cell`) and the second at the start of each
  line of multi-line prose it did not write (`lead_escape`). No other backslash is special, so a
  Windows path such as `..\\..\\a.dll` prints as written;
- U+2217 and U+FF3F, which `disarm_emphasis` writes for an emphasis marker in text the report
  did not write, print as `*` and `_` once the line is parsed (`DISPLAY`). The PDF also prints
  the report's own characters its font lacks (`ˋ`, `″`, `→`, ...) as ASCII (`PDF_DISPLAY`).

There is no placeholder: each block is parsed from the source lines, and inline markup is
tokenised per line, so nothing in the input can be mistaken for the renderer's own bookkeeping.
Every step is linear in the input (W1-10 review S2/S3); a line over MAX_INLINE characters is
printed as plain text.
"""
import bisect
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
_ESC_RE = re.compile(r"[&<>\"']")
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
    return _ESC_RE.sub(lambda m: _ESC_MAP[m.group(0)], s)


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
_BLOCK_CH = r"[#>|\-+*=_<~\[:]"
# A run of backslashes before such a character counts (CommonMark): pairs print one backslash
# each, and an odd one escapes the character. An ordered-list marker (`1.` / `1)`) is escaped at
# its punctuation.
_LEAD_OPEN = re.compile(rf"^(\s*)(\\*)({_BLOCK_CH})")
_LEAD_OPEN_OL = re.compile(r"^(\s*)(\d{1,9})(\\*)([.)])(?=\s|$)")
_LEAD_ESC = re.compile(rf"^(\s*)(\\+)({_BLOCK_CH})")
_LEAD_ESC_OL = re.compile(r"^(\s*)(\d{1,9})(\\+)([.)])")

#: What `disarm_emphasis` writes instead of an emphasis marker: U+2217 for `*` and U+FF3F for
#: `_`. Neither is Markdown, so no reader pairs them; the exporters print them back as `*` and
#: `_` once the inline markup is parsed (`DISPLAY`), so the PDF's font never needs the glyph.
DISARMED = {"*": "∗", "_": "＿"}
#: Applied to inline text after parsing, in HTML, PDF and Word.
DISPLAY = str.maketrans({v: k for k, v in DISARMED.items()})
#: The PDF's version of `DISPLAY` (R1-49). The PDF body font is Helvetica, one of the standard
#: PDF fonts, whose glyphs cover WinAnsi only: the characters the report itself writes outside it
#: printed as missing-glyph boxes. After parsing (never before: three `ˋ` read as ``` would open
#: a code block), each is printed as the ASCII it stands for: `ˋ` (U+02CB, a defanged backtick,
#: `report_pt.defang_backticks`) as a backtick, `″` (U+2033, a quote inside a quoted title,
#: `report_pt._unquote`) as `\"`, a visibly escaped quote (never as `"` or `''`: the title
#: still cannot seem to close its own quotes and go on with labels of its own, W1-8 review H2),
#: `→` as `->`, the overview bar `█` as `#`, `ℹ` with its emoji selector as `i`, and the
#: emoji the report and the chat use as words or as nothing (`_EMOJI_PDF`). The emoji used to
#: be deleted from the whole Markdown BEFORE parsing, which put a `#`, `|`, `-` or a fence that
#: `lead_escape` had left alone behind an emoji at the start of a line (W25-6 review H1).
_EMOJI_PDF = {"✅": "Yes", "❌": "No", "⚠": "!", "🔬": "", "🎯": "", "⟳": "", "⏹": "", "📚": "",
              "🧩": "", "💬": "", "⚑": "", "📁": ""}
PDF_DISPLAY = str.maketrans({**{v: k for k, v in DISARMED.items()}, **_EMOJI_PDF,
                             "\u02cb": "`", "\u2033": '\\"', "\u2192": "->", "\u2588": "#",
                             "\u2139": "i", "\ufe0f": ""})
#: In a code block (an evidence excerpt) the PDF maps only a run of three or more `ˋ`: that is
#: what `defang_backticks` writes for a backtick run, and a tool output with such a run of real
#: U+02CB is not told apart from it (documented limit; the JSON bundle has the exact bytes).
#: Every other character of an excerpt is the tool output's own and is printed as it is.
_PDF_PRE_DEFANGED = re.compile("\u02cb{3,}")

#: A code span, the same pattern for the writer (which keeps code spans as written) and the
#: reader (which reads them first), so both see the same spans.
CODE_RE = re.compile(r"`([^`]+)`")
#: A link: bounded text and target (no nesting, no whitespace or parentheses in the target), so a
#: search costs a bounded amount at each position (W1-10 review S3).
_LINK_RE = re.compile(r"\[([^\[\]\n]{1,500})\]\(([^()\s]{1,2048})\)")
#: Inline text longer than this is printed as plain text, without markup (review S3: a bound on
#: what one line can cost, which loses nothing).
MAX_INLINE = 20000


def escape_cell(text: str) -> str:
    """`text` for a table cell: every `|` written as `\\|`. A row is split only on a `|` with no
    backslash before it, so after this nothing in the text can end the cell; `split_row` gives
    the text back exactly."""
    return (text or "").replace("|", "\\|")


def lead_escape(line: str) -> str:
    """One line of prose with its first character made inert when it would open a block (a
    heading, a callout, a table row or delimiter row (GFM lets a table interrupt a paragraph), a
    list item, an ordered-list marker, a rule or setext underline, an HTML block, a fence or a
    link definition), so the line is read as text. Indentation is kept.

    Most characters get a backslash, and backslashes already in front of one are doubled first,
    so the reader (`lead_unescape`, GFM alike) prints exactly the line that was given:
    `\\-flag` stays `\\-flag` (review C6). A leading run of `*` or `_` is written as its
    look-alike instead (`DISARMED`, printed back as itself): a backslash would split the run, and
    the rest of it could then pair with a marker on an earlier line (security re-check N2)."""
    line = line or ""
    m = _LEAD_OPEN.match(line)
    if m and m.group(3) in DISARMED:
        ch = m.group(3)
        end = m.end()
        while end < len(line) and line[end] == ch:
            end += 1
        return line[:m.start(3)] + DISARMED[ch] * (end - m.start(3)) + line[end:]
    if m:
        return (m.group(1) + "\\" * (2 * len(m.group(2)) + 1) + m.group(3)
                + line[m.end():])
    m = _LEAD_OPEN_OL.match(line)
    if m:
        return (m.group(1) + m.group(2) + "\\" * (2 * len(m.group(3)) + 1) + m.group(4)
                + line[m.end():])
    return line


#: `<` or `&` with the backslashes in front of it (W25-6 review M2).
_HTML_CH = re.compile(r"(\\*)([<&])")


#: A paragraph: a run of lines that are not blank (CommonMark pairs backticks within one).
_PARAGRAPH = re.compile(r"[^\n]*\S[^\n]*(?:\n[^\n]*\S[^\n]*)*")


def escape_inline_html(text: str, keep_lead_lt: bool = False, from_line: int = 0) -> str:
    """`text` (one line, or several) with every `<` and `&` written as `\\<` and `\\&`,
    backslashes already in front of one doubled first, so a CommonMark reader of the downloaded
    .md shows them as text: no raw HTML (`<b>`, `<h2>`), no autolink (`<https://...>`) and no
    character reference (`&#32;`). The exporters and the SPA read the escape back anywhere in a
    line (`inline_tokens`, `md()`), so they print exactly the text that was given.

    Code spans are left alone (CommonMark keeps backslashes in them, and shows `<b>` there as
    text). They are found on each paragraph joined, as CommonMark pairs backticks across the
    lines of a paragraph (W25-6 review M2a: per line, a `<` on the second line of a span opened
    on the first was taken for code and left live); and only when they are unambiguous: with a
    `` `` `` run or an escaped backtick in the text, readers could disagree on where a span is,
    so everything is escaped. `keep_lead_lt` leaves a `<` that opens a line (from line
    `from_line` on) to `lead_escape`, which escapes it as a block character. Linear in the
    length of the text."""
    text = text or ""
    if "<" not in text and "&" not in text:
        return text
    skip: List[Tuple[int, int]] = []
    if "``" not in text and "\\`" not in text:
        for para in _PARAGRAPH.finditer(text):
            skip += [m.span() for m in CODE_RE.finditer(text, para.start(), para.end())]
    leads = set()
    if keep_lead_lt:
        at = 0
        for i, line in enumerate(text.split("\n")):
            if i >= from_line:
                leads.add(at + len(line) - len(line.lstrip(" \t")))
            at += len(line) + 1
    out: List[str] = []
    pos, k = 0, 0
    for m in _HTML_CH.finditer(text):
        while k < len(skip) and skip[k][1] <= m.start():
            k += 1
        if k < len(skip) and skip[k][0] <= m.start(2) < skip[k][1]:
            continue
        if m.group(2) == "<" and m.start() in leads:
            continue
        out.append(text[pos:m.start()])
        out.append("\\" * (2 * len(m.group(1)) + 1) + m.group(2))
        pos = m.end()
    out.append(text[pos:])
    return "".join(out)


def unescape_inline_html(text: str) -> str:
    """The reader's side of `escape_inline_html`, as CommonMark reads it: a run of backslashes
    before `<` or `&` prints half of them (an odd one escapes the character)."""
    if "\\" not in text:
        return text
    return _HTML_CH.sub(lambda m: "\\" * (len(m.group(1)) // 2) + m.group(2), text)


def disarm_emphasis(text: str, protected=()) -> str:
    """`text` with every `*` and `_` run that could take part in emphasis written as U+2217 or
    U+FF3F (`DISARMED`), so no reader, these exporters, CommonMark or a laxer one, renders bold
    or italic of its own (review S1: a once-only bold pass left `** x *(y)***` a bold pair).

    One linear pass over delimiter runs (review S2). A run is disarmed when either holds:
    - CommonMark could pair it. A run "may open" when the character after it is not whitespace
      (for `_`, also when the character before it is not a letter or digit), and "may close"
      when the character before it is not whitespace (for `_`, also when the one after it is
      not a letter or digit); emphasis needs an opener run before a closer run of the same
      character, so a run that may open with one that may close after it, or the reverse, is
      disarmed, across lines as CommonMark pairs within a paragraph;
    - a laxer reader could (security re-check N1: `** Engine review: agrees. **`, which
      CommonMark leaves alone, was bold in the SPA preview): a run with another run of the same
      character later in the text, whatever the spacing and across lines (some readers pair
      bold across a line break). An `_` inside a word (`__vsnprintf_wrapper`) is not counted,
      since no reader takes it for emphasis.
    A run on its own (`char *buf`, `sub_401000`) is kept byte for byte. The exporters print
    the look-alikes back as `*` and `_`.

    `protected` are (start, end) spans kept exactly as written; they read as ordinary non-space
    characters around them.
    """
    text = text or ""
    n = len(text)
    if "*" not in text and "_" not in text:
        return text
    masked = list(text)
    for a, b in protected:
        masked[a:b] = "x" * (b - a)
    runs = []                         # (start, end, char, may_open, may_close, counted)
    i = 0
    while i < n:
        ch = masked[i]
        if ch not in "*_":
            i += 1
            continue
        j = i
        while j < n and masked[j] == ch:
            j += 1
        before = masked[i - 1] if i else " "
        after = masked[j] if j < n else " "
        may_open = not after.isspace() and (ch == "*" or not before.isalnum())
        may_close = not before.isspace() and (ch == "*" or not after.isalnum())
        counted = ch == "*" or not (before.isalnum() and after.isalnum())
        runs.append((i, j, ch, may_open, may_close, counted))
        i = j
    first_open = {"*": n, "_": n}
    last_close = {"*": -1, "_": -1}
    last_counted = {"*": -1, "_": -1}
    for start, _end, ch, may_open, may_close, counted in runs:
        if may_open:
            first_open[ch] = min(first_open[ch], start)
        if may_close:
            last_close[ch] = max(last_close[ch], start)
        if counted:
            last_counted[ch] = start
    out = list(text)
    for start, end, ch, may_open, may_close, counted in runs:
        if ((may_open and last_close[ch] > start) or (may_close and first_open[ch] < start)
                or (counted and last_counted[ch] > start)):
            out[start:end] = DISARMED[ch] * (end - start)
    return "".join(out)


# ---------------------------------------------------------------- the dialect: reader side
#: CommonMark fences, the same rule as the SPA's md(): a run of N >= 3 backticks or tildes at the
#: start of a line (an optional word as info string) opens a block, and only a line holding a run
#: of at least N of the same character (and nothing else but trailing blanks) closes it. A tool's
#: output framed in a longer fence (servers/_contract.untrusted_block) therefore stays code even
#: when it holds ``` lines of its own.
_FENCE_OPEN = re.compile(r"^((`|~)\2{2,})(\w*)[ \t]*$", re.ASCII)   # \w as in JS
_FENCE_CLOSE = re.compile(r"^((`|~)\2{2,})[ \t]*$")
FENCE_STARTS = ("```", "~~~")


def _fence_close(line: str):
    """`(character, run length)` when `line` can close a fence, else None."""
    m = _FENCE_CLOSE.match(line.rstrip("\r"))
    return (m.group(2), len(m.group(1))) if m else None


class FenceIndex:
    """Where each fence closes, found without rescanning (review S3).

    For each fence character, the closing lines in order and a max-segment tree over their run
    lengths, so "the first closing line after i of this character with a run of at least N" costs
    O(log lines): finding every fence in a document stays O(lines log lines), however many
    unclosed or mismatched fences it holds.
    """

    def __init__(self, lines) -> None:
        self.n = len(lines)
        self._pos = {"`": [], "~": []}
        runs = {"`": [], "~": []}
        for k, line in enumerate(lines):
            close = _fence_close(line)
            if close:
                self._pos[close[0]].append(k)
                runs[close[0]].append(close[1])
        self._tree = {}
        for ch, vals in runs.items():
            size = 1
            while size < max(1, len(vals)):
                size *= 2
            tree = [0] * (2 * size)
            tree[size:size + len(vals)] = vals
            for k in range(size - 1, 0, -1):
                tree[k] = max(tree[2 * k], tree[2 * k + 1])
            self._tree[ch] = (size, tree)

    def closer(self, after: int, ch: str, length: int) -> int:
        """The index of the first line after `after` that closes a fence of `length` `ch`
        characters, or the number of lines when there is none."""
        pos = self._pos[ch]
        p = bisect.bisect_right(pos, after)
        if p >= len(pos):
            return self.n
        size, tree = self._tree[ch]
        k = p + size
        while tree[k] < length:
            while k & 1:
                k >>= 1
            if k == 0:
                return self.n
            k += 1
        while k < size:
            k = 2 * k if tree[2 * k] >= length else 2 * k + 1
        return pos[k - size]


def fence_closers(lines) -> FenceIndex:
    """The `FenceIndex` of `lines`, built in one pass, for `fenced_block`."""
    return FenceIndex(lines)


def fenced_block(lines, i, closers=None):
    """When `lines[i]` opens a fenced code block, `(its lines, the index after the closing
    fence)`; otherwise None.

    A run of N >= 3 backticks or tildes at the start of a line, closed by the first later line
    that is a run of at least N of the same character (CommonMark, and the SPA's md()). An
    unclosed fence is not a block (W1-8 review S1/S2): it would hide every section after it, so
    the opening line prints as text and parsing goes on. The lines in between are code: the
    caller prints them as they are, never as Markdown. `closers` (`fence_closers(lines)`) makes
    the search logarithmic; without it the lines are scanned.
    """
    m = _FENCE_OPEN.match(lines[i].rstrip("\r"))
    if not m:
        return None
    ch, length = m.group(2), len(m.group(1))
    if closers is not None:
        j = closers.closer(i, ch, length)
        return (lines[i + 1:j], j + 1) if j < len(lines) else None
    for j in range(i + 1, len(lines)):
        close = _fence_close(lines[j])
        if close and close[0] == ch and close[1] >= length:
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
    """For a line that starts with a backslash escape (`lead_escape`): (the literal prefix, the
    rest to read inline); otherwise None. A run of backslashes reads as CommonMark does: each
    pair is one backslash, and an odd one escapes the character after it."""
    first = line.lstrip()[:1]
    if first != "\\" and not first.isdigit():
        return None
    m = _LEAD_ESC.match(line)
    if m:
        k = len(m.group(2))
        prefix = m.group(1) + "\\" * (k // 2)
        if k % 2:
            return prefix + m.group(3), line[m.end():]
        return prefix, line[m.start(3):]
    m = _LEAD_ESC_OL.match(line)
    if m:
        return (m.group(1) + m.group(2) + "\\" * (len(m.group(3)) // 2) + m.group(4),
                line[m.end():])
    return None


class Token(NamedTuple):
    """One run of inline text and how it is shown."""
    text: str
    bold: bool = False
    italic: bool = False
    code: bool = False
    href: Optional[str] = None      # validated, unescaped: an http(s) URL or "#slug"
    link: int = -1                  # which link the run belongs to (adjacent links stay apart)


_CWE_LINK = re.compile(r"CWE-(\d{1,5})")


def _link_target(url: str) -> Optional[str]:
    if url.startswith("#"):
        return url if _FRAGMENT_OK.fullmatch(url) else None
    return url if safe_href(url) is not None else None


def _shows_its_target(text: str, url: str) -> bool:
    """A link is made only when its visible text tells the reader where it goes (review S4):
    the text is the URL, a `#section` link of the same document, or `CWE-n` pointing at MITRE's
    page for CWE-n (the report's own index). Otherwise the text is printed with the URL after it,
    `text (URL)`, and only the URL is a link."""
    if url.startswith("#") or text == url:
        return True
    m = _CWE_LINK.fullmatch(text)
    return m is not None and url == f"https://cwe.mitre.org/data/definitions/{m.group(1)}.html"


def _atoms(text: str) -> list:
    """The code spans and accepted links of one line, in order: (start, end, kind, payload).
    Code spans are found first, over the whole line (`CODE_RE`, as the writer finds them); links
    only between them, so a link never contains or crosses a code span."""
    atoms: list = []

    def links(a: int, b: int) -> None:
        pos = a
        while pos < b:
            m = _LINK_RE.search(text, pos, b)
            if m is None:
                return
            href = _link_target(m.group(2))
            if href is None:
                pos = m.end(1) + 1                     # past the "]": a refused link is text
                continue
            atoms.append((m.start(), m.end(), "link", (m.group(1), href)))
            pos = m.end()

    pos = 0
    for m in CODE_RE.finditer(text):
        links(pos, m.start())
        atoms.append((m.start(), m.end(), "code", m.group(1)))
        pos = m.end()
    links(pos, len(text))
    return atoms


def _emphasis_pairs(masked: str) -> dict:
    """{start of a marker run: (end, "b" | "i")} for the bold and italic pairs of one line, with
    code spans and links masked. Pairs are adjacent runs of one `*` or two, of the same length,
    the first followed and the second preceded by a non-space, neither after a backslash: one
    linear pass. Every such pair is one `disarm_emphasis` takes apart."""
    n = len(masked)
    runs = []
    i = 0
    while i < n:
        if masked[i] != "*":
            i += 1
            continue
        j = i
        while j < n and masked[j] == "*":
            j += 1
        runs.append((i, j))
        i = j
    pairs: dict = {}
    k = 0
    while k + 1 < len(runs):
        (a, b), (c, d) = runs[k], runs[k + 1]
        size = b - a
        if (size == d - c and size in (1, 2) and b < n and not masked[b].isspace()
                and not masked[c - 1].isspace() and (a == 0 or masked[a - 1] != "\\")
                and masked[c - 1] != "\\"):
            kind = "b" if size == 2 else "i"
            pairs[a] = (b, kind)
            pairs[c] = (d, kind)
            k += 2
        else:
            k += 1
    return pairs


def inline_tokens(text: str) -> List[Token]:
    """`text` (one line) as tokens: code spans first (their content is literal), links between
    them, then bold and italic found with both masked, so `**\\`strcpy\\`**` is bold code (review
    C4). A refused link stays as its literal text, URL included; a link whose text is not its
    URL prints as `text (URL)`. Outside code spans an escaped `<` or `&` reads as itself
    (`unescape_inline_html`). Linear in the length of the line; a line over MAX_INLINE
    characters is one plain token."""
    return [t if t.code else t._replace(text=unescape_inline_html(t.text))
            for t in _inline_tokens(text)]


def _inline_tokens(text: str, _bold: bool = False, _italic: bool = False,
                   _href: Optional[str] = None, _link: int = -1,
                   _counter: Optional[list] = None) -> List[Token]:
    """`inline_tokens` before the escapes are read; the recursion for a link's text."""
    text = text or ""
    counter = _counter if _counter is not None else [0]
    plain = [Token(text, _bold, _italic, False, _href, _link)] if text else []
    if len(text) > MAX_INLINE:
        return plain
    atoms = _atoms(text) if ("`" in text or "[" in text) else []
    if not atoms and "*" not in text:
        return plain
    if _href is not None:                       # no link inside a link
        atoms = [a for a in atoms if a[2] == "code"]
    masked = list(text)
    for a, b, _k, _p in atoms:
        masked[a:b] = "x" * (b - a)
    pairs = _emphasis_pairs("".join(masked))
    atom_at = {a[0]: a for a in atoms}
    out: List[Token] = []
    bold = italic = False
    pos = 0

    def add(chunk: str, code: bool = False, href: Optional[str] = _href, link: int = _link):
        if chunk:
            out.append(Token(chunk, _bold or bold, _italic or italic, code, href, link))

    for at in sorted(set(atom_at) | set(pairs)):
        if at < pos:
            continue
        add(text[pos:at])
        if at in atom_at:
            _a, end, kind, payload = atom_at[at]
            if kind == "code":
                add(payload, code=True)
            else:
                label, href = payload
                counter[0] += 1
                flags = (_bold or bold, _italic or italic)
                if _shows_its_target(plain_text(label), href):
                    out.extend(_inline_tokens(label, *flags, href, counter[0], counter))
                else:
                    out.extend(_inline_tokens(label, *flags, None, -1, counter))
                    add(" (", href=None, link=-1)
                    add(href, href=href, link=counter[0])
                    add(")", href=None, link=-1)
        else:
            end, kind = pairs[at]
            if kind == "b":
                bold = not bold
            else:
                italic = not italic
        pos = end
    add(text[pos:])
    return out


def plain_text(text: str) -> str:
    """The text a reader sees of one line of inline Markdown (markup removed)."""
    return "".join(t.text for t in inline_tokens(text)).translate(DISPLAY)


# ---------------------------------------------------------------- HTML
_CONTROLS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SURROGATES = re.compile("[\ud800-\udfff]")
_HEADING = re.compile(r"^(#{1,4})\s+(.*)$")
_BULLET = re.compile(r"^(\s*)[-*]\s+(.*)$")
_RULE = re.compile(r"^\s*(---|___)\s*$")


def _inline_html(text: str, display: dict = DISPLAY) -> str:
    """One line of inline Markdown as HTML. Adjacent tokens share their <a>, <strong> and <em>,
    nested in that order. `display` is applied to the text once it is parsed (`PDF_DISPLAY` for
    the PDF)."""
    html: List[str] = []
    link, bold, italic = -1, False, False

    def close(to_link: bool, to_bold: bool) -> None:
        nonlocal link, bold, italic
        if italic:
            html.append("</em>"); italic = False
        if to_bold and bold:
            html.append("</strong>"); bold = False
        if to_link and link >= 0:
            html.append("</a>"); link = -1

    for tok in inline_tokens(text):
        if tok.link != link:
            close(True, True)
            if tok.link >= 0 and tok.href:
                if tok.href.startswith("#"):
                    html.append(f'<a href="{_esc(tok.href)}">')
                else:
                    html.append(f'<a href="{_esc(tok.href)}" target="_blank" '
                                f'rel="noopener noreferrer">')
                link = tok.link
        if tok.bold != bold:
            close(False, True)
            if tok.bold:
                html.append("<strong>"); bold = True
        if tok.italic != italic:
            if italic:
                html.append("</em>"); italic = False
            else:
                html.append("<em>"); italic = True
        s = _esc(tok.text.translate(display))
        html.append(f"<code>{s}</code>" if tok.code else s)
    close(True, True)
    return "".join(html)


def _para_html(line: str, display: dict = DISPLAY) -> str:
    lead = lead_unescape(line)
    if lead is not None:
        return _esc(lead[0]) + _inline_html(lead[1], display)
    return _inline_html(line, display)


def _indent(prefix: str) -> int:
    return len(prefix.expandtabs(4))


def _first_link_line(lines) -> int:
    """The index of the first line with a `](#` link (the report's table of contents), or
    len(lines)."""
    return next((k for k, ln in enumerate(lines) if "](#" in ln), len(lines))


def md_to_html_fragment(src: str, display: dict = DISPLAY) -> str:
    """The report's Markdown as an HTML fragment (no <html>/<body>). `display` maps characters
    of the parsed text for the output's font (`PDF_DISPLAY` for the PDF)."""
    lines = _SURROGATES.sub("\ufffd", _CONTROLS.sub("", src or "")).split("\n")
    closers = fence_closers(lines)
    blocks: List[object] = []       # HTML strings, and [level, inner HTML, plain text] headings
    para: List[str] = []
    items: List[str] = []           # the open list, as one string so a nested list stays inside
    depth: List[int] = []           # its item's <li>; the indentation of each open level

    def flush_p() -> None:
        if para:
            blocks.append("<p>" + "<br>".join(para) + "</p>")
            para.clear()

    def close_list() -> None:
        if depth:
            items.append("</li></ul>" * len(depth))
            depth.clear()
            blocks.append("".join(items))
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
        items.append("<li>" + _inline_html(content, display))

    toc_line = _first_link_line(lines)
    heading_line: List[int] = []
    i = 0
    while i < len(lines):
        line = lines[i].rstrip("\r")
        t = line.strip()
        block = fenced_block(lines, i, closers) if line.startswith(FENCE_STARTS) else None
        if block is not None:
            flush_p(); close_list()
            code, i = block
            body = "\n".join(c.rstrip("\r") for c in code).rstrip()
            if display is PDF_DISPLAY:
                body = _PDF_PRE_DEFANGED.sub(lambda m: "`" * len(m.group()), body)
            blocks.append("<pre><code>" + _esc(body) + "</code></pre>")
            continue
        if is_table_start(lines, i):
            flush_p(); close_list()
            head = split_row(t)
            i += 2
            rows = []
            while i < len(lines) and is_row(lines[i]):
                rows.append(fit_row(split_row(lines[i]), len(head)))
                i += 1
            blocks.append("<table><thead><tr>"
                          + "".join(f"<th>{_inline_html(h, display)}</th>" for h in head)
                          + "</tr></thead><tbody>"
                          + "".join("<tr>" + "".join(f"<td>{_inline_html(c, display)}</td>"
                                                     for c in r)
                                    + "</tr>" for r in rows)
                          + "</tbody></table>")
            continue
        mh = _HEADING.match(line)
        if mh:
            flush_p(); close_list()
            blocks.append([len(mh.group(1)), _inline_html(mh.group(2), display),
                           plain_text(mh.group(2))])
            heading_line.append(i)
            i += 1
            continue
        if t.startswith(">"):     # callout
            flush_p(); close_list()
            buf = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                buf.append(_inline_html(re.sub(r"^\s*>\s?", "", lines[i].rstrip("\r")), display))
                i += 1
            blocks.append(f"<blockquote class='callout'>{'<br>'.join(buf)}</blockquote>")
            continue
        ml = _BULLET.match(line)
        if ml:
            flush_p()
            list_item(_indent(ml.group(1)), ml.group(2))
            i += 1
            continue
        if _RULE.match(line):
            flush_p(); close_list(); blocks.append("<hr>"); i += 1
            continue
        if t == "":
            flush_p(); close_list(); i += 1
            continue
        close_list()
        para.append(_para_html(line, display))
        i += 1
    flush_p(); close_list()

    # Heading ids, unique as HTML requires. The headings after the table of contents claim their
    # slugs first, in order, so the section a TOC link names keeps it: a cover heading (the
    # target's file name, review S7) or a later heading with the same text gets a suffix.
    headings = [b for b in blocks if isinstance(b, list)]
    order = ([k for k, at in enumerate(heading_line) if at > toc_line]
             + [k for k, at in enumerate(heading_line) if at <= toc_line])
    taken: set = set()
    suffix: dict = {}
    ids = {}
    for k in order:
        base = slugify(headings[k][2]) or "section"
        cand = base
        while cand in taken:
            suffix[base] = suffix.get(base, 0) + 1
            cand = f"{base}-{suffix[base]}"
        taken.add(cand)
        ids[k] = cand
    out: List[str] = []
    k = 0
    for b in blocks:
        if isinstance(b, list):
            out.append(f'<h{b[0]} id="{_esc(ids[k])}">{b[1]}</h{b[0]}>')
            k += 1
        else:
            out.append(str(b))
    return "\n".join(out)


def to_html(md: str, title: str = "ReTrace Report", display: dict = DISPLAY) -> str:
    return (f"<!doctype html><html><head><meta charset='utf-8'><title>{_esc(title)}</title>"
            f"<style>{_PRINT_CSS}</style></head><body>{md_to_html_fragment(md, display)}"
            "</body></html>")


def pdf_html(md: str, title: str = "ReTrace Report") -> str:
    """The HTML the PDF is drawn from: `to_html` with the PDF's character mapping
    (`PDF_DISPLAY`), so the body font has a glyph for every character the report writes."""
    return to_html(md, title, display=PDF_DISPLAY)


def to_pdf(md: str, title: str = "ReTrace Report") -> Tuple[bytes, str]:
    try:
        from xhtml2pdf import pisa
    except ImportError:
        return b"", "PDF export unavailable — install the optional dependency: pip install xhtml2pdf"
    out = io.BytesIO()
    pisa.CreatePDF(pdf_html(md, title), dest=out, encoding="utf-8")
    return out.getvalue(), ""
