"""Professional Word (.docx) generator for ReTrace reports.

Renders a Markdown report (as produced by report_pt.py) into a clean, professionally formatted
.docx: a cover page with the ReTrace wordmark, violet table headers, severity cells colored by
band (Critical/High red, Medium amber, Low/Info muted), a running header with the document title
and a footer with page numbers.

The one DOCX exporter (W1-10 removed a second, unused one from report_export). It reads the
Markdown dialect report_export defines, with the same helpers: table rows split only on an
unescaped `|`, fenced code blocks, a leading-backslash escape, and the same inline tokens (bold,
italic, code, links), so Word shows what the HTML and PDF show and drops nothing.

Falls back gracefully if python-docx is missing.
"""
import io
import re
from typing import Tuple

# The Markdown dialect is report_export's: one reader for HTML, PDF and Word. `fit_row` and
# `fenced_block` are re-exported under their old names.
from .report_export import (
    DISPLAY,
    fence_closers,
    fenced_block,
    fit_row,
    inline_tokens,
    is_row,
    is_table_start,
    lead_unescape,
    plain_text,
    safe_href,
    split_row,
)

__all__ = ["to_docx", "header_title", "fit_row", "fenced_block", "code_text"]

# Palette matching the ReTrace "Neon Lab" brand (violet → magenta).
BLUE = "6D28D9"          # headers, titles, table header fill (deep violet)
BLUE_SUB = "9333EA"      # subtitle / H3 (violet)
PURPLE = "BE185D"        # accent (underlines, wordmark dot — magenta)
WHITE = "FFFFFF"
GREY = "595959"
SEV_FILL = {
    "critical": "E11D48", "high": "E11D48", "medium": "D97706", "low": "0891B2",
    "informational": "64748B", "info": "64748B",
}

# A caption line: "Table N: ..." or "*Figure ...*". The export takes whatever Markdown the analyst
# hands it, including a report generated before the product became English-only, so the Italian
# caption words are recognised too. INPUT tolerance: they are read, never written.
_CAPTION_RE = re.compile(r"^\*?(Table|Figure|Tabella|Figura)\s")


def _sanitize_xml_text(s: str) -> str:
    """Drop characters that are illegal in OOXML (control chars except tab/newline, and other
    code points Word renders as garbage). Prevents 'corrupt character' artifacts (prompt §17)."""
    if not s:
        return ""
    import unicodedata
    s = unicodedata.normalize("NFC", s)
    out = []
    for ch in s:
        o = ord(ch)
        if ch in ("\t", "\n"):
            out.append(ch)
        elif o < 0x20 or o == 0x7f:            # C0 controls / DEL
            continue
        elif 0x80 <= o <= 0x9f:                # C1 controls
            continue
        elif o in (0xfffe, 0xffff):            # non-characters
            continue
        elif 0xd800 <= o <= 0xdfff:            # lone surrogates: not encodable
            out.append("\ufffd")
        else:
            out.append(ch)
    return "".join(out)


def code_text(line: str) -> str:
    """One line of a code block as Word shows it: sanitised, with nothing parsed."""
    return _sanitize_xml_text(line.rstrip("\r"))


def _plain(s: str) -> str:
    """One line of inline Markdown as the text a reader sees (markup removed), sanitised."""
    return _sanitize_xml_text(plain_text(s or ""))


#: The running header's longest title, in characters (a long upload name is cut, with "…").
HEADER_TITLE_MAX = 120


def header_title(title: str) -> str:
    """The running header's text: one line (every whitespace run, newlines and tabs included,
    is one space), the characters OOXML cannot hold removed (`_sanitize_xml_text`: python-docx
    refuses a C0 control with an error, which failed the whole export), invisible format and
    bidi characters removed so the header reads as what it is, and at most `HEADER_TITLE_MAX`
    characters. The header is a plain run, not Markdown: `**`, `[x](y)` or `#` in an upload's
    name print as those characters and format nothing. "ReTrace Report" when nothing is left.

    The title reaches here from the export request (`ReTrace Report — <name>`), where the name
    is the project's or the uploaded file's: attacker-influenced text (threat model T-9)."""
    import unicodedata
    text = _sanitize_xml_text(str(title if title is not None else ""))
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    text = " ".join(text.split())
    if len(text) > HEADER_TITLE_MAX:
        text = text[:HEADER_TITLE_MAX - 1].rstrip() + "…"
    return text or "ReTrace Report"


def to_docx(md: str, title: str = "ReTrace Report") -> Tuple[bytes, str]:
    title = header_title(title)
    try:
        from docx import Document
        from docx.enum.style import WD_STYLE_TYPE
        from docx.enum.table import WD_TABLE_ALIGNMENT
        from docx.enum.text import WD_ALIGN_PARAGRAPH
        from docx.opc.constants import RELATIONSHIP_TYPE
        from docx.oxml import OxmlElement
        from docx.oxml.ns import qn
        from docx.oxml.table import CT_Tbl
        from docx.shared import Cm, Pt, RGBColor
        from docx.table import Table, _Cell
        from docx.text.paragraph import Paragraph
        from docx.text.run import Run
    except ImportError:
        return b"", "DOCX unavailable: pip install python-docx"

    doc = Document()
    normal = doc.styles["Normal"]
    normal.font.name = "Calibri"
    normal.font.size = Pt(10.5)
    normal.font.color.rgb = RGBColor.from_string("222222")

    section = doc.sections[0]
    section.top_margin = Cm(2.4); section.bottom_margin = Cm(2.2)
    section.left_margin = Cm(2.3); section.right_margin = Cm(2.3)

    # ---- helpers ----
    # Blocks are put before the body's sectPr directly. python-docx's add_paragraph/add_table
    # look for the sectPr among all the body's children on every call, which made a long
    # document quadratic (40,000 lines: 28 s; W1-10 review S2/S3).
    # The block width and the style ids are looked up once, for the same reason.
    body_el = doc.element.body
    sect_pr = body_el.sectPr
    block_width = doc._block_width
    style_ids: dict = {}

    def style_id(name, kind):
        if name not in style_ids:
            try:
                style_ids[name] = doc.styles[name].style_id if doc.styles[name].type == kind \
                    else None
            except KeyError:
                style_ids[name] = None
        return style_ids[name]

    def add_paragraph(style=None):
        p_el = OxmlElement("w:p")
        if sect_pr is not None:
            sect_pr.addprevious(p_el)
        else:
            body_el.append(p_el)
        para = Paragraph(p_el, doc._body)
        if style is not None:
            sid = style_id(style, WD_STYLE_TYPE.PARAGRAPH)
            if sid is None:
                raise KeyError(f"no paragraph style named {style!r}")
            p_el.style = sid
        return para

    def add_table(rows, cols):
        tbl_el = CT_Tbl.new_tbl(rows, cols, block_width)
        if sect_pr is not None:
            sect_pr.addprevious(tbl_el)
        else:
            body_el.append(tbl_el)
        return Table(tbl_el, doc._body)

    def shade(cell, hexcolor):
        tcPr = cell._tc.get_or_add_tcPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear"); shd.set(qn("w:color"), "auto"); shd.set(qn("w:fill"), hexcolor)
        tcPr.append(shd)

    def hyperlink_run(p, text, url):
        """A run inside a w:hyperlink to an external http(s) URL (`safe_href` has accepted it)."""
        r_id = p.part.relate_to(url, RELATIONSHIP_TYPE.HYPERLINK, is_external=True)
        link = OxmlElement("w:hyperlink"); link.set(qn("r:id"), r_id)
        r = OxmlElement("w:r"); link.append(r); p._p.append(link)
        run = Run(r, p); run.text = text
        run.underline = True; run.font.color.rgb = RGBColor.from_string(BLUE)
        return run

    def add_runs(p, text, bold=None, italic=None, color=None, size=None):
        """One line of inline Markdown as runs of `p`, in the dialect the HTML export reads
        (`report_export.inline_tokens`): bold, italic, code in Courier New, and http(s) links as
        Word hyperlinks, so a URL is not lost. `bold`/`italic`/`color`/`size`, when given, apply
        to every run (table headers, callouts, captions)."""
        for tok in inline_tokens(text):
            s = _sanitize_xml_text(tok.text.translate(DISPLAY))
            if not s:
                continue
            # A link token's text is its URL (or a MITRE `CWE-n`): `inline_tokens` prints any
            # other link as "text (URL)" with only the URL linked (review S4).
            if tok.href and not tok.href.startswith("#") and safe_href(tok.href) is not None:
                run = hyperlink_run(p, s, tok.href)
            else:
                run = p.add_run(s)
            run.bold = True if (bold or tok.bold) else None
            run.italic = True if (italic or tok.italic) else None
            if tok.code:
                run.font.name = "Courier New"
            if size:
                run.font.size = Pt(size)
            if color:
                run.font.color.rgb = RGBColor.from_string(color)

    def add_line(p, line, **kw):
        """A paragraph line: a leading `\\#` (and the like, `report_export.lead_escape`) prints
        its character as text."""
        lead = lead_unescape(line)
        if lead is None:
            add_runs(p, line, **kw)
            return
        run = p.add_run(_sanitize_xml_text(lead[0]))
        if kw.get("italic"):
            run.italic = True
        if kw.get("color"):
            run.font.color.rgb = RGBColor.from_string(kw["color"])
        if kw.get("size"):
            run.font.size = Pt(kw["size"])
        add_runs(p, lead[1], **kw)

    def cell_text(cell, text, bold=False, color=None, size=10):
        cell.text = ""
        p = cell.paragraphs[0]; p.paragraph_format.space_after = Pt(2); p.paragraph_format.space_before = Pt(2)
        add_runs(p, text, bold=bold or None, color=color, size=size)

    def bottom_border(p, color, sz="8"):
        pPr = p._p.get_or_add_pPr()
        pbdr = OxmlElement("w:pBdr"); b = OxmlElement("w:bottom")
        b.set(qn("w:val"), "single"); b.set(qn("w:sz"), sz); b.set(qn("w:space"), "4"); b.set(qn("w:color"), color)
        pbdr.append(b); pPr.append(pbdr)

    # ---- running header & footer ----
    hdr = section.header.paragraphs[0]
    hdr.text = ""
    rh = hdr.add_run(title)
    rh.font.size = Pt(8); rh.font.color.rgb = RGBColor.from_string(BLUE); rh.font.name = "Calibri"
    # wordmark on the right of the header
    tab = hdr.add_run("\t\tReTrace")
    tab.font.size = Pt(11); tab.bold = True; tab.font.color.rgb = RGBColor.from_string(BLUE)
    bottom_border(hdr, PURPLE, "4")

    ftr = section.footer.paragraphs[0]; ftr.text = ""
    rf = ftr.add_run("ReTrace · Binary Vulnerability Research Report")
    rf.font.size = Pt(7); rf.font.color.rgb = RGBColor.from_string(GREY)
    # page number
    pnum = section.footer.add_paragraph(); pnum.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    run = pnum.add_run(); fld1 = OxmlElement("w:fldSimple"); fld1.set(qn("w:instr"), "PAGE")
    run._r.addnext(fld1); run.font.size = Pt(8)

    def heading(text, level):
        text = _plain(text)
        p = add_paragraph(); pf = p.paragraph_format
        # Outline level so a native Word TOC field can pick these up (0-based).
        pPr = p._p.get_or_add_pPr()
        olvl = OxmlElement("w:outlineLvl"); olvl.set(qn("w:val"), str(min(max(level - 1, 0), 8)))
        pPr.append(olvl)
        if level == 1:                      # only the very first H1 = handled as cover, others rare
            pf.space_before = Pt(10); pf.space_after = Pt(6)
            r = p.add_run(text); r.bold = True; r.font.size = Pt(16); r.font.color.rgb = RGBColor.from_string(BLUE)
        elif level == 2:
            pf.space_before = Pt(14); pf.space_after = Pt(6)
            r = p.add_run(text); r.bold = True; r.font.size = Pt(14); r.font.color.rgb = RGBColor.from_string(BLUE)
            bottom_border(p, PURPLE, "6")
        elif level == 3:
            pf.space_before = Pt(10); pf.space_after = Pt(4)
            r = p.add_run(text); r.bold = True; r.font.size = Pt(12); r.font.color.rgb = RGBColor.from_string(BLUE_SUB)
        else:
            pf.space_before = Pt(8)
            r = p.add_run(text); r.bold = True; r.font.size = Pt(11); r.font.color.rgb = RGBColor.from_string(PURPLE)

    def _enable_update_fields_on_open():
        """Tell Word to refresh all fields when the document opens, so the TOC builds itself
        without the reader pressing F9 (prompt §17)."""
        try:
            settings = doc.settings.element
            if settings.find(qn("w:updateFields")) is None:
                el = OxmlElement("w:updateFields")
                el.set(qn("w:val"), "true")
                settings.append(el)
        except Exception:
            pass

    def insert_toc(title_text):
        """Native Word TOC field (levels 1-3), marked dirty so Word rebuilds it on open.

        Uses a fldChar begin/separate/end run with w:dirty="true" instead of a static
        "Update fields (F9)" placeholder — the reader never sees leftover placeholder text.
        """
        heading(title_text, 2)
        _enable_update_fields_on_open()
        p = add_paragraph()
        run = p.add_run()
        begin = OxmlElement("w:fldChar")
        begin.set(qn("w:fldCharType"), "begin")
        begin.set(qn("w:dirty"), "true")
        instr = OxmlElement("w:instrText")
        instr.set(qn("xml:space"), "preserve")
        instr.text = r'TOC \o "1-3" \h \z \u'
        sep = OxmlElement("w:fldChar"); sep.set(qn("w:fldCharType"), "separate")
        # Neutral, non-instructional placeholder shown only until Word refreshes the field.
        holder_r = OxmlElement("w:r"); holder_t = OxmlElement("w:t")
        holder_t.set(qn("xml:space"), "preserve")
        holder_t.text = "Contents"
        holder_r.append(holder_t)
        end = OxmlElement("w:fldChar"); end.set(qn("w:fldCharType"), "end")
        for el in (begin, instr, sep, holder_r, end):
            run._r.append(el)

    def emit_para(text):
        p = add_paragraph(); p.paragraph_format.space_after = Pt(6)
        add_line(p, text)
        return p

    lines = (md or "").split("\n")
    closers = fence_closers(lines)

    # ============ COVER PAGE (from leading "# title" / "## subtitle") ============
    i = 0
    title_txt, subtitle_txt = None, None
    if i < len(lines) and lines[i].startswith("# "):
        title_txt = _plain(lines[i][2:]); i += 1
    if i < len(lines) and lines[i].startswith("## "):
        subtitle_txt = _plain(lines[i][3:]); i += 1

    # wordmark
    wm = add_paragraph(); wm.paragraph_format.space_after = Pt(2)
    r1 = wm.add_run("Re"); r1.font.size = Pt(20); r1.font.color.rgb = RGBColor.from_string(BLUE); r1.bold = True
    r2 = wm.add_run("Trace"); r2.font.size = Pt(20); r2.bold = True; r2.font.color.rgb = RGBColor.from_string(PURPLE)
    r3 = wm.add_run("."); r3.font.size = Pt(20); r3.bold = True; r3.font.color.rgb = RGBColor.from_string(PURPLE)
    for _ in range(8):
        add_paragraph()
    ct = add_paragraph(); ct.alignment = WD_ALIGN_PARAGRAPH.CENTER
    rt = ct.add_run((title_txt or title).upper()); rt.bold = True; rt.font.size = Pt(26)
    rt.font.color.rgb = RGBColor.from_string(BLUE)
    if subtitle_txt:
        cs = add_paragraph(); cs.alignment = WD_ALIGN_PARAGRAPH.CENTER
        rs = cs.add_run(subtitle_txt); rs.font.size = Pt(15); rs.font.color.rgb = RGBColor.from_string(BLUE_SUB)
    for _ in range(6):
        add_paragraph()

    def render_table(head, rows, is_summary_first_col_blue=False):
        tbl = add_table(1, len(head)); tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
        grid = style_id("Table Grid", WD_STYLE_TYPE.TABLE)
        if grid:
            tbl._tbl.tblStyle_val = grid
        for j, h in enumerate(head):
            c = tbl.rows[0].cells[j]; shade(c, BLUE); cell_text(c, h, bold=True, color=WHITE, size=10)
        sev_col = next((j for j, h in enumerate(head)
                        if _plain(h).strip().lower() in ("severity",)), None)
        # Rows are appended as w:tr elements directly, with the column widths read once:
        # Table.add_row looks the grid up again for every row, which made a long table
        # quadratic (32,000 rows: 38 s; W1-10 security re-check N3).
        widths = [gc.w for gc in tbl._tbl.tblGrid.gridCol_lst]

        def new_row():
            tr = tbl._tbl.add_tr()
            row_cells = []
            for w in widths:
                tc = tr.add_tc()
                if w is not None:
                    tc.width = w
                row_cells.append(_Cell(tc, tbl))
            return row_cells

        for r in rows:
            cells = new_row()
            for j, c in enumerate(fit_row(r, len(head))):
                cell_text(cells[j], c)
                if sev_col is not None and j == sev_col:
                    fill = SEV_FILL.get(_plain(c).strip().lower())
                    if fill:
                        shade(cells[j], fill); cell_text(cells[j], c, bold=True, color=WHITE)
        return tbl

    # ============ BODY ============
    toc_done = False
    # The nearest non-blank line before and after each line, found in two linear passes.
    prev_nb = [-1] * len(lines)
    last = -1
    for k, ln in enumerate(lines):
        prev_nb[k] = last
        if ln.strip():
            last = k
    next_nb = [len(lines)] * len(lines)
    last = len(lines)
    for k in range(len(lines) - 1, -1, -1):
        next_nb[k] = last
        if lines[k].strip():
            last = k

    def next_to_table(k):
        before, after = prev_nb[k], next_nb[k]
        return ((before >= 0 and is_row(lines[before]))
                or (after < len(lines) and is_table_start(lines, after)))

    while i < len(lines):
        line = lines[i]; t = line.strip()

        block = fenced_block(lines, i, closers)
        if block is not None:
            # Code: one plain monospace run per line; the fence lines are not printed.
            code, i = block
            for code_line in code:
                p = add_paragraph(); p.paragraph_format.space_after = Pt(0)
                run = p.add_run(code_text(code_line))
                run.font.name = "Courier New"; run.font.size = Pt(8.5)
            add_paragraph()
            continue

        mh = re.match(r"^(#{1,4})\s+(.*)$", line)
        if mh:
            htxt = _plain(mh.group(2))
            if len(mh.group(1)) == 2 and htxt.strip().lower() == "contents" and not toc_done:
                # The report's own table of contents (the first one): Word builds its own.
                toc_done = True
                insert_toc(htxt); i += 1
                # skip the markdown TOC anchor list that follows
                while i < len(lines) and (lines[i].strip() == "" or lines[i].lstrip().startswith("- [")):
                    i += 1
                continue
            heading(mh.group(2), len(mh.group(1))); i += 1; continue

        if t.startswith(">"):
            buf = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                buf.append(re.sub(r"^\s*>\s?", "", lines[i])); i += 1
            p = add_paragraph(); p.paragraph_format.left_indent = Cm(0.3)
            for n, quoted in enumerate(buf):
                if n:
                    p.add_run().add_break()
                add_runs(p, quoted, italic=True, color=GREY)
            continue

        # caption line: "Table N: ..." or "*Figure ...*"
        # Only next to a table: the report never writes captions, and a line of prose it did
        # not write never touches a table (it follows a label), so such a line cannot be styled
        # as one (review hardening).
        if _CAPTION_RE.match(t) and next_to_table(i):
            cap = add_paragraph(); cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
            add_runs(cap, t, italic=True, color=GREY, size=8.5)
            i += 1; continue

        if is_table_start(lines, i):
            # Rows split only on an unescaped `|`, `\\|` read back as `|` (`split_row`).
            head = split_row(t)
            i += 2; rows = []
            while i < len(lines) and is_row(lines[i]):
                rows.append(split_row(lines[i])); i += 1
            render_table(head, rows)
            add_paragraph()
            continue

        ml = re.match(r"^(\s*)[-*]\s+(.*)$", line)
        if ml:
            nested = len(ml.group(1).expandtabs(4)) >= 2
            try:
                p = add_paragraph(style="List Bullet 2" if nested else "List Bullet")
            except KeyError:
                p = add_paragraph(style="List Bullet")
            add_runs(p, ml.group(2))
            i += 1; continue

        # A rule is exactly `---` or `___`, as in the HTML export; a longer run of underscores is
        # a signature line and is printed.
        if t == "" or re.match(r"^\s*(---|___)\s*$", line):
            i += 1; continue

        emit_para(line); i += 1

    out = io.BytesIO(); doc.save(out)
    return out.getvalue(), ""
