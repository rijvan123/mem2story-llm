#!/usr/bin/env python3
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Post-processes a pandoc .docx for the S5 record.

Layout as in S2: A4 portrait, 2.5 cm margins, Arial 10 pt body, full-width tables with light-grey
borders in 8 pt and a repeated, bold header row, monospace inline code, author metadata.
New in S3: every display equation followed by a paragraph "EQNUM(n)" or "EQNUM(Sn)" becomes a
borderless one-row table of three cells (1.0 cm empty | 14.0 cm equation, centred | 1.0 cm "(n)",
right-aligned), so the equation stays an editable Word equation and its number sits at the right
margin. The EQNUM paragraphs are removed.

Usage: python3 -I postprocess_docx_s4.py <in.docx> <out.docx> <title>
"""
import re
import sys

from docx import Document
from docx.enum.section import WD_ORIENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

AUTHOR = "Rijvan Beg"
src, dst, title = sys.argv[1:4]
d = Document(src)
M_NS = "http://schemas.openxmlformats.org/officeDocument/2006/math"


def set_font(style_or_run, name, size=None):
    style_or_run.font.name = name
    if size is not None:
        style_or_run.font.size = Pt(size)
    rpr = style_or_run.element.get_or_add_rPr()
    rf = rpr.find(qn("w:rFonts"))
    if rf is None:
        rf = OxmlElement("w:rFonts")
        rpr.append(rf)
    for a in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
        rf.set(qn(a), name)
    for a in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):   # theme fonts would win
        if rf.get(qn(a)) is not None:
            del rf.attrib[qn(a)]


def black(style):
    col = style.element.get_or_add_rPr().find(qn("w:color"))
    if col is not None:
        for a in ("w:themeColor", "w:themeShade", "w:themeTint"):
            if col.get(qn(a)) is not None:
                del col.attrib[qn(a)]
    style.font.color.rgb = RGBColor(0, 0, 0)


BY_ID = {st.style_id: st for st in d.styles}


def el(tag, **attrs):
    e = OxmlElement(tag)
    for k, v in attrs.items():
        e.set(qn(k), str(v))
    return e


# ---- page and styles -------------------------------------------------------------------------
for s in d.sections:
    s.orientation = WD_ORIENT.PORTRAIT
    s.page_width, s.page_height = Cm(21.0), Cm(29.7)
    for side in ("left_margin", "right_margin", "top_margin", "bottom_margin"):
        setattr(s, side, Cm(2.5))
    s.header_distance, s.footer_distance, s.gutter = Cm(1.25), Cm(1.25), Cm(0)

for sid, size in (("Normal", 11), ("BodyText", 11), ("FirstParagraph", 11), ("Compact", 11)):
    if sid not in BY_ID: continue
    st = BY_ID[sid]
    set_font(st, "Times New Roman", size)
    st.paragraph_format.space_after = Pt(4)
    st.paragraph_format.line_spacing = 1.5
for sid, size in (("Title", 16), ("Heading1", 14), ("Heading2", 13), ("Heading3", 11), ("Author", 11)):
    if sid not in BY_ID: continue
    st = BY_ID[sid]
    set_font(st, "Times New Roman", size)
    black(st)
for sid in ("SourceCode", "VerbatimChar"):
    if sid in BY_ID:
        set_font(BY_ID[sid], "Courier New", 9)

# ---- bordered content tables (the pandoc tables; equation tables are added afterwards) ---------
content_tables = list(d.tables)
for t in content_tables:
    tblPr = t._tbl.tblPr
    for old in tblPr.findall(qn("w:tblW")) + tblPr.findall(qn("w:tblBorders")):
        tblPr.remove(old)
    tblPr.append(el("w:tblW", **{"w:w": "5000", "w:type": "pct"}))
    b = el("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        b.append(el(f"w:{edge}", **{"w:val": "single", "w:sz": "4", "w:color": "BFBFBF"}))
    tblPr.append(b)
    first = t.rows[0]._tr
    trPr = first.get_or_add_trPr()
    if trPr.find(qn("w:tblHeader")) is None:
        trPr.append(el("w:tblHeader", **{"w:val": "true"}))
    for ri, row in enumerate(t.rows):
        for cell in row.cells:
            for p in cell.paragraphs:
                p.paragraph_format.space_after = Pt(1)
                p.paragraph_format.line_spacing = 1.0
                for r in p.runs:
                    r.font.size = Pt(8)
                    r.font.name = "Times New Roman"
                    if ri == 0:
                        r.font.bold = True
            if ri == 0:
                tcPr = cell._tc.get_or_add_tcPr()
                tcPr.append(el("w:shd", **{"w:val": "clear", "w:color": "auto", "w:fill": "F2F2F2"}))
        # math inside table cells follows the 8 pt cell text
        for mr in row._tr.iter(f"{{{M_NS}}}r"):
            rpr = mr.find(qn("w:rPr"))
            if rpr is None:
                rpr = el("w:rPr")
                mr.insert(1 if mr.find(f"{{{M_NS}}}rPr") is not None else 0, rpr)
            for old in rpr.findall(qn("w:sz")) + rpr.findall(qn("w:szCs")):
                rpr.remove(old)
            rpr.append(el("w:sz", **{"w:val": "16"}))
            rpr.append(el("w:szCs", **{"w:val": "16"}))

# ---- digit groups: pandoc writes 1{,}500 as three math runs "1" "," "500"; merge them into one ----
MR, MT = f"{{{M_NS}}}r", f"{{{M_NS}}}t"


def mtext(r):
    t = r.find(MT)
    return t.text if t is not None else None


n_merged, changed = 0, True
while changed:
    changed = False
    for r in list(d.element.body.iter(MR)):
        a = mtext(r)
        if not a or not re.fullmatch(r"\d+(,\d{3})*", a):
            continue
        b = r.getnext()
        if b is None or b.tag != MR or mtext(b) != ",":
            continue
        c = b.getnext()
        if c is None or c.tag != MR or not re.fullmatch(r"\d{3}", mtext(c) or ""):
            continue
        r.find(MT).text = f"{a},{mtext(c)}"
        b.getparent().remove(b)
        c.getparent().remove(c)
        n_merged += 1
        changed = True

# ---- numbered display equations ---------------------------------------------------------------
EQ_RE = re.compile(r"^EQNUM\((S?\d+)\)$")
W_SIDE, W_MID = 567, 7937          # twips: 1.0 cm, 14.0 cm (total 16.0 cm = text width)


def cell(width, inner_p, valign="center"):
    tc = el("w:tc")
    tcPr = el("w:tcPr")
    tcPr.append(el("w:tcW", **{"w:w": width, "w:type": "dxa"}))
    tcPr.append(el("w:vAlign", **{"w:val": valign}))
    tc.append(tcPr)
    tc.append(inner_p)
    return tc


def plain_p(text=None, align=None):
    p = el("w:p")
    pPr = el("w:pPr")
    pPr.append(el("w:spacing", **{"w:before": "0", "w:after": "0"}))
    if align:
        pPr.append(el("w:jc", **{"w:val": align}))
    p.append(pPr)
    if text:
        r = el("w:r")
        rPr = el("w:rPr")
        rPr.append(el("w:rFonts", **{"w:ascii": "Times New Roman", "w:hAnsi": "Times New Roman", "w:cs": "Times New Roman"}))
        rPr.append(el("w:sz", **{"w:val": "22"}))
        r.append(rPr)
        t = el("w:t")
        t.text = text
        r.append(t)
        p.append(r)
    return p


n_eq, labels = 0, []
for p in list(d.paragraphs):
    m = EQ_RE.match(p.text.strip())
    if not m:
        continue
    prev = p._p.getprevious()
    assert prev is not None and prev.tag == qn("w:p"), f"EQNUM({m.group(1)}): no paragraph before it"
    omp = prev.findall(f"{{{M_NS}}}oMathPara")
    assert len(omp) == 1, f"EQNUM({m.group(1)}): preceding paragraph holds no display equation"
    # equation paragraph: no style spacing, centred display math
    pPr = prev.find(qn("w:pPr"))
    if pPr is None:
        pPr = el("w:pPr")
        prev.insert(0, pPr)
    for old in list(pPr):
        pPr.remove(old)
    pPr.append(el("w:spacing", **{"w:before": "60", "w:after": "60"}))
    pPr.append(el("w:jc", **{"w:val": "center"}))
    mpp = omp[0].find(f"{{{M_NS}}}oMathParaPr")
    if mpp is None:
        mpp = OxmlElement("m:oMathParaPr")
        omp[0].insert(0, mpp)
    for old in list(mpp):
        mpp.remove(old)
    jc = OxmlElement("m:jc")
    jc.set(f"{{{M_NS}}}val", "center")
    mpp.append(jc)

    tbl = el("w:tbl")
    tblPr = el("w:tblPr")
    tblPr.append(el("w:tblW", **{"w:w": 2 * W_SIDE + W_MID, "w:type": "dxa"}))
    tblPr.append(el("w:jc", **{"w:val": "center"}))
    borders = el("w:tblBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        borders.append(el(f"w:{edge}", **{"w:val": "nil"}))
    tblPr.append(borders)
    tblPr.append(el("w:tblLayout", **{"w:type": "fixed"}))
    mar = el("w:tblCellMar")
    for side in ("top", "left", "bottom", "right"):
        mar.append(el(f"w:{side}", **{"w:w": "0", "w:type": "dxa"}))
    tblPr.append(mar)
    tblPr.append(el("w:tblLook", **{"w:val": "0000", "w:firstRow": "0", "w:lastRow": "0",
                                    "w:firstColumn": "0", "w:lastColumn": "0",
                                    "w:noHBand": "1", "w:noVBand": "1"}))
    tbl.append(tblPr)
    grid = el("w:tblGrid")
    for w in (W_SIDE, W_MID, W_SIDE):
        grid.append(el("w:gridCol", **{"w:w": w}))
    tbl.append(grid)
    tr = el("w:tr")
    trPr = el("w:trPr")
    trPr.append(el("w:cantSplit"))
    tr.append(trPr)
    prev.addprevious(tbl)            # table takes the equation's place; the equation moves into it
    tr.append(cell(W_SIDE, plain_p()))
    tr.append(cell(W_MID, prev))
    tr.append(cell(W_SIDE, plain_p(f"({m.group(1)})", "right")))
    tbl.append(tr)
    p._p.getparent().remove(p._p)
    n_eq += 1
    labels.append(m.group(1))

left = [p.text for p in d.paragraphs if "EQNUM(" in p.text]
assert not left, f"unconverted markers: {left[:3]}"

# ---- keep table properties in the element order required by the OOXML schema -----------------
TBLPR_ORDER = ["tblStyle", "tblpPr", "tblOverlap", "bidiVisual", "tblStyleRowBandSize",
               "tblStyleColBandSize", "tblW", "jc", "tblCellSpacing", "tblInd", "tblBorders", "shd",
               "tblLayout", "tblCellMar", "tblLook", "tblCaption", "tblDescription"]
rank = {qn(f"w:{n}"): i for i, n in enumerate(TBLPR_ORDER)}
for tblPr in d.element.body.iter(qn("w:tblPr")):
    kids = list(tblPr)
    assert all(k.tag in rank for k in kids), [k.tag for k in kids if k.tag not in rank]
    for k in kids:
        tblPr.remove(k)
    for k in sorted(kids, key=lambda k: rank[k.tag]):
        tblPr.append(k)

# ---- R10: captions in the Caption style (left-aligned); an image and a table caption stay with the next item ---
from docx.enum.text import WD_ALIGN_PARAGRAPH                 # noqa: E402
names = {st.name for st in d.styles}
cap = next((st for st in d.styles if st.name == "Caption"), None) or d.styles.add_style("Caption", 1)
set_font(cap, "Times New Roman", 10)
black(cap)
cap.font.italic = False
cap.paragraph_format.space_before = Pt(3)
cap.paragraph_format.space_after = Pt(6)
cap.paragraph_format.line_spacing = 1.0
CAP_RE = re.compile(r"^(Supplementary )?(Figure|Table) S?\d+\.")
n_fig = n_tab = 0
for p in d.paragraphs:
    if p._p.findall(".//" + qn("w:drawing")):                 # image paragraph: inline, kept with its caption
        p.paragraph_format.keep_with_next = True
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        continue
    t = p.text.strip()
    if t.startswith("Notes."):
        p.paragraph_format.line_spacing = 1.0
        for r in p.runs:
            r.font.size = Pt(9)
        continue
    if CAP_RE.match(t):
        p.style = cap
        p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
        if t.split(" ")[0] == "Table" or t.startswith("Supplementary Table"):
            p.paragraph_format.keep_with_next = True           # table caption directly above its table
            n_tab += 1
        else:
            n_fig += 1
print(f"captions: {n_fig} figures, {n_tab} tables")

# ---- S9: no line numbers (author's instruction); body text justified; page numbers in the footer ----
for p in d.paragraphs:
    sn = p.style.name if p.style is not None else ""
    if sn.startswith("Heading") or sn in ("Title", "Subtitle", "Author", "Date") or p._p.findall(".//" + qn("w:drawing")):
        continue
    if p.alignment == WD_ALIGN_PARAGRAPH.CENTER or not p.text.strip():
        continue
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
for s in d.sections:
    sp = s._sectPr
    for old in sp.findall(qn("w:lnNumType")):
        sp.remove(old)
    fp = s.footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    fld = el("w:fldSimple", **{"w:instr": "PAGE"})
    r = el("w:r"); tt = el("w:t"); tt.text = "1"; r.append(tt); fld.append(r)
    fp._p.append(fld)
# images inline and kept with their caption; table captions kept with table (done above)
cp = d.core_properties
cp.author = AUTHOR
cp.last_modified_by = AUTHOR
cp.title = title
cp.comments = ""
cp.keywords = ""
cp.subject = ""
cp.category = ""
d.save(dst)
print(f"content tables {len(content_tables)}, digit groups merged {n_merged}, numbered equations {n_eq}: {', '.join(labels)}")
