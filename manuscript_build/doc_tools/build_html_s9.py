#!/usr/bin/env python3
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Builds the print HTML of the S5 record: pandoc (MathML) with the S4 template, then every display
equation followed by "EQNUM(n)" becomes a three-column row (empty | equation, centred | "(n)").
Usage: python3 -I build_html_s4.py <record.md> <out.html> [--check]
With --check a script is added that lists equations wider than their column (read with --dump-dom)."""
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
md, out = sys.argv[1], sys.argv[2]
check = "--check" in sys.argv[3:]
html = subprocess.run(["pandoc", md, "-f", "markdown", "-t", "html5", "--mathml", "--standalone",
                       "--template", os.path.join(HERE, "s7_template.html")],
                      capture_output=True, text=True, check=True).stdout
MML = "http://www.w3.org/1998/Math/MathML"
ET.register_namespace("", MML)


def split_gathered(math_xml):
    """A display equation that is one centred column (LaTeX gathered) becomes one display <math> per
    row, because Chrome ignores text-align inside <mtd> and would left-align the rows."""
    root = ET.fromstring(math_xml)
    sem = root.find(f"{{{MML}}}semantics")
    kids = [k for k in (list(sem) if sem is not None else list(root)) if k.tag != f"{{{MML}}}annotation"]
    if len(kids) != 1 or kids[0].tag != f"{{{MML}}}mtable":
        return math_xml
    rows = kids[0].findall(f"{{{MML}}}mtr")
    if not rows or not all(len(r) == 1 and r[0].get("columnalign", "center") == "center" for r in rows):
        return math_xml
    out = []
    for r in rows:
        m = ET.Element(f"{{{MML}}}math", {"display": "block"})
        mrow = ET.SubElement(m, f"{{{MML}}}mrow")
        for c in list(r[0]):
            mrow.append(c)
        out.append(ET.tostring(m, encoding="unicode"))
    return "".join(out)


pat = re.compile(r'<p>\s*(<math display="block".*?</math>)\s*</p>\s*<p>EQNUM\((S?\d+)\)</p>', re.S)
html, n = pat.subn(lambda m: f'<div class="eq" id="eq-{m.group(2)}"><div class="eqb">{split_gathered(m.group(1))}</div>'
                             f'<div class="eqn">({m.group(2)})</div></div>', html)
assert "EQNUM(" not in html, "unconverted EQNUM marker"
# 1{,}500 is split by texmath into <mn>1</mn><mo>,</mo><mn>500</mn>, which Chrome spaces like a list
num = re.compile(r"<mn>(\d+(?:,\d{3})*)</mn><mo>,</mo><mn>(\d{3})</mn>")
while num.search(html):
    html = num.sub(r"<mn>\1,\2</mn>", html)
# \big( \Big[ ... carry unitless minsize/maxsize on non-stretchy operators, which Chrome ignores;
# give them em units and let them stretch, so the sized delimiters keep their TeX size
html = re.sub(r'<mo minsize="([\d.]+)" maxsize="([\d.]+)" stretchy="false"',
              r'<mo minsize="\1em" maxsize="\2em" stretchy="true" symmetric="true"', html)
# R10: an image paragraph followed by its "Figure N." caption paragraph becomes one <figure> (kept together)
fig = re.compile(r'<p>\s*(<img [^>]*>)\s*</p>\s*<p>(<strong>(?:Supplementary )?Figure S?\d+\.</strong>.*?)</p>', re.S)
html, n_fig = fig.subn(lambda m: f"<figure>{m.group(1)}<figcaption>{m.group(2)}</figcaption></figure>", html)
print("figures with captions:", n_fig)
css = open(os.path.join(HERE, os.environ.get("PRINT_CSS","s9_print.css")), encoding="utf-8").read()
html = html.replace('<link rel="stylesheet" href="s7_print.css">', f"<style>\n{css}</style>")
if check:
    html = html.replace("</head>", "<style>body { width: 16cm; }</style>\n</head>")
    html = html.replace("</body>", """<script>
window.addEventListener('load', () => {
  const rows = [];
  document.querySelectorAll('.eq').forEach(e => {
    const b = e.querySelector('.eqb');
    let w = 0;
    for (const m of b.querySelectorAll(':scope > math')) {
      let lo = Infinity, hi = -Infinity;
      for (const k of m.children) { const r = k.getBoundingClientRect(); lo = Math.min(lo, r.left); hi = Math.max(hi, r.right); }
      w = Math.max(w, hi - lo);
    }
    const cw = b.getBoundingClientRect().width;
    rows.push(e.id + ' ' + w.toFixed(1) + ' ' + cw.toFixed(1) + (w > cw + 0.5 ? ' OVERFLOW' : ''));
  });
  document.querySelectorAll('td, th').forEach((c, i) => {
    if (c.scrollWidth > c.clientWidth + 1) rows.push('cell ' + i + ' ' + c.scrollWidth + ' ' + c.clientWidth + ' OVERFLOW ' + c.textContent.slice(0, 80));
  });
  const pre = document.createElement('pre'); pre.id = 'report'; pre.textContent = rows.join('\\n');
  document.body.appendChild(pre);
});
</script>
</body>""")
open(out, "w", encoding="utf-8").write(html)
print(f"equations {n}")
