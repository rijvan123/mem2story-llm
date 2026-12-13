# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
set -e
cd /tmp/s4work/ms9/build_v8
/tmp/s0work/venv/bin/python3 -I /tmp/s4work/doc_tools/build_html_s9.py manuscript.md ms.html
python3 - <<'P'
import re
h=open('ms.html').read()
# table notes paragraphs (start with <em>Notes.</em>) in caption size, single spacing
h=h.replace('<p><em>Notes.</em>','<p class="notes"><em>Notes.</em>')
h=h.replace('</style>','p.notes{font-size:9pt;line-height:1.2;margin-bottom:8pt}\n</style>',1)
# image widths from pandoc width attributes are kept (style="width:..")
import re as _re
body_start=h.index('<body')
def _u(m): return '<span class="url">'+m.group(0)+'</span>'
h=h[:body_start]+_re.sub(r'(?<![="\'>])https?://[^\s<]+',_u,h[body_start:])
h=h.replace('</style>','span.url{word-break:break-all}\n</style>',1)
open('ms.html','w').write(h)
P
CH=$(ls /opt/google/chrome/chrome 2>/dev/null || which chromium || which google-chrome)
timeout 300 $CH --headless --no-sandbox --disable-gpu --no-pdf-header-footer --print-to-pdf=ms_chrome.pdf file://$PWD/ms.html 2>/dev/null
/tmp/s0work/venv/bin/python3 -I /tmp/s4work/doc_tools/pdf_author.py ms_chrome.pdf ms_final.pdf "Rijvan Beg"
pdfinfo ms_final.pdf | grep Pages
