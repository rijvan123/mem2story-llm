# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
set -e
cd /tmp/s9/si
python3 build_si.py
PRINT_CSS=si_print.css /tmp/s0work/venv/bin/python3 -I /tmp/s4work/doc_tools/build_html_s9.py si.md si.html
python3 - <<'P'
import re
h=open('/tmp/s9/si/si.html').read()
h=h.replace('<p><em>Notes.</em>','<p class="notes"><em>Notes.</em>')
h=h.replace('</style>','p.notes{font-size:8pt;line-height:1.2;margin-bottom:8pt}\nspan.url{word-break:break-all}\n</style>',1)
b=h.index('<body')
h=h[:b]+re.sub(r'(?<![="\'>])https?://[^\s<|]+',lambda m:'<span class="url">'+m.group(0)+'</span>',h[b:])
open('/tmp/s9/si/si.html','w').write(h)
P
timeout 300 /opt/google/chrome/chrome --headless --no-sandbox --disable-gpu --no-pdf-header-footer --print-to-pdf=/tmp/s9/si/si_chrome.pdf file:///tmp/s9/si/si.html 2>/dev/null
/tmp/s0work/venv/bin/python3 -I /tmp/s4work/doc_tools/pdf_author.py si_chrome.pdf si_final.pdf "Rijvan Beg"
pdfinfo si_final.pdf | grep Pages
