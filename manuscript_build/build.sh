# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
set -e
cd /tmp/s4work/ms9
python3 assemble.py ${1:-MemVeritas}
cd build
if [ "$2" = "--journal-end-matter" ]; then python3 ../journal_end_matter.py manuscript.md m_jem.md && mv m_jem.md manuscript.md; fi
pandoc manuscript.md -f markdown+superscript+subscript -t docx -o raw.docx --resource-path=.:..
/tmp/s0work/venv/bin/python3 -I /tmp/s4work/doc_tools/postprocess_docx_s9.py raw.docx ms.docx "$(grep '^title:' manuscript.md | sed 's/title: "//;s/"$//')"
rm -f ms.pdf; timeout 300 soffice --headless --convert-to pdf ms.docx >/dev/null 2>&1
pdfinfo ms.pdf | grep Pages
