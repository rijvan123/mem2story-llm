# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Sets the PDF Author field (Chrome leaves it empty) and keeps the other metadata and the tag tree.
Usage: python3 -I pdf_author.py <in.pdf> <out.pdf> <author>"""
import sys

from pypdf import PdfReader, PdfWriter

src, dst, author = sys.argv[1:4]
r = PdfReader(src)
w = PdfWriter(clone_from=r)                                   # pages, tag tree and outline cloned as they are
meta = {k: v for k, v in (r.metadata or {}).items()}
meta["/Author"] = author
w.add_metadata(meta)                                          # Title, Creator, Producer, dates kept
with open(dst, "wb") as fh:
    w.write(fh)
