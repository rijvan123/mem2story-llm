# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Re-encodes the PNG images inside a .docx as 256-colour palette PNGs at the same pixel size (no rescaling), so that
the single-file manuscript stays near the journal's 3 MB initial-submission limit. Usage: shrink_docx.py in out"""
import io, sys, zipfile
from PIL import Image
src, dst = sys.argv[1:3]
zi = zipfile.ZipFile(src); zo = zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED, compresslevel=9)
for i in zi.infolist():
    b = zi.read(i)
    if i.filename.startswith('word/media/') and i.filename.endswith('.png'):
        im = Image.open(io.BytesIO(b)).convert('RGB')
        q = im.quantize(colors=256, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE)
        o = io.BytesIO(); q.save(o, 'PNG', optimize=True, dpi=(300, 300)); 
        if len(o.getvalue()) < len(b): b = o.getvalue()
    zo.writestr(i, b)
zo.close()
