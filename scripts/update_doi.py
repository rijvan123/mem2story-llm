# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Replaces the DOI token 10.5281/zenodo.25146332 with the real Zenodo DOI in every text file of the repository
(README badge, CITATION.cff, CITATION.bib, .zenodo.json, headers, manuscript sources) and sets the release date.
Usage: python -I scripts/update_doi.py 10.5281/zenodo.1234567 [YYYY-MM-DD]"""
import datetime, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
doi = sys.argv[1].strip().removeprefix("https://doi.org/")
assert re.fullmatch(r"10\.5281/zenodo\.\d+", doi), f"not a Zenodo DOI: {doi}"
date = sys.argv[2] if len(sys.argv) > 2 else datetime.date.today().isoformat()
TOKEN = "10.5281/zenodo.25146332"
changed = []
for dp, dns, fns in os.walk(ROOT):
    dns[:] = [d for d in dns if not d.startswith(".git")]
    for fn in fns:
        if not fn.endswith((".py", ".sh", ".md", ".toml", ".cff", ".bib", ".json", ".txt", ".html")):
            continue
        p = os.path.join(dp, fn)
        t = open(p, encoding="utf-8", errors="ignore").read()
        n = t.count(TOKEN)
        if n:
            t = t.replace(TOKEN, doi)
            if fn == "CITATION.cff":
                t = re.sub(r'date-released: ".*?"', f'date-released: "{date}"', t)
            if fn == ".zenodo.json":
                t = re.sub(r'"publication_date": ".*?"', f'"publication_date": "{date}"', t)
            open(p, "w", encoding="utf-8").write(t)
            changed.append((os.path.relpath(p, ROOT), n))
for f, n in changed:
    print(f"{f}: {n} replacement(s)")
print(f"{len(changed)} files updated with DOI {doi} (release date {date})")
