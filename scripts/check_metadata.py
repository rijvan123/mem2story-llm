# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Checks the author metadata of the repository and scans for leftover placeholders.
Usage: python -I scripts/check_metadata.py [--doi-final]   (exit code 1 on failure)"""
import json, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME, MAIL, AFF = "Rijvan Beg", "rijvan.beg@gmail.com", "Department of Computer Science and Engineering, SRM University-AP"
PLACEHOLDERS = [r"\[Author", r"Your Name", r"\bTODO\b", r"example\.com", r"\buser@"]
TEXT = (".py", ".sh", ".md", ".toml", ".cff", ".bib", ".json", ".txt", ".css", ".html")
SKIP = ("results_experiments", "results_comparison", "provenance")
fail = []
for f in ["README.md", "CITATION.cff", "CITATION.bib", ".zenodo.json", "LICENSE", "pyproject.toml"]:
    t = open(os.path.join(ROOT, f), encoding="utf-8").read()
    if NAME not in t and "Beg, Rijvan" not in t and "Beg" not in t:
        fail.append(f"{f}: author missing")
    if f in ("README.md", "CITATION.cff", "pyproject.toml") and MAIL not in t:
        fail.append(f"{f}: e-mail missing")
json.load(open(os.path.join(ROOT, ".zenodo.json")))
n_py = 0
for dp, dns, fns in os.walk(ROOT):
    rel = os.path.relpath(dp, ROOT)
    dns[:] = [d for d in dns if not d.startswith(".git")]
    for fn in fns:
        p = os.path.join(dp, fn); r = os.path.relpath(p, ROOT)
        if fn.endswith((".py", ".sh")) and not r.startswith(SKIP):
            head = open(p, encoding="utf-8", errors="ignore").read(1500)
            n_py += 1
            if "# Author  : Rijvan Beg" not in head:
                fail.append(f"{r}: header block missing")
        if fn.endswith(TEXT) and not r.startswith(SKIP) and fn != "check_metadata.py":
            t = open(p, encoding="utf-8", errors="ignore").read()
            for ph in PLACEHOLDERS:
                if re.search(ph, t):
                    fail.append(f"{r}: placeholder {ph}")
            if "--doi-final" in sys.argv and "zenodo.XXXXXXX" in t:
                fail.append(f"{r}: DOI token left")
print(f"code files with header checked: {n_py}")
if fail:
    print("FAIL"); [print(" ", x) for x in fail]; sys.exit(1)
print("PASS: author metadata present, no placeholders" + ("" if "--doi-final" in sys.argv else " (DOI token allowed until update_doi.py runs)"))
