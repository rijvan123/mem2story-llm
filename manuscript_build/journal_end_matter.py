# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Optional journal layout (R10 note): only if the editorial office asks for it. Moves every figure legend and every
table (title, table, notes) after the end statements, as the journal's revised-submission layout expects; figure
images are then supplied as separate files. Description paragraphs stay in the sections that discuss each item.
Usage: python3 journal_end_matter.py manuscript.md out.md"""
import re, sys

P = open(sys.argv[1]).read().split('\n\n')
keep, legends, tables = [], [], []
i = 0
while i < len(P):
    p = P[i]
    if p.startswith('![') and i + 1 < len(P) and re.match(r'\*\*Figure \d+\.\*\*', P[i + 1]):
        legends.append(P[i + 1]); i += 2; continue
    if re.match(r'\*\*Table \d+\.\*\*', p):
        j = i
        while not P[j].startswith('*Notes.*'):
            j += 1
        tables.append('\n\n'.join(P[i:j + 1])); i = j + 1; continue
    keep.append(p); i += 1
out = '\n\n'.join(keep).rstrip() + '\n\n## Figure legends\n\n' + '\n\n'.join(legends) + '\n\n## Tables\n\n' + '\n\n'.join(tables) + '\n'
open(sys.argv[2], 'w').write(out)
print('legends', len(legends), 'tables', len(tables))
