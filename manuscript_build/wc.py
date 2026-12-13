# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
import re,sys
t=open(sys.argv[1]).read()
t=re.sub(r'\$\$.*?\$\$','',t,flags=re.S)
secs=re.split(r'\n## ',t)
res=[]
for s in secs[1:]:
    head,_,body=s.partition('\n')
    n=0; caps=[]; descs=[]
    paras=[p for p in body.split('\n\n') if p.strip()]
    prev_item=False
    for p in paras:
        ps=p.strip()
        if ps.startswith('|') or ps.startswith('![') or ps.startswith('EQNUM') or ps.startswith('*Notes.'):
            continue
        if ps.startswith('**Figure') :
            caps.append(len(re.sub(r'\*','',ps).split())); prev_item=True; continue
        if ps.startswith('**Table'):
            continue
        w=len(re.sub(r'[*#]','',ps).split())
        if prev_item: descs.append(w)
        prev_item=False
        n+=w
    res.append((head,n,caps,descs))
for h,n,c,d in res: print(f'{h[:45]:45s} {n:5d}  captions {c}  following-paras {d}')
