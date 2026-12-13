# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
import re, subprocess, json
md=open('/tmp/s4work/ms9/build/manuscript.md').read()
pdf='/tmp/s4work/ms9/build/ms_final.pdf'
npg=int(re.search(r'Pages:\s+(\d+)',subprocess.run(['pdfinfo',pdf],capture_output=True,text=True).stdout).group(1))
pages=[subprocess.run(['pdftotext','-layout','-f',str(i),'-l',str(i),pdf,'-'],capture_output=True,text=True).stdout for i in range(1,npg+1)]
def page_of(s):
    s=re.sub(r'\s+',' ',s)
    for i,p in enumerate(pages):
        if s in re.sub(r'\s+',' ',p): return i+1
    return None
# sections in order
secs=[(m.start(),m.group(1)) for m in re.finditer(r'^## (.+)$',md,re.M)]
def sec_at(pos):
    s=None
    for st,h in secs:
        if st<=pos: s=h
    return s
paras=[(m.start(),m.group(0)) for m in re.finditer(r'(?:^|\n\n)([^\n].*?)(?=\n\n|$)',md,re.S)]
rows=[]
for kind,pat in (('Figure',r'\*\*Figure (\d+)\.\*\*'),('Table',r'\*\*Table (\d+)\.\*\*')):
    for m in re.finditer(pat,md):
        n=m.group(1); pos=m.start()
        # caption words
        cap=md[pos:md.index('\n\n',pos)]
        capw=len(re.sub(r'[*]','',cap).split())
        # description paragraph: figure -> next para; table -> para after the Notes
        rest=md[pos:]
        blocks=[b for b in rest.split('\n\n') if b.strip()]
        k=1
        if kind=='Table':
            while k<len(blocks) and not blocks[k].startswith('*Notes.'): k+=1
            k+=1
        desc=blocks[k] if k<len(blocks) else ''
        dw=len(re.sub(r'[*]','',desc).split())
        # first citation
        cit=re.search(r'(?<!\*\*)\b(Fig\.|Table) '+n+r'(?![0-9])',md.replace('Figure','Fig.') if False else md)
        cre=re.compile((r'Fig\. ' if kind=='Figure' else r'(?<!\*\*)Table ')+n+r'(?![0-9.])|'+(r'Fig\. ' if kind=='Figure' else r'Table ')+n+r'[a-d]')
        first=None
        for mm in cre.finditer(md):
            if md[max(0,mm.start()-2):mm.start()]=='**': continue
            first=mm.start(); break
        # page of caption: search first 60 chars of caption text
        captxt=re.sub(r'\*','',cap)
        key=' '.join(captxt.split()[2:9])
        pg=page_of(key)
        citesec=sec_at(first) if first is not None else None
        cited_before = first is not None and first<pos
        rows.append(dict(item=f'{kind} {n}',section=sec_at(pos),page=pg,caption='yes',caption_words=capw,
                         description_words=dw,first_citation=citesec,cited_before_item=cited_before))
for r in rows: print(r)
json.dump(rows,open('/tmp/s4work/ms9/build/placement.json','w'),indent=1)
