# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
import re, json, sys
NAME = sys.argv[1] if len(sys.argv)>1 else 'MemVeritas'
TITLE = {'MemVeritas':'MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation',
         'Mem2Story-LLM':'Mem2Story-LLM: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation',
         'none':'Language-model narration of malware activity from memory-centred multimodal forensic evidence with conformal claim validation'}[NAME]
S='/tmp/s4work/ms9/src/'
order=['00_title','01_abstract','02_intro','fig1','02b_lit','03_threat','04_framework','05_algorithm','06_method','07_impl_design','09_results','10_discussion','11_end','REFS','20_statements']
refs=json.load(open('/tmp/s4work/ms9/main_refs.json'))
FMT=json.load(open('/tmp/s4work/s8/formatted.json'))
fix={
 'A05':'The MITRE Corporation. MITRE ATT&CK Enterprise, version 20.1. STIX data at https://github.com/mitre-attack/attack-stix-data (commit a8db2f52; accessed 9 December 2026).',
 'A06':'Splunk. attack_data: a repository of curated datasets from various attacks. https://github.com/splunk/attack_data (commit 6bb3c1b8; accessed 9 December 2026).',
 'A07':'Open Threat Research Forge. Security-Datasets. https://github.com/OTRF/Security-Datasets (commit d9d40ef1; accessed 9 December 2026).',
 'A08':'Beg, R. Source code, configuration and derived data of this study, release v1.0.0. Zenodo https://doi.org/10.5281/zenodo.25146332 (2026).',
 'B-MODEL':'Gemma Team. Gemma 4 technical report. Preprint at https://arxiv.org/abs/2607.02770 (2026).',
}
IDRE=r'(?:C\d{3}|A0\d|B-MODEL)'
GRP=re.compile(r'\[('+IDRE+r'(?:, ?'+IDRE+r')*)\]')
parts=[]
for o in order:
    parts.append('@@REFS@@' if o=='REFS' else open(S+o+'.md').read().rstrip()+'\n\n')
txt=''.join(parts)
if NAME=='none':
    txt=txt.replace('C2, @@NAME@@, a','C2, a').replace('This study (@@NAME@@)','This study').replace('We present @@NAME@@, which','We present a framework that')
    txt=txt.replace('We implemented @@NAME@@','We implemented the framework')
txt=txt.replace('@@NAME@@',NAME).replace('@@TITLE@@',TITLE)
assert '@@NAME' not in txt
import os
OUTD=os.environ.get('OUTD','/tmp/s4work/ms9/build')
if os.environ.get('V8'):
    sys.path.insert(0,'/tmp/s4work/ms9'); import v8; txt=v8.transform(txt)
num={}
def rep(m):
    ids=[x.strip() for x in m.group(1).split(',')]
    ns=[]
    for i in ids:
        if i not in num: num[i]=len(num)+1
        ns.append(num[i])
    ns=sorted(set(ns)); out=[]; k=0
    while k<len(ns):
        j=k
        while j+1<len(ns) and ns[j+1]==ns[j]+1: j+=1
        out.append(f'{ns[k]}–{ns[j]}' if j-k>=2 else (f'{ns[k]},{ns[j]}' if j==k+1 else f'{ns[k]}'))
        k=j+1
    return '['+','.join(out)+']'
txt=GRP.sub(rep,txt)
missing=[k for k in refs if k not in num]; extra=[k for k in num if k not in refs]
lines=['## References\n']
for k,n in sorted(num.items(), key=lambda x:x[1]):
    r=FMT[k]
    lines.append(f'{n}. {r}\n')
txt=txt.replace('@@REFS@@','\n'.join(lines)+'\n')
open(OUTD+'/manuscript.md','w').write(txt)
json.dump(num,open(OUTD+'/refnum.json','w'),indent=0)
print('refs cited',len(num),'missing',missing,'extra',extra)

# S9: column widths of pipe tables proportional to their content (separator dashes set the relative widths)
def _tw(md):
    L=md.split('\n'); i=0
    while i<len(L):
        if L[i].startswith('| ') and i+1<len(L) and re.match(r'^\|(-+\|)+$',L[i+1]):
            j=i+2
            while j<len(L) and L[j].startswith('|'): j+=1
            rows=[[c.strip() for c in r.strip('|').split(' | ')] for r in [L[i]]+L[i+2:j]]
            n=len(rows[0]); w=[]
            for k in range(n):
                cells=[r[k] if k<len(r) else '' for r in rows]
                mean=sum(len(c) for c in cells)/len(cells); longest_word=max(len(x) for c in cells for x in (c.split() or ['']))
                w.append(max(mean**0.75, longest_word*0.9, 6))
            tot=sum(w); L[i+1]='|'+'|'.join('-'*max(3,round(100*x/tot)) for x in w)+'|'
            i=j
        else: i+=1
    return '\n'.join(L)
_p=OUTD+'/manuscript.md'
_t=_tw(open(_p).read()); open(_p,'w').write(_t)
