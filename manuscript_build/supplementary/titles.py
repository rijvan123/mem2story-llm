# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
import json,re
f=json.load(open('/tmp/s4work/s8/formatted.json'))
def title(s):
    m=re.search(r'\. (\*|In \*|Preprint|Zenodo)',s); end=m.start()
    head=s[:end]
    if ' et al. ' in head: st=head.index(' et al. ')+8
    elif ' & ' in head:
        i=head.index(' & '); j=re.search(r'[A-Z]\.(?:-[A-Z]\.)? ',head[i:]); st=i+j.end()
    else:
        i=head.index(', '); j=re.search(r'[A-ZİÇ]\.(?:-[A-Z]\.)? ',head[i:]); st=i+j.end()
    return head[st:]
if __name__=='__main__':
    for k in ['C005','C006','C007','C008','C009','C010','C011','C014','C016','C017','C024','C025','C026','C028','C029','C030','C034','C036','C037','C039','C043','C048','C057','C058','C063','C065','C066','C067','C068','C069','C077','C087','C090','C103','C109','C124','C128']:
        print(k,'|',title(f[k]))
