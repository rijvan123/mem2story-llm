# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
import sys, os
sys.path.insert(0, '/tmp/s4work/code/harness')
import matplotlib.pyplot as plt
OUT = '/tmp/s9/vec'
import s6_plots as Q
def save(fig, name):
    for ext in ('pdf', 'svg'):
        fig.savefig(os.path.join(OUT, name + '.' + ext), bbox_inches='tight', facecolor='white')
    fig.savefig(os.path.join(OUT, name + '.png'), dpi=300, bbox_inches='tight', facecolor='white')
    plt.close(fig); Q.SP.TABLES.clear()
Q.save = save
Q.fig7_s6(); print('ok')
