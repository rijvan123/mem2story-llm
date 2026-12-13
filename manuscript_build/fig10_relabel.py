# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
import sys, os
sys.path.insert(0, '/tmp/s4work/code/harness')
import s5_plots as P
M = {'a': 'e', 'b': 'f', 'c': 'g', 'd': 'h'}
orig = P.panel
P.panel = lambda ax, letter, title: orig(ax, M.get(letter, letter), title)
P.FIG = '/tmp/s9/fig10e'
P.fig10()
print('done')
