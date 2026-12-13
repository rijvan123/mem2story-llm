#!/bin/bash
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
# runs the pending S6 narration jobs: self-check samples first, then the reproductions (both resumable)
cd /tmp/s4work/code/harness
echo "$(date -u +%FT%TZ) start sc_samples (resume)" >> /tmp/s4work/logs/s6/chain.log
/tmp/s0work/venv/bin/python3 -I s6_compare.py run sc_samples 150 >> /tmp/s4work/logs/s6/run_sc_samples.log 2>&1
echo "$(date -u +%FT%TZ) sc_samples exit $?; start repro" >> /tmp/s4work/logs/s6/chain.log
/tmp/s0work/venv/bin/python3 -I s6_compare.py run repro 150 >> /tmp/s4work/logs/s6/run_repro.log 2>&1
echo "$(date -u +%FT%TZ) repro exit $?" >> /tmp/s4work/logs/s6/chain.log
