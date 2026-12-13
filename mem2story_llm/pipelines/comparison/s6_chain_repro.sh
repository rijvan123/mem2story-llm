#!/bin/bash
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
# waits for the S6 sample run (process id given as $1) to finish, then runs the reproduction narrations
cd /tmp/s4work/code/harness
while kill -0 "$1" 2>/dev/null; do sleep 20; done
echo "$(date -u +%FT%TZ) sc_samples finished; starting repro" >> /tmp/s4work/logs/s6/chain.log
/tmp/s0work/venv/bin/python3 -I s6_compare.py run repro 150 > /tmp/s4work/logs/s6/run_repro.log 2>&1
echo "$(date -u +%FT%TZ) repro exit $?" >> /tmp/s4work/logs/s6/chain.log
