#!/bin/bash
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
# Cross-platform check (Supplementary), run after the main evaluation and the 2-vCPU cost test so that its
# narration does not share the CPUs with the entailment workers or the timing runs.
set -u
cd /tmp/s4work/code/harness
PY=/tmp/s0work/venv/bin/python3
L=/tmp/s4work/logs/s5
until grep -q EVAL_DONE $L/pipeline_eval.log 2>/dev/null; do sleep 30; done
for s in narrate items nli decide; do
  echo "$(date -u +%FT%TZ) start xplat_$s" >> $L/pipeline_eval.log
  $PY -I s5_xplat.py $s >> $L/eval_xplat.log 2>&1
  echo "$(date -u +%FT%TZ) end xplat_$s rc=$?" >> $L/pipeline_eval.log
done
echo XPLAT_DONE >> $L/pipeline_eval.log
