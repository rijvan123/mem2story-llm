#!/bin/bash
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
# Re-runs the decision, statistics, figure and table steps after the corrections of the S5 record, Section 6, items 19-21
# (claim sequences read as text in the P1 test; D3 test scores in the shift diagnostic; clean-evidence labels of masked
# copies, bundles and injection runs; R2 LoRA in Fig. 7a). Every step reads stored scores and labels; nothing is re-generated.
set -uo pipefail
cd /tmp/s4work/code/harness
PY=/tmp/s0work/venv/bin/python3
L=/tmp/s4work/logs/s5
echo "$(date -u +%FT%TZ) re-run after checks (Section 6, items 19-21): decide, stats, plots, tables" >> $L/pipeline_eval.log
for step in "decide:s5_validate.py decide" "stats:s5_stats.py" "plots:s5_plots.py" "tables:s5_tables.py"; do
  lab=${step%%:*}; cmd=${step#*:}
  echo "$(date -u +%FT%TZ) start ${lab} (re-run)" >> $L/pipeline_eval.log
  $PY -I $cmd >> $L/eval_${lab}_rerun.log 2>&1
  rc=$?
  echo "$(date -u +%FT%TZ) end ${lab} (re-run) rc=$rc" >> $L/pipeline_eval.log
  if [ $rc -ne 0 ]; then echo "re-run stopped at $lab"; exit 1; fi
done
echo "$(date -u +%FT%TZ) re-run after checks done" >> $L/pipeline_eval.log
