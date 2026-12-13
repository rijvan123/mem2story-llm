#!/bin/bash
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
# S5 evaluation pipeline (order revised): claim items, entailment scoring (V3, labeller, self-check), decisions,
# leakage and detection (already run early; these steps only finish their outputs), ledger, statistics, figures
# and tables; the 2-vCPU cost test runs last so that the main results are ready sooner, then the figures again.
set -u
cd /tmp/s4work/code/harness
PY=/tmp/s0work/venv/bin/python3
L=/tmp/s4work/logs/s5
until grep -q PIPELINE_DONE $L/pipeline.log 2>/dev/null; do sleep 30; done
step() { lab=$1; shift; echo "$(date -u +%FT%TZ) start $lab" >> $L/pipeline_eval.log; $PY -I "$@" >> $L/eval_$lab.log 2>&1; echo "$(date -u +%FT%TZ) end $lab rc=$?" >> $L/pipeline_eval.log; }
step items s5_validate.py items
step nli1 s5_validate.py nli v3,own,selfcheck
step items2 s5_validate.py items2
step nli2 s5_validate.py nli all,truth
step decide s5_validate.py decide
step leak s5_safety.py leak
step roc s5_safety.py roc
step ledger s5_safety.py ledger
step stats s5_stats.py
step plots s5_plots.py
step tables s5_tables.py
echo MAIN_DONE >> $L/pipeline_eval.log
step cpu s5_safety.py cpu
step plots2 s5_plots.py
echo EVAL_DONE >> $L/pipeline_eval.log
