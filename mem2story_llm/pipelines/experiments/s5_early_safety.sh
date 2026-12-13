#!/bin/bash
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
# Leakage (P6) and detection (Fig. 9a) tests run early, beside LoRA training, at low priority and one thread each.
cd /tmp/s4work/code/harness
PY=/tmp/s0work/venv/bin/python3
L=/tmp/s4work/logs/s5
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
echo "$(date -u +%FT%TZ) start leak (early)" >> $L/pipeline_early.log
nice -n 10 $PY -I s5_safety.py leak >> $L/eval_leak_early.log 2>&1
echo "$(date -u +%FT%TZ) end leak rc=$?" >> $L/pipeline_early.log
echo "$(date -u +%FT%TZ) start roc (early)" >> $L/pipeline_early.log
nice -n 10 $PY -I s5_safety.py roc >> $L/eval_roc_early.log 2>&1
echo "$(date -u +%FT%TZ) end roc rc=$?" >> $L/pipeline_early.log
