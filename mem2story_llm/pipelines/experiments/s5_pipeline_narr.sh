#!/bin/bash
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
# S5 narration pipeline: every narrator group in turn (resumable), then the LoRA-adapted R2 variant.
set -u
cd /tmp/s4work/code/harness
PY=/tmp/s0work/venv/bin/python3
L=/tmp/s4work/logs/s5
for g in gemma_q8 gemma_q4 qwen06 qwen17 smollm3; do
  echo "$(date -u +%FT%TZ) start $g" >> $L/pipeline.log
  $PY -I s5_narrate.py run $g 600 >> $L/narr_$g.log 2>&1
  echo "$(date -u +%FT%TZ) end $g rc=$?" >> $L/pipeline.log
done
echo "$(date -u +%FT%TZ) start lora train" >> $L/pipeline.log
$PY -I s5_lora.py train >> $L/lora_train.log 2>&1
echo "$(date -u +%FT%TZ) end lora train rc=$?" >> $L/pipeline.log
$PY -I s5_lora.py generate >> $L/lora_generate.log 2>&1
echo "$(date -u +%FT%TZ) end lora generate rc=$?" >> $L/pipeline.log
echo PIPELINE_DONE >> $L/pipeline.log
