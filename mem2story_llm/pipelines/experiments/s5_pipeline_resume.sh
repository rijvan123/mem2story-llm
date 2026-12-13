#!/bin/bash
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
# S5 evaluation pipeline, resumable after a machine restart: the same steps and order as s5_pipeline_eval2.sh from
# the second entailment pass on, then the cross-platform check. A step that ended with rc=0 leaves a marker in
# logs/s5/done/ and is skipped when the script is started again; the entailment step itself resumes per chunk.
set -u
cd /tmp/s4work/code/harness
PY=/tmp/s0work/venv/bin/python3
L=/tmp/s4work/logs/s5
D=$L/done
mkdir -p "$D"
echo "$(date -u +%FT%TZ) resume pipeline (pid $$)" >> $L/pipeline_eval.log
step() {
  lab=$1; shift
  [ -e "$D/$lab" ] && return 0
  echo "$(date -u +%FT%TZ) start $lab" >> $L/pipeline_eval.log
  $PY -I "$@" >> $L/eval_$lab.log 2>&1
  rc=$?
  echo "$(date -u +%FT%TZ) end $lab rc=$rc" >> $L/pipeline_eval.log
  if [ $rc -ne 0 ]; then echo "$(date -u +%FT%TZ) STOPPED at $lab" >> $L/pipeline_eval.log; exit 1; fi
  touch "$D/$lab"
}
step nli2 s5_validate.py nli all,truth
step decide s5_validate.py decide
step leak s5_safety.py leak
step roc s5_safety.py roc
step ledger s5_safety.py ledger
step stats s5_stats.py
step plots s5_plots.py
step tables s5_tables.py
grep -q MAIN_DONE $L/pipeline_eval.log || echo MAIN_DONE >> $L/pipeline_eval.log
step cpu s5_safety.py cpu
step plots2 s5_plots.py
grep -q EVAL_DONE $L/pipeline_eval.log || echo EVAL_DONE >> $L/pipeline_eval.log
for s in narrate items nli decide; do
  step xplat_$s s5_xplat.py $s
done
grep -q XPLAT_DONE $L/pipeline_eval.log || echo XPLAT_DONE >> $L/pipeline_eval.log
