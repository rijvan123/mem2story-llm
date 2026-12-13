#!/bin/bash
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
# S6 after the narration runs: claim items, evidence checks, decisions, statistics, Fig. 7 and the tables.
# Every step is resumable or idempotent (the entailment passes skip finished chunks), so the chain can be restarted.
set -euo pipefail
cd /tmp/s4work/code/harness
PY=/tmp/s0work/venv/bin/python3
LOG=/tmp/s4work/logs/s6/chain.log
export S1_RVL=/tmp/s4work/inputs_s6/S1_RVL.csv          # S1 Reference Verification Log (CSV, as delivered at S1)
step() { echo "$(date -u +%FT%TZ) start $*" >> "$LOG"; "$PY" -I "$@"; echo "$(date -u +%FT%TZ) done $*" >> "$LOG"; }
step s6_validate.py items
step s6_validate.py nli selfcheck,own
step s6_validate.py items2
step s6_validate.py nli all
step s6_validate.py decide
step s6_stats.py
step s6_plots.py
step s6_tables.py
step ../tools_s6/s6_rvl_full.py /tmp/s4work/out/s6/tables
echo "$(date -u +%FT%TZ) post chain finished" >> "$LOG"
