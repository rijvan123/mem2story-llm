#!/bin/bash
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
# Builds the S6 deliverables (record, Supplementary Table S2, Reference Verification Log, Table 4 data, Fig. 7, package)
# into a staging folder, copies them to the project folder and checks the copies after a pause.
set -euo pipefail
PY=/tmp/s0work/venv/bin/python3
DATE=12-Dec-2026
B=/tmp/s4work/build6
ST=/tmp/s4work/deliver6/S6_comparison_$DATE
DEST="/mnt/project-files/08 Dec 2026 Mem2Story-LLM Memory-Forensics-Grounded Multimodal/S6_comparison_$DATE"
T=/tmp/s4work/out/s6/tables
S6_BUILD_DIR=$B bash /tmp/s4work/record6/build6.sh > /tmp/s4work/logs/s6/build6.log 2>&1
rm -rf "$ST"; mkdir -p "$ST/figures"
for N in S6_record_comparison_$DATE S6_supplementary_table_S2_$DATE; do
  cp "$B/$N.md" "$B/$N.docx" "$B/$N.pdf" "$ST/"
done
cp "$T/supp_table_S2.csv" "$ST/S6_supplementary_table_S2_$DATE.csv"
cp "$T/table4.csv" "$ST/S6_table4_$DATE.csv"
cp "$T/S6_Reference_Verification_Log_$DATE.xlsx" "$T/S6_Reference_Verification_Log_$DATE.csv" "$ST/"
cp /tmp/s4work/out/s6/figures/fig7_narration_quality.png "$ST/figures/"
$PY -I /tmp/s4work/doc_tools/make_zip_s6.py "$ST/s6_comparison.zip"
mkdir -p "$DEST"
cp -r "$ST/." "$DEST/"
sleep 10
cd "$ST"
find . -type f | sort | while read -r f; do
  if cmp -s "$f" "$DEST/$f"; then echo "ok  $f $(stat -c %s "$DEST/$f")"; else echo "BAD $f"; fi
done
