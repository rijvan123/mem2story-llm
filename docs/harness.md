# S4 code: data acquisition, preprocessing harness and 5% dry run

CPU-only Python 3.13 (4 vCPUs, 15 GiB RAM). Versions in `requirements.txt`. Every script that reads
downloaded data runs as `python -I` (isolated mode), keeps downloads in their own folders and never runs
anything that ships with a dataset.

## Order of execution

| Step | Command | Output |
|---|---|---|
| 1 | `acquire/clone_all.sh` | D1 descriptors (sparse), D3, D4 (no `MOTIF.7z`), O2 at pinned commits |
| 2 | `python -I acquire/d1_descriptors.py ...`, `acquire/d1_select.py` | D1 descriptor table, technique mapping to ATT&CK v20.1, LFS file list |
| 3 | `python -I acquire/fetch_lfs.py` | D1 Windows logs; streamed SHA-256 checked against each Git LFS pointer |
| 4 | `python -I acquire/fetch_hf.py provenance/hf_plan.tsv data/models provenance/models_manifest.csv 2` | Model files at pinned revisions; LFS SHA-256 or git blob SHA-1 checked |
| 5 | `acquire/build_llamacpp.sh` | llama.cpp built from source (commit in `requirements.txt`) |
| 6 | `python -I harness/build_e1.py 4` | E1 incidents: parse, clean, detectors, pseudonymise, 60 s windows |
| 7 | `python -I harness/provenance.py` | Data Provenance Log, SHA-256 manifest, signed acquisition ledger |
| 8 | `python -I harness/dry_data.py` | Splits, base-rate streams, quantile tables, 5% subset, facts, masks, leakage check, replay set |
| 9 | `python -I harness/dry_models.py` | R0 (LightGBM, XGBoost, SHAP) and P encoders; timing against S0; findings |
| 10 | `python -I harness/dry_narrate.py` | Narration (P, Q4_0 ablation, size sweep, R1, R2), V1-V5, conformal gate, ledger, LoRA timing |
| 11 | `python -I harness/dry_injection.py`, then `python -I harness/dry_injection_validate.py` | Injection test re-run on two E1 units that carry a string fact (all 12 strings), then V1-V5 and V3 on every claim |
| 12 | `python -I harness/dry_lora.py` | LoRA training-path timing and memory (Qwen3-0.6B, rank 8) |
| 13 | `python -I harness/bandwidth.py` | Memory-bandwidth copy benchmark (1 and 4 processes); run with nothing else on the CPU |
| 14 | `python -I acquire/fetch_o1.py data/o1 provenance/o1_manifest.csv` | Optional O1 track: time-stratified EMBER2024 PE sample by HTTP range reads at a pinned revision |
| 15 | `python -I harness/o1_build.py 4` | O1 vectors from the raw-feature JSON (own vectoriser, vocabularies from training weeks only) |
| 16 | `python -I harness/dry_o1.py` | O1 splits, 5% subset, R0 (LightGBM, XGBoost) and P, calibration, facts, full-size timing |
| 17 | `python -I harness/provenance.py` | Rebuild the Data Provenance Log and ledger with the O1 items |
| 18 | `python -I harness/plots.py` | Figures and the data table behind each figure |
| 19 | `python -I harness/narration_timing.py` | Narration timing table (all and clean narratives, by modality) and the decoding bandwidth implied by S3 equation (25) |
| 20 | `python -I harness/retrieval_platforms.py` | ATT&CK passages given to each narration unit, with the platforms each technique lists |

Steps 11 and 12 are re-runs. In the first `dry_narrate.py` run the injection block picked two E1 test units
with no string fact, so nothing was planted, and the LoRA block stopped because the tokenizer's chat template
needs Jinja2. The in-line results of those two blocks are superseded by `injection_rerun.json`,
`injection_validation.json` and `lora_summary.json`.

The O1 vectors come from the project's own vectoriser (`harness/o1_features.py`), which reads the JSON text
of the raw-feature records. The dataset's companion feature-extraction package is not run, so the vectors
are an interpretable 922-value subset, not the official EMBER feature-version-3 vectors.

## Harness modules (`harness/`)

| Module | Role (layer) |
|---|---|
| `s2proto.py` | S2 reference implementation, copied unchanged (SHA-256 3b63a7d7...): ledger, pseudonyms, escaping, quantiles, facts, grammar, validators, conformal and novelty gates, BM25 |
| `templates.py` | Prompt templates T1-T6 and decoding settings fixed at S2, copied unchanged |
| `config.py`, `common.py`, `keys.py` | Paths and constants; stage timing with peak memory; HMAC keys per role (train, eval) and the Ed25519 ledger key (key files are never packaged) |
| `e1_parse.py` | L1 parsers: XML event lines, classic WinEventLog text, Splunk JSON and CSV exports, OTRF JSON in zip, EVTX |
| `e1_features.py` | L1 gap and tamper detectors, L3 minimisation and pseudonymisation (also inside free text), L4 60 s window features |
| `build_e1.py` | Builds all E1 incidents in parallel |
| `tables.py` | D2 cleaning (13 month spellings, `Year ` column, duplicates) and D4 EMBER v2 groups |
| `attack_kb.py` | ATT&CK v20.1 active techniques, crosswalk mapping, evidence group to technique map for V4 |
| `facts.py` | Evidence facts for E1, E2, E3 (S2 schema, extractor facts-0.1) |
| `masks.py` | Mask families: MCAR, MAR, MNAR (plain and class-matched), log clearing, logging disabled, file deletion, timestomping, memory hiding, packing |
| `replays.py` | Frozen replay set of evidence-destroying D1 incidents |
| `generators.py` | Reference narratives, counterfeit claims C1-C11, 12 injection strings |
| `leakage.py` | Mask-only classifier ROC-AUC with DeLong 95% CI |
| `splits.py` | Temporal, cross-source, group-aware and open-set splits; base-rate streams; 5% time-stratified subset |
| `models.py` | R0 and P models, temperature scaling, ECE, saliency, k-NN novelty |
| `narrate.py` | llama-server manager, prompt builders with exact token counts |
| `nli_worker.py` | MiniCheck entailment in a separate isolated process (`torch.load(weights_only=True)`) |
| `validate.py` | V1-V5, calibration statistic, beta-binomial drift test with Benjamini-Hochberg |
| `ledger_ops.py` | Per-entry UTC times, acquisition entries, one signed batch per report, tamper test |
| `provenance.py` | Data Provenance Log |
| `dry_data.py`, `dry_models.py`, `dry_narrate.py`, `plots.py` | The dry run and its figures |
| `dry_injection.py`, `dry_injection_validate.py`, `dry_lora.py` | Re-runs of the injection test and the LoRA timing |
| `bandwidth.py` | Memory-bandwidth copy benchmark (S3 follow-up) |
| `narration_timing.py`, `retrieval_platforms.py` | Tables for the S4 record: narration timing with the clean subset; platform check of the ATT&CK passages |
| `o1_features.py`, `o1_build.py`, `dry_o1.py` | Optional O1 static PE track: own vectoriser, vector build, dry run |

## What is not in the package

Raw data (D1-D4, O1, O2), model weights, the derived evidence store and the key folder are not included. O2
(EVTX-ATTACK-SAMPLES, GPL-3.0) was analysed in place and is not redistributed. All inputs can be
re-fetched from the pinned sources in `provenance/data_provenance_log.csv`, and their SHA-256 values are in
`provenance/sha256_manifest.txt`.

# S5 code: experiments and results

Same environment as S4 (versions in `requirements.txt`; `pypdf` 6.17.0 and `python-docx` 1.2.0 for the document tools only).

| Step | Command | Output |
|---|---|---|
| 21 | `python -I harness/s5_setup.py` | Fixed evaluation set (729 instances), masks, bundles, injection plants, LoRA members and non-members |
| 22 | `python -I harness/s5_models.py` | E1, E2, E3 encoders and R0 baselines for 5 seeds; findings for every instance |
| 23 | `python -I harness/s5_narrate.py jobs`, then `run <group> <minutes>` for gemma_q8, gemma_q4, qwen06, qwen17, smollm3 | Narratives (resumable; 8 server slots) |
| 24 | `python -I harness/s5_lora.py train`, then `generate` | LoRA adapter, membership-inference losses, merged export, verbatim-reproduction generations, R2-LoRA narratives |
| 25 | `python -I harness/s5_validate.py items`, `nli v3,own,selfcheck`, `items2`, `nli all,truth`, `decide` | Claims, deterministic checks, entailment scores (isolated workers), reference labels, decisions under 9 policies |
| 26 | `python -I harness/s5_safety.py leak`, `roc`, `ledger`, `cpu` | P6 leakage, detection ROC, ledger overhead and tamper tests, CPU cost on 2 vCPUs |
| 27 | `python -I harness/s5_stats.py`, `python -I harness/s5_findings_stats.py`, `python -I harness/s5_memorisation_stats.py` | P1-P6, Table 3, seeds, per period; finding metrics across seeds; verbatim-reproduction test |
| 28 | `python -I harness/s5_plots.py`, `python -I harness/s5_tables.py` | Figs. 7-10, S1-S4 with their data tables; Table 3 and Supplementary tables; audit sheet |

| 29 | `python3 -I acquire/fetch_lfs.py <xplat_files.csv> <dest> <manifest.csv>`, then `python -I harness/s5_xplat.py build`, `narrate`, `items`, `nli`, `decide` | Cross-platform check (Supplementary): the 61 Sysmon-for-Linux incidents of the D1 test period, fetched with SHA-256 checks, narrated and validated by the unchanged pipeline |

`tools_s5/s5_pipeline_narr.sh` and `tools_s5/s5_pipeline_eval2.sh` run steps 23-28 in order; `tools_s5/s5_early_safety.sh` ran the leakage and detection tests beside LoRA training; `tools_s5/s5_xplat_after.sh` runs step 29 after the 2-vCPU cost test. `tools_s5/s5_digest.py` and `tools_s5/s5_record_tables.py` print the result files for the record.
