# MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25146332.svg)](https://doi.org/10.5281/zenodo.25146332)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Author:** Rijvan Beg (rijvan.beg@gmail.com)
**Affiliation:** Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
**Repository:** https://github.com/rijvan123/mem2story-llm · **Archive:** https://doi.org/10.5281/zenodo.25146332 · **Release:** v1.0.0

This repository holds the code, configuration, prompt templates, mask specifications, diagram sources, results and data-provenance manifest of the manuscript of the same title, submitted to *Scientific Reports*. MemVeritas turns memory, host-log and static-file evidence into typed, hashed evidence facts. A small open language model narrates those facts and cites a fact in every sentence. Every claim is then checked before delivery by deterministic validators, an entailment checker and a conformal acceptance rule, and every action is recorded in a signed provenance ledger.

## Contents

| Folder | What it holds |
|---|---|
| `mem2story_llm/harness/` | Evidence facts, masks, encoders, narration, validation, ledger, statistics and plots |
| `mem2story_llm/acquire/` | Download scripts for the public datasets, pinned by commit |
| `mem2story_llm/pipelines/` | Run scripts for the experiments and for the reproduced published methods |
| `results_experiments/` | Every number in Tables 2–3, Figs. 7–10 and Supplementary Tables S6–S17, with logs |
| `results_comparison/` | Reproduced published methods (Table 4, Supplementary Table S2), with logs |
| `model_checks/` | Symbolic and numerical checks of the mathematical model (Supplementary Equations S1–S16) |
| `provenance/` | Data Provenance Log, model manifest, SHA-256 manifest, ATT&CK v20.1 crosswalk |
| `manuscript_build/` | Manuscript, 8-item version and Supplementary Information build tools |
| `docs/` | Reproduction guide and data notes |

## Reproducing

See [docs/reproduce.md](docs/reproduce.md). In short:

1. Install the requirements with `pip install -r requirements.txt`. The runs used Python 3.13 on CPU only.
2. Fetch the datasets with `mem2story_llm/acquire/`, at the commits listed in `provenance/data_provenance_log.csv`.
3. Run the pipeline scripts in `mem2story_llm/pipelines/` from `mem2story_llm/harness/` with `python -I`.

## Generated text

Files under `narratives_generated/` and the claim tables contain text written by language models. **They are generated text, not evidence.** Each record carries the model hash, prompt hash, decoding settings and the validation decision of each claim.

## Not included

- Raw datasets: fetch them at the pinned commits.
- Model weights: names, revisions, licences and SHA-256 hashes are in `provenance/`.
- The LoRA adapter.
- Pseudonymisation and signing keys.
- Anything from EVTX-ATTACK-SAMPLES, which is GPL-3.0 and was analysed in place.

No malware binary was fetched or executed.

## Citation

Cite the software with the DOI above, or use [CITATION.cff](CITATION.cff) or [CITATION.bib](CITATION.bib).

> Beg, R. MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation (v1.0.0). Zenodo https://doi.org/10.5281/zenodo.25146332 (2026).

## Licence

The code is released under the MIT licence, Copyright (c) 2026 Rijvan Beg. The datasets keep their own licences: Splunk attack_data (Apache-2.0), MemMal-D2024 (Apache-2.0), OTRF Security-Datasets (MIT), MOTIF (Booz Allen Public License v1.0) and MITRE ATT&CK (ATT&CK terms of use).

## Contact

Rijvan Beg, rijvan.beg@gmail.com
