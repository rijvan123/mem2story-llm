# Reproducing the results

Author: Rijvan Beg (rijvan.beg@gmail.com), Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India.

## Environment

The runs used 4 vCPUs, 15 GiB of memory and no GPU, on Ubuntu 24.04.5 with Python 3.13. llama.cpp was built from source at commit d2640767. Set `S4_ROOT` to an empty working folder. Data, derived evidence and keys are written under that folder and are never committed.

## Order of the runs

1. **Data.** Run `mem2story_llm/acquire/*.py`. The pinned commits and the SHA-256 value of every file are in `provenance/data_provenance_log.csv`.
2. **Models.** Download the models at the revisions in `provenance/models_manifest.csv`. The hashes are checked on load.
3. **Experiments.** From `mem2story_llm/harness`, run `s5_setup.py`, `s5_models.py` and `s5_narrate.py`. Then run `s5_validate.py`, `s5_safety.py`, `s5_stats.py`, `s5_plots.py` and `s5_tables.py`. The order and arguments are those of `mem2story_llm/pipelines/experiments/*.sh`.
4. **Reproduced methods.** Run `mem2story_llm/pipelines/comparison/s6_run_all.sh`.
5. **Model checks.** Run `python -I model_checks/s3_checks.py`.

## Repeatability

Narratives were generated with 8 parallel server slots, so the generated text is not bit-for-bit repeatable across batches. All metrics are computed from the stored text in `results_*`.
