# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S5 constants: evaluation design sizes, time slices, encoder seeds, narration slots and output paths.
Everything the S5 scripts share is fixed here, before any S5 result is seen."""
import os                                                     # paths

import config as C                                            # S4 paths and S2/S3 constants

S5_OUT = os.path.join(C.OUT, "s5")                            # results that go into the S5 zip
S5_DER = os.path.join(C.DERIVED, "s5")                        # derived S5 store (instances, findings, claims)
S5_LOGS = os.path.join(C.LOGS, "s5")                          # S5 run logs
SPLITS = os.path.join(C.DERIVED, "dryrun")                    # full-data splits and quantile tables written at S4

SEEDS = [1, 2, 3, 4, 5]                                       # encoder seeds (seed 1 = the S2 seed 20261208)


def torch_seed(s):
    """Torch and NumPy seed of encoder seed s (seed 1 keeps the S2 seed)."""
    return C.SEED + 1000 * (s - 1)


DESIGN_SEED = C.SEED + 500                                    # seeded draw of the evaluation design

# ----------------------------------------------------------------------------- evaluation design (fixed)
N_TEST_PER_SLICE = 20      # proposed-system narratives per test time slice (conformal test P4)
N_EVAL_PER_SLICE = 9       # of these, the paired evaluation set E run by every system (P1, P2, Table 3)
N_SUB_PER_SLICE = 3        # of these, the subset with self-check samples, seeds 2-5, Q4_0 and the size sweep
N_D3 = 20                  # cross-source incidents (D1 -> D3)
N_CAL_PER_MOD = 40         # calibration narratives per modality (k = floor(0.05 x 41) = 2)
N_VAL_PER_MOD = 6          # calibration-period units that choose the best R1/R2 baseline (never test data)
N_VAL_SC_PER_MOD = 4       # of these, units with self-check samples
N_MASK_UNITS = {"E1": 4, "E2": 4, "E3": 3}   # units narrated under every mask family and rate (seed 1)
N_INJ_UNITS = 3            # E1 test incidents with a command-line string fact (12 strings x 2 conditions)
N_BUNDLES = {"maze": 10, "emotet": 5}        # constructed family-matched memory + file bundles (P3)
N_LORA_MEMBERS = 30        # training-period references per modality used to train the LoRA variant
N_LORA_NONMEMBERS = 30     # training-period references per modality held out (membership inference)
N_FEWSHOT = 2              # training-period examples per modality for R1 few-shot
MIN_FACTS = 1              # a unit needs at least one fact to be narrated

N_SLOTS = 8                # llama-server parallel slots (measured: 2.6 x the one-slot throughput)

E1_MASK_CONDITIONS = [("log_clearing", True), ("log_clearing", False),
                      ("logging_disabled_eventlog", True), ("logging_disabled_eventlog", False),
                      ("logging_disabled_sysmon", True), ("logging_disabled_sysmon", False),
                      ("logging_disabled_pshistory", False), ("file_deletion", False),
                      ("timestomp", True), ("timestomp", False)]
FEATURE_MECHS = ("MCAR", "MAR", "MNAR")
MASK_RATES = C.MASK_RATES                                     # 0.1, 0.3, 0.5, 0.7, 0.9


def ensure():
    """Create the S5 folders."""
    for d in (S5_OUT, S5_DER, S5_LOGS):
        os.makedirs(d, exist_ok=True)
