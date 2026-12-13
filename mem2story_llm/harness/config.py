# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S4 configuration: paths, seeds and the constants fixed at S2/S3 (one place, imported everywhere)."""
import os                                                     # path handling only

ROOT = os.environ.get("S4_ROOT", "/tmp/s4work")               # work root; override with S4_ROOT
DATA = os.path.join(ROOT, "data")                             # acquired (write-once) inputs, never packaged
DERIVED = os.path.join(ROOT, "derived")                       # derived evidence store (facts, features, splits)
OUT = os.path.join(ROOT, "out")                               # results that go into the S4 zip
LOGS = os.path.join(ROOT, "logs")                             # run logs that go into the S4 zip
PROV = os.path.join(ROOT, "provenance")                       # provenance log, manifests, ledger exports
KEYS = os.path.join(ROOT, "keys")                             # HMAC and signing keys: kept apart, never packaged
MODELS = os.path.join(DATA, "models")                         # Hugging Face downloads (pinned revisions)
LLAMA_BIN = os.path.join(ROOT, "build", "llama.cpp", "build", "bin")  # llama.cpp binaries built from source

D1_COMMIT = "6bb3c1b8aaf0023cc8bda4d6db8e6e7aab3ea85f"        # splunk/attack_data HEAD used for D1
D1_LOGS = os.path.join(DATA, "d1", "logs")                    # LFS log files fetched with pointer-hash checks
D1_FILES = os.path.join(OUT, "d1", "d1_files.csv")            # file list written by d1_select.py
D1_DESC = os.path.join(OUT, "d1", "d1_descriptors_s4.csv")    # descriptor table written by d1_descriptors.py
D2_DIR = os.path.join(DATA, "d2")                             # MemMal-D2024 CSVs (commit c0504581)
D3_DIR = os.path.join(DATA, "d3", "Security-Datasets")        # OTRF Security-Datasets (commit d9d40ef1)
D4_DIR = os.path.join(DATA, "d4", "MOTIF", "dataset")         # MOTIF EMBER v2 features (commit 68525d48)
O2_DIR = os.path.join(DATA, "o2", "EVTX-ATTACK-SAMPLES")      # optional EVTX set: analysed in place, never shared
O1_DIR = os.path.join(DATA, "o1")                             # EMBER2024 time-stratified sub-sample (optional)
STIX = os.path.join(DATA, "attack_stix", "enterprise-attack-20.1.json")  # ATT&CK Enterprise v20.1 bundle
CROSSWALK = os.path.join(DATA, "attack", "attack_v20_1_crosswalk.csv")   # S0 legacy-to-v20.1 crosswalk

SEED = 20261208                                               # global seed fixed at S2
WINDOW_S = 60.0                                               # E1 window length (s), fixed at S2
Q_LO, Q_HI, K_MAX = 0.05, 0.95, 40                            # fact rule and cap (s2proto uses the same values)
ALPHA = 0.05                                                  # conformal level per narrative
NOVELTY_P = 0.01                                              # novelty gate: inferred claims withheld if p <= 0.01
NOVELTY_K = 10                                                # k nearest calibration incidents for the novelty score
BH_Q = 0.05                                                   # Benjamini-Hochberg level of the drift monitor
FACT_TOKENS = 900                                             # token budget of the fact block in T2
PROMPT_TOKENS_MAX = 1500                                      # prompt budget fixed at S2
CTX_TOKENS = 2048                                             # llama.cpp context
MAX_NEW = 300                                                 # new-token cap
MASK_RATES = (0.1, 0.3, 0.5, 0.7, 0.9)                        # MCAR/MAR/MNAR rates of the stress protocol
TRAIN_YEARS_D1 = (2020, 2024)                                 # D1 training period by descriptor date
TEST_YEARS_D1 = (2025, 2026)                                  # D1 test period
D2_TRAIN_MAX_YEAR = 2018                                      # D2 malware: <= 2018 train, 2019-2021 test
DRY_FRACTION = 0.05                                           # dry-run subset share (time-stratified)

GGUF = {                                                      # narrator and size-sweep models (pinned in the manifest)
    "gemma4-e2b-q8_0": os.path.join(MODELS, "ggml-org", "gemma-4-E2B-it-GGUF", "gemma-4-E2B-it-Q8_0.gguf"),
    "gemma4-e2b-q4_0": os.path.join(MODELS, "ggml-org", "gemma-4-E2B-it-GGUF", "gemma-4-E2B-it-Q4_0.gguf"),
    "qwen3-0.6b-q8_0": os.path.join(MODELS, "Qwen", "Qwen3-0.6B-GGUF", "Qwen3-0.6B-Q8_0.gguf"),
    "qwen3-1.7b-q8_0": os.path.join(MODELS, "Qwen", "Qwen3-1.7B-GGUF", "Qwen3-1.7B-Q8_0.gguf"),
    "smollm3-3b-q4_k_m": os.path.join(MODELS, "ggml-org", "SmolLM3-3B-GGUF", "SmolLM3-Q4_K_M.gguf"),
}
MINICHECK = os.path.join(MODELS, "lytang", "MiniCheck-RoBERTa-Large")      # V3 entailment model
LABELLER = os.path.join(MODELS, "lytang", "MiniCheck-DeBERTa-v3-Large")    # independent reference labeller
QWEN_HF = os.path.join(MODELS, "Qwen", "Qwen3-0.6B")                       # LoRA base (safetensors)

LORA = {"r": 8, "alpha": 16, "dropout": 0.05, "targets": ["q_proj", "k_proj", "v_proj", "o_proj"],
        "epochs": 2, "lr": 2e-4}                              # LoRA settings fixed at S2
SELFCHECK = {"samples": 5, "temperature": 0.7, "top_p": 0.9, "seeds": [1, 2, 3, 4, 5], "keep": 0.5}


def ensure_dirs():
    """Create the derived, output, log and provenance folders (acquired data are never written here)."""
    for d in (DERIVED, OUT, LOGS, PROV):                      # only derived locations
        os.makedirs(d, exist_ok=True)                         # idempotent
