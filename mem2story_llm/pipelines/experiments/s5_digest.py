# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Prints a compact digest of every S5 result file (for writing the record; every number is read, none typed).
Usage: python -I s5_digest.py [section ...]"""
import json
import os
import sys

OUT = os.environ.get("S5_DIGEST_OUT", "/tmp/s4work/out/s5")


def load(name):
    p = os.path.join(OUT, name)
    return json.load(open(p)) if os.path.exists(p) else None


def r(v, d=3):
    if isinstance(v, float):
        return round(v, d)
    if isinstance(v, list):
        return [r(x, d) for x in v]
    if isinstance(v, dict):
        return {k: r(x, d) for k, x in v.items()}
    return v


def show(title, obj, drop=("roc",)):
    print(f"\n===== {title}")
    if isinstance(obj, dict):
        obj = {k: v for k, v in obj.items() if k not in drop}
    print(json.dumps(r(obj), indent=1, default=str)[:20000])


sec = set(sys.argv[1:]) or {"stats", "thr", "ledger", "lora", "cpu", "decide"}
st = load("stats_s5.json")
if st and "stats" in sec:
    show("errors", st.get("errors", {}))
    show("baseline choice", st.get("baseline_choice_on_validation"))
    for k in ("P1", "P2", "P3"):
        show(k, st.get(k))
    if "P4" in st:
        for a in ("alpha_0.05", "alpha_0.10", "alpha_0.20"):
            print(f"\n===== P4 {a}")
            for row in st["P4"][a]:
                print({k: r(v) for k, v in row.items() if k not in ("cal_unsup_k_n",)})
        print("P4 falsified", st["P4"]["falsified"])
    for k in ("P5a", "P5b", "P6", "validation_F1_by_policy", "seeds"):
        show(k, st.get(k))
    print("\n===== table3")
    for row in st.get("table3", []):
        print({k: r(v) for k, v in row.items()})
    print("\n===== per slice")
    for row in st.get("per_slice", []):
        print({k: r(v) for k, v in row.items()})
if "thr" in sec:
    t = load("thresholds.json")
    if t:
        show("thresholds", {k: v for k, v in t.items() if k not in ("cal_r_values", "test_r_values")})
if "decide" in sec:
    show("decide summary", load("decide_summary.json"))
if "ledger" in sec:
    show("ledger", load("ledger_s5.json"), drop=("public_key",))
if "lora" in sec:
    show("lora", load("lora_s5.json"))
if "cpu" in sec:
    show("cpu", load("cpu_cost_2vcpu.json"))
