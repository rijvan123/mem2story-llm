# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Narration timing table for the S4 record (S3 follow-up K1): per-narrative wall time, prefill and decoding
rates of the proposed prompt, for all Q8_0 narratives and for the "clean" ones that did not share the CPU
with a background download (UTC window in plots.CONTENDED, read from the narration log), by modality and
split, for the Q4_0 ablation and the size sweep; the decoding bandwidth implied by equation (25) of S3
(active parameters x bytes per weight x tokens per second) next to the measured copy bandwidth.
Output: out/dryrun/narration_timing.json. Usage: python -I narration_timing.py"""
import json                                                   # inputs and output
import os                                                     # paths
import sys                                                    # module path

import numpy as np                                            # medians and quantiles

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config as C                                            # paths
from plots import CONTENDED, contended_units                  # same contention rule as the figure

OUT = os.path.join(C.OUT, "dryrun")
P_ACTIVE = 2.3e9                                              # Gemma 4 E2B effective parameters (S3, equation 25)
BITS = {"gemma4-e2b-q8_0": 8.5, "gemma4-e2b-q4_0": 4.5}       # bits per weight: Q8_0 34 bytes per 32, Q4_0 18 per 32
S3 = {"gemma4-e2b-q8_0": (8.4, 39.8), "gemma4-e2b-q4_0": (15.8, 22.9)}   # S3 prediction: tokens/s, s per narrative


def stats(sel):
    """Median and IQR of wall time and decoding rate, mean prefill rate, token counts and stop reasons."""
    if not sel:
        return None
    w = np.array([n["wall_s"] for n in sel])
    d = np.array([n["decode_tok_s"] for n in sel if n.get("decode_tok_s")])
    p = np.array([n["prefill_tok_s"] for n in sel if n.get("prefill_tok_s")])
    q = lambda a, x: round(float(np.quantile(a, x)), 2)
    return {"n": len(sel),
            "wall_s_median": q(w, 0.5), "wall_s_iqr": [q(w, 0.25), q(w, 0.75)], "wall_s_mean": round(float(w.mean()), 2),
            "decode_tok_s_median": q(d, 0.5), "decode_tok_s_iqr": [q(d, 0.25), q(d, 0.75)],
            "decode_tok_s_mean": round(float(d.mean()), 2),
            "prefill_tok_s_mean": round(float(p.mean()), 1),
            "prompt_tokens_mean": round(float(np.mean([n["prompt_tokens"] for n in sel])), 1),   # builder count (<= 1,500 rule)
            "prompt_tokens_max": int(max(n["prompt_tokens"] for n in sel)),
            "gen_tokens_mean": round(float(np.mean([n["gen_n"] for n in sel])), 1),
            "at_token_limit": int(sum(n["stop_type"] == "limit" for n in sel))}


def main():
    """Builds the timing table and the implied bandwidth and writes narration_timing.json."""
    nar = [json.loads(l) for l in open(os.path.join(OUT, "narratives_dryrun.jsonl"), encoding="utf-8")]
    bw = json.load(open(os.path.join(OUT, "bandwidth.json")))
    busy = contended_units()
    q8 = [n for n in nar if n["system"] == "P" and n["model"] == "gemma4-e2b-q8_0"]
    clean = [n for n in q8 if n["unit_id"] not in busy]
    R = {"contended_window_utc": list(CONTENDED), "contended_narratives": len(q8) - len(clean),
         "P_q8_0_all": stats(q8), "P_q8_0_clean": stats(clean),
         "P_q8_0_clean_by_modality": {m: stats([n for n in clean if n["modality"] == m]) for m in ("E1", "E2", "E3")},
         "P_q8_0_all_by_modality": {m: stats([n for n in q8 if n["modality"] == m]) for m in ("E1", "E2", "E3")},
         "P_q8_0_test_only": stats([n for n in q8 if n["split"] == "test"]),
         "P_q4_0": stats([n for n in nar if n["system"] == "P" and n["model"] == "gemma4-e2b-q4_0"]),
         "size_sweep": {m: stats([n for n in nar if n["system"] == "P_size_sweep" and n["model"] == m])
                        for m in ("qwen3-0.6b-q8_0", "qwen3-1.7b-q8_0", "smollm3-3b-q4_k_m")},
         "baselines": {s: stats([n for n in nar if n["system"] == s]) for s in ("R1_zero", "R1_few", "R2_retrieval")},
         "copy_bandwidth_GBps": {"one_process": bw["single_process_GBps"], "four_processes": bw["four_processes_GBps"]}}
    imp = {}
    for key, sel in (("gemma4-e2b-q8_0", clean),
                     ("gemma4-e2b-q4_0", [n for n in nar if n["system"] == "P" and n["model"] == "gemma4-e2b-q4_0"])):
        st = stats(sel)
        gb_tok = P_ACTIVE * BITS[key] / 8 / 1e9               # bytes read per generated token (equation 25)
        imp[key] = {"GB_per_token": round(gb_tok, 3), "decode_tok_s_mean": st["decode_tok_s_mean"],
                    "implied_GBps": round(gb_tok * st["decode_tok_s_mean"], 1),
                    "share_of_4proc_copy": round(gb_tok * st["decode_tok_s_mean"] / bw["four_processes_GBps"], 3),
                    "S3_pred_tok_s": S3[key][0], "S3_pred_s_per_narrative": S3[key][1],
                    "measured_median_s": st["wall_s_median"],
                    "ratio_measured_to_predicted_rate": round(st["decode_tok_s_mean"] / S3[key][0], 2)}
    R["implied_bandwidth"] = imp
    with open(os.path.join(OUT, "narration_timing.json"), "w", encoding="utf-8") as fh:
        json.dump(R, fh, indent=1)
    print(json.dumps(R, indent=1))


if __name__ == "__main__":
    main()
