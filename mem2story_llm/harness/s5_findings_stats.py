# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S5 finding metrics across encoder seeds: mean, SD and 95% CI across the 5 seeds (t distribution, 4 df) for the
headline metrics of P and R0, and Wilcoxon signed-rank tests of P - R0 across seeds x test periods (S3 rule:
Wilcoxon across seeds and periods; rank-biserial effect size). Reads out/s5/models_s5.json only.
Usage: python -I s5_findings_stats.py  ->  out/s5/findings_stats.json
"""
import json                                                   # I/O
import os                                                     # paths
import sys                                                    # path

import numpy as np                                            # arrays
from scipy import stats as ST                                 # t and Wilcoxon

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import s5_config as S                                         # S5 paths
from common import utc_now, write_json                        # helpers

SEEDS = ["1", "2", "3", "4", "5"]


def across(vals):
    """Mean, SD and t-based 95% CI across seeds."""
    v = np.asarray([x for x in vals if x is not None], float)
    m, sd = float(v.mean()), float(v.std(ddof=1))
    h = float(ST.t.ppf(0.975, len(v) - 1) * sd / np.sqrt(len(v)))
    return {"seeds": int(len(v)), "mean": m, "sd": sd, "ci95": [m - h, m + h], "min": float(v.min()), "max": float(v.max())}


def wilcoxon(d):
    """Two-sided Wilcoxon signed-rank test on paired differences with the matched-pairs rank-biserial correlation."""
    d = np.asarray(d, float)
    nz = d[d != 0]
    res = ST.wilcoxon(nz, zero_method="wilcox", alternative="two-sided", method="auto")
    r = ST.rankdata(np.abs(nz))
    wp, wm = r[nz > 0].sum(), r[nz < 0].sum()
    return {"pairs": int(len(d)), "n_nonzero": int(len(nz)), "W": float(res.statistic), "p": float(res.pvalue),
            "mean_diff_P_minus_R0": float(d.mean()), "rank_biserial": float((wp - wm) / (wp + wm))}


def main():
    m = json.load(open(os.path.join(S.S5_OUT, "models_s5.json")))
    out = {"utc": utc_now(), "source": "out/s5/models_s5.json", "across_seeds": {}, "wilcoxon_seeds_x_periods": {}}
    g = out["across_seeds"]
    g["E2_P_detection_auc"] = across([m["E2"][s]["P"]["detection"]["auc"] for s in SEEDS])
    g["E2_P_detection_f1"] = across([m["E2"][s]["P"]["detection"]["f1"] for s in SEEDS])
    g["E2_P_detection_fpr"] = across([m["E2"][s]["P"]["detection"]["fpr"] for s in SEEDS])
    g["E2_P_detection_ece_calibrated"] = across([m["E2"][s]["P"]["detection"]["ece"] for s in SEEDS])
    g["E2_P_detection_ece_uncalibrated"] = across([m["E2"][s]["P"]["detection_uncalibrated_ece"] for s in SEEDS])
    g["E2_P_family_macro_f1"] = across([m["E2"][s]["P"]["family"]["macro_f1"] for s in SEEDS])
    g["E2_P_category_macro_f1"] = across([m["E2"][s]["P"]["category"]["macro_f1"] for s in SEEDS])
    g["E2_P_novel_share_test"] = across([m["E2"][s]["P"]["novel_share_test"] for s in SEEDS])
    g["E2_R0lgbm_detection_auc"] = across([m["E2"][s]["R0_lgbm"]["detection"]["auc"] for s in SEEDS])
    g["E2_R0lgbm_detection_f1"] = across([m["E2"][s]["R0_lgbm"]["detection"]["f1"] for s in SEEDS])
    g["E2_R0lgbm_detection_fpr"] = across([m["E2"][s]["R0_lgbm"]["detection"]["fpr"] for s in SEEDS])
    g["E2_R0xgb_detection_auc"] = across([m["E2"][s]["R0_xgb"]["detection"]["auc"] for s in SEEDS])
    g["E2_R0lgbm_family_macro_f1"] = across([m["E2"][s]["R0_lgbm"]["family"]["macro_f1"] for s in SEEDS])
    g["E1_P_test_micro_auc"] = across([m["E1"][s]["P"]["test"]["micro_auc"] for s in SEEDS])
    g["E1_P_D3_micro_auc"] = across([m["E1"][s]["P"]["cross_source_D3"]["micro_auc"] for s in SEEDS])
    g["E1_R0_test_micro_auc"] = across([m["E1"][s]["R0_lgbm"]["test"]["micro_auc"] for s in SEEDS])
    g["E1_R0_D3_micro_auc"] = across([m["E1"][s]["R0_lgbm"]["cross_source_D3"]["micro_auc"] for s in SEEDS])
    g["E1_P_AUT_micro_auc"] = across([m["E1"][s]["slices"]["AUT_P_micro_auc"] for s in SEEDS])
    g["E1_R0_AUT_micro_auc"] = across([m["E1"][s]["slices"]["AUT_R0_micro_auc"] for s in SEEDS])
    g["E2_P_AUT_detection_auc"] = across([m["E2"][s]["slices"]["AUT_P_detection_auc"] for s in SEEDS])
    g["E2_R0_AUT_detection_auc"] = across([m["E2"][s]["slices"]["AUT_R0_detection_auc"] for s in SEEDS])
    g["E3_P_macro_f1"] = across([m["E3"][s]["P"]["test"]["macro_f1"] for s in SEEDS])
    g["E3_P_open_set_auc"] = across([m["E3"][s]["P"]["open_set_auc"] for s in SEEDS])
    g["E3_P_AUT_macro_f1"] = across([m["E3"][s]["slices"]["AUT_P_macro_f1"] for s in SEEDS])
    g["E3_R0_macro_f1_seed1_fit"] = m["E3"]["1"]["R0_lgbm"]["test"]["macro_f1"]
    w = out["wilcoxon_seeds_x_periods"]
    for key, mod, pm, rm in (("E2_detection_auc", "E2", "P_detection_auc", "R0_detection_auc"),
                             ("E2_family_macro_f1", "E2", "P_family_macro_f1", "R0_family_macro_f1"),
                             ("E1_micro_auc", "E1", "P_micro_auc", "R0_micro_auc"),
                             ("E3_macro_f1", "E3", "P_macro_f1", "R0_macro_f1")):
        d = []
        for s in SEEDS:
            for slc, v in m[mod][s]["slices"].items():
                if isinstance(v, dict) and v.get(pm) is not None and v.get(rm) is not None:
                    d.append(v[pm] - v[rm])
        w[key] = wilcoxon(d)
    write_json(os.path.join(S.S5_OUT, "findings_stats.json"), out)
    print(json.dumps(out["wilcoxon_seeds_x_periods"], indent=1))


if __name__ == "__main__":
    main()
