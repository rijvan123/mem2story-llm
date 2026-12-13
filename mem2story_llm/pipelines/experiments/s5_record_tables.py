# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Markdown blocks for the S5 record, read from the result files (no number is typed by hand).
Writes record5/gen_table3.md (compact Table 3), record5/gen_predictions.md (P1-P6 table) and prints both.
Usage: python -I s5_record_tables.py"""
import json
import os
import sys

sys.path.insert(0, "/tmp/s4work/code/harness")
import s5_tables as TB                                        # fmt, ci, pv

OUT = os.environ.get("S5_FILL_OUT", "/tmp/s4work/out/s5")
REC = os.environ.get("S5_REC_OUT", "/tmp/s4work/record5")
st = json.load(open(os.path.join(OUT, "stats_s5.json")))

LAB = {"R0 template (detector findings)": "R0 template (detector findings)", "R1 zero-shot": "R1 zero-shot", "R1 few-shot": "R1 few-shot",
       "R2 retrieval": "R2 retrieval", "R2 LoRA-adapted": "R2 LoRA-adapted", "R2 self-check (SUB)": "R2 self-check (SUB)",
       "P raw (no validation)": "Proposed, raw (no validation)", "P validated (fixed tau, alpha 0.05)": "Proposed, validated (τ̂, α = 0.05)",
       "P validated, alpha 0.10": "Ablation: α = 0.10", "P validated, alpha 0.20": "Ablation: α = 0.20",
       "P validated, rolling tau": "Ablation: rolling τ̂", "P without novelty gate": "Ablation: no novelty gate",
       "P with fixed threshold 0.5": "Ablation: fixed threshold 0.5", "P without V3": "Ablation: no V3 (checks only)",
       "P without deterministic checks": "Ablation: no deterministic checks", "P validated (SUB)": "Proposed, validated (SUB)",
       "P Q4_0 validated (SUB)": "Narrator Gemma 4 E2B Q4_0 (SUB)", "P Qwen3-0.6B validated (SUB)": "Narrator Qwen3-0.6B (SUB)",
       "P Qwen3-1.7B validated (SUB)": "Narrator Qwen3-1.7B (SUB)", "P SmolLM3-3B validated (SUB)": "Narrator SmolLM3-3B (SUB)",
       "P retrieval depth 0 validated (SUB)": "Retrieval depth 0 (SUB)", "P retrieval depth 1 validated (SUB)": "Retrieval depth 1 (SUB)",
       "P retrieval depth 5 validated (SUB)": "Retrieval depth 5 (SUB)"}


def _md(head, rows):
    lines = ["| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    lines += ["| " + " | ".join(TB.pretty(x) for x in r) + " |" for r in rows]
    return "\n".join(lines)


def table3():
    """Table 3 in three parts: (a) quality of delivered claims, (b) safety and coverage, (c) finding metrics."""
    va = []
    vb = []
    for r in st["table3"]:
        lab = LAB.get(r["row"], r["row"])
        va.append([lab, f"{r['units']} ({r['n']})", f"{r['claims']:,} ({r['delivered']:,})",
                   TB.fmt(r["FactP"]) + TB.ci(r["FactP_ci"]), TB.pv(r.get("p_FactP_vs_best")),
                   TB.fmt(r["Comp"]) + TB.ci(r["Comp_ci"]), TB.pv(r.get("p_Comp_vs_best")),
                   TB.fmt(r.get("CitP")) + TB.ci(r.get("CitP_ci")), TB.fmt(r.get("CitR")) + TB.ci(r.get("CitR_ci"))])
        vb.append([lab, TB.fmt(r["UR"]) + TB.ci(r["UR_ci"]), TB.pv(r.get("p_UR_vs_best")),
                   TB.fmt(r.get("UR_delivered")) + TB.ci(r.get("UR_delivered_ci")), TB.fmt(r.get("CR")) + TB.ci(r.get("CR_ci")),
                   TB.fmt(r.get("unsupported_delivered_per_narrative"), 2) + TB.ci(r.get("unsupported_delivered_per_narrative_ci"), 2),
                   TB.pv(r.get("p_unsup_delivered_vs_best")), TB.fmt(r["coverage"]), TB.fmt(r.get("validation_F1"))])
    a = _md(["System or ablation", "Units (n)", "Claims (delivered)", "FactP (95% CI)", "P", "Comp (95% CI)", "P", "CitP (95% CI)",
             "CitR (95% CI)"], va)
    b = _md(["System or ablation", "UR, all claims (95% CI)", "P", "UR, delivered (95% CI)", "CR, all claims (95% CI)",
             "Unsupported delivered per narrative (95% CI)", "P", "Coverage", "Validation F1"], vb)
    fs = json.load(open(os.path.join(OUT, "findings_stats.json")))
    ac, wx = fs["across_seeds"], fs["wilcoxon_seeds_x_periods"]
    mod = json.load(open(os.path.join(OUT, "models_s5.json")))

    def m(k):
        return TB.fmt(ac[k]["mean"]) + TB.ci(ac[k]["ci95"]) if k in ac else "—"

    def w(k):
        return (TB.fmt(wx[k]["mean_diff_P_minus_R0"]), TB.pv(wx[k]["p"])) if k in wx else ("—", "—")

    e3r = mod["E3"]["1"]["R0_lgbm"]
    vc = [["E1 technique micro-AUC, D1 test periods", m("E1_P_test_micro_auc"), m("E1_R0_test_micro_auc"), *w("E1_micro_auc")],
          ["E1 technique micro-AUC, D3 cross-source", m("E1_P_D3_micro_auc"), m("E1_R0_D3_micro_auc"), "—", "—"],
          ["E2 malware detection ROC-AUC", m("E2_P_detection_auc"), m("E2_R0lgbm_detection_auc"), *w("E2_detection_auc")],
          ["E2 malware detection F1", m("E2_P_detection_f1"), m("E2_R0lgbm_detection_f1"), "—", "—"],
          ["E2 family macro-F1", m("E2_P_family_macro_f1"), m("E2_R0lgbm_family_macro_f1"), *w("E2_family_macro_f1")],
          ["E3 family macro-F1", m("E3_P_macro_f1"), TB.fmt(e3r["test"]["macro_f1"]) + " (seed 1)", *w("E3_macro_f1")],
          ["E3 open-set AUC (novel families)", m("E3_P_open_set_auc"), TB.fmt(e3r["open_set_auc_maxprob"]) + " (seed 1)", "—", "—"]]
    c = _md(["Finding metric (test periods)", "Proposed encoder, 5-seed mean (95% CI)", "R0 (LightGBM), 5-seed mean (95% CI)",
             "Mean difference, proposed − R0", "P (Wilcoxon, seeds × periods)"], vc)
    return ("*(a) Quality of delivered claims.*\n\n" + a + "\n\n*(b) Safety and coverage.*\n\n" + b +
            "\n\n*(c) Finding metrics of the encoders.*\n\n" + c)


def predictions():
    p = open(os.path.join(OUT, "tables", "predictions_P1_P6.md")).read().split("\n\nSource:")[0]
    return p.strip()


if __name__ == "__main__":
    t3, pr = table3(), predictions()
    open(os.path.join(REC, "gen_table3.md"), "w").write(t3 + "\n")
    open(os.path.join(REC, "gen_predictions.md"), "w").write(pr + "\n")
    print(t3)
    print()
    print(pr)
    bc = st["baseline_choice_on_validation"]
    print("\nbaseline choice:", json.dumps(bc))
