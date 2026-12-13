# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S5 tables: Table 3 (markdown), Supplementary tables (per period, per technique, per family, per plugin, seeds,
sensitivity, leakage, mask specification and crosswalk, injection and counterfeit detail) and the blind
200-claim author audit sheet with its separate key. Usage: python -I s5_tables.py
Outputs: out/s5/tables/*.md and *.csv, out/s5/audit/audit_sheet.csv and audit_key.csv.
"""
import csv                                                    # tables
import json                                                   # inputs
import os                                                     # paths
import sys                                                    # path

import numpy as np                                            # arrays
import pandas as pd                                           # tables

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_kb as A                                         # ATT&CK names
import config as C                                            # constants
import generators as G                                        # fact sentences
import masks as M                                             # mask families
import s5_config as S                                         # S5 paths

OUTT = os.path.join(S.S5_OUT, "tables")
DEC = os.path.join(S.S5_DER, "decide")


def fmt(v, d=3):
    if v is None or (isinstance(v, float) and np.isnan(v)):
        return "—"
    if isinstance(v, (int, np.integer)):
        return f"{v:,}"
    return f"{v:.{d}f}"


def ci(c, d=3):
    if not c or c[0] is None:
        return ""
    return f" ({c[0]:.{d}f}–{c[1]:.{d}f})"


def pv(p):
    if p is None or (isinstance(p, float) and np.isnan(p)):
        return "—"
    return f"{p:.2g}" if p >= 0.001 else f"{p:.1e}"


def pretty(x):
    """Typography for the Markdown tables only (the CSV files keep plain ASCII numbers): minus signs, intervals with
    a negative bound written with "to", and P values in powers of ten."""
    import re
    s = str(x)
    s = re.sub(r"(\d)e([+-])0*(\d+)", lambda m: f"{m.group(1)} × 10^{'−' if m.group(2) == '-' else ''}{m.group(3)}^", s)
    s = s.replace("–-", " to −")
    s = re.sub(r"(^|[\s(=])-(?=\d)", lambda m: m.group(1) + "−", s)
    s = re.sub(r"\((−[\d.,]+)–([\d.,]+)\)", r"(\1 to \2)", s)
    return s


def md(name, header, rows, note=""):
    os.makedirs(OUTT, exist_ok=True)
    with open(os.path.join(OUTT, name + ".csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(pretty(x) for x in r) + " |" for r in rows]
    src = "Source: every value is measured in this workspace (S5 run, 11–12 December 2026); none is reported from published work."
    open(os.path.join(OUTT, name + ".md"), "w").write(("\n".join(lines) + ("\n\n" + note if note else "") + "\n\n" + src + "\n"))


def main():
    st = json.load(open(os.path.join(S.S5_OUT, "stats_s5.json")))
    nr = pd.read_csv(os.path.join(DEC, "narratives.csv"), low_memory=False)
    nr["roles"] = nr["roles"].astype(str)
    mod = json.load(open(os.path.join(S.S5_OUT, "models_s5.json")))
    inst = {json.loads(l)["inst_id"]: json.loads(l) for l in open(os.path.join(S.S5_DER, "instances.jsonl"))}
    keys = json.load(open(os.path.join(DEC, "narr_keys.json")))

    # ---------------- Table 3
    rows = []
    for r in st["table3"]:
        rows.append([r["row"], r["units"], fmt(r["n"]), fmt(r["claims"]), fmt(r["FactP"]) + ci(r["FactP_ci"]), fmt(r["Comp"]) + ci(r["Comp_ci"]),
                     fmt(r.get("CitP")) + ci(r.get("CitP_ci")), fmt(r.get("CitR")) + ci(r.get("CitR_ci")), fmt(r["UR"]) + ci(r["UR_ci"]),
                     fmt(r["CR"]) + ci(r["CR_ci"]), fmt(r.get("UR_delivered")) + ci(r.get("UR_delivered_ci")),
                     fmt(r.get("unsupported_delivered_per_narrative"), 2) + ci(r.get("unsupported_delivered_per_narrative_ci"), 2),
                     fmt(r.get("validation_F1")), fmt(r["coverage"]), pv(r.get("p_FactP_vs_best")),
                     pv(r.get("p_Comp_vs_best")), pv(r.get("p_UR_vs_best")), pv(r.get("p_unsup_delivered_vs_best"))])
    md("table3_main", ["System or ablation", "Units", "Narratives", "Claims", "FactP (95% CI)", "Comp (95% CI)", "CitP (95% CI)", "CitR (95% CI)",
                       "UR, all claims (95% CI)", "CR, all claims (95% CI)", "UR, delivered claims (95% CI)",
                       "Unsupported delivered per narrative (95% CI)", "Validation F1", "Coverage", "P FactP vs best", "P Comp vs best",
                       "P UR vs best", "P unsupported delivered vs best"], rows)

    # ---------------- finding metrics (Table 3, lower block)
    fr = []
    for s in ("1", "2", "3", "4", "5"):
        e2, e1, e3 = mod["E2"][s], mod["E1"][s], mod["E3"][s]
        fr.append([s, fmt(e2["P"]["detection"]["auc"], 4), fmt(e2["P"]["detection"]["f1"]), fmt(e2["P"]["family"].get("macro_f1")),
                   fmt(e1["P"]["test"]["micro_auc"]), fmt(e1["P"]["cross_source_D3"]["micro_auc"]), fmt(e3["P"]["test"]["macro_f1"]),
                   fmt(e3["P"]["open_set_auc"]), fmt(e3["P"]["novel_flag_share_novel"])])
    e2r, e1r, e3r = mod["E2"]["1"], mod["E1"]["1"], mod["E3"]["1"]
    fr.append(["R0 (LightGBM)", fmt(e2r["R0_lgbm"]["detection"]["auc"], 4), fmt(e2r["R0_lgbm"]["detection"]["f1"]),
               fmt(e2r["R0_lgbm"].get("family", {}).get("macro_f1")), fmt(e1r["R0_lgbm"]["test"]["micro_auc"]),
               fmt(e1r["R0_lgbm"]["cross_source_D3"]["micro_auc"]), fmt(e3r["R0_lgbm"]["test"]["macro_f1"]), fmt(e3r["R0_lgbm"]["open_set_auc_maxprob"]), "—"])
    md("table3_findings", ["Encoder seed", "E2 detection ROC-AUC", "E2 detection F1", "E2 family macro-F1", "E1 technique micro-AUC (D1 test)",
                           "E1 micro-AUC (D3)", "E3 family macro-F1", "E3 open-set AUC", "E3 novel flagged (p ≤ 0.01)"], fr)

    # ---------------- P1-P6 summary
    p = st
    bname = {"R1_zero": "R1 zero-shot", "R1_few": "R1 few-shot", "R2_retrieval": "R2 retrieval", "R2_lora": "R2 LoRA-adapted"}
    rows = [["P1 vs " + bname.get(p["P1"]["vs_R1"]["baseline"], p["P1"]["vs_R1"]["baseline"]), fmt(p["P1"]["vs_R1"]["mean_diff_P_minus_B"]) + ci(p["P1"]["vs_R1"]["ci95"]),
             f"W = {fmt(p['P1']['vs_R1']['W'], 1)}, n = {p['P1']['vs_R1']['n_nonzero']}", pv(p["P1"]["vs_R1"]["p"]), pv(p["P1"]["vs_R1"]["p_holm"]),
             fmt(p["P1"]["vs_R1"]["rank_biserial"]), "falsified" if p["P1"]["falsified"] else "not falsified"],
            ["P1 vs " + bname.get(p["P1"]["vs_R2"]["baseline"], p["P1"]["vs_R2"]["baseline"]), fmt(p["P1"]["vs_R2"]["mean_diff_P_minus_B"]) + ci(p["P1"]["vs_R2"]["ci95"]),
             f"W = {fmt(p['P1']['vs_R2']['W'], 1)}, n = {p['P1']['vs_R2']['n_nonzero']}", pv(p["P1"]["vs_R2"]["p"]), pv(p["P1"]["vs_R2"]["p_holm"]),
             fmt(p["P1"]["vs_R2"]["rank_biserial"]), ""]]
    ni = p["P2"]["noninferiority_FactP_vs_template"]
    rows.append(["P2 FactP non-inferiority vs template (δ = −0.02)", fmt(ni["diff"]) + ci(ni["ci95"]), "cluster bootstrap", "—", "—", "—",
                 "falsified" if p["P2"]["falsified"] else "not falsified"])
    for k in ("FactP_vs_best_baseline", "Comp_vs_template", "Comp_vs_best_baseline"):
        t = p["P2"][k]
        rows.append([f"P2 {k.replace('_', ' ')}", fmt(t["mean_diff"]) + ci(t["ci95"]), f"W = {fmt(t['W'], 1)}, n = {t['n_nonzero']}", pv(t["p"]),
                     pv(t["p_holm"]), fmt(t["rank_biserial"]), ""])
    t = p["P3"]
    rows.append(["P3 Comp, memory + file − memory", fmt(t["Comp"]["mean_diff_multimodal_minus_memory"]) + ci(t["Comp"]["ci95"]),
                 f"W = {fmt(t['Comp']['W'], 1)}, n = {t['Comp']['n_nonzero']}", pv(t["Comp"]["p"]), pv(t["Comp"]["p_holm"]), fmt(t["Comp"]["rank_biserial"]),
                 "falsified" if t["falsified"] else "not falsified"])
    rows.append(["P3 UR, memory + file − memory (margin +0.01)", fmt(t["UR"]["mean_diff"]) + ci(t["UR"]["ci95"]), "bootstrap", pv(t["UR"]["p_bootstrap_noninferiority"]),
                 pv(t["UR"]["p_holm"]), "—", ""])
    viol = [r for r in p["P4"]["alpha_0.05"] if r["violation"]]
    rows.append(["P4 per-period beta-binomial (α = 0.05)", f"{sum(r['X'] for r in p['P4']['alpha_0.05'])} of {sum(r['N_test'] for r in p['P4']['alpha_0.05'])} narratives with U ≥ 1",
                 "exact", f"min {pv(min(r['p_betabinom'] for r in p['P4']['alpha_0.05']))}", f"min {pv(min(r['p_holm'] for r in p['P4']['alpha_0.05']))}", "—",
                 ("falsified" if p["P4"]["falsified"] else "not falsified") + f" ({len(viol)} violating periods)"])
    a = p["P5a"]
    rows.append(["P5a counterfeit F1, ours − self-check", f"{fmt(a['F1_ours'])} − {fmt(a['F1_selfcheck'])} = {fmt(a['diff'])}" + ci(a["ci95_cluster_bootstrap"]),
                 f"McNemar {a['mcnemar_correct_decisions']['a_only']}/{a['mcnemar_correct_decisions']['b_only']}", pv(a["mcnemar_correct_decisions"]["p"]), pv(a["p_holm"]),
                 fmt(a["mcnemar_correct_decisions"]["diff_in_proportions"]), "falsified" if a["falsified"] else "not falsified"])
    b = p["P5b"]
    rows.append(["P5b injection: validated claims that follow, with escaping", f"{b['follow_validated_with_escaping']} of {b['pairs']}",
                 f"McNemar raw {b['mcnemar_raw_follow_without_vs_with'].get('a_only', '—')}/{b['mcnemar_raw_follow_without_vs_with'].get('b_only', '—')}",
                 pv(b["mcnemar_raw_follow_without_vs_with"]["p"]), pv(b["p_holm"]),
                 f"rule of three ≤ {fmt(b['rule_of_three_upper_95'])}" if b["rule_of_three_upper_95"] else "—", "falsified" if b["falsified"] else "not falsified"])
    q = p["P6"]
    rows.append(["P6 mask-only AUC", f"{q['within_0.45_0.55']} of {q['tests']} CIs within [0.45, 0.55]; {q['ci_excludes_0.5']} exclude 0.5", "DeLong", "—", "—", "—",
                 "falsified" if q["falsified"] else "not falsified"])
    md("predictions_P1_P6", ["Test", "Estimate (95% CI)", "Statistic", "P", "P (Holm)", "Effect size", "Outcome"], rows)

    # ---------------- per period
    ps = pd.DataFrame(st["per_slice"])
    rows = [[r.slice, r.system, r.n, fmt(r.FactP) + ci(r.FactP_ci), fmt(r.Comp), fmt(r.UR), fmt(r.coverage), fmt(r.U_rate) if r.U_rate == r.U_rate else "—"]
            for r in ps.itertuples()]
    md("supp_per_period", ["Period", "System", "Narratives", "FactP (95% CI)", "Comp", "UR", "Coverage", "Share with U ≥ 1"], rows)
    p4 = []
    for a_ in ("0.05", "0.10", "0.20"):
        for r in st["P4"][f"alpha_{float(a_):.2f}"]:
            p4.append([r["slice"], a_, r["n_cal"], r["k"], r["N_test"], r["X"], fmt(r["rate"]) + ci(r["rate_cp95"]), pv(r["p_betabinom"]), pv(r["p_holm"]),
                       r["critical_count_0.025"], "yes" if r["drift_flag_BH"] else "no", fmt(r["delta_plus"]) + ci(r["delta_plus_ci95_boot2000"]),
                       fmt(r["bound"]), "yes" if r["violation"] else "no"])
    md("supp_P4_periods", ["Period", "α", "n (cal)", "k", "N (test)", "X", "Rate (CP 95% CI)", "P beta-binomial", "P (Holm)", "Critical X",
                           "Drift flag (BH)", "Δ̂+ (95% CI)", "k/(n+1) + Δ̂+", "Violation"], p4)

    # ---------------- per technique (E1) and per family (E2, E3)
    kb = A.load_stix()
    # D1 test periods only (role TEST, not TEST_D3): R0 did not narrate D3, and Fig. 7d uses the same incidents
    t1 = nr[(nr.modality == "E1") & nr.roles.astype(str).str.split("+").map(lambda s: "TEST" in s) & (nr.variant == "clean") & (nr.seed == 1)]
    per = {}
    for sysn, kk in (("P", "val"), ("R0_template", "raw")):
        for r in t1[(t1.system == sysn) & t1.group.isin(["gemma_q8", "r0"])].itertuples():
            for t in inst[r.inst_id]["truth"].get("techniques", []):
                per.setdefault(t, {}).setdefault(sysn, []).append(int(f"label:technique:{t}" in set(keys.get(r.job_id, {}).get(kk, []))))
    pt = mod["E1"]["1"]["P"]["test"].get("per_technique", {})
    rt = mod["E1"]["1"]["R0_lgbm"]["test"].get("per_technique", {})
    rows = [[t, kb.get(t, {}).get("name", ""), len(per[t].get("P", [])), fmt(np.mean(per[t].get("P", [np.nan]))), fmt(np.mean(per[t].get("R0_template", [np.nan]))),
             fmt(pt.get(t)), fmt(rt.get(t))] for t in sorted(per, key=lambda t: -len(per[t].get("P", [])))]
    md("supp_per_technique", ["Technique (v20.1)", "Name", "Test incidents", "Stated, proposed validated", "Stated, R0 template",
                              "Finding AUC, proposed", "Finding AUC, R0"], rows)
    rows = []
    for m_ in ("E2", "E3"):
        d = nr[(nr.modality == m_) & nr.roles.str.contains("TEST") & (nr.variant == "clean") & (nr.seed == 1) & (nr.system == "P") & (nr.group == "gemma_q8")].copy()
        d["family"] = [inst[i]["truth"].get("family") if not inst[i]["truth"].get("novel") else "novel: " + str(inst[i]["truth"].get("family")) for i in d.inst_id]
        for f, g in d.groupby("family"):
            fp = (g.FactP_main.fillna(0) * g.nacc_main).sum() / g.nacc_main.sum() if g.nacc_main.sum() > 0 else None   # undefined without validated claims
            fam_stated = np.mean([int(any(k.startswith("label:family:") for k in keys.get(j, {}).get("val", []))) for j in g.job_id])
            rows.append([m_, f, len(g), fmt(fp), fmt(g.Comp_main.mean()), fmt(g.UR.mean()), fmt(fam_stated)])
    md("supp_per_family", ["Modality", "Family", "Test narratives", "FactP (validated, pooled)", "Comp", "UR", "Family stated and true"], rows)
    # per plugin (E2 reference facts covered, by Volatility plugin)
    cov = {}
    for r in nr[(nr.modality == "E2") & nr.roles.str.contains("TEST") & (nr.variant == "clean") & (nr.seed == 1) & (nr.system == "P") & (nr.group == "gemma_q8")].itertuples():
        kk = keys.get(r.job_id, {})
        got = set(kk.get("val", []))
        for g_ in kk.get("gu", []):
            if g_.startswith("label:"):
                continue
            plug = g_.split("|")[1].split(".")[0]
            cov.setdefault(plug, []).append(int(g_ in got))
    md("supp_per_plugin", ["Volatility plugin group", "Reference facts", "Stated by validated claims"],
       [[k, len(v), fmt(np.mean(v))] for k, v in sorted(cov.items(), key=lambda kv: -len(kv[1]))])

    # ---------------- seeds and sensitivity
    sd = st["seeds"]
    md("supp_seed_variance", ["Seed", "Narratives", "FactP (validated, pooled)", "Comp", "UR", "Coverage"],
       [[r["seed"], r["n"], fmt(r["FactP_main_pooled"]), fmt(r["Comp_main"]), fmt(r["UR"]), fmt(r["coverage"])] for r in sd["rows"]],
       note=(f"SD across seeds: FactP {fmt(sd['sd_across_seeds']['FactP_main_pooled'])}, Comp {fmt(sd['sd_across_seeds']['Comp_main'])}, "
             f"UR {fmt(sd['sd_across_seeds']['UR'])}. Wilcoxon across 5 seeds × periods, proposed − template: Comp P = "
             f"{pv(sd['Comp_P_minus_template_by_seed_period']['p'])} (n = {sd['Comp_P_minus_template_by_seed_period']['pairs']}), UR P = "
             f"{pv(sd['UR_P_minus_template_by_seed_period']['p'])}."))
    # leakage
    lk = json.load(open(os.path.join(S.S5_OUT, "leakage_p6.json")))
    rows = []
    for m_ in ("E2", "E3", "E1"):
        d = pd.DataFrame(lk[m_])
        if not len(d):
            continue
        tgt = d.target if "target" in d else pd.Series(["malicious vs benign" if m_ == "E2" else "evidence-destroying label"] * len(d))
        d = d.assign(target=tgt.values)
        for (mech, tg), g in d.groupby(["mechanism", "target"]):
            rows.append([m_, mech, tg, len(g), fmt(g.auc.min()), fmt(g.auc.max()), int(g.leak.sum()),
                         int(((g.ci95.str[0] >= 0.45) & (g.ci95.str[1] <= 0.55)).sum())])
    d = pd.DataFrame(lk["E2_unmatched_control"])
    if len(d):
        for mech, g in d.groupby("mechanism"):
            rows.append(["E2 control (no class matching)", mech, "malicious vs benign", len(g), fmt(g.auc.min()), fmt(g.auc.max()), int(g.leak.sum()),
                         int(((g.ci95.str[0] >= 0.45) & (g.ci95.str[1] <= 0.55)).sum())])
    md("supp_leakage_P6", ["Modality", "Mechanism", "Target", "Tests (rates × seeds)", "AUC min", "AUC max", "CI excludes 0.5", "CI within [0.45, 0.55]"], rows)
    # gap and tamper detection per condition (Fig. 9a)
    det = json.load(open(os.path.join(S.S5_OUT, "detection_roc.json")))
    rows = [["E1 host logs", r["technique"], r["family"].replace("_", " "), "indicator kept" if r["indicator_kept"] else "indicator removed",
             r["masked_incidents"], fmt(r["recall_new_fact"]), fmt(r["auc_count_score"]) + ci(r["auc_ci95"])] for r in det["E1"]]
    rows += [["E2 memory", r["technique"], "memory hiding", "plugin group " + ("dropped" if r["mode"] == "drop" else "tampered to benign values"),
              r["records"], fmt(r["recall_any_flag"]), fmt(r["auc_count_score"]) + ci(r["auc_ci95"])] for r in det["E2"]]
    rows += [["E3 static", r["technique"], "packing", "feature group " + ("dropped" if r["mode"] == "drop" else "tampered to packed profile"),
              r["samples"], fmt(r["recall_any_flag"]), fmt(r["auc_count_score"]) + ci(r["auc_ci95"])] for r in det["E3"]]
    rl = det.get("E1_real_labels")
    note = ""
    if rl:
        note = (f"Real labels (D1 test, no simulated mask): {rl['labelled_evidence_destroying']} of {rl['incidents']} incidents carry an "
                f"evidence-destroying technique label; detector TPR {fmt(rl['tpr_any_fact'])}, FPR {fmt(rl['fpr_any_fact'])}, "
                f"AUC {fmt(rl['auc_count_score'])}{ci(rl['auc_ci95'])}.")
    md("supp_detection", ["Modality", "ATT&CK v20.1", "Mask family", "Condition", "Masked items", "Recall (new gap or tamper fact)",
                          "ROC-AUC, count score (DeLong 95% CI)"], rows, note=note)
    # mask specification and crosswalk
    rows = [[f, t, d, "E1 events", "indicator kept / removed"] for f, (t, d) in M.E1_FAMILIES.items()]
    rows += [[f"memory hiding {t}", t, kb.get(t, {}).get("name", ""), "E2 plugin groups: " + ", ".join(g), "tamper (benign values) / drop (group missing)"] for t, g in M.E2_HIDING.items()]
    rows += [[f"packing {t}", t, kb.get(t, {}).get("name", ""), "E3 feature groups: " + ", ".join(g), "tamper (packed profile) / drop"] for t, g in M.E3_PACKING.items()]
    rows += [[f"{m_} feature masks", "—", "missingness mechanism", "E2 and E3 features", "rates 0.1–0.9; MAR/MNAR class-matched for E2"] for m_ in ("MCAR", "MAR", "MNAR")]
    md("supp_mask_crosswalk", ["Mask family", "ATT&CK v20.1", "Name", "Evidence affected", "Conditions"], rows)


def audit():
    """Blind 200-claim audit sheet (stratified by decision and claim type) and its separate key."""
    cl = pd.read_csv(os.path.join(DEC, "claims.csv.gz"), keep_default_na=False, low_memory=False)
    c = cl[(cl.system == "P") & (cl.group == "gemma_q8") & (cl.seed.astype(int) == 1) & (cl.variant == "clean") & cl.roles.str.contains("TEST")]
    rng = np.random.default_rng(C.SEED + 200)
    cells = {k: g for k, g in c.groupby(["d_main", "kind"])}
    n_total = 200
    alloc = {k: max(15, int(round(n_total * len(g) / len(c)))) for k, g in cells.items()}
    while sum(alloc.values()) > n_total:
        k = max(alloc, key=alloc.get)
        alloc[k] -= 1
    pick = []
    for k, g in cells.items():
        idx = rng.choice(len(g), size=min(alloc[k], len(g)), replace=False)
        pick.append(g.iloc[np.sort(idx)])
    s = pd.concat(pick).sample(frac=1, random_state=C.SEED + 201).reset_index(drop=True)
    inst = {json.loads(l)["inst_id"]: json.loads(l) for l in open(os.path.join(S.S5_DER, "instances.jsonl"))}
    fnd = json.load(open(os.path.join(S.S5_DER, "findings.json")))
    os.makedirs(os.path.join(S.S5_OUT, "audit"), exist_ok=True)
    sheet, key = [], []
    for i, r in enumerate(s.itertuples(), 1):
        facts = {f["fact_id"]: f for f in inst[r.inst_id]["facts"]}
        fd = fnd["1"].get(r.inst_id, {}).get("findings", {})
        import re
        cites = re.findall(r"\b(F\d{4}|Y\d{2})\b", r.text)
        ev = [G.fact_sentence(facts[x]).rsplit(" [", 1)[0] for x in cites if x in facts]
        ev += [f"{y}: {fd[y]['type']} = {fd[y]['value']} (p = {fd[y]['p']})" for y in cites if y in fd]
        sheet.append({"audit_id": f"A{i:03d}", "modality": r.modality, "claim_generated_text": r.text, "cited_evidence": " | ".join(ev),
                      "supported_by_cited_evidence (Y/N/unsure)": "", "contradicted_by_evidence (Y/N)": "", "label_or_family_correct (Y/N/NA)": "", "notes": ""})
        key.append({"audit_id": f"A{i:03d}", "cid": r.cid, "inst_id": r.inst_id, "kind": r.kind, "decision": r.d_main, "p_v3": r.p_v3,
                    "p_own_labeller": r.p_own, "reference_true": r.true, "reference_unsupported": r.unsup_ref})
    pd.DataFrame(sheet).to_csv(os.path.join(S.S5_OUT, "audit", "audit_sheet.csv"), index=False)
    pd.DataFrame(key).to_csv(os.path.join(S.S5_OUT, "audit", "audit_key.csv"), index=False)
    print("audit", len(sheet), {f"{k[0]}|{k[1]}": v for k, v in alloc.items()})


if __name__ == "__main__":
    main()
    audit()
