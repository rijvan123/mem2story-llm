# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S6 update of Fig. 7: panel (c) adds the reproduced published methods (SelfCheckGPT-style, ALCE-style, conformal
factuality, volGPT-style) to the internal baselines and the proposed framework; panels (a), (b) and (d) are the S5 panels
redrawn from the same S5 tables. The figure function below is the S5 fig7() with the edits marked "S6".

  python -I s6_plots.py      # -> out/s6/figures/fig7_narration_quality.png and its data tables
"""
import json                                                   # S6 statistics
import os                                                     # paths
import sys                                                    # module path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config as C                                            # constants
import s5_plots as SP                                         # S5 data, styles and helpers (loaded at import)
from s5_plots import (BEST, E, GridSpec, GridSpecFromSubplotSpec, INK, INK2, INST, KEYS, MK, NAMES, SL, ST, boot_mean,  # noqa: F401
                      boot_pooled, ci_err, has, np, nr, panel, plt, pooled_fact, save, table, yerr)

SP.FIG = os.path.join(C.ROOT, "out", "s6", "figures")
S6 = json.load(open(os.path.join(C.ROOT, "out", "s6", "stats_s6.json")))
S6ROWS = {f"S6 {k}": {"row": f"S6 {k}", **{m: S6["rows"][k].get(m) for m in ("FactP", "FactP_ci", "Comp", "Comp_ci", "UR_delivered", "UR_delivered_ci")}}
          for k in ("SC_selfcheck", "M_alce", "M_conf", "M_volgpt") if k in S6["rows"]}


# ------------------------------------------------------------------------------------------ Fig. 7 (S6)
def fig7_s6():
    fig = plt.figure(figsize=(7.2, 11.6))
    gs = GridSpec(4, 3, figure=fig, height_ratios=[1, 1, 1.85, 1.05], hspace=0.62, wspace=0.45)
    row3 = GridSpecFromSubplotSpec(1, 2, subplot_spec=gs[2, :], wspace=0.75, width_ratios=[1, 1.15])
    row4 = GridSpecFromSubplotSpec(1, 3, subplot_spec=gs[3, :], width_ratios=[0.22, 1, 0.22])
    systems = [("R0_template", "FactP_raw", "Comp_raw", "nacc_raw"), (BEST["R1_for_P1_by_UR"], "FactP_raw", "Comp_raw", "nacc_raw"),
               (BEST["R2_for_P1_by_UR"], "FactP_raw", "Comp_raw", "nacc_raw"), ("P", "FactP_main", "Comp_main", "nacc_main")]
    bins = [(1, 3), (4, 6), (7, 9), (10, 12)]
    rows = []
    for col, mod in enumerate(("E1", "E2", "E3")):
        for row, met in enumerate(("FactP", "Comp")):
            ax = fig.add_subplot(gs[row, col])
            for k, (sysn, fc, cc, nc) in enumerate(systems):
                d = E(nr[(nr.system == sysn) & (nr.modality == mod) & (nr.group.isin(["gemma_q8", "r0", "lora"]))])
                xs, ys, los, his = [], [], [], []
                for b, (lo, hi) in enumerate(bins):
                    g = d[(d.n_claims >= lo) & (d.n_claims <= hi)]
                    if not len(g):
                        continue
                    if met == "FactP":
                        v = pooled_fact(g, fc, nc)
                        c_lo, c_hi = boot_pooled((g[fc].fillna(0) * g[nc]).to_numpy(), g[nc].to_numpy())
                    else:
                        v = g[cc].mean()
                        c_lo, c_hi = boot_mean(g[cc].to_numpy())
                    xs.append(b + (k - 1.5) * 0.07)            # small offsets keep the intervals apart
                    ys.append(v)
                    los.append(c_lo)
                    his.append(c_hi)
                    rows.append([mod, met, NAMES.get(sysn, sysn), f"{lo}-{hi}", len(g), v, c_lo, c_hi])
                ax.errorbar(xs, ys, yerr=yerr(ys, los, his), color=SL[k], marker=MK[k], ms=3.5, elinewidth=0.7, capsize=0,
                            label=NAMES.get(sysn, sysn) + (" (validated)" if sysn == "P" else ""))
            ax.set_xticks(range(4), [f"{a}–{b}" for a, b in bins])
            ax.set_ylim(-0.02, 1.02)
            if row == 1:
                ax.set_xlabel("Claims per narrative")
            if col == 0:
                ax.set_ylabel("Factual precision" if met == "FactP" else "Completeness")
            ax.set_title(("(a) " if (row == 0 and col == 0) else "") + f"{mod} · {met}", loc="left")
    fig.axes[0].legend(loc="lower left", bbox_to_anchor=(0, 1.18), ncol=4, fontsize=6.5)
    table("a_length", ["modality", "metric", "system", "claims_bin", "narratives", "value", "ci_low", "ci_high"], rows)
    # (b) UR and CR per method and per model size
    t3 = {r["row"]: r for r in ST["table3"]}
    t3.update(S6ROWS)                                  # S6: reproduced published methods (stats_s6.json)
    order = [("R0 template (detector findings)", "R0 template", ""), ("R1 zero-shot", "R1 zero-shot", ""), ("R1 few-shot", "R1 few-shot", ""),
             ("R2 retrieval", "R2 retrieval", ""), ("R2 LoRA-adapted", "R2 LoRA", ""), ("P raw (no validation)", "Proposed, raw", ""),
             ("P validated (fixed tau, alpha 0.05)", "Proposed, delivered", "_delivered"),
             ("P Qwen3-0.6B validated (SUB)", "0.6B (Qwen3)", ""), ("P Qwen3-1.7B validated (SUB)", "1.7B (Qwen3)", ""),
             ("P SmolLM3-3B validated (SUB)", "3B (SmolLM3)", ""), ("P Q4_0 validated (SUB)", "E2B Q4_0", ""), ("P validated (SUB)", "E2B Q8_0", "")]
    ax = fig.add_subplot(row3[0, 0])
    rows = []
    ylab = []
    for i, (key, lab, suf) in enumerate(order):
        r = t3.get(key)
        if not r:
            continue
        y = len(ylab)
        ylab.append(lab)
        for k, (m, off) in enumerate((("UR", -0.15), ("CR", 0.15))):
            v, c_ = r.get(m + suf), r.get(f"{m}{suf}_ci")
            ax.errorbar(v, y + off, xerr=ci_err(v, c_), fmt=MK[k], color=(INK, INK2)[k], mfc=(INK, "white")[k], ms=3.5,
                        elinewidth=0.9, capsize=0, label=m if y == 0 else None)
            rows.append([lab, m + suf, v] + list(c_ or [None, None]))
    ax.axhline(6.5, color=INK2, lw=0.6, ls=":")
    ax.set_yticks(range(len(ylab)), ylab)
    ax.invert_yaxis()
    ax.set_xlim(-0.02, 1.02)
    ax.set_xlabel("Share of claims")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=2)
    ax.text(1.0, 6.45, "model size (SUB, raw) ↓", ha="right", va="bottom", fontsize=5.5, color=INK2)
    panel(ax, "b", "Unsupported and contradicted claims")
    table("b_ur_cr", ["row", "metric", "value", "ci_low", "ci_high"], rows)
    # (c) FactP and Comp with 95% CIs
    sub = GridSpecFromSubplotSpec(1, 3, subplot_spec=row3[0, 1], wspace=0.22)
    rowsc = [("R0 template (detector findings)", "R0 template"), ("R1 zero-shot", "R1 zero-shot"), ("R1 few-shot", "R1 few-shot"),
             ("R2 retrieval", "R2 retrieval"), ("R2 LoRA-adapted", "R2 LoRA"),
             ("S6 SC_selfcheck", "SelfCheckGPT-style†"), ("S6 M_alce", "ALCE-style†"), ("S6 M_conf", "Conformal factuality†"),
             ("S6 M_volgpt", "volGPT-style (E2)†"),
             ("P raw (no validation)", "Proposed, raw"), ("P validated (fixed tau, alpha 0.05)", "Proposed, validated")]
    rows = []
    present = [(key, lab) for key, lab in rowsc if key in t3]
    for j, m in enumerate(("FactP", "Comp", "UR_delivered")):
        ax = fig.add_subplot(sub[0, j])
        labs = [lab for _, lab in present]
        for y, (key, lab) in enumerate(present):
            r = t3.get(key)
            if r.get(m) is None:
                continue
            kf = 3 if "Proposed" in lab else 4 if lab.endswith("†") else 0 if lab.startswith("R0") else 1 if lab.startswith("R1") else 2
            ax.errorbar(r[m], y, xerr=ci_err(r[m], r.get(f"{m}_ci")), fmt=MK[kf], color=SL[kf], ms=2.6, elinewidth=1.0, capsize=1.6)
            rows.append([lab, m, r[m]] + list(r.get(f"{m}_ci") or [None, None]))
        ax.axhline(4.5, color=INK2, lw=0.5, ls=":")              # internal baselines above, reproduced published methods below
        ax.axhline(8.5, color=INK2, lw=0.5, ls=":")
        ax.set_yticks(range(len(labs)), labs if j == 0 else [""] * len(labs))
        ax.invert_yaxis()
        ax.set_xlim(-0.04, 1.04)
        ax.set_xticks([0, 0.5, 1], ["0", "0.5", "1"])
        ax.set_xlabel({"FactP": "FactP", "Comp": "Comp", "UR_delivered": "UR, delivered"}[m])
        if j == 0:
            panel(ax, "c", "Delivered claims (95% CIs)")
    table("c_fact_comp", ["row", "metric", "value", "ci_low", "ci_high"], rows)
    # (d) completeness per ATT&CK technique (E1 test incidents)
    ax = fig.add_subplot(row4[0, 1])
    t1 = nr[(nr.modality == "E1") & has(nr, "TEST") & (nr.variant == "clean") & (nr.seed == 1)]
    per = {}
    for sysn, kk in (("P", "val"), ("R0_template", "raw")):
        for r in t1[(t1.system == sysn) & t1.group.isin(["gemma_q8", "r0"])].itertuples():
            tr = INST[r.inst_id]["truth"].get("techniques", [])
            got = set(KEYS.get(r.job_id, {}).get(kk, []))
            for t in tr:
                per.setdefault(t, {}).setdefault(sysn, []).append(int(f"label:technique:{t}" in got))
    top = sorted(per, key=lambda t: -len(per[t].get("P", [])))[:10]
    rows = []
    from scipy.stats import binomtest
    for k, (sysn, lab) in enumerate((("P", "Proposed, validated"), ("R0_template", "R0 template"))):
        v = [np.mean(per[t].get(sysn, [0])) for t in top]
        cis = [binomtest(int(sum(per[t].get(sysn, []))), max(1, len(per[t].get(sysn, [])))).proportion_ci(method="exact") for t in top]
        lo, hi = [c.low for c in cis], [c.high for c in cis]
        ax.errorbar(v, np.arange(len(top)) + (k - 0.5) * 0.32, xerr=yerr(v, lo, hi), fmt=MK[3] if sysn == "P" else MK[0],
                    color=SL[3] if sysn == "P" else SL[0], ms=3.5, elinewidth=0.8, capsize=0, label=lab)
        rows += [[t, lab, len(per[t].get(sysn, [])), x, a, b_] for t, x, a, b_ in zip(top, v, lo, hi)]
    ax.set_yticks(range(len(top)), [f"{t} (n={len(per[t].get('P', []))})" for t in top])
    ax.invert_yaxis()
    ax.set_xlim(-0.03, 1.03)
    ax.set_xlabel("Share of incidents whose technique is stated (exact 95% CI)")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.33), ncol=2)
    panel(ax, "d", "Technique stated, per ATT&CK technique (E1 test incidents)")
    table("d_technique", ["technique", "system", "incidents", "share_stated", "cp_low", "cp_high"], rows)
    save(fig, "fig7_narration_quality")


if __name__ == "__main__":
    fig7_s6()
