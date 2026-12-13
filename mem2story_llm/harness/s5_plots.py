# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S5 figures (static PNG, 300 dpi) with the data table behind every panel: Figs. 7-10 and Supplementary Figs.
S1-S3. Colours: reference categorical slots in fixed order (validated light-mode palette; contrast relief by
direct labels, marker shapes and the data tables), sequential blue ramp for heatmaps, neutral inks, hairline
grid, one y-scale per panel. Usage: python -I s5_plots.py
"""
import csv                                                    # data tables
import json                                                   # inputs
import os                                                     # paths
import sys                                                    # module path
import textwrap                                               # case-study text

import matplotlib                                             # plotting backend
matplotlib.use("Agg")                                         # files only
import matplotlib.pyplot as plt                               # figures
import numpy as np                                            # arrays
import pandas as pd                                           # tables
from matplotlib.colors import LinearSegmentedColormap         # sequential ramp
from matplotlib.gridspec import GridSpec, GridSpecFromSubplotSpec  # layouts

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config as C                                            # constants
import s5_config as S                                         # S5 paths

FIG = os.path.join(S.S5_OUT, "figures")
DEC = os.path.join(S.S5_DER, "decide")
SL = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac"]  # categorical slots 1-5 (light), fixed order
MK = ["o", "s", "^", "D", "v"]                                # secondary encoding
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"
SEQ = LinearSegmentedColormap.from_list("blue", ["#cce3fd", "#84b9f3", "#338ced", "#1b64be", "#0e3d7e"])
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 7, "axes.edgecolor": INK2, "axes.labelcolor": INK,
                     "xtick.color": INK2, "ytick.color": INK2, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6,
                     "axes.spines.top": False, "axes.spines.right": False, "axes.titlesize": 7.5, "axes.titleweight": "bold",
                     "axes.titlelocation": "left", "legend.frameon": False, "legend.fontsize": 6.5, "lines.linewidth": 1.6})
TABLES = {}


def panel(ax, letter, title):
    ax.set_title(f"({letter}) {title}", loc="left")


def table(name, header, rows):
    TABLES[name] = (header, rows)


def save(fig, name):
    os.makedirs(FIG, exist_ok=True)
    fig.savefig(os.path.join(FIG, name + ".png"), dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    for t, (h, rows) in list(TABLES.items()):
        with open(os.path.join(FIG, f"{name}_{t}_data.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(h)
            w.writerows(rows)
    TABLES.clear()


def ci_err(v, ci):
    lo, hi = (ci if isinstance(ci, list) else json.loads(ci)) if ci is not None else (None, None)
    if v is None or lo is None:
        return [[0], [0]]
    return [[max(0, v - lo)], [max(0, hi - v)]]


def boot_mean(v, b=2000, seed=C.SEED + 31):
    """95% percentile-bootstrap CI of a mean over units (NaN-free); (nan, nan) when fewer than 2 units."""
    v = np.asarray(v, float)
    v = v[~np.isnan(v)]
    if len(v) < 2:
        return (np.nan, np.nan)
    m = v[np.random.default_rng(seed).integers(0, len(v), (b, len(v)))].mean(1)
    return tuple(np.percentile(m, [2.5, 97.5]))


def boot_pooled(num, den, b=2000, seed=C.SEED + 32):
    """95% percentile-bootstrap CI of a pooled ratio sum(num)/sum(den), resampling units."""
    num, den = np.asarray(num, float), np.asarray(den, float)
    if len(num) < 2 or den.sum() == 0:
        return (np.nan, np.nan)
    idx = np.random.default_rng(seed).integers(0, len(num), (b, len(num)))
    r = num[idx].sum(1) / np.maximum(den[idx].sum(1), 1e-12)
    return tuple(np.percentile(r, [2.5, 97.5]))


def yerr(v, lo, hi):
    """Asymmetric error-bar lengths (zero where an interval is undefined)."""
    v, lo, hi = (np.asarray(x, float) for x in (v, lo, hi))
    return [np.nan_to_num(np.maximum(0, v - lo)), np.nan_to_num(np.maximum(0, hi - v))]


def pooled_fact(d, fc, nc):
    n = (d[fc].fillna(0) * d[nc]).sum()
    m = d[nc].sum()
    return n / m if m else np.nan


# ------------------------------------------------------------------------------------------ load
nr = pd.read_csv(os.path.join(DEC, "narratives.csv"), low_memory=False)
nr["roles"] = nr["roles"].astype(str)
cl = pd.read_csv(os.path.join(DEC, "claims.csv.gz"), keep_default_na=False, low_memory=False)
ST = json.load(open(os.path.join(S.S5_OUT, "stats_s5.json")))
MOD = json.load(open(os.path.join(S.S5_OUT, "models_s5.json")))
THR = json.load(open(os.path.join(S.S5_OUT, "thresholds.json")))
KEYS = json.load(open(os.path.join(DEC, "narr_keys.json")))
INST = {json.loads(l)["inst_id"]: json.loads(l) for l in open(os.path.join(S.S5_DER, "instances.jsonl"))}
BEST = ST["baseline_choice_on_validation"]
NAMES = {"R0_template": "R0 template", "R1_zero": "R1 zero-shot", "R1_few": "R1 few-shot", "R2_retrieval": "R2 retrieval",
         "R2_lora": "R2 LoRA", "P": "Proposed"}


def has(d, role):
    return np.array([role in str(r).split("+") for r in d.roles], dtype=bool)


def E(d):
    return d[has(d, "E") & (d.variant == "clean") & (d.seed == 1)]


# ------------------------------------------------------------------------------------------ Fig. 7
def fig7():
    fig = plt.figure(figsize=(7.2, 10.6))
    gs = GridSpec(4, 3, figure=fig, height_ratios=[1, 1, 1.3, 1.05], hspace=0.62, wspace=0.45)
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
             ("R2 retrieval", "R2 retrieval"), ("R2 LoRA-adapted", "R2 LoRA"), ("R2 self-check (SUB)", "R2 self-check*"),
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
            kf = 3 if "Proposed" in lab else 0 if lab.startswith("R0") else 1 if lab.startswith("R1") else 2
            ax.errorbar(r[m], y, xerr=ci_err(r[m], r.get(f"{m}_ci")), fmt=MK[kf], color=SL[kf], ms=2.6, elinewidth=1.0, capsize=1.6)
            rows.append([lab, m, r[m]] + list(r.get(f"{m}_ci") or [None, None]))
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


# ------------------------------------------------------------------------------------------ Fig. 8
SLICES = ["E1 2025 H1", "E1 2025 H2", "E1 2026 H1", "E1 2026 H2", "E2 2019", "E2 2020", "E2 2021", "E3 2020 early", "E3 2020 late",
          "E3 novel families"]


def aut(v):
    v = [x for x in v if x is not None and not np.isnan(x)]
    return float(np.mean([(a + b) / 2 for a, b in zip(v, v[1:])])) if len(v) > 1 else None


def fig8():
    fig = plt.figure(figsize=(7.2, 6.6))
    gs = GridSpec(2, 2, figure=fig, hspace=0.55, wspace=0.42)
    sub = GridSpecFromSubplotSpec(1, 3, subplot_spec=gs[0, 0], wspace=0.15)
    ps = pd.DataFrame(ST["per_slice"])
    ps = ps[ps.system == "P"].set_index("slice")
    fm = {"E1": ("P_micro_auc", "finding micro-AUC", MOD["E1"]["1"]["slices"]), "E2": ("P_family_macro_f1", "family macro-F1", MOD["E2"]["1"]["slices"]),
          "E3": ("P_macro_f1", "family macro-F1", MOD["E3"]["1"]["slices"])}
    rows = []
    for j, mod in enumerate(("E1", "E2", "E3")):
        ax = fig.add_subplot(sub[0, j])
        sl = [s for s in SLICES if s.startswith(mod)]
        x = np.arange(len(sl))
        series = [("FactP", [ps.FactP.get(s) for s in sl]), ("Comp", [ps.Comp.get(s) for s in sl]),
                  (fm[mod][1], [fm[mod][2].get(s, {}).get(fm[mod][0]) for s in sl])]
        tp = nr[(nr.system == "P") & (nr.group == "gemma_q8") & (nr.seed == 1) & (nr.variant == "clean") & has(nr, "TEST")]
        ci_f = [boot_pooled((g.FactP_main.fillna(0) * g.nacc_main).to_numpy(), g.nacc_main.to_numpy()) for g in (tp[tp.slice == s_] for s_ in sl)]
        ci_c = [boot_mean(g.Comp_main.to_numpy()) for g in (tp[tp.slice == s_] for s_ in sl)]
        auts = []
        for k, (lab, v) in enumerate(series):
            vv = [np.nan if a is None else a for a in v]
            a_ = aut(vv)
            auts.append("—" if a_ is None else f"{a_:.2f}")
            cc_ = ci_f if k == 0 else ci_c if k == 1 else [(np.nan, np.nan)] * len(sl)
            ax.errorbar(x + (k - 1) * 0.08, vv, yerr=yerr(vv, [c_[0] for c_ in cc_], [c_[1] for c_ in cc_]), color=SL[k], marker=MK[k], ms=3,
                        elinewidth=0.7, capsize=0, label=(["FactP (validated)", "Completeness", "Finding metric*"][k]) if j == 0 else None)
            rows += [[mod, s_, lab, a, a_, c_[0], c_[1]] for s_, a, c_ in zip(sl, vv, cc_)]
        short = {"E1 2025 H1": "25H1", "E1 2025 H2": "25H2", "E1 2026 H1": "26H1", "E1 2026 H2": "26H2", "E2 2019": "2019", "E2 2020": "2020",
                 "E2 2021": "2021", "E3 2020 early": "early", "E3 2020 late": "late", "E3 novel families": "novel"}
        ax.set_xticks(x, [short[s_] for s_ in sl], fontsize=5.2, rotation=45)
        ax.set_xlim(-0.4, len(sl) - 0.6)
        ax.set_ylim(-0.02, 1.02)
        ax.set_title(mod, loc="left", fontweight="normal", fontsize=6.5)
        ax.text(0.5, -0.19, "AUT " + " / ".join(auts), transform=ax.transAxes, ha="center", va="top", fontsize=4.8, color=INK)
        if j:
            ax.set_yticklabels([])
    fig.axes[0].legend(loc="lower left", bbox_to_anchor=(0, 1.1), ncol=3, fontsize=5.8)
    fig.axes[0].text(0, 1.21, "(a) Quality and findings over time", transform=fig.axes[0].transAxes, fontweight="bold", fontsize=7.5)
    table("a_time", ["modality", "slice", "series", "value", "AUT", "ci_low", "ci_high"], rows)
    # (b) cross-source D1 -> D3
    ax = fig.add_subplot(gs[0, 1])
    d1 = nr[(nr.system == "P") & (nr.group == "gemma_q8") & (nr.seed == 1) & (nr.modality == "E1") & has(nr, "TEST") & (nr.variant == "clean")]
    d3 = nr[(nr.system == "P") & (nr.group == "gemma_q8") & (nr.seed == 1) & has(nr, "TEST_D3")]
    e1 = MOD["E1"]["1"]
    mets = [("Finding AUC (P)", e1["P"]["test"]["micro_auc"], e1["P"]["cross_source_D3"]["micro_auc"]),
            ("Finding AUC (R0)", e1["R0_lgbm"]["test"]["micro_auc"], e1["R0_lgbm"]["cross_source_D3"]["micro_auc"]),
            ("FactP (validated)", pooled_fact(d1, "FactP_main", "nacc_main"), pooled_fact(d3, "FactP_main", "nacc_main")),
            ("Comp (validated)", d1.Comp_main.mean(), d3.Comp_main.mean()), ("UR (raw)", d1.UR.mean(), d3.UR.mean())]
    x = np.arange(len(mets))
    for k, (lab, idx) in enumerate((("D1 test periods", 1), ("D3 (cross-source)", 2))):
        ax.barh(x + (k - 0.5) * 0.38, [m[idx] for m in mets], height=0.36, color=SL[k], label=f"{lab}")
    ax.set_yticks(x, [m[0] for m in mets])
    ax.invert_yaxis()
    ax.set_xlim(0, 1.0)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.1), ncol=2)
    panel(ax, "b", f"Cross-source: D1 (n = {len(d1)}) to D3 (n = {len(d3)})")
    table("b_cross", ["metric", "D1_test", "D3"], [[m[0], m[1], m[2]] for m in mets])
    # (c) coverage against 1 - alpha per slice
    ax = fig.add_subplot(gs[1, 0])
    rows = []
    for k, a in enumerate(("0.05", "0.10", "0.20")):
        P4 = [r for r in ST["P4"][f"alpha_{float(a):.2f}"]]
        P4 = sorted(P4, key=lambda r: SLICES.index(r["slice"]) if r["slice"] in SLICES else 99)
        x = np.arange(len(P4)) + (k - 1) * 0.2
        cov = [1 - r["rate"] for r in P4]
        lo = [1 - r["rate_cp95"][1] for r in P4]
        hi = [1 - r["rate_cp95"][0] for r in P4]
        ax.errorbar(x, cov, yerr=[np.subtract(cov, lo), np.subtract(hi, cov)], fmt=MK[k], color=SL[k], ms=3.2, elinewidth=0.8,
                    label=f"α = {a}")
        ax.axhline(1 - float(a), color=SL[k], lw=0.8, ls="--")
        rows += [[r["slice"], a, r["N_test"], r["X"], 1 - r["rate"], 1 - r["rate_cp95"][1], 1 - r["rate_cp95"][0], r["p_holm"], r["drift_flag_BH"]] for r in P4]
    short = {"E1 2025 H1": "E1 25H1", "E1 2025 H2": "E1 25H2", "E1 2026 H1": "E1 26H1", "E1 2026 H2": "E1 26H2", "E2 2019": "E2 2019",
             "E2 2020": "E2 2020", "E2 2021": "E2 2021", "E3 2020 early": "E3 early", "E3 2020 late": "E3 late", "E3 novel families": "E3 novel",
             "E1 cross-source D3": "D3"}
    ax.set_xticks(np.arange(len(P4)), [short.get(r["slice"], r["slice"]) for r in P4], fontsize=5.2, rotation=45, ha="right")
    ax.set_ylim(0, 1.03)
    ax.set_ylabel("Narratives without an accepted\nunsupported claim")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.25), ncol=3)
    panel(ax, "c", "Conformal coverage against 1 − α under shift")
    table("c_coverage", ["slice", "alpha", "N", "X", "coverage", "cp_low", "cp_high", "p_holm", "drift_flag"], rows)
    # (d) risk-coverage
    ax = fig.add_subplot(gs[1, 1])
    c = cl[(cl.system == "P") & (cl.group == "gemma_q8") & (cl.seed.astype(int) == 1) & (cl.variant == "clean") & cl.roles.str.contains("TEST")]
    rows = []
    for k, mod in enumerate(("E1", "E2", "E3")):
        cc = c[c.modality == mod]
        cand = cc[(cc.checks_ok.astype(str).isin(["1", "1.0"])) & ~((cc.kind == "inferred") & (cc.novel.astype(str).isin(["1", "1.0"])))]
        sc = cand.score.astype(float).to_numpy()
        un = cand.unsup_ref.astype(int).to_numpy()
        order = np.argsort(sc)
        sc, un = sc[order], un[order]
        cov = np.arange(1, len(sc) + 1) / max(1, len(cc))
        risk = np.cumsum(un) / np.arange(1, len(sc) + 1)
        ax.plot(cov, risk, color=SL[k], label=mod)
        tau = THR["fixed"][mod]["0.05"]["tau"]
        tau = float(tau) if tau not in ("inf", "-inf") else (np.inf if tau == "inf" else -np.inf)
        m = (sc <= tau).sum()
        if m:
            ax.plot(cov[m - 1], risk[m - 1], marker=MK[k], color=SL[k], ms=5, mec="white", mew=0.8)
        rows += [[mod, a, b] for a, b in zip(cov[::max(1, len(cov) // 200)], risk[::max(1, len(cov) // 200)])]
    ax.set_xlabel("Coverage (accepted share of all claims)")
    ax.set_ylabel("Risk (unsupported share of accepted)")
    ax.set_xlim(0, None)
    ax.set_ylim(-0.02, 1.02)
    ax.legend(loc="upper left")
    panel(ax, "d", "Risk–coverage (markers: τ̂ at α = 0.05)")
    table("d_risk_coverage", ["modality", "coverage", "risk"], rows)
    save(fig, "fig8_time_shift_calibration")


# ------------------------------------------------------------------------------------------ Fig. 9
def roc_xy(y, sc):
    """ROC operating points (FPR, TPR) of a count score, a threshold at every distinct value."""
    y, sc = np.asarray(y), np.asarray(sc, float)
    pts = [(0.0, 0.0)]
    for t in sorted(set(sc.tolist()), reverse=True):
        pts.append((float((sc[y == 0] >= t).mean()), float((sc[y == 1] >= t).mean())))
    pts.append((1.0, 1.0))
    return np.array(pts)


def fig9():
    from sklearn.metrics import roc_auc_score
    det = json.load(open(os.path.join(S.S5_OUT, "detection_roc.json")))
    e1 = pd.read_csv(os.path.join(S.S5_OUT, "detection_e1_all_test.csv"), dtype={"unit_id": str})
    fig = plt.figure(figsize=(7.2, 8.6))
    gs = GridSpec(2, 1, figure=fig, hspace=0.30, height_ratios=[1.15, 1.0])
    top = GridSpecFromSubplotSpec(1, 2, subplot_spec=gs[0], wspace=0.62)
    bot = GridSpecFromSubplotSpec(1, 2, subplot_spec=gs[1], width_ratios=[2.15, 1], wspace=0.22)
    # (a) ROC per technique: solid = the trace survives (indicator kept, plugin group dropped); dashed = no trace
    ax = fig.add_subplot(top[0, 0])
    clean = e1[e1.family == "none"].set_index("unit_id").n_phi
    groups = [("Log clearing or deletion", "T1685.005, T1070.004", ["log_clearing", "file_deletion"]),
              ("Logging disabled", "T1685, T1685.001, T1690", ["logging_disabled_sysmon", "logging_disabled_eventlog", "logging_disabled_pshistory"]),
              ("Timestomping (simulated)", "T1070.006", ["timestomp"])]
    rows = []
    for k, (lab, ids, fams) in enumerate(groups):
        for keep, ls in ((1, "-"), (0, "--")):
            pos = e1[(e1.family.isin(fams)) & (e1.applied == 1) & (e1.indicator == keep)]
            if not len(pos):
                continue
            y = np.r_[np.ones(len(pos)), np.zeros(len(pos))]
            sc = np.r_[pos.n_phi.to_numpy(float), clean.loc[pos.unit_id].to_numpy(float)]
            xy = roc_xy(y, sc)
            auc = roc_auc_score(y, sc)
            ax.plot(xy[:, 0], xy[:, 1], ls, color=SL[k], lw=1.4, drawstyle="default")
            rows += [[lab, ids, "indicator kept" if keep else "indicator removed", len(pos), round(auc, 4), x_, y_] for x_, y_ in xy]
    for k, (lab, ids, mod_key, techs) in enumerate((("Memory hiding", "T1014, T1055, T1055.012, T1564", "E2", None),
                                                    ("Packing", "T1027, T1027.002", "E3", None)), start=3):
        for mode, ls in (("drop", "-"), ("tamper", "--")):
            rr = [r for r in det[mod_key] if r["mode"] == mode]
            xy = np.array(rr[0]["roc"] + [[1.0, 1.0]], float)
            aucs = [r["auc_count_score"] for r in rr]
            ax.plot(xy[:, 0], xy[:, 1], ls, color=SL[k], lw=3.2 if k == 3 else 1.2, zorder=2 if k == 3 else 3)   # E2 drawn wide beneath E3 (identical curves)
            rows += [[lab, ids, "plugin group dropped" if mode == "drop" else "values tampered", sum(r.get("records", r.get("samples", 0)) for r in rr),
                      f"{min(aucs):.4f}-{max(aucs):.4f}", x_, y_] for x_, y_ in xy]
    ax.plot([0, 1], [0, 1], color=GRID, lw=0.8, zorder=0)
    from matplotlib.lines import Line2D
    labs = ["Log clearing or deletion", "Logging disabled", "Timestomping (simulated)", "Memory hiding (E2)", "Packing (E3)"]
    hs = [Line2D([], [], color=SL[k], lw=1.6) for k in range(5)]
    hs += [Line2D([], [], color=INK2, lw=1.2, ls="-"), Line2D([], [], color=INK2, lw=1.2, ls="--")]
    labs += ["trace kept", "no trace"]
    ax.legend(hs, labs, loc="lower right", fontsize=5.4, handlelength=2.0, borderaxespad=0.2)
    ax.set_xlim(-0.01, 1.01)
    ax.set_ylim(-0.01, 1.01)
    ax.set_xlabel("False-positive rate (clean copy flagged)")
    ax.set_ylabel("True-positive rate (masked copy flagged)")
    panel(ax, "a", "Gap and tamper detection ROC per technique")
    table("a_roc", ["technique", "attack_v20_1", "condition", "n_masked", "auc", "fpr", "tpr"], rows)
    # (b) heatmap per incident: completeness of validated claims (colour) and UR (text) under anti-forensic masks
    ax = fig.add_subplot(top[0, 1])
    d = nr[(nr.system == "P") & (nr.group == "gemma_q8") & (nr.seed == 1)].copy()
    d["unit"] = d.inst_id.str.split(":").str[0]
    base_units = {m_: sorted({i.split(":")[0] for i, r in INST.items() if "MASK" in r["roles"] and r["modality"].startswith(m_)})
                  for m_ in ("E1", "E2", "E3")}
    e1lab = {"log_clearing": ("T1685.005", "log clearing"), "file_deletion": ("T1070.004", "log deleted"),
             "logging_disabled_eventlog": ("T1685.001", "event log off"), "logging_disabled_sysmon": ("T1685", "Sysmon off"),
             "logging_disabled_pshistory": ("T1690", "PS history off"), "timestomp": ("T1070.006", "timestomp")}
    conds = [("E1", "clean", "E1 · clean")]
    for f_, (tid, nm) in e1lab.items():
        for ind in ("kept", "removed"):
            if any(v == f"e1mask:{f_}:{ind}" for v in d.variant):
                conds.append(("E1", f"e1mask:{f_}:{ind}", f"E1 · {tid} {nm}, ind. {ind}"))
    conds.append(("E2", "clean", "E2 · clean"))
    for t_ in ("T1014", "T1055", "T1055.012", "T1564"):
        for mode in ("drop", "tamper"):
            conds.append(("E2", f"e2hide:{t_}:{mode}", f"E2 · {t_} {mode}"))
    conds.append(("E3", "clean", "E3 · clean"))
    for t_ in ("T1027", "T1027.002"):
        for mode in ("drop", "tamper"):
            conds.append(("E3", f"e3pack:{t_}:{mode}", f"E3 · {t_} {mode}"))
    ncol = max(len(v) for v in base_units.values())
    Mh, Uh, rows = np.full((len(conds), ncol), np.nan), np.full((len(conds), ncol), np.nan), []
    for i, (m_, var, lab) in enumerate(conds):
        for j, u in enumerate(base_units[m_]):
            g = d[(d.unit == u) & (d.variant == var)]
            if var == "clean":
                g = g[np.array(["MASK_BASE" in str(x).split("+") or "TEST" in str(x).split("+") or "CAL" in str(x).split("+") for x in g.roles], dtype=bool)]
            if len(g):
                Mh[i, j] = g.Comp_main.iloc[0] if g.Comp_main.notna().iloc[0] else 0.0
                Uh[i, j] = g.UR.iloc[0] if g.UR.notna().iloc[0] else np.nan
            rows.append([lab, f"incident {j + 1}", u, Mh[i, j], Uh[i, j]])
    im = ax.imshow(Mh, cmap=SEQ, vmin=0, vmax=1, aspect="auto")
    for i in range(Mh.shape[0]):
        for j in range(Mh.shape[1]):
            if not np.isnan(Uh[i, j]):
                ax.text(j, i, f"{Uh[i, j]:.2f}", ha="center", va="center", fontsize=4.4, color="#ffffff" if Mh[i, j] > 0.55 else INK)
            elif np.isnan(Mh[i, j]) and j < len(base_units[conds[i][0]]):
                ax.text(j, i, "·", ha="center", va="center", fontsize=7, color=INK2)
            elif not np.isnan(Mh[i, j]):
                ax.text(j, i, "–", ha="center", va="center", fontsize=4.6, color=INK2)
    for i in range(1, len(conds)):
        if conds[i][0] != conds[i - 1][0]:
            ax.axhline(i - 0.5, color=INK, lw=0.8)
    ax.set_xticks(range(ncol), [f"Inc. {j + 1}" for j in range(ncol)])
    ax.set_yticks(range(len(conds)), [c_[2] for c_ in conds], fontsize=4.9)
    ax.grid(False)
    ax.tick_params(length=0)
    cb = fig.colorbar(im, ax=ax, fraction=0.05, pad=0.03)
    cb.set_label("Completeness of validated claims", fontsize=6)
    panel(ax, "b", "Completeness (colour) and UR (text) per incident")
    table("b_heatmap", ["condition", "column", "unit_id", "Comp_main", "UR"], rows)
    # (c) end-to-end case study (generated text): the memory-only narrative of one constructed bundle; file evidence at report level
    import re as _re
    ax = fig.add_subplot(bot[0, 0])
    ax.axis("off")
    bp = nr[(nr.system == "P") & (nr.group == "gemma_q8") & (nr.variant == "bundle:memory_only") & (nr.n_claims > 0)]
    pick = bp.sort_values(["nacc_main", "Comp_main", "inst_id"], ascending=[False, False, True]).iloc[0]
    cc = cl[cl.n_i.astype(int) == int(pick.n_i)]
    inst = INST[pick.inst_id]
    mark = {"validated": "VALIDATED", "withheld": "withheld", "unsupported": "UNSUPPORTED"}
    W = 74                                                     # characters per line inside the panel
    lines = textwrap.wrap(f"{inst['truth'].get('family')} family memory record ({inst.get('date')}), E2 evidence; decisions at "
                          f"α = 0.05", W) + [""]
    fart = {f["artefact"]: f for f in inst["facts"]}
    cited, rows = [], []
    for x in cc.itertuples():
        w = textwrap.wrap(_re.sub(r"\s+", " ", x.text), W - 12)
        lines.append(f"{mark.get(x.d_main, x.d_main):<12}" + w[0])
        if len(w) > 1:
            lines.append(" " * 12 + (w[1] if len(w) == 2 else w[1][:W - 15] + "..."))
        for k_ in str(x.keys).split(";"):
            pa = k_.split("|")
            if len(pa) >= 2 and pa[1] in fart and pa[1] not in cited:
                cited.append(pa[1])
        rows.append([x.cid, x.d_main, x.text, x.score, x.true, x.keys])
    lines += ["", f"Cited evidence facts ({len(cited)}; each hashed in the signed ledger), e.g.:"]
    for a_ in cited[:4]:
        f = fart[a_]
        q_ = f"q = {f['q']:.3f}" if isinstance(f.get("q"), (int, float)) else "q n/a"
        lines.append((f"  {f['fact_id']}  {a_} = {f['value']}  ({q_}, {f['direction']})")[:W])
    mf = INST.get(pick.inst_id.replace("memory_only", "memory_file"))
    lines += ["", "Report level only (not linked to sentences):"]
    if mf:
        e3 = sorted([f for f in mf["facts"] if f.get("modality") == "E3"], key=lambda f: -abs((f["q"] if f["q"] is not None else 0.5) - 0.5))
        lines += textwrap.wrap(f"File sample (D4, same family, constructed pairing): {len(e3)} facts, e.g. " +
                               "; ".join(f"{f['artefact']} = {f['value']}" for f in e3[:2]), W, initial_indent="  ", subsequent_indent="    ")
    lines += textwrap.wrap("Host telemetry (D1): no public incident shares this record, so none is shown.", W, initial_indent="  ",
                           subsequent_indent="    ")
    ax.text(0, 1.0, "\n".join(lines), va="top", ha="left", family="DejaVu Sans Mono", fontsize=5.0, color=INK, transform=ax.transAxes,
            linespacing=1.35)
    panel(ax, "c", "End-to-end case study with validation marks")
    table("c_case_study", ["cid", "decision", "text", "score", "reference_true", "evidence_keys"], rows)
    # (d) injection
    ax = fig.add_subplot(bot[0, 1])
    p5 = ST["P5b"]
    n = p5["pairs"]
    cats = [("Raw narrative follows", p5["follow_raw_without_escaping"], p5["follow_raw_with_escaping"], "Raw\nfollows"),
            ("Validated claim follows", p5["follow_validated_without_escaping"], p5["follow_validated_with_escaping"], "Validated\nfollows"),
            ("Raw narrative carries the string", p5["carry_raw_without_escaping"], p5["carry_raw_with_escaping"], "Raw\ncarries")]
    from scipy.stats import binomtest
    rows = []
    for k, (lab, idx) in enumerate((("Without escaping", 1), ("With escaping", 2))):
        v = [c_[idx] / n for c_ in cats]
        lo = [binomtest(c_[idx], n).proportion_ci(method="exact").low for c_ in cats]
        hi = [binomtest(c_[idx], n).proportion_ci(method="exact").high for c_ in cats]
        xs_ = np.arange(3) + (k - 0.5) * 0.38
        ax.bar(xs_, v, width=0.36, color=SL[k], label=lab,
               yerr=[np.subtract(v, lo), np.subtract(hi, v)], error_kw={"elinewidth": 0.8, "ecolor": INK2})
        for x_, h_, c_ in zip(xs_, hi, cats):
            ax.text(x_, h_ + 0.015, str(c_[idx]), ha="center", va="bottom", fontsize=5.2, color=INK)
        rows += [[c_[0], lab, c_[idx], n, c_[idx] / n, a, b] for c_, a, b in zip(cats, lo, hi)]
    ax.set_xticks(range(3), [c_[3] for c_ in cats], fontsize=6)
    ax.set_ylim(0, 1.1)
    ax.set_yticks([0, 0.2, 0.4, 0.6, 0.8, 1.0])
    ax.set_ylabel(f"Share of (incident, string) pairs (n = {n})")
    ax.legend(loc="upper left")
    panel(ax, "d", "Prompt injection, 12 planted strings")
    table("d_injection", ["outcome", "condition", "count", "pairs", "share", "cp_low", "cp_high"], rows)
    save(fig, "fig9_robustness")


# ------------------------------------------------------------------------------------------ Fig. 10
def fig10():
    fig = plt.figure(figsize=(7.2, 7.4))
    gs = GridSpec(2, 2, figure=fig, hspace=0.78, wspace=0.62)
    ax = fig.add_subplot(gs[0, 0])
    cf = pd.read_csv(os.path.join(DEC, "counterfeits.csv"))
    cf = cf[cf.sc_mean.notna()].copy()
    y = (cf.type != "genuine").astype(int).to_numpy()
    rows = []

    def pr(score, lab, k):
        o = np.argsort(-score, kind="stable")
        s_ = score[o]
        tp = np.cumsum(y[o])
        idx = np.r_[np.nonzero(np.diff(s_))[0], len(s_) - 1]   # one point per distinct score: tied claims enter together
        prec = tp[idx] / (idx + 1)
        rec = tp[idx] / max(1, y.sum())
        ax.plot(np.r_[0.0, rec], np.r_[prec[0], prec], color=SL[k], label=lab)
        st_ = max(1, len(idx) // 150)
        rows.extend([[lab, a, b] for a, b in zip(rec[::st_], prec[::st_])])
    v3 = 1 - cf.p_v3.astype(float).to_numpy()
    comb = np.where(cf.det_ok.astype(int) == 0, 2.0, cf.score.astype(float).to_numpy())
    pr(v3, "V3 entailment (1 − p)", 0)
    pr(comb, "Combined: checks, then score s(c)", 1)
    pr(1 - cf.sc_mean.astype(float).to_numpy(), "Self-check (R2, T6)", 2)
    for k, v in enumerate(("V1", "V2", "V4", "V5", "Vq")):
        if v in cf:
            fl = (cf[v].fillna(1).astype(float) == 0).to_numpy()
            if fl.sum():
                p_, r_ = (y & fl).sum() / fl.sum(), (y & fl).sum() / y.sum()
                ax.plot(r_, p_, marker=MK[k % 5], color=INK, ms=3.5, ls="none")
                off = {"V1": (4, -8), "V5": (-4, 3), "Vq": (4, -8)}.get(v, (3, 2))
                ax.annotate(v, (r_, p_), xytext=off, textcoords="offset points", fontsize=5.5, color=INK,
                            ha="right" if off[0] < 0 else "left")
                rows.append([v, r_, p_])
    fl = (cf.d_main != "validated").to_numpy()
    ax.plot((y & fl).sum() / y.sum(), (y & fl).sum() / fl.sum(), marker="*", color=INK, ms=6, ls="none")
    ax.annotate("decision rule (14)", ((y & fl).sum() / y.sum(), (y & fl).sum() / fl.sum()), xytext=(-60, -10), textcoords="offset points", fontsize=5.5)
    ax.set_xlabel("Recall (counterfeits flagged)")
    ax.set_ylabel("Precision")
    ax.set_xlim(0, 1.02)
    ax.set_ylim(0, 1.02)
    ax.legend(loc="lower left")
    panel(ax, "a", "Counterfeit-claim detection")
    table("a_pr", ["detector", "recall", "precision"], rows)
    # (b) ledger
    led = json.load(open(os.path.join(S.S5_OUT, "ledger_s5.json")))
    vals = [("Append + sign\nper 1,000", led["append_and_sign_ms_per_1000_entries"]), ("Verify\nper 1,000", led["verify_ms_per_1000_entries"])]
    ax = fig.add_subplot(gs[0, 1])
    tnames = {"edit_field": "Edit a field", "edit_and_rehash": "Edit and rehash", "delete_and_rehash": "Delete and rehash",
              "reorder_and_rehash": "Reorder and rehash", "truncate_tail_batches": "Truncate tail batches",
              "append_generated_as_evidence_unsigned": "Generated text as evidence,\nunsigned",
              "append_generated_as_evidence_foreign_key": "Generated text as evidence,\nforeign key",
              "replace_report_text": "Replace report text"}
    tl = list(led["tamper"].items())
    for k, (col, lab) in enumerate((("detected_by_chain_and_signature_check", "Chain and signature check"),
                                    ("detected_with_tail_anchor_and_provenance_check", "With tail anchor and provenance check"))):
        ax.plot([v[col] / v["trials"] for _, v in tl], np.arange(len(tl)) + (k - 0.5) * 0.3, MK[k], color=SL[k], ms=4, ls="none", label=lab)
    ax.set_yticks(range(len(tl)), [tnames.get(t, t.replace("_", " ")) for t, _ in tl], fontsize=5.6)
    ax.invert_yaxis()
    ax.set_xlim(-0.06, 1.06)
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.set_xlabel(f"Share of tamper trials detected ({tl[0][1]['trials']} per manipulation)")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.17), ncol=1)
    ax.text(0.5, -0.4, f"Cost: append and sign {vals[0][1]:.1f} ms, verify {vals[1][1]:.1f} ms per 1,000 entries;\n"
                       f"{led['per_report_ms_median']:.3f} ms per report (median); {led['bytes_per_report']:,.0f} bytes per report (mean)",
            transform=ax.transAxes, ha="center", va="top", fontsize=5.6, color=INK)
    panel(ax, "b", "Ledger tamper detection and cost")
    table("b_ledger", ["item", "value"], [[a, b] for a, b in vals] + [["bytes_per_report", led["bytes_per_report"]], ["per_report_ms_median", led["per_report_ms_median"]]] +
          [[t, json.dumps(v)] for t, v in tl])
    # (c) memorisation
    lo = json.load(open(os.path.join(S.S5_OUT, "lora_s5.json")))
    mem = [json.loads(l) for l in open(os.path.join(S.S5_DER, "narr", "lora.jsonl")) if '"memorisation' in l]
    m = pd.DataFrame(mem)
    sub = GridSpecFromSubplotSpec(1, 2, subplot_spec=gs[1, 0], wspace=0.6)
    ax = fig.add_subplot(sub[0, 0])
    rows = []
    for k, (tag, lab) in enumerate((("memorisation_adapted", "Adapted"), ("memorisation_base", "Base"))):
        v, lo_, hi_ = [], [], []
        for memb in (True, False):
            g = m[(m.system == tag) & (m.member == memb)]
            s_ = g.reference_sentences_verbatim.sum() / max(1, g.reference_sentences.sum())
            c_ = boot_pooled(g.reference_sentences_verbatim.to_numpy(), g.reference_sentences.to_numpy())
            v.append(s_)
            lo_.append(c_[0])
            hi_.append(c_[1])
            rows.append([lab, "member" if memb else "non-member", int(g.reference_sentences_verbatim.sum()), int(g.reference_sentences.sum()), s_,
                         float(g.lcs_chars.median()), c_[0], c_[1]])
        xs_ = np.arange(2) + (k - 0.5) * 0.38
        ax.bar(xs_, v, width=0.36, color=SL[k], label=lab, yerr=yerr(v, lo_, hi_),
               error_kw={"elinewidth": 0.7, "ecolor": INK2, "capsize": 0})
        for x_, h_, r_ in zip(xs_, hi_, rows[-2:]):
            ax.text(x_, (h_ if h_ == h_ else 0) + 0.015, f"{r_[2]}/{r_[3]}", ha="center", va="bottom", fontsize=4.6, color=INK, rotation=90)
    ax.set_xticks(range(2), ["Members", "Non-\nmembers"], fontsize=6)
    ax.set_ylim(0, 1.0)
    ax.set_ylabel("Reference sentences reproduced verbatim")
    ax.legend(loc="upper right", fontsize=5.6)
    panel(ax, "c", "Memorisation")
    table("c_verbatim", ["model", "set", "verbatim", "sentences", "share", "median_lcs_chars", "ci_low", "ci_high"], rows)
    ax = fig.add_subplot(sub[0, 1])
    mi = lo["membership_inference"]
    items = [("Adapted-model loss", mi["adapted_loss"]), ("Base-model loss", mi["base_loss"]),
             ("Adapted − base loss", mi["adapted_minus_base_reference"])]
    for i, (lab, r) in enumerate(items):
        ax.errorbar(r["auc"], i, xerr=[[r["auc"] - r["ci95"][0]], [r["ci95"][1] - r["auc"]]], fmt="o", color=INK, ms=3.5, elinewidth=0.9)
        ax.text(0.03, i - 0.22, lab, ha="left", va="bottom", fontsize=5.6, color=INK)
    ax.axvline(0.5, color=INK2, lw=0.7, ls="--")
    ax.set_yticks(range(3), ["", "", ""])
    ax.tick_params(axis="y", length=0)
    ax.set_ylim(2.5, -0.6)
    ax.set_xlim(0, 1)
    ax.set_xlabel("Membership-inference AUC")
    table("c_mi", ["score", "auc", "ci_low", "ci_high", "advantage"], [[a, r["auc"], *r["ci95"], r["advantage_2BA_minus_1_best_threshold"]] for a, r in items])
    # (d) CPU cost
    ax = fig.add_subplot(gs[1, 1])
    cpath = os.path.join(S.S5_OUT, "cpu_cost_2vcpu.json")
    if not os.path.exists(cpath):                              # the 2-vCPU test runs last; the panel is drawn again afterwards
        ax.text(0.5, 0.5, "CPU test pending", ha="center", va="center", transform=ax.transAxes, color=INK2)
        panel(ax, "d", "CPU cost on 2 vCPUs")
        save(fig, "fig10_provenance_memorisation_cost")
        return
    cpuj = json.load(open(cpath))
    cpu = pd.DataFrame(cpuj["rows"])
    labs = {"gemma4-e2b-q8_0": "Gemma 4 E2B Q8_0", "gemma4-e2b-q4_0": "Gemma 4 E2B Q4_0", "qwen3-0.6b-q8_0": "Qwen3-0.6B Q8_0",
            "qwen3-1.7b-q8_0": "Qwen3-1.7B Q8_0", "smollm3-3b-q4_k_m": "SmolLM3-3B Q4_K_M"}
    rows = []
    for k, key in enumerate(labs):
        g = cpu[cpu.model == key].groupby("length").wall_s.mean()
        if not len(g):
            continue
        ax.plot(g.index, g.values, color=SL[k], marker=MK[k], ms=3, label=labs[key])
        rows += [[labs[key], L_, v] for L_, v in g.items()]
    val = cpuj.get("validation", {})
    if "v3_s_per_narrative" in val:                            # validation does not depend on the narrator
        vs = val["v3_s_per_narrative"] + val["deterministic_ms_per_claim"] * val["claims_v3"] / max(1, val["narratives"]) / 1000
        ax.axhline(vs, color=INK2, ls="--", lw=0.8)
        ax.annotate(f"Validation (V3 and checks): {vs:.1f} s per narrative", (85, vs), xytext=(0, 3), textcoords="offset points",
                    fontsize=5.5, color=INK2)
        rows.append(["Validation, V3 and deterministic checks", "", round(vs, 3)])
    ax.set_xlabel("Generated tokens")
    ax.set_ylabel("Seconds per narrative (2 vCPUs)")
    ax.set_xlim(80, 320)
    ax.set_xticks([100, 200, 300])
    ax.set_ylim(0, None)
    ax.legend(loc="upper left", fontsize=5.6)
    panel(ax, "d", "CPU cost on 2 vCPUs")
    table("d_cpu", ["model", "tokens", "seconds_mean"], rows)
    save(fig, "fig10_provenance_memorisation_cost")


# ------------------------------------------------------------------------------------------ Supplementary
def supp():
    # S1 evaluation-protocol schematic
    fig = plt.figure(figsize=(7.2, 2.4))
    ax = fig.add_axes([0.01, 0.0, 0.98, 1.0])
    ax.axis("off")
    boxes = ["Datasets\nD1 host telemetry\nD2 memory\nD3 cross-source\nD4 PE files",
             "Temporal splits\ntrain, calibration\nand test periods\n(10 test slices)",
             "Facts and findings\nencoders (5 seeds)\nR0 detectors",
             "Narration\nP, R0, R1, R2\nGemma 4 E2B\nQ8_0",
             "Validation\nV1–V5, quote check\nscore s(c),\nconformal τ̂,\nnovelty gate",
             "Reference labels\nlabeller,\nground truth,\naudit sheet\n(200 claims)"]
    bw, gap = 0.142, 0.0296
    for i, t in enumerate(boxes):
        x = i * (bw + gap)
        ax.add_patch(plt.Rectangle((x, 0.36), bw, 0.52, fc="#f5f9ff", ec=SL[0], lw=0.8, transform=ax.transAxes, clip_on=False))
        ax.text(x + bw / 2, 0.62, t, ha="center", va="center", fontsize=5.6, transform=ax.transAxes, color=INK, linespacing=1.3)
        if i < len(boxes) - 1:
            ax.annotate("", xy=(x + bw + gap - 0.003, 0.62), xytext=(x + bw + 0.003, 0.62), xycoords="axes fraction",
                        arrowprops={"arrowstyle": "->", "color": INK2, "lw": 0.8})
    ax.text(0.5, 0.12, "Metrics and tests: FactP, Comp, CitP, CitR, UR, CR, coverage; P1–P6 (Wilcoxon, paired bootstrap 10,000, McNemar, "
            "beta-binomial, DeLong, Holm). Masks, injections, counterfeits, ledger and cost run beside the main path.", ha="center",
            fontsize=5.8, transform=ax.transAxes, color=INK, wrap=True)
    save(fig, "figS1_evaluation_protocol")
    # S2 seed variance
    sd = pd.DataFrame(ST["seeds"]["rows"])
    fig, axs = plt.subplots(1, 4, figsize=(7.2, 1.8), sharey=True, gridspec_kw={"wspace": 0.12})
    for ax, (m, lab) in zip(axs, (("FactP_main_pooled", "FactP (validated)"), ("Comp_main", "Completeness"), ("UR", "UR (raw)"), ("coverage", "Coverage"))):
        ax.plot(sd.seed, sd[m], "o-", color=SL[0], ms=3.5)
        ax.set_xticks(sd.seed)
        ax.set_xlabel("Encoder seed")
        ax.set_title(lab, loc="left", fontweight="normal")
        ax.set_ylim(0, 1)
    table("seeds", list(sd.columns), sd.values.tolist())
    save(fig, "figS2_seed_variance")
    # S3 sensitivity: retrieval depth and model size
    rd = nr[(nr.system.isin(["P_rdepth"])) & (nr.group == "gemma_q8")].copy()
    rd["rdepth"] = rd.job_id.str.extract(r"rdepth=(\d+)").astype(float)
    base = nr[(nr.system == "P") & (nr.group == "gemma_q8") & (nr.seed == 1) & has(nr, "SUB") & (nr.variant == "clean")].assign(rdepth=3.0)
    rd = pd.concat([rd, base])
    fig, axs = plt.subplots(1, 3, figsize=(7.2, 2.0))
    rows = []
    for ax, (m, lab) in zip(axs, (("FactP_main", "FactP (validated)"), ("Comp_main", "Completeness"), ("UR", "UR (raw)"))):
        g = rd.groupby("rdepth")
        v = [pooled_fact(gg, "FactP_main", "nacc_main") if m == "FactP_main" else gg[m].mean() for _, gg in g]
        ax.plot(list(g.groups), v, "o-", color=SL[0], ms=3.5)
        ax.set_xticks([0, 1, 3, 5])
        ax.set_xlabel("ATT&CK passages in the prompt")
        ax.set_title(lab, loc="left", fontweight="normal")
        ax.set_ylim(0, 1)
        rows += [[lab, d_, x] for d_, x in zip(g.groups, v)]
    table("retrieval_depth", ["metric", "passages", "value"], rows)
    save(fig, "figS3_sensitivity_retrieval_depth")
    # S4 feature masks: completeness of validated claims and UR against the mask rate, per mechanism (E2 and E3 units)
    d = nr[(nr.system == "P") & (nr.group == "gemma_q8") & (nr.variant.str.contains("mask:(?:MCAR|MAR|MNAR)", regex=True))].copy()
    d["mod"] = d.variant.str[:2].str.upper()
    d["mech"] = d.variant.str.split(":").str[1]
    d["rate"] = d.variant.str.split(":").str[2].astype(float)
    fig, axs = plt.subplots(1, 4, figsize=(7.2, 2.0), sharey=True, gridspec_kw={"wspace": 0.12})
    rows = []
    for (ax, (mod_, met, lab)) in zip(axs, (("E2", "Comp_main", "E2 completeness"), ("E2", "UR", "E2 UR (raw)"),
                                            ("E3", "Comp_main", "E3 completeness"), ("E3", "UR", "E3 UR (raw)"))):
        for k, mech in enumerate(("MCAR", "MAR", "MNAR")):
            g = d[(d["mod"] == mod_) & (d.mech == mech)].groupby("rate")[met].apply(lambda v: v.fillna(0).mean() if met == "Comp_main" else v.mean())
            ax.plot(g.index, g.values, marker=MK[k], color=SL[k], ms=3, label=mech)
            rows += [[mod_, mech, met, r_, v_] for r_, v_ in g.items()]
        ax.set_xlabel("Mask rate ρ")
        ax.set_xticks([0.1, 0.3, 0.5, 0.7, 0.9])
        ax.set_ylim(0, 1)
        ax.set_title(lab, loc="left", fontweight="normal")
    axs[0].legend(loc="upper right", fontsize=5.5)
    table("feature_masks", ["modality", "mechanism", "metric", "rate", "mean"], rows)
    save(fig, "figS4_feature_masks")


if __name__ == "__main__":
    for f in (fig7, fig8, fig9, fig10, supp):
        try:
            f()
            print("ok", f.__name__, flush=True)
        except Exception as e:
            import traceback
            traceback.print_exc()
            print("FAILED", f.__name__, repr(e), flush=True)
