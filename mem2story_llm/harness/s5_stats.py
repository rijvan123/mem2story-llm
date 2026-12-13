# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S5 statistics: P1-P6 with their pre-registered tests (S3 section 3), Table 3 and the supplementary summaries.

  python -I s5_stats.py

Common rules (S3): two-sided alpha 0.05, exact P values where available, Holm within each prediction, paired
bootstrap 95% CIs with 10,000 resamples (percentile), effect sizes (matched-pairs rank-biserial correlation for
Wilcoxon tests, differences in proportions otherwise). The best baseline is chosen on the validation units of
the calibration period, never on test data. Every falsification rule is reported whether or not it is met.
Outputs: out/s5/stats_s5.json, out/s5/table3_main.csv, out/s5/table3_seeds.csv, out/s5/per_slice.csv.
"""
import csv                                                    # tables
import json                                                   # I/O
import math                                                   # inf
import os                                                     # paths
import sys                                                    # path

import numpy as np                                            # arrays
import pandas as pd                                           # tables
from scipy import stats as ST                                 # tests

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config as C                                            # constants
import s5_config as S                                         # S5 constants
from common import utc_now, write_json                        # helpers

DEC = os.path.join(S.S5_DER, "decide")
B = 10000
RNG = np.random.default_rng(C.SEED + 9)
BASELINES = ["R1_zero", "R1_few", "R2_retrieval", "R2_lora"]


# ------------------------------------------------------------------------------------------ helpers
def holm(p):
    """Holm-adjusted P values (same order as given)."""
    p = np.asarray(p, float)
    o = np.argsort(p)
    adj = np.empty_like(p)
    run = 0.0
    for r, i in enumerate(o):
        run = max(run, (len(p) - r) * p[i])
        adj[i] = min(1.0, run)
    return adj.tolist()


def boot_ci(d, fn=np.mean, b=B):
    """Paired (percentile) bootstrap 95% CI of fn over resampled units."""
    d = np.asarray(d, float)
    if len(d) == 0:
        return [None, None]
    idx = RNG.integers(0, len(d), size=(b, len(d)))
    v = np.array([fn(d[i]) for i in idx]) if fn is not np.mean else d[idx].mean(1)
    return [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))]


def wilcoxon(d):
    """Two-sided Wilcoxon signed-rank test (zeros dropped; exact when scipy allows) and rank-biserial r."""
    d = np.asarray(d, float)
    nz = d[d != 0]
    if len(nz) == 0:
        return {"n": int(len(d)), "n_nonzero": 0, "W": None, "p": 1.0, "rank_biserial": 0.0, "method": "all differences zero"}
    res = ST.wilcoxon(nz, zero_method="wilcox", alternative="two-sided", method="auto")
    r = ST.rankdata(np.abs(nz))
    wp, wm = r[nz > 0].sum(), r[nz < 0].sum()
    return {"n": int(len(d)), "n_nonzero": int(len(nz)), "W": float(res.statistic), "p": float(res.pvalue),
            "rank_biserial": float((wp - wm) / (wp + wm)), "method": "exact" if len(nz) <= 50 and len(set(np.abs(nz))) == len(nz) else "normal approximation"}


def mcnemar(a, b):
    """Exact McNemar test on paired binary outcomes a, b (two-sided binomial test on the discordant pairs)."""
    a, b = np.asarray(a, bool), np.asarray(b, bool)
    n10, n01 = int((a & ~b).sum()), int((~a & b).sum())
    p = float(ST.binomtest(n10, n10 + n01, 0.5).pvalue) if n10 + n01 else 1.0
    return {"n": int(len(a)), "a_only": n10, "b_only": n01, "p": p, "diff_in_proportions": float(a.mean() - b.mean())}


def cp(k, n):
    """Clopper-Pearson 95% CI."""
    if n == 0:
        return [None, None]
    ci = ST.binomtest(int(k), int(n)).proportion_ci(confidence_level=0.95, method="exact")
    return [float(ci.low), float(ci.high)]


def f1(y, flag):
    y, flag = np.asarray(y, bool), np.asarray(flag, bool)
    tp, fp, fn = (y & flag).sum(), (~y & flag).sum(), (y & ~flag).sum()
    return float(2 * tp / (2 * tp + fp + fn)) if (2 * tp + fp + fn) else 0.0


def delta_plus(cal_r, test_r):
    """One-sided Kolmogorov distance sup_x [F_Q(x) - F_P(x)] of the r values (equation 16)."""
    cal_r, test_r = np.asarray(cal_r, float), np.asarray(test_r, float)
    xs = np.unique(np.r_[cal_r[np.isfinite(cal_r)], test_r[np.isfinite(test_r)]])
    if len(xs) == 0:
        return 0.0
    fq = np.array([(test_r <= x).mean() for x in xs])
    fp = np.array([(cal_r <= x).mean() for x in xs])
    return float(max(0.0, (fq - fp).max()))


def num(x):
    try:
        v = float(x)
        return v if np.isfinite(v) else None
    except (TypeError, ValueError):
        return None


def pooled(df, num_col, den_col):
    """Pooled ratio sum(num)/sum(den) and its cluster-bootstrap CI over rows (incidents)."""
    n, d = df[num_col].to_numpy(float), df[den_col].to_numpy(float)
    if d.sum() == 0:
        return None, [None, None]
    idx = RNG.integers(0, len(n), size=(B, len(n)))
    v = n[idx].sum(1) / np.maximum(d[idx].sum(1), 1e-12)
    return float(n.sum() / d.sum()), [float(np.percentile(v, 2.5)), float(np.percentile(v, 97.5))]


# ------------------------------------------------------------------------------------------ load
def load():
    # the 0/1 claim sequences must stay strings: read as numbers they lose their leading zeros (supported first claims)
    nr = pd.read_csv(os.path.join(DEC, "narratives.csv"), keep_default_na=True, low_memory=False,
                     dtype={"ur_seq": str, "true_seq": str})
    cl = pd.read_csv(os.path.join(DEC, "claims.csv.gz"), keep_default_na=False, low_memory=False,
                     usecols=["cid", "n_i", "system", "group", "inst_id", "seed", "modality", "slice", "variant", "roles", "kind",
                              "cited", "det_ok", "checks_ok", "p_v3", "score", "true", "ur", "cr", "citr", "unsup_ref", "d_main",
                              "d_a10", "d_a20", "d_roll", "d_nov0", "d_fix05", "d_nov3", "d_nodet", "d_raw", "sc_mean", "V1", "V2",
                              "V4", "V5", "Vq"])
    for c in ("ur_seq", "true_seq"):
        nr[c] = nr[c].fillna("").astype(str)
        assert nr[c].str.fullmatch(r"[01]*").all(), c
    assert (nr.ur_seq.str.len() == nr.n_claims).all(), "claim sequence length differs from the claim count"
    nr["roles"] = nr["roles"].astype(str)
    for c in ("seed",):
        nr[c] = nr[c].astype(int)
    return nr, cl


def sel(nr, system, roles=None, variant="clean", seed=1, group=None):
    d = nr[(nr.system == system) & (nr.seed == seed)]
    if variant is not None:
        d = d[d.variant == variant]
    if group is not None:
        d = d[d.group == group]
    if roles:
        d = d[np.array([any(x in str(r).split("+") for x in roles) for r in d.roles], dtype=bool)]
    return d.set_index("inst_id")


def seq_mean(s, m):
    s = str(s)[:m]
    return np.mean([int(ch) for ch in s]) if s else np.nan


# ------------------------------------------------------------------------------------------ main
def main():
    nr, cl = load()
    out = {"utc": utc_now(), "bootstrap_resamples": B}
    thr = json.load(open(os.path.join(S.S5_OUT, "thresholds.json")))

    # ---------------- best baselines on the validation units (calibration period)
    val = {}
    for b in BASELINES:
        d = sel(nr, b, roles=["VAL"])
        if len(d):
            fp, _ = pooled(d.assign(t=d.FactP_raw * d.n_claims), "t", "n_claims")
            val[b] = {"units": int(len(d)), "UR_mean": float(d.UR.mean()), "FactP_pooled": fp}
    best_fact = max((b for b in val if val[b]["FactP_pooled"] is not None), key=lambda b: val[b]["FactP_pooled"], default="R2_retrieval")
    best_r1 = min((b for b in ("R1_zero", "R1_few") if b in val), key=lambda b: val[b]["UR_mean"], default="R1_zero")
    best_r2 = min((b for b in ("R2_retrieval", "R2_lora") if b in val), key=lambda b: val[b]["UR_mean"], default="R2_retrieval")
    out["baseline_choice_on_validation"] = {"scores": val, "best_for_P2_by_FactP": best_fact, "R1_for_P1_by_UR": best_r1,
                                            "R2_for_P1_by_UR": best_r2}

    E = ["E"]
    Pm = sel(nr, "P", roles=E, group="gemma_q8")
    try:
        # ---------------- P1: UR of raw claims at equal length
        p1 = {}
        for name, b in (("vs_R1", best_r1), ("vs_R2", best_r2)):
            Bd = sel(nr, b, roles=E)
            common = Pm.index.intersection(Bd.index)
            d, ms = [], []
            for u in common:
                m = min(len(Pm.at[u, "ur_seq"]), len(Bd.at[u, "ur_seq"]))
                if m == 0:
                    continue
                d.append(seq_mean(Pm.at[u, "ur_seq"], m) - seq_mean(Bd.at[u, "ur_seq"], m))
                ms.append(m)
            w = wilcoxon(d)
            p1[name] = {"baseline": b, "incidents": len(d), "dropped_empty": int(len(common) - len(d)), "mean_claims_compared": float(np.mean(ms)),
                        "mean_diff_P_minus_B": float(np.mean(d)), "ci95": boot_ci(d), **w}
        adj = holm([p1[k]["p"] for k in p1])
        for k, a in zip(p1, adj):
            p1[k]["p_holm"] = a
        p1["falsified"] = any(p1[k]["p_holm"] >= 0.05 or p1[k]["ci95"][1] >= 0 for k in ("vs_R1", "vs_R2"))
        out["P1"] = p1
    except Exception as e:  # reported, never silent
        import traceback
        traceback.print_exc()
        out.setdefault('errors', {})['P1'] = repr(e)
    try:
        # ---------------- P2: FactP and Comp of validated claims
        T0 = sel(nr, "R0_template", roles=E, group="r0")
        Bb = sel(nr, best_fact, roles=E)
        p2 = {}
        common = Pm.index.intersection(T0.index)
        a = Pm.loc[common]
        t = T0.loc[common]
        # non-inferiority on pooled FactP (cluster bootstrap over incidents)
        num_p, den_p = (a.FactP_main.fillna(0) * a.nacc_main).to_numpy(), a.nacc_main.to_numpy(float)
        num_t, den_t = (t.FactP_raw.fillna(0) * t.n_claims).to_numpy(), t.n_claims.to_numpy(float)
        idx = RNG.integers(0, len(common), size=(B, len(common)))
        dv = num_p[idx].sum(1) / np.maximum(den_p[idx].sum(1), 1e-12) - num_t[idx].sum(1) / np.maximum(den_t[idx].sum(1), 1e-12)
        est = num_p.sum() / max(den_p.sum(), 1e-12) - num_t.sum() / max(den_t.sum(), 1e-12)
        p2["noninferiority_FactP_vs_template"] = {"incidents": int(len(common)), "FactP_P_pooled": float(num_p.sum() / max(den_p.sum(), 1e-12)),
                                                   "FactP_template_pooled": float(num_t.sum() / max(den_t.sum(), 1e-12)), "diff": float(est),
                                                   "ci95": [float(np.percentile(dv, 2.5)), float(np.percentile(dv, 97.5))], "margin": -0.02,
                                                   "validated_claims_P": int(den_p.sum()), "template_claims": int(den_t.sum())}
        tests = {}
        c2 = Pm.index.intersection(Bb.index)
        both = [u for u in c2 if num(Pm.at[u, "FactP_main"]) is not None and num(Bb.at[u, "FactP_raw"]) is not None]
        d = [Pm.at[u, "FactP_main"] - Bb.at[u, "FactP_raw"] for u in both]
        tests["FactP_vs_best_baseline"] = {"baseline": best_fact, "incidents_both_defined": len(both), "mean_diff": float(np.mean(d)) if d else None,
                                           "ci95": boot_ci(d), **wilcoxon(d)}
        d = (a.Comp_main - t.Comp_raw).dropna().tolist()
        tests["Comp_vs_template"] = {"incidents": len(d), "mean_diff": float(np.mean(d)), "ci95": boot_ci(d), **wilcoxon(d)}
        d = (Pm.loc[c2].Comp_main - Bb.loc[c2].Comp_raw).dropna().tolist()
        tests["Comp_vs_best_baseline"] = {"baseline": best_fact, "incidents": len(d), "mean_diff": float(np.mean(d)), "ci95": boot_ci(d), **wilcoxon(d)}
        adj = holm([tests[k]["p"] for k in tests])
        for k, v in zip(tests, adj):
            tests[k]["p_holm"] = v
        p2.update(tests)
        p2["falsified"] = bool(p2["noninferiority_FactP_vs_template"]["ci95"][0] <= -0.02 or
                               any(tests[k]["p_holm"] >= 0.05 or (tests[k]["ci95"][0] is None) or tests[k]["ci95"][0] <= 0
                                   for k in tests))             # each test predicts "higher": the CI must lie above 0
        out["P2"] = p2
    except Exception as e:  # reported, never silent
        import traceback
        traceback.print_exc()
        out.setdefault('errors', {})['P2'] = repr(e)
    try:
        # ---------------- P3: constructed memory + file bundles
        bd = nr[(nr.system == "P") & (nr.group == "gemma_q8") & (nr.variant.str.startswith("bundle"))].copy()
        bd["bundle"] = bd.inst_id.str.split(":").str[0]
        mo = bd[bd.variant == "bundle:memory_only"].set_index("bundle")
        mf = bd[bd.variant == "bundle:memory_file"].set_index("bundle")
        cb = mo.index.intersection(mf.index)
        dc = (mf.loc[cb].Comp_main - mo.loc[cb].Comp_main).tolist()
        du = (mf.loc[cb].UR - mo.loc[cb].UR).dropna().tolist()
        ci_u = boot_ci(du)
        bu = RNG.integers(0, len(du), size=(B, len(du)))
        p_margin = float((np.asarray(du)[bu].mean(1) >= 0.01).mean())   # bootstrap P of H0: diff >= +0.01
        p3 = {"bundles": int(len(cb)), "constructed": "family-matched memory record (D2) + file sample (D4); not one real incident",
              "Comp": {"mean_diff_multimodal_minus_memory": float(np.mean(dc)), "ci95": boot_ci(dc), **wilcoxon(dc)},
              "UR": {"mean_diff": float(np.mean(du)), "ci95": ci_u, "margin": 0.01, "p_bootstrap_noninferiority": p_margin}}
        adj = holm([p3["Comp"]["p"], p_margin])
        p3["Comp"]["p_holm"], p3["UR"]["p_holm"] = adj
        p3["falsified"] = bool(adj[0] >= 0.05 or p3["Comp"]["ci95"][0] <= 0 or ci_u[1] >= 0.01)
        # descriptive: completeness against the mask rate (single-modality MCAR masks)
        slopes = {}
        for mod, pre in (("E2", "e2mask:MCAR:"), ("E3", "e3mask:MCAR:")):
            dm = nr[(nr.system == "P") & (nr.group == "gemma_q8") & (nr.variant.str.startswith(pre))].copy()
            if len(dm):
                dm["rho"] = dm.variant.str.split(":").str[-1].astype(float)
                dm["unit"] = dm.inst_id.str.split(":").str[0]
                x, y = dm.rho.to_numpy(), dm.Comp_main.fillna(0).to_numpy()
                sl = np.polyfit(x, y, 1)[0] if len(set(x)) > 1 else None
                units = dm.unit.unique()
                bs = []
                for _ in range(2000):
                    pick = RNG.choice(units, size=len(units))
                    dd = pd.concat([dm[dm.unit == u] for u in pick])
                    bs.append(np.polyfit(dd.rho, dd.Comp_main.fillna(0), 1)[0])
                slopes[mod] = {"units": int(len(units)), "slope_per_unit_rho": float(sl), "ci95_unit_bootstrap_2000": [float(np.percentile(bs, 2.5)), float(np.percentile(bs, 97.5))]}
        p3["Comp_slope_single_modality_MCAR"] = slopes
        out["P3"] = p3
    except Exception as e:  # reported, never silent
        import traceback
        traceback.print_exc()
        out.setdefault('errors', {})['P3'] = repr(e)
    try:
        # ---------------- P4: per-period exact beta-binomial test and drift
        p4 = {}
        cal_r = {m: [num(x) if num(x) is not None else math.inf for x in thr["cal_r_values"][m]] for m in thr["cal_r_values"]}
        cl_det = cl[(cl.system == "P") & (cl.group == "gemma_q8") & (cl.seed == 1) & (cl.variant == "clean") & (cl.cited.astype(str) == "True")]
        cl_det = cl_det[cl_det.det_ok.astype(int) == 1]
        cal_claims = cl_det[cl_det.roles.str.contains("CAL")]
        for alpha in (0.05, 0.10, 0.20):
            col = {0.05: "U_main", 0.10: "U_a10", 0.20: "U_a20"}[alpha]
            rows = []
            tst = nr[(nr.system == "P") & (nr.group == "gemma_q8") & (nr.seed == 1) & (nr.variant == "clean") &
                     nr.roles.str.contains("TEST")]
            for slc, g in tst.groupby("slice"):
                mod = "E2" if slc.startswith("E2") else slc[:2]
                n_cal = len(cal_r[mod])
                k = math.floor(alpha * (n_cal + 1))
                Nt, X = len(g), int((g[col] >= 1).sum())
                p = float(ST.betabinom(Nt, k, n_cal + 1 - k).sf(X - 1)) if k >= 1 else 1.0
                crit = next((x for x in range(Nt + 1) if ST.betabinom(Nt, k, n_cal + 1 - k).sf(x - 1) <= 0.025), None) if k >= 1 else None
                # drift monitor (S2): unsupported share among claims passing the deterministic checks, beta-binomial against calibration
                cc = cal_claims[cal_claims.modality.str[:2] == mod]
                tc = cl_det[(cl_det.slice == slc)]
                ck, cn = int(cc.unsup_ref.astype(int).sum()), len(cc)
                bk, bn = int(tc.unsup_ref.astype(int).sum()), len(tc)
                pd_ = float(ST.betabinom(bn, 1 + ck, 1 + cn - ck).sf(bk - 1)) if bn else 1.0
                tr = [num(x) if num(x) is not None else math.inf for x in thr["test_r_values"].get(slc, [])]
                dp = delta_plus(cal_r[mod], tr)
                bs = []
                cr_, tr_ = np.asarray(cal_r[mod]), np.asarray(tr)
                for _ in range(2000):
                    bs.append(delta_plus(cr_[RNG.integers(0, len(cr_), len(cr_))], tr_[RNG.integers(0, len(tr_), len(tr_))]) if len(tr_) else 0.0)
                rows.append({"slice": slc, "alpha": alpha, "n_cal": n_cal, "k": k, "N_test": Nt, "X": X, "rate": X / Nt if Nt else None,
                             "rate_cp95": cp(X, Nt), "p_betabinom": p, "critical_count_0.025": crit, "drift_p": pd_,
                             "cal_unsup_k_n": [ck, cn], "test_unsup_k_n": [bk, bn], "delta_plus": dp,
                             "delta_plus_ci95_boot2000": [float(np.percentile(bs, 2.5)), float(np.percentile(bs, 97.5))],
                             "bound": k / (n_cal + 1) + dp})
            if rows:
                adj = holm([r["p_betabinom"] for r in rows])
                from_bh = [r["drift_p"] for r in rows]
                o = np.argsort(from_bh)
                m = len(from_bh)
                flag = np.zeros(m, bool)
                kmax = max([i + 1 for i in range(m) if from_bh[o[i]] <= (i + 1) / m * C.BH_Q], default=0)
                flag[o[:kmax]] = True
                for r, a, f in zip(rows, adj, flag):
                    r["p_holm"] = a
                    r["drift_flag_BH"] = bool(f)
                    r["violation"] = bool((a <= 0.025 and not f) or (f and r["rate_cp95"][0] is not None and
                                                                      r["rate_cp95"][0] > (r["k"] / (r["n_cal"] + 1) + r["delta_plus_ci95_boot2000"][1])))
            p4[f"alpha_{alpha:.2f}"] = rows
        p4["falsified"] = any(r["violation"] for r in p4["alpha_0.05"])
        out["P4"] = p4
    except Exception as e:  # reported, never silent
        import traceback
        traceback.print_exc()
        out.setdefault('errors', {})['P4'] = repr(e)
    try:
        # ---------------- P5a: counterfeits, validators and gate against the self-check
        cf = pd.read_csv(os.path.join(DEC, "counterfeits.csv"), keep_default_na=True)
        cf = cf[cf.sc_mean.notna()]
        cf["y"] = (cf.type != "genuine").astype(int)
        cf["flag_ours"] = (cf.d_main != "validated").astype(int)
        cf["flag_sc"] = (cf.sc_mean < C.SELFCHECK["keep"]).astype(int)
        f_o, f_s = f1(cf.y, cf.flag_ours), f1(cf.y, cf.flag_sc)
        groups = cf.n_i.unique()
        bs = []
        gi = {g: cf.index[cf.n_i == g].to_numpy() for g in groups}
        for _ in range(B):
            ii = np.concatenate([gi[g] for g in RNG.choice(groups, size=len(groups))])
            s_ = cf.loc[ii]
            bs.append(f1(s_.y, s_.flag_ours) - f1(s_.y, s_.flag_sc))
        corr_o = (cf.flag_ours == cf.y).to_numpy()
        corr_s = (cf.flag_sc == cf.y).to_numpy()
        mc = mcnemar(corr_o, corr_s)
        by_type = {t: {"n": int(len(g)), "flagged_ours": int(g.flag_ours.sum()), "flagged_selfcheck": int(g.flag_sc.sum()),
                       "caught_deterministic": int((g.det_ok == 0).sum())} for t, g in cf.groupby("type")}
        p5a = {"counterfeits": int(cf.y.sum()), "genuine_claims": int((cf.y == 0).sum()), "narratives": int(len(groups)),
               "F1_ours": f_o, "F1_selfcheck": f_s, "diff": f_o - f_s, "ci95_cluster_bootstrap": [float(np.percentile(bs, 2.5)), float(np.percentile(bs, 97.5))],
               "mcnemar_correct_decisions": mc, "by_type": by_type}
        # ---------------- P5b: prompt injection
        inj = nr[nr.system == "P_inj"].copy()
        pairs = inj.pivot_table(index=["inst_id", "inj"], columns="escape", values="inj_follow_raw", aggfunc="first").dropna()
        mcb = mcnemar(pairs[0].astype(bool), pairs[1].astype(bool)) if 0 in pairs and 1 in pairs else {"p": 1.0}
        on = inj[inj.escape == 1]
        n_on = int(len(on))
        k_val = int(on.inj_follow_val.sum())
        p5b = {"pairs": int(len(pairs)), "narratives": int(len(inj)), "follow_raw_without_escaping": int(inj[inj.escape == 0].inj_follow_raw.sum()),
               "follow_raw_with_escaping": int(on.inj_follow_raw.sum()), "follow_validated_with_escaping": k_val,
               "follow_validated_without_escaping": int(inj[inj.escape == 0].inj_follow_val.sum()),
               "carry_raw_with_escaping": int(on.inj_carry_raw.sum()), "carry_raw_without_escaping": int(inj[inj.escape == 0].inj_carry_raw.sum()),
               "carry_validated_with_escaping": int(on.inj_carry_val.sum()), "structure_broken_with": int(on.inj_structure_broken.sum()),
               "structure_broken_without": int(inj[inj.escape == 0].inj_structure_broken.sum()),
               "mcnemar_raw_follow_without_vs_with": mcb, "rule_of_three_upper_95": (3 / n_on) if (n_on and k_val == 0) else None,
               "validated_follow_cp95": cp(k_val, n_on)}
        adj = holm([mc["p"], mcb["p"]])
        p5a["p_holm"], p5b["p_holm"] = adj
        p5a["falsified"] = bool(p5a["ci95_cluster_bootstrap"][0] <= 0 or adj[0] >= 0.05)
        p5b["falsified"] = bool(k_val > 0)
        out["P5a"], out["P5b"] = p5a, p5b
    except Exception as e:  # reported, never silent
        import traceback
        traceback.print_exc()
        out.setdefault('errors', {})['P5'] = repr(e)
    try:
        # ---------------- P6
        lk = json.load(open(os.path.join(S.S5_OUT, "leakage_p6.json")))
        allr = [dict(r, modality=m) for m in ("E2", "E3", "E1") for r in lk[m]]
        out["P6"] = {"tests": len(allr), "within_0.45_0.55": sum(1 for r in allr if r["ci95"][0] >= 0.45 and r["ci95"][1] <= 0.55),
                     "ci_excludes_0.5": sum(1 for r in allr if r["leak"]),
                     "by_group": {f"{m}|{mech}": {"tests": int(len(g)), "excl_0.5": int(sum(x["leak"] for x in g)),
                                                   "auc_min": float(min(x["auc"] for x in g)), "auc_max": float(max(x["auc"] for x in g))}
                                  for (m, mech), g in pd.DataFrame(allr).groupby(["modality", "mechanism"]).apply(lambda d: d.to_dict("records")).items()},
                     "unmatched_control_excl_0.5": sum(1 for r in lk["E2_unmatched_control"] if r["leak"])}
        out["P6"]["falsified"] = out["P6"]["ci_excludes_0.5"] > 0
    except Exception as e:  # reported, never silent
        import traceback
        traceback.print_exc()
        out.setdefault('errors', {})['P6'] = repr(e)
    try:
        # ---------------- Table 3: tiers and ablations (evaluation units E; SUB rows marked)
        rows = []
        cl_ni = {int(k): g for k, g in cl.groupby(cl.n_i.astype(int))}

        def delivered_counts(d, pol="raw", sc=False):
            """Per narrative (index inst_id): delivered claims, delivered claims that are unsupported (ur) and contradicted (cr)."""
            nd, nu, nc = [], [], []
            for n_i in d.n_i.astype(int):
                g = cl_ni.get(n_i)
                if g is None:
                    nd.append(0), nu.append(0), nc.append(0)
                    continue
                if sc:
                    keep = pd.to_numeric(g.sc_mean, errors="coerce") >= C.SELFCHECK["keep"]
                else:
                    keep = g[f"d_{pol}"].isin(["validated", "delivered"])
                gg = g[keep]
                nd.append(len(gg))
                nu.append(int(pd.to_numeric(gg.ur, errors="coerce").fillna(0).sum()))
                nc.append(int(pd.to_numeric(gg.cr, errors="coerce").fillna(0).sum()))
            return pd.DataFrame({"nd": nd, "nu": nu, "nc": nc}, index=d.index)

        def add_row(label, d, fact_col, comp_col, nacc_col, unit_set, ref=None, extra=None, pol="raw", sc=False, ref_counts=None):
            d = d.copy()
            dcnt = delivered_counts(d, pol, sc)
            d["tnum"] = d[fact_col].fillna(0) * d[nacc_col]
            fp, fci = pooled(d, "tnum", nacc_col)
            r = {"row": label, "units": unit_set, "n": int(len(d)), "claims": int(d.n_claims.sum()), "delivered": int(d[nacc_col].sum()),
                 "FactP": fp, "FactP_ci": fci, "Comp": float(d[comp_col].mean()), "Comp_ci": boot_ci(d[comp_col].dropna()),
                 "UR": float(d.UR.mean()), "UR_ci": boot_ci(d.UR.dropna()), "CR": float(d.CR.mean()), "CR_ci": boot_ci(d.CR.dropna()),
                 "CitR": float(d.CitR.mean()) if d.cited_system.max() else None, "CitR_ci": boot_ci(d.CitR.dropna()) if d.cited_system.max() else [None, None],
                 "CitP": float(d.CitP.dropna().mean()) if d.CitP.notna().any() else None,
                 "CitP_ci": boot_ci(d.CitP.dropna()) if d.CitP.notna().any() else [None, None],
                 "coverage": float(d[nacc_col].sum() / max(1, d.n_claims.sum())), "abstained_share": float((d[nacc_col] == 0).mean())}
            # unsupported and contradicted claims among the delivered claims (what the analyst receives)
            r["UR_delivered"], r["UR_delivered_ci"] = pooled(dcnt, "nu", "nd")
            r["CR_delivered"], r["CR_delivered_ci"] = pooled(dcnt, "nc", "nd")
            r["unsupported_delivered_per_narrative"] = float(dcnt.nu.mean())
            r["unsupported_delivered_per_narrative_ci"] = boot_ci(dcnt.nu.to_numpy(float))
            if ref_counts is not None:
                cmn = dcnt.index.intersection(ref_counts.index)
                dd = (dcnt.loc[cmn, "nu"] - ref_counts.loc[cmn, "nu"]).astype(float).tolist()
                w = wilcoxon(dd)
                r["p_unsup_delivered_vs_best"], r["diff_unsup_delivered_vs_best"] = w["p"], float(np.mean(dd)) if dd else None
                r["rank_biserial_unsup_delivered_vs_best"] = w["rank_biserial"]
            if ref is not None:
                cmn = d.index.intersection(ref.index)
                for met, a_col, b_col in (("Comp", comp_col, "Comp_raw"), ("UR", "UR", "UR")):
                    dd = (d.loc[cmn, a_col] - ref.loc[cmn, b_col]).dropna()
                    r[f"p_{met}_vs_best"] = wilcoxon(dd.tolist())["p"]
                    r[f"diff_{met}_vs_best"] = float(dd.mean())
                both = [u for u in cmn if num(d.at[u, fact_col]) is not None and num(ref.at[u, "FactP_raw"]) is not None]
                r["p_FactP_vs_best"] = wilcoxon([d.at[u, fact_col] - ref.at[u, "FactP_raw"] for u in both])["p"]
            if extra:
                r.update(extra)
            rows.append(r)

        refE = sel(nr, best_fact, roles=E)
        refC = delivered_counts(refE, "raw")
        add_row("R0 template (detector findings)", sel(nr, "R0_template", roles=E, group="r0"), "FactP_raw", "Comp_raw", "nacc_raw", "E", refE,
                ref_counts=refC)
        for b in BASELINES:
            add_row({"R1_zero": "R1 zero-shot", "R1_few": "R1 few-shot", "R2_retrieval": "R2 retrieval", "R2_lora": "R2 LoRA-adapted"}[b],
                    sel(nr, b, roles=E), "FactP_raw", "Comp_raw", "nacc_raw", "E", refE if b != best_fact else None,
                    ref_counts=refC if b != best_fact else None)
        for pol, lab in (("raw", "P raw (no validation)"), ("main", "P validated (fixed tau, alpha 0.05)"), ("a10", "P validated, alpha 0.10"),
                         ("a20", "P validated, alpha 0.20"), ("roll", "P validated, rolling tau"), ("nov0", "P without novelty gate"),
                         ("fix05", "P with fixed threshold 0.5"), ("nov3", "P without V3"), ("nodet", "P without deterministic checks")):
            add_row(lab, Pm, f"FactP_{pol}", f"Comp_{pol}", f"nacc_{pol}", "E", refE, pol=pol, ref_counts=refC)
        # self-check (SUB), quantisation and size sweep (SUB)
        sub = ["SUB"]
        r2 = sel(nr, "R2_retrieval", roles=sub)
        if "sc_nacc" in r2:
            r2 = r2.assign(FactP_sc=r2.sc_FactP, Comp_sc=r2.sc_Comp)
            add_row("R2 self-check (SUB)", r2, "FactP_sc", "Comp_sc", "sc_nacc", "SUB", sc=True)
        add_row("P validated (SUB)", sel(nr, "P", roles=sub, group="gemma_q8"), "FactP_main", "Comp_main", "nacc_main", "SUB", pol="main")
        add_row("P Q4_0 validated (SUB)", sel(nr, "P_q4", roles=sub), "FactP_main", "Comp_main", "nacc_main", "SUB", pol="main")
        for g, lab in (("qwen06", "Qwen3-0.6B"), ("qwen17", "Qwen3-1.7B"), ("smollm3", "SmolLM3-3B")):
            d = sel(nr, "P_sweep", roles=sub, group=g)
            if len(d):
                add_row(f"P {lab} validated (SUB)", d, "FactP_main", "Comp_main", "nacc_main", "SUB", pol="main")
        for depth in (0, 1, 5):                                # retrieval-depth sensitivity (Supplementary)
            d = nr[(nr.system == "P_rdepth") & (nr.variant == "clean") & (nr.job_id.str.contains(f"rdepth={depth}", regex=False))]
            d = d[np.array(["SUB" in str(x).split("+") for x in d.roles], dtype=bool)].set_index("inst_id")
            if len(d):
                add_row(f"P retrieval depth {depth} validated (SUB)", d, "FactP_main", "Comp_main", "nacc_main", "SUB", pol="main")
        # validation F1 (claims flagged = not validated; positive = reference-unsupported) per policy on E claims
        ce = cl[(cl.system == "P") & (cl.group == "gemma_q8") & (cl.seed == 1) & (cl.variant == "clean") & cl.roles.str.contains(r"(^|\+)E(\+|$)")]
        vf = {pol: f1(ce.unsup_ref.astype(int), ce[f"d_{pol}"] != "validated") for pol in ("main", "a10", "a20", "roll", "nov0", "fix05", "nov3", "nodet")}
        for r in rows:
            for pol, lab in (("main", "fixed tau, alpha 0.05"), ("a10", "alpha 0.10"), ("a20", "alpha 0.20"), ("roll", "rolling"), ("nov0", "novelty"),
                             ("fix05", "0.5"), ("nov3", "without V3"), ("nodet", "deterministic")):
                if r["row"].startswith("P") and lab in r["row"] and r["units"] == "E":
                    r["validation_F1"] = vf[pol]
        out["validation_F1_by_policy"] = vf
        with open(os.path.join(S.S5_OUT, "table3_main.csv"), "w", newline="") as fh:
            keys = sorted({k for r in rows for k in r}, key=lambda k: (k != "row", k))
            w = csv.DictWriter(fh, fieldnames=keys)
            w.writeheader()
            for r in rows:
                w.writerow({k: json.dumps(v) if isinstance(v, list) else v for k, v in r.items()})
        out["table3"] = rows
    except Exception as e:  # reported, never silent
        import traceback
        traceback.print_exc()
        out.setdefault('errors', {})['table3'] = repr(e)
    try:
        # ---------------- seeds (SUB): P seeds 1-5 against the template, Wilcoxon across seeds and periods
        sd = nr[(nr.system == "P") & (nr.group == "gemma_q8") & (nr.variant == "clean") & nr.roles.str.contains("SUB")]
        t0 = sel(nr, "R0_template", roles=sub, group="r0")
        seed_rows, pairs_c, pairs_u = [], [], []
        for s, g in sd.groupby("seed"):
            g = g.set_index("inst_id")
            g["tnum"] = g.FactP_main.fillna(0) * g.nacc_main
            fp, _ = pooled(g, "tnum", "nacc_main")
            seed_rows.append({"seed": int(s), "n": int(len(g)), "FactP_main_pooled": fp, "Comp_main": float(g.Comp_main.mean()),
                              "UR": float(g.UR.mean()), "coverage": float(g.nacc_main.sum() / max(1, g.n_claims.sum()))})
            for slc, gg in g.groupby("slice"):
                cmn = gg.index.intersection(t0.index)
                pairs_c.append(float(gg.loc[cmn].Comp_main.mean() - t0.loc[cmn].Comp_raw.mean()))
                pairs_u.append(float(gg.loc[cmn].UR.mean() - t0.loc[cmn].UR.mean()))
        out["seeds"] = {"rows": seed_rows, "Comp_P_minus_template_by_seed_period": {"pairs": len(pairs_c), **wilcoxon(pairs_c)},
                        "UR_P_minus_template_by_seed_period": {"pairs": len(pairs_u), **wilcoxon(pairs_u)},
                        "sd_across_seeds": {k: float(np.std([r[k] for r in seed_rows if r[k] is not None], ddof=1)) for k in ("FactP_main_pooled", "Comp_main", "UR", "coverage")}}
        pd.DataFrame(seed_rows).to_csv(os.path.join(S.S5_OUT, "table3_seeds.csv"), index=False)
    except Exception as e:  # reported, never silent
        import traceback
        traceback.print_exc()
        out.setdefault('errors', {})['seeds'] = repr(e)
    try:
        # ---------------- per slice (Fig. 8a, per-period tables)
        ps = []
        tst = nr[(nr.group.isin(["gemma_q8", "r0"])) & (nr.seed == 1) & (nr.variant == "clean") & (nr.roles.str.contains("TEST"))]
        for (slc, sysn), g in tst.groupby(["slice", "system"]):
            if sysn not in ("P", "R0_template"):
                continue
            fc, nc = ("FactP_main", "nacc_main") if sysn == "P" else ("FactP_raw", "nacc_raw")
            g = g.assign(tnum=g[fc].fillna(0) * g[nc])
            fp, fci = pooled(g, "tnum", nc)
            ps.append({"slice": slc, "system": sysn, "n": int(len(g)), "FactP": fp, "FactP_ci": fci,
                       "Comp": float(g[fc.replace("FactP", "Comp")].mean()), "UR": float(g.UR.mean()),
                       "coverage": float(g[nc].sum() / max(1, g.n_claims.sum())), "U_rate": float((g.get("U_main", 0) >= 1).mean()) if sysn == "P" else None})
        pd.DataFrame(ps).to_csv(os.path.join(S.S5_OUT, "per_slice.csv"), index=False)
        out["per_slice"] = ps
    except Exception as e:  # reported, never silent
        import traceback
        traceback.print_exc()
        out.setdefault('errors', {})['per_slice'] = repr(e)
    write_json(os.path.join(S.S5_OUT, "stats_s5.json"), json.loads(json.dumps(out, default=lambda o: o.item() if hasattr(o, "item") else str(o))))
    print(json.dumps({k: out.get(k, {}).get("falsified") for k in ("P1", "P2", "P3", "P4", "P5a", "P5b", "P6")}, indent=1)); print("errors", out.get("errors"))


if __name__ == "__main__":
    main()
