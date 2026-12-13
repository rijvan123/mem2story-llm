# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S6 statistics: the reproduced published methods against the proposed framework on the evaluation units (E).

  python -I s6_stats.py      # -> out/s6/stats_s6.json, out/s6/table4_measured.csv

Same estimators as S5 (s5_stats.py): pooled FactP of delivered claims with a cluster bootstrap over incidents,
mean Comp and UR with percentile bootstrap CIs (10,000 resamples), unsupported delivered claims per narrative;
paired two-sided Wilcoxon signed-rank tests against the proposed framework (validated, fixed tau, alpha 0.05)
on the units both systems narrated, Holm-adjusted over the testable comparisons (at most 4 methods x 3 metrics).
"""
import json                                                   # outputs
import os                                                     # paths
import sys                                                    # module path

import numpy as np                                            # arrays
import pandas as pd                                           # tables

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config as C                                            # constants
import s5_config as S                                         # S5 paths
import s5_stats as T5                                         # holm, wilcoxon, boot_ci, cp (S5 estimators)
from common import utc_now                                    # time stamps

T5.RNG = np.random.default_rng(C.SEED + 6)                    # S6 resamples, independent of the S5 stream
RNG = np.random.default_rng(C.SEED + 61)
B = T5.B
S6_OUT = os.path.join(C.ROOT, "out", "s6")
DEC6 = os.path.join(C.ROOT, "derived", "s6", "decide")
DEC5 = os.path.join(S.S5_DER, "decide")
NAMES = {"P": "Proposed framework (validated, alpha 0.05)", "SC_selfcheck": "SelfCheckGPT-style self-check",
         "M_alce": "ALCE-style cited generation", "M_conf": "Conformal factuality (self-reported confidence)",
         "M_volgpt": "volGPT-style Volatility triage (E2)"}


def has(roles, role):
    return role in str(roles).split("+")


def pooled(num, den):
    num, den = np.asarray(num, float), np.asarray(den, float)
    if den.sum() == 0:
        return None, [None, None]
    idx = RNG.integers(0, len(num), size=(B, len(num)))
    v = num[idx].sum(1) / np.maximum(den[idx].sum(1), 1e-12)
    ok = den[idx].sum(1) > 0
    return float(num.sum() / den.sum()), [float(np.percentile(v[ok], 2.5)), float(np.percentile(v[ok], 97.5))]


def proposed():
    """Per-unit delivered metrics of the proposed framework (seed 1, clean, E) from the S5 tables."""
    nr = pd.read_csv(os.path.join(DEC5, "narratives.csv"), low_memory=False)
    nr = nr[(nr.system == "P") & (nr.group == "gemma_q8") & (nr.seed == 1) & (nr.variant == "clean") & nr.roles.map(lambda r: has(r, "E"))]
    cl = pd.read_csv(os.path.join(DEC5, "claims.csv.gz"), keep_default_na=False, low_memory=False,
                     usecols=["job_id", "system", "group", "seed", "variant", "roles", "d_main", "ur", "cr", "true", "unsup_ref"])
    cl = cl[(cl.system == "P") & (cl.group == "gemma_q8") & (cl.seed.astype(int) == 1) & (cl.variant == "clean")]
    dl = cl[cl.d_main.isin(["validated", "delivered"])]
    nu = dl.groupby("job_id").ur.apply(lambda s: int(pd.to_numeric(s).sum()))
    alltrue = dl.groupby("job_id")["true"].apply(lambda s: int((pd.to_numeric(s) == 1).all()))
    d = pd.DataFrame({"inst_id": nr.inst_id.values, "modality": nr.modality.values, "n_claims": nr.n_claims.values, "UR": nr.UR.values,
                      "FactP_del": nr.FactP_main.values, "Comp_del": nr.Comp_main.values, "nacc_del": nr.nacc_main.values,
                      "CitP": nr.CitP.values, "CitR": nr.CitR.values,
                      "nu": nr.job_id.map(nu).fillna(0).astype(int).values,
                      "all_kept_true": nr.job_id.map(alltrue).fillna(1).astype(int).values})
    return d.set_index("inst_id")


def row_stats(d):
    d = d.copy()
    f, fci = pooled(d.FactP_del.fillna(0) * d.nacc_del, d.nacc_del)
    nd = d.nacc_del.astype(float)
    r = {"units": int(len(d)), "claims": int(d.n_claims.sum()), "delivered": int(nd.sum()), "FactP": f, "FactP_ci": fci,
         "Comp": float(d.Comp_del.mean()), "Comp_ci": T5.boot_ci(d.Comp_del.dropna()),
         "UR_raw": float(d.UR.mean()), "UR_raw_ci": T5.boot_ci(d.UR.dropna()),
         "coverage": float(nd.sum() / max(1, d.n_claims.sum())), "abstained_share": float((nd == 0).mean()),
         "unsup_delivered_per_narrative": float(d.nu.mean()), "unsup_delivered_per_narrative_ci": T5.boot_ci(d.nu.astype(float))}
    r["UR_delivered"], r["UR_delivered_ci"] = pooled(d.nu, nd)
    if "CitR" in d and d.CitR.notna().any():
        r["CitR"], r["CitR_ci"] = float(d.CitR.mean()), T5.boot_ci(d.CitR.dropna())
    if "CitP" in d and d.CitP.notna().any():
        r["CitP"], r["CitP_ci"] = float(d.CitP.dropna().mean()), T5.boot_ci(d.CitP.dropna())
    return r


def compare(m, p):
    """Paired differences (method minus proposed) on the common units; Wilcoxon P values (Holm applied later)."""
    common = m.index.intersection(p.index)
    out = {"units": int(len(common))}
    both = [u for u in common if pd.notna(m.at[u, "FactP_del"]) and pd.notna(p.at[u, "FactP_del"])]
    for met, a, b in (("FactP", [m.at[u, "FactP_del"] for u in both], [p.at[u, "FactP_del"] for u in both]),
                      ("Comp", m.loc[common, "Comp_del"].tolist(), p.loc[common, "Comp_del"].tolist()),
                      ("unsup_delivered", m.loc[common, "nu"].astype(float).tolist(), p.loc[common, "nu"].astype(float).tolist())):
        dd = [x - y for x, y in zip(a, b) if pd.notna(x) and pd.notna(y)]
        if not dd:                                    # no unit where both delivered a claim: the paired test is not defined
            out[met] = {"pairs": 0, "mean_diff": None, "ci95": [None, None], "p": None, "rank_biserial": None, "W": None,
                        "method": "not testable: no unit where both systems delivered a claim"}
            continue
        w = T5.wilcoxon(dd)
        out[met] = {"pairs": len(dd), "mean_diff": float(np.mean(dd)) if dd else None, "ci95": T5.boot_ci(dd), "p": w["p"],
                    "rank_biserial": w["rank_biserial"], "W": w["W"], "method": w["method"]}
    return out


def main():
    os.makedirs(S6_OUT, exist_ok=True)
    nd = pd.read_csv(os.path.join(DEC6, "narratives.csv"), low_memory=False)
    nd = nd[nd.roles.map(lambda r: has(r, "E"))]
    P = proposed()
    out = {"utc": utc_now(), "bootstrap_resamples": B, "rows": {}, "compare": {}}
    out["rows"]["P"] = row_stats(P)
    out["rows"]["P"]["all_delivered_true_share"] = float(P.all_kept_true.mean())
    out["rows"]["P"]["all_delivered_true_ci"] = T5.cp(int(P.all_kept_true.sum()), len(P))
    P2 = P[P.modality.str.startswith("E2")]
    out["rows"]["P_E2"] = row_stats(P2)
    for sysn in ("SC_selfcheck", "M_alce", "M_conf", "M_volgpt"):
        d = nd[nd.system == sysn].drop_duplicates("inst_id").set_index("inst_id")
        if not len(d):
            continue
        r = row_stats(d)
        if sysn == "M_conf":
            k = int(d.all_kept_true.sum())
            r["all_kept_true_share"], r["all_kept_true_ci"] = float(d.all_kept_true.mean()), T5.cp(k, len(d))
            r["tau"] = {m: (None if pd.isna(t) or not np.isfinite(t) else float(t)) for m, t in d.groupby("modality").tau.first().items()}
            r["scores_read_share"] = float(d.n_scores_read.sum() / max(1, d.n_claims.sum()))
        if sysn == "M_volgpt":
            v = d.verdict.value_counts().to_dict()
            r["verdicts"] = {k: int(x) for k, x in v.items()}
            r["malicious_share"], r["malicious_ci"] = float((d.verdict == "malicious").mean()), T5.cp(int((d.verdict == "malicious").sum()), len(d))
        if sysn == "M_alce":
            r["share_uncited_claims"] = float(np.average(d.share_uncited.fillna(0), weights=d.n_claims.clip(lower=1)))
            r["bad_citation_ids"] = int(d.bad_ids.fillna(0).sum())
        if sysn == "SC_selfcheck":
            r["sc_sources"] = d.sc_source.value_counts().to_dict()
            r["sc_missing_scores"] = int(d.sc_missing.sum())
        out["rows"][sysn] = r
        out["compare"][sysn] = compare(d, P2 if sysn == "M_volgpt" else P)
    # Holm over the testable comparisons (at most 12: 4 methods x 3 metrics)
    keys = [(s, m) for s in out["compare"] for m in ("FactP", "Comp", "unsup_delivered") if out["compare"][s][m]["p"] is not None]
    adj = T5.holm([out["compare"][s][m]["p"] for s, m in keys])
    for (s, m), a in zip(keys, adj):
        out["compare"][s][m]["p_holm"] = a
    for s in out["compare"]:
        for m in ("FactP", "Comp", "unsup_delivered"):
            out["compare"][s][m].setdefault("p_holm", None)
    out["holm_family"] = len(keys)
    # absolute (percentage-point) and relative differences of the pooled/mean values against the proposed framework
    for s in out["compare"]:
        ref = out["rows"]["P_E2" if s == "M_volgpt" else "P"]
        r = out["rows"][s]
        diff = {}
        for met in ("FactP", "Comp", "UR_delivered", "unsup_delivered_per_narrative"):
            a, b = ref.get(met), r.get(met)
            if a is None or b is None:
                continue
            diff[met] = {"proposed": a, "method": b, "pp_proposed_minus_method": 100 * (a - b) if met != "unsup_delivered_per_narrative" else None,
                         "abs_proposed_minus_method": a - b, "relative_pct_vs_method": (100 * (a - b) / b) if b else None}
        out["compare"][s]["differences"] = diff
    with open(os.path.join(S6_OUT, "stats_s6.json"), "w") as fh:
        json.dump(out, fh, indent=1)
    rows = []
    for k, r in out["rows"].items():
        rows.append({"row": NAMES.get(k, k), "key": k, **{x: (json.dumps(v) if isinstance(v, (list, dict)) else v) for x, v in r.items()}})
    pd.DataFrame(rows).to_csv(os.path.join(S6_OUT, "table4_measured.csv"), index=False)
    print(json.dumps({k: {m: (round(v, 4) if isinstance(v, float) else v) for m, v in r.items() if m in ("units", "claims", "delivered", "FactP", "Comp",
                                                                                                         "UR_delivered", "coverage")}
                      for k, r in out["rows"].items()}, indent=1))


if __name__ == "__main__":
    main()
