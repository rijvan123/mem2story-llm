# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""O1 EMBER2024 static track, S4 dry run: official temporal split (52 training weeks, 12 test weeks, evasive
challenge set), calibration = latest 20% of training weeks, 5% time-stratified subset (the first 5% of each
week's SHA-256-ordered sample), R0 (LightGBM, XGBoost) and the proposed encoder P with a detection head,
temperature scaling, TPR at 1% FPR with the threshold set on calibration benign files, E3-style evidence
facts against training-week benign quantiles, and full-size timings for S5 planning.
Usage: python -I dry_o1.py"""
import csv                                                    # metadata
import json                                                   # summary
import math                                                   # ceil
import os                                                     # paths
import sys                                                    # module path
import time                                                   # timing

import numpy as np                                            # arrays
import pandas as pd                                           # metadata table
from sklearn.metrics import roc_auc_score                     # ROC-AUC

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config as C                                            # paths, seed
import facts as FX                                            # table facts
import models as MD                                           # R0, P, calibration
import s2proto as P                                           # QuantileTable
from common import stage, utc_now, write_json                 # helpers

DER = os.path.join(C.DERIVED, "o1")
OUT = os.path.join(C.OUT, "dryrun")
NON_FACT = ("histogram.", "byteentropy.", "strings.printabledist.")   # bins without a readable meaning


def flat(series):
    """Group sizes with a two-level index -> {"a|b": n}."""
    return {f"{a}|{b}": int(n) for (a, b), n in series.items()}


def tpr_at(scores_ben_cal, scores, y, fpr=0.01):
    """Threshold = (1 - fpr) quantile of calibration benign scores; returns threshold, TPR and FPR on (scores, y)."""
    thr = float(np.quantile(scores_ben_cal, 1 - fpr))
    pos, neg = scores[y == 1], scores[y == 0]
    return thr, float((pos > thr).mean()) if len(pos) else None, float((neg > thr).mean()) if len(neg) else None


def main():
    """O1 dry run: splits, 5% subset, R0 and P, calibration on the calibration weeks, facts and full-size timing."""
    R = {"started_utc": utc_now(), "seed": C.SEED}
    X = np.load(os.path.join(DER, "X.npy"))
    meta = pd.read_csv(os.path.join(DER, "meta.csv"))
    names = pd.read_csv(os.path.join(DER, "feature_names.csv"))
    feats, groups = names["name"].tolist(), names["group"].tolist()
    with stage("o1.splits") as st:
        meta["dup"] = meta.duplicated("sha256", keep="first")
        weeks = sorted(meta.loc[meta.split == "train", "week"].unique())
        cal_weeks = set(weeks[-int(round(0.2 * len(weeks))):])                 # latest 20% of training weeks
        meta["role"] = np.where(meta.split == "train", np.where(meta.week.isin(cal_weeks), "cal", "train"), meta.split)
        meta.loc[meta.dup, "role"] = "excluded"
        meta.loc[(meta.split == "challenge") & ~meta.file_type.isin(["Win32", "Win64", "Dot_Net"]), "role"] = "not_pe"
        per_member = meta.groupby("member")["rank_in_week"].transform("count")
        meta["dry"] = meta["rank_in_week"] < np.ceil(C.DRY_FRACTION * per_member)   # first 5% of each week
        R["splits"] = {"full": flat(meta.groupby(["role", "label"]).size()),
                       "dry": flat(meta[meta.dry].groupby(["role", "label"]).size()),
                       "train_weeks": len(weeks) - len(cal_weeks), "cal_weeks": len(cal_weeks),
                       "test_weeks": int(meta.loc[meta.split == "test", "week"].nunique()),
                       "challenge_weeks": int(meta.loc[meta.split == "challenge", "week"].nunique()),
                       "duplicates_excluded": int(meta.dup.sum()),
                       "by_file_type_full": flat(meta.groupby(["role", "file_type"]).size())}
        st["records"] = len(meta)
    y = meta["label"].to_numpy(int)
    sel = {r: np.where((meta.role == r) & meta.dry)[0] for r in ("train", "cal", "test", "challenge")}
    Xtr, ytr = X[sel["train"]], y[sel["train"]]
    with stage("o1.R0") as st:
        t0 = time.perf_counter()
        r0 = MD.lgbm("binary", Xtr, ytr)
        t_lgb = time.perf_counter() - t0
        t0 = time.perf_counter()
        r0x = MD.xgb_binary(Xtr, ytr)
        t_xgb = time.perf_counter() - t0
        s_cal = r0.predict(X[sel["cal"]])
        s_te = r0.predict(X[sel["test"]])
        s_ch = r0.predict(X[sel["challenge"]])
        thr, tpr, fpr = tpr_at(s_cal[y[sel["cal"]] == 0], s_te, y[sel["test"]])
        R["R0"] = {"lgbm_test_auc": round(roc_auc_score(y[sel["test"]], s_te), 4),
                   "xgb_test_auc": round(roc_auc_score(y[sel["test"]], r0x.predict_proba(X[sel["test"]])[:, 1]), 4),
                   "lgbm_threshold_1pct_cal_fpr": round(thr, 4), "lgbm_test_tpr": round(tpr, 4), "lgbm_test_fpr": round(fpr, 4),
                   "lgbm_challenge_detection": round(float((s_ch > thr).mean()), 4),
                   "lgbm_test_ece": round(MD.ece(np.maximum(s_te, 1 - s_te), (s_te > 0.5) == y[sel["test"]]), 4),
                   "train_s": {"lgbm": round(t_lgb, 2), "xgb": round(t_xgb, 2)}, "train_records": int(len(ytr))}
        st["records"] = int(len(ytr))
    with stage("o1.P") as st:
        heads = {"detection": 1}
        log = []
        pm, prep, ep_s = MD.train_p(Xtr.astype(float), {"detection": ytr}, heads, epochs=20, log=log)
        _, o_ca = MD.predict(pm, prep, X[sel["cal"]].astype(float))
        _, o_te = MD.predict(pm, prep, X[sel["test"]].astype(float))
        _, o_ch = MD.predict(pm, prep, X[sel["challenge"]].astype(float))
        T = MD.fit_temperature(o_ca["detection"][:, 0], y[sel["cal"]], "binary")
        p_te0 = MD.sigmoid_T(o_te["detection"][:, 0], 1.0)
        p_te1 = MD.sigmoid_T(o_te["detection"][:, 0], T)
        p_ca1 = MD.sigmoid_T(o_ca["detection"][:, 0], T)
        p_ch1 = MD.sigmoid_T(o_ch["detection"][:, 0], T)
        thr, tpr, fpr = tpr_at(p_ca1[y[sel["cal"]] == 0], p_te1, y[sel["test"]])
        yte = y[sel["test"]]
        R["P"] = {"params": MD.n_params(pm), "test_auc": round(roc_auc_score(yte, p_te1), 4), "temperature": round(T, 3),
                  "ece_before_after": [round(MD.ece(np.maximum(p_te0, 1 - p_te0), (p_te0 > 0.5) == yte), 4),
                                       round(MD.ece(np.maximum(p_te1, 1 - p_te1), (p_te1 > 0.5) == yte), 4)],
                  "threshold_1pct_cal_fpr": round(thr, 4), "test_tpr": round(tpr, 4), "test_fpr": round(fpr, 4),
                  "challenge_detection": round(float((p_ch1 > thr).mean()), 4),
                  "epoch_s_subset": [round(e, 3) for e in ep_s[:3]]}
        st["params"] = MD.n_params(pm)
    with stage("o1.facts") as st:
        ben_tr = np.where((meta.role == "train") & (meta.label == 0))[0]
        qt = P.QuantileTable.fit(feats, X[ben_tr].astype(np.float64))     # all training-week benign files
        cand = lambda n: not n.startswith(NON_FACT)
        n_at, t0 = {0: [], 1: []}, time.perf_counter()
        idx = sel["test"]
        for i in idx:
            fs = FX.table_facts(f"o1:{meta.sha256[i][:16]}", "E3", feats, groups, X[i].astype(float), qt,
                                "file:" + meta.sha256[i][:12], meta.sha256[i], candidate=cand)
            n_at[int(y[i])].append(sum(1 for f in fs if f["direction"] in ("above", "below")))
        R["facts"] = {"quantile_reference": "training-week benign files", "reference_files": int(len(ben_tr)),
                      "candidate_features": int(sum(cand(n) for n in feats)),
                      "atypical_facts_malicious_median": float(np.median(n_at[1])) if n_at[1] else None,
                      "atypical_facts_benign_median": float(np.median(n_at[0])) if n_at[0] else None,
                      "ms_per_file": round(1000 * (time.perf_counter() - t0) / max(1, len(idx)), 3)}
        st["files"] = int(len(idx))
    with stage("o1.full_size_timing") as st:
        full = np.where(meta.role == "train")[0]
        t0 = time.perf_counter()
        MD.lgbm("binary", X[full], y[full])
        t_full = time.perf_counter() - t0
        _, _, ep_full = MD.train_p(X[full].astype(float), {"detection": y[full]}, {"detection": 1}, epochs=2, batch=512)
        R["full_size_timing"] = {"train_records": int(len(full)), "lgbm_200_rounds_s": round(t_full, 1),
                                 "P_epoch_s": [round(e, 2) for e in ep_full]}
        st["records"] = int(len(full))
    R["finished_utc"] = utc_now()
    write_json(os.path.join(OUT, "o1_summary.json"), R)
    print(json.dumps(R, indent=1, default=str)[:5000])


if __name__ == "__main__":
    main()
