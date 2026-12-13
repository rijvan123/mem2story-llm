# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Splits (temporal, cross-source, group-aware, open-set), realistic base-rate streams and the 5%
time-stratified dry-run subset. Every draw uses SEED-derived generators so splits are reproducible."""
import numpy as np                                            # arrays
import pandas as pd                                           # tables

import config as C                                            # years, seed, fractions


def d1_split(units: pd.DataFrame, cal_share=0.2):
    """D1 by descriptor date: train 2020-2024 (latest cal_share of it by date = calibration), test 2025-2026.
    Incidents without parsed Windows events are excluded."""
    u = units[(units["source"] == "D1") & (units["n_events"] > 0)].copy()
    u["split"] = np.where(u["year"].between(*C.TRAIN_YEARS_D1), "train",
                          np.where(u["year"].between(*C.TEST_YEARS_D1), "test", "excluded"))
    tr = u[u["split"] == "train"].sort_values(["date", "unit_id"])
    n_cal = int(round(cal_share * len(tr)))
    u.loc[tr.index[-n_cal:], "split"] = "cal"                 # latest training-period incidents
    return u


def d3_split(units: pd.DataFrame):
    """D3: cross-source test only (never used for training or design choices)."""
    u = units[(units["source"] == "D3") & (units["n_events"] > 0)].copy()
    u["split"] = "test_cross_source"
    return u


def d2_split(df: pd.DataFrame, benign_groups: pd.Series, cal_share=0.2, seed=C.SEED):
    """D2: malware year <= 2018 train, 2019-2021 test. Benign: whole configuration groups assigned to train
    or test so that about half the benign records go to each (greedy, largest groups first, seeded order
    among equal sizes). Calibration: cal_share of training records (malware stratified by family, benign by
    whole groups). Exact duplicate feature rows are excluded."""
    rng = np.random.default_rng(seed)
    s = pd.Series("excluded", index=df.index)
    mal = (df["label"] == 1) & ~df["dup_feature"]
    s[mal & (df["year"] <= C.D2_TRAIN_MAX_YEAR)] = "train"
    s[mal & (df["year"] > C.D2_TRAIN_MAX_YEAR)] = "test"
    ben = (df["label"] == 0) & ~df["dup_feature"]
    g = benign_groups[ben]
    sizes = g.value_counts()
    order = sorted(sizes.index, key=lambda k: (-sizes[k], rng.random()))
    tot, acc = {"train": 0, "test": 0}, {}
    for k in order:                                            # fill the smaller side
        side = "train" if tot["train"] <= tot["test"] else "test"
        acc[k] = side
        tot[side] += sizes[k]
    s[ben] = g.map(acc)
    tr_m = df.index[(s == "train") & (df["label"] == 1)]
    for fam, idx in df.loc[tr_m].groupby("family").groups.items():
        idx = np.array(sorted(idx))
        rng.shuffle(idx)
        s[idx[: int(round(cal_share * len(idx)))]] = "cal"
    tr_g = g[s[g.index] == "train"]
    gsz = tr_g.value_counts()
    gorder = sorted(gsz.index, key=lambda k: (gsz[k], rng.random()))   # small groups first
    need, got = cal_share * len(tr_g), 0
    for k in gorder:
        if got >= need:
            break
        s[tr_g.index[tr_g == k]] = "cal"
        got += gsz[k]
    return s


def d4_split(meta: pd.DataFrame, novel_share=0.1, rare_lt=5, fit=0.7, cal=0.1, seed=C.SEED):
    """D4 (MOTIF): families with < rare_lt samples grouped as 'rare'; novel_share of the other families
    held out entirely as unknown (open-set test); the rest split by report date: oldest 70% fit, next 10%
    calibration, newest 20% test."""
    rng = np.random.default_rng(seed + 4)
    m = meta.copy()
    n = m["label"].value_counts()
    big = sorted(n[n >= rare_lt].index)
    novel = set(rng.choice(big, size=int(round(novel_share * len(big))), replace=False).tolist())
    m["class"] = np.where(m["label"].map(n) < rare_lt, "rare", m["family"])
    m["novel"] = m["label"].isin(novel)
    m["split"] = "excluded"
    m.loc[m["novel"], "split"] = "test_novel"
    known = m.index[~m["novel"] & ~m["dup_feature"]]
    t = m.loc[known].sort_values(["report_dt", "sha256"])
    a, b = int(fit * len(t)), int((fit + cal) * len(t))
    m.loc[t.index[:a], "split"] = "train"
    m.loc[t.index[a:b], "split"] = "cal"
    m.loc[t.index[b:], "split"] = "test"
    return m


def base_rate_streams(benign_idx, malware_idx, pis=(0.1, 0.01, 0.001), reps=20, seed=C.SEED):
    """Realistic base-rate test streams: all benign test records plus malware drawn without replacement so
    that the malware share equals pi (S3 equation 19 reports PPV at these prevalences)."""
    rng = np.random.default_rng(seed + 19)
    nb = len(benign_idx)
    out = []
    for pi in pis:
        nm = max(1, int(round(pi * nb / (1 - pi))))
        for r in range(reps):
            sel = rng.choice(malware_idx, size=min(nm, len(malware_idx)), replace=False)
            out.append({"pi": pi, "rep": r, "n_benign": nb, "n_malware": int(len(sel)), "malware_index": sel.tolist()})
    return out


def time_stratified(df: pd.DataFrame, strata_col: str, frac=C.DRY_FRACTION, seed=C.SEED, salt=0):
    """5% subset stratified by a time stratum (year): ceil(frac * n) from every stratum, seeded."""
    rng = np.random.default_rng(seed + salt)
    keep = []
    for _, idx in df.groupby(strata_col).groups.items():
        idx = np.array(sorted(idx))
        k = int(np.ceil(frac * len(idx)))
        keep += rng.choice(idx, size=k, replace=False).tolist()
    return sorted(keep)
