# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Missingness-leakage check (S3 equation 23): a classifier that sees only the mask must not separate
malicious from benign records. ROC-AUC with a DeLong 95% confidence interval; leakage if the interval
excludes 0.5. A deliberately leaky mask (rates differ by class) is the positive control."""
import numpy as np                                            # arrays
from scipy.stats import norm                                  # normal quantile
from sklearn.linear_model import LogisticRegression           # mask-only classifier
from sklearn.model_selection import StratifiedKFold, StratifiedGroupKFold           # out-of-fold scores


def _midrank(x):
    """Mid-ranks (1-based) used by the fast DeLong algorithm."""
    j = np.argsort(x)
    z = x[j]
    n = len(x)
    t = np.zeros(n)
    i = 0
    while i < n:
        k = i
        while k < n and z[k] == z[i]:
            k += 1
        t[i:k] = 0.5 * (i + k - 1) + 1
        i = k
    out = np.empty(n)
    out[j] = t
    return out


def delong_auc(y, s):
    """AUC and its DeLong variance (Sun and Xu fast algorithm, one score vector)."""
    y = np.asarray(y).astype(int)
    s = np.asarray(s, float)
    pos, neg = s[y == 1], s[y == 0]
    m, n = len(pos), len(neg)
    tx, ty, tz = _midrank(pos), _midrank(neg), _midrank(np.r_[pos, neg])
    auc = (tz[:m].sum() - m * (m + 1) / 2) / (m * n)
    v01 = (tz[:m] - tx) / n                                    # structural components
    v10 = 1.0 - (tz[m:] - ty) / m
    var = np.var(v01, ddof=1) / m + np.var(v10, ddof=1) / n
    return float(auc), float(var)


def mask_only_auc(M, y, seed=0, folds=5, groups=None):
    """Out-of-fold logistic regression on the mask indicators only -> (AUC, 95% CI, leak flag).
    groups: optional group id per record; records of one group are kept in one fold (StratifiedGroupKFold),
    used when benign masks are drawn from shared reference rows."""
    M = np.asarray(M, float)
    y = np.asarray(y).astype(int)
    oof = np.zeros(len(y))
    cv = (StratifiedKFold(folds, shuffle=True, random_state=seed).split(M, y) if groups is None else
          StratifiedGroupKFold(folds, shuffle=True, random_state=seed).split(M, y, np.asarray(groups)))
    for tr, te in cv:
        clf = LogisticRegression(max_iter=1000, C=1.0)
        clf.fit(M[tr], y[tr])
        oof[te] = clf.predict_proba(M[te])[:, 1]
    auc, var = delong_auc(y, oof)
    h = norm.ppf(0.975) * np.sqrt(var)
    lo, hi = auc - h, auc + h
    return {"auc": round(auc, 4), "ci95": [round(lo, 4), round(hi, 4)], "leak": bool(lo > 0.5 or hi < 0.5),
            "direction": "above 0.5" if lo > 0.5 else ("below 0.5" if hi < 0.5 else "includes 0.5"),
            "n_pos": int(y.sum()), "n_neg": int((1 - y).sum()), "mask_columns": int(M.shape[1]),
            "cv": "StratifiedKFold" if groups is None else "StratifiedGroupKFold"}
