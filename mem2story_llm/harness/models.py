# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Finding models. R0: LightGBM (and XGBoost for detection) with SHAP support. P: multitask MLP encoders
(<= 5 M parameters) trained under masks with the loss of S3 equation (7), temperature scaling and ECE
(equation 8). Embeddings from the encoder give the novelty score (k nearest calibration incidents)."""
import time                                                   # timing

import lightgbm as lgb                                        # R0 gradient boosting
import numpy as np                                            # arrays
import shap                                                   # TreeExplainer support
import torch                                                  # P encoders (CPU)
import torch.nn as nn                                         # layers
import xgboost as xgb                                         # R0 alternative for detection
from scipy.optimize import minimize_scalar                    # temperature fit

import config as C                                            # seed

torch.set_num_threads(4)                                      # 4 vCPUs


# ============================================================================================ R0
def lgbm(task, X, y, n_classes=None, seed=C.SEED, rounds=200):
    """LightGBM classifier for 'binary' or 'multiclass' (NaN handled natively)."""
    params = {"objective": "binary" if task == "binary" else "multiclass", "learning_rate": 0.05,
              "num_leaves": 31, "min_data_in_leaf": 5, "feature_fraction": 0.8, "bagging_fraction": 0.8,
              "bagging_freq": 1, "seed": seed, "verbose": -1, "num_threads": 4, "deterministic": True}
    if task != "binary":
        params["num_class"] = n_classes
    return lgb.train(params, lgb.Dataset(X, label=y), num_boost_round=rounds)


def xgb_binary(X, y, seed=C.SEED, rounds=200):
    """XGBoost detection model (R0 alternative)."""
    m = xgb.XGBClassifier(n_estimators=rounds, max_depth=6, learning_rate=0.05, subsample=0.8,
                          colsample_bytree=0.8, random_state=seed, n_jobs=4, tree_method="hist")
    m.fit(X, y)
    return m


def shap_top(model, X, k=5, cls=None):
    """Top-k features by |SHAP| per row (for multiclass, of class cls[i])."""
    ex = shap.TreeExplainer(model)
    sv = ex.shap_values(X)
    if isinstance(sv, list):                                   # older multiclass layout
        sv = np.stack(sv, axis=-1)
    if sv.ndim == 3:                                           # rows x features x classes
        sv = sv[np.arange(len(X)), :, cls]
    return np.argsort(-np.abs(sv), axis=1)[:, :k]


# ============================================================================================ P
class Prep:
    """log1p of magnitudes, standardisation on fit data, NaN -> 0 plus a missingness indicator."""

    def fit(self, X):
        """Fits the signed-log standardisation on training data (NaN-aware)."""
        Z = np.sign(X) * np.log1p(np.abs(X))
        self.mu = np.nanmean(Z, 0)
        self.sd = np.nanstd(Z, 0) + 1e-6
        self.mu = np.nan_to_num(self.mu)
        return self

    def __call__(self, X):
        """Signed log, standardisation and missingness indicators; missing values become 0 with indicator 1."""
        Z = (np.sign(X) * np.log1p(np.abs(X)) - self.mu) / self.sd
        M = np.isnan(Z)
        return np.concatenate([np.nan_to_num(Z), M.astype(np.float32)], 1).astype(np.float32)


class Encoder(nn.Module):
    """MLP encoder with task heads: detection (1 logit), class heads (softmax), technique head (sigmoid)."""

    def __init__(self, d_in, heads, hidden=(256, 128), dropout=0.1):
        """MLP body of the given widths with GELU and dropout, plus one linear head per task."""
        super().__init__()
        layers, d = [], d_in
        for h in hidden:
            layers += [nn.Linear(d, h), nn.GELU(), nn.Dropout(dropout)]
            d = h
        self.body = nn.Sequential(*layers)
        self.heads = nn.ModuleDict({k: nn.Linear(d, n) for k, n in heads.items()})

    def forward(self, x):
        """Embedding and the logits of every head."""
        z = self.body(x)
        return z, {k: h(z) for k, h in self.heads.items()}


def n_params(m):
    """Number of parameters of a model."""
    return sum(p.numel() for p in m.parameters())


def train_p(Xf, targets, heads, mask_fn=None, epochs=20, batch=256, lr=1e-3, lam=(1.0, 1.0, 1e-4), seed=C.SEED,
            log=None):
    """Train an encoder with the S3 equation (7) loss. targets: dict head -> array (detection: 0/1; class
    heads: int with -1 = not applicable, e.g. family of a benign record; technique: multi-hot).
    mask_fn(Xbatch, rng) returns a masked copy (augmentation under the anti-forensic masks)."""
    torch.manual_seed(seed)
    rng = np.random.default_rng(seed)
    prep = Prep().fit(Xf)
    model = Encoder(prep(Xf[:1]).shape[1], heads)
    assert n_params(model) <= 5_000_000, n_params(model)
    opt = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=lam[2])   # lambda_3 ||theta||^2
    bce, ce = nn.BCEWithLogitsLoss(reduction="none"), nn.CrossEntropyLoss(reduction="none")
    n = len(Xf)
    epoch_s = []
    for ep in range(epochs):
        t0 = time.perf_counter()
        model.train()
        perm = rng.permutation(n)
        tot = 0.0
        for i in range(0, n, batch):
            idx = perm[i:i + batch]
            xb = Xf[idx]
            if mask_fn is not None:
                xb = mask_fn(xb, rng)
            xt = torch.from_numpy(prep(xb))
            _, out = model(xt)
            loss = torch.zeros(())
            det = None
            if "detection" in heads:
                det = torch.from_numpy(targets["detection"][idx].astype(np.float32))
                loss = loss + bce(out["detection"][:, 0], det).mean()
            for k in heads:
                if k in ("detection", "technique"):
                    continue
                yk = torch.from_numpy(targets[k][idx].astype(np.int64))
                ok = yk >= 0
                if ok.any():
                    w = det[ok] if det is not None else torch.ones(int(ok.sum()))   # y_d * log p(family)
                    loss = loss + lam[0] * (w * ce(out[k][ok], yk[ok])).sum() / max(1.0, float(w.sum()))
            if "technique" in heads:
                yt = torch.from_numpy(targets["technique"][idx].astype(np.float32))
                loss = loss + lam[1] * bce(out["technique"], yt).mean()
            opt.zero_grad()
            loss.backward()
            opt.step()
            tot += float(loss) * len(idx)
        epoch_s.append(time.perf_counter() - t0)
        if log is not None:
            log.append({"epoch": ep + 1, "loss": tot / n, "seconds": epoch_s[-1]})
    model.eval()
    return model, prep, epoch_s


@torch.inference_mode()
def predict(model, prep, X):
    """Embeddings and head logits for a matrix of raw features."""
    z, out = model(torch.from_numpy(prep(X)))
    return z.numpy(), {k: v.numpy() for k, v in out.items()}


def fit_temperature(logits, y, kind):
    """Temperature T minimising calibration NLL (kind 'binary' or 'multiclass'); T in [0.05, 20]."""
    logits = np.asarray(logits, float)
    y = np.asarray(y)

    def nll(logT):
        """Calibration negative log-likelihood at temperature exp(logT)."""
        T = np.exp(logT)
        if kind == "binary":
            z = logits / T
            return float(np.mean(np.logaddexp(0, z) - y * z))
        z = logits / T
        z = z - z.max(1, keepdims=True)
        lp = z - np.log(np.exp(z).sum(1, keepdims=True))
        return float(-np.mean(lp[np.arange(len(y)), y]))
    if len(y) < 2:
        return 1.0
    r = minimize_scalar(nll, bounds=(np.log(0.05), np.log(20.0)), method="bounded")
    return float(np.exp(r.x))


def softmax_T(logits, T):
    """Softmax of logits divided by the temperature T."""
    z = np.asarray(logits, float) / T
    z = z - z.max(1, keepdims=True)
    e = np.exp(z)
    return e / e.sum(1, keepdims=True)


def sigmoid_T(logits, T):
    """Sigmoid of logits divided by the temperature T."""
    return 1 / (1 + np.exp(-np.asarray(logits, float) / T))


def ece(conf, correct, bins=15):
    """Expected calibration error with 15 equal-width bins (S3 equation 8)."""
    conf, correct = np.asarray(conf, float), np.asarray(correct, float)
    edges = np.linspace(0, 1, bins + 1)
    tot = 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        s = (conf > lo) & (conf <= hi) if lo > 0 else (conf >= lo) & (conf <= hi)
        if s.any():
            tot += s.mean() * abs(correct[s].mean() - conf[s].mean())
    return float(tot)


@torch.no_grad()
def _noop():
    """Empty function (kept for the gradient-free decorator import)."""
    return None


def saliency(model, prep, x, head, cls=None, k=5):
    """|input x gradient| on the value half of the input for one row -> top-k feature indices."""
    xt = torch.from_numpy(prep(x[None, :])).requires_grad_(True)
    _, out = model(xt)
    o = out[head][0]
    tgt = o[0] if head == "detection" else o[cls]
    tgt.backward()
    d = x.shape[0]
    g = (xt.grad[0, :d] * xt[0, :d]).abs().detach().numpy()
    return list(np.argsort(-g)[:k])


def knn_novelty(cal_emb, emb, k=C.NOVELTY_K):
    """Novelty score: mean Euclidean distance to the k nearest calibration embeddings; calibration scores
    use leave-one-out. Returns (scores for emb, calibration scores)."""
    def kmean(A, B, loo):
        """Mean distance to the k nearest rows of B, leaving out the row itself when loo is set."""
        D = np.sqrt(((A[:, None, :] - B[None, :, :]) ** 2).sum(-1))
        if loo:
            np.fill_diagonal(D, np.inf)
        kk = min(k, D.shape[1] - (1 if loo else 0))
        return np.sort(D, 1)[:, :kk].mean(1)
    return kmean(emb, cal_emb, False), kmean(cal_emb, cal_emb, True)
