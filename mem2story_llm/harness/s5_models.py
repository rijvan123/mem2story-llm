# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S5 finding models on the full data: R0 (LightGBM, XGBoost, SHAP) and the proposed encoders P for seeds 1-5
per modality, trained on the training period only, temperature-scaled on the calibration period and tested
on every test record, per time slice; k-NN novelty p-values; base-rate streams (E2); open-set detection (E3);
cross-source D1 -> D3 (E1). Writes the findings of every narration instance (seed 1: all instances; seeds
2-5: the SUB subset) and the R0 findings and template narratives. Usage: python -I s5_models.py"""
import hashlib                                                # model digests
import io                                                     # state-dict serialisation
import json                                                   # outputs
import os                                                     # paths
import pickle                                                 # derived inputs (written by s5_setup.py)
import sys                                                    # module path
import time                                                   # timing

import numpy as np                                            # arrays
import pandas as pd                                           # tables
import torch                                                  # encoders
from sklearn.metrics import average_precision_score, f1_score, matthews_corrcoef, roc_auc_score

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_kb as A                                         # ATT&CK v20.1
import config as C                                            # S4 constants
import e1_features as F                                       # E1 unit names
import generators as G                                        # template narratives
import models as MD                                           # R0 and P
import s2proto as P                                           # novelty p-values
import s5_config as S                                         # S5 constants
import tables as T                                            # D2, D4
from common import stage, utc_now, write_json                 # helpers

UNIT_DIR = os.path.join(C.DERIVED, "e1", "units")
CATS = ["Ransomware", "Spyware", "Trojan"]


def digest_torch(model):
    """SHA-256 of a model's serialised state dict (ledgered as model_sha256)."""
    buf = io.BytesIO()
    torch.save(model.state_dict(), buf)
    return hashlib.sha256(buf.getvalue()).hexdigest()


def mcar_aug(xb, rng):
    """Training-time masking (S4): half the rows get MCAR missingness at a rate drawn from U(0.1, 0.5)."""
    x = xb.copy()
    rows = rng.random(len(x)) < 0.5
    rates = rng.uniform(0.1, 0.5, size=(len(x), 1))
    m = (rng.random(x.shape) < rates) & rows[:, None]
    x[m] = np.nan
    return x


def knn_scores(cal, emb, k=C.NOVELTY_K, loo=False, chunk=2048):
    """Mean distance to the k nearest calibration embeddings, computed in chunks (memory-safe)."""
    cal = cal.astype(np.float64)
    c2 = (cal ** 2).sum(1)
    out = np.empty(len(emb))
    for i in range(0, len(emb), chunk):
        e = emb[i:i + chunk].astype(np.float64)
        d2 = np.maximum((e ** 2).sum(1)[:, None] + c2[None, :] - 2 * e @ cal.T, 0.0)
        if loo:
            idx = np.arange(i, min(i + chunk, len(emb)))
            d2[np.arange(len(idx)), idx] = np.inf
        kk = min(k, cal.shape[0] - (1 if loo else 0))
        out[i:i + chunk] = np.sqrt(np.partition(d2, kk - 1, axis=1)[:, :kk]).mean(1)
    return out


def novelty_p(cal_scores, scores):
    """Conformal p-values (1 + #{cal >= s}) / (n + 1) for an array of novelty scores."""
    cs = np.sort(cal_scores)
    ge = len(cs) - np.searchsorted(cs, scores, side="left")
    return (1 + ge) / (len(cs) + 1)


def binary_metrics(y, p, thr=0.5):
    """ROC-AUC, average precision, F1, MCC, TPR and FPR at a threshold, ECE of the predicted-class confidence."""
    y, p = np.asarray(y), np.asarray(p)
    yh = (p >= thr).astype(int)
    conf = np.maximum(p, 1 - p)
    out = {"n": int(len(y)), "pos": int(y.sum()), "auc": float(roc_auc_score(y, p)) if 0 < y.sum() < len(y) else None,
           "ap": float(average_precision_score(y, p)) if 0 < y.sum() < len(y) else None,
           "f1": float(f1_score(y, yh, zero_division=0)), "mcc": float(matthews_corrcoef(y, yh)) if len(set(y)) > 1 else None,
           "tpr": float(yh[y == 1].mean()) if (y == 1).any() else None, "fpr": float(yh[y == 0].mean()) if (y == 0).any() else None,
           "ece": float(MD.ece(conf, yh == y))}
    return out


def multiclass_metrics(y, P_, labels):
    """Macro-F1 over the classes present in y, accuracy and ECE of the top-class confidence."""
    y = np.asarray(y)
    ok = y >= 0
    pred = P_.argmax(1)
    if not ok.any():
        return {"n": 0}
    present = sorted(set(y[ok]))
    return {"n": int(ok.sum()), "classes_present": len(present),
            "macro_f1": float(f1_score(y[ok], pred[ok], labels=present, average="macro", zero_division=0)),
            "accuracy": float((pred[ok] == y[ok]).mean()), "ece": float(MD.ece(P_[ok].max(1), pred[ok] == y[ok]))}


def aut(values):
    """Area under the time curve (S3 equation 21): trapezoid over equally spaced slices, divided by the span;
    a constant series returns itself."""
    v = [x for x in values if x is not None]
    if len(v) < 2:
        return v[0] if v else None
    return float(np.trapezoid(v, dx=1.0) / (len(v) - 1))


def support_from(idx_feats, names, facts, strip_prefix=False, k=3):
    """Fact identifiers whose artefact is among the top features (falls back to the most atypical facts)."""
    want = []
    for j in idx_feats:
        n = names[j]
        if strip_prefix and ":" in n:
            n = n.split(":", 1)[1]
        want.append(n)
    sup = [f["fact_id"] for n in want for f in facts if f["artefact"] == n and f["kind"] == "observed"]
    if not sup:
        obs = sorted([f for f in facts if f["kind"] == "observed" and f["q"] is not None], key=lambda f: -abs(f["q"] - 0.5))
        sup = [f["fact_id"] for f in obs] or [f["fact_id"] for f in facts]
    out = []
    for s in sup:
        if s not in out:
            out.append(s)
    return out[:k]


def main():
    """Trains R0 and P for seeds 1-5, evaluates them per slice and writes the findings of every narration instance."""
    S.ensure()
    R = {"started_utc": utc_now(), "seeds": S.SEEDS}
    inst = [json.loads(l) for l in open(os.path.join(S.S5_DER, "instances.jsonl"))]
    with open(os.path.join(S.S5_DER, "inputs.pkl"), "rb") as fh:
        inputs = pickle.load(fh)
    kb = A.load_stix()
    findings = {s: {} for s in S.SEEDS}                       # seed -> inst_id -> {findings, novelty_p, model_sha256}
    r0_find = {}                                              # inst_id -> R0 findings (seed 1)
    model_sha = {}
    os.makedirs(os.path.join(S.S5_DER, "models"), exist_ok=True)

    def want(r, s):
        """Instances that need findings from seed s (seed 1: all; seeds 2-5: the SUB subset)."""
        return s == 1 or "SUB" in r["roles"]

    # ================================================================== E2 (D2 memory)
    df2, feats2, groups2, _ = T.load_d2()
    sp2 = pd.read_csv(os.path.join(S.SPLITS, "split_d2.csv"), index_col=0)
    df2["split"] = sp2["split"]
    d2 = df2[(df2.split != "excluded") & (~df2.dup_feature)]
    tr, ca, te = (d2[d2.split == s_] for s_ in ("train", "cal", "test"))
    fams = sorted(tr.loc[tr.label == 1, "family"].unique())
    R["E2_train_families"] = fams

    def tg(D):
        """Targets of a D2 frame: detection, category and family indices (-1 when not applicable)."""
        return {"detection": D["label"].to_numpy(int),
                "category": np.array([CATS.index(c) if c in CATS else -1 for c in D["category"]]),
                "family": np.array([fams.index(f) if f in fams else -1 for f in D["family"]])}
    Xtr, Xca, Xte = (D[feats2].to_numpy(float) for D in (tr, ca, te))
    yte = te["label"].to_numpy()
    year_te = te["year"].to_numpy()
    streams = json.load(open(os.path.join(S.SPLITS, "base_rate_streams_d2.json")))
    E2res = {}
    for s in S.SEEDS:
        with stage(f"s5.models_E2_seed{s}") as st:
            t0 = time.perf_counter()
            pm, prep, ep_s = MD.train_p(Xtr, tg(tr), {"detection": 1, "category": len(CATS), "family": len(fams)},
                                        mask_fn=mcar_aug, epochs=20, batch=256, seed=S.torch_seed(s))
            t_p = time.perf_counter() - t0
            model_sha[f"E2_P_seed{s}"] = digest_torch(pm)
            torch.save(pm.state_dict(), os.path.join(S.S5_DER, "models", f"E2_P_seed{s}.pt"))
            z_ca, o_ca = MD.predict(pm, prep, Xca)
            z_te, o_te = MD.predict(pm, prep, Xte)
            T_det = MD.fit_temperature(o_ca["detection"][:, 0], ca["label"].to_numpy(), "binary")
            mal_ca = tg(ca)["family"] >= 0
            T_fam = MD.fit_temperature(o_ca["family"][mal_ca], tg(ca)["family"][mal_ca], "multiclass")
            catca = tg(ca)["category"] >= 0
            T_cat = MD.fit_temperature(o_ca["category"][catca], tg(ca)["category"][catca], "multiclass")
            p_det0 = MD.sigmoid_T(o_te["detection"][:, 0], 1.0)
            p_det = MD.sigmoid_T(o_te["detection"][:, 0], T_det)
            thr1 = float(np.quantile(MD.sigmoid_T(o_ca["detection"][ca.label.to_numpy() == 0, 0], T_det), 0.99))  # 1% FPR on cal benign
            nov_ca = knn_scores(z_ca, z_ca, loo=True)
            nov_te = knn_scores(z_ca, z_te)
            pv_te = novelty_p(nov_ca, nov_te)
            res = {"P": {"detection": binary_metrics(yte, p_det), "detection_uncalibrated_ece": binary_metrics(yte, p_det0)["ece"],
                         "temperature_detection": T_det, "temperature_family": T_fam, "temperature_category": T_cat,
                         "threshold_1pct_fpr_cal": thr1, "detection_at_1pct_cal_fpr": binary_metrics(yte, p_det, thr1),
                         "train_s": round(t_p, 2), "params": MD.n_params(pm), "novel_share_test": float((pv_te <= C.NOVELTY_P).mean())}}
            fam_te, cat_te = tg(te)["family"], tg(te)["category"]
            mal_te = yte == 1
            Pf = MD.softmax_T(o_te["family"], T_fam)
            Pc = MD.softmax_T(o_te["category"], T_cat)
            res["P"]["family"] = multiclass_metrics(np.where(mal_te, fam_te, -1), Pf, fams)
            res["P"]["category"] = multiclass_metrics(np.where(mal_te, cat_te, -1), Pc, CATS)
            res["P"]["family_unseen_share_test_malware"] = float((fam_te[mal_te] < 0).mean())
            # R0 (seeded bagging)
            t0 = time.perf_counter()
            r0 = MD.lgbm("binary", Xtr.astype(np.float32), tr["label"].to_numpy(), seed=S.torch_seed(s))
            r0x = MD.xgb_binary(Xtr.astype(np.float32), tr["label"].to_numpy(), seed=S.torch_seed(s))
            trm = tr.label.to_numpy() == 1
            r0f = MD.lgbm("multiclass", Xtr[trm].astype(np.float32), tg(tr)["family"][trm], n_classes=len(fams), seed=S.torch_seed(s))
            t_r0 = time.perf_counter() - t0
            q_r0 = r0.predict(Xte.astype(np.float32))
            q_x = r0x.predict_proba(Xte.astype(np.float32))[:, 1]
            res["R0_lgbm"] = {"detection": binary_metrics(yte, q_r0), "family": multiclass_metrics(np.where(mal_te, fam_te, -1),
                                                                                                   r0f.predict(Xte.astype(np.float32)), fams),
                              "train_s": round(t_r0, 2)}
            res["R0_xgb"] = {"detection": binary_metrics(yte, q_x)}
            # per time slice (test malware of that year against all test benign records)
            res["slices"] = {}
            for yr in (2019, 2020, 2021):
                m = (year_te == yr) | (yte == 0)
                mm = (year_te == yr) & mal_te
                res["slices"][f"E2 {yr}"] = {
                    "P_detection_auc": float(roc_auc_score(yte[m], p_det[m])), "R0_detection_auc": float(roc_auc_score(yte[m], q_r0[m])),
                    "P_family_macro_f1": multiclass_metrics(np.where(mm, fam_te, -1)[mm], Pf[mm], fams).get("macro_f1"),
                    "R0_family_macro_f1": multiclass_metrics(np.where(mm, fam_te, -1)[mm], r0f.predict(Xte[mm].astype(np.float32)), fams).get("macro_f1"),
                    "P_tpr_at_0.5": float((p_det[mm] >= 0.5).mean()), "novel_share": float((pv_te[mm] <= C.NOVELTY_P).mean()), "n_malware": int(mm.sum())}
            for key in ("P_detection_auc", "R0_detection_auc", "P_family_macro_f1", "R0_family_macro_f1"):
                res["slices"][f"AUT_{key}"] = aut([res["slices"][f"E2 {y}"][key] for y in (2019, 2020, 2021)])
            # base-rate streams: precision and recall at the calibrated threshold 0.5 and at the 1% calibration FPR threshold
            pos = {idx: k for k, idx in enumerate(te.index)}
            br = {}
            for strm in streams:
                idx = list(np.where(yte == 0)[0]) + [pos[i] for i in strm["malware_index"] if i in pos]   # all test benign + drawn malware
                yy, pp, qq = yte[idx], p_det[idx], q_r0[idx]
                for name, sc, thr in (("P@0.5", pp, 0.5), ("P@1%calFPR", pp, thr1), ("R0@0.5", qq, 0.5)):
                    yh = sc >= thr
                    tp = int((yh & (yy == 1)).sum())
                    fp = int((yh & (yy == 0)).sum())
                    br.setdefault(f"pi={strm['pi']}|{name}", []).append({"precision": tp / max(1, tp + fp), "recall": tp / max(1, int(yy.sum()))})
            res["base_rate_streams"] = {k: {"precision_mean": float(np.mean([x["precision"] for x in v])),
                                            "recall_mean": float(np.mean([x["recall"] for x in v])), "reps": len(v)} for k, v in br.items()}
            E2res[s] = res
            # findings for narration instances
            shap_cache = {}
            for r in inst:
                if not want(r, s) or not r["modality"].startswith("E2"):
                    continue
                x = inputs[r["inst_id"]]["E2"] if isinstance(inputs[r["inst_id"]], dict) else inputs[r["inst_id"]]
                facts = [f for f in r["facts"] if f["modality"] == "E2"]
                z, o = MD.predict(pm, prep, x[None, :])
                pd_ = float(MD.sigmoid_T(o["detection"][:, 0], T_det)[0])
                sal = MD.saliency(pm, prep, x, "detection")
                sup = support_from(sal, feats2, facts)
                fd = {"Y01": {"type": "detection", "value": "malicious" if pd_ >= 0.5 else "benign",
                              "p": round(pd_ if pd_ >= 0.5 else 1 - pd_, 4), "support": sup}}
                if pd_ >= 0.5:
                    pc = MD.softmax_T(o["category"], T_cat)[0]
                    pf = MD.softmax_T(o["family"], T_fam)[0]
                    fd["Y02"] = {"type": "category", "value": CATS[int(pc.argmax())], "p": round(float(pc.max()), 4), "support": sup}
                    fd["Y03"] = {"type": "family", "value": fams[int(pf.argmax())], "p": round(float(pf.max()), 4), "support": sup}
                nv = float(novelty_p(nov_ca, knn_scores(z_ca, z))[0]) if r["split"] != "cal" else None
                findings[s][r["inst_id"]] = {"findings": fd, "novelty_p": nv, "model_sha256": model_sha[f"E2_P_seed{s}"]}
                if s == 1:                                     # R0 findings for the template baseline
                    xx = x[None, :].astype(np.float32)
                    q = float(r0.predict(xx)[0])
                    key = r["inst_id"]
                    top = MD.shap_top(r0, xx, k=5)[0]
                    sup0 = support_from(top, feats2, facts)
                    f0 = {"Y01": {"type": "detection", "value": "malicious" if q >= 0.5 else "benign",
                                  "p": round(q if q >= 0.5 else 1 - q, 4), "support": sup0}}
                    if q >= 0.5:
                        pf0 = r0f.predict(xx)[0]
                        f0["Y02"] = {"type": "family", "value": fams[int(pf0.argmax())], "p": round(float(pf0.max()), 4), "support": sup0}
                    r0_find[key] = {"findings": f0, "shap_top": [feats2[j] for j in top]}
            st["seed"] = s

    R["E2"] = E2res

    # ================================================================== E1 (D1 incidents; D3 cross-source)
    sp1 = pd.read_csv(os.path.join(S.SPLITS, "split_d1.csv"), dtype={"unit_id": str})
    sp3 = pd.read_csv(os.path.join(S.SPLITS, "split_d3.csv"), dtype={"unit_id": str})
    desc = pd.read_csv(C.D1_DESC, dtype=str, keep_default_na=False).set_index("path")
    units_all = pd.read_csv(os.path.join(C.DERIVED, "e1", "e1_units_all.csv"), dtype={"unit_id": str}, keep_default_na=False)
    d3_tech = dict(zip(units_all.unit_id, units_all.techniques))
    sp1 = sp1[sp1.split.isin(["train", "cal", "test"])].reset_index(drop=True)
    V1 = np.vstack([np.load(os.path.join(UNIT_DIR, u + ".npz"))["vec"] for u in sp1.unit_id]).astype(float)
    V3 = np.vstack([np.load(os.path.join(UNIT_DIR, u + ".npz"))["vec"] for u in sp3.unit_id]).astype(float)
    techs1 = [[t for t in desc.loc[n, "techniques_v20_1"].split(";") if t] for n in sp1.name]
    techs3 = [[t for t in d3_tech.get(u, "").split(";") if t] for u in sp3.unit_id]
    trm, cam, tem = ((sp1.split == x).to_numpy() for x in ("train", "cal", "test"))
    cnt = pd.Series([t for ts, m in zip(techs1, trm) if m for t in ts]).value_counts()
    tlist = sorted(cnt[cnt >= 5].index)
    R["E1_techniques"] = {t: int(cnt[t]) for t in tlist}
    Y1 = np.array([[1 if t in ts else 0 for t in tlist] for ts in techs1], dtype=float)
    Y3 = np.array([[1 if t in ts else 0 for t in tlist] for ts in techs3], dtype=float)
    half = np.array([f"E1 {pd.Timestamp(d).year} H{1 if pd.Timestamp(d).month <= 6 else 2}" if m else "" for d, m in zip(sp1.date, tem)])

    def tech_auc(Y, Pm):
        """Micro ROC-AUC over (incident, technique) cells and macro over techniques with both classes."""
        out = {"micro_auc": float(roc_auc_score(Y.ravel(), Pm.ravel())) if 0 < Y.sum() < Y.size else None}
        per = {t: float(roc_auc_score(Y[:, j], Pm[:, j])) for j, t in enumerate(tlist) if 0 < Y[:, j].sum() < len(Y)}
        out["macro_auc"] = float(np.mean(list(per.values()))) if per else None
        out["per_technique"] = per
        out["incidents"] = int(len(Y))
        out["positives"] = int(Y.sum())
        return out
    E1res = {}
    for s in S.SEEDS:
        with stage(f"s5.models_E1_seed{s}") as st:
            pm1, prep1, ep1 = MD.train_p(V1[trm], {"technique": Y1[trm]}, {"technique": len(tlist)}, mask_fn=mcar_aug, epochs=30,
                                         batch=64, seed=S.torch_seed(s))
            model_sha[f"E1_P_seed{s}"] = digest_torch(pm1)
            torch.save(pm1.state_dict(), os.path.join(S.S5_DER, "models", f"E1_P_seed{s}.pt"))
            z1, o1 = MD.predict(pm1, prep1, V1)
            z3, o3 = MD.predict(pm1, prep1, V3)
            T1 = MD.fit_temperature(o1["technique"][cam].ravel(), Y1[cam].ravel(), "binary")
            P1 = MD.sigmoid_T(o1["technique"], T1)
            P3 = MD.sigmoid_T(o3["technique"], T1)
            nov_ca1 = knn_scores(z1[cam], z1[cam], loo=True)
            res = {"P": {"test": tech_auc(Y1[tem], P1[tem]), "cross_source_D3": tech_auc(Y3, P3), "temperature": T1,
                         "params": MD.n_params(pm1), "ece_cells_test": float(MD.ece(np.maximum(P1[tem], 1 - P1[tem]).ravel(),
                                                                                         ((P1[tem] >= 0.5) == Y1[tem]).ravel())),
                         "novel_share_test": float((novelty_p(nov_ca1, knn_scores(z1[cam], z1[tem])) <= C.NOVELTY_P).mean()),
                         "novel_share_D3": float((novelty_p(nov_ca1, knn_scores(z1[cam], z3)) <= C.NOVELTY_P).mean())}}
            r0m, Q1, Q3 = {}, np.zeros_like(P1), np.zeros_like(P3)
            for j, t in enumerate(tlist):
                r0m[t] = MD.lgbm("binary", V1[trm].astype(np.float32), Y1[trm, j], rounds=50, seed=S.torch_seed(s))
                Q1[:, j] = r0m[t].predict(V1.astype(np.float32))
                Q3[:, j] = r0m[t].predict(V3.astype(np.float32))
            res["R0_lgbm"] = {"test": tech_auc(Y1[tem], Q1[tem]), "cross_source_D3": tech_auc(Y3, Q3)}
            res["slices"] = {}
            for h in sorted(set(half[tem])):
                m = half == h
                res["slices"][h] = {"P_micro_auc": tech_auc(Y1[m], P1[m])["micro_auc"], "R0_micro_auc": tech_auc(Y1[m], Q1[m])["micro_auc"],
                                    "incidents": int(m.sum())}
            hs = sorted(set(half[tem]))
            res["slices"]["AUT_P_micro_auc"] = aut([res["slices"][h]["P_micro_auc"] for h in hs])
            res["slices"]["AUT_R0_micro_auc"] = aut([res["slices"][h]["R0_micro_auc"] for h in hs])
            E1res[s] = res
            for r in inst:
                if not want(r, s) or r["modality"] != "E1":
                    continue
                x = inputs[r["inst_id"]]
                facts = r["facts"]
                z, o = MD.predict(pm1, prep1, x[None, :])
                p = MD.sigmoid_T(o["technique"][0], T1)
                fd, y = {}, 1
                if facts:
                    for j in list(np.argsort(-p))[:3]:
                        if p[j] >= 0.5 or not fd:
                            sal = MD.saliency(pm1, prep1, x, "technique", cls=int(j))
                            fd[f"Y{y:02d}"] = {"type": "technique", "value": tlist[j], "p": round(float(p[j]), 4),
                                               "support": support_from(sal, F.UNIT_NAMES, facts, strip_prefix=True)}
                            y += 1
                    wins = sorted({f["window"] for f in facts if str(f["window"])[:2] == "20"})
                    if wins:
                        first = [f["fact_id"] for f in facts if f["window"] == wins[0]][:1]
                        last = [f["fact_id"] for f in facts if f["window"] == wins[-1]][:1]
                        fd[f"Y{y:02d}"] = {"type": "timeline", "value": f"{wins[0][11:16]} to {wins[-1][11:16]}", "p": 1.0,
                                           "support": sorted(set(first + last))}
                nv = float(novelty_p(nov_ca1, knn_scores(z1[cam], z))[0]) if r["split"] != "cal" else None
                findings[s][r["inst_id"]] = {"findings": fd, "novelty_p": nv, "model_sha256": model_sha[f"E1_P_seed{s}"]}
                if s == 1 and facts:
                    xx = x[None, :].astype(np.float32)
                    q = np.array([r0m[t].predict(xx)[0] for t in tlist])
                    f0, y0 = {}, 1
                    for j in list(np.argsort(-q))[:3]:
                        if q[j] >= 0.5 or not f0:
                            top = MD.shap_top(r0m[tlist[j]], xx, k=5)[0]
                            f0[f"Y{y0:02d}"] = {"type": "technique", "value": tlist[j], "p": round(float(q[j]), 4),
                                                "support": support_from(top, F.UNIT_NAMES, facts, strip_prefix=True)}
                            y0 += 1
                    r0_find[r["inst_id"]] = {"findings": f0, "shap_top": []}
            st["seed"] = s
    R["E1"] = E1res

    # ================================================================== E3 (D4 PE samples; open set)
    meta4, X4, names4, groups4, _ = T.load_d4()
    D4d, dn = T.e3_derived(X4, names4)
    X4f = np.c_[X4, D4d].astype(float)
    names4f = names4 + dn
    sp4 = pd.read_csv(os.path.join(S.SPLITS, "split_d4.csv"), index_col=0)
    classes = sorted(sp4.loc[sp4.split == "train", "class"].unique())
    cidx = {c: k for k, c in enumerate(classes)}
    yc = np.array([cidx.get(c, -1) for c in sp4["class"]])
    trm4, cam4, tem4, nvm4 = ((sp4.split == x).to_numpy() for x in ("train", "cal", "test", "test_novel"))
    dt4 = meta4["report_dt"]
    med = dt4[tem4].sort_values().iloc[tem4.sum() // 2]
    R["E3_classes"] = len(classes)
    E3res = {}
    for s in S.SEEDS:
        with stage(f"s5.models_E3_seed{s}") as st:
            pm3, prep3, ep3 = MD.train_p(X4f[trm4], {"family": yc[trm4]}, {"family": len(classes)}, mask_fn=mcar_aug, epochs=30,
                                         batch=64, seed=S.torch_seed(s))
            model_sha[f"E3_P_seed{s}"] = digest_torch(pm3)
            torch.save(pm3.state_dict(), os.path.join(S.S5_DER, "models", f"E3_P_seed{s}.pt"))
            z3_, o3_ = MD.predict(pm3, prep3, X4f)
            okc = cam4 & (yc >= 0)
            T3 = MD.fit_temperature(o3_["family"][okc], yc[okc], "multiclass")
            P3_ = MD.softmax_T(o3_["family"], T3)
            nov_ca3 = knn_scores(z3_[cam4], z3_[cam4], loo=True)
            sc_te = knn_scores(z3_[cam4], z3_[tem4 | nvm4])
            lab_nov = nvm4[tem4 | nvm4].astype(int)
            res = {"P": {"test": multiclass_metrics(np.where(tem4, yc, -1)[tem4], P3_[tem4], classes), "temperature": T3,
                         "params": MD.n_params(pm3), "open_set_auc": float(roc_auc_score(lab_nov, sc_te)),
                         "novel_flag_share_novel": float((novelty_p(nov_ca3, sc_te[lab_nov == 1]) <= C.NOVELTY_P).mean()),
                         "novel_flag_share_known": float((novelty_p(nov_ca3, sc_te[lab_nov == 0]) <= C.NOVELTY_P).mean()),
                         "test_unseen_class_share": float((yc[tem4] < 0).mean())}}
            t0 = time.perf_counter()
            if s == 1:                                         # R0 for E3 is fitted once (about 7 min per fit) and reused for seeds 2-5
                r03 = MD.lgbm("multiclass", X4f[trm4].astype(np.float32), yc[trm4], n_classes=len(classes), rounds=100, seed=S.torch_seed(s))
                Q3_ = r03.predict(X4f.astype(np.float32))
            res["R0_lgbm"] = {"test": multiclass_metrics(np.where(tem4, yc, -1)[tem4], Q3_[tem4], classes),
                              "open_set_auc_maxprob": float(roc_auc_score(lab_nov, -Q3_[tem4 | nvm4].max(1))), "train_s": round(time.perf_counter() - t0, 1)}
            res["slices"] = {}
            for name, m in (("E3 2020 early", tem4 & (dt4 < med).to_numpy()), ("E3 2020 late", tem4 & (dt4 >= med).to_numpy())):
                res["slices"][name] = {"P_macro_f1": multiclass_metrics(yc[m], P3_[m], classes).get("macro_f1"),
                                       "R0_macro_f1": multiclass_metrics(yc[m], Q3_[m], classes).get("macro_f1"),
                                       "P_accuracy": multiclass_metrics(yc[m], P3_[m], classes).get("accuracy"), "samples": int(m.sum())}
            res["slices"]["AUT_P_macro_f1"] = aut([res["slices"][k]["P_macro_f1"] for k in ("E3 2020 early", "E3 2020 late")])
            res["slices"]["AUT_R0_macro_f1"] = aut([res["slices"][k]["R0_macro_f1"] for k in ("E3 2020 early", "E3 2020 late")])
            E3res[s] = res
            for r in inst:
                if not want(r, s) or not (r["modality"] == "E3" or r["modality"] == "E2+E3"):
                    continue
                x = inputs[r["inst_id"]]["E3"] if isinstance(inputs[r["inst_id"]], dict) else inputs[r["inst_id"]]
                facts = [f for f in r["facts"] if f["modality"] == "E3"]
                z, o = MD.predict(pm3, prep3, x[None, :])
                p = MD.softmax_T(o["family"], T3)[0]
                c = int(p.argmax())
                nv = float(novelty_p(nov_ca3, knn_scores(z3_[cam4], z))[0]) if r["split"] != "cal" else None
                val = classes[c] if classes[c] not in ("rare",) else "unknown family"
                sup = support_from(MD.saliency(pm3, prep3, x, "family", cls=c), names4f, facts) if facts else []
                fd = {"type": "family", "value": val, "p": round(float(p.max()), 4), "support": sup}
                if r["modality"] == "E2+E3":                   # bundle: append the file family finding to the memory findings
                    prev = findings[s].get(r["inst_id"], {"findings": {}, "novelty_p": None, "model_sha256": ""})
                    k_ = f"Y{len(prev['findings']) + 1:02d}"
                    prev["findings"][k_] = dict(fd, type="file family")
                    prev["model_sha256"] = prev["model_sha256"] + "+" + model_sha[f"E3_P_seed{s}"]
                    findings[s][r["inst_id"]] = prev
                    continue
                findings[s][r["inst_id"]] = {"findings": {"Y01": fd} if facts else {}, "novelty_p": nv,
                                             "model_sha256": model_sha[f"E3_P_seed{s}"]}
                if s == 1 and facts:
                    xx = x[None, :].astype(np.float32)
                    q = r03.predict(xx)[0]
                    c0 = int(q.argmax())
                    top = MD.shap_top(r03, xx, k=5, cls=np.array([c0]))[0]
                    r0_find[r["inst_id"]] = {"findings": {"Y01": {"type": "family", "value": classes[c0] if classes[c0] != "rare" else "unknown family",
                                                                  "p": round(float(q.max()), 4), "support": support_from(top, names4f, facts)}},
                                             "shap_top": [names4f[j] for j in top]}
            st["seed"] = s
    R["E3"] = E3res
    R["model_sha256"] = model_sha

    # ================================================================== R0 template narratives (seed 1)
    tmpl = {}
    for r in inst:
        if r["inst_id"] in r0_find and r["facts"]:
            f0 = r0_find[r["inst_id"]]
            names = set(f0.get("shap_top", []))
            order = sorted(r["facts"], key=lambda f: (0 if f["artefact"] in names else 1, f["fact_id"]))   # SHAP features first
            tmpl[r["inst_id"]] = G.template_narrative(order, f0["findings"], kb)
    with open(os.path.join(S.S5_DER, "findings.json"), "w") as fh:
        json.dump({str(s): findings[s] for s in S.SEEDS}, fh)
    with open(os.path.join(S.S5_DER, "r0_findings.json"), "w") as fh:
        json.dump({"findings": r0_find, "template_narratives": tmpl}, fh)
    R["findings_written"] = {str(s): len(findings[s]) for s in S.SEEDS}
    R["template_narratives"] = len(tmpl)
    R["finished_utc"] = utc_now()
    write_json(os.path.join(S.S5_OUT, "models_s5.json"), R)
    print(json.dumps({k: v for k, v in R.items() if k not in ("E1", "E2", "E3")}, indent=1, default=str))
    for m in ("E1", "E2", "E3"):
        print(m, json.dumps({s: {k: v for k, v in R[m][s].items() if k != "slices"} for s in (1,)}, default=str)[:3000])


if __name__ == "__main__":
    main()
