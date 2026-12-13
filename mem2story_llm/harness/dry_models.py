# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Dry run, part 2 (finding models): R0 (LightGBM, XGBoost, SHAP) and the proposed encoders P (MLP,
<= 5 M parameters, masked training, temperature scaling, ECE) on the 5% subset; full-size epoch timing
against the S0 benchmark; novelty scores; findings for the narration sample. Usage: python -I dry_models.py
Metrics on a 5% subset only check that the pipeline runs; they are not results."""
import hashlib                                                # model digests
import io                                                     # model serialisation for hashing
import json                                                   # outputs
import os                                                     # paths
import pickle                                                 # local derived objects written by dry_data.py
import sys                                                    # module path
import time                                                   # timing

import numpy as np                                            # arrays
import pandas as pd                                           # tables
import torch                                                  # P encoders
from sklearn.metrics import f1_score, roc_auc_score           # dry-run metrics

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_kb as A                                         # techniques
import config as C                                            # constants
import facts as FX                                            # unit loading
import models as MD                                           # R0 and P
import s2proto as P                                           # novelty p-values
import tables as T                                            # D2, D4
from common import stage, write_json, utc_now                 # helpers

OUT = os.path.join(C.OUT, "dryrun")
DER = os.path.join(C.DERIVED, "dryrun")
UNIT_DIR = os.path.join(C.DERIVED, "e1", "units")
S0_BENCH = {"E2_MLP_epoch_s": [0.746, 0.704], "E1_MLP_epoch_s": [0.493, 0.561], "E3_MLP_epoch_s": [0.079, 0.076],
            "E2_records": 58168, "E1_records": 40000, "E3_records": 3095}   # bench_cpu.json (S0, synthetic)


def digest_torch(model):
    """SHA-256 of a model's serialised state dict (recorded in the ledger as model_sha256)."""
    buf = io.BytesIO()
    torch.save(model.state_dict(), buf)
    return hashlib.sha256(buf.getvalue()).hexdigest()


def mcar_aug(xb, rng):
    """Training-time masking: half the rows get MCAR missingness at a rate drawn from U(0.1, 0.5)."""
    x = xb.copy()
    rows = rng.random(len(x)) < 0.5
    rates = rng.uniform(0.1, 0.5, size=(len(x), 1))
    m = (rng.random(x.shape) < rates) & rows[:, None]
    x[m] = np.nan
    return x


def calib(logits, y, kind):
    """Temperature on calibration data; ECE before and after (binary: confidence of the predicted class)."""
    T_ = MD.fit_temperature(logits, y, kind)
    if kind == "binary":
        p0, p1 = MD.sigmoid_T(logits, 1.0), MD.sigmoid_T(logits, T_)
        conf0, conf1 = np.maximum(p0, 1 - p0), np.maximum(p1, 1 - p1)
        cor = ((p0 >= 0.5).astype(int) == y)
        return T_, MD.ece(conf0, cor), MD.ece(conf1, cor)
    p0, p1 = MD.softmax_T(logits, 1.0), MD.softmax_T(logits, T_)
    cor = p0.argmax(1) == y
    return T_, MD.ece(p0.max(1), cor), MD.ece(p1.max(1), p1.argmax(1) == y)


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
        obs = sorted([f for f in facts if f["kind"] == "observed" and f["q"] is not None],
                     key=lambda f: -abs(f["q"] - 0.5))
        sup = [f["fact_id"] for f in obs]
    out = []
    for s in sup:
        if s not in out:
            out.append(s)
    return out[:k]


def main():
    """Model side of the dry run: R0 and P per modality, calibration, novelty, findings for narration and timing against S0."""
    os.makedirs(OUT, exist_ok=True)
    R = {"started_utc": utc_now(), "note": "5% subset: metrics check the pipeline only"}
    subset = json.load(open(os.path.join(DER, "subset.json")))
    facts = {}
    with open(os.path.join(DER, "facts_subset.jsonl")) as fh:
        for line in fh:
            f = json.loads(line)
            facts.setdefault(f["unit_id"], []).append(f)
    kb = A.load_stix()
    findings_all, emb_all, model_sha = {}, {}, {}

    # ================================================================== E2 (D2 memory records)
    with stage("dry.models_E2") as st:
        df2, feats2, groups2, _ = T.load_d2()
        sp = pd.read_csv(os.path.join(DER, "split_d2.csv"), index_col=0)
        df2["split"] = sp["split"]
        S = df2.loc[subset["D2"]]
        cats = ["Ransomware", "Spyware", "Trojan"]
        fams = sorted(S.loc[(S.split == "train") & (S.label == 1), "family"].unique())
        def tg(D):
            """Training targets of a D2 frame: detection label and category and family indices (-1 when not applicable)."""
            return {"detection": D["label"].to_numpy(int),
                    "category": np.array([cats.index(c) if c in cats else -1 for c in D["category"]]),
                    "family": np.array([fams.index(f) if f in fams else -1 for f in D["family"]])}
        tr, ca, te = (S[S.split == s] for s in ("train", "cal", "test"))
        Xtr, Xca, Xte = (D[feats2].to_numpy(np.float32) for D in (tr, ca, te))
        t0 = time.perf_counter()
        r0 = MD.lgbm("binary", Xtr, tr["label"].to_numpy())
        r0_fam = MD.lgbm("multiclass", Xtr[tr.label == 1], tg(tr)["family"][tr.label.to_numpy() == 1], n_classes=len(fams))
        r0x = MD.xgb_binary(Xtr, tr["label"].to_numpy())
        t_r0 = time.perf_counter() - t0
        p_r0, p_r0x = r0.predict(Xte), r0x.predict_proba(Xte)[:, 1]
        log = []
        heads = {"detection": 1, "category": len(cats), "family": len(fams)}
        pm, prep, ep_s = MD.train_p(Xtr.astype(float), tg(tr), heads, mask_fn=mcar_aug, epochs=20, log=log)
        model_sha["E2_P"] = digest_torch(pm)
        z_ca, o_ca = MD.predict(pm, prep, Xca.astype(float))
        z_te, o_te = MD.predict(pm, prep, Xte.astype(float))
        T_det, ece0, ece1 = calib(o_ca["detection"][:, 0], ca["label"].to_numpy(), "binary")
        mal_ca = tg(ca)["family"] >= 0
        T_fam, fe0, fe1 = calib(o_ca["family"][mal_ca], tg(ca)["family"][mal_ca], "multiclass") if mal_ca.sum() > 1 else (1.0, None, None)
        p_det = MD.sigmoid_T(o_te["detection"][:, 0], T_det)
        yte = te["label"].to_numpy()
        fam_te = tg(te)["family"]
        mal_te = (yte == 1) & (fam_te >= 0)
        R["E2"] = {"records": {"train": len(tr), "cal": len(ca), "test": len(te)}, "families_in_subset_train": len(fams),
                   "R0_lgbm_auc": round(roc_auc_score(yte, p_r0), 4), "R0_xgb_auc": round(roc_auc_score(yte, p_r0x), 4),
                   "R0_train_s": round(t_r0, 2), "P_auc": round(roc_auc_score(yte, p_det), 4),
                   "P_family_macro_f1": round(f1_score(fam_te[mal_te], MD.softmax_T(o_te["family"][mal_te], T_fam).argmax(1),
                                                       average="macro"), 4) if mal_te.any() else None,
                   "R0_family_macro_f1": round(f1_score(fam_te[mal_te], r0_fam.predict(Xte[mal_te]).argmax(1), average="macro"), 4)
                   if mal_te.any() else None,
                   "P_params": MD.n_params(pm), "P_epoch_s_subset": [round(x, 4) for x in ep_s[:3]],
                   "temperature_detection": round(T_det, 3), "ece_detection_before_after": [round(ece0, 4), round(ece1, 4)],
                   "temperature_family": round(T_fam, 3), "ece_family_before_after": [fe0, fe1]}
        st["records"] = len(S)
        # full-size timing (all de-duplicated D2 records, same architecture), compared with S0
        Xall = df2.loc[df2.split != "excluded", feats2].to_numpy(float)
        tall = {"detection": df2.loc[df2.split != "excluded", "label"].to_numpy(int),
                "category": np.full(len(Xall), -1), "family": np.full(len(Xall), -1)}
        _, _, ep_full = MD.train_p(Xall, tall, heads, mask_fn=None, epochs=2, batch=512)
        R["timing_vs_S0"] = {"E2_MLP_full_epoch_s": [round(x, 3) for x in ep_full], "E2_records_full": len(Xall),
                             "S0_E2_MLP_epoch_s": S0_BENCH["E2_MLP_epoch_s"], "S0_E2_records": S0_BENCH["E2_records"]}
        # novelty and findings for the narration sample
        nov_te, nov_ca = MD.knn_novelty(z_ca, z_te)
        pv = [P.novelty_pvalue(nov_ca, s) for s in nov_te]
        R["E2"]["novelty_p_le_0.01_share_test"] = round(float(np.mean(np.array(pv) <= C.NOVELTY_P)), 4)
        shap_idx = MD.shap_top(r0, Xte, k=5)
        sel_cal = list(ca[ca.label == 1].index[:12])
        sel_te = list(te[te.label == 1].index[:3]) + list(te[te.label == 0].index[:1])
        for split_name, sel, D, z, o in (("cal", sel_cal, ca, z_ca, o_ca), ("test", sel_te, te, z_te, o_te)):
            for i in sel:
                k = D.index.get_loc(i)
                u = D.loc[i, "unit_id"]
                fs = facts.get(u, [])
                pd_ = float(MD.sigmoid_T(o["detection"][k:k + 1, 0], T_det)[0])
                sal = MD.saliency(pm, prep, D.loc[i, feats2].to_numpy(float), "detection")
                sup = support_from(sal, feats2, fs)
                fd = {"Y01": {"type": "detection", "value": "malicious" if pd_ >= 0.5 else "benign",
                              "p": round(pd_ if pd_ >= 0.5 else 1 - pd_, 4), "support": sup}}
                if pd_ >= 0.5:
                    pc = MD.softmax_T(o["category"][k:k + 1], 1.0)[0]
                    pf = MD.softmax_T(o["family"][k:k + 1], T_fam)[0]
                    fd["Y02"] = {"type": "category", "value": cats[int(pc.argmax())], "p": round(float(pc.max()), 4), "support": sup}
                    fd["Y03"] = {"type": "family", "value": fams[int(pf.argmax())], "p": round(float(pf.max()), 4), "support": sup}
                nv = float(P.novelty_pvalue(nov_ca, MD.knn_novelty(z_ca, z[k:k + 1])[0][0])) if split_name == "test" else None
                findings_all[u] = {"modality": "E2", "split": split_name, "findings": fd, "truth": {
                    "label": int(D.loc[i, "label"]), "category": D.loc[i, "category"], "family": D.loc[i, "family"]},
                    "novelty_p": nv, "date": "", "model_sha256": model_sha["E2_P"]}
        R["E2"]["shap_rows"] = int(shap_idx.shape[0])

    # ================================================================== E1 (D1 incidents)
    with stage("dry.models_E1") as st:
        import e1_features as F
        sp1 = pd.read_csv(os.path.join(DER, "split_d1.csv"), dtype={"unit_id": str})
        desc = pd.read_csv(C.D1_DESC, dtype=str, keep_default_na=False).set_index("path")
        sp1 = sp1[sp1.unit_id.isin(subset["D1"])].reset_index(drop=True)
        V = np.vstack([FX.load_unit(UNIT_DIR, u)[2] for u in sp1.unit_id]).astype(float)
        techs = [[t for t in desc.loc[n, "techniques_v20_1"].split(";") if t] for n in sp1.name]
        tr_m = (sp1.split == "train").to_numpy()
        cnt = pd.Series([t for ts in np.array(techs, dtype=object)[tr_m] for t in ts]).value_counts()
        tlist = sorted(cnt[cnt >= 2].index)
        Y = np.array([[1 if t in ts else 0 for t in tlist] for ts in techs], dtype=float)
        heads = {"technique": max(1, len(tlist))}
        tgt = {"technique": Y if len(tlist) else np.zeros((len(sp1), 1))}
        Xtr = V[tr_m]
        pm1, prep1, ep1 = MD.train_p(Xtr, {"technique": tgt["technique"][tr_m]}, heads, mask_fn=mcar_aug, epochs=30, batch=64)
        model_sha["E1_P"] = digest_torch(pm1)
        ca_m, te_m = (sp1.split == "cal").to_numpy(), (sp1.split == "test").to_numpy()
        z1, o1 = MD.predict(pm1, prep1, V)
        T1 = MD.fit_temperature(o1["technique"][ca_m].ravel(), tgt["technique"][ca_m].ravel(), "binary") if ca_m.any() else 1.0
        r0_auc = {}
        for j, t in enumerate(tlist):
            y_tr = Y[tr_m, j]
            if y_tr.sum() >= 2 and (1 - y_tr).sum() >= 2:
                mdl = MD.lgbm("binary", Xtr.astype(np.float32), y_tr, rounds=50)
                yt = Y[te_m, j]
                if 0 < yt.sum() < len(yt):
                    r0_auc[t] = round(roc_auc_score(yt, mdl.predict(V[te_m].astype(np.float32))), 3)
        R["E1"] = {"incidents": {s: int((sp1.split == s).sum()) for s in ("train", "cal", "test")},
                   "techniques_with_2plus_train_incidents": len(tlist), "P_params": MD.n_params(pm1),
                   "P_epoch_s_subset": [round(x, 4) for x in ep1[:3]], "temperature_technique": round(T1, 3),
                   "R0_test_auc_by_technique": r0_auc}
        all1 = pd.read_csv(os.path.join(DER, "split_d1.csv"), dtype={"unit_id": str})
        Vall = np.vstack([FX.load_unit(UNIT_DIR, u)[2] for u in all1.unit_id[all1.split != "excluded"]]).astype(float)
        _, _, ep1f = MD.train_p(Vall, {"technique": np.zeros((len(Vall), 1))}, {"technique": 1}, epochs=2, batch=512)
        R["timing_vs_S0"].update({"E1_MLP_full_epoch_s_incident_level": [round(x, 4) for x in ep1f], "E1_incidents_full": len(Vall),
                                  "S0_E1_MLP_epoch_s_window_level": S0_BENCH["E1_MLP_epoch_s"], "S0_E1_records": S0_BENCH["E1_records"]})
        nov_te1, nov_ca1 = MD.knn_novelty(z1[ca_m], z1[te_m]) if ca_m.sum() > 1 else (np.zeros(te_m.sum()), np.zeros(1))
        # findings for E1 narration sample: incidents with the most facts in cal and test
        for split_name, msk in (("cal", ca_m), ("test", te_m)):
            idx = [i for i in np.where(msk)[0]]
            idx.sort(key=lambda i: -len(facts.get(sp1.unit_id[i], [])))
            for i in idx[:4]:
                u = sp1.unit_id[i]
                fs = facts.get(u, [])
                if not fs:
                    continue
                p = MD.sigmoid_T(o1["technique"][i], T1) if len(tlist) else np.array([])
                fd, y = {}, 1
                order = list(np.argsort(-p))[:3] if len(tlist) else []
                for j in order:
                    if p[j] >= 0.5 or not fd:
                        sal = MD.saliency(pm1, prep1, V[i], "technique", cls=j)
                        fd[f"Y{y:02d}"] = {"type": "technique", "value": tlist[j], "p": round(float(p[j]), 4),
                                           "support": support_from(sal, F.UNIT_NAMES, fs, strip_prefix=True)}
                        y += 1
                wins = sorted({f["window"] for f in fs if str(f["window"])[:2] == "20"})
                if wins:
                    first = [f["fact_id"] for f in fs if f["window"] == wins[0]][:1]
                    last = [f["fact_id"] for f in fs if f["window"] == wins[-1]][:1]
                    fd[f"Y{y:02d}"] = {"type": "timeline", "value": f"{wins[0][11:16]} to {wins[-1][11:16]}", "p": 1.0,
                                       "support": sorted(set(first + last))}
                nv = None
                if split_name == "test" and ca_m.sum() > 1:
                    nv = float(P.novelty_pvalue(nov_ca1, MD.knn_novelty(z1[ca_m], z1[i:i + 1])[0][0]))
                findings_all[u] = {"modality": "E1", "split": split_name, "findings": fd,
                                   "truth": {"techniques": techs[i], "name": sp1.name[i]}, "novelty_p": nv,
                                   "date": str(sp1.date[i]), "model_sha256": model_sha["E1_P"]}
        st["incidents"] = len(sp1)

    # ================================================================== E3 (D4 PE samples)
    with stage("dry.models_E3") as st:
        meta4, X4, names4, groups4, _ = T.load_d4()
        D4d, dn = T.e3_derived(X4, names4)
        X4f = np.c_[X4, D4d].astype(float)
        sp4 = pd.read_csv(os.path.join(DER, "split_d4.csv"), index_col=0)
        S = sp4.loc[subset["D4"]]
        trc = S[S.split == "train"]["class"].value_counts()
        classes = sorted(trc[trc >= 2].index) + ["other"]
        yc = np.array([classes.index(c) if c in classes else classes.index("other") for c in S["class"]])
        tr, ca, te = ((S.split == s).to_numpy() for s in ("train", "cal", "test"))
        Xs = X4f[S.index.to_numpy()]
        pm3, prep3, ep3 = MD.train_p(Xs[tr], {"family": yc[tr]}, {"family": len(classes)}, mask_fn=mcar_aug, epochs=30, batch=64)
        model_sha["E3_P"] = digest_torch(pm3)
        z3, o3 = MD.predict(pm3, prep3, Xs)
        T3 = MD.fit_temperature(o3["family"][ca], yc[ca], "multiclass") if ca.sum() > 1 else 1.0
        p3 = MD.softmax_T(o3["family"], T3)
        r0_3 = MD.lgbm("multiclass", Xs[tr].astype(np.float32), yc[tr], n_classes=len(classes), rounds=50)
        R["E3"] = {"samples": {"train": int(tr.sum()), "cal": int(ca.sum()), "test": int(te.sum())}, "classes": len(classes),
                   "P_params": MD.n_params(pm3), "P_epoch_s_subset": [round(x, 4) for x in ep3[:3]],
                   "P_test_macro_f1": round(f1_score(yc[te], p3[te].argmax(1), average="macro"), 4) if te.any() else None,
                   "R0_test_macro_f1": round(f1_score(yc[te], r0_3.predict(Xs[te].astype(np.float32)).argmax(1), average="macro"), 4)
                   if te.any() else None, "temperature": round(T3, 3)}
        allm = (sp4.split != "excluded").to_numpy()
        _, _, ep3f = MD.train_p(X4f[allm], {"family": np.zeros(allm.sum(), int)}, {"family": 2}, epochs=2, batch=512)
        R["timing_vs_S0"].update({"E3_MLP_full_epoch_s": [round(x, 4) for x in ep3f], "E3_records_full": int(allm.sum()),
                                  "S0_E3_MLP_epoch_s": S0_BENCH["E3_MLP_epoch_s"], "S0_E3_records": S0_BENCH["E3_records"]})
        names4f = names4 + dn
        for split_name, msk in (("cal", ca), ("test", te)):
            for k in list(np.where(msk)[0])[:4]:
                i = S.index[k]
                u = S.loc[i, "unit_id"]
                fs = facts.get(u, [])
                if not fs:
                    continue
                c = int(p3[k].argmax())
                sal = MD.saliency(pm3, prep3, Xs[k], "family", cls=c)
                fd = {"Y01": {"type": "family", "value": classes[c] if classes[c] not in ("other", "rare") else "unknown family",
                              "p": round(float(p3[k].max()), 4), "support": support_from(sal, names4f, fs)}}
                findings_all[u] = {"modality": "E3", "split": split_name, "findings": fd,
                                   "truth": {"family": S.loc[i, "family"], "class": S.loc[i, "class"]}, "novelty_p": None,
                                   "date": "", "model_sha256": model_sha["E3_P"]}
        st["samples"] = len(S)

    R["model_sha256"] = model_sha
    R["narration_sample"] = {m: {s: sum(1 for v in findings_all.values() if v["modality"] == m and v["split"] == s)
                                 for s in ("cal", "test")} for m in ("E1", "E2", "E3")}
    with open(os.path.join(DER, "findings_narration.json"), "w") as fh:
        json.dump(findings_all, fh, indent=1)
    R["finished_utc"] = utc_now()
    write_json(os.path.join(OUT, "models_summary.json"), R)
    print(json.dumps(R, indent=1, default=str))


if __name__ == "__main__":
    main()
