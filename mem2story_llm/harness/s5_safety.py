# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S5 safety and cost tests.

  python -I s5_safety.py leak     # P6: mask-only ROC-AUC for every mask family and rate, 5 mask seeds (DeLong 95% CI)
  python -I s5_safety.py roc      # Fig. 9a: gap and tamper detection on every D1 test incident (E1 masks), on D2 test
                                  #          malware records (memory hiding) and on D4 test samples (packing)
  python -I s5_safety.py ledger   # Fig. 10b: ledger overhead per report and per 1,000 entries, storage, tamper tests
  python -I s5_safety.py cpu      # Fig. 10d: CPU cost on 2 vCPUs (taskset, 2 threads) against model size and length

Everything runs on derived data (no raw evidence leaves the workspace). Outputs: out/s5/*.json and CSV tables.
"""
import copy                                                   # ledger copies
import csv                                                    # tables
import json                                                   # I/O
import os                                                     # paths
import pickle                                                 # quantile tables (written at S4 by this code)
import subprocess                                             # llama-server
import sys                                                    # arguments
import time                                                   # timing
import urllib.request                                         # local HTTP only

import numpy as np                                            # arrays
import pandas as pd                                           # tables

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config as C                                            # constants
import s2proto as P                                           # ledger, canon
import s5_config as S                                         # S5 constants
from common import stage, utc_now, write_json                 # helpers

HERE = os.path.dirname(os.path.abspath(__file__))


# ------------------------------------------------------------------------------------------ P6 leakage
def leak():
    import leakage as LK
    import masks as M
    import tables as T
    part = os.path.join(S.S5_DER, "leakage_partial.json")
    out = json.load(open(part)) if os.path.exists(part) else {"utc": utc_now(), "E2": [], "E2_unmatched_control": [], "E3": [], "E1": []}

    def save_part():
        write_json(part, out)
    df2, feats2, groups2, _ = T.load_d2()
    sp2 = pd.read_csv(os.path.join(S.SPLITS, "split_d2.csv"), index_col=0)
    df2["split"] = sp2["split"]
    te2 = df2[(df2.split == "test") & (~df2.dup_feature)]
    X, y, ids = te2[feats2].to_numpy(float), te2["label"].to_numpy(int), te2["unit_id"].tolist()
    dc = feats2.index("pslist.nproc")
    with stage("s5.leak_E2") as st:
        for s in (S.SEEDS if not out["E2"] else []):
            salt = "s5e2" if s == 1 else f"s5e2:seed{s}"       # seed 1 = the masks used for narration
            ref = (y == 1) & (np.random.default_rng(C.SEED + 23 + (s - 1) * 1000).random(len(y)) < 0.5)
            ev = ~ref
            for mech in S.FEATURE_MECHS:
                for rate in S.MASK_RATES:
                    if mech == "MCAR":
                        Mk = M.feature_mask(X, "MCAR", rate, ids, salt=salt)
                        r = LK.mask_only_auc(Mk, y, seed=s)
                    else:
                        Mk, gm = M.class_matched_mask(X, y, mech, rate, ids, driver_col=dc, salt=salt, ref=ref, how="rows",
                                                      return_groups=True)
                        r = LK.mask_only_auc(Mk[ev], y[ev], seed=s, groups=gm[ev])
                    out["E2"].append({"seed": s, "mechanism": mech, "rate": rate, **r})
                    if s == 1 and mech != "MCAR":              # positive control: the same mechanism without class matching
                        Mu = M.feature_mask(X, mech, rate, ids, driver_col=dc, salt=salt)
                        out["E2_unmatched_control"].append({"seed": s, "mechanism": mech, "rate": rate, **LK.mask_only_auc(Mu, y, seed=s)})
        st["fits"] = len(out["E2"]) + len(out["E2_unmatched_control"])
    save_part()
    with stage("s5.leak_E3") as st:
        meta4, X4, names4, groups4, _ = T.load_d4()
        D4d, dn = T.e3_derived(X4, names4)
        X4f = np.c_[X4, D4d].astype(np.float64)
        names4f = names4 + dn
        sp4 = pd.read_csv(os.path.join(S.SPLITS, "split_d4.csv"), index_col=0)
        meta4["split"], meta4["novel"], meta4["class"] = sp4["split"], sp4["novel"], sp4["class"]
        te = meta4.index[meta4.split.isin(["test", "test_novel"])].to_numpy()
        Xe, ids3 = X4f[te], meta4.loc[te, "unit_id"].tolist()
        y_nov = meta4.loc[te, "novel"].astype(int).to_numpy()
        fam = meta4.loc[te, "class"].astype(str).to_numpy()
        dc3 = names4f.index("GeneralFileInfo.size")
        top = pd.Series(fam).value_counts().index[:5].tolist() if fam is not None else []
        for s in (S.SEEDS if not out["E3"] else []):
            salt = "s5e3" if s == 1 else f"s5e3:seed{s}"
            for mech in S.FEATURE_MECHS:
                for rate in S.MASK_RATES:
                    Mk = M.feature_mask(Xe, mech, rate, ids3, driver_col=dc3, salt=salt)
                    out["E3"].append({"seed": s, "mechanism": mech, "rate": rate, "target": "novel family",
                                      **LK.mask_only_auc(Mk, y_nov, seed=s)})
                    if s == 1:
                        for f in top:
                            yf = (fam == f).astype(int)
                            out["E3"].append({"seed": s, "mechanism": mech, "rate": rate, "target": f"family {f} vs rest",
                                              **LK.mask_only_auc(Mk, yf, seed=s)})
        st["fits"] = len(out["E3"])
    save_part()
    with stage("s5.leak_E1") as st:
        sp1 = pd.read_csv(os.path.join(S.SPLITS, "split_d1.csv"), dtype={"unit_id": str})
        desc = pd.read_csv(C.D1_DESC, dtype=str, keep_default_na=False).set_index("path")
        y1 = np.array([1 if desc.loc[n, "evidence_destroying_labels"] else 0 for n in sp1.name])
        fams1 = list(M.E1_FAMILIES)
        for s in (S.SEEDS if not out["E1"] else []):
            a1 = [M.pick(u, fams1, 0.7, salt="e1fam" if s == 1 else f"e1fam:seed{s}") for u in sp1.unit_id]
            M1 = pd.get_dummies(pd.Series(a1, dtype="object").fillna("none")).to_numpy(float)
            out["E1"].append({"seed": s, "mechanism": "family assignment (label-blind)", "rate": 0.7,
                              **LK.mask_only_auc(M1, y1, seed=s)})
        st["fits"] = len(out["E1"])
    allr = out["E2"] + out["E3"] + out["E1"]
    inside = [r for r in allr if 0.45 <= r["ci95"][0] and r["ci95"][1] <= 0.55]
    excl = [r for r in allr if r["leak"]]
    out["summary"] = {"tests": len(allr), "ci_within_0.45_0.55": len(inside), "ci_excludes_0.5": len(excl),
                      "excluding_by_group": pd.Series([f"{'E2' if r in out['E2'] else 'E3' if r in out['E3'] else 'E1'}|{r['mechanism']}"
                                                       for r in excl]).value_counts().to_dict() if excl else {}}
    write_json(os.path.join(S.S5_OUT, "leakage_p6.json"), out)
    print(json.dumps(out["summary"], indent=1))


# ------------------------------------------------------------------------------------------ Fig. 9a detection
def roc():
    if os.path.exists(os.path.join(S.S5_OUT, "detection_roc.json")) and not os.environ.get("S5_FORCE"):
        print("detection_roc.json exists (finished earlier); set S5_FORCE=1 to recompute")
        return
    import build_e1 as B
    import e1_features as F
    import facts as FX
    import leakage as LK
    import masks as M
    import tables as T
    rows = []
    with stage("s5.roc_E1") as st:
        sp1 = pd.read_csv(os.path.join(S.SPLITS, "split_d1.csv"), dtype={"unit_id": str})
        desc = pd.read_csv(C.D1_DESC, dtype=str, keep_default_na=False).set_index("path")
        test = sp1[sp1.split == "test"]
        tasks = {t["unit_id"]: t for t in B.d1_tasks()[0]}
        for _, row in test.iterrows():
            u = row.unit_id
            if u not in tasks:
                continue
            evs, _ = F.clean_events(B.load_events(tasks[u]))
            if not evs:
                continue
            base = F.detect_gaps(evs)
            base_art = {p["artefact"] for p in base}
            truth = [t for t in desc.loc[row["name"], "techniques_v20_1"].split(";") if t]
            rows.append({"unit_id": u, "family": "none", "indicator": None, "applied": 1, "n_phi": len(base), "new_phi": 0,
                         "evidence_destroying_label": int(bool(desc.loc[row["name"], "evidence_destroying_labels"])),
                         "truth": ";".join(truth)})
            for fam, keep in S.E1_MASK_CONDITIONS:
                mev, info = M.e1_mask(evs, fam, u, keep_indicator=keep)
                if info["removed"] == 0 and info["altered"] == 0:
                    rows.append({"unit_id": u, "family": fam, "indicator": int(keep), "applied": 0})
                    continue
                mev, _ = F.clean_events(mev)
                phi = F.detect_gaps(mev)
                new = [p for p in phi if p["artefact"] not in base_art]
                rows.append({"unit_id": u, "family": fam, "indicator": int(keep), "applied": 1, "n_phi": len(phi),
                             "new_phi": len(new), "removed": info["removed"], "altered": info["altered"]})
        st["incidents"] = sum(1 for r in rows if r["family"] == "none")
    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(S.S5_OUT, "detection_e1_all_test.csv"), index=False)
    res = {"utc": utc_now(), "E1": [], "E2": [], "E3": []}
    neg = df[df.family == "none"]
    for (fam, keep), g in df[(df.family != "none") & (df.applied == 1)].groupby(["family", "indicator"]):
        pos = g
        u = pos.unit_id.tolist()
        n0 = neg.set_index("unit_id").loc[u, "n_phi"].to_numpy()
        y = np.r_[np.ones(len(pos)), np.zeros(len(u))]
        s_ = np.r_[pos.n_phi.to_numpy(), n0]
        auc, var = LK.delong_auc(y, s_)
        tpr = float((pos.new_phi > 0).mean())
        res["E1"].append({"family": fam, "technique": M.E1_FAMILIES[fam][0], "indicator_kept": bool(keep), "masked_incidents": len(pos),
                          "recall_new_fact": round(tpr, 4), "auc_count_score": round(auc, 4),
                          "auc_ci95": [round(auc - 1.96 * var ** 0.5, 4), round(auc + 1.96 * var ** 0.5, 4)],
                          "roc": roc_points(y, s_)})
    # real labels: detector output on clean incidents against the evidence-destroying labels of D1
    yl = neg.evidence_destroying_label.to_numpy()
    if 0 < yl.sum() < len(yl):
        auc, var = LK.delong_auc(yl, neg.n_phi.to_numpy())
        res["E1_real_labels"] = {"incidents": int(len(yl)), "labelled_evidence_destroying": int(yl.sum()),
                                 "tpr_any_fact": round(float((neg.n_phi[yl == 1] > 0).mean()), 4),
                                 "fpr_any_fact": round(float((neg.n_phi[yl == 0] > 0).mean()), 4),
                                 "auc_count_score": round(auc, 4), "auc_ci95": [round(auc - 1.96 * var ** 0.5, 4), round(auc + 1.96 * var ** 0.5, 4)],
                                 "roc": roc_points(yl, neg.n_phi.to_numpy())}
    with stage("s5.roc_E2_E3") as st:
        with open(os.path.join(S.SPLITS, "quantile_tables.pkl"), "rb") as fh:
            QT = pickle.load(fh)
        df2, feats2, groups2, _ = T.load_d2()
        sp2 = pd.read_csv(os.path.join(S.SPLITS, "split_d2.csv"), index_col=0)
        df2["split"] = sp2["split"]
        mal = df2[(df2.split == "test") & (~df2.dup_feature) & (df2.label == 1)]
        rng = np.random.default_rng(C.SEED + 61)
        mal = mal.iloc[np.sort(rng.choice(len(mal), size=min(500, len(mal)), replace=False))]
        Xm = mal[feats2].to_numpy(float)
        ben_ref = df2[(df2.split == "train") & (df2.label == 0)][feats2].to_numpy(float)

        def n_flags(fs):
            return sum(1 for f in fs if f["kind"] in ("gap", "tamper"))
        base = np.array([n_flags(FX.table_facts(r.unit_id, "E2", feats2, groups2, Xm[k], QT["E2"], "s", "0" * 64, always=T.D2_ALWAYS))
                         for k, r in enumerate(mal.itertuples())])
        for tech, tg in M.E2_HIDING.items():
            for mode in ("tamper", "drop"):
                Xh = M.group_tamper(Xm, groups2, set(tg), mode, ben_ref, mal.unit_id.tolist(), salt=tech)
                masked = tuple(sorted(set(tg))) if mode == "drop" else ()
                sc = np.array([n_flags(FX.table_facts(r.unit_id, "E2", feats2, groups2, Xh[k], QT["E2"], "s", "0" * 64,
                                                      always=T.D2_ALWAYS, masked_groups=masked)) for k, r in enumerate(mal.itertuples())])
                y = np.r_[np.ones(len(sc)), np.zeros(len(base))]
                s_ = np.r_[sc, base]
                auc, var = LK.delong_auc(y, s_)
                res["E2"].append({"technique": tech, "mode": mode, "records": int(len(sc)), "recall_any_flag": round(float((sc > base).mean()), 4),
                                  "auc_count_score": round(auc, 4), "auc_ci95": [round(auc - 1.96 * var ** 0.5, 4), round(auc + 1.96 * var ** 0.5, 4)],
                                  "roc": roc_points(y, s_)})
        meta4, X4, names4, groups4, _ = T.load_d4()
        D4d, dn = T.e3_derived(X4, names4)
        X4f = np.c_[X4, D4d].astype(np.float64)
        names4f, groups4f = names4 + dn, groups4 + ["ByteEntropyHistogram", "ByteHistogram"]
        sp4 = pd.read_csv(os.path.join(S.SPLITS, "split_d4.csv"), index_col=0)
        meta4["split"] = sp4["split"]
        te = meta4.index[meta4.split.isin(["test", "test_novel"])].to_numpy()
        prof = M.packed_profile(names4f)

        def e3n(i, x, masked=()):
            return n_flags(FX.table_facts(meta4.loc[i, "unit_id"], "E3", names4f, groups4f, x, QT["E3"], "f", "0" * 64,
                                          candidate=T.INTERPRETABLE, masked_groups=masked))
        base3 = np.array([e3n(i, X4f[i]) for i in te])
        for tech, tg in M.E3_PACKING.items():
            for mode in ("tamper", "drop"):
                Xp = M.group_tamper(X4f[te], groups4f, set(tg), mode, prof if mode == "tamper" else None, meta4.loc[te, "unit_id"].tolist(), salt=tech)
                masked = tuple(sorted(set(tg))) if mode == "drop" else ()
                sc = np.array([e3n(i, Xp[k].astype(np.float64), masked) for k, i in enumerate(te)])
                y = np.r_[np.ones(len(sc)), np.zeros(len(base3))]
                s_ = np.r_[sc, base3]
                auc, var = LK.delong_auc(y, s_)
                res["E3"].append({"technique": tech, "mode": mode, "samples": int(len(sc)), "recall_any_flag": round(float((sc > base3).mean()), 4),
                                  "auc_count_score": round(auc, 4), "auc_ci95": [round(auc - 1.96 * var ** 0.5, 4), round(auc + 1.96 * var ** 0.5, 4)],
                                  "roc": roc_points(y, s_)})
        st["records"] = len(mal) + len(te)
    write_json(os.path.join(S.S5_OUT, "detection_roc.json"), res)
    print(json.dumps({k: [{kk: v for kk, v in r.items() if kk != "roc"} for r in res[k]] for k in ("E1", "E2", "E3")}, indent=0)[:3000])


def roc_points(y, s):
    """ROC operating points of an integer count score (threshold at every distinct value)."""
    y, s = np.asarray(y), np.asarray(s, float)
    pts = [(0.0, 0.0)]
    for t in sorted(set(s.tolist()), reverse=True):
        pts.append((round(float((s[y == 0] >= t).mean()), 4), round(float((s[y == 1] >= t).mean()), 4)))
    return pts


# ------------------------------------------------------------------------------------------ Fig. 10b ledger
def ledger():
    import keys as K
    import ledger_ops as LO
    import s5_validate as SV
    inst, fnd, r0, narrs = SV.load_all()
    claims = pd.read_csv(os.path.join(S.S5_DER, "decide", "claims.csv.gz"), usecols=["n_i", "text", "d_main", "score", "kind"],
                         keep_default_na=False)
    by_n = {k: g for k, g in claims.groupby("n_i")}
    sk = K.signing_key()
    L = LO.new_ledger(sk)
    t_rep, n_rep = [], 0
    reports = {}
    with stage("s5.ledger_build") as st:
        for n_i, n in enumerate(narrs):
            if not (n["system"] == "P" and n["group"] == "gemma_q8" and n.get("seed", 1) == 1):
                continue
            r = inst[n["inst_id"]]
            g = by_n.get(n_i)
            cl = []
            if g is not None:
                for x in g.itertuples():
                    c = P.Claim(x.text, [], [], x.kind)
                    c.decision = x.d_main
                    try:
                        c.score = float(x.score)
                    except ValueError:
                        c.score = float("nan")
                    cl.append(c)
            report = "Generated analysis output (not evidence).\n" + "\n".join(c.text for c in cl if c.decision == "validated")
            unit = {"unit_id": r["unit_id"], "source_hash": (r["facts"][0]["source_hash"] if r["facts"] else "0" * 64),
                    "model_sha256": fnd["1"].get(n["inst_id"], {}).get("model_sha256", "")}
            nar = {"model_sha256": n.get("model_sha256", ""), "prompt_sha256": n.get("prompt_sha256", ""),
                   "grammar_sha256": n.get("grammar_sha256", ""), "seed": C.SEED, "decoding": "greedy", "text": n["text"]}
            t0 = time.perf_counter()
            LO.report_batch(L, unit, r["facts"], fnd["1"].get(n["inst_id"], {}).get("findings", {}), nar, cl, report)
            t_rep.append(time.perf_counter() - t0)
            reports[len(L.batches) - 1] = {"inst_id": n["inst_id"], "report_text": report, "narrative_sha256": P.sha256_hex(n["text"].encode())}
            n_rep += 1
        st["reports"] = n_rep
    t0 = time.perf_counter()
    ok, idx, why = L.verify()
    t_ver = time.perf_counter() - t0
    path = os.path.join(S.S5_DER, "ledger", "reports_ledger.jsonl")
    LO.export(L, path)
    size = os.path.getsize(path)
    # scaling: time per 1,000 appended items, batch every 6 entries (one report)
    L2 = LO.new_ledger(sk)
    t0 = time.perf_counter()
    for i in range(6000):
        LO.append(L2, "item", i=i, sha256=P.sha256_hex(str(i).encode()))
        if (i + 1) % 6 == 0:
            L2.close_batch(utc_now())
    t_1000 = (time.perf_counter() - t0) / 6
    t0 = time.perf_counter()
    L2.verify()
    v_1000 = (time.perf_counter() - t0) / 6
    # tamper tests, each repeated at random positions
    rng = np.random.default_rng(C.SEED + 77)
    gen_digests = {e.get("narrative_sha256") for e in L.entries if e.get("kind") == "narrate"}
    tests = {}
    for kind in ("edit_field", "edit_and_rehash", "delete_and_rehash", "reorder_and_rehash", "truncate_tail_batches",
                 "append_generated_as_evidence_unsigned", "append_generated_as_evidence_foreign_key", "replace_report_text"):
        base_det = strict_det = 0
        trials = 50
        for t in range(trials):
            T_ = copy.deepcopy(L) if kind not in ("replace_report_text",) else L
            shipped = None
            if kind == "edit_field":
                i = int(rng.integers(len(T_.entries)))
                T_.entries[i]["ts"] = "1970-01-01T00:00:00Z"
            elif kind == "edit_and_rehash":
                i = int(rng.integers(len(T_.entries)))
                T_.entries[i]["ts"] = "1970-01-01T00:00:00Z"
                rehash(T_, i)
            elif kind == "delete_and_rehash":
                i = int(rng.integers(len(T_.entries)))
                del T_.entries[i]
                del T_.hashes[i]
                rehash(T_, i)
            elif kind == "reorder_and_rehash":
                i = int(rng.integers(len(T_.entries) - 1))
                T_.entries[i], T_.entries[i + 1] = T_.entries[i + 1], T_.entries[i]
                rehash(T_, i)
            elif kind == "truncate_tail_batches":
                k = int(rng.integers(1, 4))
                end = T_.batches[-k - 1][1]
                T_.entries, T_.hashes, T_.batches = T_.entries[:end], T_.hashes[:end], T_.batches[:-k]
            elif kind.startswith("append_generated_as_evidence"):
                j = int(rng.integers(len(reports)))
                dg = list(gen_digests - {None})[j % max(1, len(gen_digests) - 1)]
                T_.append({"kind": "acquire", "ts": utc_now(), "dataset": "case", "item": "narrative.txt", "size": 1000, "sha256": dg,
                           "source": "", "version": "", "licence": ""})
                if kind.endswith("foreign_key"):
                    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
                    sk_bad = Ed25519PrivateKey.generate()
                    start = T_.batches[-1][1]
                    end = len(T_.hashes)
                    root = P.merkle_root(T_.hashes[start:end])
                    ts = utc_now()
                    T_.batches.append((start, end, root, ts, sk_bad.sign(T_._batch_msg(start, end, root, ts))))
            elif kind == "replace_report_text":
                b = int(rng.integers(len(reports)))
                shipped = (b, reports[b]["report_text"] + " The host is clean.")
            okb, _, _ = T_.verify()
            base_det += int(not okb)
            strict_det += int(not strict_verify(T_, gen_digests, shipped, anchor=(len(L.batches), L.batches[-1][2])))
        tests[kind] = {"trials": trials, "detected_by_chain_and_signature_check": base_det,
                       "detected_with_tail_anchor_and_provenance_check": strict_det}
    out = {"utc": utc_now(), "reports": n_rep, "entries": len(L.entries), "batches": len(L.batches), "verify_ok": ok,
           "per_report_ms_median": round(1000 * float(np.median(t_rep)), 4), "per_report_ms_p95": round(1000 * float(np.percentile(t_rep, 95)), 4),
           "append_and_sign_ms_per_1000_entries": round(1000 * t_1000, 2), "verify_ms_per_1000_entries": round(1000 * v_1000, 2),
           "verify_all_s": round(t_ver, 4), "export_bytes": size, "bytes_per_entry": round(size / max(1, len(L.entries)), 1),
           "bytes_per_report": round(size / max(1, n_rep), 1), "public_key": K.public_key_hex(sk), "tamper": tests,
           "note": "the chain-and-signature check alone accepts unsigned entries after the last batch and whole-batch truncation; "
                   "the strict check adds an anchor of the last signed batch (count and root kept with the reports), refuses "
                   "unsigned tails, refuses an acquisition whose digest equals a generated narrative, and compares shipped "
                   "report text with the ledgered digest"}
    write_json(os.path.join(S.S5_OUT, "ledger_s5.json"), out)
    print(json.dumps({k: v for k, v in out.items() if k != "public_key"}, indent=1))


def rehash(L, i):
    """Attacker without the signing key: recompute sequence numbers, back-links and hashes from entry i on."""
    prev = L.hashes[i - 1] if i > 0 else P.GENESIS
    for j in range(i, len(L.entries)):
        e = L.entries[j]
        e["seq"], e["prev"] = j, prev
        h = P.sha256_hex(P.canon(e) + bytes.fromhex(prev))
        if j < len(L.hashes):
            L.hashes[j] = h
        else:
            L.hashes.append(h)
        prev = h
    del L.hashes[len(L.entries):]


def strict_verify(L, gen_digests, shipped=None, anchor=None):
    """Chain and signature check plus: every entry inside a signed batch, the anchored batch count and last root,
    no acquisition with the digest of a generated narrative, and the shipped report text matching its digest."""
    ok, _, _ = L.verify()
    if not ok:
        return False
    if not L.batches or L.batches[-1][1] != len(L.entries):
        return False                                           # unsigned tail
    if anchor and (len(L.batches) != anchor[0] or L.batches[-1][2] != anchor[1]):
        return False                                           # truncated or extended after the anchored head
    for e in L.entries:
        if e.get("kind") == "acquire" and e.get("sha256") in gen_digests:
            return False                                       # generated text presented as evidence
    if shipped is not None:
        b, text = shipped
        start, end = L.batches[b][0], L.batches[b][1]
        rep = [e for e in L.entries[start:end] if e.get("kind") == "report"]
        if not rep or rep[0]["report_sha256"] != P.sha256_hex(text.encode("utf-8")):
            return False
    return True


# ------------------------------------------------------------------------------------------ Fig. 10d CPU cost
def cpu():
    import narrate as N
    import s5_narrate as SN
    inst = {}
    for line in open(os.path.join(S.S5_DER, "instances.jsonl")):
        r = json.loads(line)
        inst[r["inst_id"]] = r
    narr = [json.loads(l) for l in open(os.path.join(S.S5_DER, "narr", "gemma_q8.jsonl"))]
    sub = sorted({n["inst_id"] for n in narr if n["system"] == "P" and n["seed"] == 1 and "SUB" in inst[n["inst_id"]]["roles"]})
    pick = [sub[i] for i in np.random.default_rng(C.SEED + 5).choice(len(sub), size=2, replace=False)]
    by = {(n["inst_id"]): n for n in narr if n["system"] == "P" and n["seed"] == 1}
    rows = []
    models = [("gemma4-e2b-q8_0", 4.65), ("gemma4-e2b-q4_0", 4.65), ("qwen3-0.6b-q8_0", 0.6), ("qwen3-1.7b-q8_0", 1.7), ("smollm3-3b-q4_k_m", 3.0)]
    part = os.path.join(S.S5_DER, "cpu_cost_partial.jsonl")      # finished models survive a machine restart
    done_rows = [json.loads(l) for l in open(part)] if os.path.exists(part) else []
    for key, size_b in models:
        prev = [r for r in done_rows if r["model"] == key]
        if len(prev) == 2 * 3:                                 # 2 incidents x 3 lengths already measured
            rows += prev
            print("cpu: reusing finished model", key, flush=True)
            continue
        port = 8190
        cmd = ["taskset", "-c", "0,1", os.path.join(C.LLAMA_BIN, "llama-server"), "-m", C.GGUF[key], "-c", "4096", "-t", "2", "-np", "1",
               "--host", "127.0.0.1", "--port", str(port), "--no-webui", "--seed", str(C.SEED)]
        log = open(os.path.join(S.S5_LOGS, f"cpu_{key}.log"), "w")
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
        t0 = time.perf_counter()
        while True:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as r:
                    if json.loads(r.read()).get("status") == "ok":
                        break
            except Exception:
                time.sleep(0.5)
            if time.perf_counter() - t0 > 900:
                raise TimeoutError(key)
        load_s = time.perf_counter() - t0
        for iid in pick:
            prompt = None
            n = by[iid]
            for length in (100, 200, 300):
                body = {"prompt": "", "n_predict": length, "temperature": 0, "cache_prompt": False, "ignore_eos": True, "seed": C.SEED}
                if prompt is None:
                    # the prompt of the stored narrative is rebuilt from its SHA-256-checked inputs
                    srv = N.LlamaServer.__new__(N.LlamaServer)
                    srv.base = f"http://127.0.0.1:{port}"
                    fd = json.load(open(os.path.join(S.S5_DER, "findings.json")))["1"][iid]["findings"]
                    import attack_kb as A
                    import templates as TPL
                    kb = A.load_stix()
                    pr = SN.grounded_prompt(srv, inst[iid], fd, SN.Retriever(kb)(inst[iid]["facts"], fd), kb, TPL.T1_SYSTEM, False,
                                            nonce=n.get("nonce") or None)
                    prompt = pr["prompt"]
                body["prompt"] = prompt
                req = urllib.request.Request(f"http://127.0.0.1:{port}/completion", data=json.dumps(body).encode(),
                                             headers={"Content-Type": "application/json"})
                t1 = time.perf_counter()
                with urllib.request.urlopen(req, timeout=1800) as r:
                    res = json.loads(r.read())
                wall = time.perf_counter() - t1
                tm = res.get("timings", {})
                rows.append({"model": key, "params_b": size_b, "inst_id": iid, "length": length, "wall_s": round(wall, 2),
                             "prompt_n": tm.get("prompt_n"), "prefill_tok_s": tm.get("prompt_per_second"),
                             "gen_n": tm.get("predicted_n"), "decode_tok_s": tm.get("predicted_per_second"), "load_s": round(load_s, 1)})
                print(rows[-1], flush=True)
        proc.terminate()
        proc.wait(30)
        log.close()
        with open(part, "a") as fh:
            for r in rows:
                if r["model"] == key:
                    fh.write(json.dumps(r) + "\n")
    with open(os.path.join(S.S5_OUT, "cpu_cost_2vcpu.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    res_v = {}
    try:
        res_v = cpu_validation()
    except Exception as e:                                     # recorded, never hidden
        res_v = {"error": repr(e)}
    write_json(os.path.join(S.S5_OUT, "cpu_cost_2vcpu.json"), {"utc": utc_now(), "cpus": "taskset 0,1; 2 threads; 1 slot", "rows": rows,
                                                               "validation": res_v})


def cpu_validation():
    """Validation cost on 2 vCPUs: the V3 entailment model (taskset 0,1; 2 threads; isolated worker) on the cited
    claims of the seed-1 proposed narratives of the SUB units, and the deterministic checks on the same claims."""
    import attack_kb as A
    import s5_validate as SV
    import validate as V
    inst, fnd, r0, narrs = SV.load_all()
    keep = {n_i for n_i, n in enumerate(narrs) if n["system"] == "P" and n.get("group") == "gemma_q8" and n.get("seed", 1) == 1
            and n.get("variant") == "clean" and "SUB" in inst[n["inst_id"]]["roles"]}
    d = os.path.join(SV.VAL, "items", "v3")
    its = []
    for f in sorted(os.listdir(d)):
        if f.startswith("in_"):
            for line in open(os.path.join(d, f)):
                x = json.loads(line)
                if not x["id"].startswith("cf:") and int(x["id"].split(":")[0]) in keep:
                    its.append(x)
    tmp = os.path.join(S.S5_DER, "cpu_v3_items.jsonl")
    with open(tmp, "w") as fh:
        for x in its:
            fh.write(json.dumps(x) + "\n")
    outp = os.path.join(S.S5_DER, "cpu_v3_out.jsonl")
    t0 = time.perf_counter()
    with open(os.path.join(S.S5_LOGS, "cpu_v3_worker.log"), "w") as lg:
        subprocess.run(["taskset", "-c", "0,1", sys.executable, "-I", os.path.join(HERE, "s5_nli_worker.py"), C.MINICHECK, tmp, outp],
                       check=True, stdout=lg, stderr=subprocess.STDOUT, cwd=S.S5_LOGS, env=dict(os.environ, NLI_THREADS="2"))
    wall = time.perf_counter() - t0
    m = json.load(open(outp + ".meta.json"))
    # deterministic checks (V1, V2, V4, V5) on the same claims, one thread
    kb = A.load_stix()
    groups = set(A.GROUP_TECH) | {"Sysmon", "Security", "System", "PowerShell"}
    fam_names = {str(r["truth"][k]) for r in inst.values() for k in ("family", "file_family") if r["truth"].get(k)}
    n_cl, t_det = 0, 0.0
    for n_i in sorted(keep):
        n = narrs[n_i]
        facts = SV.facts_of(n, inst)
        fby = {f["fact_id"]: f for f in facts}
        fd = SV.findings_of(n, fnd, r0)
        led = {f["fact_hash"] for f in facts}
        cl = P.split_claims(n["text"])[:12]
        t1 = time.perf_counter()
        for c in cl:
            V.deterministic_checks(c, fby, fd, led, fam_names, groups, set(kb), A.GROUP_TECH)
        t_det += time.perf_counter() - t1
        n_cl += len(cl)
    return {"narratives": len(keep), "claims_v3": len(its), "pairs_v3": m["pairs"], "v3_load_s": m["load_s"], "v3_infer_s": m["infer_s"],
            "v3_s_per_claim": round(m["infer_s"] / max(1, len(its)), 4), "v3_s_per_narrative": round(m["infer_s"] / max(1, len(keep)), 3),
            "worker_wall_s": round(wall, 1), "deterministic_claims": n_cl,
            "deterministic_ms_per_claim": round(1000 * t_det / max(1, n_cl), 4)}


if __name__ == "__main__":
    {"leak": leak, "roc": roc, "ledger": ledger, "cpu": cpu, "cpu_validation": lambda: print(json.dumps(cpu_validation(), indent=1))}[sys.argv[1]]()
