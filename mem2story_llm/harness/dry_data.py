# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Dry run, part 1 (data): full splits and base-rate streams, quantile tables (training data only), the 5%
time-stratified subset, evidence facts, anti-forensic masks with detector recall, the missingness-leakage
check and the frozen replay set. Usage: python -I dry_data.py"""
import json                                                   # outputs
import os                                                     # paths
import pickle                                                 # local derived objects written and read by this harness only
import sys                                                    # module path
import time                                                   # timing
from collections import Counter                               # counts

import numpy as np                                            # arrays
import pandas as pd                                           # tables

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_e1 as B                                          # task lists and L1 loading
import config as C                                            # constants
import e1_features as F                                       # detectors, privacy, windows
import facts as FX                                            # fact builders
import keys as K                                              # role keys
import leakage as LK                                          # mask-only AUC
import masks as M                                             # mask families
import replays as RP                                          # frozen replay set
import s2proto as P                                           # QuantileTable
import splits as SP                                           # splits and subset
import tables as T                                            # D2, D4
from common import stage, write_json, utc_now                 # helpers

OUT = os.path.join(C.OUT, "dryrun")
DER = os.path.join(C.DERIVED, "dryrun")
E1_DIR = os.path.join(C.DERIVED, "e1")
UNIT_DIR = os.path.join(E1_DIR, "units")


def pct(a):
    """Median, quartiles and range of an array (empty dict for an empty array)."""
    a = np.asarray(a, float)
    if a.size == 0:
        return {}
    return {"n": int(a.size), "median": float(np.median(a)), "q1": float(np.percentile(a, 25)),
            "q3": float(np.percentile(a, 75)), "max": float(a.max())}


def main():
    """Data side of the dry run: splits, base-rate streams, quantile tables, 5% subset, facts, masks, leakage check and replay sets."""
    C.ensure_dirs()
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(DER, exist_ok=True)
    R = {"started_utc": utc_now(), "seed": C.SEED}

    # ------------------------------------------------------------------ splits on the full data
    with stage("dry.splits") as st:
        units = pd.read_csv(os.path.join(E1_DIR, "e1_units_all.csv"), dtype={"unit_id": str}, keep_default_na=False)
        for c in ("n_events", "n_windows", "year", "n_phi"):
            units[c] = pd.to_numeric(units[c], errors="coerce").fillna(0).astype(int)
        d1 = SP.d1_split(units)
        d3 = SP.d3_split(units)
        o2 = units[(units["source"] == "O2") & (units["n_events"] > 0)].copy()
        o2["split"] = "test_optional"
        df2, feats2, groups2, rep2 = T.load_d2()
        s2 = SP.d2_split(df2, T.d2_benign_groups(df2, feats2))
        df2["split"] = s2
        meta4, X4, names4, groups4, rep4 = T.load_d4()
        D4d, dn = T.e3_derived(X4, names4)
        X4f = np.c_[X4, D4d]
        names4f, groups4f = names4 + dn, groups4 + ["ByteEntropyHistogram", "ByteHistogram"]
        m4 = SP.d4_split(meta4)
        R["cleaning"] = {"D2": rep2, "D4": rep4,
                         "D1": {"incidents_built": int((units["source"] == "D1").sum()),
                                "incidents_without_windows_events": int(((units["source"] == "D1") & (units["n_events"] == 0)).sum()),
                                "duplicate_descriptors": len(json.load(open(os.path.join(E1_DIR, "e1_duplicates_all.json"))))},
                         "D3": {"archives": int((units["source"] == "D3").sum()),
                                "archives_without_windows_events": int(((units["source"] == "D3") & (units["n_events"] == 0)).sum())}}
        R["splits"] = {"D1": d1["split"].value_counts().to_dict(), "D3": d3["split"].value_counts().to_dict(),
                       "O2": o2["split"].value_counts().to_dict(),
                       "D2": {f"{k}_{'malware' if l else 'benign'}": int(v) for (k, l), v in
                              df2.groupby(["split", "label"]).size().items()},
                       "D4": m4["split"].value_counts().to_dict(),
                       "D4_classes_train": int(m4.loc[m4.split == "train", "class"].nunique()),
                       "D4_novel_families": int(m4.loc[m4.novel, "label"].nunique())}
        d1[["unit_id", "name", "date", "year", "split"]].to_csv(os.path.join(DER, "split_d1.csv"), index=False)
        d3[["unit_id", "name", "split"]].to_csv(os.path.join(DER, "split_d3.csv"), index=False)
        df2[["unit_id", "label", "category", "family", "year", "split"]].to_csv(os.path.join(DER, "split_d2.csv"))
        m4[["unit_id", "sha256", "family", "class", "year", "novel", "split"]].to_csv(os.path.join(DER, "split_d4.csv"))
        streams = SP.base_rate_streams(df2.index[(df2.split == "test") & (df2.label == 0)].to_numpy(),
                                       df2.index[(df2.split == "test") & (df2.label == 1)].to_numpy())
        with open(os.path.join(DER, "base_rate_streams_d2.json"), "w") as fh:
            json.dump(streams, fh)
        R["base_rate_streams"] = [{k: s[k] for k in ("pi", "n_benign", "n_malware")} for s in streams if s["rep"] == 0]
        st["n"] = len(units)

    # ------------------------------------------------------------------ quantile tables (training data only)
    with stage("dry.quantiles") as st:
        tr_units = d1[d1.split == "train"]["unit_id"].tolist()
        qt1, n1 = FX.e1_quantiles([os.path.join(UNIT_DIR, u + ".npz") for u in tr_units])
        ben_tr = df2[(df2.split == "train") & (df2.label == 0)]
        qt2 = P.QuantileTable.fit(feats2, ben_tr[feats2].to_numpy(float))
        tr4 = (m4.split == "train").to_numpy()
        qt3 = P.QuantileTable.fit(names4f, X4f[tr4].astype(np.float64))
        R["quantile_tables"] = {"E1_windows": n1, "E1_incidents": len(tr_units), "E2_benign_records": int(len(ben_tr)),
                                "E3_samples": int(tr4.sum())}
        with open(os.path.join(DER, "quantile_tables.pkl"), "wb") as fh:
            pickle.dump({"E1": qt1, "E2": qt2, "E3": qt3}, fh)

    # ------------------------------------------------------------------ 5% time-stratified subset
    with stage("dry.subset") as st:
        sub1 = d1.loc[SP.time_stratified(d1, "year", salt=1)]
        sub3 = d3.loc[SP.time_stratified(d3.assign(y=d3["year"]), "y", salt=3)]
        sub_o2 = o2.loc[SP.time_stratified(o2.assign(y=0), "y", salt=5)]
        strat2 = np.where(df2.label == 1, "m" + df2["year"].astype("Int64").astype(str), "b" + df2["split"].astype(str))
        sub2 = df2.loc[SP.time_stratified(df2[df2.split != "excluded"].assign(st=strat2[df2.split != "excluded"]), "st", salt=2)]
        sub4 = m4.loc[SP.time_stratified(m4[m4.split != "excluded"], "year", salt=4)]
        R["subset"] = {"D1": sub1["split"].value_counts().to_dict(), "D3": len(sub3), "O2": len(sub_o2),
                       "D2": {f"{k}_{'malware' if l else 'benign'}": int(v) for (k, l), v in sub2.groupby(["split", "label"]).size().items()},
                       "D4": sub4["split"].value_counts().to_dict(),
                       "D1_years": sub1["year"].value_counts().sort_index().to_dict()}
        subset = {"D1": sub1["unit_id"].tolist(), "D3": sub3["unit_id"].tolist(), "O2": sub_o2["unit_id"].tolist(),
                  "D2": [int(i) for i in sub2.index], "D4": [int(i) for i in sub4.index]}
        with open(os.path.join(DER, "subset.json"), "w") as fh:
            json.dump(subset, fh)

    # ------------------------------------------------------------------ evidence facts for the subset
    fact_store = {}
    with stage("dry.facts_E1") as st:
        t0 = time.perf_counter()
        nf = []
        for u in subset["D1"] + subset["D3"] + subset["O2"]:
            minutes, X, vec = FX.load_unit(UNIT_DIR, u)
            side = FX.load_side(UNIT_DIR, u)
            fs = FX.e1_facts(u, minutes, X, side, qt1)
            fact_store[u] = fs
            nf.append(len(fs))
        st["units"] = len(nf)
        R["facts_E1"] = {"per_incident": pct(nf), "ms_per_incident": round(1000 * (time.perf_counter() - t0) / max(1, len(nf)), 2),
                         "at_cap": float(np.mean(np.array(nf) >= P.K_MAX)) if nf else None,
                         "kinds": dict(Counter(f["kind"] for u in fact_store for f in fact_store[u])),
                         "string_facts": sum(1 for u in fact_store for f in fact_store[u] if f["direction"] == "string")}
    with stage("dry.facts_E2") as st:
        t0 = time.perf_counter()
        nf_m, nf_b, at_m, at_b = [], [], [], []
        for i in subset["D2"]:
            r = df2.loc[i]
            fs = FX.table_facts(r["unit_id"], "E2", feats2, groups2, r[feats2].to_numpy(float), qt2,
                                f"snapshot:{r['source_hash'][:12]}", r["source_hash"], always=T.D2_ALWAYS)
            fact_store[r["unit_id"]] = fs
            n_at = sum(1 for f in fs if f["direction"] != "within")
            (nf_m if r["label"] else nf_b).append(len(fs))
            (at_m if r["label"] else at_b).append(n_at)
        R["facts_E2"] = {"malware": pct(nf_m), "benign": pct(nf_b), "atypical_malware": pct(at_m), "atypical_benign": pct(at_b),
                         "ms_per_record": round(1000 * (time.perf_counter() - t0) / max(1, len(subset["D2"])), 3)}
        st["records"] = len(subset["D2"])
    with stage("dry.facts_E3") as st:
        t0 = time.perf_counter()
        nf = []
        for i in subset["D4"]:
            r = m4.loc[i]
            fs = FX.table_facts(r["unit_id"], "E3", names4f, groups4f, X4f[i].astype(float), qt3, r["window"],
                                r["source_hash"], candidate=T.INTERPRETABLE)
            fact_store[r["unit_id"]] = fs
            nf.append(len(fs))
        R["facts_E3"] = {"per_sample": pct(nf), "ms_per_sample": round(1000 * (time.perf_counter() - t0) / max(1, len(nf)), 3),
                         "candidate_features": sum(1 for n in names4f if T.INTERPRETABLE(n))}
        st["samples"] = len(nf)
    with open(os.path.join(DER, "facts_subset.jsonl"), "w") as fh:
        for u, fs in fact_store.items():
            for f in fs:
                fh.write(FX.fact_store_line(f) + "\n")

    # ------------------------------------------------------------------ E1 masks and detector recall
    with stage("dry.masks_E1") as st:
        tasks = {t["unit_id"]: t for t in B.d1_tasks()[0]}
        rows = []
        for u in subset["D1"]:
            t = tasks.get(u)
            if t is None:
                continue
            evs, _ = F.clean_events(B.load_events(t))
            base_phi = {p["artefact"] for p in F.detect_gaps(evs)}
            for fam in M.E1_FAMILIES:
                for keep in ((True, False) if fam not in ("file_deletion",) else (False,)):
                    mev, info = M.e1_mask(evs, fam, u, keep_indicator=keep)
                    if info["removed"] == 0 and info["altered"] == 0:
                        continue                               # family not applicable to this incident
                    mev, _ = F.clean_events(mev)
                    phi = F.detect_gaps(mev)
                    new = sorted({p["artefact"] for p in phi} - base_phi)
                    rows.append({"unit_id": u, "family": fam, "technique": info["technique"], "keep_indicator": keep,
                                 "channel": info["channel"], "removed": info["removed"], "altered": info["altered"],
                                 "detected": bool(new), "new_detector_facts": ";".join(new)})
        rec = pd.DataFrame(rows)
        rec.to_csv(os.path.join(OUT, "e1_mask_detection_subset.csv"), index=False)
        R["e1_mask_detection"] = ({f"{k[0]}|indicator={k[1]}": {"n": int(len(g)), "recall": round(float(g.detected.mean()), 3)}
                                   for k, g in rec.groupby(["family", "keep_indicator"])} if len(rec) else {})
        st["trials"] = len(rec)

    # ------------------------------------------------------------------ E2 feature masks, hiding, leakage
    with stage("dry.masks_E2_leakage") as st:
        S = df2.loc[subset["D2"]]
        Xs, ys, ids = S[feats2].to_numpy(float), S["label"].to_numpy(int), S["unit_id"].tolist()
        curve = []
        for mech in ("MCAR", "MAR", "MNAR"):
            for rate in C.MASK_RATES:
                Mk = M.feature_mask(Xs, mech, rate, ids, driver_col=feats2.index("pslist.nproc"), salt="e2")
                Xm = Xs.copy()
                Xm[Mk] = np.nan
                n_at = {0: [], 1: []}
                for i in range(len(Xm)):
                    masked = tuple(g for g in sorted(set(groups2)) if all(Mk[i, j] for j, gg in enumerate(groups2) if gg == g))
                    fs = FX.table_facts(ids[i], "E2", feats2, groups2, Xm[i], qt2, "snapshot:x", "0" * 64,
                                        always=T.D2_ALWAYS, masked_groups=masked)
                    n_at[ys[i]].append(sum(1 for f in fs if f["direction"] in ("above", "below")))
                lk = LK.mask_only_auc(Mk, ys)
                lk_m = lk_r = None
                if mech in ("MAR", "MNAR"):                    # class-matched variants (fix proposed at S4)
                    ref = (ys == 1) & (np.random.default_rng(C.SEED + 23).random(len(ys)) < 0.5)   # reference half
                    ev = ~ref                                  # other malicious half + all benign records
                    dc = feats2.index("pslist.nproc")
                    Mm, gm = M.class_matched_mask(Xs, ys, mech, rate, ids, driver_col=dc, salt="e2", ref=ref, how="rows",
                                                  return_groups=True)
                    lk_m = LK.mask_only_auc(Mm[ev], ys[ev], groups=gm[ev])
                    lk_m["plain_cv_auc"] = LK.mask_only_auc(Mm[ev], ys[ev])["auc"]
                    lk_m["rate_malware"] = round(float(Mm[ev & (ys == 1)].mean()), 4)
                    lk_m["rate_benign"] = round(float(Mm[ys == 0].mean()), 4)
                    Mr = M.class_matched_mask(Xs, ys, mech, rate, ids, driver_col=dc, salt="e2", ref=ref, how="rates")
                    lk_r = LK.mask_only_auc(Mr[ev], ys[ev])
                    lk_r["rate_malware"] = round(float(Mr[ev & (ys == 1)].mean()), 4)
                    lk_r["rate_benign"] = round(float(Mr[ys == 0].mean()), 4)
                    lk_r["same_sample_rates_auc"] = LK.mask_only_auc(
                        M.class_matched_mask(Xs, ys, mech, rate, ids, driver_col=dc, salt="e2", how="rates"), ys)["auc"]
                curve.append({"mechanism": mech, "rate": rate, "observed_rate": round(float(Mk.mean()), 4),
                              "leakage_class_matched": lk_m, "leakage_class_matched_rates_only": lk_r,
                              "rate_malware": round(float(Mk[ys == 1].mean()), 4), "rate_benign": round(float(Mk[ys == 0].mean()), 4),
                              "atypical_facts_malware_median": float(np.median(n_at[1])),
                              "atypical_facts_benign_median": float(np.median(n_at[0])), "leakage": lk})
        R["e2_mask_curve"] = curve
        fams = ["MCAR", "MAR", "MNAR", "T1014", "T1055", "T1055.012", "T1564", None]
        assign = [M.pick(r, fams[:-1], 0.7, salt="e2fam") for r in ids]
        rates = [0.1, 0.3, 0.5, 0.7, 0.9]
        dc = feats2.index("pslist.nproc")
        ref_mix = (ys == 1) & (np.random.default_rng(C.SEED + 29).random(len(ys)) < 0.5)   # reference half for the mixture
        ev_mix = ~ref_mix
        dummies = pd.get_dummies(pd.Series(assign, dtype="object").fillna("none")).to_numpy()

        def mixture(matched):
            """Mask mixture over the label-blind family assignment. MAR/MNAR masks are computed on the whole
            matrix (MNAR standardises over records; an earlier version applied it to one record at a time,
            which reduced it to MCAR), plain or class-matched by propensity transplant (group-aware CV)."""
            pre = {}
            for mech in ("MAR", "MNAR"):
                for rate in rates:
                    pre[(mech, rate)] = (M.class_matched_mask(Xs, ys, mech, rate, ids, driver_col=dc, salt="mix", ref=ref_mix,
                                                              return_groups=True)
                                         if matched else (M.feature_mask(Xs, mech, rate, ids, driver_col=dc, salt="mix"),
                                                          np.arange(len(ys))))
            Mall = np.zeros_like(Xs, dtype=bool)
            grp = np.arange(len(ys))
            for i, (rid, fam) in enumerate(zip(ids, assign)):
                if fam is None:
                    continue
                if fam in M.E2_HIDING:
                    Mall[i] = np.array([g in M.E2_HIDING[fam] for g in groups2])
                else:
                    rate = rates[int(M.rng_for(rid, "rate").integers(len(rates)))]
                    if fam == "MCAR":
                        Mall[i] = M.feature_mask(Xs[i:i + 1], "MCAR", rate, [rid], salt="mix")[0]
                    else:
                        Mall[i] = pre[(fam, rate)][0][i]
                        grp[i] = pre[(fam, rate)][1][i]
            return LK.mask_only_auc(np.c_[Mall, dummies][ev_mix], ys[ev_mix], groups=grp[ev_mix] if matched else None)

        lk_mixed = mixture(matched=True)
        lk_mixed_plain = mixture(matched=False)
        rng = np.random.default_rng(C.SEED)
        leaky = rng.random(Xs.shape) < np.where(ys[:, None] == 1, 0.5, 0.1)     # positive control: rates differ by class
        R["leakage"] = {"E2_matched_mixture": lk_mixed, "E2_plain_mixture": lk_mixed_plain,
                        "E2_positive_control_unmatched": LK.mask_only_auc(leaky, ys)}
        hid = []
        ben_ref = df2[(df2.split == "train") & (df2.label == 0)][feats2].to_numpy(float)
        mal_idx = np.where(ys == 1)[0]
        for tech, tg in M.E2_HIDING.items():
            for mode in ("tamper", "drop"):
                Xh = M.group_tamper(Xs[mal_idx], groups2, set(tg), mode, ben_ref, [ids[i] for i in mal_idx], salt=tech)
                before, after, gaps = [], [], []
                for k, i in enumerate(mal_idx):
                    f0 = FX.table_facts(ids[i], "E2", feats2, groups2, Xs[i], qt2, "s", "0" * 64, always=T.D2_ALWAYS)
                    masked = tuple(sorted(set(tg))) if mode == "drop" else ()
                    f1 = FX.table_facts(ids[i], "E2", feats2, groups2, Xh[k], qt2, "s", "0" * 64, always=T.D2_ALWAYS,
                                        masked_groups=masked)
                    before.append(sum(1 for f in f0 if f["group"] in tg and f["direction"] in ("above", "below")))
                    after.append(sum(1 for f in f1 if f["group"] in tg and f["direction"] in ("above", "below")))
                    gaps.append(sum(1 for f in f1 if f["kind"] == "gap"))
                hid.append({"technique": tech, "groups": tg, "mode": mode, "records": int(len(mal_idx)),
                            "atypical_target_facts_before_median": float(np.median(before)),
                            "atypical_target_facts_after_median": float(np.median(after)),
                            "gap_facts_after_median": float(np.median(gaps))})
        R["e2_memory_hiding"] = hid
        st["records"] = len(Xs)

    with stage("dry.masks_E3") as st:
        S4 = m4.loc[subset["D4"]]
        idx4 = S4.index.to_numpy()
        prof = M.packed_profile(names4f)
        pk = []
        for tech, tg in M.E3_PACKING.items():
            for mode in ("tamper", "drop"):
                Xp = M.group_tamper(X4f[idx4], groups4f, set(tg), mode, prof if mode == "tamper" else None,
                                    S4["unit_id"].tolist(), salt=tech)
                before, after, gaps = [], [], []
                for k, i in enumerate(idx4):
                    f0 = FX.table_facts(S4.loc[i, "unit_id"], "E3", names4f, groups4f, X4f[i].astype(float), qt3, "f", "0" * 64,
                                        candidate=T.INTERPRETABLE)
                    masked = tuple(sorted(set(tg))) if mode == "drop" else ()
                    f1 = FX.table_facts(S4.loc[i, "unit_id"], "E3", names4f, groups4f, Xp[k], qt3, "f", "0" * 64,
                                        candidate=T.INTERPRETABLE, masked_groups=masked)
                    before.append(sum(1 for f in f0 if f["group"] in tg and f["direction"] in ("above", "below")))
                    after.append(sum(1 for f in f1 if f["group"] in tg and f["direction"] in ("above", "below")))
                    gaps.append(sum(1 for f in f1 if f["kind"] == "gap"))
                pk.append({"technique": tech, "groups": tg, "mode": mode, "samples": int(len(idx4)),
                           "target_facts_before_median": float(np.median(before)),
                           "target_facts_after_median": float(np.median(after)),
                           "gap_facts_after_median": float(np.median(gaps))})
        R["e3_packing"] = pk
        st["samples"] = len(idx4)

    with stage("dry.leakage_E1") as st:
        S1 = d1[d1.unit_id.isin(subset["D1"])]
        desc = pd.read_csv(C.D1_DESC, dtype=str, keep_default_na=False).set_index("path")
        y1 = np.array([1 if desc.loc[n, "evidence_destroying_labels"] else 0 for n in S1["name"]])
        fams1 = list(M.E1_FAMILIES)
        a1 = [M.pick(u, fams1, 0.7, salt="e1fam") for u in S1["unit_id"]]
        M1 = pd.get_dummies(pd.Series(a1, dtype="object").fillna("none")).to_numpy(float)
        R["leakage"]["E1_matched_family_assignment"] = (LK.mask_only_auc(M1, y1, folds=min(5, int(min(y1.sum(), (1 - y1).sum()))))
                                                        if min(y1.sum(), (1 - y1).sum()) >= 2 else
                                                        {"skipped": "fewer than 2 incidents in a class in the 5% subset",
                                                         "n_pos": int(y1.sum()), "n_neg": int((1 - y1).sum())})

    with stage("dry.replays") as st:
        fr = RP.freeze(os.path.join(E1_DIR, "e1_units_all.csv"), UNIT_DIR, os.path.join(OUT, "replay_set_frozen.json"))
        fired = [it for it in fr["items"] if it["detector_facts"]]
        R["replays"] = {"count": fr["count"], "sha256": fr["sha256"], "in_e1_build": sum(1 for it in fr["items"] if it["in_e1_build"]),
                        "with_detector_facts": len(fired),
                        "detector_fact_kinds": dict(Counter(k for it in fr["items"] for k in it["detector_facts"])),
                        "in_subset": sum(1 for it in fr["items"] if it["unit_id"] in set(subset["D1"])),
                        "by_period": dict(Counter("train" if (it["split_year"] or 0) <= 2024 else "test" for it in fr["items"]))}
        cf = RP.confirm(fr, os.path.join(OUT, "replay_set_confirmed.json"))      # logs show the event (S0 rule)
        R["replays"]["confirmed"] = {"count": cf["count"], "sha256": cf["sha256"],
                                     "by_period": dict(Counter("train" if (it["split_year"] or 0) <= 2024 else "test"
                                                               for it in cf["items"])),
                                     "by_label": dict(Counter(it["techniques_v20_1"] for it in cf["items"])),
                                     "shown_events": dict(Counter(k for it in cf["items"] for k in it["shown_events"]))}
        st["n"] = fr["count"]

    R["finished_utc"] = utc_now()
    write_json(os.path.join(OUT, "data_summary.json"), R)
    print(json.dumps({k: R[k] for k in ("splits", "subset", "facts_E1", "facts_E2", "facts_E3", "leakage", "replays")},
                     indent=1, default=str))


if __name__ == "__main__":
    main()
