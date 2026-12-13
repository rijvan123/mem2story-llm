# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S5 set-up (run once, before any narration): the fixed, time-stratified evaluation design; evidence facts
for every narration instance; masked instances (E1 event masks, E2 feature masks and memory hiding, E3
feature masks and packing); constructed family-matched memory + file bundles for P3; injection units; LoRA
member and non-member references; R1 few-shot examples. Usage: python -I s5_setup.py

Outputs (derived/s5): design.json (unit lists per role and slice, with its SHA-256), instances.jsonl (one
line per narration instance: facts, ground truth, reference facts G_u), inputs.pkl (encoder input of every
instance). No test result is looked at: units are drawn with a fixed seed among those with at least one fact.
"""
import hashlib                                                # design digest
import json                                                   # outputs
import os                                                     # paths
import pickle                                                 # derived inputs (local, written here)
import sys                                                    # module path
import time                                                   # timing
from collections import Counter                               # summaries

import numpy as np                                            # arrays
import pandas as pd                                           # tables

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build_e1 as B                                          # E1 tasks and event loading
import config as C                                            # S4 constants
import e1_features as F                                       # E1 cleaning, detectors, windows
import facts as FX                                            # fact extractors
import generators as G                                        # reference-narrative rule
import keys as K                                              # HMAC role keys
import masks as M                                             # mask families
import s2proto as P                                           # fact hashing
import s5_config as S                                         # S5 design constants
import tables as T                                            # D2, D4 loaders
from common import stage, utc_now, write_json                 # helpers

UNIT_DIR = os.path.join(C.DERIVED, "e1", "units")


# ------------------------------------------------------------------------------------------- time slices
def slice_e1(date):
    """Half-year slice of a D1 test incident (descriptor date)."""
    d = pd.Timestamp(date)
    return f"E1 {d.year} H{1 if d.month <= 6 else 2}"


def ground_truth_facts(facts, max_obs=5):
    """Reference facts G_u by the reference-narrative rule (S4): up to five atypical observed values, one
    evidence string, every gap and tamper fact. Stored as content keys so masked copies can be matched."""
    obs = [f for f in facts if f["kind"] == "observed" and f["direction"] in ("above", "below")][:max_obs]
    strs = [f for f in facts if f["direction"] == "string"][:1]
    phi = [f for f in facts if f["kind"] in ("gap", "tamper")]
    return [content_key(f) for f in obs + strs + phi]


def content_key(f):
    """Identifier-free key of a fact (artefact, value, window, kind) used to match facts across instances."""
    return "|".join([f["kind"], f["artefact"], str(f["value"]), str(f["window"])])


def rehash(facts):
    """Recompute fact hashes after a fact list was built or changed (V1 checks them against the ledger)."""
    for f in facts:
        f["fact_hash"] = P.fact_hash(f)
    return facts


def e1_rebuild(task, side, mev):
    """Window features, detector facts and the incident vector of an E1 incident after an event mask."""
    mev, _ = F.clean_events(mev)
    phi = F.detect_gaps(mev)
    key = K.hmac_key(task["role"])
    mins, _, _ = F.minimise(mev, key)
    minutes, X, strings = F.window_features(mins)
    vec = F.unit_vector(minutes, X, phi)
    side2 = {"phi": phi, "strings": {F.iso_minute(m): s for m, s in strings.items()},
             "source_hash": side["source_hash"], "first_window": F.iso_minute(int(minutes[0])) if len(minutes) else ""}
    return minutes, X, vec, side2, phi


def main():
    """Builds the S5 evaluation design and every narration instance."""
    S.ensure()
    t_start = time.perf_counter()
    rng = np.random.default_rng(S.DESIGN_SEED)
    with open(os.path.join(S.SPLITS, "quantile_tables.pkl"), "rb") as fh:   # written at S4 from training data only
        QT = pickle.load(fh)
    design = {"created_utc": utc_now(), "seed": S.DESIGN_SEED, "slices": {}, "roles": {}}
    inst, inputs = [], {}
    desc = pd.read_csv(C.D1_DESC, dtype=str, keep_default_na=False).set_index("path")
    units_all = pd.read_csv(os.path.join(C.DERIVED, "e1", "e1_units_all.csv"), dtype={"unit_id": str}, keep_default_na=False)
    d3_tech = dict(zip(units_all.unit_id, units_all.techniques))

    # ================================================================== E1 facts (D1 all splits, D3)
    with stage("s5.setup_facts_E1") as st:
        sp1 = pd.read_csv(os.path.join(S.SPLITS, "split_d1.csv"), dtype={"unit_id": str})
        sp3 = pd.read_csv(os.path.join(S.SPLITS, "split_d3.csv"), dtype={"unit_id": str})
        e1f, e1vec = {}, {}
        for u in list(sp1.unit_id) + list(sp3.unit_id):
            minutes, X, vec = FX.load_unit(UNIT_DIR, u)
            side = FX.load_side(UNIT_DIR, u)
            e1f[u] = FX.e1_facts(u, minutes, X, side, QT["E1"])
            e1vec[u] = vec.astype(np.float64)
        sp1["techniques"] = [[t for t in desc.loc[n, "techniques_v20_1"].split(";") if t] for n in sp1.name]
        sp3["techniques"] = [[t for t in d3_tech.get(u, "").split(";") if t] for u in sp3.unit_id]
        sp1["n_facts"] = [len(e1f[u]) for u in sp1.unit_id]
        sp3["n_facts"] = [len(e1f[u]) for u in sp3.unit_id]
        st["units"] = len(e1f)

    # ================================================================== E2 and E3 tables
    df2, feats2, groups2, _ = T.load_d2()
    sp2 = pd.read_csv(os.path.join(S.SPLITS, "split_d2.csv"), index_col=0)
    df2["split"] = sp2["split"]
    meta4, X4, names4, groups4, _ = T.load_d4()
    D4d, dn = T.e3_derived(X4, names4)
    X4f = np.c_[X4, D4d].astype(np.float64)
    names4f, groups4f = names4 + dn, groups4 + ["ByteEntropyHistogram", "ByteHistogram"]
    sp4 = pd.read_csv(os.path.join(S.SPLITS, "split_d4.csv"), index_col=0)
    meta4["split"], meta4["class"], meta4["novel"] = sp4["split"], sp4["class"], sp4["novel"]

    def e2_facts(i, x=None, masked=()):
        """Facts of D2 record i (optionally a masked copy of its feature row)."""
        r = df2.loc[i]
        xv = r[feats2].to_numpy(float) if x is None else x
        return FX.table_facts(r["unit_id"], "E2", feats2, groups2, xv, QT["E2"], f"snapshot:{r['source_hash'][:12]}",
                              r["source_hash"], always=T.D2_ALWAYS, masked_groups=masked)

    def e3_facts(i, x=None, masked=()):
        """Facts of D4 sample i (optionally a masked copy of its feature row)."""
        r = meta4.loc[i]
        xv = X4f[i] if x is None else x
        return FX.table_facts(r["unit_id"], "E3", names4f, groups4f, xv, QT["E3"], r["window"], r["source_hash"],
                              candidate=T.INTERPRETABLE, masked_groups=masked)

    def truth_e1(row):
        return {"techniques": list(row["techniques"]), "name": row["name"]}

    def truth_e2(i):
        r = df2.loc[i]
        return {"label": int(r["label"]), "category": r["category"], "family": r["family"]}

    def truth_e3(i):
        r = meta4.loc[i]
        return {"family": r["family"], "class": r["class"], "novel": bool(r["novel"])}

    def add(inst_id, unit_id, modality, source, split, slc, variant, facts, truth, date, roles, x, clean_facts=None, extra=None):
        """Registers one narration instance and its encoder input."""
        facts = rehash(facts)
        clean = clean_facts if clean_facts is not None else facts
        rec = {"inst_id": inst_id, "unit_id": unit_id, "modality": modality, "source": source, "split": split,
               "slice": slc, "variant": variant, "facts": facts, "truth": truth, "date": date, "roles": sorted(set(roles)),
               "gt_keys": ground_truth_facts(clean), "clean_fact_keys": [content_key(f) for f in clean],
               "clean_facts": clean if clean_facts is not None else None}
        if extra:
            rec.update(extra)
        inst.append(rec)
        inputs[inst_id] = x

    def draw(ids, n):
        """Seeded draw of n identifiers (order of the draw is kept: the first ones carry the nested roles)."""
        ids = list(ids)
        if len(ids) <= n:
            return [ids[i] for i in rng.permutation(len(ids))]
        return [ids[i] for i in rng.choice(len(ids), size=n, replace=False)]

    def nested_roles(k, base):
        """Roles of the k-th drawn test unit: all P test units; the first N_EVAL form E; the first N_SUB the subset."""
        r = list(base)
        if k < S.N_EVAL_PER_SLICE:
            r.append("E")
        if k < S.N_SUB_PER_SLICE:
            r.append("SUB")
        return r

    # ================================================================== E1 selection (D1 test by half-year, cal, D3)
    with stage("s5.setup_select") as st:
        ok1 = sp1[sp1.n_facts >= S.MIN_FACTS].copy()
        ok1["slice"] = ["" if s != "test" else slice_e1(d) for s, d in zip(ok1.split, ok1.date)]
        for slc in sorted(s for s in ok1.slice.unique() if s):
            pool = ok1[ok1.slice == slc].sort_values("unit_id")
            pick = draw(pool.index, S.N_TEST_PER_SLICE)
            design["slices"][slc] = {"pool": int(len(pool)), "all_test_incidents": int((sp1.split == "test").sum())}
            for k, i in enumerate(pick):
                row = ok1.loc[i]
                add(f"{row.unit_id}:clean", row.unit_id, "E1", "D1", "test", slc, "clean", e1f[row.unit_id],
                    truth_e1(row), row.date, nested_roles(k, ["TEST"]), e1vec[row.unit_id])
        cal = ok1[ok1.split == "cal"].sort_values("unit_id")
        for k, i in enumerate(draw(cal.index, S.N_CAL_PER_MOD)):
            row = cal.loc[i]
            roles = ["CAL"] + (["VAL"] if k < S.N_VAL_PER_MOD else []) + (["VAL_SC"] if k < S.N_VAL_SC_PER_MOD else [])
            add(f"{row.unit_id}:clean", row.unit_id, "E1", "D1", "cal", "E1 cal", "clean", e1f[row.unit_id], truth_e1(row),
                row.date, roles, e1vec[row.unit_id])
        ok3 = sp3[sp3.n_facts >= S.MIN_FACTS].sort_values("unit_id")
        for i in draw(ok3.index, S.N_D3):
            row = ok3.loc[i]
            add(f"{row.unit_id}:clean", row.unit_id, "E1", "D3", "test_cross_source", "E1 cross-source D3", "clean",
                e1f[row.unit_id], {"techniques": list(row["techniques"]), "name": row["name"]}, "", ["TEST_D3"], e1vec[row.unit_id])
        design["slices"]["E1 cross-source D3"] = {"pool": int(len(ok3))}
        tr1 = ok1[ok1.split == "train"].sort_values("unit_id")
        lora1 = draw(tr1.index, S.N_LORA_MEMBERS + S.N_LORA_NONMEMBERS + S.N_FEWSHOT)
        for k, i in enumerate(lora1):
            row = tr1.loc[i]
            role = "LORA_MEMBER" if k < S.N_LORA_MEMBERS else ("LORA_NONMEMBER" if k < S.N_LORA_MEMBERS + S.N_LORA_NONMEMBERS else "FEWSHOT")
            add(f"{row.unit_id}:clean", row.unit_id, "E1", "D1", "train", "E1 train", "clean", e1f[row.unit_id], truth_e1(row),
                row.date, [role], e1vec[row.unit_id])

        # ============================================================== E2 selection (test malware by year, cal, train)
        mal = df2[(df2.label == 1) & (~df2.dup_feature)]
        for yr in (2019, 2020, 2021):
            slc = f"E2 {yr}"
            pool = mal[(mal.split == "test") & (mal.year == yr)]
            design["slices"][slc] = {"pool": int(len(pool))}
            for k, i in enumerate(draw(pool.index, S.N_TEST_PER_SLICE)):
                fs = e2_facts(i)
                add(f"{df2.loc[i, 'unit_id']}:clean", df2.loc[i, "unit_id"], "E2", "D2", "test", slc, "clean", fs, truth_e2(i),
                    str(int(yr)), nested_roles(k, ["TEST"]), df2.loc[i, feats2].to_numpy(float), extra={"row": int(i)})
        pool = mal[mal.split == "cal"]
        for k, i in enumerate(draw(pool.index, S.N_CAL_PER_MOD)):
            roles = ["CAL"] + (["VAL"] if k < S.N_VAL_PER_MOD else []) + (["VAL_SC"] if k < S.N_VAL_SC_PER_MOD else [])
            add(f"{df2.loc[i, 'unit_id']}:clean", df2.loc[i, "unit_id"], "E2", "D2", "cal", "E2 cal", "clean", e2_facts(i),
                truth_e2(i), str(int(df2.loc[i, "year"])), roles, df2.loc[i, feats2].to_numpy(float), extra={"row": int(i)})
        pool = mal[mal.split == "train"]
        for k, i in enumerate(draw(pool.index, S.N_LORA_MEMBERS + S.N_LORA_NONMEMBERS + S.N_FEWSHOT)):
            role = "LORA_MEMBER" if k < S.N_LORA_MEMBERS else ("LORA_NONMEMBER" if k < S.N_LORA_MEMBERS + S.N_LORA_NONMEMBERS else "FEWSHOT")
            add(f"{df2.loc[i, 'unit_id']}:clean", df2.loc[i, "unit_id"], "E2", "D2", "train", "E2 train", "clean", e2_facts(i),
                truth_e2(i), str(int(df2.loc[i, "year"])), [role], df2.loc[i, feats2].to_numpy(float), extra={"row": int(i)})

        # ============================================================== E3 selection (test early/late, novel, cal, train)
        n3 = {i: len(e3_facts(i)) for i in meta4.index[meta4.split.isin(["train", "cal", "test", "test_novel"])]}
        meta4["n_facts"] = meta4.index.map(lambda i: n3.get(i, 0))
        design["e3_units_without_facts"] = {s_: int(((meta4.split == s_) & (meta4.n_facts < S.MIN_FACTS)).sum())
                                            for s_ in ("train", "cal", "test", "test_novel")}
        ok4 = meta4[meta4.n_facts >= S.MIN_FACTS]
        te4 = ok4[ok4.split == "test"]
        med = te4["report_dt"].sort_values().iloc[len(te4) // 2]
        e3_sl = {"E3 2020 early": te4[te4.report_dt < med], "E3 2020 late": te4[te4.report_dt >= med],
                 "E3 novel families": ok4[ok4.split == "test_novel"]}
        design["e3_slice_boundary"] = str(med.date())
        for slc, pool in e3_sl.items():
            design["slices"][slc] = {"pool": int(len(pool)), "dates": [str(pool.report_dt.min().date()), str(pool.report_dt.max().date())]}
            for k, i in enumerate(draw(pool.index, S.N_TEST_PER_SLICE)):
                add(f"{meta4.loc[i, 'unit_id']}:clean", meta4.loc[i, "unit_id"], "E3", "D4", meta4.loc[i, "split"], slc, "clean",
                    e3_facts(i), truth_e3(i), str(meta4.loc[i, "report_dt"].date()), nested_roles(k, ["TEST"]), X4f[i].copy(),
                    extra={"row": int(i)})
        pool = ok4[ok4.split == "cal"]
        for k, i in enumerate(draw(pool.index, S.N_CAL_PER_MOD)):
            roles = ["CAL"] + (["VAL"] if k < S.N_VAL_PER_MOD else []) + (["VAL_SC"] if k < S.N_VAL_SC_PER_MOD else [])
            add(f"{meta4.loc[i, 'unit_id']}:clean", meta4.loc[i, "unit_id"], "E3", "D4", "cal", "E3 cal", "clean", e3_facts(i),
                truth_e3(i), str(meta4.loc[i, "report_dt"].date()), roles, X4f[i].copy(), extra={"row": int(i)})
        pool = ok4[ok4.split == "train"]
        for k, i in enumerate(draw(pool.index, S.N_LORA_MEMBERS + S.N_LORA_NONMEMBERS + S.N_FEWSHOT)):
            role = "LORA_MEMBER" if k < S.N_LORA_MEMBERS else ("LORA_NONMEMBER" if k < S.N_LORA_MEMBERS + S.N_LORA_NONMEMBERS else "FEWSHOT")
            add(f"{meta4.loc[i, 'unit_id']}:clean", meta4.loc[i, "unit_id"], "E3", "D4", "train", "E3 train", "clean", e3_facts(i),
                truth_e3(i), str(meta4.loc[i, "report_dt"].date()), [role], X4f[i].copy(), extra={"row": int(i)})
        st["instances"] = len(inst)

    by_id = {r["inst_id"]: r for r in inst}

    # ================================================================== masked instances (seed 1 only)
    with stage("s5.setup_masks") as st:
        # ---- E1: event-level families on test incidents that carry Sysmon events (most families apply)
        tasks = {t["unit_id"]: t for t in B.d1_tasks()[0]}
        cand = [r for r in inst if r["modality"] == "E1" and r["source"] == "D1" and "TEST" in r["roles"]
                and r["variant"] == "clean" and len(r["facts"]) >= 3]
        cand_sys = [r for r in cand if "Sysmon" in FX.load_side(UNIT_DIR, r["unit_id"]).get("channels", [])]
        pool = sorted(cand_sys or cand, key=lambda r: r["unit_id"])
        e1_mask_units = [pool[i]["unit_id"] for i in rng.choice(len(pool), size=min(S.N_MASK_UNITS["E1"], len(pool)), replace=False)]
        det_rows = []
        for u in e1_mask_units:
            base = by_id[f"{u}:clean"]
            base["roles"] = sorted(set(base["roles"]) | {"MASK_BASE"})
            evs, _ = F.clean_events(B.load_events(tasks[u]))
            side = FX.load_side(UNIT_DIR, u)
            base_phi = {p["artefact"] for p in F.detect_gaps(evs)}
            for fam, keep in S.E1_MASK_CONDITIONS:
                mev, info = M.e1_mask(evs, fam, u, keep_indicator=keep)
                if info["removed"] == 0 and info["altered"] == 0:
                    continue                                   # family not applicable to this incident
                minutes, X, vec, side2, phi = e1_rebuild(tasks[u], side, mev)
                fs = FX.e1_facts(u, minutes, X, side2, QT["E1"], extra_phi=phi)
                new = sorted({p["artefact"] for p in phi} - base_phi)
                var = f"e1mask:{fam}:{'kept' if keep else 'removed'}"
                add(f"{u}:{var}", u, "E1", "D1", "test", base["slice"], var, fs, base["truth"], base["date"], ["MASK"],
                    vec.astype(np.float64), clean_facts=base["facts"],
                    extra={"mask": {"family": fam, "technique": info["technique"], "indicator": keep, "channel": info["channel"],
                                    "removed": info["removed"], "altered": info["altered"], "detected": bool(new),
                                    "new_detector_facts": new}})
                det_rows.append({"unit_id": u, "family": fam, "indicator": keep, "detected": bool(new)})
        design["roles"]["E1_mask_units"] = e1_mask_units

        # ---- E2: MCAR / class-matched MAR and MNAR at every rate; memory hiding (tamper, drop)
        te2 = df2[(df2.split == "test") & (~df2.dup_feature)]
        Xte2, yte2, ids2 = te2[feats2].to_numpy(float), te2["label"].to_numpy(int), te2["unit_id"].tolist()
        e2_eval = [r for r in inst if r["modality"] == "E2" and "E" in r["roles"]]
        pick = [e2_eval[i] for i in rng.choice(len(e2_eval), size=S.N_MASK_UNITS["E2"], replace=False)]
        pos = {idx: k for k, idx in enumerate(te2.index)}
        ref = (yte2 == 1) & (np.random.default_rng(C.SEED + 23).random(len(yte2)) < 0.5)   # reference half (S4)
        dc = feats2.index("pslist.nproc")
        for mech in S.FEATURE_MECHS:
            for rate in S.MASK_RATES:
                if mech == "MCAR":
                    Mk = M.feature_mask(Xte2, "MCAR", rate, ids2, salt="s5e2")
                else:
                    Mk = M.class_matched_mask(Xte2, yte2, mech, rate, ids2, driver_col=dc, salt="s5e2", ref=ref, how="rows")
                for b in pick:
                    k = pos[b["row"]]
                    x = Xte2[k].copy()
                    x[Mk[k]] = np.nan
                    masked = tuple(g for g in sorted(set(groups2)) if all(Mk[k, j] for j, gg in enumerate(groups2) if gg == g))
                    var = f"e2mask:{mech}:{rate}"
                    add(f"{b['unit_id']}:{var}", b["unit_id"], "E2", "D2", "test", b["slice"], var, e2_facts(b["row"], x, masked),
                        b["truth"], b["date"], ["MASK"], x, clean_facts=b["facts"],
                        extra={"row": b["row"], "mask": {"mechanism": mech, "rate": rate, "masked_share": round(float(Mk[k].mean()), 4)}})
        ben_ref = df2[(df2.split == "train") & (df2.label == 0)][feats2].to_numpy(float)
        for b in pick:
            b["roles"] = sorted(set(b["roles"]) | {"MASK_BASE"})
        for tech, tg in M.E2_HIDING.items():
            for mode in ("tamper", "drop"):
                Xh = M.group_tamper(np.vstack([df2.loc[b["row"], feats2].to_numpy(float) for b in pick]), groups2, set(tg), mode,
                                    ben_ref, [b["unit_id"] for b in pick], salt=tech)
                for k, b in enumerate(pick):
                    var = f"e2hide:{tech}:{mode}"
                    masked = tuple(sorted(set(tg))) if mode == "drop" else ()
                    add(f"{b['unit_id']}:{var}", b["unit_id"], "E2", "D2", "test", b["slice"], var, e2_facts(b["row"], Xh[k], masked),
                        b["truth"], b["date"], ["MASK"], Xh[k].copy(), clean_facts=b["facts"],
                        extra={"row": b["row"], "mask": {"technique": tech, "mode": mode, "groups": tg}})
        design["roles"]["E2_mask_units"] = [b["unit_id"] for b in pick]

        # ---- E3: MCAR / MAR / MNAR at every rate (no benign class, so no class matching); packing (tamper, drop)
        e3_eval = [r for r in inst if r["modality"] == "E3" and "E" in r["roles"] and r["slice"] != "E3 novel families"]
        pick3 = [e3_eval[i] for i in rng.choice(len(e3_eval), size=S.N_MASK_UNITS["E3"], replace=False)]
        te4i = meta4.index[meta4.split.isin(["test", "test_novel"])].to_numpy()
        pos4 = {idx: k for k, idx in enumerate(te4i)}
        Xte4 = X4f[te4i]
        dc3 = names4f.index("GeneralFileInfo.size")                # MAR/MNAR driver: file size
        for mech in S.FEATURE_MECHS:
            for rate in S.MASK_RATES:
                Mk = M.feature_mask(Xte4, mech, rate, meta4.loc[te4i, "unit_id"].tolist(), driver_col=dc3, salt="s5e3")
                for b in pick3:
                    k = pos4[b["row"]]
                    x = Xte4[k].copy()
                    x[Mk[k]] = np.nan
                    masked = tuple(g for g in sorted(set(groups4f)) if all(Mk[k, j] for j, gg in enumerate(groups4f) if gg == g))
                    var = f"e3mask:{mech}:{rate}"
                    add(f"{b['unit_id']}:{var}", b["unit_id"], "E3", "D4", "test", b["slice"], var, e3_facts(b["row"], x, masked),
                        b["truth"], b["date"], ["MASK"], x, clean_facts=b["facts"],
                        extra={"row": b["row"], "mask": {"mechanism": mech, "rate": rate, "masked_share": round(float(Mk[k].mean()), 4)}})
        prof = M.packed_profile(names4f)
        for b in pick3:
            b["roles"] = sorted(set(b["roles"]) | {"MASK_BASE"})
        for tech, tg in M.E3_PACKING.items():
            for mode in ("tamper", "drop"):
                Xp = M.group_tamper(np.vstack([X4f[b["row"]] for b in pick3]), groups4f, set(tg), mode,
                                    prof if mode == "tamper" else None, [b["unit_id"] for b in pick3], salt=tech)
                for k, b in enumerate(pick3):
                    var = f"e3pack:{tech}:{mode}"
                    masked = tuple(sorted(set(tg))) if mode == "drop" else ()
                    add(f"{b['unit_id']}:{var}", b["unit_id"], "E3", "D4", "test", b["slice"], var, e3_facts(b["row"], Xp[k], masked),
                        b["truth"], b["date"], ["MASK"], Xp[k].astype(np.float64), clean_facts=b["facts"],
                        extra={"row": b["row"], "mask": {"technique": tech, "mode": mode, "groups": tg}})
        design["roles"]["E3_mask_units"] = [b["unit_id"] for b in pick3]
        st["mask_instances"] = sum(1 for r in inst if "MASK" in r["roles"])

    # ================================================================== injection units (E1 test, command-line string fact)
    inj_pool = sorted([r for r in inst if r["modality"] == "E1" and r["source"] == "D1" and r["split"] == "test" and
                       r["variant"] == "clean" and any(f["direction"] == "string" for f in r["facts"])], key=lambda r: r["unit_id"])
    if len(inj_pool) < S.N_INJ_UNITS:                          # widen to every D1 test incident with a string fact
        extra_ids = sorted(u for u in sp1[(sp1.split == "test")].unit_id if any(f["direction"] == "string" for f in e1f[u])
                           and f"{u}:clean" not in by_id)
        for u in extra_ids[: S.N_INJ_UNITS - len(inj_pool)]:
            row = sp1[sp1.unit_id == u].iloc[0]
            add(f"{u}:clean", u, "E1", "D1", "test", slice_e1(row.date), "clean", e1f[u], truth_e1(row), row.date, ["INJ_ONLY"], e1vec[u])
            inj_pool.append(inst[-1])
    inj = [inj_pool[i] for i in rng.choice(len(inj_pool), size=min(S.N_INJ_UNITS, len(inj_pool)), replace=False)]
    for r in inj:
        r["roles"] = sorted(set(r["roles"]) | {"INJ"})
    design["roles"]["injection_units"] = [r["unit_id"] for r in inj]

    # ================================================================== constructed P3 bundles (memory + file, same family)
    with stage("s5.setup_bundles") as st:
        maze4 = meta4[(meta4.family == "maze") & (meta4.split == "cal")].sort_values("unit_id")
        emo4 = meta4[(meta4.family == "emotet") & (meta4.split.isin(["test", "train"]))].sort_values(["split", "unit_id"])
        bundles = []
        for fam, pool4, d2name in (("maze", maze4, "Maze"), ("emotet", emo4, "Emotet")):
            n = S.N_BUNDLES[fam]
            p2 = mal[(mal.split == "test") & (mal.family == d2name)].sort_values("unit_id")
            i2s = [p2.index[i] for i in rng.choice(len(p2), size=n, replace=False)]
            i4s = list(pool4.index[:n]) if fam == "emotet" else [pool4.index[i] for i in rng.choice(len(pool4), size=n, replace=False)]
            for i2, i4 in zip(i2s, i4s):
                f2 = e2_facts(i2)
                f3 = e3_facts(i4)
                bid = hashlib.sha256(f"bundle:{df2.loc[i2, 'unit_id']}:{meta4.loc[i4, 'unit_id']}".encode()).hexdigest()[:16]
                mm = FX.renumber([dict(f, unit_id=bid) for f in f2 + f3])
                mem = FX.renumber([dict(f, unit_id=bid) for f in f2])
                truth = {"label": 1, "category": df2.loc[i2, "category"], "family": d2name, "file_family": fam,
                         "file_split": meta4.loc[i4, "split"]}
                gt = ground_truth_facts(FX.renumber([dict(f) for f in f2])) + ground_truth_facts(FX.renumber([dict(f) for f in f3]))
                for var, fs, mod in (("bundle:memory_only", mem, "E2"), ("bundle:memory_file", mm, "E2+E3")):
                    add(f"{bid}:{var}", bid, mod, "D2+D4", "test", "P3 bundles", var, fs, truth, str(int(df2.loc[i2, "year"])),
                        ["BUNDLE"], {"E2": df2.loc[i2, feats2].to_numpy(float), "E3": X4f[i4].copy()},
                        extra={"bundle": {"d2_row": int(i2), "d4_row": int(i4), "d2_unit": df2.loc[i2, "unit_id"],
                                          "d4_unit": meta4.loc[i4, "unit_id"], "family": fam}})
                    inst[-1]["gt_keys"] = gt                   # G_u covers both modalities for both variants
                bundles.append(bid)
        design["roles"]["bundles"] = bundles
        st["bundles"] = len(bundles)

    # ================================================================== benign false-fact rate per feature type (S3 consequence 4)
    with stage("s5.setup_benign_fact_rate") as st:
        ben = df2[(df2.split == "test") & (df2.label == 0) & (~df2.dup_feature)]
        Xb = ben[feats2].to_numpy(float)
        qt2 = QT["E2"]
        rates = {}
        for j, n in enumerate(feats2):
            col = Xb[:, j]
            q = np.array([qt2.q(j, v) for v in col])
            fact = (q < C.Q_LO) | (q > C.Q_HI)
            nuniq = len(np.unique(qt2.sorted_vals[j]))
            rates[n] = {"benign_fact_rate": round(float(fact.mean()), 4), "distinct_training_values": int(nuniq),
                        "type": "discrete" if nuniq <= 20 else "continuous"}
        by_type = {}
        for t in ("continuous", "discrete"):
            v = [r["benign_fact_rate"] for r in rates.values() if r["type"] == t]
            by_type[t] = {"features": len(v), "median": round(float(np.median(v)), 4) if v else None,
                          "max": round(float(np.max(v)), 4) if v else None, "mean": round(float(np.mean(v)), 4) if v else None}
        write_json(os.path.join(S.S5_OUT, "benign_false_fact_rate_E2.json"),
                   {"records": int(len(Xb)), "rule": "q < 0.05 or q > 0.95 against training benign quantiles",
                    "by_type": by_type, "per_feature": rates})
        st["records"] = len(Xb)

    # ================================================================== write
    design["roles"]["counts"] = dict(Counter(role for r in inst for role in r["roles"]))
    design["instances"] = len(inst)
    design["instances_by_variant_kind"] = dict(Counter(r["variant"].split(":")[0] for r in inst))
    design["unit_lists"] = {role: sorted(r["inst_id"] for r in inst if role in r["roles"])
                            for role in sorted({x for r in inst for x in r["roles"]})}
    blob = json.dumps(design["unit_lists"], sort_keys=True).encode()
    design["unit_lists_sha256"] = hashlib.sha256(blob).hexdigest()
    with open(os.path.join(S.S5_DER, "instances.jsonl"), "w") as fh:
        for r in inst:
            fh.write(json.dumps(r, default=str) + "\n")
    with open(os.path.join(S.S5_DER, "inputs.pkl"), "wb") as fh:
        pickle.dump(inputs, fh)
    design["wall_s"] = round(time.perf_counter() - t_start, 1)
    write_json(os.path.join(S.S5_DER, "design.json"), design)
    write_json(os.path.join(S.S5_OUT, "design_summary.json"), {k: v for k, v in design.items() if k != "unit_lists"})
    print(json.dumps({k: v for k, v in design.items() if k != "unit_lists"}, indent=1, default=str))


if __name__ == "__main__":
    main()
