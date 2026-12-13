# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""E2 (D2 MemMal-D2024 memory features) and E3 (D4 MOTIF EMBER v2 PE features): load, clean, de-duplicate,
group and label. Inputs are read as data only (CSV, JSON lines, raw float32 arrays)."""
import hashlib                                                # record ids and source hashes
import json                                                   # MOTIF JSON lines
import os                                                     # paths
import re                                                     # month cleaning

import numpy as np                                            # arrays
import pandas as pd                                           # tables

import config as C                                            # paths

# ------------------------------------------------------------------------------------------------ D2 / E2
D2_FILES = {"malware": "All Malware Samples-Combined2006-2021.csv", "benign": "All Benign Samples-combined.csv"}
MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october",
          "november", "december"]
MONTH_FIX = {"jan": "january", "marh": "march", "arpil": "april", "msy": "may", "nomver": "november",
             "novembber": "november", "novembe": "november", "dember": "december", "devember": "december",
             "dececmber": "december"}                          # the 13 non-standard spellings found at S0
D2_ALWAYS = ("malfind.ninjections", "malfind.uniqueInjections", "psxview.not_in_pslist",
             "psxview.not_in_eprocess_pool", "ldrmodules.not_in_load", "ldrmodules.not_in_mem",
             "callbacks.nanonymous", "svcscan.kernel_drivers")  # always-report list fixed at S2


def clean_month(m):
    """'Novembber ' -> 'November'; returns '' when missing."""
    if not isinstance(m, str) or not m.strip():
        return ""
    k = re.sub(r"\s+", "", m).lower()                          # strip spaces, lower case
    k = MONTH_FIX.get(k, k)
    return k.capitalize() if k in MONTHS else "?" + m.strip()


def load_d2():
    """Return (df, feature names, groups, cleaning report). df has Class, category, family, year, month,
    row_text (exact CSV text for hashing), unit_id, source_hash, dup flags. Duplicates are kept but flagged
    (dup_feature=True for later copies of an identical feature vector)."""
    rep = {}
    frames = []
    for cls, fn in D2_FILES.items():
        p = os.path.join(C.D2_DIR, fn)
        df = pd.read_csv(p, dtype=str, keep_default_na=False)   # read as text so hashes see exact values
        df["file"] = fn
        frames.append(df)
    df = pd.concat(frames, ignore_index=True)
    df = df.rename(columns={c: c.strip() for c in df.columns}) # 'Year ' -> 'Year'
    rep["year_column_renamed"] = True
    feats = [c for c in df.columns if "." in c]                 # 55 plugin features
    groups = [c.split(".")[0] for c in feats]                  # 9 Volatility plugin groups
    row_text = df[["Category", "Year", "Month"] + feats + ["Class"]].astype(str).agg(",".join, axis=1)
    df["source_hash"] = [hashlib.sha256(t.encode("utf-8")).hexdigest() for t in row_text]
    X = df[feats].apply(pd.to_numeric, errors="coerce").astype(np.float64)
    rep["non_numeric_feature_cells"] = int(X.isna().sum().sum())
    df[feats] = X
    df["label"] = (df["Class"].str.strip().str.lower() != "benign").astype(int)
    df["Month_clean"] = df["Month"].map(clean_month)
    rep["month_values_raw"] = int(df.loc[df.label == 1, "Month"].nunique())
    rep["month_values_clean"] = int(df.loc[df.label == 1, "Month_clean"].nunique())
    rep["month_unmapped"] = sorted(v for v in df["Month_clean"].unique() if v.startswith("?"))
    df["year"] = pd.to_numeric(df["Year"], errors="coerce")
    parts = df["Category"].str.split("-")
    df["category"] = np.where(df.label == 1, parts.str[0], "Benign")
    df["family"] = np.where(df.label == 1, parts.str[1], "Benign")
    rid = np.where(df.label == 1, df["Category"], "benign-" + df["source_hash"].str[:12])
    df["unit_id"] = [hashlib.sha256(r.encode("utf-8")).hexdigest()[:16] for r in rid]
    df["dup_feature"] = df.duplicated(subset=feats, keep="first")   # later copies of an identical vector
    rep["records"] = {"benign": int((df.label == 0).sum()), "malware": int((df.label == 1).sum())}
    rep["duplicate_feature_rows"] = {"benign": int(df.loc[df.label == 0, "dup_feature"].sum()),
                                     "malware": int(df.loc[df.label == 1, "dup_feature"].sum())}
    cross = df.groupby(df[feats].round(10).astype(str).agg("|".join, axis=1))["label"].nunique()
    rep["feature_vectors_in_both_classes"] = int((cross > 1).sum())
    return df, feats, groups, rep


def d2_benign_groups(df, feats):
    """Group key for the group-aware benign split: (pslist.nproc, svcscan.nservices, modules.nmodules), a
    system-configuration signature, so near-identical snapshots of one system never straddle splits."""
    keycols = [c for c in ("pslist.nproc", "svcscan.nservices", "modules.nmodules") if c in feats]
    return df[keycols].astype(str).agg("|".join, axis=1)


# ------------------------------------------------------------------------------------------------ D4 / E3
EMBER_GROUPS = [("ByteHistogram", 256), ("ByteEntropyHistogram", 256), ("StringExtractor", 104),
                ("GeneralFileInfo", 10), ("HeaderFileInfo", 62), ("SectionInfo", 255), ("ImportsInfo", 1280),
                ("ExportsInfo", 128), ("DataDirectories", 30)]  # EMBER v2 order, 2,381 columns
DATA_DIRS = ["export", "import", "resource", "exception", "certificate", "relocation", "debug", "architecture",
             "global_ptr", "tls", "load_config", "bound_import", "iat", "delay_import", "clr_runtime"]


def ember_names():
    """Column names and groups for the 2,381 EMBER v2 features; interpretable ones get readable names."""
    names, groups = [], []
    for g, n in EMBER_GROUPS:
        if g == "StringExtractor":
            sub = ["numstrings", "avlength", "printables"] + [f"printabledist_{i:02d}" for i in range(96)] + \
                  ["entropy", "paths", "urls", "registry", "MZ"]
        elif g == "GeneralFileInfo":
            sub = ["size", "vsize", "has_debug", "exports", "imports", "has_relocations", "has_resources",
                   "has_signature", "has_tls", "symbols"]
        elif g == "HeaderFileInfo":
            sub = ["timestamp"] + [f"{h}_bin_{i}" for h in ("machine", "characteristics", "subsystem",
                                                         "dll_characteristics", "magic") for i in range(10)] + \
                  ["major_image_version", "minor_image_version", "major_linker_version", "minor_linker_version",
                   "major_operating_system_version", "minor_operating_system_version", "major_subsystem_version",
                   "minor_subsystem_version", "sizeof_code", "sizeof_headers", "sizeof_heap_commit"]
        elif g == "SectionInfo":
            sub = ["n_sections", "n_zero_size", "n_empty_name", "n_rx", "n_w"] + \
                  [f"{h}_bin_{i:02d}" for h in ("size", "entropy", "vsize", "entry_name", "characteristics") for i in range(50)]
        elif g == "DataDirectories":
            sub = [f"{d}_{k}" for d in DATA_DIRS for k in ("size", "va")]
        else:
            sub = [f"bin_{i:04d}" for i in range(n)]
        assert len(sub) == n, (g, len(sub))
        names += [f"{g}.{s}" for s in sub]
        groups += [g] * n
    return names, groups


INTERPRETABLE = lambda n: not re.search(r"(bin_\d+|printabledist_\d+)$", n)   # hashed/histogram bins excluded


def load_d4():
    """Return (meta DataFrame, X float32 [3095, 2381], names, groups, report). Reads the raw float32 file as
    data (np.fromfile) and the JSON-lines metadata; no pickle, no code from the dataset."""
    names, groups = ember_names()
    X = np.fromfile(os.path.join(C.D4_DIR, "X_train.dat"), dtype=np.float32).reshape(-1, len(names))
    y = np.fromfile(os.path.join(C.D4_DIR, "y_train.dat"), dtype=np.float32).astype(int)
    rows = []
    with open(os.path.join(C.D4_DIR, "motif_dataset.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            d = json.loads(line)
            canon = json.dumps(d, sort_keys=True, separators=(",", ":")).encode("utf-8")
            rows.append({"sha256": d["sha256"], "family": str(d["reported_family"]).lower(), "label": int(d["label"]),
                         "report_date": d.get("report_date", ""), "appeared": d.get("appeared", ""),
                         "source_hash": hashlib.sha256(canon).hexdigest()})
    meta = pd.DataFrame(rows)
    rep = {"rows": len(meta), "X_shape": list(X.shape), "label_matches_y": bool((meta["label"].values == y).all())}
    rep["reported_family_strings"] = int(meta["family"].nunique())       # alias spellings differ
    name = meta.groupby("label")["family"].agg(lambda s: s.value_counts().index[0])
    meta["family"] = meta["label"].map(name)                             # one name per MOTIF label (454)
    meta["report_dt"] = pd.to_datetime(meta["report_date"], format="%m/%d/%Y", errors="coerce")
    meta["year"] = meta["report_dt"].dt.year
    meta["unit_id"] = [hashlib.sha256(("D4/" + s).encode()).hexdigest()[:16] for s in meta["sha256"]]
    meta["window"] = "file:" + meta["sha256"].str[:12]
    meta["dup_feature"] = pd.Series([hashlib.sha256(r.tobytes()).hexdigest() for r in X]).duplicated().values
    meta["dup_sha256"] = meta["sha256"].duplicated().values
    fam_n = meta["label"].value_counts()
    rep.update(families=int(fam_n.size), singletons=int((fam_n == 1).sum()), families_ge10=int((fam_n >= 10).sum()),
               duplicate_feature_rows=int(meta["dup_feature"].sum()), duplicate_sha256=int(meta["dup_sha256"].sum()),
               report_years={int(k): int(v) for k, v in meta["year"].value_counts().sort_index().items()},
               bad_report_dates=int(meta["report_dt"].isna().sum()))
    return meta, X, names, groups, rep


def e3_derived(X, names):
    """Two field statistics added for facts and packing masks: share of byte-entropy mass in the top quarter
    of entropy bins and share of zero bytes."""
    ix = {n: i for i, n in enumerate(names)}
    be = X[:, ix["ByteEntropyHistogram.bin_0000"]:ix["ByteEntropyHistogram.bin_0000"] + 256].reshape(-1, 16, 16)
    tot = be.sum(axis=(1, 2)) + 1e-12
    high = be[:, 12:, :].sum(axis=(1, 2)) / tot                # entropy bins 12-15 of 16
    bh = X[:, ix["ByteHistogram.bin_0000"]:ix["ByteHistogram.bin_0000"] + 256]
    zero = bh[:, 0] / (bh.sum(1) + 1e-12)
    return np.c_[high, zero].astype(np.float32), ["ByteEntropyHistogram.high_entropy_share", "ByteHistogram.zero_byte_share"]
