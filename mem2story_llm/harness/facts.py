# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""L4 evidence facts for E1 incidents, E2 memory records and E3 PE samples (S2 schema, extractor facts-0.1).

Quantile tables are fitted on training-period data only: E1 on all training-period D1 windows (no benign
hosts exist in D1, so background activity stands in, stated as label noise), E2 on training benign records,
E3 on training-period MOTIF samples (no benign PE features without the optional EMBER2024 set).
"""
import json                                                   # side files
import math                                                   # NaN checks
import os                                                     # paths
import unicodedata                                            # string facts mirror escape_evidence truncation

import numpy as np                                            # arrays

import s2proto as P                                           # extract_facts, fact_hash, QuantileTable
import e1_features as F                                       # names, groups, ISO windows

E1_WINDOWS_MAX = 6                                            # most atypical windows scanned per incident
E1_STRINGS_MAX = 3                                            # escaped evidence strings per incident


def _num(v):
    """Integer if whole, otherwise rounded to 4 decimals (stable fact values and hashes)."""
    return int(v) if float(v).is_integer() else round(float(v), 4)


def renumber(facts, start=1):
    """Assign F0001.. in order and recompute hashes (the identifier is part of the hashed content)."""
    out = []
    for k, f in enumerate(facts):
        g = {kk: vv for kk, vv in f.items() if kk != "fact_hash"}
        g["fact_id"] = f"F{start + k:04d}"
        g["fact_hash"] = P.fact_hash(g)
        out.append(g)
    return out


def string_value(s: str, max_len=160) -> str:
    """Printable, NFKC-normalised, truncated text as the model will see it (escaping adds only quoting)."""
    s = unicodedata.normalize("NFKC", s)
    s = "".join(ch if ch.isprintable() else " " for ch in s)
    return s[:max_len] + "..." if len(s) > max_len else s


# ------------------------------------------------------------------------------------------------ E1
def e1_quantiles(unit_dirs_train):
    """Fit the E1 quantile table on all windows of training-period incidents."""
    mats = []
    for path in unit_dirs_train:
        with np.load(path) as z:
            if z["X"].shape[0]:
                mats.append(z["X"].astype(np.float64))
    Xb = np.vstack(mats)
    return P.QuantileTable.fit(F.NAMES, Xb), Xb.shape[0]


def e1_facts(unit_id, minutes, X, side, qt, masked_groups=(), extra_phi=None, nan_mask=None):
    """Facts for one E1 incident. masked_groups: channels removed by a mask (gap facts); extra_phi: detector
    facts computed on masked events (replaces side['phi'] when given); nan_mask: feature-level mask."""
    phi = list(extra_phi if extra_phi is not None else side.get("phi", []))
    if len(minutes) == 0:
        base = []
    else:
        Xm = X.astype(np.float64).copy()
        if nan_mask is not None:
            Xm[nan_mask] = np.nan
        Q = np.full(Xm.shape, 0.5)                             # quantile of every cell
        for j in range(Xm.shape[1]):
            col = Xm[:, j]
            ok = ~np.isnan(col)
            if ok.any():
                b = qt.sorted_vals[j]
                lo = np.searchsorted(b, col[ok], "left")
                hi = np.searchsorted(b, col[ok], "right")
                Q[ok, j] = (lo + 0.5 * (hi - lo)) / len(b)
        ext = np.where((Q < P.Q_LO) | (Q > P.Q_HI), np.abs(Q - 0.5), 0.0)
        ext[:, [F.GROUPS[j] in masked_groups for j in range(Xm.shape[1])]] = 0.0
        score = ext.sum(1)
        order = list(np.argsort(-score, kind="stable")[:E1_WINDOWS_MAX])
        base = []
        for i in sorted(order):                                # chronological among selected windows
            if score[i] <= 0:
                continue
            w = F.iso_minute(int(minutes[i]))
            fs = P.extract_facts(unit_id, "E1", F.NAMES, F.GROUPS, [None if np.isnan(v) else v for v in Xm[i]],
                                 qt, w, side["source_hash"], masked_groups=masked_groups)
            base += [f for f in fs if f["kind"] == "observed"]
    strings = []
    for w, lst in sorted(side.get("strings", {}).items()):
        for art, text, sc in lst:
            if art.split(".")[0] in masked_groups:
                continue
            strings.append((sc, w, art, text))
    strings.sort(key=lambda r: (-r[0], r[1]))
    seen, str_facts = set(), []
    for sc, w, art, text in strings:
        v = string_value(text)
        if v in seen:
            continue
        seen.add(v)
        str_facts.append(dict(fact_id="", unit_id=unit_id, modality="E1", kind="observed", artefact=art,
                              group=art.split(".")[0], value=v, q=None, direction="string", window=w,
                              source_hash=side["source_hash"], extractor_version=P.EXTRACTOR_VERSION))
        if len(str_facts) >= E1_STRINGS_MAX:
            break
    phi_facts = [dict(fact_id="", unit_id=unit_id, modality="E1", kind=p["kind"], artefact=p["artefact"],
                      group=p["group"], value=p["value"], q=None,
                      direction="missing" if p["kind"] == "gap" else "altered", window=p["window"],
                      source_hash=side["source_hash"], extractor_version=P.EXTRACTOR_VERSION) for p in phi]
    for g in masked_groups:                                    # one gap fact per masked channel
        if not any(p["group"] == g and p["kind"] == "gap" for p in phi_facts):
            phi_facts.append(dict(fact_id="", unit_id=unit_id, modality="E1", kind="gap", artefact=f"{g}.channel",
                                  group=g, value="missing", q=None, direction="missing", window=side.get("first_window", ""),
                                  source_hash=side["source_hash"], extractor_version=P.EXTRACTOR_VERSION))
    phi_facts = phi_facts[:8]                                  # bounded number of gap and tamper facts
    room = P.K_MAX - len(phi_facts) - len(str_facts)
    base.sort(key=lambda f: (-abs(f["q"] - 0.5), f["window"], f["artefact"]))
    keep = sorted(base[:max(0, room)], key=lambda f: (f["window"], -abs(f["q"] - 0.5)))
    return renumber(keep + str_facts + phi_facts)


# ------------------------------------------------------------------------------------------------ E2 / E3
def table_facts(unit_id, modality, names, groups, x, qt, window, source_hash, always=(), masked_groups=(),
                candidate=None):
    """Facts for one E2 record or E3 sample; candidate(name) limits E3 facts to interpretable features."""
    vals = [None if (v is None or (isinstance(v, float) and math.isnan(v))) else v for v in x]
    if candidate is not None:
        vals = [v if candidate(n) else None for n, v in zip(names, vals)]
    return P.extract_facts(unit_id, modality, names, groups, vals, qt, window, source_hash, always=always,
                           masked_groups=masked_groups)


def fact_store_line(f):
    """One JSON line for the derived fact store (hash recomputed on read by V1)."""
    return json.dumps(f, sort_keys=True, separators=(",", ":"))


def load_side(unit_dir, unit_id):
    """Side record of a built E1 incident (metadata, detector output, strings)."""
    with open(os.path.join(unit_dir, unit_id + ".json"), encoding="utf-8") as fh:
        return json.load(fh)


def load_unit(unit_dir, unit_id):
    """Window minutes, window features and incident vector of a built E1 incident."""
    with np.load(os.path.join(unit_dir, unit_id + ".npz")) as z:
        return z["minutes"], z["X"], z["vec"]
