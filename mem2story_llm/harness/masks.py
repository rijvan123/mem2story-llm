# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Anti-forensic mask and tamper generators (S2 section 2.5, S3 equation 6).

E1 event-level families act on L1 events before the detectors run, as an attacker would act before
acquisition: log clearing (T1685.005, indicator kept or removed), logging disabled (T1685.001 Windows event
log, T1685 Sysmon as a tool, T1690 PowerShell history), file deletion (T1070.004: one channel's log file
deleted) and timestomping (T1070.006, simulated). Feature-level families act on feature matrices:
MCAR, MAR, MNAR at 10-90%, memory hiding for E2 (T1014, T1055, T1055.012, T1564: tamper toward benign or
drop the group) and packing for E3 (T1027.002, T1027). Every family is drawn with the same probability for
benign and malicious records (matched rates), using a per-record generator seeded from the record id.
"""
import hashlib                                                # per-record seeds

import numpy as np                                            # arrays

E1_FAMILIES = {                                               # family -> (technique, description)
    "log_clearing": ("T1685.005", "Clear Windows Event Logs"),
    "logging_disabled_eventlog": ("T1685.001", "Disable or Modify Windows Event Log"),
    "logging_disabled_sysmon": ("T1685", "Disable or Modify Tools"),
    "logging_disabled_pshistory": ("T1690", "Prevent Command History Logging"),
    "file_deletion": ("T1070.004", "File Deletion"),
    "timestomp": ("T1070.006", "Timestomp (simulated)"),
}
E2_HIDING = {"T1014": ["psxview", "modules", "callbacks"], "T1055": ["malfind", "ldrmodules"],
             "T1055.012": ["malfind", "ldrmodules", "psxview"], "T1564": ["psxview", "handles"]}
E3_PACKING = {"T1027.002": ["ImportsInfo", "StringExtractor", "ByteEntropyHistogram", "SectionInfo"],
              "T1027": ["StringExtractor", "ByteHistogram"]}


def rng_for(record_id: str, salt: str) -> np.random.Generator:
    """Generator seeded from (record id, family/salt): the same draw whatever the record's label."""
    h = hashlib.sha256(f"{salt}\x1f{record_id}".encode()).digest()
    return np.random.default_rng(int.from_bytes(h[:8], "little"))


def pick(record_id: str, families, p: float, salt="family"):
    """Matched-rate assignment: with probability p a family chosen uniformly, else None (label-blind)."""
    r = rng_for(record_id, salt)
    return families[int(r.integers(len(families)))] if r.random() < p else None


# ------------------------------------------------------------------------------------------------- E1 events
def _quantile_time(events, lo, hi, r):
    """Random time between two quantiles of an incident's event times (the simulated attack time)."""
    ts = np.array([e["TimeCreated"] for e in events])
    return float(r.uniform(np.quantile(ts, lo), np.quantile(ts, hi)))   # attack time inside the incident


def _indicator(template, ch, eid, t, provider):
    """Indicator event (for example 1102 or Sysmon 4) with the keys of a parsed event."""
    e = {k: None for k in template}                            # same keys as a parsed event
    e.update(EventID=eid, Channel=ch, Provider=provider, TimeCreated=t, RecordID=None,
             Computer=template.get("Computer", ""))
    return e


def e1_mask(events, family, record_id, keep_indicator=True):
    """Apply one E1 event-level family. Returns (events', info). The input list is not modified."""
    r = rng_for(record_id, "e1:" + family)
    chans = sorted({e["Channel"] for e in events})
    info = {"family": family, "technique": E1_FAMILIES[family][0], "keep_indicator": keep_indicator,
            "removed": 0, "altered": 0, "channel": None, "t": None}
    if not events:
        return list(events), info
    if family == "log_clearing":
        cand = [c for c in ("Security", "System", "Sysmon", "PowerShell") if c in chans]
        if not cand:
            return list(events), info
        ch = cand[int(r.integers(len(cand)))]
        t = _quantile_time([e for e in events if e["Channel"] == ch], 0.25, 0.9, r)
        out = [e for e in events if not (e["Channel"] == ch and e["TimeCreated"] < t)]
        if keep_indicator:                                     # 1102 for Security, 104 (System) otherwise
            eid, ich, prov = (1102, "Security", "Microsoft-Windows-Eventlog") if ch == "Security" else \
                             (104, "System", "Microsoft-Windows-Eventlog")
            out.append(_indicator(events[0], ich, eid, t, prov))
        info.update(removed=len(events) - (len(out) - keep_indicator), channel=ch, t=t)
    elif family.startswith("logging_disabled"):
        want = {"logging_disabled_eventlog": ("Security", "System"), "logging_disabled_sysmon": ("Sysmon",),
                "logging_disabled_pshistory": ("PowerShell",)}[family]
        cand = [c for c in want if c in chans]
        if not cand:
            return list(events), info
        ch = cand[int(r.integers(len(cand)))]
        t = _quantile_time([e for e in events if e["Channel"] == ch], 0.1, 0.75, r)
        out = [e for e in events if not (e["Channel"] == ch and e["TimeCreated"] >= t)]
        if keep_indicator and family == "logging_disabled_sysmon":
            out.append(_indicator(events[0], "Sysmon", 4, t, "Microsoft-Windows-Sysmon"))   # state: stopped
        elif keep_indicator and family == "logging_disabled_eventlog" and ch == "Security":
            out.append(_indicator(events[0], "Security", 4719, t, "Microsoft-Windows-Security-Auditing"))
        info.update(removed=sum(1 for e in events if e["Channel"] == ch and e["TimeCreated"] >= t), channel=ch, t=t)
    elif family == "file_deletion":                            # the .evtx of one channel is deleted
        ch = chans[int(r.integers(len(chans)))]
        out = [e for e in events if e["Channel"] != ch]
        info.update(removed=len(events) - len(out), channel=ch)
    elif family == "timestomp":                                # simulated: file events moved back in time
        idx = [i for i, e in enumerate(events) if e["Channel"] == "Sysmon" and e["EventID"] == 11]
        out = [dict(e) for e in events]
        if not idx:
            return out, info
        sel = r.choice(idx, size=min(5, len(idx)), replace=False)
        for i in sel:
            t0 = out[i]["TimeCreated"]
            out[i]["TimeCreated"] = t0 - float(r.uniform(1, 30)) * 86400.0   # 1-30 days earlier
            if keep_indicator:
                ind = _indicator(events[0], "Sysmon", 2, t0, "Microsoft-Windows-Sysmon")
                ind["TargetFilename"] = out[i].get("TargetFilename")
                out.append(ind)
        info.update(altered=len(sel), channel="Sysmon")
    else:
        raise ValueError(family)
    out.sort(key=lambda e: e["TimeCreated"])
    return out, info


# ------------------------------------------------------------------------------------------------- features
def _solve_intercept(score, rate, slope):
    """Intercept a so that mean(sigmoid(a + slope*score)) = rate (bisection)."""
    lo, hi = -30.0, 30.0
    for _ in range(60):
        a = (lo + hi) / 2
        m = np.mean(1 / (1 + np.exp(-(a + slope * score))))
        lo, hi = (a, hi) if m < rate else (lo, a)
    return (lo + hi) / 2


def feature_propensity(X, mech, rate, driver_col=0, slope=2.0):
    """Missingness propensity P(m_ij = 1) of the same shape as X.
    MCAR: rate. MAR: depends on an always-observed driver column (standardised log1p; the driver itself is
    never masked). MNAR: depends on x_ij itself (standardised log1p within column). The intercept is solved so
    that the mean propensity equals the target rate."""
    n, d = X.shape
    if mech == "MCAR":
        return np.full((n, d), float(rate))
    if mech == "MAR":
        z = np.log1p(np.abs(X[:, driver_col]))
        z = (z - z.mean()) / (z.std() + 1e-9)
        a = _solve_intercept(z, rate, slope)
        P = np.repeat((1 / (1 + np.exp(-(a + slope * z))))[:, None], d, axis=1)
        P[:, driver_col] = 0.0
        return P
    if mech == "MNAR":
        Z = np.log1p(np.abs(X))
        Z = (Z - Z.mean(0)) / (Z.std(0) + 1e-9)
        a = _solve_intercept(Z.ravel(), rate, slope)
        return 1 / (1 + np.exp(-(a + slope * Z)))
    raise ValueError(mech)


def feature_mask(X, mech, rate, record_ids, driver_col=0, slope=2.0, salt=""):
    """Missingness indicator M (True = missing) of the same shape as X; rows use per-record generators."""
    U = np.vstack([rng_for(rid, f"{mech}:{rate}:{salt}").random(X.shape[1]) for rid in record_ids])
    return U < feature_propensity(X, mech, rate, driver_col, slope)


def class_matched_mask(X, y, mech, rate, record_ids, driver_col=0, slope=2.0, salt="", ref=None, how="rows",
                       return_groups=False):
    """Class-matched variant of MAR and MNAR (fix proposed at S4). The mechanism acts on malicious records only.
    how="rows" (default): every benign record inherits the whole propensity row of one malicious reference
    record, chosen by a per-record seeded draw, and draws its own mask from it with its own generator; the
    joint distribution of the mask, not only its per-feature rates, is then the same in both classes.
    how="rates": benign masks are independent per-feature draws at the rates realised on the reference rows;
    this matches the marginals only, and the S4 dry run shows that the row-level dependence of MAR/MNAR masks
    still separates the classes (kept for the record).
    ref: boolean selector of the malicious reference records; the leakage check uses records outside ref.
    return_groups: also return a group id per record (benign records that share a reference row share its
    id), for group-aware cross-validation in the leakage check."""
    y = np.asarray(y)
    n, d = X.shape
    M = np.zeros(X.shape, bool)
    groups = np.arange(n)
    mal, ben = np.where(y == 1)[0], np.where(y == 0)[0]
    P = feature_propensity(X[mal], mech, rate, driver_col, slope)
    U = np.vstack([rng_for(record_ids[i], f"{mech}:{rate}:{salt}").random(d) for i in mal])
    M[mal] = U < P
    rr = mal if ref is None else np.where((y == 1) & np.asarray(ref))[0]
    if len(ben) and len(rr):
        pos = {int(i): k for k, i in enumerate(mal)}
        if how == "rows":                                      # propensity transplant (joint distribution)
            for i in ben:
                j = int(rr[int(rng_for(record_ids[i], f"transplant:{mech}:{rate}:{salt}").integers(len(rr)))])
                u = rng_for(record_ids[i], f"{mech}:{rate}:{salt}").random(d)
                M[i] = u < P[pos[j]]
                groups[i] = j
        elif how == "rates":                                   # per-feature rates only (marginals)
            r = M[rr].mean(0)
            Ub = np.vstack([rng_for(record_ids[i], f"matched:{mech}:{rate}:{salt}").random(d) for i in ben])
            M[ben] = Ub < r
        else:
            raise ValueError(how)
    return (M, groups) if return_groups else M


def group_tamper(X, groups, targets, mode, ref, record_ids, salt):
    """Memory hiding / packing on a feature matrix. mode 'drop': target groups set to NaN (a gap fact
    follows). mode 'tamper': E2 values replaced by those of a random benign reference row (toward benign);
    for E3, ref is a callable that returns the packed profile of a row."""
    X2 = X.astype(np.float64).copy()
    cols = np.array([g in targets for g in groups])
    for i, rid in enumerate(record_ids):
        if mode == "drop":
            X2[i, cols] = np.nan
        elif callable(ref):
            X2[i] = ref(X2[i], cols)
        else:
            j = int(rng_for(rid, salt).integers(len(ref)))
            X2[i, cols] = ref[j, cols]
    return X2


def packed_profile(names):
    """E3 packing tamper: imports, exports and strings emptied, byte entropy moved to the top bin."""
    ix = {n: i for i, n in enumerate(names)}
    imp = [i for n, i in ix.items() if n.startswith(("ImportsInfo.", "ExportsInfo."))]
    strs = [ix[n] for n in ("StringExtractor.numstrings", "StringExtractor.paths", "StringExtractor.urls",
                            "StringExtractor.registry", "StringExtractor.MZ")]
    be0 = ix["ByteEntropyHistogram.bin_0000"]
    gi = [ix["GeneralFileInfo.imports"], ix["GeneralFileInfo.exports"]]

    def f(x, cols):
        """Packed profile: imports, strings and import counts set to zero and the entropy histogram moved to its highest bin."""
        y = x.copy()
        y[imp] = 0.0
        y[strs] = 0.0
        y[gi] = 0.0
        be = y[be0:be0 + 256].reshape(16, 16)
        tot = be.sum()
        be[:] = 0.0
        be[15, :] = tot / 16.0                                 # all windows in the highest entropy bin
        y[be0:be0 + 256] = be.ravel()
        return y
    return f
