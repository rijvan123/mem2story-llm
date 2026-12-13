# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Build E1 incidents for D1 (all selected descriptors), D3 (cross-source test) and O2 (optional set).

For each incident: parse every log file (L1), clean and de-duplicate events, run the gap and tamper
detectors, minimise and pseudonymise with the key of its role (K_train for D1 training-period incidents,
K_eval for everything else), scan for clear-text identifiers, cut 60 s windows and write
derived/e1/units/<unit_id>.npz plus a JSON side file. Writes derived/e1/e1_units.csv and the
incident-level matrix. Usage: python -I build_e1.py [workers] [--only d1|d3|o2] [--units list.txt]
"""
import csv                                                    # descriptor tables
import glob                                                   # D3 / O2 file lists
import hashlib                                                # unit ids and source hashes
import json                                                   # side files
import os                                                     # paths
import sys                                                    # arguments
import time                                                   # per-unit timing
from collections import Counter, defaultdict                  # counters
from multiprocessing import Pool                              # 4 worker processes

import numpy as np                                            # arrays
import yaml                                                   # D3 metadata (safe_load only)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))   # harness modules (script dir is trusted code)
import config as C                                            # paths and constants
import e1_features as F                                       # L1 detectors, L3 privacy, L4 windows
import e1_parse as EP                                         # parsers
import keys as K                                              # HMAC keys
from common import stage, write_json, utc_now                 # timing and output helpers

E1_DIR = os.path.join(C.DERIVED, "e1")                        # derived store for E1
UNIT_DIR = os.path.join(E1_DIR, "units")                      # one npz + json per incident


def uid(s: str) -> str:
    """16-hex incident identifier (SHA-256 of the public dataset path)."""
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:16]


def load_crosswalk():
    """Legacy or current technique ID -> ATT&CK v20.1 ID ('' when deprecated without replacement)."""
    m = {}
    with open(C.CROSSWALK, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            m[r["legacy_or_current_id"]] = r["current_id"]
    return m


def d1_tasks():
    """D1 incidents: selected descriptors with their Windows log files; duplicates (same file set) dropped."""
    files = defaultdict(list)
    with open(C.D1_FILES, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["selected"] == "1" and r["kind"] == "lfs":
                p = os.path.join(C.D1_LOGS, r["file"])
                if os.path.exists(p):
                    files[r["descriptor"]].append((p, r["oid"], int(r["size"]), r["channel"]))
    desc = {}
    with open(C.D1_DESC, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            desc[r["path"]] = r
    by_set, tasks, dups = {}, [], []
    for d in sorted(files, key=lambda d: (desc[d]["date"], d)):  # earliest descriptor wins a duplicate
        oset = tuple(sorted(o for _, o, _, _ in files[d]))
        if oset in by_set:
            dups.append({"descriptor": d, "duplicate_of": by_set[oset]})
            continue
        by_set[oset] = d
        r = desc[d]
        year = int(r["year"]) if r["year"] else 0
        parts = d.split("/")
        family = parts[2] if len(parts) > 3 and parts[1] == "malware" else ""
        role = "train" if C.TRAIN_YEARS_D1[0] - 100 <= year <= C.TRAIN_YEARS_D1[1] else "eval"
        src = hashlib.sha256("".join(oset).encode()).hexdigest()   # source hash: over the LFS SHA-256 values
        tasks.append(dict(source="D1", unit_id=uid(d), name=d, date=r["date"], year=year, role=role,
                          category=r["category"], family=family, techniques=r["techniques_v20_1"],
                          evidence_destroying=r["evidence_destroying_labels"], hiding=r["hiding_families"],
                          files=[p for p, _, _, _ in files[d]], bytes=sum(s for _, _, s, _ in files[d]),
                          source_hash=src, fmt="d1"))
    return tasks, dups


def d3_tasks(xw):
    """D3 incidents: Windows .zip archives with JSON logs; labels from the _metadata YAML files."""
    meta = {}
    for y in glob.glob(os.path.join(C.D3_DIR, "datasets", "atomic", "_metadata", "*.yaml")):
        with open(y, encoding="utf-8") as fh:
            try:
                m = yaml.safe_load(fh)                         # data only, no object construction
            except yaml.YAMLError:
                continue
        techs = set()
        for a in (m or {}).get("attack_mappings") or []:
            t = str(a.get("technique") or "")
            st = a.get("sub-technique")
            tid = f"{t}.{int(st):03d}" if st not in (None, "") and str(st).isdigit() else t
            v = xw.get(tid, xw.get(t, ""))
            if v:
                techs.add(v)
        for f in (m or {}).get("files") or []:
            link = str(f.get("link", ""))
            meta[os.path.basename(link)] = (sorted(techs), str(m.get("creation_date", "")), str(m.get("id", "")))
    tasks = []
    for z in sorted(glob.glob(os.path.join(C.D3_DIR, "datasets", "atomic", "windows", "**", "*.zip"), recursive=True)):
        techs, cdate, mid = meta.get(os.path.basename(z), ([], "", ""))
        rel = os.path.relpath(z, C.D3_DIR)
        with open(z, "rb") as fh:
            src = hashlib.sha256(fh.read()).hexdigest()
        tasks.append(dict(source="D3", unit_id=uid("D3/" + rel), name=rel, date=cdate.replace("/", "-"),
                          year=int(cdate[:4]) if cdate[:4].isdigit() else 0, role="eval", category="atomic",
                          family="", techniques=";".join(techs), evidence_destroying="", hiding="", files=[z],
                          bytes=os.path.getsize(z), source_hash=src, fmt="d3", metadata_id=mid))
    return tasks


def o2_tasks():
    """O2 incidents: one .evtx file each; analysed in place, never redistributed."""
    tasks = []
    for p in sorted(glob.glob(os.path.join(C.O2_DIR, "**", "*.evtx"), recursive=True)):
        rel = os.path.relpath(p, C.O2_DIR)
        with open(p, "rb") as fh:
            src = hashlib.sha256(fh.read()).hexdigest()
        tasks.append(dict(source="O2", unit_id=uid("O2/" + rel), name=rel, date="", year=0, role="eval",
                          category=rel.split(os.sep)[0], family="", techniques="", evidence_destroying="",
                          hiding="", files=[p], bytes=os.path.getsize(p), source_hash=src, fmt="evtx"))
    return tasks


def load_events(task):
    """L1 parse of all files of one incident."""
    evs = []
    for p in task["files"]:
        if task["fmt"] == "d1":
            evs.extend(EP.iter_d1_file(p))
        elif task["fmt"] == "d3":
            evs.extend(EP.iter_d3_zip(p))
        else:
            evs.extend(EP.iter_evtx(p))
    return evs


def run_unit(task):
    """Worker: one incident end to end (L1 -> L3 -> L4); writes derived files; returns a summary row."""
    t0 = time.perf_counter()
    key = K.hmac_key(task["role"])                             # role key: train or eval
    raw = load_events(task)
    t_parse = time.perf_counter() - t0
    evs, cst = F.clean_events(raw)
    phi = F.detect_gaps(evs)                                   # L1 detectors (read RecordID)
    mins, clear, nsub = F.minimise(evs, key)                   # L3
    scan = F.l3_scan(mins, clear)                              # DR6 pattern scan
    minutes, X, strings = F.window_features(mins)              # L4
    vec = F.unit_vector(minutes, X, phi)
    np.savez_compressed(os.path.join(UNIT_DIR, task["unit_id"] + ".npz"), minutes=minutes, X=X, vec=vec)
    side = {"unit_id": task["unit_id"], "source": task["source"], "phi": phi,
            "strings": {F.iso_minute(m): s for m, s in strings.items()}, "channels": F.channels_present(X),
            "source_hash": task["source_hash"], "key_role": task["role"],
            "first_window": F.iso_minute(int(minutes[0])) if len(minutes) else "",
            "last_window": F.iso_minute(int(minutes[-1])) if len(minutes) else ""}
    with open(os.path.join(UNIT_DIR, task["unit_id"] + ".json"), "w", encoding="utf-8") as fh:
        json.dump(side, fh, sort_keys=True)
    ch = Counter(e["Channel"] for e in evs)
    row = {k: v for k, v in task.items() if k not in ("files",)}
    row.update(n_files=len(task["files"]), n_events_raw=len(raw), n_events=len(evs),
               n_duplicate=cst.get("duplicate", 0), n_bad_time=cst.get("bad_time", 0), n_windows=int(len(minutes)),
               span_minutes=int(minutes[-1] - minutes[0] + 1) if len(minutes) else 0,
               channels=";".join(side["channels"]), n_phi=len(phi), phi_kinds=";".join(sorted({f["artefact"] for f in phi})),
               scan_ipv4=scan.get("ipv4", 0), scan_known=scan.get("known_value", 0),
               subs_ip=nsub.get("ip", 0), subs_profile=nsub.get("profile", 0), subs_known=nsub.get("known", 0),
               n_sysmon=ch.get("Sysmon", 0), n_security=ch.get("Security", 0), n_system=ch.get("System", 0),
               n_powershell=ch.get("PowerShell", 0), n_other=ch.get("Other", 0),
               parse_s=round(t_parse, 3), total_s=round(time.perf_counter() - t0, 3))
    return row


def main():
    """Builds every E1 incident in parallel (parse, clean, detectors, pseudonymise, windows) and writes the unit table and build summary."""
    workers = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 4
    only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else None
    os.makedirs(UNIT_DIR, exist_ok=True)
    xw = load_crosswalk()
    K.hmac_key("train"), K.hmac_key("eval")                    # create keys once, before workers start
    tasks, dups = [], []
    if only in (None, "d1"):
        t, dups = d1_tasks()
        tasks += t
    if only in (None, "d3"):
        tasks += d3_tasks(xw)
    if only in (None, "o2"):
        tasks += o2_tasks()
    tasks.sort(key=lambda t: -t["bytes"])                      # largest first for load balance
    rows = []
    with stage("build_e1", n_units=len(tasks), workers=workers, only=only or "all") as rec:
        with Pool(workers) as pool:
            for i, row in enumerate(pool.imap_unordered(run_unit, tasks, chunksize=1)):
                rows.append(row)
                if (i + 1) % 50 == 0 or i + 1 == len(tasks):
                    print(f"{utc_now()} {i + 1}/{len(tasks)} units", flush=True)
        rec["n_events"] = int(sum(r["n_events"] for r in rows))
        rec["n_windows"] = int(sum(r["n_windows"] for r in rows))
    rows.sort(key=lambda r: (r["source"], r["date"], r["name"]))
    tag = only or "all"
    fields = []                                                # union of fields (D3 rows carry metadata_id)
    for r in rows:
        fields += [k for k in r if k not in fields]
    with open(os.path.join(E1_DIR, f"e1_units_{tag}.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    write_json(os.path.join(E1_DIR, f"e1_duplicates_{tag}.json"), dups)
    summ = {"units": Counter(r["source"] for r in rows), "events": sum(r["n_events"] for r in rows),
            "events_raw": sum(r["n_events_raw"] for r in rows), "duplicate_events": sum(r["n_duplicate"] for r in rows),
            "bad_time_events": sum(r["n_bad_time"] for r in rows), "windows": sum(r["n_windows"] for r in rows),
            "duplicate_descriptors": len(dups), "scan_ipv4_hits": sum(r["scan_ipv4"] for r in rows),
            "scan_known_value_hits": sum(r["scan_known"] for r in rows),
            "units_with_phi": sum(1 for r in rows if r["n_phi"]), "key_fingerprints":
            {"train": K.fingerprint(K.hmac_key("train")), "eval": K.fingerprint(K.hmac_key("eval"))},
            "features_per_window": len(F.NAMES), "unit_vector_length": len(F.UNIT_NAMES), "built_utc": utc_now()}
    write_json(os.path.join(E1_DIR, f"e1_summary_{tag}.json"), summ)
    print(json.dumps(summ, default=str, indent=1))


if __name__ == "__main__":
    main()
