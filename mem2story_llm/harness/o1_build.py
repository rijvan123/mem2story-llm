# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""O1 EMBER2024 features (optional static track). The raw-feature records of the time-stratified sub-sample
(JSON text) are turned into vectors by the project's own vectoriser (o1_features.py); the dataset's
companion extractor is not run. Pass 1 fixes the vocabularies on training-week records only; pass 2
vectorises every record. Outputs: derived/o1/X.npy (float32), meta.csv, feature_names.csv,
build_summary.json. Usage: python -I o1_build.py [workers]"""
import csv                                                    # metadata table
import glob                                                   # member files
import json                                                   # records
import os                                                     # paths
import sys                                                    # arguments, module path
import time                                                   # timing
from collections import Counter                               # summaries
from multiprocessing import Pool                              # workers

import numpy as np                                            # vectors

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config as C                                            # paths
import o1_features as F                                       # own vectoriser
from common import stage, utc_now, write_json                 # stage timing, helpers

OUT = os.path.join(C.DERIVED, "o1")
META_KEYS = ("sha256", "label", "file_type", "week_id", "first_submission_date", "family", "detection_ratio")
VOCAB = None


def split_of(path):
    """Split of an O1 member from its archive folder name (train, test or challenge)."""
    return os.path.basename(os.path.dirname(path)).rsplit("_", 1)[-1]          # train / test / challenge


def vocab_part(path):
    """Pass 1 on one training file: the variable keys seen in it."""
    with open(path, encoding="utf-8") as fh:
        return F.Vocab().fit(json.loads(line) for line in fh)


def one_file(path):
    """Pass 2 on one file -> (metadata rows, float32 matrix, seconds)."""
    t0 = time.perf_counter()
    rows, vecs = [], []
    with open(path, encoding="utf-8") as fh:
        for k, line in enumerate(fh):
            d = json.loads(line)
            vecs.append(VOCAB.vector(d))
            r = {key: d.get(key) for key in META_KEYS}
            r.update({"split": split_of(path), "week": os.path.basename(path)[:21],
                      "member": os.path.basename(path), "rank_in_week": k})
            rows.append(r)
    return rows, np.vstack(vecs), time.perf_counter() - t0


def merge(parts):
    """Union of the per-file vocabularies; top import libraries by number of files that list them."""
    v = F.Vocab()
    v.string_keys = sorted(set().union(*[p.string_keys for p in parts]))
    v.characteristics = sorted(set().union(*[p.characteristics for p in parts]))
    v.dll_characteristics = sorted(set().union(*[p.dll_characteristics for p in parts]))
    mc, sc, lc = Counter(), Counter(), Counter()
    for p in parts:
        mc.update(p.machines)
        sc.update(p.subsystems)
        lc.update(p.libs)
    v.machines = [m for m, _ in mc.most_common(8)]
    v.subsystems = [s for s, _ in sc.most_common(8)]
    v.libs = [l for l, _ in lc.most_common(F.N_LIBS)]
    return v


def main(workers=4):
    """Pass 1 fixes the vocabularies on training-week records; pass 2 vectorises every record; writes X.npy, meta.csv, feature names and the build summary."""
    global VOCAB
    os.makedirs(OUT, exist_ok=True)
    files = sorted(glob.glob(os.path.join(C.O1_DIR, "*", "*.jsonl")))
    train_files = [f for f in files if split_of(f) == "train"]
    with stage("o1.vocab", files=len(train_files)):
        with Pool(workers) as pool:
            VOCAB = merge(pool.map(vocab_part, train_files, chunksize=1))
    names = VOCAB.names()
    with stage("o1.vectorise", files=len(files), workers=workers) as st:
        with Pool(workers) as pool:                            # workers fork after VOCAB is set
            res = pool.map(one_file, files, chunksize=1)
        rows = [r for rr, _, _ in res for r in rr]
        X = np.vstack([x for _, x, _ in res])
        assert X.shape[1] == len(names), (X.shape, len(names))
        np.save(os.path.join(OUT, "X.npy"), X)
        with open(os.path.join(OUT, "meta.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)
        with open(os.path.join(OUT, "feature_names.csv"), "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(["group", "name"])
            w.writerows(names)
        st["records"] = len(rows)
    dup = Counter(r["sha256"] for r in rows)
    lab = Counter((r["split"], r["file_type"], r["label"]) for r in rows)
    cpu_s = sum(t for _, _, t in res)
    summ = {"built_utc": utc_now(), "records": len(rows), "dim": int(X.shape[1]),
            "vectoriser": "own (o1_features.py); interpretable raw fields, no feature-hashed blocks",
            "groups": dict(Counter(g for g, _ in names)),
            "duplicate_sha256": sum(1 for v in dup.values() if v > 1),
            "labels": {f"{a}|{b}|{c}": n for (a, b, c), n in sorted(lab.items(), key=str)},
            "families_in_malicious": len({r["family"] for r in rows if r["label"] == 1 and r["family"]}),
            "worker_ms_per_record": round(1000 * cpu_s / max(1, len(rows)), 3),
            "nonfinite_cells": int((~np.isfinite(X)).sum()), "bytes_X": int(X.nbytes)}
    write_json(os.path.join(OUT, "build_summary.json"), summ)
    print(json.dumps(summ, indent=1, default=str)[:3000])


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 4)
