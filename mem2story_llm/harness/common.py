# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Shared helpers: stage timing with peak memory, JSON/CSV writing, UTC time stamps, file hashing."""
import csv                                                    # CSV writing
import datetime as dt                                         # UTC time stamps
import hashlib                                                # SHA-256 of files
import json                                                   # JSON output
import os                                                     # paths
import resource                                               # peak RSS of this process and its children
import time                                                   # wall-clock timing
from contextlib import contextmanager                         # stage() context manager

import psutil                                                 # current RSS sampling

from config import LOGS                                       # stage log location


def utc_now() -> str:
    """ISO 8601 UTC time with seconds, e.g. 2026-12-09T03:28:11Z (ledger entries and logs)."""
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: str, chunk: int = 1 << 20) -> str:
    """Streamed SHA-256 of a file (acquired items are hashed before use)."""
    h = hashlib.sha256()                                      # running digest
    with open(path, "rb") as fh:                              # binary read, never modified
        for b in iter(lambda: fh.read(chunk), b""):           # 1 MiB blocks
            h.update(b)                                       # update digest
    return h.hexdigest()                                      # 64 hex characters


def peak_rss_gb() -> float:
    """Peak resident set size (GiB) of this process and of finished children (Linux reports KiB)."""
    me = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss       # KiB, this process
    ch = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss   # KiB, largest finished child
    return round(max(me, ch) / 1024 / 1024, 3)                    # GiB


def rss_gb() -> float:
    """Current resident set size (GiB) of this process."""
    return round(psutil.Process().memory_info().rss / 1024 ** 3, 3)


STAGES = []                                                   # in-memory list of finished stages


@contextmanager
def stage(name: str, **meta):
    """Time a pipeline stage; record wall seconds, CPU seconds and peak RSS to logs/stage_times.csv."""
    t0, c0 = time.perf_counter(), time.process_time()         # wall and CPU start
    rec = {"stage": name, "start_utc": utc_now(), **meta}     # record skeleton
    try:
        yield rec                                             # caller may add fields (e.g. n_items)
    finally:
        rec["wall_s"] = round(time.perf_counter() - t0, 3)    # wall time
        rec["cpu_s"] = round(time.process_time() - c0, 3)     # CPU time of this process
        rec["peak_rss_gb"] = peak_rss_gb()                    # high-water mark so far
        STAGES.append(rec)                                    # keep for the summary
        os.makedirs(LOGS, exist_ok=True)                      # make sure the log folder exists
        path = os.path.join(LOGS, "stage_times.csv")          # append-only stage log
        new = not os.path.exists(path)                        # header only once
        with open(path, "a", newline="") as fh:               # append mode
            w = csv.writer(fh)                                # plain CSV
            if new:
                w.writerow(["stage", "start_utc", "wall_s", "cpu_s", "peak_rss_gb", "meta"])
            extra = {k: v for k, v in rec.items() if k not in ("stage", "start_utc", "wall_s", "cpu_s", "peak_rss_gb")}
            w.writerow([name, rec["start_utc"], rec["wall_s"], rec["cpu_s"], rec["peak_rss_gb"],
                        json.dumps(extra, sort_keys=True, default=str)])
        print(f"[stage] {name}: {rec['wall_s']} s wall, peak RSS {rec['peak_rss_gb']} GiB", flush=True)


def write_json(path: str, obj, indent: int = 1):
    """Write JSON with sorted keys (stable diffs); numpy scalars converted by default=float/str."""
    os.makedirs(os.path.dirname(path), exist_ok=True)         # parent folder
    with open(path, "w", encoding="utf-8") as fh:             # UTF-8 text
        json.dump(obj, fh, indent=indent, sort_keys=True, default=_np_default)
        fh.write("\n")                                        # trailing newline


def _np_default(o):
    """JSON fallback for numpy types and sets."""
    try:
        import numpy as np                                    # local import keeps module light
        if isinstance(o, np.integer):
            return int(o)                                     # numpy int -> int
        if isinstance(o, np.floating):
            return float(o)                                   # numpy float -> float
        if isinstance(o, np.ndarray):
            return o.tolist()                                 # arrays -> lists
    except ImportError:
        pass
    if isinstance(o, (set, frozenset)):
        return sorted(o)                                      # sets -> sorted lists
    return str(o)                                             # anything else as text


def write_csv(path: str, rows, fields=None):
    """Write a list of dicts as CSV (fields from the first row unless given)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)         # parent folder
    rows = list(rows)                                         # materialise
    fields = fields or (list(rows[0].keys()) if rows else []) # header
    with open(path, "w", newline="", encoding="utf-8") as fh: # UTF-8 CSV
        w = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        w.writeheader()                                       # header row
        w.writerows(rows)                                     # data rows
