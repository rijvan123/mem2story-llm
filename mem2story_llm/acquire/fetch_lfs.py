#!/usr/bin/env python3
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S4 - fetch D1 Git LFS objects from the media host and accept each only if its SHA-256 equals the
oid of its pointer stub. A mismatch is logged as an integrity failure, fetched once more, then excluded.
Resumable: files already present with the right hash are skipped. Nothing downloaded is executed.

Usage: python3 -I fetch_lfs.py <d1_files.csv> <dest_dir> <manifest.csv> [workers]
"""
import csv
import datetime as dt
import hashlib
import os
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

LOCK = threading.Lock()


def sha256_file(p):                                   # streamed SHA-256 of a file
    """Streamed SHA-256 of a file."""
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def fetch(url, tmp):                                  # one curl download through the workspace proxy
    """One curl download through the workspace proxy; returns (exit code, end of stderr)."""
    r = subprocess.run(["curl", "-sS", "-f", "-L", "--retry", "3", "--retry-delay", "5", "--max-time", "1800",
                        "-o", str(tmp), url], capture_output=True, text=True)
    return r.returncode, r.stderr.strip()[-300:]


def one(row, dest, out_rows):
    """Fetches one D1 LFS file and keeps it only if its SHA-256 equals the pointer's oid; appends its manifest row."""
    target = Path(dest) / row["file"]
    status, got, err = "", "", ""
    if target.is_file() and target.stat().st_size == int(row["size"]) and sha256_file(target) == row["oid"]:
        status, got = "present", row["oid"]
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".part")
        for attempt in (1, 2):                        # the second attempt only after a failure or mismatch
            code, err = fetch(row["url"], tmp)
            if code != 0:
                status = f"fetch_error_{code}"
                continue
            got = sha256_file(tmp)
            if got == row["oid"]:
                os.replace(tmp, target)
                status = "ok" if attempt == 1 else "ok_after_refetch"
                break
            status = "integrity_failure"
        if status not in ("ok", "ok_after_refetch") and tmp.exists():
            tmp.unlink()                              # excluded: nothing unverified is kept
    rec = {"file": row["file"], "descriptor": row["descriptor"], "channel": row["channel"], "xml": row["xml"],
           "size": row["size"], "oid": row["oid"], "sha256": got, "status": status, "url": row["url"],
           "accessed_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "error": err}
    with LOCK:
        out_rows.append(rec)


def main(files_csv, dest, manifest, workers=4):
    """Fetches every selected D1 file in parallel and writes the manifest with each file's status."""
    rows = [r for r in csv.DictReader(open(files_csv, encoding="utf-8")) if r["selected"] == "1"]
    out_rows = []
    with ThreadPoolExecutor(max_workers=int(workers)) as ex:
        for r in rows:
            ex.submit(one, r, dest, out_rows)
    out_rows.sort(key=lambda r: r["file"])
    with open(manifest, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out_rows[0].keys()))
        w.writeheader()
        w.writerows(out_rows)
    from collections import Counter
    print(dict(Counter(r["status"] for r in out_rows)), "bytes", sum(int(r["size"]) for r in out_rows
                                                                     if r["status"] in ("ok", "ok_after_refetch", "present")))


if __name__ == "__main__":
    main(*sys.argv[1:])
