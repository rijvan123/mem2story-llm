#!/usr/bin/env python3
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S4 - download model files from Hugging Face at a pinned revision and verify them.

Large (LFS/Xet) files are accepted only if their SHA-256 equals the 'lfs.sha256' the Hub API lists;
small files only if their git blob SHA-1 equals the listed 'blobId'. Each repository's API record
(revision, licence, gated flag) is saved next to the files. Resumable; nothing downloaded is executed.

Usage: python3 -I fetch_hf.py <plan.tsv> <dest_dir> <manifest.csv> [workers]
plan.tsv columns: repo <TAB> file   (one line per file; the revision is the repo's current commit)
"""
import csv
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

LOCK = threading.Lock()


def api(repo):                                        # Hub API record with per-file hashes
    """Hub API record of a model repository, with per-file sizes, LFS SHA-256 and git blob IDs."""
    r = subprocess.run(["curl", "-sS", "-f", "-m", "60", f"https://huggingface.co/api/models/{repo}?blobs=true"],
                       capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def sha256_file(p):
    """Streamed SHA-256 of a file."""
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def git_blob_sha1(p):                                 # git object id of a small (non-LFS) file
    """Git object ID of a small (non-LFS) file: SHA-1 over 'blob <size>\\0' plus the content."""
    data = Path(p).read_bytes()
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def ok(path, sib):
    """(passes, sha256): size check, then the Hub's LFS SHA-256 for large files or the git blob SHA-1 for small ones."""
    if not path.is_file() or path.stat().st_size != sib["size"]:
        return False, ""
    if sib.get("lfs"):
        got = sha256_file(path)
        return got == sib["lfs"]["sha256"], got
    got = git_blob_sha1(path)
    return got == sib["blobId"], sha256_file(path)


def one(repo, rev, sib, dest, licence, rows):
    """Downloads one file at the pinned revision unless a verified copy exists; a second attempt only after a failure or mismatch; appends its manifest row."""
    target = Path(dest) / repo / sib["rfilename"]             # one folder per repository
    url = f"https://huggingface.co/{repo}/resolve/{rev}/{sib['rfilename']}"  # revision-pinned URL
    good, sha = ok(target, sib)
    status = "present" if good else ""
    if not good:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(target.name + ".part")         # partial download kept apart
        for attempt in (1, 2):
            r = subprocess.run(["curl", "-sS", "-f", "-L", "--retry", "3", "--retry-delay", "5",
                                "--max-time", "3600", "-o", str(tmp), url], capture_output=True, text=True)
            if r.returncode != 0:
                status = f"fetch_error_{r.returncode}: {r.stderr.strip()[-200:]}"
                continue
            os.replace(tmp, target)
            good, sha = ok(target, sib)
            if good:
                status = "ok" if attempt == 1 else "ok_after_refetch"
                break
            status = "integrity_failure"
            target.unlink()                                   # a file that fails its hash is deleted
    rec = {"repo": repo, "revision": rev, "file": sib["rfilename"], "size": sib["size"],
           "sha256": sha if good else "", "hub_sha256": (sib.get("lfs") or {}).get("sha256", ""),
           "blob_id": sib.get("blobId", ""), "licence": licence, "status": status, "url": url,
           "accessed_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    with LOCK:
        rows.append(rec)


def main(plan, dest, manifest, workers=2):
    """Reads the plan (repository, file), records each repository's Hub API entry, skips gated repositories and fetches the files in parallel."""
    want = {}
    for line in open(plan, encoding="utf-8"):
        if line.strip() and not line.startswith("#"):
            repo, f = line.rstrip("\n").split("\t")
            want.setdefault(repo, []).append(f)
    jobs, rows = [], []
    for repo, files in want.items():
        rec = api(repo)
        Path(dest, repo).mkdir(parents=True, exist_ok=True)
        json.dump(rec, open(Path(dest, repo, "_hub_api_record.json"), "w"), indent=1)
        licence = (rec.get("cardData") or {}).get("license", "")  # licence from the model card metadata
        if rec.get("gated"):                          # never pass a licence click-through
            rows.append({"repo": repo, "revision": rec.get("sha", ""), "file": "*", "status": "skipped_gated"})
            continue
        sibs = {s["rfilename"]: s for s in rec["siblings"]}   # per-file size, LFS SHA-256 and blob ID
        for f in files:
            jobs.append((repo, rec["sha"], sibs[f], dest, licence, rows))  # pinned to the revision the API reports
    with ThreadPoolExecutor(max_workers=int(workers)) as ex:
        for j in jobs:
            ex.submit(one, *j)
    rows.sort(key=lambda r: (r["repo"], r["file"]))
    keys = ["repo", "revision", "file", "size", "sha256", "hub_sha256", "blob_id", "licence", "status", "url",
            "accessed_utc"]
    with open(manifest, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in keys})
    from collections import Counter
    print(dict(Counter(r["status"].split(":")[0] for r in rows)))


if __name__ == "__main__":
    main(*sys.argv[1:])
