# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""O1 EMBER2024 acquisition (optional track, S4): a time-stratified sub-sample of the PE subset.

The dataset is a set of zip archives on the Hugging Face Hub (joyce8/EMBER2024), one JSON-lines member per
week and file type. Inside each member the records are sorted by SHA-256, so the first n lines of a week
are a uniform random sample of that week. The archives are read with HTTP range requests at a pinned
revision; only the needed part of each member is transferred. The challenge set (evasive malware) is
read in full, so zipfile checks its CRC-32. Nothing in the archives is executed: lines are written as
text and hashed. Usage:
    python -I fetch_o1.py OUT_DIR MANIFEST_CSV
"""
import csv                                                    # manifest
import hashlib                                                # SHA-256 of the kept bytes
import os                                                     # paths
import sys                                                    # arguments
import time                                                   # timing
import zipfile                                                # member listing and inflate

from huggingface_hub import HfApi, HfFileSystem               # range reads at a pinned revision

REPO = "joyce8/EMBER2024"
REV = "3d23efef7c0f0b702c5024400cfff4c3744a3832"             # Hub revision used at S4 (last modified 2025-08-22)
# lines kept per week: PE subset only (Win32, Win64, .NET); the challenge set is kept whole
PER_WEEK = {"Win32": 1500, "Win64": 750, "Dot_Net": 250}
ARCHIVES = [f"{t}_{s}.zip" for s in ("train", "test") for t in PER_WEEK] + ["challenge.zip"]


def main(out_dir, manifest):
    """Reads each archive at the pinned revision by HTTP range requests, keeps the first n lines of every weekly member (whole members for the challenge set) and writes the kept text and the manifest."""
    os.makedirs(out_dir, exist_ok=True)
    fs = HfFileSystem()
    api = HfApi()
    hub = {p.path: p for p in api.get_paths_info(REPO, ARCHIVES, repo_type="dataset", revision=REV, expand=True)}
    rows = []
    for arc in ARCHIVES:
        ftype = arc.split("_")[0] if not arc.startswith("Dot_Net") else "Dot_Net"
        keep = None if arc == "challenge.zip" else PER_WEEK[ftype]
        info = hub[arc]
        lfs = getattr(info, "lfs", None)
        with fs.open(f"datasets/{REPO}@{REV}/{arc}", "rb", block_size=4 << 20) as fh:
            z = zipfile.ZipFile(fh)
            for zi in z.infolist():
                t0 = time.time()
                dst = os.path.join(out_dir, arc[:-4], zi.filename)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                h, n, nb, full = hashlib.sha256(), 0, 0, False
                with z.open(zi) as m, open(dst, "wb") as out:
                    while keep is None or n < keep:
                        line = m.readline()
                        if not line:
                            full = True                      # read to the end: zipfile has checked CRC-32
                            break
                        out.write(line)
                        h.update(line)
                        n += 1
                        nb += len(line)
                rows.append({"archive": arc, "member": zi.filename, "file_type": ftype,
                             "split": "challenge" if arc == "challenge.zip" else arc[:-4].rsplit("_", 1)[1],
                             "week": zi.filename[:21], "member_bytes": zi.file_size, "member_crc32": f"{zi.CRC:08x}",
                             "lines_kept": n, "bytes_kept": nb, "sha256_kept": h.hexdigest(),
                             "read_to_end_crc_checked": full,
                             "archive_sha256_hub": lfs.sha256 if lfs else "", "archive_size": info.size,
                             "revision": REV, "seconds": round(time.time() - t0, 2),
                             "url": f"https://huggingface.co/datasets/{REPO}/resolve/{REV}/{arc}"})
                print(arc, zi.filename, n, nb, round(time.time() - t0, 1), "s", flush=True)
    with open(manifest, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
