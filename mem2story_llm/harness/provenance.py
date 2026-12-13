# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Data Provenance Log and SHA-256 manifest of every S4 input, plus the acquisition ledger (one signed batch
per dataset, per-entry UTC times). Hashes of D1 log files were computed while streaming the download and
checked against the Git LFS pointer; all other inputs are hashed here.
Usage: python -I provenance.py"""
import csv                                                    # manifests
import glob                                                   # file lists
import os                                                     # paths
import sys                                                    # module path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config as C                                            # paths
import keys as K                                              # signing key
import ledger_ops as LO                                       # acquisition entries
from common import sha256_file, utc_now, write_json, write_csv  # helpers

SOURCES = {   # dataset -> (repository or URL, version, licence, access route)
    "D1": ("https://github.com/splunk/attack_data", "commit 6bb3c1b8aaf0023cc8bda4d6db8e6e7aab3ea85f (2026-12-07)",
           "Apache-2.0", "git proxy (descriptors) + media.githubusercontent.com (Git LFS logs, pointer SHA-256 checked)"),
    "D2": ("https://github.com/mpasco/MemMal-D2024", "commit c0504581b8e5c551cebd9049a46c69032cab7374",
           "Apache-2.0 (citation requested: Maniriho et al., Computers & Security 2024, 103864)",
           "raw.githubusercontent.com pinned to the commit"),
    "D3": ("https://github.com/OTRF/Security-Datasets", "commit d9d40ef123d2c87d5d3df28c96bcab4f0faccc87 (2023-09-20)",
           "MIT", "git proxy"),
    "D4": ("https://github.com/boozallen/MOTIF", "commit 68525d4896f2ca33c8b0c27e8bfe9a52e8c93967 (2022-10-27)",
           "Booz Allen Public License v1.0 (no fee-based distribution)", "git proxy; MOTIF.7z (live binaries) never fetched"),
    "O1": ("https://huggingface.co/datasets/joyce8/EMBER2024", "revision 3d23efef7c0f0b702c5024400cfff4c3744a3832 (2025-08-22)",
           "Apache-2.0", "huggingface.co, HTTP range reads of the weekly zip members (PE subset, time-stratified sub-sample)"),
    "O2": ("https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES", "commit 4ceed2f4706daf601c212a8f91c113dd85349a2c (2023-01-24)",
           "GPL-3.0 (LICENSE.GPL); analysed in place, not redistributed", "git proxy"),
    "ATTACK": ("https://github.com/mitre-attack/attack-stix-data", "commit a8db2f52eb933c9c99060c123e088b3326d3a607, Enterprise v20.1",
               "ATT&CK terms of use (royalty-free; reproduce MITRE copyright notice)", "raw.githubusercontent.com pinned to the commit"),
    "CROSSWALK": ("S0 output (derived from ATT&CK v20.1 bundle)", "S0, 8 December 2026", "derived", "local"),
}


def rows_d1():
    """Log rows of the D1 LFS files (pointer SHA-256 check)."""
    out = []
    with open(os.path.join(C.PROV, "d1_lfs_manifest.csv"), newline="") as fh:
        for r in csv.DictReader(fh):
            out.append({"dataset": "D1", "item": r["file"], "size": r["size"], "sha256": r["sha256"],
                        "check": f"LFS pointer oid {'matches' if r['sha256'] == r['oid'] else 'MISMATCH'}",
                        "accessed_utc": r["accessed_utc"], "source": r["url"]})
    for y in sorted(glob.glob(os.path.join(C.DATA, "d1", "attack_data", "datasets", "**", "*.yml"), recursive=True)):
        out.append({"dataset": "D1", "item": os.path.relpath(y, os.path.join(C.DATA, "d1", "attack_data")),
                    "size": os.path.getsize(y), "sha256": sha256_file(y), "check": "hashed at S4",
                    "accessed_utc": "2026-12-09T03:18:01Z", "source": "git clone"})
    return out


def rows_glob(ds, root, patterns, accessed, source):
    """Log rows of the files of a cloned or downloaded dataset that match the patterns."""
    out = []
    for pat in patterns:
        for p in sorted(glob.glob(os.path.join(root, pat), recursive=True)):
            if os.path.isfile(p):
                out.append({"dataset": ds, "item": os.path.relpath(p, root), "size": os.path.getsize(p),
                            "sha256": sha256_file(p), "check": "hashed at S4", "accessed_utc": accessed, "source": source})
    return out


def rows_o1():
    """O1 items: the kept part of each weekly member, hashed while streaming (fetch_o1.py)."""
    out = []
    path = os.path.join(C.PROV, "o1_manifest.csv")
    if not os.path.exists(path):
        return out
    with open(path, newline="") as fh:
        for r in csv.DictReader(fh):
            full = r["read_to_end_crc_checked"] == "True"
            out.append({"dataset": "O1", "item": f"{r['archive'][:-4]}/{r['member']}", "size": r["bytes_kept"],
                        "sha256": r["sha256_kept"],
                        "check": ("whole member; zip CRC-32 checked" if full else
                                  f"first {r['lines_kept']} lines of a SHA-256-sorted weekly member "
                                  f"({r['member_bytes']} bytes); SHA-256 of the kept part"),
                        "accessed_utc": "2026-12-09T04:28:40Z", "source": r["url"]})
    return out


def rows_models():
    """Log rows of the model files (Hub LFS SHA-256 or git blob SHA-1 check)."""
    out = []
    with open(os.path.join(C.PROV, "models_manifest.csv"), newline="") as fh:
        for r in csv.DictReader(fh):
            out.append({"dataset": "MODEL:" + r["repo"], "item": r["file"], "size": r["size"],
                        "sha256": r["sha256"] or r["hub_sha256"],
                        "check": "Hub LFS sha256 matches" if r["hub_sha256"] else "git blob SHA-1 matches Hub",
                        "accessed_utc": r["accessed_utc"], "source": r["url"], "licence": r["licence"],
                        "version": "revision " + r["revision"]})
    return out


def main():
    """Builds the Data Provenance Log, the SHA-256 manifest and the signed acquisition ledger, and runs the tamper test."""
    rows = []
    rows += rows_d1()
    rows += rows_glob("D2", C.D2_DIR, ["*.csv"], "2026-12-09T03:28:11Z", "raw.githubusercontent.com @c0504581")
    rows += rows_glob("D3", C.D3_DIR, ["datasets/atomic/windows/**/*.zip", "datasets/atomic/_metadata/*.yaml"],
                      "2026-12-09T03:18:05Z", "git clone")
    rows += rows_glob("D4", C.D4_DIR, ["*"], "2026-12-09T03:18:11Z", "git clone")
    rows += rows_o1()
    rows += rows_glob("O2", C.O2_DIR, ["**/*.evtx"], "2026-12-09T03:18:16Z", "git clone")
    rows += rows_glob("ATTACK", os.path.dirname(C.STIX), ["*.json"], "2026-12-09T03:28:15Z", "raw.githubusercontent.com @a8db2f52")
    rows += rows_glob("CROSSWALK", os.path.dirname(C.CROSSWALK), ["*"], "2026-12-08", "S0 output")
    for r in rows:
        if r["dataset"] in SOURCES:
            repo, ver, lic, route = SOURCES[r["dataset"]]
            r.setdefault("licence", lic)
            r.setdefault("version", ver)
            r["repository"] = repo
            r["route"] = route
    rows += rows_models()
    fields = ["dataset", "item", "size", "sha256", "check", "version", "licence", "accessed_utc", "source", "repository", "route"]
    write_csv(os.path.join(C.PROV, "data_provenance_log.csv"), rows, fields)
    with open(os.path.join(C.PROV, "sha256_manifest.txt"), "w") as fh:
        for r in rows:
            fh.write(f"{r['sha256']}  {r['dataset']}/{r['item']}\n")
    sk = K.signing_key()
    L = LO.new_ledger(sk)
    roots = {}
    for ds in sorted({r["dataset"] for r in rows}):
        LO.acquire_entries(L, [{**r, "dataset": ds} for r in rows if r["dataset"] == ds])
        roots[ds] = L.close_batch(utc_now())
    ok = L.verify()
    LO.export(L, os.path.join(C.PROV, "acquisition_ledger.jsonl"))
    summary = {"inputs": len(rows), "by_dataset": {ds: sum(1 for r in rows if r["dataset"] == ds) for ds in roots},
               "bytes": sum(int(r["size"]) for r in rows), "batches": len(L.batches), "batch_roots": roots,
               "verify": list(ok), "tamper_test": LO.tamper_test(L), "ledger_public_key_ed25519": K.public_key_hex(sk),
               "d1_pointer_mismatches": sum(1 for r in rows if "MISMATCH" in r.get("check", "")), "built_utc": utc_now()}
    write_json(os.path.join(C.PROV, "provenance_summary.json"), summary)
    print(summary)


if __name__ == "__main__":
    main()
