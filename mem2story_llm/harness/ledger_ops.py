# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""L2 ledger operations on top of s2proto.Ledger: per-entry UTC time stamps (added at S4), acquisition
entries for every input, one signed Merkle batch per report, verification and export (hashes only)."""
import json                                                   # export
import os                                                     # paths

import s2proto as P                                           # Ledger, canon, sha256_hex, merkle_root
from common import utc_now                                    # UTC time stamps


def new_ledger(sk):
    """Empty report ledger that signs batches with the given Ed25519 key."""
    return P.Ledger(signing_key=sk)


def append(L, kind, **fields):
    """Append one entry with its UTC time; returns the entry hash."""
    e = {"kind": kind, "ts": utc_now(), **fields}
    return L.append(e)


def acquire_entries(L, rows):
    """One 'acquire' entry per input file (dataset, path, size, SHA-256, source URL or commit, licence)."""
    for r in rows:
        append(L, "acquire", dataset=r["dataset"], item=r["item"], size=int(r["size"]), sha256=r["sha256"],
               source=r.get("source", ""), version=r.get("version", ""), licence=r.get("licence", ""))


def report_batch(L, unit, facts, findings, narration, claims, report_text):
    """Ledger entries of one report (acquire reference, extract, findings, narrate, validate, report) and
    its signed batch. Returns the batch root."""
    append(L, "acquire_ref", unit_id=unit["unit_id"], source_hash=unit["source_hash"])
    append(L, "extract", unit_id=unit["unit_id"], extractor_version=P.EXTRACTOR_VERSION,
           fact_root=P.merkle_root([f["fact_hash"] for f in facts]) if facts else P.GENESIS, n_facts=len(facts))
    append(L, "findings", unit_id=unit["unit_id"], findings_sha256=P.sha256_hex(P.canon(findings)),
           model_sha256=unit.get("model_sha256", ""))
    append(L, "narrate", unit_id=unit["unit_id"], kind_of_text="generated", model_sha256=narration["model_sha256"],
           prompt_sha256=narration["prompt_sha256"], grammar_sha256=narration["grammar_sha256"], seed=narration["seed"],
           decoding=narration["decoding"], narrative_sha256=P.sha256_hex(narration["text"].encode("utf-8")))
    append(L, "validate", unit_id=unit["unit_id"],
           claims_sha256=P.sha256_hex(P.canon([{"text": c.text, "decision": c.decision, "checks": c.checks,
                                                 "score": None if c.score != c.score else round(c.score, 6)} for c in claims])))
    append(L, "report", unit_id=unit["unit_id"], report_sha256=P.sha256_hex(report_text.encode("utf-8")),
           label="generated analysis output, not an electronic record of the incident")
    return L.close_batch(utc_now())


def export(L, path):
    """Write entries and batch records (no evidence content, only digests and metadata)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        for e, h in zip(L.entries, L.hashes):
            fh.write(json.dumps({"entry": e, "hash": h}, sort_keys=True) + "\n")
        for s, e, root, ts, sig in L.batches:
            fh.write(json.dumps({"batch": {"start": s, "end": e, "root": root, "ts": ts, "sig": sig.hex()}}) + "\n")


def tamper_test(L):
    """Edit one entry in a copy and check that verification fails at that entry."""
    import copy
    T = copy.deepcopy(L)
    if not T.entries:
        return {"detected": None}
    i = len(T.entries) // 2
    T.entries[i]["ts"] = "1970-01-01T00:00:00Z"
    ok, idx, why = T.verify()
    return {"edited_index": i, "detected": not ok, "reported_index": idx, "reason": why}
