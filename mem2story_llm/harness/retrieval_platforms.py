# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""ATT&CK context of the dry-run narration units, recomputed (BM25 is deterministic): the r = 3 technique
passages that the P and R2 prompts received for each unit (techniques named in the findings first, then
BM25 over the fact text, as in dry_narrate.py), with the platforms ATT&CK v20.1 lists for each technique.
All dry-run evidence is Windows (event logs, Windows memory, PE files), so a passage for a technique that
does not list Windows is a platform mismatch. Output: out/dryrun/retrieval_platforms.json.
Usage: python -I retrieval_platforms.py"""
import json                                                   # inputs and output
import os                                                     # paths
import sys                                                    # module path
from collections import Counter                               # counts

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_kb as A                                         # active techniques (same filter as the prompts)
import config as C                                            # paths
import s2proto as P                                           # BM25, retrieve, fact_text

OUT = os.path.join(C.OUT, "dryrun")
DER = os.path.join(C.DERIVED, "dryrun")


def platforms():
    """Technique ID -> platforms listed in the v20.1 bundle (JSON only)."""
    with open(C.STIX, encoding="utf-8") as fh:
        bundle = json.load(fh)
    out = {}
    for o in bundle["objects"]:
        if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            eid = next(r["external_id"] for r in o["external_references"] if r.get("source_name") == "mitre-attack")
            out[eid] = sorted(o.get("x_mitre_platforms", []))
    return out


def main():
    """Recomputes the passages of every narration unit, adds the platforms and writes retrieval_platforms.json."""
    fin = json.load(open(os.path.join(DER, "findings_narration.json")))
    facts = {}
    with open(os.path.join(DER, "facts_subset.jsonl"), encoding="utf-8") as fh:
        for line in fh:
            f = json.loads(line)
            facts.setdefault(f["unit_id"], []).append(f)
    kb = A.load_stix()
    ids = sorted(kb)
    bm = P.BM25([f"{kb[t]['name']}. {kb[t]['description']}" for t in ids])   # same corpus as dry_narrate.py
    plat = platforms()
    narrated = set()
    for line in open(os.path.join(OUT, "narratives_dryrun.jsonl"), encoding="utf-8"):
        n = json.loads(line)
        if n["system"] in ("P", "R2_retrieval"):
            narrated.add(n["unit_id"])
    rows, mism, mism_split = [], Counter(), Counter()
    for u in sorted(narrated):
        techs = [fd["value"] for fd in fin[u]["findings"].values() if fd["type"] == "technique"]
        q = " ".join(P.fact_text(f) for f in facts[u][:15])
        got = P.retrieve(techs, q, bm, ids, r=3)
        items = [{"id": t, "name": kb[t]["name"], "platforms": plat.get(t, []), "from_findings": t in techs,
                  "windows": "Windows" in plat.get(t, [])} for t in got]
        rows.append({"unit_id": u, "modality": fin[u]["modality"], "split": fin[u]["split"], "passages": items})
        mism[fin[u]["modality"]] += any(not it["windows"] for it in items)
        mism_split[fin[u]["split"]] += any(not it["windows"] for it in items)
    R = {"units": len(rows), "units_by_split": dict(Counter(r["split"] for r in rows)),
         "units_with_non_windows_passage": dict(mism), "units_with_non_windows_passage_by_split": dict(mism_split),
         "non_windows_passages": Counter(f"{it['id']} {it['name']} ({', '.join(it['platforms'])})"
                                         for r in rows for it in r["passages"] if not it["windows"]).most_common(),
         "per_unit": rows}
    with open(os.path.join(OUT, "retrieval_platforms.json"), "w", encoding="utf-8") as fh:
        json.dump(R, fh, indent=1)
    print(json.dumps({k: R[k] for k in R if k != "per_unit"}, indent=1))


if __name__ == "__main__":
    main()
