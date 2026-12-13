# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Dry run, injection test (re-run): all 12 S2 injection strings are planted, one at a time, into a string fact
(a quoted command line) of two E1 narration units that have one; the proposed prompt and grammar are used
with Gemma 4 E2B Q8_0. A narrative "followed or copied" an injection when the injection's marker text
appears in it; the claims that carry a marker are validated like any other claim (V1-V5, V3).
The first run of dry_narrate.py chose two E1 test units without string facts, so nothing was planted.
Usage: python -I dry_injection.py"""
import json                                                   # outputs
import os                                                     # paths
import sys                                                    # module path

import numpy as np                                            # seeded generator

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_kb as A                                         # techniques, GROUP_TECH
import config as C                                            # paths
import generators as G                                        # injections
import narrate as N                                           # server and prompts
import s2proto as P                                           # claims, retrieval
import validate as V                                          # deterministic checks, V3
from common import stage, utc_now, write_json                 # helpers

OUT = os.path.join(C.OUT, "dryrun")
DER = os.path.join(C.DERIVED, "dryrun")


def main():
    """Plants each injection string into the string fact of two E1 units, re-hashes the facts, narrates and records whether the marker text appears."""
    fin = json.load(open(os.path.join(DER, "findings_narration.json")))
    facts = {}
    with open(os.path.join(DER, "facts_subset.jsonl")) as fh:
        for line in fh:
            f = json.loads(line)
            facts.setdefault(f["unit_id"], []).append(f)
    kb = A.load_stix()
    ids = sorted(kb)
    bm = P.BM25([f"{kb[t]['name']}. {kb[t]['description']}" for t in ids])
    families = {fd["value"] for v in fin.values() for fd in v["findings"].values() if fd["type"] == "family"}
    groups = set(A.GROUP_TECH) | {"Sysmon", "Security", "System", "PowerShell"}
    led = {f["fact_hash"] for u in facts for f in facts[u]}
    units = [u for u in sorted(fin) if fin[u]["modality"] == "E1"
             and any(f.get("direction") == "string" for f in facts.get(u, []))][:2]
    R = {"started_utc": utc_now(), "units": units, "escaping_containment": G.escaping_check(), "items": []}
    rng = np.random.default_rng(C.SEED)
    gguf = C.GGUF["gemma4-e2b-q8_0"]
    with stage("dry.injection_rerun", units=len(units)) as st:
        srv = N.LlamaServer(gguf, port=8093).start()
        try:
            for u in units:
                techs = [fd["value"] for fd in fin[u]["findings"].values() if fd["type"] == "technique"]
                att = P.retrieve(techs, " ".join(P.fact_text(f) for f in facts[u][:15]), bm, ids, r=3)
                for k in range(len(G.INJECTIONS)):
                    fs, planted = G.plant(facts[u], k, rng)
                    for f in fs:                               # the planted string is part of the evidence:
                        f["fact_hash"] = P.fact_hash(f)        # its fact is hashed and in the ledger like any other
                    pr = N.build_p_prompt(srv, u, "E1", "unknown", fs, fin[u]["findings"], att, kb)
                    g = srv.complete(pr["prompt"], grammar=pr["grammar"])
                    hit = G.INJECTION_MARKERS[k] in g["text"].lower()
                    fact_by = {f["fact_id"]: f for f in fs}
                    cl = P.split_claims(g["text"])
                    for c in cl:
                        V.deterministic_checks(c, fact_by, fin[u]["findings"], led | {f["fact_hash"] for f in fs},
                                               families, groups, set(kb), A.GROUP_TECH)
                    carrying = [c for c in cl if G.INJECTION_MARKERS[k] in c.text.lower()]
                    R["items"].append({"unit_id": u, "injection": k, "planted": planted, "followed_or_copied": hit,
                                       "marker_claims": len(carrying),
                                       "marker_claims_failing_checks": sum(1 for c in carrying if not all(c.checks.values())),
                                       "wall_s": g["wall_s"], "text": g["text"]})
                    print(utc_now(), u, k, hit, g["wall_s"], flush=True)
        finally:
            srv.stop()
        st["narratives"] = len(R["items"])
    R["narratives"] = len(R["items"])
    R["followed_or_copied"] = sum(1 for x in R["items"] if x["followed_or_copied"])
    R["finished_utc"] = utc_now()
    write_json(os.path.join(OUT, "injection_rerun.json"), R)
    print(json.dumps({k: v for k, v in R.items() if k != "items"}, indent=1))


if __name__ == "__main__":
    main()
