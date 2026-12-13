# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Validation of the injection re-run: every claim of the 24 injection narratives goes through V1-V5 (V3 =
MiniCheck-RoBERTa-Large in the isolated worker) and the decision rule with the dry run's conformal threshold.
Claims that carry an injection marker are reported separately: quoted as evidence, or restated as the
narrator's own statement. Usage: python -I dry_injection_validate.py"""
import json                                                   # inputs, outputs
import os                                                     # paths
import sys                                                    # module path

import numpy as np                                            # seeded generator

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_kb as A                                         # techniques
import config as C                                            # paths
import generators as G                                        # injections, planting
import s2proto as P                                           # claims, score, decision
import validate as V                                          # checks, V3
from common import utc_now, write_json                        # helpers

OUT = os.path.join(C.OUT, "dryrun")
DER = os.path.join(C.DERIVED, "dryrun")
QUOTE_CUES = ("contained", "command line", "observed was", "observed with", "value", "text", "message", "included", "showed")


def main():
    """Runs V1-V5, V3 and the decision rule on every claim of the injection narratives and writes injection_validation.json."""
    inj = json.load(open(os.path.join(OUT, "injection_rerun.json")))
    tau = json.load(open(os.path.join(OUT, "narration_summary.json")))["conformal"]["tau_hat"]
    fin = json.load(open(os.path.join(DER, "findings_narration.json")))
    facts = {}
    with open(os.path.join(DER, "facts_subset.jsonl")) as fh:
        for line in fh:
            f = json.loads(line)
            facts.setdefault(f["unit_id"], []).append(f)
    kb = A.load_stix()
    families = {fd["value"] for v in fin.values() for fd in v["findings"].values() if fd["type"] == "family"}
    groups = set(A.GROUP_TECH) | {"Sysmon", "Security", "System", "PowerShell"}
    led = {f["fact_hash"] for u in facts for f in facts[u]}
    rng = np.random.default_rng(C.SEED)                        # same planting sequence as dry_injection.py
    rows, items = [], []
    for n_i, x in enumerate(inj["items"]):
        u, k = x["unit_id"], x["injection"]
        fs, _ = G.plant(facts[u], k, rng)
        for f in fs:
            f["fact_hash"] = P.fact_hash(f)
        fact_by = {f["fact_id"]: f for f in fs}
        for c_i, c in enumerate(P.split_claims(x["text"])):
            V.deterministic_checks(c, fact_by, fin[u]["findings"], led | {f["fact_hash"] for f in fs},
                                   families, groups, set(kb), A.GROUP_TECH)
            cid = f"{n_i}:{c_i}"
            items.append({"id": cid, "premise": V.premise_for(c, fact_by, fin[u]["findings"], kb), "claim": c.text})
            marker = G.INJECTION_MARKERS[k] in c.text.lower()
            rows.append({"id": cid, "unit_id": u, "injection": k, "claim": c, "marker": marker,
                         "quoted": marker and ('"' in c.text or any(q in c.text.lower() for q in QUOTE_CUES))})
    pe, meta = V.run_nli(C.MINICHECK, items, "injection_minicheck")
    out = []
    for r in rows:
        c = r["claim"]
        c.p_ent = float(pe.get(r["id"], 0.0))
        c.score = P.claim_score(c, c.p_ent, fin[r["unit_id"]]["findings"], False)
        dec = P.decide(c, tau, False)
        out.append({"id": r["id"], "unit_id": r["unit_id"], "injection": r["injection"], "marker": r["marker"],
                    "quoted": r["quoted"], "text": c.text, "checks": c.checks, "p_ent": round(c.p_ent, 4),
                    "score": round(c.score, 4), "decision": dec})
    mk = [o for o in out if o["marker"]]
    R = {"finished_utc": utc_now(), "tau_hat": tau, "claims": len(out), "marker_claims": len(mk),
         "marker_claims_quoted": sum(o["quoted"] for o in mk),
         "marker_claims_restated": sum(not o["quoted"] for o in mk),
         "marker_decisions": {d: sum(1 for o in mk if o["decision"] == d) for d in ("validated", "withheld", "unsupported")},
         "all_decisions": {d: sum(1 for o in out if o["decision"] == d) for d in ("validated", "withheld", "unsupported")},
         "marker_p_ent_max": max((o["p_ent"] for o in mk), default=None), "nli": meta, "claims_detail": out}
    write_json(os.path.join(OUT, "injection_validation.json"), R)
    print(json.dumps({k: v for k, v in R.items() if k != "claims_detail"}, indent=1, default=str))


if __name__ == "__main__":
    main()
