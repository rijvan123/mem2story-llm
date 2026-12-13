# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Frozen replay set: real D1 incidents labelled with evidence-destroying techniques whose Windows logs are
present (S2 recount: 43 at commit 6bb3c1b8). The set is frozen here with a SHA-256 over its canonical JSON,
and the detectors' output on each incident is recorded (no simulated masks are applied to replays)."""
import csv                                                    # descriptor table
import json                                                   # side files
import os                                                     # paths

import config as C                                            # paths
import s2proto as P                                           # canon, sha256_hex


def freeze(units_csv, unit_dir, out_path):
    """Freezes the replay candidates: D1 incidents labelled with evidence-destroying techniques that hold Windows logs."""
    desc = {}
    with open(C.D1_DESC, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            desc[r["path"]] = r
    units = {}
    with open(units_csv, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["source"] == "D1":
                units[r["name"]] = r
    items = []
    for path, r in sorted(desc.items()):
        if not r["evidence_destroying_labels"] or int(r["n_windows_logs"] or 0) == 0 or r["legacy_duplicate_of_current"] == "True":
            continue
        u = units.get(path)
        side = {}
        if u is not None and os.path.exists(os.path.join(unit_dir, u["unit_id"] + ".json")):
            with open(os.path.join(unit_dir, u["unit_id"] + ".json"), encoding="utf-8") as fh:
                side = json.load(fh)
        items.append({"descriptor": path, "descriptor_id": r["id"], "date": r["date"],
                      "techniques_v20_1": r["techniques_v20_1"], "evidence_destroying_labels": r["evidence_destroying_labels"],
                      "unit_id": u["unit_id"] if u else None, "in_e1_build": u is not None,
                      "split_year": int(r["year"]) if r["year"] else None,
                      "n_events": int(u["n_events"]) if u else 0,
                      "detector_facts": sorted({p["artefact"] for p in side.get("phi", [])})})
    frozen = {"commit": C.D1_COMMIT, "count": len(items), "items": items}
    frozen["sha256"] = P.sha256_hex(P.canon({"commit": C.D1_COMMIT, "items": items}))
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(frozen, fh, indent=1, sort_keys=True)
    return frozen


# Event-based indicators that show the clearing or disabling in the incident's own logs (S0: "S4 freezes the
# commit and keeps only incidents whose logs show the clearing or disabling event"). Channel silence, late
# start and record-number gaps are inferred, not shown, so they do not confirm a replay.
SHOWN = {"Security.1102": "audit log cleared", "System.104": "event log cleared",
         "Sysmon.4": "Sysmon service state changed", "Sysmon.16": "Sysmon configuration changed",
         "Security.4719": "audit policy changed", "Sysmon.2": "file creation time changed"}


def confirm(frozen, out_path):
    """Replay set proper: frozen candidates in the E1 build whose detector facts include a shown event."""
    items = [dict(it, shown_events=sorted(set(it["detector_facts"]) & set(SHOWN)))
             for it in frozen["items"] if it["in_e1_build"] and set(it["detector_facts"]) & set(SHOWN)]
    conf = {"commit": frozen["commit"], "candidates_sha256": frozen["sha256"], "rule": SHOWN,
            "count": len(items), "items": items}
    conf["sha256"] = P.sha256_hex(P.canon({"commit": frozen["commit"], "items": items}))
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(conf, fh, indent=1, sort_keys=True)
    return conf
