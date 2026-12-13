# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""ATT&CK Enterprise v20.1 knowledge base: active techniques with names, tactics and descriptions (for V4,
retrieval and prompts) and the S0 crosswalk that maps legacy D1/D3 labels to v20.1 identifiers."""
import csv                                                    # crosswalk
import json                                                   # STIX bundle

import config as C                                            # paths

# evidence group -> techniques whose effects a fact of that group can support (V4); extends the S2 map
GROUP_TECH = {
    "malfind": {"T1055", "T1620"}, "ldrmodules": {"T1055", "T1574", "T1620"},
    "psxview": {"T1014", "T1564", "T1055.012"}, "callbacks": {"T1014", "T1547.006"},
    "svcscan": {"T1543.003", "T1569.002"}, "modules": {"T1014", "T1547.006"},
    "pslist": {"T1055", "T1057"}, "dlllist": {"T1055", "T1574"}, "handles": {"T1055", "T1106"},
    "Security": {"T1685.005", "T1070", "T1543.003", "T1078", "T1110", "T1136", "T1053.005", "T1558", "T1021"},
    "System": {"T1685.005", "T1543.003", "T1569.002"},
    "Sysmon": {"T1070.004", "T1070.006", "T1055", "T1685", "T1059", "T1547.001", "T1112", "T1218", "T1071",
               "T1105", "T1003", "T1036"},
    "PowerShell": {"T1059.001", "T1685"},
    "ImportsInfo": {"T1027", "T1027.002", "T1106"}, "StringExtractor": {"T1027", "T1027.002"},
    "SectionInfo": {"T1027.002"}, "ByteEntropyHistogram": {"T1027.002", "T1027"},
    "GeneralFileInfo": {"T1027.002", "T1553.002"}, "HeaderFileInfo": {"T1070.006"},
    "DataDirectories": {"T1553.002", "T1027.002"}, "ExportsInfo": {"T1574"}, "ByteHistogram": {"T1027"},
}


def load_stix(path=C.STIX):
    """Active (not revoked, not deprecated) attack-patterns -> {id: {name, tactics, description}}."""
    with open(path, encoding="utf-8") as fh:
        bundle = json.load(fh)                                 # JSON only
    tac_short = {}
    for o in bundle["objects"]:
        if o.get("type") == "x-mitre-tactic":
            eid = next(r["external_id"] for r in o["external_references"] if r.get("source_name") == "mitre-attack")
            tac_short[o["x_mitre_shortname"]] = eid            # e.g. defense-impairment -> TA0112
    kb = {}
    for o in bundle["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        eid = next(r["external_id"] for r in o["external_references"] if r.get("source_name") == "mitre-attack")
        tactics = sorted({tac_short.get(p["phase_name"], p["phase_name"]) for p in o.get("kill_chain_phases", [])
                          if p.get("kill_chain_name") == "mitre-attack"})
        kb[eid] = {"name": o["name"], "tactics": tactics, "description": o.get("description", "")}
    return kb


def load_crosswalk(path=C.CROSSWALK):
    """Legacy or current ID -> v20.1 ID ('' if deprecated without replacement)."""
    with open(path, newline="", encoding="utf-8") as fh:
        return {r["legacy_or_current_id"]: r["current_id"] for r in csv.DictReader(fh)}


def map_labels(ids, xw, active):
    """Map a list of technique IDs to active v20.1 IDs; returns (mapped sorted list, unmapped list)."""
    out, bad = set(), []
    for t in ids:
        t = t.strip()
        if not t:
            continue
        v = xw.get(t, t)
        if v in active:
            out.add(v)
        else:
            bad.append(t)
    return sorted(out), bad
