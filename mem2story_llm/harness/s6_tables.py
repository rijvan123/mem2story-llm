# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S6 tables: Table 4 (measured and reported rows), Supplementary Table S2 (27 methods) and the S6 Reference
Verification Log.

  python -I s6_tables.py     # -> out/s6/tables/{table4.md,table4.csv,supp_table_S2.md,supp_table_S2.csv,rvl_s6.csv}
"""
import csv                                                    # outputs
import json                                                   # S6 statistics
import os                                                     # paths
import sys                                                    # module path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config as C                                            # constants
import s6_literature as L                                     # S2 rows and reported values
import statistics                                             # mean and SD over seeds

OUT = os.path.join(C.ROOT, "out", "s6", "tables")
ST6 = os.path.join(C.ROOT, "out", "s6", "stats_s6.json")
RVL1 = os.environ.get("S1_RVL", "")                           # S1 Reference Verification Log (CSV), given by path
MOD5 = os.path.join(C.ROOT, "out", "s5", "models_s5.json")     # S5 detection and family results (measured)


def detection_refs():
    """This study's D2 (E2 detection, temporal test) and D4 (E3 family, known-class test files) results over the 5 seeds."""
    d = json.load(open(MOD5))

    def acc(x):
        return (x["tpr"] * x["pos"] + (1 - x["fpr"]) * (x["n"] - x["pos"])) / x["n"]

    def ms(v):
        return {"mean": statistics.mean(v), "sd": statistics.stdev(v) if len(v) > 1 else 0.0, "n_seeds": len(v)}

    seeds = sorted(d["E2"].keys())
    e2p = [d["E2"][s]["P"]["detection"] for s in seeds]
    e2r = [d["E2"][s]["R0_lgbm"]["detection"] for s in seeds]
    e3p = [d["E3"][s]["P"]["test"] for s in sorted(d["E3"].keys())]
    e3r = [d["E3"][s]["R0_lgbm"]["test"] for s in sorted(d["E3"].keys())]
    return {"E2": {"n": e2p[0]["n"], "pos": e2p[0]["pos"],
                   "P_accuracy": ms([acc(x) for x in e2p]), "P_f1": ms([x["f1"] for x in e2p]), "P_auc": ms([x["auc"] for x in e2p]),
                   "R0_accuracy": ms([acc(x) for x in e2r]), "R0_f1": ms([x["f1"] for x in e2r])},
            "E3": {"n": e3p[0]["n"], "P_accuracy": ms([x["accuracy"] for x in e3p]), "P_macro_f1": ms([x["macro_f1"] for x in e3p]),
                   "R0_accuracy": ms([x["accuracy"] for x in e3r]), "R0_macro_f1": ms([x["macro_f1"] for x in e3r]),
                   "unseen_class_share": d["E3"][sorted(d["E3"].keys())[0]]["P"].get("test_unseen_class_share")}}


def f3(v, d=3):
    return "–" if v is None else f"{v:.{d}f}"


def ci(v, c, d=3):
    if v is None:
        return "–"
    if not c or c[0] is None:
        return f3(v, d)
    return f"{v:.{d}f} ({c[0]:.{d}f}–{c[1]:.{d}f})"


def md_table(header, rows):
    out = ["| " + " | ".join(header) + " |", "|" + "|".join(["---"] * len(header)) + "|"]
    for r in rows:
        out.append("| " + " | ".join(str(x).replace("|", "/") for x in r) + " |")
    return "\n".join(out)


def table4():
    S = json.load(open(ST6))
    R, K = S["rows"], S["compare"]

    def star(key, met):
        """'*' when the Holm-adjusted paired test against the proposed framework gives P < 0.05."""
        if key not in K:
            return ""
        p = K[key][met].get("p_holm")
        return "*" if p is not None and p < 0.05 else ""

    def m(key):
        r = R[key]
        if r["FactP"] is None:                                 # nothing delivered: precision and delivered UR are undefined
            return ["Undefined (no claim kept)", ci(r["Comp"], r["Comp_ci"]) + star(key, "Comp"), "Undefined (no claim kept)"]
        return [ci(r["FactP"], r["FactP_ci"]) + star(key, "FactP"), ci(r["Comp"], r["Comp_ci"]) + star(key, "Comp"),
                ci(r["UR_delivered"], r["UR_delivered_ci"]) + star(key, "unsup_delivered")]

    P = R["P"]
    rows = []
    rows.append(["Proposed framework (this study; measured)", "Evidence facts of E1–E3 (90 units); Gemma 4 E2B Q8_0",
                 "Cited facts and findings, V1–V5, conformal threshold (α = 0.05)", *m("P"),
                 f"Unsupported delivered per narrative {ci(P['unsup_delivered_per_narrative'], P['unsup_delivered_per_narrative_ci'], 2)}; "
                 f"coverage {f3(P['coverage'], 2)}; CitP {f3(P['CitP'], 2)}, CitR {f3(P['CitR'], 2)}"])
    sc = R["SC_selfcheck"]
    rows.append(["SelfCheckGPT-style [C058] (reproduced; measured)", "R2 retrieval narratives and 5 samples (T 0.7), same model, 90 units",
                 "Sample consistency (MiniCheck support ≥ 0.5)", *m("SC_selfcheck"),
                 f"Kept {sc['delivered']} of {sc['claims']} claims ({100 * sc['coverage']:.0f}%)"])
    al = R["M_alce"]
    rows.append(["ALCE-style [C063] (reproduced; measured)", "Same facts, findings and ATT&CK passages as numbered documents; zero-shot, 90 units",
                 "Document citations [n]", *m("M_alce"),
                 f"All {al['claims']} claims delivered; CitP {f3(al.get('CitP'), 2)}, CitR {f3(al.get('CitR'), 2)}; uncited claims {f3(al.get('share_uncited_claims'), 2)}"])
    cf = R["M_conf"]
    rows.append(["Conformal factuality [C067] (reproduced; measured)", "Proposed raw claims scored by the narrator's own confidence; 40 calibration units per modality; 90 units",
                 "Conformal threshold on confidence (α = 0.05)", *m("M_conf"),
                 f"All kept claims true in {f3(cf['all_kept_true_share'], 2)} ({f3(cf['all_kept_true_ci'][0], 2)}–{f3(cf['all_kept_true_ci'][1], 2)}) of narratives; "
                 f"kept {cf['delivered']} of {cf['claims']} claims; none kept in {round(cf['abstained_share'] * cf['units'])} of {cf['units']} narratives"])
    vg = R["M_volgpt"]
    rows.append(["volGPT-style [C009] (reproduced; measured)", "Memory facts of the 27 E2 units as Volatility-plugin JSON with the volGPT rules",
                 "None (rule prompt)", *m("M_volgpt"),
                 f"Verdict malicious for {vg['verdicts'].get('malicious', 0)} of {vg['units']} malware images; proposed framework on the same units: "
                 f"FactP {f3(R['P_E2']['FactP'])}, Comp {f3(R['P_E2']['Comp'])}"])
    rows.append(["volGPT [C009] (reported)", "Volatility pslist, vadinfo, malfind JSON; gpt-3.5-turbo", "None", "–", "–", "–", L.T4_REPORTED["volgpt_reported"]])
    rows.append(["Lang & Schreck [C124] (reported)", "Volatility 3 output of memory dumps; six hosted LLMs", "None", "–", "–", "–", L.T4_REPORTED["lang_reported"]])
    rows.append(["ForensicLLM [C034] (reported)", "Forensic questions; LLaMA-3.1-8B (4-bit QLoRA) with retrieval", "Retrieved sources cited", "–", "–", "–",
                 L.T4_REPORTED["forensicllm_reported"]])
    D = detection_refs()
    e2, e3 = D["E2"], D["E3"]
    rows.append(["MeMalDet [C008] (reported; this study measured)", "MemMal-D2024 (D2); temporal evaluation", "– (detector)", "–", "–", "–",
                 L.T4_REPORTED["memaldet_reported"] + f". This study, D2 temporal test (n = {e2['n']:,}; {e2['P_accuracy']['n_seeds']} seeds): "
                 f"accuracy {e2['P_accuracy']['mean']:.3f} (SD {e2['P_accuracy']['sd']:.3f}), F1 {e2['P_f1']['mean']:.3f} (SD {e2['P_f1']['sd']:.3f})"])
    rows.append(["MOTIF LightGBM [C026] (reported; this study measured)", "MOTIF EMBER v2 features (D4)", "– (detector)", "–", "–", "–",
                 L.T4_REPORTED["motif_reported"] + f". This study, D4 report-date split, {e3['n']} known-class test files: LightGBM (R0) accuracy "
                 f"{e3['R0_accuracy']['mean']:.3f}, proposed encoder {e3['P_accuracy']['mean']:.3f} (SD {e3['P_accuracy']['sd']:.3f})"])
    header = ["Method [ref] (values)", "Evidence, model and protocol", "Grounding or validation", "FactP (95% CI)", "Comp (95% CI)",
              "UR, delivered (95% CI)", "Other result"]
    return header, rows


def fmt_p(p):
    if p is None:
        return "–"
    if p >= 0.001:
        return f"{p:.3f}"
    e = f"{p:.1e}"
    a, b = e.split("e")
    return f"{a} × 10^{int(b)}^"


def table_s2():
    ha = ["#", "Method [ID]", "Venue (type)", "DOI", "Task and evidence", "Model(s)"]
    hb = ["#", "Grounding or validation", "Reported result (as published)", "Code", "Reproducible with an open 2–8B model on memory, host or static facts?", "Use here"]
    ra, rb, refs = [], [], []
    n = {"A": 0, "B": 0, "C": 0}
    for r in L.S2:
        n[r["grp"]] += 1
        k = f"{r['grp']}{n[r['grp']]}"
        ra.append([k, f"{r['method']} [{r['id']}]", f"{r['venue']} ({r['vtype']})", r["doi"], r["task"], r["model"]])
        rb.append([k, r["mech"], r["result"], r["code"], r["repro"], r["use"]])
        refs.append(f"[{r['id']}] {r['ref']}" + (f" https://doi.org/{r['doi']}" if r["doi"].startswith("10.") else f" ({r['doi']})"))
    return ha, ra, hb, rb, refs


RETR_S6 = {"C058": "None: OpenAlex is_retracted = false (12-Dec-2026)", "C063": "None: OpenAlex is_retracted = false (12-Dec-2026)",
           "C086": "None: OpenAlex is_retracted = false (12-Dec-2026)"}


def sections(old, rid, in_t4):
    """Sections citing an entry after S6: the S1 sections (if any) plus the S6 places."""
    add = ["Table 4", "Discussion (comparison)"] if in_t4 else []
    if rid == "C063":
        add = ["Methods (citation recall and precision, in place of C064)"] + add
    if rid == "C058":
        add = ["Methods (reproduced baselines)"] + add
    add.append("Supplementary Table S2")
    old = "" if old.strip() in ("", "—", "-") else old.strip()
    return "; ".join([x for x in [old] if x] + add)


def rvl():
    """S6 additions and changes to the Reference Verification Log."""
    s1 = {}
    if RVL1 and os.path.exists(RVL1):
        for row in csv.DictReader(open(RVL1, encoding="utf-8-sig")):
            s1[row["Ref #"]] = row
    main_ids = {"C009", "C124", "C034", "C008", "C026", "C058", "C063", "C067", "C069", "C066", "C057", "C037", "C036", "C039", "C128", "C042"}
    t4 = {"C009", "C124", "C034", "C008", "C026", "C058", "C063", "C067"}
    out = []
    for r in L.S2:
        old = s1.get(r["id"], {})
        if r["id"] == "C058":
            status = "Core (Conference), added at S6: reproduced in Table 4 (fifth conference slot)"
        elif r["id"] == "C063":
            status = "Core (Conference), added at S6: reproduced in Table 4; replaces C064 (its citation-support definition is ALCE's)"
        elif r["id"] in main_ids:
            status = "Core (unchanged): " + old.get("Shortlist status (S1)", "")
        else:
            status = "Supplementary Table S2 only (full reference given in the Supplementary; not in the main list)"
        idx = old.get("Index & quartile") or ("Pending S8: Clarivate MJL, Scopus and SCImago" if r["vtype"] == "Journal" else "n/a: conference proceedings")
        retr = old.get("Retraction check") or ("None: OpenAlex is_retracted = false (12-Dec-2026)" if r["doi"].startswith("10.") else "Not checked (no DOI)")
        if r["id"] in RETR_S6:                                 # re-checked at S6 (entries that S1 had not checked by DOI)
            retr = RETR_S6[r["id"]]
        out.append({"Ref #": r["id"], "Full reference": r["ref"], "DOI": r["doi"], "Index & quartile": idx,
                    "Date verified": "12-Dec-2026 (" + r["verified"].split(",")[0] + ")",
                    "Sections citing it": sections(old.get("Sections citing it", ""), r["id"], r["id"] in t4),
                    "Why cited": (old["Why cited"] + "; S6: " if old.get("Why cited") else "S6: ") + r["use"] + " (" + r["method"] + ")",
                    "Retraction check": retr, "Status (S6)": status})
    for rid, why in (("C008", "Table 4 reported reference row (D2 detection)"), ("C026", "Table 4 reported reference row (D4 family classification)")):
        old = s1.get(rid, {})
        out.append({"Ref #": rid, "Full reference": old.get("Full reference", ""), "DOI": old.get("DOI", ""), "Index & quartile": old.get("Index & quartile", ""),
                    "Date verified": "12-Dec-2026 (Crossref record)",
                    "Sections citing it": "; ".join(x for x in [old.get("Sections citing it", ""), "Table 4", "Discussion (comparison)"] if x),
                    "Why cited": (old.get("Why cited", "") + "; " if old.get("Why cited") else "") + why,
                    "Retraction check": old.get("Retraction check", ""), "Status (S6)": "Core (unchanged): " + old.get("Shortlist status (S1)", "")})
    old = s1.get("C064", {})
    out.append({"Ref #": "C064", "Full reference": old.get("Full reference", ""), "DOI": old.get("DOI", ""), "Index & quartile": old.get("Index & quartile", ""),
                "Date verified": old.get("Date verified", ""), "Sections citing it": "S3 citation-support definition (now cited as C063)",
                "Why cited": old.get("Why cited", ""), "Retraction check": old.get("Retraction check", ""),
                "Status (S6)": "Moved to reserve at S6: replaced by C063 (ALCE), which defines citation recall and precision in the same way"})
    return out


def main():
    os.makedirs(OUT, exist_ok=True)
    h, rows = table4()
    with open(os.path.join(OUT, "table4.md"), "w") as fh:
        fh.write(md_table(h, rows) + "\n")
    with open(os.path.join(OUT, "table4.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(h)
        w.writerows(rows)
    ha, ra, hb, rb, refs = table_s2()
    with open(os.path.join(OUT, "supp_table_S2.md"), "w") as fh:
        fh.write("(a) Method, venue, task and model\n\n" + md_table(ha, ra) + "\n\n(b) Mechanism, reported result, code and reproducibility\n\n"
                 + md_table(hb, rb) + "\n\nReferences for Supplementary Table S2\n\n" + "\n".join(f"{x}" for x in refs) + "\n")
    with open(os.path.join(OUT, "supp_table_S2.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(ha + hb[1:] + ["Full reference", "Verified at"])
        for a, b, r in zip(ra, rb, L.S2):
            w.writerow(a + b[1:] + [r["ref"], r["verified"]])
    lg = rvl()
    with open(os.path.join(OUT, "rvl_s6.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(lg[0].keys()))
        w.writeheader()
        w.writerows(lg)
    print(json.dumps({"table4_rows": len(rows), "s2_rows": len(ra), "rvl_rows": len(lg)}))


if __name__ == "__main__":
    main()
