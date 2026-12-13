# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S5 cross-platform check (Supplementary): the proposed pipeline on Linux host telemetry, outside the Windows scope.

Scope anchor: Linux and cloud logs in D1 appear only in this labelled check. The Sysmon-for-Linux incidents of
the D1 test period (all 61 descriptors dated 2025-2026 whose Linux Sysmon files are at most 20 MB) are
fetched at the pinned D1 commit with the S4 LFS fetcher (SHA-256 equal to the pointer oid). Events are parsed by
the unchanged E1 parser; the Linux-Sysmon channel is read as Sysmon because Sysmon for Linux writes the same event
schema. Facts come from the unchanged extractor against the Windows training-period quantiles. The E1 encoder
and detectors are Windows-only, so no findings are given to the narrator (findings section empty). Narration:
proposed framework, Gemma 4 E2B Q8_0, seed 1, T1 template, citation grammar, 3 ATT&CK passages (Windows-only
corpus, unchanged). Validation: the unchanged V1, V2, V4, V5, quote check and V3, decision rule (14) with the E1
threshold tau-hat at alpha = 0.05 from the main calibration. Reference labels: the independent labeller on the
cited facts (own) and on all facts (all); the descriptor's ATT&CK v20.1 labels for the label checks.

Usage (from code/harness, python -I):  s5_xplat.py build | narrate | items | nli | decide | all
Outputs: derived/s5/xplat/ (instances, narratives, items, claims) and out/s5/xplat_s5.json, out/s5/tables/supp_xplat.md.
"""
import csv                                                    # file tables
import hashlib                                                # source and unit hashes
import json                                                   # I/O
import math                                                   # inf
import os                                                     # paths
import pickle                                                 # quantile tables (written at S4 by this code)
import queue                                                  # narration jobs
import re                                                     # Windows-specific wording
import subprocess                                             # isolated entailment workers
import sys                                                    # path, interpreter
import threading                                              # narration slots
import time                                                   # timing
from collections import defaultdict                           # grouping
from types import SimpleNamespace                             # claim stand-in for order checks

import numpy as np                                            # arrays
import pandas as pd                                           # tables
from scipy import stats as ST                                 # tests

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import attack_kb as A                                         # ATT&CK v20.1
import config as C                                            # constants
import e1_features as F                                       # cleaning, detectors, windows
import e1_parse as EP                                         # log parsers
import facts as FX                                            # E1 facts
import keys as K                                              # pseudonymisation keys
import s2proto as P                                           # claims, hashes
import s5_config as S                                         # S5 paths
import s5_validate as SV                                      # premises, labels, statement matching
import validate as V                                          # deterministic checks, premises
from common import stage, utc_now, write_json                 # helpers

XD = os.path.join(S.S5_DER, "xplat")                          # work folder of this check
NARR_X = os.path.join(XD, "narr")                             # kept apart from derived/s5/narr (read by the main validation)
DATA_X = "/tmp/s4work/data/d1x"                               # fetched Linux logs: untrusted data, parsed, never executed
INST_X = os.path.join(XD, "instances_xplat.jsonl")
WIN_WORDS = re.compile(r"\b(registry|powershell|windows|svchost|lsass|rundll32|regsvr32|wmi|hklm|hkcu|"
                       r"security log|event log|\w+\.exe|\w+\.dll)\b", re.I)   # Windows-specific wording in a Linux narrative


def half(date):
    """Half-year label of a descriptor date."""
    return f"{date[:4]} H{1 if int(date[5:7]) <= 6 else 2}"


# ------------------------------------------------------------------------------------------ build
def build():
    """Parse, clean, detect, pseudonymise and window every selected Linux incident; write the instances."""
    files = list(csv.DictReader(open(os.path.join(XD, "xplat_files.csv"), newline="")))
    man = {r["file"]: r for r in csv.DictReader(open(os.path.join(XD, "xplat_manifest.csv"), newline=""))}
    desc = pd.read_csv(C.D1_DESC, dtype=str, keep_default_na=False).set_index("path")
    with open(os.path.join(S.SPLITS, "quantile_tables.pkl"), "rb") as fh:
        QT = pickle.load(fh)
    key = K.hmac_key("eval")                                   # evaluation-role key, as for D1 test incidents
    by = defaultdict(list)
    for r in files:
        if man.get(r["file"], {}).get("status") in ("ok", "ok_after_refetch", "present"):
            by[r["descriptor"]].append(r)
    inst, rows = [], []
    with stage("s5.xplat_build") as st:
        for d in sorted(by):
            evs, n_linux = [], 0
            for r in by[d]:
                for e in EP.iter_d1_file(os.path.join(DATA_X, r["file"])):
                    if e["Channel"] == "Other" and e["Provider"] == "Linux-Sysmon":
                        e["Channel"] = "Sysmon"                # same event schema and identifiers as Windows Sysmon
                        n_linux += 1
                    evs.append(e)
            n_raw = len(evs)
            evs, cst = F.clean_events(evs)
            phi = F.detect_gaps(evs)
            mins, clear, nsub = F.minimise(evs, key)
            minutes, X, strings = F.window_features(mins)
            src = hashlib.sha256("".join(sorted(r["oid"] for r in by[d])).encode()).hexdigest()
            unit = hashlib.sha256(("linux|" + d).encode()).hexdigest()[:16]
            side = {"phi": phi, "strings": {F.iso_minute(m): s for m, s in strings.items()}, "source_hash": src,
                    "first_window": F.iso_minute(int(minutes[0])) if len(minutes) else ""}
            facts = FX.e1_facts(unit, minutes, X, side, QT["E1"])
            date = desc.loc[d, "date"]
            tech = [t for t in desc.loc[d, "techniques_v20_1"].split(";") if t]
            gt = [f for f in facts if f["kind"] == "observed" and f["direction"] in ("above", "below")][:5]
            gt += [f for f in facts if f["direction"] == "string"][:1] + [f for f in facts if f["kind"] in ("gap", "tamper")]
            inst.append({"inst_id": f"{unit}:xplat", "unit_id": unit, "modality": "E1", "source": "D1 Linux Sysmon", "split": "test",
                         "slice": f"E1 Linux {half(date)}", "variant": "clean", "facts": facts,
                         "truth": {"techniques": tech, "name": d}, "date": date, "roles": ["XPLAT"],
                         "gt_keys": [SV.content_key(f) for f in gt], "clean_fact_keys": [SV.content_key(f) for f in facts],
                         "clean_facts": None})
            rows.append({"descriptor": d, "date": date, "techniques_v20_1": ";".join(tech), "files": len(by[d]), "events_raw": n_raw,
                         "linux_sysmon_events": n_linux, "events_clean": len(evs), "duplicates": cst.get("duplicate", 0),
                         "windows": int(len(minutes)), "facts": len(facts), "string_facts": sum(f["direction"] == "string" for f in facts),
                         "gap_or_tamper_facts": sum(f["kind"] in ("gap", "tamper") for f in facts), "unit_id": unit})
        st["incidents"] = len(inst)
    with open(INST_X, "w") as fh:
        for r in inst:
            fh.write(json.dumps(r) + "\n")
    pd.DataFrame(rows).to_csv(os.path.join(XD, "xplat_incidents.csv"), index=False)
    print(json.dumps({"incidents": len(inst), "events": int(sum(r["events_clean"] for r in rows)),
                      "facts_median": float(np.median([r["facts"] for r in rows])), "no_facts": sum(r["facts"] == 0 for r in rows)}))


def load_inst():
    return {json.loads(l)["inst_id"]: json.loads(l) for l in open(INST_X)}


# ------------------------------------------------------------------------------------------ narrate
def narrate():
    """Proposed narratives (seed 1) for every Linux incident with facts; no findings (Windows-only encoder)."""
    import narrate as N
    import s5_narrate as SN
    inst = load_inst()
    os.makedirs(NARR_X, exist_ok=True)
    out = os.path.join(NARR_X, "xplat.jsonl")
    done = {json.loads(l)["job_id"] for l in open(out)} if os.path.exists(out) else set()
    jobs = [{"job_id": f"xplat|P|{i}|s1", "system": "P", "inst_id": i, "seed": 1, "group": "xplat"}
            for i, r in sorted(inst.items()) if r["facts"]]
    jobs = [j for j in jobs if j["job_id"] not in done]
    if not jobs:
        return
    kb = A.load_stix()
    retr = SN.Retriever(kb)
    gguf = C.GGUF["gemma4-e2b-q8_0"]
    msha = N.model_digest(gguf)
    srv = SN.SlotServer(gguf, 8177, S.N_SLOTS, log_path=os.path.join(S.S5_LOGS, "server_xplat.log")).start()
    q, lock, fh = queue.Queue(), threading.Lock(), open(out, "a")
    for j in jobs:
        q.put(j)
    fnd = {"1": {}}

    def work():
        while True:
            try:
                j = q.get_nowait()
            except queue.Empty:
                return
            try:
                res = SN.do_job(j, srv, inst, fnd, kb, retr, {}, msha)
                with lock:
                    fh.write(json.dumps(res) + "\n")
                    fh.flush()
            except Exception as e:                             # recorded, never hidden
                with lock:
                    print(utc_now(), "ERROR", j["job_id"], repr(e), flush=True)
    t0 = time.perf_counter()
    th = [threading.Thread(target=work) for _ in range(S.N_SLOTS)]
    for t in th:
        t.start()
    for t in th:
        t.join()
    fh.close()
    srv.stop()
    print(utc_now(), "xplat narratives", len(jobs), "wall_s", round(time.perf_counter() - t0, 1), flush=True)


def load_narr():
    out = os.path.join(NARR_X, "xplat.jsonl")
    seen, narrs = set(), []
    for line in open(out):
        n = json.loads(line)
        if n["job_id"] not in seen:
            seen.add(n["job_id"])
            narrs.append(n)
    inst = load_inst()
    for i, r in sorted(inst.items()):                          # nothing to narrate: an empty narrative
        if not r["facts"]:
            narrs.append({"job_id": f"xplat|P|{i}|s1|empty", "system": "P", "inst_id": i, "unit_id": r["unit_id"], "seed": 1,
                          "modality": "E1", "slice": r["slice"], "variant": "clean", "group": "xplat", "text": "",
                          "empty_reason": "no facts"})
    return inst, narrs


# ------------------------------------------------------------------------------------------ items and entailment
def family_names():
    """Family names known to V2 (same set as the main validation: instance labels and findings)."""
    fam = set()
    for line in open(os.path.join(S.S5_DER, "instances.jsonl")):
        r = json.loads(line)
        for k in ("family", "file_family"):
            if r["truth"].get(k):
                fam.add(str(r["truth"][k]))
    for s_ in json.load(open(os.path.join(S.S5_DER, "findings.json"))).values():
        for v in s_.values():
            for fd in v["findings"].values():
                if fd["type"] in ("family", "file family"):
                    fam.add(str(fd["value"]))
    return fam


def items():
    """Claims, deterministic checks and the entailment items (V3 and labeller on the cited facts; labeller on all facts)."""
    inst, narrs = load_narr()
    kb = A.load_stix()
    groups = set(A.GROUP_TECH) | {"Sysmon", "Security", "System", "PowerShell"}
    fam = family_names()
    claims, it_v3, it_all = [], [], []
    for n_i, n in enumerate(narrs):
        r = inst[n["inst_id"]]
        fby = {f["fact_id"]: f for f in r["facts"]}
        led = {f["fact_hash"] for f in r["facts"]}
        cl = P.split_claims(n["text"])
        cited = bool(cl)
        if not cited:
            cl = [P.Claim(s, [], [], "uncited") for s in SV.sentences(n["text"])]
        for c_i, c in enumerate(cl[:12]):
            cid = f"x{n_i}:{c_i}"
            row = {"cid": cid, "n_i": n_i, "inst_id": n["inst_id"], "text": c.text, "kind": c.kind, "fids": c.fids, "yids": c.yids,
                   "cited": cited}
            if cited:
                V.deterministic_checks(c, fby, {}, led, fam, groups, set(kb), A.GROUP_TECH)
                qs = SV.QUOTE_RE.findall(c.text)
                strs = [str(fby[i]["value"]) for i in c.fids if i in fby and fby[i]["direction"] == "string"]
                qok = all(any(x in s_ or x in P.escape_evidence(s_, n.get("nonce") or "00000000") for s_ in strs) for x in qs) if qs else True
                row["checks"] = dict(c.checks, Vq=bool(qok))
                it_v3.append({"id": cid, "premise": V.premise_for(c, fby, {}, kb), "claim": SV.neutral_quotes(c.text)})
            it_all.append({"id": cid, "premise": SV.fact_premise(r["facts"]), "claim": SV.neutral_quotes(c.text)})
            claims.append(row)
    os.makedirs(os.path.join(XD, "items"), exist_ok=True)
    json.dump({"claims": claims, "narratives": narrs}, open(os.path.join(XD, "claims_raw.json"), "w"))
    for tag, its in (("v3", it_v3), ("own", it_v3), ("all", it_all)):
        with open(os.path.join(XD, "items", f"in_{tag}.jsonl"), "w") as fh:
            for x in its:
                fh.write(json.dumps(x) + "\n")
    print(json.dumps({"narratives": len(narrs), "claims": len(claims), "cited": len(it_v3)}))


def nli():
    """Entailment scores in isolated workers: V3 (MiniCheck-RoBERTa-Large) and the labeller (MiniCheck-DeBERTa-v3-Large)."""
    model = {"v3": C.MINICHECK, "own": C.LABELLER, "all": C.LABELLER}
    for tag in ("v3", "own", "all"):
        src, dst = os.path.join(XD, "items", f"in_{tag}.jsonl"), os.path.join(XD, "items", f"out_{tag}.jsonl")
        if os.path.exists(dst + ".meta.json") or not os.path.getsize(src):
            continue
        with open(os.path.join(S.S5_LOGS, "nli_xplat.log"), "a") as lg:
            subprocess.run([sys.executable, "-I", os.path.join(HERE, "s5_nli_worker.py"), model[tag], src, dst], check=True,
                           stdout=lg, stderr=subprocess.STDOUT, cwd=S.S5_LOGS)
        print(utc_now(), tag, json.load(open(dst + ".meta.json")), flush=True)


def scores(tag):
    p = os.path.join(XD, "items", f"out_{tag}.jsonl")
    return {json.loads(l)["id"]: json.loads(l)["p_ent"] for l in open(p)} if os.path.exists(p) else {}


# ------------------------------------------------------------------------------------------ decisions and metrics
def boot(v, b=10000, seed=C.SEED + 78):
    v = np.asarray([x for x in v if x is not None and not (isinstance(x, float) and np.isnan(x))], float)
    if not len(v):
        return [None, None]
    rng = np.random.default_rng(seed)
    m = v[rng.integers(0, len(v), size=(b, len(v)))].mean(1)
    return [float(np.percentile(m, 2.5)), float(np.percentile(m, 97.5))]


def decide():
    """Decision rule (14) with the main E1 threshold; reference labels and narrative metrics as in the main run."""
    import s5_decide as SD
    inst, narrs = load_narr()
    raw = json.load(open(os.path.join(XD, "claims_raw.json")))
    kb = A.load_stix()
    thr = json.load(open(os.path.join(S.S5_OUT, "thresholds.json")))
    tau = thr["fixed"]["E1"]["0.05"]["tau"]
    tau = math.inf if tau == "inf" else (-math.inf if tau == "-inf" else float(tau))
    sc = {t: scores(t) for t in ("v3", "own", "all")}
    allinst = {json.loads(l)["inst_id"]: json.loads(l) for l in open(os.path.join(S.S5_DER, "instances.jsonl"))}
    allinst.update(inst)
    lab = SV.Labels(allinst, kb)
    km = SD.Keys()
    rows = []
    for c in raw["claims"]:
        r = inst[c["inst_id"]]
        fby = {f["fact_id"]: f for f in r["facts"]}
        text, cid = c["text"], c["cid"]
        x = {"cid": cid, "n_i": c["n_i"], "inst_id": c["inst_id"], "slice": r["slice"], "kind": c["kind"], "cited": c["cited"], "text": text}
        if c["cited"]:
            ch = c["checks"]
            x.update({k: int(bool(v)) for k, v in ch.items()})
            x["checks_ok"] = int(all(ch.values()))
            p3 = float(sc["v3"].get(cid, 0.0))
            pi = 0.0 if c["kind"] == "inferred" else 1.0        # no findings exist here (main rule: a missing finding gives 0)
            x.update(p_v3=p3, pi=pi, score=1.0 - p3 * pi)
        ok, contra_l, lkeys = lab.check(text, r, {})
        cited_facts = [fby[i] for i in c["fids"] if i in fby]
        if c["cited"]:
            contra_d = any(SV.direction_contradiction(text, f) for f in cited_facts)
            contra_o = SV.order_contradiction(SimpleNamespace(text=text, fids=c["fids"]), fby)
        else:
            contra_d = any(SV.direction_contradiction(text, f) for f in r["facts"] if SV.states(text, f, False))
            contra_o = False
        contra = bool(contra_l or contra_d or contra_o)
        p_own, p_all = sc["own"].get(cid), sc["all"].get(cid)
        supp_own = bool(c["cited"] and (p_own or 0.0) >= 0.5)
        supp_all = supp_own or (p_all or 0.0) >= 0.5
        true = supp_all and ok and not contra
        x.update(p_own=p_own, p_all=p_all, label_ok=int(ok), contra=int(contra), supp_own=int(supp_own), supp_all=int(supp_all),
                 true=int(true), ur=int((not supp_all) or contra), cr=int(contra), unsup_ref=int((not supp_own) or (not ok) or contra),
                 windows_wording=int(bool(WIN_WORDS.search(text))))
        keys = km.stated(text, r["facts"], set(c["fids"])) | lkeys
        x["keys"] = sorted(keys)
        if not c["cited"]:
            x["d_main"] = "delivered"
        elif not x["checks_ok"]:
            x["d_main"] = "unsupported"
        else:
            x["d_main"] = "validated" if x["score"] <= tau else "withheld"
        rows.append(x)
    by_n = defaultdict(list)
    for x in rows:
        by_n[x["n_i"]].append(x)
    nrows = []
    for n_i, n in enumerate(narrs):
        r = inst[n["inst_id"]]
        cl = by_n.get(n_i, [])
        gu = SV.gu_keys(r)
        acc = [x for x in cl if x["d_main"] in ("validated", "delivered")]

        def comp(sets):
            return len(set(gu) & set().union(*sets)) / len(set(gu)) if gu and sets else (0.0 if gu else None)
        nrows.append({"n_i": n_i, "inst_id": n["inst_id"], "slice": r["slice"], "techniques": ";".join(r["truth"]["techniques"]),
                      "facts": len(r["facts"]), "n_claims": len(cl), "empty": int(not n["text"].strip()), "gen_n": n.get("gen_n"),
                      "UR": float(np.mean([x["ur"] for x in cl])) if cl else None, "CR": float(np.mean([x["cr"] for x in cl])) if cl else None,
                      "FactP_raw": float(np.mean([x["true"] for x in cl])) if cl else None, "nacc_main": len(acc),
                      "FactP_main": float(np.mean([x["true"] for x in acc])) if acc else None,
                      "Comp_main": comp([set(x["keys"]) for x in acc if x["true"]]),
                      "U_main": sum(x["unsup_ref"] for x in acc), "cov_main": len(acc) / len(cl) if cl else None,
                      "abst_main": int(len(acc) == 0), "n_withheld": sum(x["d_main"] == "withheld" for x in cl),
                      "n_unsupported": sum(x["d_main"] == "unsupported" for x in cl),
                      "technique_stated_true": int(any(k.startswith("label:technique:") for x in acc if x["true"] for k in x["keys"])),
                      "windows_wording_claims": sum(x["windows_wording"] for x in cl),
                      "windows_wording_validated": sum(x["windows_wording"] for x in acc)})
    pd.DataFrame(rows).assign(keys=lambda d: d["keys"].map(";".join)).to_csv(os.path.join(XD, "claims_xplat.csv"), index=False)
    nd = pd.DataFrame(nrows)
    nd.to_csv(os.path.join(XD, "narratives_xplat.csv"), index=False)
    # Windows comparison: seed-1 proposed narratives of the E1 test incidents (main run, same policy)
    nr = pd.read_csv(os.path.join(S.S5_DER, "decide", "narratives.csv"), low_memory=False)
    w = nr[(nr.system == "P") & (nr.group == "gemma_q8") & (nr.seed == 1) & (nr.modality == "E1") & (nr.variant == "clean") &
           nr.roles.astype(str).str.split("+").map(lambda s: "TEST" in s)]
    cl_main = pd.read_csv(os.path.join(S.S5_DER, "decide", "claims.csv.gz"), keep_default_na=False, low_memory=False,
                          usecols=["n_i", "d_main", "true", "text", "unsup_ref"])
    wcl = cl_main[cl_main.n_i.isin(set(w.n_i))]

    def summ(d, cl_rows, label):
        acc = cl_rows[cl_rows.d_main.isin(["validated", "delivered"])]
        fp_pool = float(acc.true.astype(int).mean()) if len(acc) else None
        dec = cl_rows.d_main.value_counts().to_dict()
        return {"set": label, "incidents": int(len(d)), "empty_narratives": int(d["empty"].sum()) if "empty" in d else None,   # the column, not DataFrame.empty
                "claims": int(len(cl_rows)), "decisions": {k: int(v) for k, v in dec.items()},
                "UR_mean": float(d.UR.mean()), "UR_ci95": boot(d.UR), "FactP_validated_pooled": fp_pool,
                "Comp_main_mean": float(d.Comp_main.fillna(0).mean()), "Comp_main_ci95": boot(d.Comp_main.fillna(0)),
                "coverage_mean": float(d.cov_main.mean()), "abstention_share": float(d.abst_main.mean()),
                "unsupported_delivered_per_narrative": float(d.U_main.mean()), "unsupported_delivered_ci95": boot(d.U_main)}
    xcl = pd.DataFrame(rows)
    out = {"utc": utc_now(), "design": __doc__.split("\n\n")[1].replace("\n", " "), "tau_E1_alpha_0.05": tau,
           "linux": summ(nd, xcl, "Linux Sysmon, D1 2025-2026 (cross-platform)"),
           "windows": summ(w, wcl, "Windows E1 test incidents, D1 2025-2026 (main run)"),
           "linux_technique_stated_true": int(nd.technique_stated_true.sum()),
           "linux_windows_wording_claims": int(nd.windows_wording_claims.sum()),
           "linux_windows_wording_validated": int(nd.windows_wording_validated.sum()),
           "windows_wording_claims_in_windows_narratives": int(wcl.text.astype(str).str.contains(WIN_WORDS).sum())}
    for m in ("UR", "Comp_main", "U_main"):
        a = (nd[m].fillna(0) if m == "Comp_main" else nd[m].dropna()).astype(float)   # empty narrative: completeness 0
        b = (w[m].fillna(0) if m == "Comp_main" else w[m].dropna()).astype(float)
        res = ST.mannwhitneyu(a, b, alternative="two-sided")
        out[f"MannWhitney_{m}_linux_vs_windows"] = {"U": float(res.statistic), "p": float(res.pvalue), "n_linux": int(len(a)),
                                                     "n_windows": int(len(b)), "diff_means": float(a.mean() - b.mean())}
    out["incident_table"] = "results/xplat/xplat_incidents.csv"
    write_json(os.path.join(S.S5_OUT, "xplat_s5.json"), out)
    # Supplementary table (Markdown and CSV), same layout as the other S5 tables
    import s5_tables as TB
    inc = pd.read_csv(os.path.join(XD, "xplat_incidents.csv"))
    rows = []
    for k in ("linux", "windows"):
        o = out[k]
        dec = o["decisions"]
        rows.append([o["set"], o["incidents"], o["empty_narratives"], o["claims"], dec.get("validated", 0), dec.get("withheld", 0),
                     dec.get("unsupported", 0), TB.fmt(o["UR_mean"]) + TB.ci(o["UR_ci95"]), TB.fmt(o["FactP_validated_pooled"]),
                     TB.fmt(o["Comp_main_mean"]) + TB.ci(o["Comp_main_ci95"]), TB.fmt(o["abstention_share"]),
                     TB.fmt(o["unsupported_delivered_per_narrative"], 2) + TB.ci(o["unsupported_delivered_ci95"], 2)])
    note = (f"Linux incidents: {len(inc)} descriptors, {int(inc.events_raw.sum())} events, {int((inc.facts > 0).sum())} with at least one "
            f"evidence fact; narratives without facts are empty (abstention). Claims with Windows-specific wording in Linux narratives: "
            f"{out['linux_windows_wording_claims']} ({out['linux_windows_wording_validated']} validated). Mann-Whitney, Linux vs Windows: "
            f"UR P = {TB.pv(out['MannWhitney_UR_linux_vs_windows']['p'])}, completeness P = {TB.pv(out['MannWhitney_Comp_main_linux_vs_windows']['p'])}. "
            "Decisions at alpha = 0.05 with the E1 threshold of the main run; no findings (the E1 encoder is Windows-only).")
    TB.md("supp_xplat", ["Set", "Incidents", "Empty narratives", "Claims", "Validated", "Withheld", "Unsupported (checks)",
                         "UR, all claims (95% CI)", "FactP, validated (pooled)", "Completeness (95% CI)", "Abstention share",
                         "Unsupported delivered per narrative (95% CI)"], rows, note=note)
    print(json.dumps(out, indent=1, default=str))


if __name__ == "__main__":
    steps = {"build": build, "narrate": narrate, "items": items, "nli": nli, "decide": decide}
    for s in (list(steps) if sys.argv[1] == "all" else [sys.argv[1]]):
        steps[s]()
