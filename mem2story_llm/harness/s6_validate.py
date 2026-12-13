# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S6 validation of the reproduced published methods with the S5 labeller, rules and metrics (unchanged).

  python -I s6_validate.py items     # claims of the S6 narratives; 'own' items (ALCE-style citations) and self-check pairs
  python -I s6_validate.py items2    # 'all' items: every claim not supported by its own citations (after the 'own' pass)
  python -I s6_validate.py nli TAGS  # scores the items in isolated workers (same worker and models as S5)
  python -I s6_validate.py decide    # claim and narrative labels -> derived/s6/decide/{claims,narratives}.csv

Systems (all Gemma 4 E2B Q8_0, greedy unless stated, same evidence as the proposed framework):
  SC      SelfCheckGPT-style: the S5 R2 retrieval narratives, each sentence scored by MiniCheck-RoBERTa against five
          stochastic samples (T 0.7, top-p 0.9; S5 setting), kept when the mean support is at least 0.5 (fixed at S2).
          The 30 SUB units reuse their S5 samples and scores; the other 60 evaluation units use the S6 samples.
  M_alce  ALCE-style cited generation: [n] document citations mapped back to fact and finding identifiers; an
          uncited sentence is a claim without citation; ATT&CK passages are reference text, not evidence.
  M_volgpt volGPT-style Volatility triage prompt on the memory facts (E2 only); every sentence is a claim.
  M_conf  Conformal factuality: the narrator's own confidence for each claim of the proposed framework's raw
          narrative (seed 1), calibrated per modality on the 40 CAL units at alpha 0.05; S5 labels of those claims.
Labels: support by own citations (labeller, 'own'), by all evidence ('all'), deterministic label and contradiction
checks, completeness keys; exactly the S5 rules (s5_decide.py).
"""
import json                                                   # I/O
import math                                                   # ceilings
import os                                                     # paths
import re                                                     # parsing
import subprocess                                             # isolated workers
import sys                                                    # arguments
import time                                                   # timing
from types import SimpleNamespace                             # claim stand-in for the order check

import numpy as np                                            # arrays
import pandas as pd                                           # S5 claim and narrative tables

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_kb as A                                         # ATT&CK v20.1
import config as C                                            # constants
import s2proto as P                                           # Claim
import s5_config as S                                         # S5 constants
import s5_decide as SD                                        # Keys (completeness matching)
import s5_validate as SV                                      # labels, premises, sentence splitter
import validate as V                                          # premise_for
from common import utc_now                                    # time stamps

HERE = os.path.dirname(os.path.abspath(__file__))
S6_DER = os.path.join(C.ROOT, "derived", "s6")
NARR6 = os.path.join(S6_DER, "narr")
VAL6 = os.path.join(S6_DER, "val")
DEC6 = os.path.join(S6_DER, "decide")
LOGS6 = os.path.join(C.ROOT, "logs", "s6")
S5DEC = os.path.join(S.S5_DER, "decide")
ALPHA = 0.05


# ------------------------------------------------------------------------------------------ loading
def load_inst():
    inst = {}
    for line in open(os.path.join(S.S5_DER, "instances.jsonl")):
        r = json.loads(line)
        inst[r["inst_id"]] = r
    fnd = json.load(open(os.path.join(S.S5_DER, "findings.json")))
    return inst, fnd


def load_narr6(group):
    out, seen = [], set()
    fn = os.path.join(NARR6, f"{group}.jsonl")
    if not os.path.exists(fn):
        return out
    for line in open(fn):
        try:
            n = json.loads(line)
        except Exception:
            continue
        if n["job_id"] not in seen:
            seen.add(n["job_id"])
            out.append(n)
    return out


def s5_claims():
    cl = pd.read_csv(os.path.join(S5DEC, "claims.csv.gz"), keep_default_na=False, low_memory=False)
    cl["seed"] = cl.seed.astype(int)
    return cl


def has_role(roles, role):
    return role in str(roles).split("+")


# ------------------------------------------------------------------------------------------ claim parsers
CITE_GRP = r"(?:\[\s*\d+(?:\s*[,\-–]\s*\d+)*\s*\]\s*)+"


def expand(part):
    """One citation item: a number, or a range written a-b (expanded to every document in it, at most 40)."""
    m = re.fullmatch(r"(\d+)\s*[\-–]\s*(\d+)", part.strip())
    if m:
        a, b = int(m.group(1)), int(m.group(2))
        return list(range(a, b + 1))[:40] if b >= a else [a, b]
    return [int(part)]


def alce_claims(text, doc_map, cap=12):
    """Sentences of an ALCE-style answer with their document numbers ([1][2], [1, 2] or the range [1-12]); a citation
    group written after the full stop belongs to the sentence before it."""
    t = re.sub(r"[*#`>|]+", " ", text)
    t = re.sub(r"^\s*[-•]\s*", " ", t, flags=re.M)
    t = re.sub(r"([.!?])\s*(" + CITE_GRP + ")", lambda m: " " + m.group(2).strip() + m.group(1) + " ", t)
    out = []
    for s in re.split(r"(?<=[.!?])\s+|\n+", t):
        ids = [i for g in re.findall(r"\[\s*(\d+(?:\s*[,\-–]\s*\d+)*)\s*\]", s) for part in re.split(r"\s*,\s*", g)
               for i in expand(part)]
        body = re.sub(r"\[[^\]]*\]", " ", s)
        body = re.sub(r"\s+([.!?,;:])", r"\1", re.sub(r"\s+", " ", body)).strip()
        if len(body) >= 8 and len(body.split()) >= 3 and not body.endswith(":"):
            out.append((body, ids))
        elif ids and out and not re.search(r"[A-Za-z]", body):   # a bare citation group belongs to the sentence before it
            out[-1] = (out[-1][0], out[-1][1] + ids)
    res = []
    for body, ids in out[:cap]:
        ids = list(dict.fromkeys(ids))
        fids = [doc_map[str(i)][1] for i in ids if str(i) in doc_map and doc_map[str(i)][0] == "F"]
        yids = [doc_map[str(i)][1] for i in ids if str(i) in doc_map and doc_map[str(i)][0] == "Y"]
        att = [doc_map[str(i)][1] for i in ids if str(i) in doc_map and doc_map[str(i)][0] == "A"]
        bad = [i for i in ids if str(i) not in doc_map]
        res.append({"text": body, "doc_ids": ids, "fids": fids, "yids": yids, "attack_docs": att, "bad_ids": bad})
    return res


VERDICT_LINE = re.compile(r"^\s*\**\s*verdict\s*\**\s*:\s*\**\s*(.+?)\s*\**\s*$", re.I | re.M)


def volgpt_claims(text, cap=12):
    """Sentences of the volGPT-style answer: the verdict line becomes a sentence, section labels are dropped."""
    t = VERDICT_LINE.sub(lambda m: f"The verdict for this memory image is {m.group(1).strip().rstrip('.')}.", text)
    t = re.sub(r"^\s*\**\s*(indicators|summary)\s*\**\s*:\s*", "", t, flags=re.I | re.M)
    return SV.sentences(t, cap)


def conf_scores(text, n):
    """Confidence per claim number (1-based) from lines 'number: score'; a missing or unreadable score is 0."""
    s = {}
    for m in re.finditer(r"^\s*\**\s*(\d{1,2})\s*\**\s*[:.)\-]\s*\**\s*([01](?:\.\d+)?|\.\d+)", text, flags=re.M):
        k = int(m.group(1))
        if 1 <= k <= n and k not in s:
            s[k] = min(1.0, max(0.0, float(m.group(2))))
    return [s.get(k + 1, 0.0) for k in range(n)], len(s)


# ------------------------------------------------------------------------------------------ items
def write_items(tag, items_, chunk=2500):
    d = os.path.join(VAL6, "items", tag)
    os.makedirs(d, exist_ok=True)
    for f in os.listdir(d):
        if f.startswith("in_"):
            os.remove(os.path.join(d, f))
    for k in range(0, len(items_), chunk):
        with open(os.path.join(d, f"in_{k // chunk:04d}.jsonl"), "w") as fh:
            for it in items_[k:k + chunk]:
                fh.write(json.dumps(it) + "\n")


def read_scores(tag):
    d = os.path.join(VAL6, "items", tag)
    out = {}
    if not os.path.isdir(d):
        return out
    for f in sorted(os.listdir(d)):
        if f.startswith("out_") and f.endswith(".jsonl"):
            for line in open(os.path.join(d, f)):
                x = json.loads(line)
                out[x["id"]] = x["p_ent"]
    return out


def items():
    os.makedirs(VAL6, exist_ok=True)
    inst, fnd = load_inst()
    kb = A.load_stix()
    claims, it_own, it_sc = [], [], []
    repro = load_narr6("repro")
    for n in repro:
        if n["system"] not in ("M_alce", "M_volgpt"):
            continue
        r = inst[n["inst_id"]]
        fby = {f["fact_id"]: f for f in r["facts"]}
        fd = fnd["1"].get(n["inst_id"], {}).get("findings", {})
        if n["system"] == "M_alce":
            cl = alce_claims(n["text"], n["doc_map"])
        else:
            cl = [{"text": s, "doc_ids": [], "fids": [], "yids": [], "attack_docs": [], "bad_ids": []} for s in volgpt_claims(n["text"])]
        for c_i, c in enumerate(cl):
            cid = f"{n['job_id']}#{c_i}"
            cited = bool(c["doc_ids"])
            ev = bool(c["fids"] or c["yids"])
            row = {"cid": cid, "job_id": n["job_id"], "system": n["system"], "inst_id": n["inst_id"], "c_i": c_i, "cited": cited,
                   "cited_evidence": ev, **c}
            if ev:
                prem = V.premise_for(P.Claim(c["text"], c["fids"], c["yids"], "inferred" if c["yids"] else "observed"), fby, fd, kb)
                it_own.append({"id": cid, "premise": prem, "claim": SV.neutral_quotes(c["text"])})
            claims.append(row)
    # self-check pairs: the S5 R2 retrieval claims of the evaluation units without S5 samples, against the S6 samples
    cl5 = s5_claims()
    r2 = cl5[(cl5.system == "R2_retrieval") & (cl5.variant == "clean") & (cl5.seed == 1) & cl5.roles.map(lambda x: has_role(x, "E"))]
    samples = {}
    for m in load_narr6("sc_samples"):
        samples.setdefault(m["inst_id"], []).append(m)
    n_pairs_units = 0
    for iid, g in r2.groupby("inst_id"):
        if (g.sc_mean.astype(str) != "").all():
            continue                                           # SUB unit: S5 samples and scores
        ss = sorted(samples.get(iid, []), key=lambda m: m["sample"])
        n_pairs_units += 1
        for c in g.itertuples():
            for m in ss:
                it_sc.append({"id": f"{c.cid}|{m['sample']}", "premise": m["text"][:3000], "claim": c.text})
    with open(os.path.join(VAL6, "claims_raw.json"), "w") as fh:
        json.dump({"claims": claims, "utc": utc_now()}, fh)
    write_items("own", it_own)
    write_items("selfcheck", it_sc)
    print(json.dumps({"repro_narratives": len(repro), "claims": len(claims), "own_items": len(it_own), "selfcheck_units": n_pairs_units,
                      "selfcheck_pairs": len(it_sc)}, indent=1))


def items_all():
    inst, fnd = load_inst()
    kb = A.load_stix()
    raw = json.load(open(os.path.join(VAL6, "claims_raw.json")))
    own = read_scores("own")
    it = []
    for c in raw["claims"]:
        if not c["cited_evidence"] or own.get(c["cid"], 0.0) < 0.5:
            r = inst[c["inst_id"]]
            fd = fnd["1"].get(c["inst_id"], {}).get("findings", {})
            prem = SV.fact_premise(r["facts"]) + " " + SV.finding_premise(fd, kb)
            it.append({"id": c["cid"], "premise": prem, "claim": SV.neutral_quotes(c["text"])})
    write_items("all", it)
    print(json.dumps({"all_items": len(it)}))


def nli(tags):
    model = {"selfcheck": C.MINICHECK, "own": C.LABELLER, "all": C.LABELLER}
    os.makedirs(LOGS6, exist_ok=True)
    for tag in tags:
        d = os.path.join(VAL6, "items", tag)
        if not os.path.isdir(d):
            continue
        for f in sorted(os.listdir(d)):
            if not f.startswith("in_"):
                continue
            out = os.path.join(d, f.replace("in_", "out_"))
            if os.path.exists(out + ".meta.json"):
                continue
            t0 = time.perf_counter()
            with open(os.path.join(LOGS6, f"nli_{tag}.log"), "a") as lg:
                subprocess.run([sys.executable, "-I", os.path.join(HERE, "s5_nli_worker.py"), model[tag], os.path.join(d, f), out],
                               check=True, stdout=lg, stderr=subprocess.STDOUT, cwd=LOGS6)
            m = json.load(open(out + ".meta.json"))
            m.update(tag=tag, chunk=f, wall_s=round(time.perf_counter() - t0, 1), utc=utc_now())
            with open(os.path.join(LOGS6, "nli_meta.jsonl"), "a") as fh:
                fh.write(json.dumps(m) + "\n")
            print(utc_now(), tag, f, m["pairs"], "pairs", m["pairs_per_s"], "pairs/s", flush=True)


# ------------------------------------------------------------------------------------------ decide
def comp(keys_sets, gu):
    if not gu:
        return None
    got = set().union(*keys_sets) if keys_sets else set()
    return len(set(gu) & got) / len(set(gu))


def conformal_tau(r, alpha):
    """Mohri & Hashimoto (2024): the ceil((n+1)(1-alpha))-th smallest calibration score; +inf when it does not exist."""
    r = sorted(r)
    k = math.ceil((len(r) + 1) * (1 - alpha))
    return r[k - 1] if k <= len(r) else math.inf


def decide():
    os.makedirs(DEC6, exist_ok=True)
    inst, fnd = load_inst()
    kb = A.load_stix()
    lab = SV.Labels(inst, kb)
    km = SD.Keys()
    raw = json.load(open(os.path.join(VAL6, "claims_raw.json")))
    own, al = read_scores("own"), read_scores("all")
    rows = []
    for c in raw["claims"]:
        r = inst[c["inst_id"]]
        facts = r["facts"]
        fby = {f["fact_id"]: f for f in facts}
        fd = fnd["1"].get(c["inst_id"], {}).get("findings", {})
        text = c["text"]
        ok, contra_l, lkeys = lab.check(text, r, fd)
        cited_facts = [fby[i] for i in c["fids"] if i in fby]
        if c["cited_evidence"]:
            contra_d = any(SV.direction_contradiction(text, f) for f in cited_facts)
            contra_o = SV.order_contradiction(SimpleNamespace(text=text, fids=c["fids"]), fby)
        else:
            contra_d = any(SV.direction_contradiction(text, f) for f in facts if SV.states(text, f, False))
            contra_o = False
        contra = bool(contra_l or contra_d or contra_o)
        p_own, p_all = own.get(c["cid"]), al.get(c["cid"])
        supp_own = bool(c["cited_evidence"] and (p_own or 0.0) >= 0.5)
        supp_all = supp_own or (p_all or 0.0) >= 0.5
        keys = km.stated(text, facts, set(c["fids"])) | lkeys
        rows.append({**{k: c[k] for k in ("cid", "job_id", "system", "inst_id", "c_i", "cited", "cited_evidence")},
                     "modality": r["modality"], "roles": "+".join(r["roles"]), "n_docs": len(c["doc_ids"]), "n_attack_docs": len(c["attack_docs"]),
                     "n_bad_ids": len(c["bad_ids"]), "p_own": p_own, "p_all": p_all, "label_ok": int(ok), "contra": int(contra),
                     "supp_own": int(supp_own), "supp_all": int(supp_all), "true": int(supp_all and ok and not contra),
                     "ur": int((not supp_all) or contra), "cr": int(contra), "citr": int(supp_own and not contra),
                     "unsup_ref": int((not supp_own) or (not ok) or contra),
                     "n_cited_facts": len(c["fids"]), "n_rel_cited": sum(1 for f in cited_facts if SV.states(text, f, True)),
                     "keys": ";".join(sorted(keys)), "text": text})
    cl = pd.DataFrame(rows)
    narr = []
    repro = load_narr6("repro")
    by_job = {k: g for k, g in cl.groupby("job_id")} if len(cl) else {}
    for n in repro:
        if n["system"] not in ("M_alce", "M_volgpt"):
            continue
        r = inst[n["inst_id"]]
        g = by_job.get(n["job_id"])
        gu = SV.gu_keys(r)
        d = {"job_id": n["job_id"], "system": n["system"], "inst_id": n["inst_id"], "unit_id": r["unit_id"], "modality": r["modality"],
             "slice": r["slice"], "roles": "+".join(r["roles"]), "words": len(n["text"].split()), "gen_n": n.get("gen_n"),
             "truncated": n.get("truncated"), "n_gu": len(gu), "n_claims": 0 if g is None else len(g)}
        if g is not None and len(g):
            d.update(UR=g.ur.mean(), CR=g.cr.mean(), FactP_raw=g["true"].mean(), cited_system=int(n["system"] == "M_alce"),
                     CitR=g.citr.mean() if n["system"] == "M_alce" else None,
                     CitP=(g.n_rel_cited.sum() / g.n_cited_facts.sum()) if g.n_cited_facts.sum() else None,
                     share_uncited=float((~g.cited.astype(bool)).mean()), share_attack_only=float(((g.n_attack_docs > 0) & (~g.cited_evidence.astype(bool))).mean()),
                     bad_ids=int(g.n_bad_ids.sum()), nacc_del=len(g), nu=int(g.ur.sum()), nc=int(g.cr.sum()), U_del=int(g.unsup_ref.sum()),
                     Comp_raw=comp([set(k.split(";")) - {""} for k, t in zip(g["keys"], g["true"]) if t], gu))
            d.update(FactP_del=d["FactP_raw"], Comp_del=d["Comp_raw"])
        else:
            d.update(UR=None, CR=None, FactP_raw=None, FactP_del=None, nacc_del=0, nu=0, nc=0, U_del=0, Comp_raw=comp([], gu), Comp_del=comp([], gu),
                     cited_system=int(n["system"] == "M_alce"))
        if n["system"] == "M_volgpt":
            m = VERDICT_LINE.search(n["text"])
            v = (m.group(1).lower() if m else "")
            d["verdict"] = "malicious" if "malicious" in v else "benign" if "benign" in v else "none"
        narr.append(d)
    # ---- SelfCheckGPT-style on the 90 evaluation units
    cl5 = s5_claims()
    sc6 = read_scores("selfcheck")
    r2 = cl5[(cl5.system == "R2_retrieval") & (cl5.variant == "clean") & (cl5.seed == 1) & cl5.roles.map(lambda x: has_role(x, "E"))].copy()

    def scm(row):
        if str(row.sc_mean) != "":
            return float(row.sc_mean), "S5"
        v = [sc6[f"{row.cid}|{k}"] for k in C.SELFCHECK["seeds"] if f"{row.cid}|{k}" in sc6]
        return (float(np.mean(v)) if v else None), f"S6:{len(v)}"
    tmp = [scm(x) for x in r2.itertuples()]
    r2["sc6_mean"] = [a for a, _ in tmp]
    r2["sc6_src"] = [b for _, b in tmp]
    for iid, g in r2.groupby("inst_id"):
        r = inst[iid]
        gu = SV.gu_keys(r)
        keep = g[pd.to_numeric(g.sc6_mean, errors="coerce") >= C.SELFCHECK["keep"]]
        tr = g["true"].astype(int)
        narr.append({"job_id": f"SC|{iid}", "system": "SC_selfcheck", "inst_id": iid, "unit_id": r["unit_id"], "modality": r["modality"],
                     "slice": r["slice"], "roles": "+".join(r["roles"]), "n_gu": len(gu), "n_claims": len(g), "cited_system": 0,
                     "UR": g.ur.astype(int).mean(), "CR": g.cr.astype(int).mean(), "FactP_raw": tr.mean(),
                     "Comp_raw": comp([set(str(k).split(";")) - {""} for k, t in zip(g["keys"], tr) if t], gu),
                     "nacc_del": len(keep), "FactP_del": keep["true"].astype(int).mean() if len(keep) else None,
                     "Comp_del": comp([set(str(k).split(";")) - {""} for k, t in zip(keep["keys"], keep["true"].astype(int)) if t], gu),
                     "nu": int(keep.ur.astype(int).sum()), "nc": int(keep.cr.astype(int).sum()), "U_del": int(keep.unsup_ref.astype(int).sum()),
                     "sc_source": ",".join(sorted(set(g.sc6_src))), "sc_missing": int(g.sc6_mean.isna().sum())})
    r2[["cid", "inst_id", "sc6_mean", "sc6_src", "true", "ur", "unsup_ref"]].to_csv(os.path.join(DEC6, "selfcheck_claims.csv"), index=False)
    # ---- conformal factuality (Mohri & Hashimoto) with the narrator's own confidence
    pcl = cl5[(cl5.system == "P") & (cl5.group == "gemma_q8") & (cl5.seed == 1) & (cl5.variant == "clean")].copy()
    pcl["c_i"] = pcl.cid.str.split(":").str[1].astype(int)
    conf_rows, cal = [], {}
    for n in repro:
        if n["system"] != "M_conf":
            continue
        g = pcl[pcl.job_id == n["of"]].sort_values("c_i")
        scores, n_read = conf_scores(n["text"], len(g))
        r = inst[n["inst_id"]]
        conf_rows.append({"job_id": n["job_id"], "of": n["of"], "inst_id": n["inst_id"], "modality": r["modality"], "roles": "+".join(r["roles"]),
                          "n_claims": len(g), "n_scores_read": n_read, "scores": scores, "true": g["true"].astype(int).tolist(),
                          "ur": g.ur.astype(int).tolist(), "cr": g.cr.astype(int).tolist(), "unsup_ref": g.unsup_ref.astype(int).tolist(),
                          "keys": g["keys"].astype(str).tolist()})
    for x in conf_rows:
        rv = max([s for s, t in zip(x["scores"], x["true"]) if not t], default=-math.inf)
        x["r"] = rv
        if has_role(x["roles"], "CAL"):
            cal.setdefault(SD.base_mod(x["modality"]), []).append(rv)
    taus = {m: conformal_tau(v, ALPHA) for m, v in cal.items()}
    for x in conf_rows:
        if not has_role(x["roles"], "E"):
            continue
        r = inst[x["inst_id"]]
        gu = SV.gu_keys(r)
        tau = taus.get(SD.base_mod(x["modality"]), math.inf)
        keep = [j for j, s in enumerate(x["scores"]) if s > tau]
        narr.append({"job_id": x["job_id"], "system": "M_conf", "inst_id": x["inst_id"], "unit_id": r["unit_id"], "modality": x["modality"],
                     "slice": r["slice"], "roles": x["roles"], "n_gu": len(gu), "n_claims": x["n_claims"], "cited_system": 1,
                     "UR": float(np.mean(x["ur"])) if x["ur"] else None, "CR": float(np.mean(x["cr"])) if x["cr"] else None,
                     "FactP_raw": float(np.mean(x["true"])) if x["true"] else None,
                     "Comp_raw": comp([set(k.split(";")) - {""} for k, t in zip(x["keys"], x["true"]) if t], gu),
                     "nacc_del": len(keep), "FactP_del": float(np.mean([x["true"][j] for j in keep])) if keep else None,
                     "Comp_del": comp([set(x["keys"][j].split(";")) - {""} for j in keep if x["true"][j]], gu),
                     "nu": int(sum(x["ur"][j] for j in keep)), "nc": int(sum(x["cr"][j] for j in keep)),
                     "U_del": int(sum(x["unsup_ref"][j] for j in keep)), "all_kept_true": int(all(x["true"][j] for j in keep)),
                     "tau": tau, "n_scores_read": x["n_scores_read"]})
    with open(os.path.join(DEC6, "conformal.json"), "w") as fh:
        json.dump({"alpha": ALPHA, "tau": {k: (None if v == math.inf else v) for k, v in taus.items()},
                   "cal_units": {k: len(v) for k, v in cal.items()},
                   "cal_r": {k: [None if (z == -math.inf) else z for z in sorted(v)] for k, v in cal.items()},
                   "rows": [{k: (None if isinstance(v, float) and not math.isfinite(v) else v) for k, v in x.items() if k != "keys"}
                            for x in conf_rows], "utc": utc_now()}, fh)
    cl.to_csv(os.path.join(DEC6, "claims.csv"), index=False)
    nd = pd.DataFrame(narr)
    nd.to_csv(os.path.join(DEC6, "narratives.csv"), index=False)
    print(json.dumps({"claims": len(cl), "narratives": nd.groupby("system").size().to_dict(), "tau": {k: str(v) for k, v in taus.items()}}, indent=1))


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "items":
        items()
    elif cmd == "items2":
        items_all()
    elif cmd == "nli":
        nli(sys.argv[2].split(","))
    elif cmd == "decide":
        decide()
