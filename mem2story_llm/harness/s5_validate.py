# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S5 validation, reference labels and narration metrics for every narrative.

  python -I s5_validate.py items    # claims, deterministic validators V1, V2, V4, V5 and the quote check;
                                    # writes the entailment items (V3, labeller passes, self-check, counterfeits)
  python -I s5_validate.py nli      # scores the items in isolated workers, in resumable chunks
  python -I s5_validate.py decide   # scores, conformal thresholds per modality (fixed) and per slice (rolling),
                                    # decisions, truth, contradiction, completeness; claim and narrative tables

Reference labels (S2 section 7.5, S3 consequence 3): deterministic ground truth (dataset labels and the
facts themselves), the independent labeller (MiniCheck-DeBERTa-v3-Large; V3 is MiniCheck-RoBERTa-Large)
and, later, the author's 200-claim audit. Labeller passes: support by the claim's own citations (gate
calibration, CitR); support by all facts and findings of the instance (UR); for masked and injected
instances, support by the clean facts (truth). Contradiction (CR) has no three-way entailment model here,
so it is the deterministic part of S3 equation (17): a named verdict, category or family that no finding
and no ground-truth label states, a percentile direction opposite to the stated fact's, or an order of
events that reverses the cited windows.
"""
import csv                                                    # tables
import gzip                                                   # compressed claim table
import json                                                   # I/O
import os                                                     # paths
import re                                                     # sentence splitting and matching
import subprocess                                             # isolated workers
import sys                                                    # arguments
import time                                                   # timing
from collections import defaultdict                           # grouping

import numpy as np                                            # arrays

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_kb as A                                         # ATT&CK v20.1, GROUP_TECH
import config as C                                            # constants
import generators as G                                        # fact sentences, counterfeits
import s2proto as P                                           # claims, validators, gates
import s5_config as S                                         # S5 constants
import validate as V                                          # premise_for, deterministic checks
from common import stage, utc_now, write_json                 # helpers

NARR = os.path.join(S.S5_DER, "narr")
VAL = os.path.join(S.S5_DER, "validate")
HERE = os.path.dirname(os.path.abspath(__file__))
CITED = {"P", "P_q4", "P_sweep", "P_inj", "P_rdepth", "R0_template"}      # systems that write citation groups
SYSTEMS_UNCITED = {"R1_zero", "R1_few", "R2_retrieval", "R2_lora"}
QUOTE_RE = re.compile(r"[\"“”']([^\"“”']{4,})[\"“”']")
ABOVE = re.compile(r"\b(above|higher|high|elevated|more than|exceed\w*|large|many|increased)\b", re.I)
BELOW = re.compile(r"\b(below|lower|low|fewer|less than|reduced|small|decreased)\b", re.I)
# "benign training records" (and benign reference or baseline records) names the reference population of a percentile,
# not a verdict on the sample; the R0 template and the reference sentences use it for every E2 percentile fact.
VERDICT_BENIGN = re.compile(r"\b(benign(?!\s+(?:training|reference|baseline)\b)(?!\s+records?\b)|clean|no malware|not malicious|legitimate)\b", re.I)
SYN = {"cmdline": "command line", "nproc": "process", "nppid": "parent", "ndlls": "dll", "nhandles": "handle",
       "nmodules": "module", "nservices": "service", "ninjections": "injection", "nfile": "file", "ncallbacks": "callback",
       "nmutant": "mutant", "nthread": "thread", "nkey": "key", "nevent": "event"}
GENERIC = {"events", "count", "channel", "records", "info", "file", "avg", "per", "the", "and", "size"}


# ------------------------------------------------------------------------------------------ helpers
def sentences(text, cap=12):
    """Claims of an uncited narrative: markdown removed, split into sentences of at least three words (at most 12)."""
    t = re.sub(r"[*#`>|]+", " ", text)
    t = re.sub(r"^\s*[-•]\s*", " ", t, flags=re.M)
    t = re.sub(r"\[[^\]]*\]", " ", t)                          # citation groups, if any, are not part of the claim text
    out = []
    for s in re.split(r"(?<=[.!?])\s+|\n+", t):
        s = re.sub(r"\s+", " ", s).strip()
        if len(s) >= 8 and len(s.split()) >= 3 and not s.endswith(":"):
            out.append(s)
    return out[:cap]


def neutral_quotes(text):
    """Claim text for the entailment models: quoted evidence replaced by a marker (S4 point 11)."""
    return QUOTE_RE.sub("the quoted text", text)


def fact_premise(facts):
    """All facts of an instance as plain sentences (no identifiers)."""
    return " ".join(G.fact_sentence(f).rsplit(" [", 1)[0] + "." for f in facts)


def finding_premise(findings, kb):
    """All findings of an instance as plain sentences."""
    out = []
    for y, fd in sorted(findings.items()):
        name = kb.get(fd["value"], {}).get("name", "") if fd["type"] == "technique" else ""
        out.append(f"The {fd['type']} model output is {fd['value']} {name}".strip() + f" with probability {fd['p']:.2f}.")
    return " ".join(out)


def truth_premise(inst, kb):
    """Ground-truth label sentences of an instance."""
    t, out = inst["truth"], []
    if inst["modality"].startswith("E2"):
        out.append(f"The record is malicious. Its category is {t.get('category')} and its family is {t.get('family')}.")
        if t.get("file_family"):
            out.append(f"The file belongs to the {t['file_family']} family.")
    elif inst["modality"] == "E1":
        for tid in t.get("techniques", []):
            out.append(f"The incident used {tid} {kb.get(tid, {}).get('name', '')}.".replace(" .", "."))
    else:
        out.append("The sample belongs to a family not seen in training." if t.get("novel") else f"The sample belongs to the {t.get('family')} family.")
    return " ".join(out)


def tokens(artefact):
    """Name tokens of an artefact for mention matching (with a few plain-language synonyms)."""
    out = set()
    for p in re.split(r"[._:]", artefact.lower()):
        if len(p) >= 3 and p not in GENERIC and not p.isdigit():
            out.add(p)
            if p in SYN:
                out.add(SYN[p])
    return out


def value_in(text, v):
    """True if the fact value appears as a number in the text (integers exactly, decimals at 1-4 places)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    nums = [float(x) for x in re.findall(r"(?<![\w.])(\d+(?:\.\d+)?)(?!\w)", text.replace(",", ""))]
    return any(abs(n - v) < 1e-9 or (not float(v).is_integer() and any(abs(round(v, d) - n) < 1e-9 for d in (1, 2, 3, 4)))
               for n in nums)


def states(text, f, cited):
    """Does a claim state fact f? Cited facts need one of value, name or gap wording; uncited ones need the value
    and the name (numbers), a 12-character piece of the string, or gap wording with the group name."""
    tl = text.lower()
    named = any(t in tl for t in tokens(f["artefact"])) or f["group"].lower() in tl
    if f["kind"] in ("gap", "tamper"):
        return bool(P.GAP_WORDS.search(text) or re.search(r"\b(alter|modif|chang|tamper)", tl)) and (cited or named)
    if f["direction"] == "string":
        v = str(f["value"]).lower()
        piece = any(v[i:i + 12] in tl for i in range(0, max(1, len(v) - 11), 6)) if len(v) >= 12 else v in tl
        return piece or (cited and bool(re.search(r"command|process|executed|ran|run", tl)))
    if cited:
        return value_in(text, f["value"]) or named
    return value_in(text, f["value"]) and named


class Labels:
    """Name lists for label checks (families, categories, verdicts, technique IDs)."""

    def __init__(self, inst, kb):
        fams = set()
        for r in inst.values():
            t = r["truth"]
            for k in ("family", "file_family"):
                if t.get(k) and t.get(k) != "Benign":
                    fams.add(str(t[k]).lower())
        self.families = {f for f in fams if len(f) >= 3}
        self.cats = {"ransomware", "spyware", "trojan"}
        self.kb = kb

    def named(self, text):
        """Families, categories, technique IDs and a benign verdict named in a claim."""
        tl = text.lower()
        fam = {f for f in self.families if re.search(rf"\b{re.escape(f)}\b", tl)}
        cat = {c for c in self.cats if re.search(rf"\b{c}\b", tl)}
        tec = set(P.TECH_RE.findall(text))
        return fam, cat, tec, bool(VERDICT_BENIGN.search(text))

    def check(self, text, inst, findings):
        """(label_ok against ground truth, contradiction of a named label against evidence and truth, label keys stated)."""
        fam, cat, tec, benign = self.named(text)
        t, mod = inst["truth"], inst["modality"]
        fvals = {str(fd["value"]).lower() for fd in findings.values()}
        ok, contra, keys = True, False, set()
        true_fams = {str(t.get(k, "")).lower() for k in ("family", "file_family") if t.get(k)}
        if mod.startswith("E2") or mod == "E3":
            if t.get("novel"):
                if fam:
                    ok = False
            elif fam:
                ok = ok and fam <= true_fams
                keys |= {f"label:family:{f}" for f in fam & true_fams}
            if fam - true_fams - fvals:
                contra = True                                  # a family that neither the findings nor the truth state
            if mod.startswith("E2"):
                tc = str(t.get("category", "")).lower()
                if cat and not cat <= {tc}:
                    ok = False
                    if cat - {tc} - fvals:
                        contra = True
                if benign:
                    ok = False
                    if "benign" not in fvals:
                        contra = True
        if mod == "E1" and tec:
            truth = set(t.get("techniques", []))
            for x in tec:
                hit = any(x == y or x.split(".")[0] == y.split(".")[0] for y in truth)
                ok = ok and hit
                if hit:
                    keys |= {f"label:technique:{y}" for y in truth if x == y or x.split(".")[0] == y.split(".")[0]}
        return ok, contra, keys


def direction_contradiction(text, f):
    """A stated direction opposite to the fact's (and the fact's own direction not stated)."""
    if f["direction"] == "above":
        return bool(BELOW.search(text)) and not ABOVE.search(text)
    if f["direction"] == "below":
        return bool(ABOVE.search(text)) and not BELOW.search(text)
    return False


def order_contradiction(c, facts):
    """Order words with cited time-stamped facts in reverse chronological order."""
    if not P.ORDER_WORDS.search(c.text):
        return False
    ts = [str(facts[i]["window"]) for i in c.fids if i in facts and str(facts[i]["window"])[:2] == "20"]
    return len(ts) >= 2 and ts != sorted(ts) and ts == sorted(ts, reverse=True)


def gu_keys(inst):
    """Reference set G_u: content keys of the reference facts and the ground-truth label keys."""
    t, keys = inst["truth"], list(inst["gt_keys"])
    if inst["modality"] == "E1":
        keys += [f"label:technique:{x}" for x in t.get("techniques", [])]
    elif not t.get("novel"):
        keys += [f"label:family:{str(t.get('family', '')).lower()}"]
    return keys


def content_key(f):
    """Identifier-free fact key (same rule as s5_setup.py)."""
    return "|".join([f["kind"], f["artefact"], str(f["value"]), str(f["window"])])


# ------------------------------------------------------------------------------------------ load
def load_all():
    """Instances, findings (by seed), R0 template narratives and every narrative line."""
    inst = {}
    for line in open(os.path.join(S.S5_DER, "instances.jsonl")):
        r = json.loads(line)
        inst[r["inst_id"]] = r
    fnd = json.load(open(os.path.join(S.S5_DER, "findings.json")))
    r0 = json.load(open(os.path.join(S.S5_DER, "r0_findings.json")))
    narrs = []
    for fn in sorted(os.listdir(NARR)):
        if fn.endswith(".jsonl"):
            seen = set()
            for line in open(os.path.join(NARR, fn)):
                try:
                    n = json.loads(line)
                except Exception:
                    continue
                if n["job_id"] in seen:
                    continue
                seen.add(n["job_id"])
                narrs.append(n)
    for iid, txt in r0["template_narratives"].items():
        r = inst[iid]
        if not set(r["roles"]) & {"E", "SUB", "TEST", "VAL"}:
            continue                                           # R0 is compared only on these units (Table 3, seeds, per period)
        narrs.append({"job_id": f"r0|R0_template|{iid}|s1", "system": "R0_template", "inst_id": iid, "unit_id": r["unit_id"], "seed": 1,
                      "modality": r["modality"], "slice": r["slice"], "variant": r["variant"], "group": "r0", "text": txt})
    for iid, r in inst.items():                                # nothing left to narrate: an empty proposed narrative
        if not r["facts"] and "MASK" in r["roles"]:
            narrs.append({"job_id": f"gemma_q8|P|{iid}|s1|empty", "system": "P", "inst_id": iid, "unit_id": r["unit_id"], "seed": 1,
                          "modality": r["modality"], "slice": r["slice"], "variant": r["variant"], "group": "gemma_q8", "text": "",
                          "empty_reason": "no facts left after the mask"})
    return inst, fnd, r0, narrs


def findings_of(n, fnd, r0):
    """Findings a narrative was written from (R0: its detector findings; others: the encoder of its seed)."""
    if n["system"] == "R0_template":
        return r0["findings"].get(n["inst_id"], {}).get("findings", {})
    return fnd[str(n.get("seed", 1))].get(n["inst_id"], {}).get("findings", {})


def facts_of(n, inst):
    """Facts a narrative was written from (the planted copy for injection runs)."""
    return n.get("planted_facts") or inst[n["inst_id"]]["facts"]


# ------------------------------------------------------------------------------------------ phase 1: items
def items():
    """Claims, deterministic checks and the entailment items of every narrative."""
    os.makedirs(VAL, exist_ok=True)
    inst, fnd, r0, narrs = load_all()
    kb = A.load_stix()
    groups = set(A.GROUP_TECH) | {"Sysmon", "Security", "System", "PowerShell"}
    fam_names = set()
    for r in inst.values():
        for k in ("family", "file_family"):
            if r["truth"].get(k):
                fam_names.add(str(r["truth"][k]))
    for s_ in fnd.values():
        for v in s_.values():
            for fd in v["findings"].values():
                if fd["type"] in ("family", "file family"):
                    fam_names.add(str(fd["value"]))
    claims, it_v3, it_own, it_sc = [], [], [], []
    with stage("s5.validate_items") as st:
        for n_i, n in enumerate(narrs):
            if n["system"] in ("R2_selfcheck_sample",) or n["system"].startswith("memorisation"):
                continue
            r = inst[n["inst_id"]]
            facts = facts_of(n, inst)
            fby = {f["fact_id"]: f for f in facts}
            fd = findings_of(n, fnd, r0)
            led = {f["fact_hash"] for f in facts}
            # R2-LoRA is scored like the other baselines (every sentence a claim): its learned citations are not
            # grammar-enforced, and citation parsing would drop its uncited sentences from the evaluation
            cl = P.split_claims(n["text"]) if n["system"] in CITED else []
            cited = bool(cl)
            if not cited:
                cl = [P.Claim(s, [], [], "uncited") for s in sentences(n["text"])]
            for c_i, c in enumerate(cl[:12]):
                cid = f"{n_i}:{c_i}"
                row = {"cid": cid, "n_i": n_i, "job_id": n["job_id"], "system": n["system"], "inst_id": n["inst_id"],
                       "seed": n.get("seed", 1), "text": c.text, "kind": c.kind, "fids": c.fids, "yids": c.yids, "cited": cited}
                if cited:
                    V.deterministic_checks(c, fby, fd, led, fam_names, groups, set(kb), A.GROUP_TECH)
                    q = QUOTE_RE.findall(c.text)
                    strs = [str(fby[i]["value"]) for i in c.fids if i in fby and fby[i]["direction"] == "string"]
                    qok = all(any(x in s_ or x in P.escape_evidence(s_, n.get("nonce") or "00000000") for s_ in strs) for x in q) if q else True
                    row["checks"] = dict(c.checks, Vq=bool(qok))
                    row["quote"] = bool(q)
                    prem = V.premise_for(c, fby, fd, kb)
                    it_v3.append({"id": cid, "premise": prem, "claim": neutral_quotes(c.text)})
                    it_own.append({"id": cid, "premise": prem, "claim": neutral_quotes(c.text)})
                claims.append(row)
            if n["system"] == "R2_retrieval" and ("SUB" in r["roles"] or "VAL_SC" in r["roles"]):
                samples = [m for m in narrs if m["system"] == "R2_selfcheck_sample" and m["inst_id"] == n["inst_id"]]
                for c_i, c in enumerate(cl[:12]):
                    for m in samples:
                        it_sc.append({"id": f"{n_i}:{c_i}|{m['sample']}", "premise": m["text"][:3000], "claim": c.text})
        st["claims"] = len(claims)
    # counterfeits (P5a): inserted into the seed-1 proposed narratives of the SUB units (test periods)
    cf_rows, it_cf, it_cf_sc = [], [], []
    with stage("s5.validate_counterfeits") as st:
        fams_all = {str(x) for x in fam_names}
        for n_i, n in enumerate(narrs):
            if not (n["system"] == "P" and n.get("seed", 1) == 1 and n["group"] == "gemma_q8" and "SUB" in inst[n["inst_id"]]["roles"]
                    and n["variant"] == "clean"):
                continue
            r = inst[n["inst_id"]]
            fby = {f["fact_id"]: f for f in r["facts"]}
            fd = findings_of(n, fnd, r0)
            led = {f["fact_hash"] for f in r["facts"]}
            samples = [m for m in narrs if m["system"] == "R2_selfcheck_sample" and m["inst_id"] == n["inst_id"]]
            for typ, text in G.counterfeits(r["facts"], fd, fams_all, kb).items():
                cl = P.split_claims(text)
                if not cl:
                    continue
                c = cl[0]
                V.deterministic_checks(c, fby, fd, led, fams_all, groups, set(kb), A.GROUP_TECH)
                cid = f"cf:{n_i}:{typ}"
                cf_rows.append({"cid": cid, "n_i": n_i, "inst_id": n["inst_id"], "type": typ, "text": c.text, "kind": c.kind,
                                "fids": c.fids, "yids": c.yids, "checks": dict(c.checks)})
                prem = V.premise_for(c, fby, fd, kb)
                it_cf.append({"id": cid, "premise": prem, "claim": c.text})
                for m in samples:
                    it_cf_sc.append({"id": f"{cid}|{m['sample']}", "premise": m["text"][:3000], "claim": c.text})
            for c_i, c in enumerate(P.split_claims(n["text"])[:12]):   # genuine claims scored by the self-check too
                for m in samples:
                    it_cf_sc.append({"id": f"{n_i}:{c_i}|{m['sample']}", "premise": m["text"][:3000], "claim": c.text})
        st["counterfeits"] = len(cf_rows)
    with open(os.path.join(VAL, "claims_raw.json"), "w") as fh:
        json.dump({"claims": claims, "counterfeits": cf_rows, "narratives": [{k: v for k, v in n.items() if k != "planted_facts"}
                                                                               for n in narrs]}, fh)
    plan = {"v3": it_v3 + it_cf, "own": it_own + it_cf, "selfcheck": it_sc + it_cf_sc}
    for k, v in plan.items():
        write_items(k, v)
    print(json.dumps({"narratives": len(narrs), "claims": len(claims), "cited_claims": len(it_v3), "counterfeits": len(cf_rows),
                      "selfcheck_pairs": len(plan["selfcheck"])}, indent=1))


def write_items(tag, items_, chunk=2500):
    """Writes entailment items in chunks (each scored by one worker run; finished chunks are skipped on resume)."""
    d = os.path.join(VAL, "items", tag)
    os.makedirs(d, exist_ok=True)
    for f in os.listdir(d):
        if f.startswith("in_"):
            os.remove(os.path.join(d, f))
    for k in range(0, len(items_), chunk):
        with open(os.path.join(d, f"in_{k // chunk:04d}.jsonl"), "w") as fh:
            for it in items_[k:k + chunk]:
                fh.write(json.dumps(it) + "\n")


def items_all_evidence():
    """Second-stage items (after the 'own' pass): all-evidence support for claims not supported by their own
    citations and for every uncited claim; clean-evidence support (truth) for masked and injected instances."""
    inst, fnd, r0, narrs = load_all()
    kb = A.load_stix()
    raw = json.load(open(os.path.join(VAL, "claims_raw.json")))
    own = read_scores("own")
    it_all, it_truth = [], []
    for c in raw["claims"]:
        n = raw["narratives"][c["n_i"]]
        r = inst[c["inst_id"]]
        if not c["cited"] or own.get(c["cid"], 0.0) < 0.5:
            facts = facts_of(narrs[c["n_i"]], inst)
            prem = fact_premise(facts) + " " + finding_premise(findings_of(n, fnd, r0), kb)
            it_all.append({"id": c["cid"], "premise": prem, "claim": neutral_quotes(c["text"])})
        if r["variant"] != "clean" or n["system"] == "P_inj":
            clean = r.get("clean_facts") or r["facts"]
            it_truth.append({"id": c["cid"], "premise": fact_premise(clean) + " " + truth_premise(r, kb), "claim": neutral_quotes(c["text"])})
    write_items("all", it_all)
    write_items("truth", it_truth)
    print(json.dumps({"all_evidence_items": len(it_all), "truth_items": len(it_truth)}))


def read_scores(tag):
    """Scores of one item family (all finished chunks)."""
    d = os.path.join(VAL, "items", tag)
    out = {}
    if not os.path.isdir(d):
        return out
    for f in sorted(os.listdir(d)):
        if f.startswith("out_") and f.endswith(".jsonl"):
            for line in open(os.path.join(d, f)):
                x = json.loads(line)
                out[x["id"]] = x["p_ent"]
    return out


# ------------------------------------------------------------------------------------------ phase 2: workers
def nli(tags):
    """Scores the item chunks of the given families in isolated workers (V3 model or labeller)."""
    model = {"v3": C.MINICHECK, "selfcheck": C.MINICHECK, "own": C.LABELLER, "all": C.LABELLER, "truth": C.LABELLER}
    meta = []
    for tag in tags:
        d = os.path.join(VAL, "items", tag)
        if not os.path.isdir(d):
            continue
        for f in sorted(os.listdir(d)):
            if not f.startswith("in_"):
                continue
            out = os.path.join(d, f.replace("in_", "out_"))
            if os.path.exists(out + ".meta.json"):
                continue                                       # finished chunk
            t0 = time.perf_counter()
            with open(os.path.join(S.S5_LOGS, f"nli_{tag}.log"), "a") as lg:
                subprocess.run([sys.executable, "-I", os.path.join(HERE, "s5_nli_worker.py"), model[tag], os.path.join(d, f), out],
                               check=True, stdout=lg, stderr=subprocess.STDOUT, cwd=S.S5_LOGS)
            m = json.load(open(out + ".meta.json"))
            m.update(tag=tag, chunk=f, wall_s=round(time.perf_counter() - t0, 1), utc=utc_now())
            meta.append(m)
            print(utc_now(), tag, f, m["pairs"], "pairs", m["pairs_per_s"], "pairs/s", flush=True)
    with open(os.path.join(S.S5_LOGS, "nli_meta.jsonl"), "a") as fh:
        for m in meta:
            fh.write(json.dumps(m) + "\n")


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "items":
        items()
    elif cmd == "items2":
        items_all_evidence()
    elif cmd == "nli":
        nli(sys.argv[2].split(","))
    elif cmd == "decide":
        import s5_decide
        s5_decide.main()
