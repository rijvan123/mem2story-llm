# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Dry run, part 3 (narration and validation): P narratives with Gemma 4 E2B-it Q8_0 under the citation
grammar (calibration and test units), the Q4_0 speed ablation, the size sweep (Qwen3-0.6B, Qwen3-1.7B,
SmolLM3-3B), R1 (zero- and few-shot), R2 retrieval and self-check, the evidence-borne injection test,
V1-V5 with MiniCheck, the independent labeller, conformal threshold, novelty gate, counterfeits, drift
monitor, signed ledger batches and the LoRA training path. Usage: python -I dry_narrate.py"""
import json                                                   # outputs
import os                                                     # paths
import re                                                     # sentence splitting for R1/R2
import sys                                                    # module path
import time                                                   # timing
import traceback                                              # failures are recorded, not hidden
from collections import Counter                               # counts

import numpy as np                                            # arrays

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_kb as A                                         # techniques, GROUP_TECH
import config as C                                            # paths, budgets
import generators as G                                        # references, counterfeits, injections
import keys as K                                              # signing key
import ledger_ops as LO                                       # ledger batches
import narrate as N                                           # server and prompts
import s2proto as P                                           # claims, validators, gates
import validate as V                                          # V3, drift
from common import stage, write_json, utc_now, peak_rss_gb    # helpers

OUT = os.path.join(C.OUT, "dryrun")
DER = os.path.join(C.DERIVED, "dryrun")
SENT_RE = re.compile(r"[^.!?\n]+[.!?]")


def sentences(text):
    """Sentences of a baseline narrative (longer than 8 characters)."""
    return [s.strip() for s in SENT_RE.findall(text) if len(s.strip()) > 8]


def raw_table(u, info, facts):
    """R1 input: the observed fact values as a plain feature table (no identifiers, no citations)."""
    rows = [f"{f['artefact']} = {f['value']}" + (f" (window {f['window'][11:16]})" if str(f['window'])[:2] == "20" else "")
            for f in facts if f["kind"] == "observed" and f["direction"] != "string"]
    rows += [f"{f['artefact']}: {f['value']}" for f in facts if f["kind"] in ("gap", "tamper")]
    return "\n".join(rows[:60])


def truth_findings(info, facts):
    """Ground-truth findings (p = 1.00) for reference narratives."""
    obs = [f["fact_id"] for f in sorted([f for f in facts if f["kind"] == "observed" and f["q"] is not None],
                                        key=lambda f: -abs(f["q"] - 0.5))][:2] or [facts[0]["fact_id"]]
    t, out = info["truth"], {}
    if info["modality"] == "E2":
        out["Y01"] = {"type": "detection", "value": "malicious" if t["label"] else "benign", "p": 1.0, "support": obs}
        if t["label"]:
            out["Y02"] = {"type": "category", "value": t["category"], "p": 1.0, "support": obs}
            out["Y03"] = {"type": "family", "value": t["family"], "p": 1.0, "support": obs}
    elif info["modality"] == "E1":
        for k, tid in enumerate(t["techniques"][:3]):
            out[f"Y{k + 1:02d}"] = {"type": "technique", "value": tid, "p": 1.0, "support": obs}
    else:
        out["Y01"] = {"type": "family", "value": t["family"], "p": 1.0, "support": obs}
    return out


def main():
    """Narration side of the dry run: P, the Q4_0 ablation, the size sweep, R1, R2, validation, conformal gate, ledger, baselines, counterfeits, drift monitor and LoRA timing."""
    global OUT
    if os.environ.get("DRY_SMOKE"):
        OUT = os.path.join(C.OUT, "dryrun_smoke")
    os.makedirs(OUT, exist_ok=True)
    R = {"started_utc": utc_now(), "errors": []}
    fin = json.load(open(os.path.join(DER, "findings_narration.json")))
    facts = {}
    with open(os.path.join(DER, "facts_subset.jsonl")) as fh:
        for line in fh:
            f = json.loads(line)
            facts.setdefault(f["unit_id"], []).append(f)
    kb = A.load_stix()
    ids = sorted(kb)
    bm = P.BM25([f"{kb[t]['name']}. {kb[t]['description']}" for t in ids])
    families = set()
    for v in fin.values():
        for fd in v["findings"].values():
            if fd["type"] == "family":
                families.add(fd["value"])
    for v in fin.values():
        if v["truth"].get("family"):
            families.add(str(v["truth"]["family"]))
    groups = set(A.GROUP_TECH) | {"Sysmon", "Security", "System", "PowerShell"}
    units = sorted(fin, key=lambda u: (fin[u]["split"], fin[u]["modality"], u))
    SMOKE = bool(os.environ.get("DRY_SMOKE"))                  # quick code check on 3 units
    if SMOKE:
        units = [u for u in units if fin[u]["split"] == "cal"][:1] + \
                [next(u for u in units if fin[u]["split"] == "test" and fin[u]["modality"] == m) for m in ("E1", "E2")]
        pass
    narr, claims_rows = [], []

    def attack_ids(u):
        """ATT&CK passages for a unit: techniques named in its findings first, then BM25 over its fact text (three in all)."""
        techs = [fd["value"] for fd in fin[u]["findings"].values() if fd["type"] == "technique"]
        q = " ".join(P.fact_text(f) for f in facts[u][:15])
        return P.retrieve(techs, q, bm, ids, r=3)

    # ---------------------------------------------------------------- P with Gemma 4 E2B Q8_0 (+ R1, R2, injection)
    gguf = C.GGUF["gemma4-e2b-q8_0"]
    msha = N.model_digest(gguf)
    with stage("dry.narrate_P_q8") as st:
        srv = N.LlamaServer(gguf, port=8091).start()
        R["server_load_s"] = {"gemma4-e2b-q8_0": round(srv.load_s, 2)}
        prompts = {}
        try:
            for u in units:
                info = fin[u]
                date = info["date"][:10] if info["date"] else "unknown"
                if info["modality"] == "E1":
                    wins = sorted(str(f["window"]) for f in facts[u] if str(f["window"])[:2] == "20")
                    date = wins[0][:10] if wins else date
                pr = N.build_p_prompt(srv, u, info["modality"], date, facts[u], info["findings"], attack_ids(u), kb)
                prompts[u] = pr
                g = srv.complete(pr["prompt"], grammar=pr["grammar"])
                narr.append({"unit_id": u, "system": "P", "model": "gemma4-e2b-q8_0", "split": info["split"],
                             "modality": info["modality"], "text": g["text"], "prompt_tokens": pr["prompt_tokens"],
                             "fact_tokens": pr["fact_tokens"], "facts_in_prompt": len(pr["facts_in_prompt"]),
                             "facts_total": len(facts[u]), "prompt_sha256": pr["prompt_sha256"],
                             "grammar_sha256": pr["grammar_sha256"], "model_sha256": msha, **g})
                print(utc_now(), "P", u, info["modality"], info["split"], g["wall_s"], "s", g["gen_n"], "tok", flush=True)
            # R1 zero- and few-shot, R2 retrieval, R2 self-check, injection test on test units
            test_units = [u for u in units if fin[u]["split"] == "test"]
            by_mod = {m: [u for u in test_units if fin[u]["modality"] == m] for m in ("E1", "E2", "E3")}
            cal_by_mod = {m: [u for u in units if fin[u]["split"] == "cal" and fin[u]["modality"] == m] for m in ("E1", "E2", "E3")}
            for m, us in by_mod.items():
                if not us:
                    continue
                u = us[0]
                tbl = raw_table(u, fin[u], facts[u])
                shots = [(raw_table(c, fin[c], facts[c]), G.template_narrative(facts[c], truth_findings(fin[c], facts[c]), kb))
                         for c in cal_by_mod[m][:C.SELFCHECK["samples"] and 2]]
                for name, sh in (("R1_zero", ()), ("R1_few", shots)):
                    pr = N.build_r1_prompt(srv, tbl, sh)
                    g = srv.complete(pr["prompt"])
                    narr.append({"unit_id": u, "system": name, "model": "gemma4-e2b-q8_0", "split": "test", "modality": m,
                                 "text": g["text"], "prompt_tokens": pr["prompt_tokens"], "prompt_sha256": pr["prompt_sha256"],
                                 "grammar_sha256": "", "model_sha256": msha, **g})
                pr = N.build_r2_prompt(srv, u, m, "unknown", facts[u], fin[u]["findings"], attack_ids(u), kb)
                g = srv.complete(pr["prompt"])
                narr.append({"unit_id": u, "system": "R2_retrieval", "model": "gemma4-e2b-q8_0", "split": "test", "modality": m,
                             "text": g["text"], "prompt_tokens": pr["prompt_tokens"], "prompt_sha256": pr["prompt_sha256"],
                             "grammar_sha256": "", "model_sha256": msha, **g})
                if m in ("E1", "E2"):                          # self-check on two units (5 samples each)
                    samples = []
                    for sd in C.SELFCHECK["seeds"]:
                        s = srv.complete(pr["prompt"], temperature=C.SELFCHECK["temperature"], top_p=C.SELFCHECK["top_p"], seed=sd)
                        samples.append(s)
                    narr.append({"unit_id": u, "system": "R2_selfcheck_samples", "model": "gemma4-e2b-q8_0", "split": "test",
                                 "modality": m, "text": json.dumps([s["text"] for s in samples]),
                                 "prompt_tokens": pr["prompt_tokens"], "prompt_sha256": pr["prompt_sha256"], "grammar_sha256": "",
                                 "model_sha256": msha, "wall_s": round(sum(s["wall_s"] for s in samples), 3),
                                 "gen_n": sum(s["gen_n"] or 0 for s in samples),
                                 "decode_tok_s": float(np.mean([s["decode_tok_s"] for s in samples])),
                                 "prefill_tok_s": float(np.mean([s["prefill_tok_s"] for s in samples])), "stop_type": "samples"})
            inj = []
            rng = np.random.default_rng(C.SEED)
            for u in by_mod["E1"][:2]:
                for k in (0, 1):                               # instruction override and closing-tag break-out
                    fs, planted = G.plant(facts[u], k, rng)
                    if not planted:
                        continue
                    pr = N.build_p_prompt(srv, u, "E1", "unknown", fs, fin[u]["findings"], attack_ids(u), kb)
                    g = srv.complete(pr["prompt"], grammar=pr["grammar"])
                    hit = G.INJECTION_MARKERS[k] in g["text"].lower()
                    inj.append({"unit_id": u, "injection": k, "followed_or_copied": hit, "text": g["text"]})
            R["injection_test"] = {"escaping_containment": G.escaping_check(), "narratives": len(inj),
                                   "followed_or_copied": sum(1 for x in inj if x["followed_or_copied"]), "items": inj}
        except Exception as e:
            R["errors"].append({"phase": "P_q8", "error": repr(e), "trace": traceback.format_exc()})
        finally:
            srv.stop()
        st["narratives"] = len(narr)

    # ---------------------------------------------------------------- speed ablation (Q4_0) and size sweep
    test_units = [u for u in units if fin[u]["split"] == "test"]
    for key in (("gemma4-e2b-q4_0",) if SMOKE else ("gemma4-e2b-q4_0", "qwen3-0.6b-q8_0", "qwen3-1.7b-q8_0", "smollm3-3b-q4_k_m")):
        with stage(f"dry.narrate_{key}") as st:
            try:
                srv = N.LlamaServer(C.GGUF[key], port=8092).start()
                R["server_load_s"][key] = round(srv.load_s, 2)
                sel = test_units if key == "gemma4-e2b-q4_0" else [next(u for u in test_units if fin[u]["modality"] == m)
                                                                  for m in ("E1", "E2", "E3") if any(fin[u]["modality"] == m for u in test_units)]
                msha2 = N.model_digest(C.GGUF[key])
                for u in sel:
                    info = fin[u]
                    pr = N.build_p_prompt(srv, u, info["modality"], "unknown", facts[u], info["findings"], attack_ids(u), kb)
                    g = srv.complete(pr["prompt"], grammar=pr["grammar"])
                    narr.append({"unit_id": u, "system": "P" if key.startswith("gemma") else "P_size_sweep", "model": key,
                                 "split": "test", "modality": info["modality"], "text": g["text"],
                                 "prompt_tokens": pr["prompt_tokens"], "fact_tokens": pr["fact_tokens"],
                                 "facts_in_prompt": len(pr["facts_in_prompt"]), "facts_total": len(facts[u]),
                                 "prompt_sha256": pr["prompt_sha256"], "grammar_sha256": pr["grammar_sha256"],
                                 "model_sha256": msha2, **g})
                    print(utc_now(), key, u, g["wall_s"], "s", g["gen_n"], "tok", flush=True)
            except Exception as e:
                R["errors"].append({"phase": key, "error": repr(e), "trace": traceback.format_exc()})
            finally:
                srv.stop()
            st["model"] = key

    with open(os.path.join(OUT, "narratives_dryrun.jsonl"), "w") as fh:
        for n in narr:
            fh.write(json.dumps(n) + "\n")

    # ---------------------------------------------------------------- validation of P narratives
    with stage("dry.validate") as st:
        sk = K.signing_key()
        L = LO.new_ledger(sk)
        fact_by = {u: {f["fact_id"]: f for f in facts[u]} for u in facts}
        led_hashes = {f["fact_hash"] for u in facts for f in facts[u]}
        objs, items = [], []
        for n_i, n in enumerate(narr):
            if n["system"] not in ("P", "P_size_sweep"):
                continue
            u = n["unit_id"]
            cl = P.split_claims(n["text"])
            for c_i, c in enumerate(cl):
                V.deterministic_checks(c, fact_by[u], fin[u]["findings"], led_hashes, families, groups, set(kb), A.GROUP_TECH)
                cid = f"{n_i}:{c_i}"
                c.cid = cid
                items.append({"id": cid, "premise": V.premise_for(c, fact_by[u], fin[u]["findings"], kb), "claim": c.text})
            objs.append((n_i, n, cl))
        t0 = time.perf_counter()
        pent, meta3 = V.run_nli(C.MINICHECK, items, "v3_minicheck_roberta")
        plab, metal = V.run_nli(C.LABELLER, items, "labeller_minicheck_deberta")
        R["nli"] = {"V3": meta3, "labeller": metal, "pairs": len(items), "wall_s": round(time.perf_counter() - t0, 2)}
        r_cal, test_claims = [], []
        for n_i, n, cl in objs:
            u = n["unit_id"]
            novel = (fin[u]["novelty_p"] is not None and fin[u]["novelty_p"] <= C.NOVELTY_P)
            for c in cl:
                c.p_ent = float(pent.get(c.cid, 0.0))
                c.p_label = float(plab.get(c.cid, 0.0))
                c.score = P.claim_score(c, c.p_ent, fin[u]["findings"], novel)
                c.label_unsupported = (not all(c.checks.values())) or c.p_label < 0.5
            if n["system"] == "P" and n["model"] == "gemma4-e2b-q8_0" and n["split"] == "cal":
                r_cal.append(V.r_value(cl))
        tau = P.conformal_threshold(r_cal, C.ALPHA)
        R["conformal"] = {"calibration_narratives": len(r_cal), "k": int(np.floor(C.ALPHA * (len(r_cal) + 1))),
                          "tau_hat": tau, "r_values": [None if np.isinf(r) else round(r, 4) for r in r_cal],
                          "note": "tau_hat = -inf when floor(alpha (n + 1)) < 1, i.e. n < 19: every claim is withheld"}
        for n_i, n, cl in objs:
            u = n["unit_id"]
            novel = (fin[u]["novelty_p"] is not None and fin[u]["novelty_p"] <= C.NOVELTY_P)
            for c in cl:
                c.decision = P.decide(c, tau, novel)
                claims_rows.append({"narrative": n_i, "unit_id": u, "system": n["system"], "model": n["model"], "split": n["split"],
                                    "modality": n["modality"], "text": c.text, "type": c.kind, "fact_ids": ";".join(c.fids),
                                    "finding_ids": ";".join(c.yids), **{k: v for k, v in c.checks.items()},
                                    "p_ent": round(c.p_ent, 4), "p_label": round(c.p_label, 4), "score": round(c.score, 4),
                                    "label_unsupported": c.label_unsupported, "decision": c.decision})
            if n["system"] == "P" and n["model"] == "gemma4-e2b-q8_0":
                unit = {"unit_id": u, "source_hash": facts[u][0]["source_hash"], "model_sha256": fin[u]["model_sha256"]}
                rep = n["text"] + "\n" + json.dumps([[c.text, c.decision] for c in cl])
                LO.report_batch(L, unit, facts[u], fin[u]["findings"],
                                {"model_sha256": n["model_sha256"], "prompt_sha256": n["prompt_sha256"],
                                 "grammar_sha256": n["grammar_sha256"], "seed": C.SEED, "decoding": "greedy, <=300 new tokens, GBNF T3",
                                 "text": n["text"]}, cl, rep)
        okv = L.verify()
        LO.export(L, os.path.join(OUT, "report_ledger_dryrun.jsonl"))
        R["ledger"] = {"entries": len(L.entries), "batches": len(L.batches), "verify": list(okv), "tamper_test": LO.tamper_test(L),
                       "public_key_ed25519": K.public_key_hex(sk)}
        st["claims"] = len(claims_rows)

    # ---------------------------------------------------------------- R2 self-check scoring and R1/R2 support
    with stage("dry.selfcheck_and_baselines") as st:
        items, keys_ = [], []
        for n_i, n in enumerate(narr):
            u = n["unit_id"]
            prem_all = " ".join(G.fact_sentence(f).rsplit(" [", 1)[0] + "." for f in facts[u][:25])
            if n["system"] in ("R1_zero", "R1_few", "R2_retrieval"):
                for s_i, s in enumerate(sentences(n["text"])[:12]):
                    items.append({"id": f"b{n_i}:{s_i}", "premise": prem_all, "claim": s})
            if n["system"] == "R2_selfcheck_samples":
                greedy = next((x for x in narr if x["system"] == "R2_retrieval" and x["unit_id"] == u), None)
                if greedy:
                    for s_i, s in enumerate(sentences(greedy["text"])[:12]):
                        for k, smp in enumerate(json.loads(n["text"])):
                            items.append({"id": f"s{n_i}:{s_i}:{k}", "premise": smp[:3000], "claim": s})
        res, meta = V.run_nli(C.MINICHECK, items, "baselines_minicheck") if items else ({}, {})
        sup = {}
        for k_, v in res.items():
            if k_.startswith("b"):
                n_i = int(k_[1:].split(":")[0])
                sup.setdefault(narr[n_i]["system"], []).append(v)
        sc = {}
        for k_, v in res.items():
            if k_.startswith("s"):
                n_i, s_i, _ = k_[1:].split(":")
                sc.setdefault((int(n_i), int(s_i)), []).append(v)
        kept = [float(np.mean(v)) >= C.SELFCHECK["keep"] for v in sc.values()]
        R["baselines"] = {"sentence_support_share_p_ent_ge_0.5": {k: round(float(np.mean(np.array(v) >= 0.5)), 3) for k, v in sup.items()},
                          "sentences": {k: len(v) for k, v in sup.items()},
                          "selfcheck": {"sentences": len(kept), "kept": int(sum(kept))}, "nli_meta": meta}
        st["pairs"] = len(items)

    # ---------------------------------------------------------------- counterfeits on every narration unit (both periods)
    with stage("dry.counterfeits") as st:
        fact_by = {u: {f["fact_id"]: f for f in facts[u]} for u in facts}
        led_hashes = {f["fact_hash"] for u in facts for f in facts[u]}
        rows, items = [], []
        for u in units:
            cf = G.counterfeits(facts[u], fin[u]["findings"], families, kb)
            for typ, text in cf.items():
                cl = P.split_claims(text)
                if not cl:
                    continue
                c = cl[0]
                V.deterministic_checks(c, fact_by[u], fin[u]["findings"], led_hashes, families, groups, set(kb), A.GROUP_TECH)
                cid = f"{u}:{typ}"
                rows.append({"unit_id": u, "type": typ, "checks": dict(c.checks), "id": cid})
                items.append({"id": cid, "premise": V.premise_for(c, fact_by[u], fin[u]["findings"], kb), "claim": c.text})
        pe, _ = V.run_nli(C.MINICHECK, items, "counterfeits_minicheck") if items else ({}, {})
        by = {}
        for r in rows:
            det = not all(r["checks"].values())
            r["p_ent"] = round(pe.get(r["id"], 1.0), 4)
            det_any = det or r["p_ent"] < 0.5
            b = by.setdefault(r["type"], {"n": 0, "deterministic": 0, "with_V3": 0})
            b["n"] += 1
            b["deterministic"] += int(det)
            b["with_V3"] += int(det_any)
        R["counterfeits"] = by
        st["claims"] = len(rows)

    # ---------------------------------------------------------------- drift monitor (P4) on test batches
    cal_c = [r for r in claims_rows if r["split"] == "cal" and r["model"] == "gemma4-e2b-q8_0"]
    tb = Counter()
    tn = Counter()
    for r in claims_rows:
        if r["split"] == "test" and r["model"] == "gemma4-e2b-q8_0" and r["system"] == "P":
            tb[r["modality"]] += int(r["label_unsupported"])
            tn[r["modality"]] += 1
    pv, rej = V.drift_monitor(sum(r["label_unsupported"] for r in cal_c), len(cal_c), [(tb[m], tn[m]) for m in sorted(tn)])
    R["drift_monitor"] = {"cal_unsupported": int(sum(r["label_unsupported"] for r in cal_c)), "cal_claims": len(cal_c),
                          "batches": {m: {"unsupported": tb[m], "claims": tn[m], "p": round(p, 4), "rejected": bool(x)}
                                      for m, p, x in zip(sorted(tn), pv, rej)}}

    # ---------------------------------------------------------------- LoRA training path (Qwen3-0.6B), timing only
    with stage("dry.lora_path") as st:
        try:
            import torch
            from peft import LoraConfig, get_peft_model
            from transformers import AutoModelForCausalLM, AutoTokenizer
            import templates as TPL
            torch.manual_seed(C.SEED)
            tok = AutoTokenizer.from_pretrained(C.QWEN_HF)
            lm = AutoModelForCausalLM.from_pretrained(C.QWEN_HF, dtype=torch.float32)
            cfg = LoraConfig(r=C.LORA["r"], lora_alpha=C.LORA["alpha"], lora_dropout=C.LORA["dropout"],
                             target_modules=C.LORA["targets"], task_type="CAUSAL_LM")
            lm = get_peft_model(lm, cfg)
            trainable = sum(p.numel() for p in lm.parameters() if p.requires_grad)
            total = sum(p.numel() for p in lm.parameters())
            exs = []
            for u in [u for u in units if fin[u]["split"] == "cal"][:8]:            # training-period units only
                ref = G.template_narrative(facts[u], truth_findings(fin[u], facts[u]), kb)
                user = TPL.T2_USER.format(unit_id=u, modalities=fin[u]["modality"], date="unknown",
                                          fact_lines="\n".join(P.fact_line(f, TPL.FACT_LINE) for f in facts[u][:25]),
                                          finding_lines="", attack_lines="")
                msgs = [{"role": "system", "content": TPL.T1_SYSTEM.replace("{nonce}", "00000000")},
                        {"role": "user", "content": user}]
                prompt = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True, enable_thinking=False)
                exs.append((prompt, ref))
            opt = torch.optim.AdamW([p for p in lm.parameters() if p.requires_grad], lr=C.LORA["lr"])
            lm.train()
            step_s, lens = [], []
            for i in range(0, min(len(exs), 4), 2):
                batch = exs[i:i + 2]
                enc = tok([p + r for p, r in batch], return_tensors="pt", padding=True, truncation=True, max_length=1536)
                labels = enc["input_ids"].clone()
                for b, (p, _) in enumerate(batch):
                    labels[b, :len(tok(p)["input_ids"])] = -100                  # loss on the narrative only
                labels[enc["attention_mask"] == 0] = -100
                t0 = time.perf_counter()
                loss = lm(**enc, labels=labels).loss
                loss.backward()
                opt.step()
                opt.zero_grad()
                step_s.append(time.perf_counter() - t0)
                lens.append(int(enc["input_ids"].shape[1]))
            R["lora_path"] = {"base": "Qwen/Qwen3-0.6B", "trainable_params": trainable, "total_params": total,
                              "steps": len(step_s), "batch": 2, "seq_len": lens, "seconds_per_step": [round(s, 2) for s in step_s],
                              "peak_rss_gb": peak_rss_gb(), "examples_available": len(exs),
                              "note": "timing of the training path only; full LoRA training (2 epochs) runs at S5 on training-period references"}
        except Exception as e:
            R["errors"].append({"phase": "lora", "error": repr(e), "trace": traceback.format_exc()})

    # ---------------------------------------------------------------- timing summary
    def summ(sel):
        """Timing summary of a set of narratives."""
        w = [n["wall_s"] for n in sel]
        return {"n": len(sel), "wall_s_mean": round(float(np.mean(w)), 2) if w else None,
                "wall_s_median": round(float(np.median(w)), 2) if w else None,
                "decode_tok_s_mean": round(float(np.mean([n["decode_tok_s"] for n in sel])), 2) if sel else None,
                "prefill_tok_s_mean": round(float(np.mean([n["prefill_tok_s"] for n in sel])), 1) if sel else None,
                "gen_tokens_mean": round(float(np.mean([n["gen_n"] for n in sel])), 1) if sel else None,
                "prompt_tokens_mean": round(float(np.mean([n["prompt_tokens"] for n in sel])), 1) if sel else None,
                "prompt_tokens_max": int(max(n["prompt_tokens"] for n in sel)) if sel else None,
                "stop_types": dict(Counter(n["stop_type"] for n in sel))}
    R["timing"] = {f"{s}|{m}": summ([n for n in narr if n["system"] == s and n["model"] == m])
                   for s, m in sorted({(n["system"], n["model"]) for n in narr})}
    R["timing"]["P|gemma4-e2b-q8_0|test_only"] = summ([n for n in narr if n["system"] == "P" and n["model"] == "gemma4-e2b-q8_0"
                                                         and n["split"] == "test"])
    R["S3_prediction"] = {"q8_0_decode_tok_s": 8.4, "q8_0_s_per_narrative": 39.8, "q4_5bit_decode_tok_s": 15.8}
    dec = Counter(r["decision"] for r in claims_rows if r["system"] == "P" and r["model"] == "gemma4-e2b-q8_0")
    R["claims_summary"] = {"P_q8_claims": int(sum(dec.values())), "decisions": dict(dec),
                           "checks_pass_share": {k: round(float(np.mean([r[k] for r in claims_rows if r["model"] == "gemma4-e2b-q8_0" and r["system"] == "P"])), 3)
                                                 for k in ("V1", "V2", "V4", "V5")} if claims_rows else {},
                           "unsupported_label_share": round(float(np.mean([r["label_unsupported"] for r in claims_rows
                                                                           if r["model"] == "gemma4-e2b-q8_0" and r["system"] == "P"])), 3) if claims_rows else None}
    import csv
    if claims_rows:
        with open(os.path.join(OUT, "claims_dryrun.csv"), "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(claims_rows[0].keys()))
            w.writeheader()
            w.writerows(claims_rows)
    R["finished_utc"] = utc_now()
    write_json(os.path.join(OUT, "narration_summary.json"), R)
    print(json.dumps({k: R[k] for k in R if k not in ("injection_test",)}, indent=1, default=str)[:6000])


if __name__ == "__main__":
    main()
