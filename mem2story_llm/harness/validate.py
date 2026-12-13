# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Claim validation (V1-V5), claim score, conformal acceptance, novelty gate, drift monitor.

V1, V2, V4 and V5 are the deterministic S2 validators (s2proto). V3 runs MiniCheck-RoBERTa-Large in a
separate isolated process (nli_worker.py, python -I); the independent labeller (MiniCheck-DeBERTa-v3-Large)
runs the same way and supplies the 'unsupported' labels for calibration in the dry run (S5 adds the
deterministic ground truth and the 200-claim author audit)."""
import json                                                   # worker I/O
import os                                                     # paths
import subprocess                                             # isolated worker
import sys                                                    # interpreter path
import tempfile                                               # worker files

import numpy as np                                            # arrays
from scipy.stats import betabinom                             # P4 drift test

import config as C                                            # paths
import generators as G                                        # fact sentences
import s2proto as P                                           # validators and gates

HERE = os.path.dirname(os.path.abspath(__file__))


def premise_for(c, facts, findings, kb):
    """Natural-language premise for V3: the cited facts and findings as plain sentences."""
    parts = []
    for i in c.fids:
        if i in facts:
            s = G.fact_sentence(facts[i])
            parts.append(s.rsplit(" [", 1)[0] + ".")
    for y in c.yids:
        if y in findings:
            fd = findings[y]
            name = kb.get(fd["value"], {}).get("name", "") if fd["type"] == "technique" else ""
            parts.append(f"The {fd['type']} model output is {fd['value']} {name}".strip() + f" with probability {fd['p']:.2f}.")
    return " ".join(parts)


def deterministic_checks(c, facts, findings, ledger_hashes, families, groups, active, group_tech):
    """Runs V1, V2, V4 and V5 on a claim and stores the results in claim.checks."""
    c.checks = {"V1": P.v1_citation_hash(c, facts, findings, ledger_hashes),
                "V2": P.v2_value_entity(c, facts, findings, families, groups),
                "V4": P.v4_attack(c, facts, findings, active, group_tech),
                "V5": P.v5_timeline(c, facts)}
    return c


def run_nli(model_dir, items, tag, log_dir=None):
    """Score (premise, claim) pairs in an isolated python -I worker. items: list of dicts id/premise/claim."""
    log_dir = log_dir or os.path.join(C.LOGS, "nli")
    os.makedirs(log_dir, exist_ok=True)
    inp = os.path.join(log_dir, f"{tag}_in.jsonl")
    out = os.path.join(log_dir, f"{tag}_out.jsonl")
    with open(inp, "w", encoding="utf-8") as fh:
        for it in items:
            fh.write(json.dumps(it) + "\n")
    with open(os.path.join(log_dir, f"{tag}.log"), "w") as lg:
        subprocess.run([sys.executable, "-I", os.path.join(HERE, "nli_worker.py"), model_dir, inp, out],
                       check=True, stdout=lg, stderr=subprocess.STDOUT, cwd=log_dir)
    with open(out, encoding="utf-8") as fh:
        res = {r["id"]: r["p_ent"] for r in map(json.loads, fh)}
    with open(out + ".meta.json", encoding="utf-8") as fh:
        meta = json.load(fh)
    return res, meta


def r_value(claims):
    """Calibration statistic of one narrative: smallest score among unsupported claims that passed V1, V2,
    V4 and V5 (+inf if none) (S2 definition used by s2proto.conformal_threshold)."""
    v = [c.score for c in claims if c.label_unsupported and all(c.checks.values())]
    return min(v) if v else float("inf")


def beta_binomial_drift(cal_k, cal_n, batch_k, batch_n):
    """P4 drift test: upper-tail p-value of batch_k unsupported claims out of batch_n under a
    beta-binomial whose Beta(1 + cal_k, 1 + cal_n - cal_k) prior is the calibration rate."""
    a, b = 1 + cal_k, 1 + cal_n - cal_k
    return float(betabinom.sf(batch_k - 1, batch_n, a, b))


def drift_monitor(cal_k, cal_n, batches, q=C.BH_Q):
    """Benjamini-Hochberg over batch p-values; returns p-values and rejections."""
    p = [beta_binomial_drift(cal_k, cal_n, k, n) for k, n in batches]
    rej = P.benjamini_hochberg(np.array(p), q) if p else np.array([], bool)
    return p, rej.tolist()
