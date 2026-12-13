# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S6 comparative analysis: reproductions of published methods on the S5 evaluation units (same data, same open
model, same reference labels and metrics as S5).

  python -I s6_compare.py jobs                  # writes derived/s6/jobs.jsonl
  python -I s6_compare.py run GROUP [MINUTES]   # runs the pending jobs of GROUP (resumable, appends to derived/s6/narr/)

Groups (all with Gemma 4 E2B Q8_0 under llama.cpp, 8 parallel slots, as at S5):
  sc_samples  stochastic samples of the R2 prompt (temperature and top-p of S5) for the evaluation units that had none at
              S5 (the 60 E units outside SUB), so that the SelfCheckGPT-style check covers all 90 evaluation units.
  repro       M_alce: ALCE-style cited generation (Gao et al., EMNLP 2023; the ALCE default instruction and document
              format, zero-shot because two demonstrations do not fit the 2,048-token slot), over the same evidence facts
              (same fact budget and rank rule as P), the findings and the same three ATT&CK v20.1 passages, all as
              numbered documents; M_volgpt: volGPT-style triage prompting (Oh et al., FSI: Digital Investigation 2024:
              investigator persona, plugin output as JSON key-value pairs with each key explained, triage rules and a
              fixed output template, greedy decoding) on the E2 memory units, over the same observed values as R1;
              M_conf: self-reported confidence of the narrator for each claim of the proposed framework's raw narrative
              (scoring function of the conformal-factuality method of Mohri and Hashimoto, ICML 2024, with the evidence
              of the narrative in context), for the calibration and evaluation units.
"""
import json                                                   # job and result lines
import os                                                     # paths
import queue                                                  # job queue for the worker threads
import sys                                                    # arguments
import threading                                              # parallel slots
import time                                                   # timing

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_kb as A                                         # ATT&CK v20.1
import config as C                                            # constants
import generators as G                                        # fact sentences (R0 wording)
import narrate as N                                           # helpers
import s2proto as P                                           # claims, ATT&CK text
import s5_config as S                                         # S5 constants
import s5_narrate as SN                                       # S5 prompts, server, job runner pieces
import templates as TPL                                       # T2 incident block
from common import utc_now                                    # time stamps

S6_DER = os.path.join(C.DERIVED, "s6")
S6_LOGS = os.path.join(C.LOGS, "s6")
NARR6 = os.path.join(S6_DER, "narr")
MODEL = {"sc_samples": "gemma4-e2b-q8_0", "repro": "gemma4-e2b-q8_0"}


def load_inst():
    return {r["inst_id"]: r for r in (json.loads(l) for l in open(os.path.join(S.S5_DER, "instances.jsonl")))}


def build_jobs():
    """Writes derived/s6/jobs.jsonl."""
    os.makedirs(S6_DER, exist_ok=True)
    inst = load_inst()
    jobs = []

    def job(group, prio, system, r, seed=1, **kw):
        jid = f"{group}|{system}|{r['inst_id']}|s{seed}" + "".join(f"|{k}={v}" for k, v in sorted(kw.items()))
        jobs.append({"job_id": jid, "group": group, "prio": prio, "system": system, "inst_id": r["inst_id"], "seed": seed, **kw})
    for r in inst.values():
        roles = set(r["roles"])
        if not r["facts"] or r["variant"] != "clean" or "E" not in roles:
            continue
        if "SUB" not in roles:                                 # SUB units have their samples from S5
            for k in C.SELFCHECK["seeds"]:
                job("sc_samples", 1, "R2_selfcheck_sample", r, sample=k)
        job("repro", 1, "M_alce", r)
        if r["modality"] == "E2":
            job("repro", 1, "M_volgpt", r)
    p_narr = {}                                                # seed-1 proposed narratives (S5) of the CAL and E units
    for line in open(os.path.join(S.S5_DER, "narr", "gemma_q8.jsonl")):
        n = json.loads(line)
        if n["system"] == "P" and n.get("seed", 1) == 1:
            p_narr[n["inst_id"]] = n["job_id"]
    for r in inst.values():
        roles = set(r["roles"])
        if r["variant"] == "clean" and r["facts"] and ({"CAL", "E"} & roles) and r["inst_id"] in p_narr:
            job("repro", 2, "M_conf", r, of=p_narr[r["inst_id"]])
    with open(os.path.join(S6_DER, "jobs.jsonl"), "w") as fh:
        for j in sorted(jobs, key=lambda j: (j["group"], j["prio"], j["job_id"])):
            fh.write(json.dumps(j) + "\n")
    from collections import Counter
    print(json.dumps({"jobs": len(jobs), "by_group_system": Counter(f"{j['group']}|{j['system']}" for j in jobs)}, indent=1))


def run(group, minutes):
    """Runs the pending jobs of one group with N_SLOTS worker threads (as s5_narrate.run, S6 paths)."""
    os.makedirs(NARR6, exist_ok=True)
    out_path = os.path.join(NARR6, f"{group}.jsonl")
    done = set()
    if os.path.exists(out_path):
        for line in open(out_path):
            try:
                done.add(json.loads(line)["job_id"])
            except Exception:
                pass
    jobs = [json.loads(l) for l in open(os.path.join(S6_DER, "jobs.jsonl"))]
    todo = sorted([j for j in jobs if j["group"] == group and j["job_id"] not in done], key=lambda j: (j["prio"], j["job_id"]))
    print(utc_now(), group, "pending", len(todo), "done", len(done), flush=True)
    if not todo:
        return
    inst = load_inst()
    fnd = json.load(open(os.path.join(S.S5_DER, "findings.json")))
    kb = A.load_stix()
    retr = SN.Retriever(kb)
    gguf = C.GGUF[MODEL[group]]
    msha = N.model_digest(gguf)
    srv = SN.SlotServer(gguf, 8170, S.N_SLOTS, log_path=os.path.join(S6_LOGS, f"server_{group}.log")).start()
    print(utc_now(), "server ready", round(srv.load_s, 1), "s", flush=True)
    lock, q = threading.Lock(), queue.Queue()
    for j in todo:
        q.put(j)
    deadline = time.time() + 60 * minutes
    stats = {"done": 0, "errors": 0}
    fh = open(out_path, "a")

    def work():
        while time.time() < deadline:
            try:
                j = q.get_nowait()
            except queue.Empty:
                return
            try:
                res = do_job6(j, srv, inst, fnd, kb, retr, msha)
                with lock:
                    fh.write(json.dumps(res) + "\n")
                    fh.flush()
                    stats["done"] += 1
                    if stats["done"] % 20 == 0:
                        print(utc_now(), group, "done", stats["done"], "of", len(todo), flush=True)
            except Exception as e:
                with lock:
                    stats["errors"] += 1
                    print(utc_now(), "ERROR", j["job_id"], repr(e), flush=True)
    th = [threading.Thread(target=work) for _ in range(S.N_SLOTS)]
    t0 = time.perf_counter()
    for t in th:
        t.start()
    for t in th:
        t.join()
    fh.close()
    srv.stop()
    print(utc_now(), group, "finished batch", stats, "wall_s", round(time.perf_counter() - t0, 1), flush=True)


# ------------------------------------------------------------------------------------------ M_alce (ALCE-style)
ALCE_INST = ("Instruction: Write an accurate, engaging, and concise answer for the given question using only the provided search "
             "results (some of which might be irrelevant) and cite them properly. Use an unbiased and journalistic tone. Always cite "
             "for any factual claim. When citing several search results, use [1][2][3]. Cite at least one document and at most three "
             "documents in each sentence. If multiple documents support the sentence, only cite a minimum sufficient subset of the "
             "documents.")                                    # ALCE default instruction (prompts/asqa_default.json), verbatim
ALCE_Q = "What did the malware do on this host, according to the forensic evidence of incident {unit_id} ({modality}, {date})?"
ALCE_DOC = "Document [{ID}](Title: {T}): {P}"                 # ALCE doc_prompt, verbatim


def fact_passage(f):
    """A fact as a plain-language passage (the information of the T2 fact line, without its identifier)."""
    if f["kind"] in ("gap", "tamper"):
        return G.fact_sentence(f).rsplit(" [", 1)[0] + "."
    when = f" in the window starting {str(f['window'])[11:16]}" if f["modality"] == "E1" and str(f["window"])[:2] == "20" else ""
    if f["direction"] == "string":
        return f"{G.describe(f)} was recorded{when}: {str(f['value'])[:200]}"
    q = f["q"]
    where = (f", {G.pct_word(f)} of {G.ref_of(f)} (quantile {q:.3f})" if f["direction"] in ("above", "below")
             else f", within the usual range of {G.ref_of(f)} (quantile {q:.3f})" if q is not None else "")
    return f"{G.describe(f)} was {f['value']}{when}{where}."


def finding_passage(fd, kb):
    if fd["type"] == "detection":
        return f"The detection model classified the record as {fd['value']} with probability {fd['p']:.2f}."
    if fd["type"] == "technique":
        return (f"The technique model found the evidence consistent with {fd['value']} {kb.get(fd['value'], {}).get('name', '')} "
                f"with probability {fd['p']:.2f}.")
    if fd["type"] == "timeline":
        return f"The timeline model placed the activity in the interval {fd['value']} with probability {fd['p']:.2f}."
    return f"The {fd['type']} model assigned the {fd['value']} {fd['type']} with probability {fd['p']:.2f}."


def alce_prompt(srv, r, fd, attack_ids, kb):
    """ALCE VANILLA prompt; documents = the facts P sees (same budget and rank rule), the findings, the ATT&CK passages."""
    budget = C.FACT_TOKENS
    while True:
        fs, _ = SN.budget_facts(r["facts"], srv, "00000000", budget, True)
        docs, cmap = [], {}
        for f in fs:
            docs.append((f["artefact"], fact_passage(f)))
            cmap[len(docs)] = ("F", f["fact_id"])
        for y, d in sorted(fd.items()):
            docs.append((f"{d['type']} finding", finding_passage(d, kb)))
            cmap[len(docs)] = ("Y", y)
        for t in attack_ids:
            docs.append((f"{t} {kb[t]['name']}", P.attack_text(kb[t]["description"], 300)))
            cmap[len(docs)] = ("A", t)
        dtext = "\n".join(ALCE_DOC.format(ID=i + 1, T=t, P=p) for i, (t, p) in enumerate(docs))
        user = (f"{ALCE_INST}\n\nQuestion: " + ALCE_Q.format(unit_id=r["unit_id"], modality=r["modality"], date=SN.prompt_date(r))
                + f"\n\n{dtext}\nAnswer:")
        prompt = srv.chat_prompt([{"role": "user", "content": user}])
        ntok = srv.n_tokens(prompt)
        if ntok <= C.PROMPT_TOKENS_MAX or budget <= 200:
            break
        budget -= 100
    return {"prompt": prompt, "prompt_tokens": ntok, "prompt_sha256": N.sha(prompt), "doc_map": {str(k): v for k, v in cmap.items()},
            "facts_in_prompt": [f["fact_id"] for f in fs], "fact_budget": budget}


# ------------------------------------------------------------------------------------------ M_volgpt (volGPT-style)
VOL_KEYS = {
    "pslist.nproc": "number of processes in the process list", "pslist.nppid": "number of distinct parent processes",
    "pslist.avg_threads": "average number of threads per process", "pslist.avg_handlers": "average number of handles per process",
    "dlllist.ndlls": "total number of loaded DLLs", "dlllist.avg_dlls_per_proc": "average number of DLLs per process",
    "handles.nhandles": "total number of open handles", "handles.avg_handles_per_proc": "average number of handles per process",
    "handles.ndesktop": "number of desktop handles", "handles.ndirectory": "number of directory handles",
    "handles.nevent": "number of event handles", "handles.nfile": "number of file handles", "handles.nkey": "number of registry key handles",
    "handles.nmutant": "number of mutex (mutant) handles", "handles.nsection": "number of section handles",
    "handles.nsemaphore": "number of semaphore handles", "handles.nthread": "number of thread handles", "handles.ntimer": "number of timer handles",
    "ldrmodules.not_in_load": "modules missing from the PEB load-order list (possibly unlinked)",
    "ldrmodules.not_in_init": "modules missing from the PEB initialisation-order list",
    "ldrmodules.not_in_mem": "modules missing from the PEB memory-order list",
    "ldrmodules.not_in_load_avg": "share of modules missing from the load-order list",
    "ldrmodules.not_in_init_avg": "share of modules missing from the initialisation-order list",
    "ldrmodules.not_in_mem_avg": "share of modules missing from the memory-order list",
    "malfind.ninjections": "memory regions that malfind flags as possible injected code",
    "malfind.uniqueInjections": "processes with at least one malfind region", "malfind.commitCharge": "committed pages of the malfind regions",
    "malfind.protection": "malfind regions with execute-and-write protection",
    "modules.nmodules": "number of loaded kernel modules",
    "psxview.not_in_pslist": "processes missing from the process list (possibly hidden)",
    "psxview.not_in_eprocess_pool": "processes missing from the EPROCESS pool scan",
    "psxview.not_in_ethread_pool": "processes missing from the ETHREAD pool scan",
    "psxview.not_in_csrss_handles": "processes missing from the csrss handle table",
    "psxview.not_in_deskthrd": "processes missing from the desktop thread list",
    "psxview.not_in_eprocess_pool_false_avg": "share of processes missing from the EPROCESS pool scan",
    "psxview.not_in_ethread_pool_false_avg": "share of processes missing from the ETHREAD pool scan",
    "psxview.not_in_csrss_handles_false_avg": "share of processes missing from the csrss handle table",
    "psxview.not_in_deskthrd_false_avg": "share of processes missing from the desktop thread list",
    "psxview.not_in_session_false_avg": "share of processes missing from the session list",
    "svcscan.nservices": "number of services", "svcscan.nactive": "number of running services",
    "svcscan.kernel_drivers": "number of kernel-driver services", "svcscan.process_services": "number of own-process services",
    "svcscan.shared_process_services": "number of shared-process services",
    "callbacks.ncallbacks": "number of kernel callbacks", "callbacks.nanonymous": "kernel callbacks without an owning module (anonymous)",
}
VOL_SYSTEM = """You are a cyber investigator. Your task is triage in memory forensics: decide whether a Windows memory image
shows malware activity and explain the evidence for your judgement.
You receive the output of Volatility plugins for one memory image as JSON key-value pairs. The meaning of each key is
listed under "Keys".
Judge the image with these rules:
1. Memory regions that malfind flags as possible injected code are suspicious.
2. Processes or modules missing from one of the process or module lists (psxview, ldrmodules) may be hidden and are suspicious.
3. Kernel callbacks without an owning module (anonymous callbacks) are suspicious.
4. Ordinary counts of processes, threads, handles, DLLs and services are not suspicious by themselves.
Answer in this format:
Verdict: malicious or benign
Indicators: one line per suspicious key, written as plugin.key = value: reason
Summary: two to four sentences on what the malware did in this memory image."""
VOL_USER = """Keys:
{keys}

Volatility output:
{json}"""


def volgpt_prompt(srv, r):
    """volGPT-style prompt over the observed values of the facts (the R1 input), grouped by plugin as JSON."""
    obs = [f for f in r["facts"] if f["kind"] == "observed" and f["direction"] != "string"]
    by = {}
    for f in obs:
        g, k = f["artefact"].split(".", 1)
        by.setdefault(g, {})[k] = f["value"]
    keys = "\n".join(f"{a}: {VOL_KEYS.get(a, a.split('.', 1)[1].replace('_', ' '))}" for a in sorted({f["artefact"] for f in obs}))
    user = VOL_USER.format(keys=keys, json=json.dumps(by, indent=1))
    prompt = srv.chat_prompt([{"role": "system", "content": VOL_SYSTEM}, {"role": "user", "content": user}])
    return {"prompt": prompt, "prompt_tokens": srv.n_tokens(prompt), "prompt_sha256": N.sha(prompt)}


# ------------------------------------------------------------------------------------------ M_conf (conformal factuality)
CONF_INST = """Below are the evidence of one incident and the claims of a forensic narrative written from it.
For each claim, give a confidence score between 0 and 1. The confidence score should represent your confidence in the
claim, where 1 is for claims that the evidence states plainly and 0 is for claims that the evidence does not support at all.
Answer with one line per claim in the form "number: score" and nothing else."""


def conf_prompt(srv, r, fd, attack_ids, kb, claims):
    nonce = "0000c0f0"
    budget = C.FACT_TOKENS
    while True:
        fs, _ = SN.budget_facts(r["facts"], srv, nonce, budget, True)
        block = TPL.T2_USER.format(unit_id=r["unit_id"], modalities=r["modality"].replace("+", ", "), date=SN.prompt_date(r),
                                   fact_lines="\n".join(SN.fact_line(f, nonce, True) for f in fs),
                                   finding_lines="\n".join(N.finding_lines(fd)),
                                   attack_lines="\n".join(N.attack_lines(attack_ids, kb))).rsplit("\n", 1)[0]
        user = CONF_INST + "\n\n" + block + "\n\nClaims:\n" + "\n".join(f"{i + 1}. {c}" for i, c in enumerate(claims))
        prompt = srv.chat_prompt([{"role": "user", "content": user}])
        ntok = srv.n_tokens(prompt)
        if ntok <= C.PROMPT_TOKENS_MAX + 300 or budget <= 200:
            break
        budget -= 100
    return {"prompt": prompt, "prompt_tokens": ntok, "prompt_sha256": N.sha(prompt), "fact_budget": budget}


P_NARR = {}


def p_text(job_id):
    if not P_NARR:
        for line in open(os.path.join(S.S5_DER, "narr", "gemma_q8.jsonl")):
            n = json.loads(line)
            if n["system"] == "P" and n.get("seed", 1) == 1:
                P_NARR[n["job_id"]] = n["text"]
    return P_NARR[job_id]


def do_job6(j, srv, inst, fnd, kb, retr, msha):
    """S5 systems are built by the S5 job code unchanged (same prompt, same sampling settings); the reproductions by the
    prompt builders above, greedy, at most 300 new tokens (S5 setting)."""
    if j["system"] == "R2_selfcheck_sample":
        return SN.do_job(j, srv, inst, fnd, kb, retr, {}, msha)
    r = inst[j["inst_id"]]
    fd = fnd["1"].get(r["inst_id"], {}).get("findings", {})
    meta = {}
    if j["system"] == "M_alce":
        pr = alce_prompt(srv, r, fd, retr(r["facts"], fd), kb)
        meta = {"doc_map": pr["doc_map"], "facts_in_prompt": pr["facts_in_prompt"], "fact_budget": pr["fact_budget"]}
        g = srv.complete(pr["prompt"])
    elif j["system"] == "M_volgpt":
        pr = volgpt_prompt(srv, r)
        g = srv.complete(pr["prompt"])
    elif j["system"] == "M_conf":
        claims = [c.text for c in P.split_claims(p_text(j["of"]))[:12]]
        pr = conf_prompt(srv, r, fd, retr(r["facts"], fd), kb, claims)
        meta = {"of": j["of"], "n_claims": len(claims), "fact_budget": pr["fact_budget"]}
        g = srv.complete(pr["prompt"], n_predict=160)
    else:
        raise ValueError(j["system"])
    return {"job_id": j["job_id"], "system": j["system"], "inst_id": r["inst_id"], "unit_id": r["unit_id"], "seed": 1,
            "modality": r["modality"], "slice": r["slice"], "variant": r["variant"], "group": j["group"], "model_sha256": msha,
            "n_slots": S.N_SLOTS, "server_cmd": " ".join(os.path.basename(x) if x.endswith(".gguf") else x for x in srv.cmd),
            "text": g["text"], "prompt_tokens": pr["prompt_tokens"], "prompt_sha256": pr["prompt_sha256"], "utc": utc_now(), **meta,
            **{k: g[k] for k in ("wall_s", "prompt_n", "prompt_ms", "prefill_tok_s", "gen_n", "gen_ms", "decode_tok_s", "stop_type", "truncated")}}


if __name__ == "__main__":
    if sys.argv[1] == "jobs":
        build_jobs()
    elif sys.argv[1] == "run":
        run(sys.argv[2], float(sys.argv[3]) if len(sys.argv) > 3 else 110.0)
