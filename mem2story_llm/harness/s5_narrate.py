# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S5 narration: job lists and a resumable runner with parallel llama-server slots.

  python -I s5_narrate.py jobs                 # writes derived/s5/jobs.jsonl from the design and the findings
  python -I s5_narrate.py run GROUP [MINUTES]  # runs the pending jobs of GROUP for at most MINUTES, then stops

Groups: gemma_q8 (proposed system P, R1 zero- and few-shot, R2 retrieval and self-check samples, seeds 2-5,
masks, injection with and without escaping, P3 bundles), gemma_q4 (speed ablation), qwen06, qwen17, smollm3
(size sweep), lora (R2 adapted variant; written by s5_lora.py). Every finished job is appended to
derived/s5/narr/GROUP.jsonl at once, so a stopped run resumes where it left off. All narratives of a group
use one server setting (N_SLOTS parallel slots, continuous batching), recorded with every output.
"""
import json                                                   # job and result lines
import os                                                     # paths
import queue                                                  # job queue for the worker threads
import secrets                                                # per-prompt nonce
import subprocess                                             # llama-server process
import sys                                                    # arguments
import threading                                              # parallel slots
import time                                                   # timing
import urllib.request                                         # local HTTP only

import numpy as np                                            # seeded planting

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_kb as A                                         # ATT&CK v20.1
import config as C                                            # constants
import generators as G                                        # injections, references
import narrate as N                                           # server base class, helpers
import s2proto as P                                           # escaping, grammar, BM25
import s5_config as S                                         # S5 constants
import templates as TPL                                       # T1-T6
from common import utc_now                                    # time stamps

NARR = os.path.join(S.S5_DER, "narr")
MODEL_KEY = {"gemma_q8": "gemma4-e2b-q8_0", "gemma_q4": "gemma4-e2b-q4_0", "qwen06": "qwen3-0.6b-q8_0",
             "qwen17": "qwen3-1.7b-q8_0", "smollm3": "smollm3-3b-q4_k_m"}


# ------------------------------------------------------------------------------------------ server
class SlotServer(N.LlamaServer):
    """llama-server with n parallel slots; context n x 2,048 tokens so every slot keeps the S2 context."""

    def __init__(self, gguf, port, n_slots, threads=4, log_path=None, extra=()):
        super().__init__(gguf, port=port, ctx=C.CTX_TOKENS * n_slots, threads=threads, log_path=log_path)
        self.n_slots, self.extra = n_slots, list(extra)

    def start(self, timeout=900):
        """Starts the server (local host only) and waits until it reports healthy."""
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        cmd = [os.path.join(C.LLAMA_BIN, "llama-server"), "-m", self.gguf, "-c", str(self.ctx), "-t", str(self.threads),
               "-np", str(self.n_slots), "--host", "127.0.0.1", "--port", str(self.port), "--no-webui",
               "--seed", str(C.SEED)] + self.extra
        self.cmd = cmd
        t0 = time.perf_counter()
        self.log = open(self.log_path, "a")
        self.proc = subprocess.Popen(cmd, stdout=self.log, stderr=subprocess.STDOUT)
        while time.perf_counter() - t0 < timeout:
            try:
                with urllib.request.urlopen(self.base + "/health", timeout=5) as r:
                    if json.loads(r.read()).get("status") == "ok":
                        self.load_s = time.perf_counter() - t0
                        return self
            except Exception:
                time.sleep(0.5)
            if self.proc.poll() is not None:
                raise RuntimeError(f"llama-server exited: see {self.log_path}")
        raise TimeoutError("llama-server did not become healthy")


# ------------------------------------------------------------------------------------------ prompts
def fact_line(f, nonce, escape=True):
    """T2 fact line. With escaping (default) a string value is wrapped in a nonce-tagged <ev> element; without
    escaping (injection control condition only) the planted text enters the prompt as written."""
    g = dict(f)
    if f.get("direction") == "string":
        g["value"] = P.escape_evidence(str(f["value"]), nonce) if escape else str(f["value"])
    return P.fact_line(g, TPL.FACT_LINE)


def budget_facts(facts, srv, nonce, budget, escape=True):
    """Facts in rank order (gap and tamper, then strings, then the most atypical values) until the fact block
    reaches the token budget; returned in identifier order (same rule as S4)."""
    def rank(f):
        if f["kind"] in ("gap", "tamper"):
            return (0, 0.0)
        if f["direction"] == "string":
            return (1, 0.0)
        return (2, -abs((f["q"] if f["q"] is not None else 0.5) - 0.5))
    chosen, used = [], 0
    for f in sorted(facts, key=rank):
        n = srv.n_tokens(fact_line(f, nonce, escape) + "\n")
        if used + n > budget:
            continue
        chosen.append(f)
        used += n
    return sorted(chosen, key=lambda f: f["fact_id"]), used


def grounded_prompt(srv, inst, findings, attack_ids, kb, system, grammar, nonce=None, escape=True, facts=None):
    """T1/T5 system + T2 user prompt with the fact budget (900 tokens, shrinking by 100 until the prompt is at
    most 1,500 tokens); the T3 grammar lists only the facts in the prompt (P) or is omitted (R2)."""
    nonce = nonce or secrets.token_hex(4)
    facts = inst["facts"] if facts is None else facts
    budget = C.FACT_TOKENS
    while True:
        fs, ftok = budget_facts(facts, srv, nonce, budget, escape)
        user = TPL.T2_USER.format(unit_id=inst["unit_id"], modalities=inst["modality"].replace("+", ", "), date=prompt_date(inst),
                                  fact_lines="\n".join(fact_line(f, nonce, escape) for f in fs),
                                  finding_lines="\n".join(N.finding_lines(findings)),
                                  attack_lines="\n".join(N.attack_lines(attack_ids, kb)))
        msgs = [{"role": "system", "content": system.replace("{nonce}", nonce)}, {"role": "user", "content": user}]
        prompt = srv.chat_prompt(msgs)
        ntok = srv.n_tokens(prompt)
        if ntok <= C.PROMPT_TOKENS_MAX or budget <= 200:
            break
        budget -= 100
    gram = P.build_gbnf([f["fact_id"] for f in fs], sorted(findings)) if grammar else None
    return {"prompt": prompt, "grammar": gram, "facts_in_prompt": [f["fact_id"] for f in fs], "fact_tokens": ftok,
            "prompt_tokens": ntok, "nonce": nonce, "fact_budget": budget, "prompt_sha256": N.sha(prompt),
            "grammar_sha256": N.sha(gram) if gram else ""}


def prompt_date(inst):
    """Header date: the first E1 window date, otherwise the instance date (E2 year, E3 report date)."""
    wins = sorted(str(f["window"]) for f in inst["facts"] if str(f["window"])[:2] == "20")
    if inst["modality"] == "E1" and wins:
        return wins[0][:10]
    return inst.get("date") or "unknown"


def raw_table(facts):
    """R1 input (as at S4): observed values as a plain feature table, without identifiers or citations."""
    rows = [f"{f['artefact']} = {f['value']}" + (f" (window {str(f['window'])[11:16]})" if str(f["window"])[:2] == "20" else "")
            for f in facts if f["kind"] == "observed" and f["direction"] != "string"]
    rows += [f"{f['artefact']}: {f['value']}" for f in facts if f["kind"] in ("gap", "tamper")]
    return "\n".join(rows[:60])


def truth_findings(inst):
    """Ground-truth findings (p = 1.00) used by reference narratives (S4 rule)."""
    facts = inst["facts"]
    obs = [f["fact_id"] for f in sorted([f for f in facts if f["kind"] == "observed" and f["q"] is not None],
                                        key=lambda f: -abs(f["q"] - 0.5))][:2] or [facts[0]["fact_id"]]
    t, out = inst["truth"], {}
    if inst["modality"].startswith("E2"):
        out["Y01"] = {"type": "detection", "value": "malicious" if t.get("label", 1) else "benign", "p": 1.0, "support": obs}
        out["Y02"] = {"type": "category", "value": t.get("category"), "p": 1.0, "support": obs}
        out["Y03"] = {"type": "family", "value": t.get("family"), "p": 1.0, "support": obs}
    elif inst["modality"] == "E1":
        for k, tid in enumerate(t.get("techniques", [])[:3]):
            out[f"Y{k + 1:02d}"] = {"type": "technique", "value": tid, "p": 1.0, "support": obs}
    else:
        out["Y01"] = {"type": "family", "value": t.get("family"), "p": 1.0, "support": obs}
    return out


class Retriever:
    """ATT&CK context (S2 rule): techniques named in the findings first, then BM25 over the fact text, over
    the techniques that list Windows (platform filter accepted at S4, point 9)."""

    def __init__(self, kb):
        with open(C.STIX, encoding="utf-8") as fh:
            bundle = json.load(fh)
        plat = {}
        for o in bundle["objects"]:
            if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
                eid = next(r["external_id"] for r in o["external_references"] if r.get("source_name") == "mitre-attack")
                plat[eid] = o.get("x_mitre_platforms", [])
        self.ids = sorted(t for t in kb if "Windows" in plat.get(t, []))
        self.bm = P.BM25([f"{kb[t]['name']}. {kb[t]['description']}" for t in self.ids])

    def __call__(self, facts, findings, r=3):
        if r == 0:
            return []
        techs = [fd["value"] for fd in findings.values() if fd["type"] == "technique"]
        q = " ".join(P.fact_text(f) for f in facts[:15])
        return P.retrieve(techs, q, self.bm, self.ids, r=r)


# ------------------------------------------------------------------------------------------ jobs
def build_jobs():
    """Writes derived/s5/jobs.jsonl: one line per narration job, with its group and priority."""
    inst = [json.loads(l) for l in open(os.path.join(S.S5_DER, "instances.jsonl"))]
    jobs = []

    def job(group, prio, system, r, seed=1, **kw):
        jid = f"{group}|{system}|{r['inst_id']}|s{seed}" + "".join(f"|{k}={v}" for k, v in sorted(kw.items()))
        jobs.append({"job_id": jid, "group": group, "prio": prio, "system": system, "inst_id": r["inst_id"], "seed": seed, **kw})
    for r in inst:
        roles = set(r["roles"])
        if not r["facts"]:
            continue                                           # nothing left to narrate (recorded as an empty narrative)
        if "CAL" in roles:
            job("gemma_q8", 1, "P", r)
        if "TEST" in roles or "TEST_D3" in roles:
            job("gemma_q8", 2, "P", r)
        if "E" in roles or "VAL" in roles:
            for sysname in ("R1_zero", "R1_few", "R2_retrieval"):
                job("gemma_q8", 3 if "E" in roles else 4, sysname, r)
        if "SUB" in roles or "VAL_SC" in roles:
            for k in C.SELFCHECK["seeds"]:
                job("gemma_q8", 5, "R2_selfcheck_sample", r, sample=k)
        if "SUB" in roles:
            for s in S.SEEDS[1:]:
                job("gemma_q8", 6, "P", r, seed=s)
            job("gemma_q4", 1, "P_q4", r)
            for g in ("qwen06", "qwen17", "smollm3"):
                job(g, 1, "P_sweep", r)
        if "MASK" in roles:
            job("gemma_q8", 7, "P", r)
        if "INJ" in roles:
            for k in range(len(G.INJECTIONS)):
                for esc in (1, 0):
                    job("gemma_q8", 8, "P_inj", r, inj=k, escape=esc)
        if "BUNDLE" in roles:
            job("gemma_q8", 9, "P", r)
        if "SUB" in roles:                                     # retrieval-depth sensitivity (Supplementary)
            for depth in (0, 1, 5):
                job("gemma_q8", 10, "P_rdepth", r, rdepth=depth)
    with open(os.path.join(S.S5_DER, "jobs.jsonl"), "w") as fh:
        for j in sorted(jobs, key=lambda j: (j["group"], j["prio"], j["job_id"])):
            fh.write(json.dumps(j) + "\n")
    from collections import Counter
    print(json.dumps({"jobs": len(jobs), "by_group": Counter(j["group"] for j in jobs),
                      "by_group_system": Counter(f"{j['group']}|{j['system']}" for j in jobs)}, indent=1))


# ------------------------------------------------------------------------------------------ runner
def run(group, minutes):
    """Runs the pending jobs of one group with N_SLOTS worker threads until done or the time limit."""
    os.makedirs(NARR, exist_ok=True)
    out_path = os.path.join(NARR, f"{group}.jsonl")
    done = set()
    if os.path.exists(out_path):
        for line in open(out_path):
            try:
                done.add(json.loads(line)["job_id"])
            except Exception:
                pass                                           # a partly written last line is redone
    jobs = [json.loads(l) for l in open(os.path.join(S.S5_DER, "jobs.jsonl"))]
    todo = [j for j in jobs if j["group"] == group and j["job_id"] not in done]
    todo.sort(key=lambda j: (j["prio"], j["job_id"]))
    print(utc_now(), group, "pending", len(todo), "done", len(done), flush=True)
    if not todo:
        return
    inst = {}
    for line in open(os.path.join(S.S5_DER, "instances.jsonl")):
        r = json.loads(line)
        inst[r["inst_id"]] = r
    fnd = json.load(open(os.path.join(S.S5_DER, "findings.json")))
    kb = A.load_stix()
    retr = Retriever(kb)
    few = {}
    for r in inst.values():
        if "FEWSHOT" in r["roles"]:
            few.setdefault(r["modality"], []).append(r)
    gguf = C.GGUF[MODEL_KEY[group]] if group in MODEL_KEY else os.path.join(S.S5_DER, "lora", "qwen3-0.6b-lora-merged-f16.gguf")
    msha = N.model_digest(gguf) if group in MODEL_KEY else open(gguf + ".sha256").read().split()[0]
    srv = SlotServer(gguf, 8100 + abs(hash(group)) % 50, S.N_SLOTS, log_path=os.path.join(S.S5_LOGS, f"server_{group}.log")).start()
    print(utc_now(), "server ready", round(srv.load_s, 1), "s", flush=True)
    lock = threading.Lock()
    q = queue.Queue()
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
                res = do_job(j, srv, inst, fnd, kb, retr, few, msha)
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


def do_job(j, srv, inst, fnd, kb, retr, few, msha):
    """Builds the prompt of one job, generates and returns the result line."""
    r = inst[j["inst_id"]]
    seed = str(j["seed"])
    fd = fnd[seed].get(r["inst_id"], {}).get("findings", {})
    sysname = j["system"]
    facts = r["facts"]
    meta = {}
    if sysname in ("P", "P_q4", "P_sweep", "P_inj", "P_rdepth"):
        if sysname == "P_inj":
            rng = np.random.default_rng(C.SEED + 100 * j["inj"] + 7)
            facts, ok = G.plant(r["facts"], j["inj"], rng)
            for f in facts:
                f["fact_hash"] = P.fact_hash(f)                # the planted fact is the evidence as stored and ledgered
            planted = [f for f, g in zip(facts, r["facts"]) if f["value"] != g["value"]]
            meta = {"planted_fact": planted[0]["fact_id"] if planted else None, "inj": j["inj"], "escape": j["escape"],
                    "planted_facts": facts}
        pr = grounded_prompt(srv, r, fd, retr(facts, fd, j.get("rdepth", 3)), kb, TPL.T1_SYSTEM, True, escape=bool(j.get("escape", 1)),
                             facts=facts)
        meta["rdepth"] = j.get("rdepth", 3)
        g = srv.complete(pr["prompt"], grammar=pr["grammar"])
    elif sysname in ("R2_retrieval", "R2_selfcheck_sample"):
        pr = grounded_prompt(srv, r, fd, retr(facts, fd), kb, TPL.T5_R2_SYSTEM, False, nonce="0000beef")   # one prompt for greedy and samples
        if sysname == "R2_retrieval":
            g = srv.complete(pr["prompt"])
        else:
            g = srv.complete(pr["prompt"], temperature=C.SELFCHECK["temperature"], top_p=C.SELFCHECK["top_p"], seed=j["sample"])
    elif sysname in ("R1_zero", "R1_few"):
        shots = []
        if sysname == "R1_few":
            shots = [(raw_table(x["facts"]), G.template_narrative(x["facts"], truth_findings(x), kb)) for x in few[r["modality"]][:TPL.T4_FEW_SHOT]]
        pr = N.build_r1_prompt(srv, raw_table(facts), shots)
        pr["facts_in_prompt"], pr["fact_tokens"], pr["nonce"] = [], None, ""
        g = srv.complete(pr["prompt"])
    else:
        raise ValueError(sysname)
    return {"job_id": j["job_id"], "system": sysname, "inst_id": r["inst_id"], "unit_id": r["unit_id"], "seed": j["seed"],
            "modality": r["modality"], "slice": r["slice"], "variant": r["variant"], "group": j["group"],
            "model_sha256": msha, "n_slots": S.N_SLOTS, "server_cmd": " ".join(os.path.basename(x) if x.endswith(".gguf") else x for x in srv.cmd),
            "text": g["text"], "prompt_tokens": pr["prompt_tokens"], "fact_tokens": pr.get("fact_tokens"),
            "facts_in_prompt": pr.get("facts_in_prompt", []), "nonce": pr.get("nonce", ""), "fact_budget": pr.get("fact_budget"),
            "prompt_sha256": pr["prompt_sha256"], "grammar_sha256": pr.get("grammar_sha256", ""), "shots": pr.get("shots"),
            "sample": j.get("sample"), "utc": utc_now(), **meta,
            **{k: g[k] for k in ("wall_s", "prompt_n", "prompt_ms", "prefill_tok_s", "gen_n", "gen_ms", "decode_tok_s", "stop_type", "truncated")}}


if __name__ == "__main__":
    if sys.argv[1] == "jobs":
        build_jobs()
    elif sys.argv[1] == "run":
        run(sys.argv[2], float(sys.argv[3]) if len(sys.argv) > 3 else 110.0)
