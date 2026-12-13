# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S5 throughput check: llama-server with one slot against four parallel slots (continuous batching) on
real proposed-system prompts from the dry run. Records wall time, tokens and whether the greedy outputs
are identical. Usage: python -I s5_bench_slots.py [n_prompts]"""
import json, os, sys, time, threading, subprocess, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_kb as A
import config as C
import narrate as N
import s2proto as P
from common import utc_now, write_json

DER = os.path.join(C.DERIVED, "dryrun")
OUT = os.path.join(C.OUT, "s5")


class MultiSlotServer(N.LlamaServer):
    """llama-server with n parallel slots; the context is n x 2,048 so each slot keeps 2,048 tokens."""

    def __init__(self, gguf, port, n_slots, threads=4, log_path=None):
        super().__init__(gguf, port=port, ctx=C.CTX_TOKENS * n_slots, threads=threads, log_path=log_path)
        self.n_slots = n_slots

    def start(self, timeout=600):
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        cmd = [os.path.join(C.LLAMA_BIN, "llama-server"), "-m", self.gguf, "-c", str(self.ctx), "-t", str(self.threads),
               "-np", str(self.n_slots), "--host", "127.0.0.1", "--port", str(self.port), "--no-webui", "--seed", str(C.SEED)]
        t0 = time.perf_counter()
        self.log = open(self.log_path, "w")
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
                raise RuntimeError("llama-server exited")
        raise TimeoutError


SLOTS = tuple(int(x) for x in os.environ.get("S5_SLOTS", "2,4").split(","))


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    fin = json.load(open(os.path.join(DER, "findings_narration.json")))
    facts = {}
    for line in open(os.path.join(DER, "facts_subset.jsonl")):
        f = json.loads(line)
        facts.setdefault(f["unit_id"], []).append(f)
    kb = A.load_stix()
    ids = sorted(kb)
    bm = P.BM25([f"{kb[t]['name']}. {kb[t]['description']}" for t in ids])
    units = sorted(fin, key=lambda u: (fin[u]["split"], fin[u]["modality"], u))
    sel = [u for u in units if fin[u]["split"] == "test"][:n]
    gguf = C.GGUF["gemma4-e2b-q8_0"]
    R = {"started_utc": utc_now(), "units": sel}
    srv = MultiSlotServer(gguf, 8095, 1, log_path=os.path.join(C.LOGS, "s5", "bench_np1.log")).start()
    prompts = []
    for u in sel:
        techs = [fd["value"] for fd in fin[u]["findings"].values() if fd["type"] == "technique"]
        q = " ".join(P.fact_text(f) for f in facts[u][:15])
        pr = N.build_p_prompt(srv, u, fin[u]["modality"], "unknown", facts[u], fin[u]["findings"],
                              P.retrieve(techs, q, bm, ids, r=3), kb, nonce="5a5a5a5a")
        prompts.append(pr)
    t0 = time.perf_counter()
    single = [srv.complete(p["prompt"], grammar=p["grammar"]) for p in prompts]
    R["np1"] = {"wall_s": round(time.perf_counter() - t0, 2), "gen_tokens": sum(s["gen_n"] for s in single),
                "per_request_wall_s": [s["wall_s"] for s in single]}
    srv.stop()
    for slots in SLOTS:
        srv = MultiSlotServer(gguf, 8096, slots, log_path=os.path.join(C.LOGS, "s5", f"bench_np{slots}.log")).start()
        res = [None] * len(prompts)
        lock = threading.Semaphore(slots)

        def work(i):
            with lock:
                res[i] = srv.complete(prompts[i]["prompt"], grammar=prompts[i]["grammar"])
        t0 = time.perf_counter()
        th = [threading.Thread(target=work, args=(i,)) for i in range(len(prompts))]
        [t.start() for t in th]
        [t.join() for t in th]
        R[f"np{slots}"] = {"wall_s": round(time.perf_counter() - t0, 2), "gen_tokens": sum(s["gen_n"] for s in res),
                           "per_request_wall_s": [s["wall_s"] for s in res],
                           "identical_to_np1": [a["text"] == b["text"] for a, b in zip(single, res)],
                           "decode_tok_s_mean": round(sum(s["decode_tok_s"] for s in res) / len(res), 2)}
        srv.stop()
    R["np1"]["decode_tok_s_mean"] = round(sum(s["decode_tok_s"] for s in single) / len(single), 2)
    R["finished_utc"] = utc_now()
    write_json(os.path.join(OUT, "bench_slots%s.json" % os.environ.get("S5_TAG", "")), R)
    print(json.dumps(R, indent=1))


if __name__ == "__main__":
    main()
