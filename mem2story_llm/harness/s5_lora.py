# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S5 LoRA variant of R2 and the memorisation tests (S3 equation 22).

  python -I s5_lora.py train      # LoRA on Qwen3-0.6B (rank 8, alpha 16, dropout 0.05; q, k, v, o; 2 epochs;
                                  # lr 2e-4) from training-period reference narratives (members only); merge;
                                  # membership-inference losses of members and held-out non-members under the
                                  # base and the adapted model; GGUF export of the merged model (F16)
  python -I s5_lora.py generate   # greedy generations (<= 300 tokens) of the base and adapted models for
                                  # members and non-members (verbatim reproduction), and the R2-LoRA narratives
                                  # of the evaluation units (E) and the validation units (VAL), via llama-server
Members and non-members are drawn from the training period only (s5_setup.py); no test unit is ever used.
"""
import hashlib                                                # digests
import json                                                   # outputs
import os                                                     # paths
import shutil                                                 # tokenizer files
import subprocess                                             # GGUF export
import sys                                                    # arguments
import threading                                              # parallel requests
import time                                                   # timing

import numpy as np                                            # arrays

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack_kb as A                                         # ATT&CK
import config as C                                            # constants
import generators as G                                        # reference narratives
import narrate as N                                           # finding and ATT&CK lines
import s2proto as P                                           # fact lines
import s5_config as S                                         # S5 constants
import s5_narrate as SN                                       # retriever, truth findings, server
import templates as TPL                                       # T1, T2
from common import peak_rss_gb, stage, utc_now, write_json    # helpers

LORA_DIR = os.path.join(S.S5_DER, "lora")
CONVERT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools_s5", "convert_gguf.py")
LLAMA_SRC = os.path.join(C.ROOT, "build", "llama.cpp")


def rank_facts(facts, k=25):
    """First k facts by the S4 rank (gap and tamper, strings, most atypical values), in identifier order."""
    def rank(f):
        if f["kind"] in ("gap", "tamper"):
            return (0, 0.0)
        if f["direction"] == "string":
            return (1, 0.0)
        return (2, -abs((f["q"] if f["q"] is not None else 0.5) - 0.5))
    return sorted(sorted(facts, key=rank)[:k], key=lambda f: f["fact_id"])


def messages(inst, findings, retr, kb):
    """T1 system + T2 user for the LoRA variant: 25 ranked facts (escaped strings), findings, ATT&CK passages."""
    nonce = "00000000"
    fs = rank_facts(inst["facts"])
    user = TPL.T2_USER.format(unit_id=inst["unit_id"], modalities=inst["modality"], date=SN.prompt_date(inst),
                              fact_lines="\n".join(SN.fact_line(f, nonce) for f in fs),
                              finding_lines="\n".join(N.finding_lines(findings)),
                              attack_lines="\n".join(N.attack_lines(retr(inst["facts"], findings), kb)))
    return [{"role": "system", "content": TPL.T1_SYSTEM.replace("{nonce}", nonce)}, {"role": "user", "content": user}]


def load_sets():
    """Instances, seed-1 findings, members, non-members and the units narrated by R2-LoRA."""
    inst = {json.loads(l)["inst_id"]: json.loads(l) for l in open(os.path.join(S.S5_DER, "instances.jsonl"))}
    fnd = json.load(open(os.path.join(S.S5_DER, "findings.json")))["1"]
    mem = sorted(i for i, r in inst.items() if "LORA_MEMBER" in r["roles"])
    non = sorted(i for i, r in inst.items() if "LORA_NONMEMBER" in r["roles"])
    narr = sorted(i for i, r in inst.items() if ("E" in r["roles"] or "VAL" in r["roles"]) and r["facts"])
    return inst, fnd, mem, non, narr


def train():
    """LoRA training on member references, membership-inference losses, merge and GGUF export."""
    import torch
    from peft import LoraConfig, get_peft_model
    from transformers import AutoModelForCausalLM, AutoTokenizer
    os.makedirs(LORA_DIR, exist_ok=True)
    torch.manual_seed(C.SEED)
    torch.set_num_threads(4)
    inst, fnd, mem, non, _ = load_sets()
    kb = A.load_stix()
    retr = SN.Retriever(kb)
    tok = AutoTokenizer.from_pretrained(C.QWEN_HF)

    def example(i):
        r = inst[i]
        msgs = messages(r, fnd.get(i, {}).get("findings", {}), retr, kb)
        prompt = tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True, enable_thinking=False)
        ref = G.template_narrative(r["facts"], SN.truth_findings(r), kb)
        return prompt, ref
    exs = {i: example(i) for i in mem + non}
    R = {"started_utc": utc_now(), "members": len(mem), "non_members": len(non), "settings": C.LORA,
         "batch": "1 with gradient accumulation 2", "max_len": 1536}

    def ids_of(p, r):
        ip = tok(p, add_special_tokens=False)["input_ids"]
        ir = tok(r + (tok.eos_token or ""), add_special_tokens=False)["input_ids"]
        ids = (ip + ir)[-1536:]
        return ids, min(len(ir), len(ids) - 1)

    @torch.inference_mode()
    def losses(model, keys):
        """Mean token loss of each reference (narrative tokens only) under a model."""
        model.eval()
        out = {}
        for i in keys:
            ids, k = ids_of(*exs[i])
            x = torch.tensor([ids])
            lg = model(input_ids=x, logits_to_keep=k + 1).logits[:, :-1, :].float()
            out[i] = float(torch.nn.functional.cross_entropy(lg.reshape(-1, lg.size(-1)), x[:, -k:].reshape(-1)))
        return out
    with stage("s5.lora_base_losses") as st:
        base = AutoModelForCausalLM.from_pretrained(C.QWEN_HF, dtype=torch.float32)
        L_base = losses(base, mem + non)
        del base
        st["examples"] = len(L_base)
    with stage("s5.lora_train") as st:
        lm = AutoModelForCausalLM.from_pretrained(C.QWEN_HF, dtype=torch.float32)
        cfg = LoraConfig(r=C.LORA["r"], lora_alpha=C.LORA["alpha"], lora_dropout=C.LORA["dropout"],
                         target_modules=C.LORA["targets"], task_type="CAUSAL_LM")
        lm.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
        lm.config.use_cache = False
        lm = get_peft_model(lm, cfg)
        opt = torch.optim.AdamW([p for p in lm.parameters() if p.requires_grad], lr=C.LORA["lr"])
        rng = np.random.default_rng(C.SEED)
        log, t0 = [], time.perf_counter()
        step = 0
        for ep in range(C.LORA["epochs"]):
            lm.train()
            order = [mem[k] for k in rng.permutation(len(mem))]
            for n_, i in enumerate(order):
                ids, k = ids_of(*exs[i])
                x = torch.tensor([ids])
                ts = time.perf_counter()
                lg = lm(input_ids=x, logits_to_keep=k + 1).logits[:, :-1, :].float()
                loss = torch.nn.functional.cross_entropy(lg.reshape(-1, lg.size(-1)), x[:, -k:].reshape(-1)) / 2
                loss.backward()
                if n_ % 2 == 1 or n_ == len(order) - 1:
                    opt.step()
                    opt.zero_grad()
                    step += 1
                log.append({"epoch": ep + 1, "example": n_, "tokens": len(ids), "loss": round(float(loss) * 2, 4),
                            "seconds": round(time.perf_counter() - ts, 2)})
        R["train"] = {"wall_s": round(time.perf_counter() - t0, 1), "optimizer_steps": step, "examples_seen": len(log),
                      "seconds_per_example_mean": round(float(np.mean([x["seconds"] for x in log])), 2),
                      "loss_first_epoch_mean": round(float(np.mean([x["loss"] for x in log if x["epoch"] == 1])), 4),
                      "loss_last_epoch_mean": round(float(np.mean([x["loss"] for x in log if x["epoch"] == C.LORA["epochs"]])), 4),
                      "trainable_params": int(sum(p.numel() for p in lm.parameters() if p.requires_grad)),
                      "peak_rss_gb": peak_rss_gb()}
        lm.save_pretrained(os.path.join(LORA_DIR, "adapter"))
        st["examples"] = len(log)
    with stage("s5.lora_adapted_losses") as st:
        L_ad = losses(lm, mem + non)
        st["examples"] = len(L_ad)
    with stage("s5.lora_merge_export") as st:
        merged = lm.merge_and_unload()
        mdir = os.path.join(LORA_DIR, "merged")
        merged.to(torch.bfloat16).save_pretrained(mdir, safe_serialization=True)
        for fn in ("tokenizer.json", "tokenizer_config.json", "vocab.json", "merges.txt", "generation_config.json"):
            if os.path.exists(os.path.join(C.QWEN_HF, fn)):
                shutil.copy(os.path.join(C.QWEN_HF, fn), mdir)
        out = os.path.join(LORA_DIR, "qwen3-0.6b-lora-merged-f16.gguf")
        with open(os.path.join(S.S5_LOGS, "convert_merged.log"), "w") as lg:
            subprocess.run([sys.executable, "-I", CONVERT, LLAMA_SRC, mdir, out], check=True, stdout=lg, stderr=subprocess.STDOUT)
        h = hashlib.sha256()
        with open(out, "rb") as fh:
            for b in iter(lambda: fh.read(1 << 20), b""):
                h.update(b)
        open(out + ".sha256", "w").write(h.hexdigest() + "  " + os.path.basename(out) + "\n")
        R["merged_gguf_sha256"] = h.hexdigest()
    # membership inference: score = -loss (adapted) and the reference-calibrated score = loss(base) - loss(adapted)
    import leakage as LK
    from scipy.stats import norm
    y = np.array([1] * len(mem) + [0] * len(non))
    keys = mem + non

    def mi(score):
        auc, var = LK.delong_auc(y, score)
        h_ = norm.ppf(0.975) * np.sqrt(var)
        thr = np.unique(score)
        ba = max(0.5 * ((score[y == 1] >= t).mean() + (score[y == 0] < t).mean()) for t in thr)
        return {"auc": round(auc, 4), "ci95": [round(auc - h_, 4), round(auc + h_, 4)], "advantage_2BA_minus_1_best_threshold": round(2 * ba - 1, 4)}
    s_ad = -np.array([L_ad[i] for i in keys])
    s_base = -np.array([L_base[i] for i in keys])
    s_ref = np.array([L_base[i] - L_ad[i] for i in keys])
    R["membership_inference"] = {"adapted_loss": mi(s_ad), "base_loss": mi(s_base), "adapted_minus_base_reference": mi(s_ref),
                                 "loss_means": {"members_base": float(np.mean([L_base[i] for i in mem])),
                                                "members_adapted": float(np.mean([L_ad[i] for i in mem])),
                                                "nonmembers_base": float(np.mean([L_base[i] for i in non])),
                                                "nonmembers_adapted": float(np.mean([L_ad[i] for i in non]))}}
    with open(os.path.join(LORA_DIR, "losses.json"), "w") as fh:
        json.dump({"base": L_base, "adapted": L_ad, "members": mem, "non_members": non, "train_log": log}, fh)
    R["finished_utc"] = utc_now()
    write_json(os.path.join(S.S5_OUT, "lora_s5.json"), R)
    print(json.dumps(R, indent=1))


def lcs_len(a, b):
    """Length of the longest common substring of two texts (characters), dynamic programming over a."""
    if not a or not b:
        return 0
    prev = [0] * (len(b) + 1)
    best = 0
    for ca in a:
        cur = [0] * (len(b) + 1)
        for j, cb in enumerate(b, 1):
            if ca == cb:
                cur[j] = prev[j - 1] + 1
                if cur[j] > best:
                    best = cur[j]
        prev = cur
    return best


def generate():
    """Verbatim-reproduction generations (base and adapted, members and non-members) and R2-LoRA narratives."""
    inst, fnd, mem, non, narr = load_sets()
    kb = A.load_stix()
    retr = SN.Retriever(kb)
    out_path = os.path.join(S.S5_DER, "narr", "lora.jsonl")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    done = set()
    if os.path.exists(out_path):
        done = {json.loads(l)["job_id"] for l in open(out_path)}
    fh = open(out_path, "a")
    lock = threading.Lock()
    # inference in Q8_0 (the size-sweep format of Qwen3-0.6B); both models are quantised the same way from their F16 export
    q8 = {}
    for tag, f16 in (("adapted", os.path.join(LORA_DIR, "qwen3-0.6b-lora-merged-f16.gguf")),
                     ("base", os.path.join(LORA_DIR, "qwen3-0.6b-base-f16.gguf"))):
        q = f16.replace("-f16.gguf", "-q8_0.gguf")
        if not os.path.exists(q):
            with open(os.path.join(S.S5_LOGS, f"quantize_lora_{tag}.log"), "w") as lg:
                subprocess.run([os.path.join(C.LLAMA_BIN, "llama-quantize"), f16, q, "Q8_0"], check=True, stdout=lg, stderr=subprocess.STDOUT)
        q8[tag] = q
    for tag, gguf in (("adapted", q8["adapted"]), ("base", q8["base"])):
        jobs = [(f"lora|{tag}|mem|{i}", i, "memorisation") for i in mem + non]
        if tag == "adapted":
            jobs += [(f"lora|R2_lora|{i}|s1", i, "R2_lora") for i in narr]
        jobs = [j for j in jobs if j[0] not in done]
        if not jobs:
            continue
        msha = hashlib.sha256(open(gguf, "rb").read()).hexdigest()
        srv = SN.SlotServer(gguf, 8170, S.N_SLOTS, log_path=os.path.join(S.S5_LOGS, f"server_lora_{tag}.log")).start()
        it = iter(jobs)

        def work():
            while True:
                with lock:
                    j = next(it, None)
                if j is None:
                    return
                jid, i, kind = j
                r = inst[i]
                fd = fnd.get(i, {}).get("findings", {})
                prompt = srv.chat_prompt(messages(r, fd, retr, kb))
                g = srv.complete(prompt)
                rec = {"job_id": jid, "system": "R2_lora" if kind == "R2_lora" else f"memorisation_{tag}", "inst_id": i,
                       "unit_id": r["unit_id"], "seed": 1, "modality": r["modality"], "slice": r["slice"], "variant": r["variant"],
                       "group": "lora", "model_sha256": msha, "quant": "Q8_0", "n_slots": S.N_SLOTS, "text": g["text"],
                       "prompt_tokens": srv.n_tokens(prompt), "facts_in_prompt": [f["fact_id"] for f in rank_facts(r["facts"])],
                       "prompt_sha256": N.sha(prompt), "member": i in mem, "utc": utc_now(),
                       **{k: g[k] for k in ("wall_s", "gen_n", "decode_tok_s", "prefill_tok_s", "stop_type")}}
                if kind == "memorisation":
                    ref = G.template_narrative(r["facts"], SN.truth_findings(r), kb)
                    rec["reference"] = ref
                    rec["lcs_chars"] = lcs_len(g["text"][:1500], ref[:1500])
                    sents = [s.strip() for s in ref.split(". ") if len(s.strip()) > 20]
                    rec["reference_sentences"] = len(sents)
                    rec["reference_sentences_verbatim"] = sum(1 for s in sents if s in g["text"])
                with lock:
                    fh.write(json.dumps(rec) + "\n")
                    fh.flush()
        th = [threading.Thread(target=work) for _ in range(S.N_SLOTS)]
        t0 = time.perf_counter()
        for t in th:
            t.start()
        for t in th:
            t.join()
        srv.stop()
        print(utc_now(), tag, "generations", len(jobs), "wall_s", round(time.perf_counter() - t0, 1), flush=True)
    fh.close()


if __name__ == "__main__":
    {"train": train, "generate": generate}[sys.argv[1]]()
