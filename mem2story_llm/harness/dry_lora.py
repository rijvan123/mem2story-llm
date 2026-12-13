# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Dry run, LoRA training path of R2 (re-run): Qwen3-0.6B with rank-8 adapters on q, k, v and o (alpha 16,
dropout 0.05), four examples with batch 1 and gradient accumulation 2 (two optimiser steps) on calibration-unit
references (training period only), gradient checkpointing, logits and loss on the narrative tokens only.
A batch of 2 sequences of 1,536 tokens with full-vocabulary logits exceeded the 15 GiB memory limit.
Timing and memory only; full training runs at S5. The first run inside dry_narrate.py stopped because the tokenizer's chat template needs jinja2, which was then installed.
Usage: python -I dry_lora.py"""
import json                                                   # outputs
import os                                                     # paths
import sys                                                    # module path
import time                                                   # timing

import torch                                                  # CPU training
from peft import LoraConfig, get_peft_model                   # adapters
from transformers import AutoModelForCausalLM, AutoTokenizer  # base model

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config as C                                            # paths, LoRA settings
import generators as G                                        # reference narratives
import s2proto as P                                           # fact lines
import templates as TPL                                       # prompt templates T1, T2
from dry_narrate import truth_findings                        # same reference findings as the narration run
from common import peak_rss_gb, stage, utc_now, write_json    # helpers

OUT = os.path.join(C.OUT, "dryrun")
DER = os.path.join(C.DERIVED, "dryrun")


def main():
    """Times the LoRA training path on four reference narratives and writes lora_summary.json."""
    fin = json.load(open(os.path.join(DER, "findings_narration.json")))
    facts = {}
    with open(os.path.join(DER, "facts_subset.jsonl")) as fh:
        for line in fh:
            f = json.loads(line)
            facts.setdefault(f["unit_id"], []).append(f)
    import attack_kb as A
    kb = A.load_stix()
    units = sorted((u for u in fin if fin[u]["split"] == "cal"), key=lambda u: (fin[u]["modality"], u))[:8]
    R = {"started_utc": utc_now(), "base": "Qwen/Qwen3-0.6B", "lora": C.LORA}
    with stage("dry.lora_path") as st:
        torch.manual_seed(C.SEED)
        tok = AutoTokenizer.from_pretrained(C.QWEN_HF)
        t0 = time.perf_counter()
        lm = AutoModelForCausalLM.from_pretrained(C.QWEN_HF, dtype=torch.float32)
        load_s = time.perf_counter() - t0
        cfg = LoraConfig(r=C.LORA["r"], lora_alpha=C.LORA["alpha"], lora_dropout=C.LORA["dropout"],
                         target_modules=C.LORA["targets"], task_type="CAUSAL_LM")
        lm.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
        lm.config.use_cache = False
        lm = get_peft_model(lm, cfg)
        trainable = sum(p.numel() for p in lm.parameters() if p.requires_grad)
        total = sum(p.numel() for p in lm.parameters())
        exs = []
        for u in units:                                        # training-period (calibration) units only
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
        step_s, lens, losses, accum = [], [], [], 2           # batch 1, gradient accumulation 2 (effective batch 2)
        for i, (p, r) in enumerate(exs[:4]):
            ids_p = tok(p, add_special_tokens=False)["input_ids"]
            ids_r = tok(r + (tok.eos_token or ""), add_special_tokens=False)["input_ids"]
            ids = (ids_p + ids_r)[-1536:]
            k = min(len(ids_r), len(ids) - 1)                  # loss on the narrative tokens only
            x = torch.tensor([ids])
            t0 = time.perf_counter()
            out = lm(input_ids=x, logits_to_keep=k + 1)        # logits for the narrative positions only
            logits = out.logits[:, :-1, :].float()
            loss = torch.nn.functional.cross_entropy(logits.reshape(-1, logits.size(-1)), x[:, -k:].reshape(-1)) / accum
            loss.backward()
            if i % accum == accum - 1:
                opt.step()
                opt.zero_grad()
            step_s.append(time.perf_counter() - t0)
            lens.append(len(ids))
            losses.append(round(float(loss.detach()) * accum, 4))
        R.update({"trainable_params": trainable, "total_params": total, "load_s": round(load_s, 1), "examples": len(step_s), "optimizer_steps": len(step_s) // 2,
                  "batch": "1 with gradient accumulation 2", "gradient_checkpointing": True, "seq_len": lens,
                  "seconds_per_example": [round(s, 2) for s in step_s], "loss": losses,
                  "peak_rss_gb": peak_rss_gb(), "examples_available": len(exs),
                  "note": "timing of the training path only; full LoRA training (2 epochs) runs at S5 on training-period references"})
        st["examples"] = len(step_s)
    R["finished_utc"] = utc_now()
    write_json(os.path.join(OUT, "lora_summary.json"), R)
    print(json.dumps(R, indent=1))


if __name__ == "__main__":
    main()
