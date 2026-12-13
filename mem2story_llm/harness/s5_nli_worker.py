# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S5 copy of the S4 entailment worker (same model loading and max-over-chunks rule). Pairs are scored in
order of length so that batches carry little padding (batch 16); results do not depend on the order.
Run as its own isolated process: python -I s5_nli_worker.py MODEL_DIR IN.jsonl OUT.jsonl

Loads a MiniCheck checkpoint (RoBERTa-Large for V3, DeBERTa-v3-Large for the independent labeller) from a
local folder. The pickle-format weights are read with torch.load(weights_only=True), which refuses
arbitrary objects, into a model built from config.json. Input lines: {"id", "premise", "claim"}; output
lines: {"id", "p_ent", "chunks"}, p_ent = maximum over premise chunks of P(supported) (MiniCheck rule).
"""
import json                                                   # I/O
import os                                                     # paths
import sys                                                    # arguments
import time                                                   # throughput

import torch                                                  # inference (CPU)
from transformers import AutoConfig, AutoModelForSequenceClassification, AutoTokenizer


def load(model_dir):
    """Tokenizer and model of a MiniCheck checkpoint; the weights are read with weights_only=True."""
    cfg = AutoConfig.from_pretrained(model_dir, num_labels=2)  # JSON config only
    model = AutoModelForSequenceClassification.from_config(cfg)
    sd = torch.load(os.path.join(model_dir, "pytorch_model.bin"), map_location="cpu", weights_only=True)
    missing, unexpected = model.load_state_dict(sd, strict=False)
    model.eval()
    tok = AutoTokenizer.from_pretrained(model_dir)
    return tok, model, {"missing": list(missing), "unexpected": list(unexpected)}


def chunks(tok, premise, claim, max_len=512):
    """Split the premise into token chunks that fit beside the claim (MiniCheck takes the max over chunks)."""
    c_ids = tok(claim, add_special_tokens=False)["input_ids"]
    room = max(32, max_len - len(c_ids) - 4)
    p_ids = tok(premise, add_special_tokens=False)["input_ids"]
    if len(p_ids) <= room:
        return [premise]
    return [tok.decode(p_ids[i:i + room]) for i in range(0, len(p_ids), room)]


@torch.inference_mode()
def score(tok, model, items, batch=16, max_len=512):
    """Support probability for each claim: the maximum over premise chunks, scored in batches."""
    out, pairs = [], []
    for it in items:
        for ch in chunks(tok, it["premise"], it["claim"], max_len):
            pairs.append((it["id"], ch, it["claim"]))
    probs = {}
    pairs.sort(key=lambda t: len(t[1]) + len(t[2]))           # length order: less padding per batch
    for i in range(0, len(pairs), batch):
        b = pairs[i:i + batch]
        enc = tok([p for _, p, _ in b], [c for _, _, c in b], truncation="only_first", max_length=max_len,
                  padding=True, return_tensors="pt")
        p = torch.softmax(model(**enc).logits.float(), dim=-1)[:, 1].tolist()   # label 1 = supported
        for (iid, _, _), v in zip(b, p):
            probs.setdefault(iid, []).append(v)
    for it in items:
        v = probs.get(it["id"], [0.0])
        out.append({"id": it["id"], "p_ent": max(v), "chunks": len(v)})
    return out, len(pairs)


def main():
    """Reads the claim-premise items, scores them and writes the results with timing (run in its own isolated process)."""
    model_dir, inp, outp = sys.argv[1], sys.argv[2], sys.argv[3]
    torch.set_num_threads(int(os.environ.get("NLI_THREADS", "4")))
    t0 = time.perf_counter()
    tok, model, info = load(model_dir)
    t_load = time.perf_counter() - t0
    with open(inp, encoding="utf-8") as fh:
        items = [json.loads(l) for l in fh if l.strip()]
    t1 = time.perf_counter()
    res, n_pairs = score(tok, model, items)
    t_inf = time.perf_counter() - t1
    with open(outp, "w", encoding="utf-8") as fh:
        for r in res:
            fh.write(json.dumps(r) + "\n")
    meta = {"model_dir": os.path.basename(model_dir.rstrip("/")), "items": len(items), "pairs": n_pairs,
            "load_s": round(t_load, 2), "infer_s": round(t_inf, 2),
            "pairs_per_s": round(n_pairs / t_inf, 2) if t_inf > 0 else None, "state_dict": info}
    with open(outp + ".meta.json", "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=1)


if __name__ == "__main__":
    main()
