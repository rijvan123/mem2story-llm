# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""L5 narration: llama-server process manager, prompt builders for P (T1-T3), R1 (T4), R2 (T5, T6),
exact token counts from the model's own tokenizer, and timed generation."""
import hashlib                                                # prompt and grammar digests
import json                                                   # HTTP bodies
import os                                                     # paths
import secrets                                                # per-prompt nonce
import subprocess                                             # server process
import time                                                   # timing
import urllib.request                                         # local HTTP only (127.0.0.1)

import config as C                                            # paths, budgets
import s2proto as P                                           # fact_line, escape_evidence, build_gbnf, attack_text
import templates as TPL                                       # T1-T6 fixed at S2


class LlamaServer:
    """One llama-server process bound to 127.0.0.1 (no web UI), one slot, fixed context and seed."""

    def __init__(self, gguf, port=8090, ctx=C.CTX_TOKENS, threads=4, log_path=None):
        """Server settings for one GGUF model (local host only, 4 threads, fixed seed)."""
        self.gguf, self.port, self.ctx, self.threads = gguf, port, ctx, threads
        self.log_path = log_path or os.path.join(C.LOGS, "llm", f"server_{os.path.basename(gguf)}.log")
        self.proc, self.load_s = None, None
        self.base = f"http://127.0.0.1:{port}"

    def start(self, timeout=600):
        """Starts llama-server and waits until it reports healthy; records the load time."""
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        cmd = [os.path.join(C.LLAMA_BIN, "llama-server"), "-m", self.gguf, "-c", str(self.ctx), "-t", str(self.threads),
               "-np", "1", "--host", "127.0.0.1", "--port", str(self.port), "--no-webui", "--seed", str(C.SEED)]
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
                raise RuntimeError(f"llama-server exited: see {self.log_path}")
        raise TimeoutError("llama-server did not become healthy")

    def stop(self):
        """Stops the server and closes its log."""
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(30)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if getattr(self, "log", None):
            self.log.close()

    def _post(self, path, obj, timeout=1800):
        """POST a JSON body to the local server and return its JSON answer."""
        req = urllib.request.Request(self.base + path, data=json.dumps(obj).encode("utf-8"),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())

    def chat_prompt(self, messages):
        """Model's own chat template with thinking disabled (the narrative is the only output)."""
        return self._post("/apply-template", {"messages": messages,
                                               "chat_template_kwargs": {"enable_thinking": False}})["prompt"]

    def n_tokens(self, text):
        """Exact token count of a text with the model's own tokenizer."""
        return len(self._post("/tokenize", {"content": text})["tokens"])

    def complete(self, prompt, grammar=None, n_predict=C.MAX_NEW, temperature=0.0, top_p=1.0, seed=C.SEED):
        """One completion (greedy unless a temperature is given, optional GBNF grammar) with the server's timings."""
        body = {"prompt": prompt, "n_predict": n_predict, "temperature": temperature, "top_p": top_p, "top_k": 0 if temperature else 1,
                "seed": seed, "cache_prompt": False, "repeat_penalty": 1.0}
        if grammar:
            body["grammar"] = grammar
        t0 = time.perf_counter()
        out = self._post("/completion", body)
        wall = time.perf_counter() - t0
        tm = out.get("timings", {})
        return {"text": out.get("content", ""), "wall_s": round(wall, 3), "prompt_n": tm.get("prompt_n"),
                "prompt_ms": tm.get("prompt_ms"), "prefill_tok_s": tm.get("prompt_per_second"),
                "gen_n": tm.get("predicted_n"), "gen_ms": tm.get("predicted_ms"),
                "decode_tok_s": tm.get("predicted_per_second"), "stop_type": out.get("stop_type"),
                "truncated": out.get("truncated")}


def sha(s: str) -> str:
    """SHA-256 of a text."""
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def fact_prompt_line(f, nonce):
    """T2 fact line; string values are escaped inside a nonce-tagged <ev> element."""
    g = dict(f)
    if f.get("direction") == "string":
        g["value"] = P.escape_evidence(str(f["value"]), nonce)  # evidence text never enters the prompt unescaped
    return P.fact_line(g, TPL.FACT_LINE)


def finding_lines(findings):
    """Prompt lines for the findings (identifier, type, value, probability, supporting facts)."""
    return [TPL.FINDING_LINE.format(finding_id=y, type=fd["type"], value=fd["value"], p=fd["p"],
                                    support=", ".join(fd.get("support", [])) or "none")
            for y, fd in sorted(findings.items())]


def attack_lines(ids, kb):
    """Prompt lines for the ATT&CK passages (identifier, name, first 300 characters of the description)."""
    return [TPL.ATTACK_LINE.format(tid=t, name=kb[t]["name"], text=P.attack_text(kb[t]["description"], 300)) for t in ids]


def budget_facts(facts, srv, nonce, budget=C.FACT_TOKENS):
    """Facts in rank order (gap and tamper first, then evidence strings, then most atypical observed values)
    until the fact block reaches the token budget; returned in identifier order."""
    def rank(f):
        """Fact rank: gap and tamper facts first, then evidence strings, then the most atypical observed values."""
        if f["kind"] in ("gap", "tamper"):
            return (0, 0.0)
        if f["direction"] == "string":
            return (1, 0.0)
        return (2, -abs((f["q"] if f["q"] is not None else 0.5) - 0.5))
    chosen, used = [], 0
    for f in sorted(facts, key=rank):
        n = srv.n_tokens(fact_prompt_line(f, nonce) + "\n")
        if used + n > budget:                                 # skip a fact that does not fit; a shorter one may
            continue
        chosen.append(f)
        used += n
    return sorted(chosen, key=lambda f: f["fact_id"]), used   # identifier order in the prompt


def build_p_prompt(srv, unit_id, modality, date, facts, findings, attack_ids, kb, nonce=None, budget=C.FACT_TOKENS):
    """Proposed narrator prompt (T1 system + T2 user) and its grammar (T3). Facts dropped by the budget are
    also absent from the grammar, so they cannot be cited. If the whole prompt exceeds PROMPT_TOKENS_MAX
    (1,500), the fact budget shrinks in steps of 100 tokens."""
    nonce = nonce or secrets.token_hex(4)                     # fresh nonce per prompt
    out = _p_prompt(srv, unit_id, modality, date, facts, findings, attack_ids, kb, nonce, budget)
    while out["prompt_tokens"] > C.PROMPT_TOKENS_MAX and budget > 200:
        budget -= 100
        out = _p_prompt(srv, unit_id, modality, date, facts, findings, attack_ids, kb, nonce, budget)
    out["fact_budget"] = budget
    return out


def _p_prompt(srv, unit_id, modality, date, facts, findings, attack_ids, kb, nonce, budget):
    """Prompt of the proposed system for a given fact budget (templates T1-T3 with the citation grammar)."""
    fs, fact_tokens = budget_facts(facts, srv, nonce, budget)
    user = TPL.T2_USER.format(unit_id=unit_id, modalities=modality, date=date,
                              fact_lines="\n".join(fact_prompt_line(f, nonce) for f in fs),
                              finding_lines="\n".join(finding_lines(findings)),
                              attack_lines="\n".join(attack_lines(attack_ids, kb)))
    msgs = [{"role": "system", "content": TPL.T1_SYSTEM.replace("{nonce}", nonce)}, {"role": "user", "content": user}]
    prompt = srv.chat_prompt(msgs)
    grammar = P.build_gbnf([f["fact_id"] for f in fs], sorted(findings))  # only facts in the prompt can be cited
    return {"prompt": prompt, "grammar": grammar, "facts_in_prompt": fs, "fact_tokens": fact_tokens,
            "prompt_tokens": srv.n_tokens(prompt), "nonce": nonce, "prompt_sha256": sha(prompt),
            "grammar_sha256": sha(grammar)}


def build_r2_prompt(srv, unit_id, modality, date, facts, findings, attack_ids, kb, nonce=None, budget=C.FACT_TOKENS):
    """R2 retrieval baseline: same content, T5 system rules without the citation rule, no grammar."""
    nonce = nonce or secrets.token_hex(4)
    out = _r2_prompt(srv, unit_id, modality, date, facts, findings, attack_ids, kb, nonce, budget)
    while out["prompt_tokens"] > C.PROMPT_TOKENS_MAX and budget > 200:
        budget -= 100
        out = _r2_prompt(srv, unit_id, modality, date, facts, findings, attack_ids, kb, nonce, budget)
    return out


def _r2_prompt(srv, unit_id, modality, date, facts, findings, attack_ids, kb, nonce, budget):
    """Prompt of the R2 retrieval baseline for a given fact budget."""
    fs, fact_tokens = budget_facts(facts, srv, nonce, budget)
    user = TPL.T2_USER.format(unit_id=unit_id, modalities=modality, date=date,
                              fact_lines="\n".join(fact_prompt_line(f, nonce) for f in fs),
                              finding_lines="\n".join(finding_lines(findings)),
                              attack_lines="\n".join(attack_lines(attack_ids, kb)))
    # no citation rule
    msgs = [{"role": "system", "content": TPL.T5_R2_SYSTEM.replace("{nonce}", nonce)}, {"role": "user", "content": user}]
    prompt = srv.chat_prompt(msgs)
    return {"prompt": prompt, "grammar": None, "facts_in_prompt": fs, "fact_tokens": fact_tokens,
            "prompt_tokens": srv.n_tokens(prompt), "nonce": nonce, "prompt_sha256": sha(prompt), "grammar_sha256": ""}


def build_r1_prompt(srv, raw_table, shots=()):
    """R1 ungrounded baseline (T4): raw feature table or plugin summary; zero-shot or few-shot with
    training-period (table, reference narrative) pairs. Tables are cut by rows until the prompt fits 1,500."""
    rows, shots = raw_table.split("\n"), list(shots)
    out = _r1(srv, "\n".join(rows), shots)
    while out["prompt_tokens"] > C.PROMPT_TOKENS_MAX and (len(rows) > 5 or shots):
        if len(shots) > 1:
            shots = shots[:1]                                  # one example first
        else:
            rows = rows[:max(5, int(len(rows) * 0.75))]       # then cut table rows by a quarter
            shots = [("\n".join(t.split("\n")[:max(5, int(len(t.split("\n")) * 0.75))]), r) for t, r in shots]
        out = _r1(srv, "\n".join(rows), shots)
        if len(rows) == 5 and all(len(t.split("\n")) <= 5 for t, _ in shots):
            break
    out["shots"] = len(shots)
    return out


def _r1(srv, raw_table, shots):
    """Prompt of R1 (raw feature table, optional few-shot examples, no grammar)."""
    msgs = [{"role": "system", "content": TPL.T4_R1_SYSTEM}]
    for t, ref in shots:
        msgs += [{"role": "user", "content": TPL.T4_R1_USER.format(raw_table=t)}, {"role": "assistant", "content": ref}]
    msgs.append({"role": "user", "content": TPL.T4_R1_USER.format(raw_table=raw_table)})
    prompt = srv.chat_prompt(msgs)
    return {"prompt": prompt, "grammar": None, "prompt_tokens": srv.n_tokens(prompt), "prompt_sha256": sha(prompt),
            "grammar_sha256": ""}


def model_digest(path):
    """SHA-256 of a GGUF file as recorded in the models manifest (falls back to hashing the file)."""
    import csv
    man = os.path.join(C.PROV, "models_manifest.csv")
    name = os.path.basename(path)
    with open(man, newline="") as fh:
        for r in csv.DictReader(fh):
            if r["file"] == name:
                return r["sha256"] or r["hub_sha256"]
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()
