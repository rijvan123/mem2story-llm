# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Reference implementation of Algorithms 1-2 used to check the S2 design.

Components: hash-chained ledger with RFC 6962-style Merkle batch roots and locally signed
timestamps (Ed25519), keyed pseudonymisation (HMAC-SHA256), evidence-fact extraction with benign
quantiles, evidence-string escaping, the citation grammar (GBNF text plus an equivalent
recogniser), claim splitting, deterministic validators V1, V2, V4 and V5, the claim score, the
narrative-level conformal threshold and the conformal novelty p-value. The entailment validator V3
is a token-overlap stand-in here; the experiments use MiniCheck-RoBERTa-Large.
"""
import hashlib
import hmac
import json
import math
import re
import unicodedata
from dataclasses import dataclass, field

import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# ----------------------------------------------------------------------------- hashing helpers
def canon(obj) -> bytes:
    """Canonical JSON (sorted keys, no spaces, UTF-8) used for every hash in the framework."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


GENESIS = "0" * 64


def mth(leaves):
    """Merkle tree hash in the RFC 6962 style (leaf prefix 0x00, node prefix 0x01, no duplication)."""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return hashlib.sha256(b"\x00" + leaves[0]).digest()
    k = 1 << ((n - 1).bit_length() - 1)          # largest power of two below n
    return hashlib.sha256(b"\x01" + mth(leaves[:k]) + mth(leaves[k:])).digest()


def merkle_root(hashes_hex):
    return mth([bytes.fromhex(h) for h in hashes_hex]).hex()


# ----------------------------------------------------------------------------- ledger
class Ledger:
    """Append-only ledger: h(i) = SHA-256(canon(e(i)) || h(i-1)); batches closed with a Merkle root
    and an Ed25519 signature over (start, end, root, head hash, timestamp) with a local key."""

    def __init__(self, signing_key=None):
        self.entries, self.hashes, self.batches = [], [], []
        self.sk = signing_key or Ed25519PrivateKey.generate()
        self.pk = self.sk.public_key()

    def append(self, entry: dict) -> str:
        prev = self.hashes[-1] if self.hashes else GENESIS
        e = dict(entry)
        e["seq"], e["prev"] = len(self.entries), prev
        h = sha256_hex(canon(e) + bytes.fromhex(prev))
        self.entries.append(e)
        self.hashes.append(h)
        return h

    def _batch_msg(self, start, end, root, ts):
        return canon({"start": start, "end": end, "root": root, "head": self.hashes[end - 1], "ts": ts})

    def close_batch(self, ts: str) -> str:
        start = self.batches[-1][1] if self.batches else 0
        end = len(self.hashes)
        root = merkle_root(self.hashes[start:end])
        self.batches.append((start, end, root, ts, self.sk.sign(self._batch_msg(start, end, root, ts))))
        return root

    def verify(self):
        """Verification walk. Returns (ok, index, reason)."""
        prev = GENESIS
        for i, e in enumerate(self.entries):
            if e.get("seq") != i or e.get("prev") != prev:
                return False, i, "sequence or back-link"
            h = sha256_hex(canon(e) + bytes.fromhex(prev))
            if h != self.hashes[i]:
                return False, i, "entry hash"
            prev = h
        covered = 0
        for start, end, root, ts, sig in self.batches:
            if start != covered:
                return False, start, "batch gap"
            if end > len(self.hashes):
                return False, len(self.hashes), "entries missing from a signed batch"
            if merkle_root(self.hashes[start:end]) != root:
                return False, start, "batch root"
            try:
                self.pk.verify(sig, self._batch_msg(start, end, root, ts))
            except InvalidSignature:
                return False, start, "batch signature"
            covered = end
        return True, None, "ok"


# ----------------------------------------------------------------------------- privacy
PREFIX = {"user": "U", "host": "H", "ip": "IP"}


def pseudonym(key: bytes, kind: str, value: str) -> str:
    """Keyed pseudonym p = HMAC-SHA256(K, kind || normalised value), 64-bit tag."""
    v = unicodedata.normalize("NFKC", value).strip().lower()
    tag = hmac.new(key, (kind + "\x1f" + v).encode("utf-8"), hashlib.sha256).hexdigest()[:16]
    return f"{PREFIX[kind]}_{tag}"


E1_ALLOW = ("EventID", "Channel", "Provider", "TimeCreated", "Image", "ParentImage", "CommandLine",
            "TargetFilename", "TargetObject", "DestinationIp", "User", "Computer")
E1_PSEUDO = {"User": "user", "Computer": "host", "DestinationIp": "ip"}


def minimise_event(key: bytes, ev: dict) -> dict:
    """Drop fields outside the allow-list; pseudonymise user, host and IP values."""
    out = {k: ev[k] for k in E1_ALLOW if k in ev}
    for f, kind in E1_PSEUDO.items():
        if f in out and out[f]:
            out[f] = pseudonym(key, kind, str(out[f]))
    return out


# ----------------------------------------------------------------------------- evidence strings
def escape_evidence(s: str, nonce: str, max_len: int = 160) -> str:
    """Quote an evidence string: printable characters only, truncated, JSON-escaped, angle and square
    brackets encoded, wrapped in a nonce-tagged <ev> block."""
    s = unicodedata.normalize("NFKC", s)
    s = "".join(ch if ch.isprintable() else " " for ch in s)
    if len(s) > max_len:
        s = s[:max_len] + "..."
    s = json.dumps(s, ensure_ascii=True)[1:-1]
    for a, b in (("<", "\\u003c"), (">", "\\u003e"), ("[", "\\u005b"), ("]", "\\u005d")):
        s = s.replace(a, b)
    return f'<ev n="{nonce}">{s}</ev>'


EV_RE = re.compile(r'<ev n="([0-9a-f]{8})">(.*?)</ev>', re.S)


# ----------------------------------------------------------------------------- evidence facts
@dataclass
class QuantileTable:
    """Sorted benign training values per feature; mid-rank quantile q in [0, 1]."""
    names: list
    sorted_vals: list

    @classmethod
    def fit(cls, names, benign_matrix):
        return cls(list(names), [np.sort(benign_matrix[:, j][~np.isnan(benign_matrix[:, j])])
                                 for j in range(benign_matrix.shape[1])])

    def q(self, j, v):
        b = self.sorted_vals[j]
        lo = np.searchsorted(b, v, "left")
        hi = np.searchsorted(b, v, "right")
        return (lo + 0.5 * (hi - lo)) / len(b)


Q_LO, Q_HI, K_MAX = 0.05, 0.95, 40
EXTRACTOR_VERSION = "facts-0.1"


def fact_hash(f: dict) -> str:
    return sha256_hex(canon({k: v for k, v in f.items() if k != "fact_hash"}))


def extract_facts(unit_id, modality, names, groups, values, qt: QuantileTable, window, source_hash,
                  always=(), start=1, masked_groups=()):
    """Typed, hashed evidence facts: features outside the benign central 90% (q < 0.05 or q > 0.95)
    plus an always-report list, ranked by |q - 0.5| and capped at K_MAX; one gap fact per masked group."""
    cand = []
    for j, (name, grp, v) in enumerate(zip(names, groups, values)):
        if grp in masked_groups or v is None or (isinstance(v, float) and math.isnan(v)):
            continue
        q = float(qt.q(j, v))
        if q < Q_LO or q > Q_HI or name in always:
            cand.append((abs(q - 0.5), name, grp, v, q))
    cand.sort(key=lambda t: (-t[0], t[1]))
    facts = []
    for k, (_, name, grp, v, q) in enumerate(cand[:K_MAX - len(masked_groups)]):
        f = dict(fact_id=f"F{start + k:04d}", unit_id=unit_id, modality=modality, kind="observed",
                 artefact=name, group=grp, value=(int(v) if float(v).is_integer() else round(float(v), 4)),
                 q=round(q, 4), direction=("above" if q > Q_HI else "below" if q < Q_LO else "within"),
                 window=window, source_hash=source_hash, extractor_version=EXTRACTOR_VERSION)
        f["fact_hash"] = fact_hash(f)
        facts.append(f)
    for g in masked_groups:
        k = len(facts)
        f = dict(fact_id=f"F{start + k:04d}", unit_id=unit_id, modality=modality, kind="gap", artefact=g,
                 group=g, value="missing", q=None, direction="missing", window=window,
                 source_hash=source_hash, extractor_version=EXTRACTOR_VERSION)
        f["fact_hash"] = fact_hash(f)
        facts.append(f)
    return facts


def windows(timestamps_s, w=60.0):
    """Assign each E1 event (seconds since incident start) to a fixed window index of length w."""
    t = np.asarray(timestamps_s, dtype=float)
    return np.floor((t - t.min()) / w).astype(int) if t.size else t.astype(int)


# ----------------------------------------------------------------------------- citation grammar
def build_gbnf(fact_ids, finding_ids, max_sent=12, max_cites=6, max_text=240):
    """GBNF grammar for llama.cpp: every sentence ends with a citation group over the listed IDs only."""
    fid = " | ".join(f'"{i}"' for i in fact_ids)
    lines = [f'root ::= sentence (" " sentence){{0,{max_sent - 1}}}',
             'sentence ::= text " [" cites "]."',
             f'text ::= [^\\[\\]<>\\n]{{8,{max_text}}}',
             'cites ::= fids' + (' | yids "; " fids' if finding_ids else ""),
             f'fids ::= fid (", " fid){{0,{max_cites - 1}}}',
             f"fid ::= {fid}"]
    if finding_ids:
        lines += ['yids ::= yid (", " yid){0,2}', "yid ::= " + " | ".join(f'"{i}"' for i in finding_ids)]
    return "\n".join(lines) + "\n"


def compile_recogniser(fact_ids, finding_ids, max_sent=12, max_cites=6, max_text=240):
    """Regular expression accepting exactly the language of build_gbnf (used to test it)."""
    fid = "(?:" + "|".join(map(re.escape, fact_ids)) + ")"
    fids = f"{fid}(?:, {fid}){{0,{max_cites - 1}}}"
    cites = fids
    if finding_ids:
        yid = "(?:" + "|".join(map(re.escape, finding_ids)) + ")"
        cites = f"(?:{fids}|{yid}(?:, {yid}){{0,2}}; {fids})"
    sent = rf"[^\[\]<>\n]{{8,{max_text}}} \[{cites}\]\."
    return re.compile(rf"{sent}(?: {sent}){{0,{max_sent - 1}}}")


# ----------------------------------------------------------------------------- claims
@dataclass
class Claim:
    text: str
    fids: list
    yids: list
    kind: str
    checks: dict = field(default_factory=dict)
    score: float = float("nan")
    decision: str = ""


CLAIM_RE = re.compile(r"(?P<text>[^\[\]<>\n]+?) \[(?P<cites>[^\[\]]+)\]\.(?=\s|$)")


def split_claims(narrative: str):
    """One sentence = one claim; the citation group decides the type (observed or inferred)."""
    out = []
    for m in CLAIM_RE.finditer(narrative):
        cites = m.group("cites")
        if ";" in cites:
            y, f = cites.split(";", 1)
            yids, fids = [s.strip() for s in y.split(",")], [s.strip() for s in f.split(",")]
        else:
            yids, fids = [], [s.strip() for s in cites.split(",")]
        out.append(Claim(m.group("text").strip(), fids, yids, "inferred" if yids else "observed"))
    return out


NUMWORDS = {w: i for i, w in enumerate("zero one two three four five six seven eight nine ten eleven twelve "
                                       "thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty".split())}
ORDER_WORDS = re.compile(r"\b(after|then|followed by|subsequently|before|prior to|later|earlier)\b", re.I)
GAP_WORDS = re.compile(r"\b(missing|cleared|deleted|absent|gap|silenced|disabled|unavailable)\b", re.I)
TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
PCT_RE = re.compile(r"\b(\d{1,2})(?:st|nd|rd|th) percentile\b")
NUM_RE = re.compile(r"(?<![\w.])(\d+(?:\.\d+)?)(?!\w)")
DIR_PCT_RE = re.compile(r"\b(above|below) the (\d{1,2})(?:st|nd|rd|th) percentile\b", re.I)


TIME_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}(?::\d{2})?Z?)?\b|\b\d{2}:\d{2}(?::\d{2})?Z?(?!\w)")
DIGITS_RE = re.compile(r"\d+")


def times_in(text):
    """Dates and clock times stated in a claim (ISO 8601 date, date-time, or HH:MM[:SS])."""
    return TIME_RE.findall(text)


def numbers_in(text):
    """Numbers stated in a claim as (value, decimals written); number words count as integers.
    Technique IDs, percentile ranks and dates or clock times are checked separately and removed first."""
    t = PCT_RE.sub(" ", TECH_RE.sub(" ", TIME_RE.sub(" ", text)))
    vals = [(float(x), len(x.split(".")[1]) if "." in x else 0) for x in NUM_RE.findall(t)]
    vals += [(float(NUMWORDS[w.lower()]), 0) for w in re.findall(r"[A-Za-z]+", t) if w.lower() in NUMWORDS]
    return vals


def v1_citation_hash(c: Claim, facts: dict, findings: dict, ledger_fact_hashes: set):
    if not c.fids:
        return False
    for i in c.fids:
        if i not in facts or fact_hash(facts[i]) != facts[i]["fact_hash"] or facts[i]["fact_hash"] not in ledger_fact_hashes:
            return False
    return all(y in findings for y in c.yids)


def v2_value_entity(c: Claim, facts: dict, findings: dict, families: set, groups: set):
    cited_f = [facts[i] for i in c.fids if i in facts]
    cited_y = [findings[y] for y in c.yids if y in findings]
    allowed = {float(f["value"]) for f in cited_f if isinstance(f["value"], (int, float))}
    allowed |= {round(float(y["p"]), 2) for y in cited_y}
    for f in cited_f:                          # identifiers copied from a cited fact, e.g. event ID 1102
        for tok in (f["artefact"], f["value"] if isinstance(f["value"], str) else ""):
            allowed |= {float(x) for x in DIGITS_RE.findall(tok)}
    n_gap = sum(1 for f in cited_f if f["kind"] in ("gap", "tamper"))
    if n_gap >= 2:                                        # "three plugin groups were missing [F.., F.., F..]"
        allowed.add(float(n_gap))
    windows_cited = [str(f["window"]) for f in cited_f]
    for tm in times_in(c.text):                # a stated time must fall in a cited fact's window
        hhmm = tm[11:16] if "T" in tm else tm[:5]
        if not any((tm[:10] in w if "-" in tm else True) and (hhmm in w if ":" in tm else True)
                   for w in windows_cited if w[:2] == "20"):
            return False
    for v, d in numbers_in(c.text):           # compared at the precision written in the claim
        if not any(abs(round(a, d) - v) < 1e-9 for a in allowed):
            return False
    for m in DIR_PCT_RE.finditer(c.text):    # "above the 99th percentile" needs a cited fact with q >= 0.99
        d, p = m.group(1).lower(), int(m.group(2)) / 100.0
        if not any(f["q"] is not None and f["direction"] == d and (f["q"] >= p if d == "above" else f["q"] <= p)
                   for f in cited_f):
            return False
    named_fam = {fam for fam in families if re.search(rf"\b{re.escape(fam)}\b", c.text)}
    if named_fam and not named_fam <= {y["value"] for y in cited_y if y["type"] == "family"}:
        return False
    named_grp = {g for g in groups if re.search(rf"\b{re.escape(g)}\b", c.text)}
    if named_grp and not named_grp <= {f["group"] for f in cited_f}:
        return False
    if GAP_WORDS.search(c.text) and not any(f["kind"] in ("gap", "tamper") for f in cited_f):
        return False
    return True


def v4_attack(c: Claim, facts: dict, findings: dict, active_ids: set, group_tech: dict):
    for t in TECH_RE.findall(c.text):
        if t not in active_ids:
            return False
        tech_findings = {findings[y]["value"] for y in c.yids if y in findings and findings[y]["type"] == "technique"}
        if t in tech_findings:
            continue
        allowed = set()
        for i in c.fids:
            if i in facts:
                allowed |= group_tech.get(facts[i]["group"], set())
        if not any(t == a or t.startswith(a + ".") for a in allowed):
            return False
    return True


def v5_timeline(c: Claim, facts: dict):
    if not ORDER_WORDS.search(c.text):
        return True
    ts = [facts[i]["window"] for i in c.fids if i in facts]
    times = [w for w in ts if isinstance(w, str) and w[:2] == "20"]        # ISO 8601 windows only (E1)
    return len(times) >= 2 and len(times) == len(ts) and times == sorted(times)


def support_stub(c: Claim, facts: dict, findings: dict):
    """Stand-in for V3 (entailment probability): share of claim content words found in the cited text."""
    words = {w for w in re.findall(r"[a-z]{4,}", c.text.lower())}
    src = " ".join(fact_text(facts[i]) for i in c.fids if i in facts) + " " + \
          " ".join(f"{findings[y]['type']} {findings[y]['value']}" for y in c.yids if y in findings)
    src_words = set(re.findall(r"[a-z]{4,}", src.lower()))
    return len(words & src_words) / max(1, len(words))


def fact_text(f):
    if f["kind"] == "gap":
        return f"{f['group']} evidence missing"
    return f"{f['artefact']} {f['group']} value {f['value']} {f['direction']} benign quantile {f['q']}"


def claim_score(c: Claim, p_ent: float, findings: dict, novel: bool):
    """s(c) = 1 - p_ent(c) * Pi(c); Pi = 1 for observed claims, min calibrated probability of the cited
    findings for inferred claims."""
    pi = 1.0
    if c.kind == "inferred":
        pi = min(float(findings[y]["p"]) for y in c.yids)
    return 1.0 - p_ent * pi


def decide(c: Claim, tau_hat: float, novel: bool):
    if not all(c.checks.values()):
        return "unsupported"
    if c.kind == "inferred" and novel:
        return "withheld"
    return "validated" if c.score <= tau_hat else "withheld"


# ----------------------------------------------------------------------------- conformal calibration
def conformal_threshold(r_values, alpha):
    """tau_hat = r_(k), k = floor(alpha (n + 1)); r_i = smallest score among unsupported claims that
    passed V1, V2, V4 and V5 in calibration narrative i (+inf if none). Accepting s(c) <= tau_hat gives
    P(a new narrative contains an accepted unsupported claim) <= k / (n + 1) <= alpha (exchangeable)."""
    r = np.sort(np.asarray(r_values, dtype=float))
    n = r.size
    k = math.floor(alpha * (n + 1))
    return -math.inf if k < 1 else float(r[k - 1])


def novelty_pvalue(cal_scores, score):
    """Conformal p-value of an incident's novelty score against calibration incidents."""
    cal = np.asarray(cal_scores)
    return (1 + np.sum(cal >= score)) / (cal.size + 1)


def benjamini_hochberg(pvals, q):
    p = np.asarray(pvals)
    m = p.size
    order = np.argsort(p)
    thresh = q * np.arange(1, m + 1) / m
    passed = p[order] <= thresh
    k = np.max(np.nonzero(passed)[0]) + 1 if passed.any() else 0
    rej = np.zeros(m, bool)
    rej[order[:k]] = True
    return rej


# ----------------------------------------------------------------------------- retrieval
CITE_RE = re.compile(r"\(Citation:[^)]*\)")
MDLINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")


def attack_text(description: str, limit: int = 300) -> str:
    """ATT&CK description for the prompt: citations and link targets removed, whitespace collapsed,
    cut at the last full stop within `limit` characters (hard cut if there is none)."""
    t = " ".join(MDLINK_RE.sub(r"\1", CITE_RE.sub("", description)).split())
    if len(t) <= limit:
        return t
    cut = t[:limit]
    end = cut.rfind(". ")
    return cut[:end + 1] if end > 0 else cut


def fact_line(f: dict, fmt: str) -> str:
    """Prompt line for one fact (templates.FACT_LINE); hashes are kept out of the prompt."""
    if f["kind"] == "gap":
        pos = "missing"
    elif f["kind"] == "tamper":
        pos = "altered"
    elif f.get("q") is None:
        pos = ""
    else:
        pos = f"q={f['q']:.3f} {f['direction']}"
    w = str(f.get("window") or "")
    win = f" t={w[11:16]}" if w[:2] == "20" else ""
    return " ".join(fmt.format(fact_id=f["fact_id"], modality=f["modality"], kind=f["kind"], artefact=f["artefact"],
                               value=f["value"], position=pos, window=win).split(" ")).replace("  ", " ").strip()


def est_tokens(text: str, chars_per_token: float) -> int:
    """Token estimate used only when the model tokenizer is unavailable (S4 replaces it by exact counts)."""
    return math.ceil(len(text) / chars_per_token)


def retrieve(finding_techs, fact_text_query, bm25, ids, r=3):
    """ATT&CK context: exact look-up of the techniques named in the findings first, then BM25 top-r
    over the fact text to fill the remaining slots (r documents in total)."""
    out = [t for t in finding_techs if t in ids][:r]
    for i in bm25.top(fact_text_query, r + len(out)):
        if len(out) >= r:
            break
        if ids[i] not in out:
            out.append(ids[i])
    return out


class BM25:
    def __init__(self, docs, k1=1.2, b=0.75):
        self.k1, self.b = k1, b
        self.tok = [re.findall(r"[a-z0-9]+", d.lower()) for d in docs]
        self.N = len(docs)
        self.avgdl = sum(map(len, self.tok)) / self.N
        self.df = {}
        for t in self.tok:
            for w in set(t):
                self.df[w] = self.df.get(w, 0) + 1
        self.tf = [{} for _ in docs]
        for i, t in enumerate(self.tok):
            for w in t:
                self.tf[i][w] = self.tf[i].get(w, 0) + 1

    def scores(self, query):
        q = re.findall(r"[a-z0-9]+", query.lower())
        out = np.zeros(self.N)
        for w in set(q):
            if w not in self.df:
                continue
            idf = math.log(1 + (self.N - self.df[w] + 0.5) / (self.df[w] + 0.5))
            for i in range(self.N):
                f = self.tf[i].get(w)
                if f:
                    dl = len(self.tok[i])
                    out[i] += idf * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * dl / self.avgdl))
        return out

    def top(self, query, r=3):
        s = self.scores(query)
        return list(np.argsort(-s)[:r])
