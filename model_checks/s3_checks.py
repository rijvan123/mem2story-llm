#!/usr/bin/env python3
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S3 checks: symbolic (SymPy) and numerical verification of the derivations behind equations (1)-(25)
and Supplementary Equations S1-S16 of the mathematical and analytical model.

Usage:  python3 -I s3_checks.py <s2_inputs_dir> <out_dir>

<s2_inputs_dir> holds the S2 results this script re-uses (s2_checks.json and the CPU timing files);
s2proto.py (the S2 reference implementation, unchanged) must sit next to this script.
Every check appends a record {id, equation, claim, result, pass} to <out_dir>/s3_checks.json and a line
to <out_dir>/s3_checks_log.txt. Seed 20261208. No network access is needed.
"""
import hashlib
import json
import math
import os
import sys
import time

import mpmath as mp
import numpy as np
import sympy as sp

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import s2proto as P  # noqa: E402  (S2 reference implementation, SHA-256 3b63a7d7...)

SEED = 20261208
rng = np.random.default_rng(SEED)
INP, OUT = sys.argv[1], sys.argv[2]
os.makedirs(OUT, exist_ok=True)
mp.mp.dps = 30
T0 = time.time()

R = {"seed": SEED, "versions": {"python": sys.version.split()[0], "sympy": sp.__version__,
                                "numpy": np.__version__, "mpmath": mp.__version__},
     "s2proto_sha256": hashlib.sha256(open(os.path.join(HERE, "s2proto.py"), "rb").read()).hexdigest(),
     "checks": []}
LOG = []


def log(msg):
    print(msg, flush=True)
    LOG.append(msg)


def check(cid, eq, claim, ok, **result):
    ok = bool(ok)
    R["checks"].append({"id": cid, "equation": eq, "claim": claim, "pass": ok, "result": result})
    log(f"[{'PASS' if ok else 'FAIL'}] {cid} ({eq}) {claim} :: " +
        "; ".join(f"{k}={v}" for k, v in result.items()))


def fl(x, d=6):
    """Float with d significant digits for the record."""
    return float(f"{float(x):.{d}g}")


def auc_mw(pos, neg):
    """ROC-AUC by the Mann-Whitney statistic with mid-ranks (ties count one half)."""
    pos, neg = np.asarray(pos, float), np.asarray(neg, float)
    allv = np.concatenate([pos, neg])
    order = allv.argsort(kind="mergesort")
    ranks = np.empty(allv.size)
    sv = allv[order]
    i = 0
    while i < sv.size:
        j = i
        while j + 1 < sv.size and sv[j + 1] == sv[i]:
            j += 1
        ranks[order[i:j + 1]] = 0.5 * (i + j) + 1
        i = j + 1
    rp = ranks[:pos.size].sum()
    return (rp - pos.size * (pos.size + 1) / 2) / (pos.size * neg.size)


def delong_ci(pos, neg, level=0.95):
    """DeLong variance of one ROC-AUC (structural components), normal-approximation CI."""
    pos, neg = np.asarray(pos, float), np.asarray(neg, float)
    m, n = pos.size, neg.size
    v10 = np.array([(np.sum(p > neg) + 0.5 * np.sum(p == neg)) / n for p in pos])
    v01 = np.array([(np.sum(pos > q) + 0.5 * np.sum(pos == q)) / m for q in neg])
    auc = v10.mean()
    var = v10.var(ddof=1) / m + v01.var(ddof=1) / n
    z = float(mp.sqrt(2) * mp.erfinv(level))
    return auc, auc - z * math.sqrt(var), auc + z * math.sqrt(var)


# =====================================================================================================
# A. Integrity: equations (1)-(4); Supplementary Equations S1-S3
# =====================================================================================================
log("== A. Integrity and pseudonymisation")
q, M = sp.symbols("q M", positive=True, integer=True)
union = sp.expand_func(sp.binomial(q, 2)) / M
check("A1", "(3), S1", "union bound over hash pairs: C(q,2)/M = q(q-1)/(2M)",
      sp.simplify(union - q * (q - 1) / (2 * M)) == 0, expression=str(sp.factor(union)))

tamper, exact_ok = {}, True
for e in (64, 80, 100):
    qq = sp.Integer(2) ** e
    b = qq * (qq - 1) / sp.Integer(2) ** 257
    exact_ok &= bool(b < sp.Integer(2) ** (2 * e) / sp.Integer(2) ** 257)
    tamper[f"q=2^{e}"] = fl(sp.N(b, 10), 4)
check("A2", "(3)", "collision term q(q-1)/2^257 for adversary budgets q = 2^64, 2^80, 2^100 (below 2^(2e-257))",
      exact_ok, **tamper)

# toy collision experiment with 16-bit truncated SHA-256 (M = 65,536), q = 100 distinct inputs
Mt, qt, trials = 2 ** 16, 100, 4000
hits = 0
for t in range(trials):
    seen = set()
    coll = False
    for i in range(qt):
        h = hashlib.sha256(f"{SEED}-{t}-{i}".encode()).digest()[:2]
        if h in seen:
            coll = True
            break
        seen.add(h)
    hits += coll
exact_np = 1 - float(np.prod([1 - i / Mt for i in range(qt)]))
emp = hits / trials
half = 1.96 * math.sqrt(emp * (1 - emp) / trials)
check("A3", "(3), S1", "toy 16-bit hash: empirical collision rate <= union bound",
      emp - half <= qt * (qt - 1) / (2 * Mt), trials=trials, empirical=fl(emp, 4), ci95_halfwidth=fl(half, 3),
      exact_birthday=fl(exact_np, 4), union_bound=fl(qt * (qt - 1) / (2 * Mt), 4))

# toy chain-tamper experiment: one edited entry escapes detection only if its truncated hash collides
def h16(entry, prev):
    return hashlib.sha256(P.canon(entry) + prev).digest()[:2]


n_edit = 300_000
undetected = 0
prev = b"\x00\x00"
base = {"action": "acquire", "item": "", "seq": 0}
for t in range(n_edit):
    e = dict(base, item=f"a{t:07d}")
    h = h16(e, prev)
    e2 = dict(e, item=f"a{t:07d}x")          # edited entry, chain not rehashed
    undetected += h16(e2, prev) == h
p_exp = 2 ** -16
lo_p = float(sum(math.comb(n_edit, i) * p_exp ** i * (1 - p_exp) ** (n_edit - i)
                 for i in range(0, undetected + 1)))
hi_p = 1 - float(sum(math.comb(n_edit, i) * p_exp ** i * (1 - p_exp) ** (n_edit - i)
                     for i in range(0, undetected)))
p_two = min(1.0, 2 * min(lo_p, hi_p))
check("A4", "(1), (3)", "toy 16-bit chain: undetected edits occur only at the collision rate 2^-16",
      p_two > 0.01, edits=n_edit, undetected=undetected, expected=fl(n_edit * p_exp, 4),
      exact_binomial_two_sided_P=fl(p_two, 3))

n_edit2 = 1 << 20
und2 = 0
prev = b"\x00\x00"
for t in range(n_edit2):
    e = {"action": "acquire", "item": f"a{t:07d}", "seq": t}
    h = h16(e, prev)
    und2 += h16(dict(e, item=f"a{t:07d}x"), prev) == h
    prev = h                                   # chained: each entry's hash feeds the next
lam2 = n_edit2 * p_exp
cdf_lo = float(sum(mp.exp(-lam2) * mp.mpf(lam2) ** i / mp.factorial(i) for i in range(0, und2 + 1)))
cdf_hi = 1 - float(sum(mp.exp(-lam2) * mp.mpf(lam2) ** i / mp.factorial(i) for i in range(0, und2)))
check("A4b", "(1), (3)", "toy 16-bit chain with back-links, 2^20 edits: undetected count matches 2^-16",
      min(1.0, 2 * min(cdf_lo, cdf_hi)) > 0.01, edits=n_edit2, undetected=und2, expected=fl(lam2, 4),
      poisson_two_sided_P=fl(min(1.0, 2 * min(cdf_lo, cdf_hi)), 3))

# Merkle: hash count 2b - 1 and audit-path length ceil(log2 b) (RFC 6962 section 2.1.1)
calls = {"n": 0}


def H(x):
    calls["n"] += 1
    return hashlib.sha256(x).digest()


def mth(d):
    if len(d) == 1:
        return H(b"\x00" + d[0])
    k = 1 << ((len(d) - 1).bit_length() - 1)
    return H(b"\x01" + mth(d[:k]) + mth(d[k:]))


def path(m, d):
    if len(d) == 1:
        return []
    k = 1 << ((len(d) - 1).bit_length() - 1)
    if m < k:
        return path(m, d[:k]) + [("R", mth(d[k:]))]
    return path(m - k, d[k:]) + [("L", mth(d[:k]))]


def verify_path(leaf, pth, root):
    x = hashlib.sha256(b"\x00" + leaf).digest()
    for side, sib in pth:
        x = hashlib.sha256(b"\x01" + (x + sib if side == "R" else sib + x)).digest()
    return x == root


ok_count, ok_len, ok_ver, ok_proto = True, True, True, True
for b in range(1, 129):
    leaves = [hashlib.sha256(f"leaf{b}-{i}".encode()).digest() for i in range(b)]
    calls["n"] = 0
    root = mth(leaves)
    ok_count &= calls["n"] == 2 * b - 1
    ok_proto &= root == P.mth(leaves)
    for m_ in range(b):
        pth = path(m_, leaves)
        ok_len &= len(pth) <= math.ceil(math.log2(b)) if b > 1 else len(pth) == 0
        ok_ver &= verify_path(leaves[m_], pth, root)
check("A5", "(2), (24), S2", "Merkle root uses 2b-1 hashes; audit path <= ceil(log2 b); paths verify; "
      "matches s2proto.mth", ok_count and ok_len and ok_ver and ok_proto, b_range="1-128")

# ledger cost per report: 7 entries (3 acquire, extract, narrate, validate, report) + signed batch root
L = P.Ledger()
per_report = []
for r_ in range(2000):
    t1 = time.perf_counter()
    for act in ("acquire", "acquire", "acquire", "extract", "narrate", "validate", "report"):
        L.append({"action": act, "evidence_id": f"E{r_:05d}", "sha256": "0" * 64})
    L.close_batch(f"2026-12-08T00:00:{r_ % 60:02d}Z")
    per_report.append(time.perf_counter() - t1)
t1 = time.perf_counter()
ok, idx, why = L.verify()
t_ver = (time.perf_counter() - t1) / len(L.entries)
med = float(np.median(per_report))
check("A6", "(24)", "measured ledger cost per report (7 entries, Merkle root, Ed25519 signature)",
      ok and med < 0.01, reports=2000, median_ms_per_report=fl(med * 1e3, 3),
      p95_ms_per_report=fl(np.percentile(per_report, 95) * 1e3, 3),
      verify_us_per_entry_incl_batches=fl(t_ver * 1e6, 3), verify_result=why)
R["ledger_ms_per_report"] = med * 1e3

# pseudonyms: 64-bit tags, n(n-1)/2^65
n_ps = 198_842
bound = sp.Rational(n_ps * (n_ps - 1), 2 ** 65)
nstar = sp.nsolve(sp.Symbol("x") * (sp.Symbol("x") - 1) - 2 ** 65 * sp.Rational(1, 10 ** 6), 6e6)
check("A7", "(4), S3", "pseudonym collision bound n(n-1)/2^65 at n = 198,842 and n for bound 1e-6",
      sp.N(bound) < 1e-8, bound=fl(sp.N(bound, 10), 4), n_at_1e_minus_6=int(nstar))
R["pseudonym_bound"] = float(sp.N(bound, 10))

# =====================================================================================================
# B. Evidence facts: equation (5); Supplementary Equation S4
# =====================================================================================================
log("== B. Evidence facts and benign false-fact rate")
nB = 14_649
cnt = sum(1 for L_ in range(nB + 1) if sp.Rational(L_, nB) < sp.Rational(1, 20)
          or sp.Rational(L_, nB) > sp.Rational(19, 20))
formula = sp.Rational(sp.ceiling(sp.Rational(nB, 20)) + nB - sp.floor(sp.Rational(19 * nB, 20)), nB + 1)
check("B1", "(5), S4", "continuous feature: P(fact | benign) = (ceil(0.05 nB) + nB - floor(0.95 nB))/(nB+1)",
      sp.Rational(cnt, nB + 1) == formula, nB=nB, exact=str(formula), value=fl(formula, 6))
R["benign_fact_rate_continuous"] = float(formula)

nB_sym = sp.Symbol("n", positive=True)
lim = sp.limit((sp.ceiling(nB_sym / 20) + nB_sym - sp.floor(19 * nB_sym / 20)) / (nB_sym + 1), nB_sym, sp.oo)
check("B2", "S4", "limit of the continuous rate as nB grows", lim == sp.Rational(1, 10), limit=str(lim))

# Monte Carlo over 300 benign tables (the rate given one table varies with that table, sd about 0.0025)
tab_rates = []
same = True
for t_ in range(300):
    qt_tab = P.QuantileTable.fit(["x"], rng.random((nB, 1)))     # distribution-free: uniform is enough
    fresh = rng.random(2000)
    b_ = qt_tab.sorted_vals[0]
    qv = (np.searchsorted(b_, fresh, "left") + 0.5 * (np.searchsorted(b_, fresh, "right")
                                                      - np.searchsorted(b_, fresh, "left"))) / b_.size
    if t_ < 3:                                                   # vectorised form equals s2proto's q()
        same &= np.allclose(qv[:200], [qt_tab.q(0, v) for v in fresh[:200]])
    tab_rates.append(np.mean((qv < 0.05) | (qv > 0.95)))
tab_rates = np.array(tab_rates)
rate = float(tab_rates.mean())
half = 1.96 * float(tab_rates.std(ddof=1)) / math.sqrt(tab_rates.size)
check("B3", "(5), S4", "Monte Carlo with s2proto.QuantileTable: 300 benign tables x 2,000 fresh benign values",
      same and abs(rate - float(formula)) <= half, rate=fl(rate, 5), ci95_halfwidth=fl(half, 3),
      sd_between_tables=fl(tab_rates.std(ddof=1), 3),
      sd_theory_table_part=fl(math.sqrt(2 * 0.05 * 0.95 / nB), 3),
      sd_theory_total=fl(math.sqrt(2 * 0.05 * 0.95 / nB + 0.1 * 0.9 / 2000), 3))


def discrete_rate(p):
    """Large-sample benign fact rate of a discrete feature with atom masses p (ordered by value)."""
    p = np.asarray(p, float)
    below = np.concatenate([[0.0], np.cumsum(p)[:-1]])
    qmid = below + p / 2
    return float(p[(qmid < 0.05) | (qmid > 0.95)].sum())


worst = 0.0
for _ in range(20000):
    k_ = rng.integers(2, 12)
    p = rng.dirichlet(np.full(k_, rng.choice([0.2, 1.0, 5.0])))
    worst = max(worst, discrete_rate(p))
edge = discrete_rate([0.0999, 0.8002, 0.0999])
check("B4", "S4", "discrete feature: rate < 0.1 per tail, < 0.2 in total; examples",
      worst < 0.2 and edge < 0.2, max_over_20000_random=fl(worst, 4), two_point_p08=discrete_rate([0.92, 0.08]),
      two_point_p12=discrete_rate([0.88, 0.12]), near_supremum=fl(edge, 4))

# =====================================================================================================
# C. Masks: equations (6) and (23); Supplementary Equation S12
# =====================================================================================================
log("== C. Anti-forensic operator and mask-only AUC")
x_, tau_, m_ = sp.symbols("x tau m")
op = m_ * x_ + (1 - m_) * tau_
check("C1", "(6)", "operator keeps x where m = 1 and applies tau_a where m = 0",
      op.subs(m_, 1) == x_ and op.subs(m_, 0) == tau_, operator=str(op))

p1, p2, p3 = sp.symbols("p1 p2 p3", nonnegative=True)
pv = [p1, p2, p3, 1 - p1 - p2 - p3]
auc_sym = sum(pv[i] * pv[j] for i in range(4) for j in range(i)) + sp.Rational(1, 2) * sum(v ** 2 for v in pv)
check("C2", "(23), S12", "if m is independent of y, any mask-only score has AUC = 1/2 (4-atom score)",
      sp.simplify(auc_sym - sp.Rational(1, 2)) == 0, auc=str(sp.simplify(auc_sym)))


def nb_mask_auc(m_tr, y_tr, m_te, y_te):
    """Mask-only classifier: Bernoulli naive Bayes on the mask bits, Laplace smoothing."""
    th1 = (m_tr[y_tr == 1].sum(0) + 1) / ((y_tr == 1).sum() + 2)
    th0 = (m_tr[y_tr == 0].sum(0) + 1) / ((y_tr == 0).sum() + 2)
    s = m_te @ (np.log(th1) - np.log(th0)) + (1 - m_te) @ (np.log(1 - th1) - np.log(1 - th0))
    return delong_ci(s[y_te == 1], s[y_te == 0])


Dg, nn_ = 20, 6000
y = rng.random(nn_) < 0.5
m_mcar = (rng.random((nn_, Dg)) < 0.3).astype(float)          # matched rates: independent of y
x1 = rng.normal(np.where(y, 1.0, 0.0), 1.0)                   # feature correlated with y
pm = 1 / (1 + np.exp(-(x1 - 0.5)))
m_mar = (rng.random((nn_, Dg)) < pm[:, None] * 0.6).astype(float)  # rate depends on x1 (MAR, leaks y)
tr = np.arange(nn_) < nn_ // 2
a0 = nb_mask_auc(m_mcar[tr], y[tr], m_mcar[~tr], y[~tr])
a1 = nb_mask_auc(m_mar[tr], y[tr], m_mar[~tr], y[~tr])
check("C3", "(23)", "simulation: matched-rate masks give AUC CI covering 0.5; x-dependent masks leak",
      a0[1] <= 0.5 <= a0[2] and a1[1] > 0.5, matched_auc=fl(a0[0], 4), matched_ci=[fl(a0[1], 4), fl(a0[2], 4)],
      leaky_auc=fl(a1[0], 4), leaky_ci=[fl(a1[1], 4), fl(a1[2], 4)], n_test=int((~tr).sum()))

# =====================================================================================================
# D. Encoder loss, temperature scaling and ECE: equations (7)-(8); Supplementary Equation S11
# =====================================================================================================
log("== D. Encoder loss, temperature scaling and ECE")
z1, z2, z3, beta = sp.symbols("z1 z2 z3 beta", real=True)
zs = [z1, z2, z3]
lse = sp.log(sum(sp.exp(beta * z) for z in zs))
nll = -beta * z1 + lse
pz = [sp.exp(beta * z) / sum(sp.exp(beta * w) for w in zs) for z in zs]
var = sum(pz[i] * zs[i] ** 2 for i in range(3)) - sum(pz[i] * zs[i] for i in range(3)) ** 2
check("D1", "(8), S11", "d2 NLL / d beta2 = variance of the logits under softmax (>= 0): NLL convex in 1/T",
      sp.simplify(sp.diff(nll, beta, 2) - var) == 0)

ce = -sp.log(sp.exp(z1) / sum(sp.exp(z) for z in zs))
grads = [sp.simplify(sp.diff(ce, z) - ((sp.exp(z) / sum(sp.exp(w) for w in zs)) - (1 if z == z1 else 0)))
         for z in zs]
check("D2", "(7)", "cross-entropy gradient w.r.t. logits = softmax - one-hot", all(g == 0 for g in grads))


def ece(conf, correct, bins=15):
    edges = np.linspace(0, 1, bins + 1)
    e = 0.0
    for lo_, hi_ in zip(edges[:-1], edges[1:]):
        sel = (conf > lo_) & (conf <= hi_)
        if sel.any():
            e += sel.mean() * abs(correct[sel].mean() - conf[sel].mean())
    return e


K, ncal = 5, 20000
logits = rng.normal(0, 1, (2 * ncal, K)) * 3.0
true_p = np.exp(logits / 2.0)
true_p /= true_p.sum(1, keepdims=True)                         # true temperature 2: raw logits over-confident
lab = np.array([rng.choice(K, p=pp) for pp in true_p])


def soft(z, T):
    e = np.exp((z - z.max(1, keepdims=True)) / T)
    return e / e.sum(1, keepdims=True)


def nll_T(T, z, yy):
    return -np.mean(np.log(soft(z, T)[np.arange(len(yy)), yy] + 1e-300))


Ts = np.exp(np.linspace(np.log(0.25), np.log(8), 400))
fit_z, fit_y, ev_z, ev_y = logits[:ncal], lab[:ncal], logits[ncal:], lab[ncal:]
T_hat = float(Ts[np.argmin([nll_T(T, fit_z, fit_y) for T in Ts])])
p_raw, p_ts = soft(ev_z, 1.0), soft(ev_z, T_hat)
e_raw = ece(p_raw.max(1), (p_raw.argmax(1) == ev_y).astype(float))
e_ts = ece(p_ts.max(1), (p_ts.argmax(1) == ev_y).astype(float))
check("D3", "(8)", "temperature scaling keeps the argmax and lowers ECE (15 bins) on over-confident scores",
      np.array_equal(p_raw.argmax(1), p_ts.argmax(1)) and e_ts < e_raw, T_hat=fl(T_hat, 4),
      ece_before=fl(e_raw, 4), ece_after=fl(e_ts, 4), n_fit=ncal, n_eval=ncal)

# =====================================================================================================
# E. Retrieval (BM25): equation (9); Supplementary Equation S10
# =====================================================================================================
log("== E. Retrieval")
tf, k1, bb, dl, avg, Nd, nw = sp.symbols("tf k1 b dl avgdl N n", positive=True)
idf = sp.log(1 + (Nd - nw + sp.Rational(1, 2)) / (nw + sp.Rational(1, 2)))
term = idf * tf * (k1 + 1) / (tf + k1 * (1 - bb + bb * dl / avg))
check("E1", "(9), S10", "BM25 term saturates at IDF (k1 + 1) as tf grows; equals IDF at tf = 1, |d| = avgdl",
      sp.simplify(sp.limit(term, tf, sp.oo) - idf * (k1 + 1)) == 0
      and sp.simplify(term.subs({tf: 1, dl: avg}) - idf) == 0)
dterm = sp.simplify(sp.diff(term, tf))
check("E2", "(9)", "BM25 term increases with tf; IDF > 0 for 1 <= n_w <= N",
      sp.simplify(dterm * (tf + k1 * (1 - bb + bb * dl / avg)) ** 2 / (idf * (k1 + 1))
                  - k1 * (1 - bb + bb * dl / avg)) == 0
      and all(sp.N(idf.subs({Nd: 706, nw: v})) > 0 for v in (1, 100, 706)),
      idf_at_n_equals_N=fl(sp.N(idf.subs({Nd: 706, nw: 706})), 4))
docs = ["process injection into remote process memory", "obfuscated files or information packing",
        "clear windows event logs security channel", "process hollowing injection", "masquerading file names"]
bm = P.BM25(docs)
qry = "process injection memory"
sc = bm.scores(qry)
tok = [d.split() for d in docs]
avgdl_ = sum(map(len, tok)) / len(tok)
manual = []
for d in tok:
    s_ = 0.0
    for w in set(qry.split()):
        df = sum(w in t for t in tok)
        if df == 0 or w not in d:
            continue
        idf_ = math.log(1 + (len(docs) - df + 0.5) / (df + 0.5))
        f = d.count(w)
        s_ += idf_ * f * 2.2 / (f + 1.2 * (0.25 + 0.75 * len(d) / avgdl_))
    manual.append(s_)
check("E3", "(9)", "equation (9) reproduces s2proto.BM25 scores (k1 = 1.2, b = 0.75)",
      np.allclose(sc, manual), scores=[fl(v, 5) for v in sc])

# =====================================================================================================
# F. LoRA: equation (11); Supplementary Equation S14
# =====================================================================================================
log("== F. LoRA")
hid, layers, nh, nkv, hd, inter, vocab = 1024, 28, 16, 8, 128, 3072, 151_936
r_l = 8
per_layer = r_l * ((hid + nh * hd) + (hid + nkv * hd) + (hid + nkv * hd) + (nh * hd + hid))
lora = per_layer * layers
full = layers * (hid * nh * hd + 2 * hid * nkv * hd + nh * hd * hid + 3 * hid * inter + 2 * hid + 2 * hd) \
    + vocab * hid + hid
bench_b = json.load(open(os.path.join(INP, "bench_lm_cpu_s2_b.json")))
q06 = [x for x in bench_b["results"] if x["model_shape"] == "qwen3-0.6B"][0]["parameters_total"]
check("F1", "(11), S14", "LoRA r = 8 on q, k, v, o of Qwen3-0.6B: trainable count and share",
      full == q06 and lora == 2_293_760, per_layer=per_layer, trainable=lora, total=full,
      total_from_s2_build=q06, share_percent=fl(100 * lora / full, 4))

# =====================================================================================================
# G. Claim score: equation (13)
# =====================================================================================================
log("== G. Claim score")
pe, Pi = sp.symbols("p_ent Pi", nonnegative=True)
s_expr = 1 - pe * Pi
check("G1", "(13)", "s(c) decreases in p_ent and Pi; inferred claims (Pi <= 1) score at least 1 - p_ent",
      sp.diff(s_expr, pe) == -Pi and sp.diff(s_expr, Pi) == -pe
      and sp.simplify((s_expr - (1 - pe)) - pe * (1 - Pi)) == 0)
s2 = json.load(open(os.path.join(INP, "s2_checks.json")))
dr = s2["decision_rule"]
check("G2", "(14)", "S2 unit cases of the decision rule (re-used from s2_checks.json, not re-run)",
      dr["correct"] == dr["cases"] == 8, cases=dr["cases"], correct=dr["correct"])

# =====================================================================================================
# H. Conformal acceptance: equations (15)-(16); Supplementary Equations S5-S8
# =====================================================================================================
log("== H. Conformal acceptance, finite-sample bound, drift")
al, nn = sp.symbols("alpha n", positive=True)
check("H1", "(15), S5", "k/(n+1) = floor(alpha (n+1))/(n+1) <= alpha",
      all(sp.floor(a * (n_ + 1)) / (n_ + 1) <= a for a in (sp.Rational(1, 20), sp.Rational(1, 10), sp.Rational(1, 5))
          for n_ in range(1, 2001)))
nmin = {str(a): int(min(n_ for n_ in range(1, 100) if math.floor(a * (n_ + 1)) >= 1)) for a in (0.05, 0.10, 0.20)}
check("H2", "(15)", "smallest calibration size giving k >= 1 is ceil(1/alpha) - 1",
      nmin == {"0.05": 19, "0.1": 9, "0.2": 4}, **{f"alpha={k}": v for k, v in nmin.items()})
table = {}
for n_ in (19, 50, 100, 200, 500, 1000):
    k_ = math.floor(0.05 * (n_ + 1))
    table[str(n_)] = {"k": k_, "k_over_n_plus_1": fl(k_ / (n_ + 1), 4)}
R["k_table_alpha_0.05"] = table
nnum = sp.Symbol("N", positive=True, integer=True)
j = sp.Symbol("j", integer=True)
kk = sp.Symbol("k", positive=True, integer=True)
check("H3", "S5", "uniform rank on {1,...,n+1}: P(rank <= k) = k/(n+1)",
      sp.simplify(sp.summation(1 / (nn + 1), (j, 1, kk)) - kk / (nn + 1)) == 0)

# --- S2 simulation model in closed form ---------------------------------------------------------------
x = sp.Symbol("x", nonnegative=True)
G_P = 5 * x ** 4 - 4 * x ** 5                               # s = 1 - t, t ~ Beta(2, 4)  =>  s ~ Beta(4, 2)
G_Q = 10 * x ** 3 - 15 * x ** 4 + 6 * x ** 5                # drift: t ~ Beta(3, 3)       =>  s ~ Beta(3, 3)
check("H4", "S6", "score CDFs: Beta(4,2) and Beta(3,3) as polynomials",
      sp.simplify(sp.integrate(20 * x ** 3 * (1 - x), (x, 0, x)) - G_P) == 0
      and sp.simplify(sp.integrate(30 * x ** 2 * (1 - x) ** 2, (x, 0, x)) - G_Q) == 0)
pu, lam = sp.Rational(1, 10), sp.Integer(9)
zz = sp.Symbol("z")
pgf = (1 - pu + pu * zz) * sp.exp(lam * pu * (zz - 1))       # J = Bernoulli(0.1) + Poisson(0.9)
F_P = sp.simplify(1 - pgf.subs(zz, 1 - G_P))
F_Q = sp.simplify(1 - pgf.subs(zz, 1 - G_Q))
p_inf = sp.simplify(pgf.subs(zz, 0))
check("H5", "S6", "r = min unsupported score: F(x) = 1 - (1 - 0.1 G(x)) exp(-0.9 G(x)); P(r = inf) = 0.9 e^-0.9",
      sp.simplify(p_inf - sp.Rational(9, 10) * sp.exp(-sp.Rational(9, 10))) == 0,
      P_r_infinite=fl(sp.N(p_inf), 6))

fP = sp.lambdify(x, F_P, "mpmath")
fQ = sp.lambdify(x, F_Q, "mpmath")
dP = sp.lambdify(x, sp.diff(F_P, x), "mpmath")
dQ = sp.lambdify(x, sp.diff(F_Q, x), "mpmath")
F1_P = fP(1)
F1_Q = fQ(1)


def exact_rate(n_, Fq, alpha=0.05):
    """E[F_test(tau_hat)] with tau_hat the k-th smallest of n i.i.d. calibration r-values (F_P)."""
    k_ = math.floor(alpha * (n_ + 1))
    c = mp.mpf(n_) * mp.binomial(n_ - 1, k_ - 1)
    dens = lambda t: c * fP(t) ** (k_ - 1) * (1 - fP(t)) ** (n_ - k_) * dP(t)
    cont = mp.quad(lambda t: Fq(t) * dens(t), [0, 0.25, 0.5, 0.75, 1])
    p_tau_inf = sum(mp.binomial(n_, i) * F1_P ** i * (1 - F1_P) ** (n_ - i) for i in range(0, k_))
    return cont + Fq(1) * p_tau_inf, k_


sim = {(d["n_cal"], d["drift"]): d for d in s2["conformal_simulation"]["results"]}
xs = np.linspace(0, 1, 20001)
FPn = np.array([float(fP(t)) for t in xs])
FQn = np.array([float(fQ(t)) for t in xs])
delta_plus = float(np.max(FQn - FPn))
x_star = float(xs[np.argmax(FQn - FPn)])
tv = 0.5 * float(mp.quad(lambda t: abs(dQ(t) - dP(t)), [0, 0.25, 0.5, 0.75, 1]))
drift_rows = []
all_ok = True
for n_ in (50, 200, 1000):
    pe_, k_ = exact_rate(n_, fP)
    pq_, _ = exact_rate(n_, fQ)
    se = sim[(n_, False)]
    sd = sim[(n_, True)]
    row = {"n": n_, "k": k_, "bound": fl(k_ / (n_ + 1), 4),
           "exact_exchangeable": fl(pe_, 4), "s2_sim_exchangeable": se["P_any_accepted_unsupported"],
           "s2_sim_halfwidth": se["P_any_95CI_halfwidth"],
           "exact_drift": fl(pq_, 4), "s2_sim_drift": sd["P_any_accepted_unsupported"],
           "s2_sim_drift_halfwidth": sd["P_any_95CI_halfwidth"],
           "drift_bound_k_n1_plus_delta": fl(k_ / (n_ + 1) + delta_plus, 4),
           "drift_bound_tv": fl(k_ / (n_ + 1) + tv, 4)}
    drift_rows.append(row)
    all_ok &= float(pe_) <= k_ / (n_ + 1) + 1e-12
    all_ok &= float(pq_) <= k_ / (n_ + 1) + delta_plus + 1e-9 and delta_plus <= tv + 1e-6
    all_ok &= abs(float(pe_) - se["P_any_accepted_unsupported"]) <= 2.0 * max(se["P_any_95CI_halfwidth"], 0.004)
    all_ok &= abs(float(pq_) - sd["P_any_accepted_unsupported"]) <= 2.0 * max(sd["P_any_95CI_halfwidth"], 0.004)
check("H6", "(15), (16), S6-S7", "exact rates of the S2 simulation model match the S2 Monte Carlo; "
      "drift rate <= k/(n+1) + Delta_+ <= k/(n+1) + d_TV", all_ok,
      delta_plus=fl(delta_plus, 4), at_score=fl(x_star, 3), d_TV=fl(tv, 4), rows=drift_rows)
R["drift"] = {"delta_plus": delta_plus, "d_tv": tv, "x_star": x_star, "rows": drift_rows}


def sample_r(nr, drift=False):
    """r-values of nr narratives from the S2 model (np.inf if no unsupported claim)."""
    J = (rng.random(nr) < 0.1).astype(int) + rng.poisson(0.9, nr)
    tot = int(J.sum())
    a, b_ = (3.0, 3.0) if drift else (2.0, 4.0)
    s_ = 1 - rng.beta(a, b_, tot)
    r = np.full(nr, np.inf)
    if tot:
        idx = np.repeat(np.arange(nr), J)
        np.minimum.at(r, idx, s_)
    return r


def tau_hat(rcal, alpha=0.05):
    k_ = math.floor(alpha * (rcal.size + 1))
    if k_ < 1:
        return -np.inf
    jit = rng.random(rcal.size) * 1e-12                     # seeded jitter breaks ties at +inf
    return np.sort(np.where(np.isinf(rcal), 2.0 + jit, rcal))[k_ - 1]


reps = 20000
fdr_ok = True
mc = {}
for n_ in (19, 50, 200):
    bad = 0
    for _ in range(reps):
        th = tau_hat(sample_r(n_))
        rt = sample_r(1)[0]
        bad += (rt <= th) and np.isfinite(rt)
    mc[str(n_)] = {"P_any": fl(bad / reps, 4), "bound": fl(math.floor(0.05 * (n_ + 1)) / (n_ + 1), 4),
                   "halfwidth": fl(1.96 * math.sqrt((bad / reps) * (1 - bad / reps) / reps), 3)}
check("H7", "(15)", "Monte Carlo of the guarantee with ties at +inf (20,000 periods each)",
      all(v["P_any"] - v["halfwidth"] <= v["bound"] for v in mc.values()), **mc)

# FDR <= P(V >= 1): per-narrative false-discovery proportion never exceeds the indicator
claims_V = rng.integers(0, 4, 100000)
claims_A = claims_V + rng.integers(0, 10, 100000)
fdp = claims_V / np.maximum(1, claims_A)
check("H8", "(15), S5", "V/max(1, A) <= 1{V >= 1} for every narrative, so FDR <= P(V >= 1)",
      bool(np.all(fdp <= (claims_V >= 1))))

# training-conditional law: F(tau_hat) ~ Beta(k, n + 1 - k) for continuous r; beta-binomial P4 test
n_c = 200
k_c = math.floor(0.05 * (n_c + 1))
covs = []
for _ in range(20000):
    u = np.sort(rng.random(n_c))
    covs.append(u[k_c - 1])
covs = np.array(covs)
mean_th, var_th = k_c / (n_c + 1), k_c * (n_c + 1 - k_c) / ((n_c + 1) ** 2 * (n_c + 2))
check("H9", "S8", "conditional error rate F(tau_hat) ~ Beta(k, n+1-k): mean and variance",
      abs(covs.mean() - mean_th) < 0.001 and abs(covs.var() - var_th) / var_th < 0.05,
      mean_mc=fl(covs.mean(), 4), mean_theory=fl(mean_th, 4), sd_mc=fl(covs.std(), 4),
      sd_theory=fl(math.sqrt(var_th), 4), P_F_tau_above_0_065=fl(np.mean(covs > 0.065), 3))


def betabin_crit(Nt, k_, n_, level=0.05):
    a_, b_ = k_, n_ + 1 - k_
    logB = lambda a, b: mp.loggamma(a) + mp.loggamma(b) - mp.loggamma(a + b)
    pmf = [mp.exp(mp.log(mp.binomial(Nt, c)) + logB(c + a_, Nt - c + b_) - logB(a_, b_)) for c in range(Nt + 1)]
    tail = mp.mpf(0)
    crit = Nt + 1
    for c in range(Nt, -1, -1):
        tail += pmf[c]
        if tail > level:
            crit = c + 1
            break
    return crit, pmf


crit_tab = {}
for n_, Nt in ((50, 200), (200, 500), (200, 1000), (1000, 1000)):
    k_ = math.floor(0.05 * (n_ + 1))
    c_, pmf = betabin_crit(Nt, k_, n_)
    c2_, _ = betabin_crit(Nt, k_, n_, level=0.025)
    crit_tab[f"n={n_},N={Nt}"] = {"k": k_, "reject_if_count_at_least_0.05": c_,
                                  "exact_size_0.05": fl(float(sum(pmf[c_:])), 3), "share_0.05": fl(c_ / Nt, 3),
                                  "reject_if_count_at_least_0.025": c2_,
                                  "exact_size_0.025": fl(float(sum(pmf[c2_:])), 3), "share_0.025": fl(c2_ / Nt, 3)}
n_c, Nt_c = 200, 500
k_c = math.floor(0.05 * (n_c + 1))
c_c, _ = betabin_crit(Nt_c, k_c, n_c)
rej = 0
reps_bb = 4000
for _ in range(reps_bb):
    th = tau_hat(sample_r(n_c))
    rt = sample_r(Nt_c)
    rej += int(np.sum(np.isfinite(rt) & (rt <= th))) >= c_c
check("H10", "S8", "beta-binomial falsification rule for P4 keeps its size <= 0.05 under exchangeability",
      rej / reps_bb - 1.96 * math.sqrt(0.05 * 0.95 / reps_bb) <= 0.05, critical_values=crit_tab,
      mc_size_n200_N500=fl(rej / reps_bb, 3), periods=reps_bb)
R["betabin_critical"] = crit_tab

# naive per-period Clopper-Pearson rule (lower bound > alpha) for comparison: its false-alarm rate
def cp_lower(c, Nt, level=0.95):
    """One-sided lower Clopper-Pearson bound: the (1 - level) quantile of Beta(c, Nt - c + 1), by bisection."""
    if c == 0:
        return 0.0
    lo_, hi_ = mp.mpf(0), mp.mpf(1)
    for _ in range(80):
        mid = (lo_ + hi_) / 2
        if mp.betainc(c, Nt - c + 1, 0, mid, regularized=True) < 1 - level:
            lo_ = mid
        else:
            hi_ = mid
    return float((lo_ + hi_) / 2)


cp_c = next(c for c in range(Nt_c + 1) if cp_lower(c, Nt_c) > 0.05)
fa = 0
for _ in range(reps_bb):
    th = tau_hat(sample_r(n_c))
    rt = sample_r(Nt_c)
    fa += int(np.sum(np.isfinite(rt) & (rt <= th))) >= cp_c
check("H11", "S8", "per-period Clopper-Pearson rule ignores calibration variability (false-alarm rate > 0.05)",
      fa / reps_bb > 0.05, cp_reject_if_count_at_least=cp_c, cp_false_alarm_rate=fl(fa / reps_bb, 3))
R["cp_false_alarm"] = fa / reps_bb

# =====================================================================================================
# I. Grounding limit: equation (18); Supplementary Equation S9
# =====================================================================================================
log("== I. Grounding limit")
rho, s_red = sp.symbols("rho s", positive=True)
surv = 1 - sp.Product(rho, (sp.Symbol("i"), 1, s_red)).doit()
check("I1", "(18), S9", "MCAR masking at rate rho with s-fold redundancy keeps a fact expressible w.p. 1 - rho^s",
      sp.simplify(surv - (1 - rho ** s_red)) == 0, expression=str(surv))


def narratives_ground(nr, kappa0, rho_, s_, G=20):
    """Toy incidents: |G_u| = 20 ground-truth facts; each observable w.p. kappa0 and supported by s_ features,
    each masked MCAR w.p. rho_. Narrator: claim for an expressible fact w.p. 0.6 (support score ~ Beta(6,2));
    for a true but unexpressible fact w.p. 0.1 (unsupported, score ~ Beta(2,4)); Poisson(0.5) false claims
    (unsupported). At most 12 claims. Returns per-narrative arrays."""
    out = []
    for _ in range(nr):
        obs = rng.random(G) < kappa0
        alive = (rng.random((G, s_)) >= rho_).any(1)
        expr = obs & alive
        cl = []                                              # (score s, unsupported?, ground-truth index or -1)
        for g in range(G):
            if expr[g] and rng.random() < 0.6:
                cl.append((1 - rng.beta(6, 2), False, g))
            elif (not expr[g]) and rng.random() < 0.1:
                cl.append((1 - rng.beta(2, 4), True, g))
        for _ in range(rng.poisson(0.5)):
            cl.append((1 - rng.beta(2, 4), True, -1))
        rng.shuffle(cl)
        out.append((cl[:12], expr.mean()))
    return out


def r_of(cl):
    v = [s_ for s_, u, _ in cl if u]
    return min(v) if v else np.inf


g_rows = []
g_ok = True
for s_ in (1, 2, 3):
    for rho_ in (0.0, 0.25, 0.5, 0.75, 1.0):
        comp, kap, viol, anyv = [], [], 0, []
        for rep in range(20):
            cal = narratives_ground(200, 0.8, rho_, s_)
            th = tau_hat(np.array([r_of(c) for c, _ in cal]))
            for cl, k_ in narratives_ground(50, 0.8, rho_, s_):
                acc = [(s0, u, g) for s0, u, g in cl if s0 <= th]
                cu = len({g for _, _, g in acc if g >= 0}) / 20
                v = any(u for _, u, _ in acc)
                comp.append(cu)
                kap.append(k_)
                anyv.append(v)
                viol += cu > min(k_ + v, 12 / 20) + 1e-12      # equation (18) with m_max = 12, g_max = 1
        ceiling = float(np.mean(kap)) + 0.05
        g_rows.append({"s": s_, "rho": rho_, "E_kappa_theory": fl(0.8 * (1 - rho_ ** s_), 4),
                       "E_kappa_sim": fl(np.mean(kap), 4), "E_comp_sim": fl(np.mean(comp), 4),
                       "P_any_accepted_unsupported": fl(np.mean(anyv), 4), "ceiling_E_kappa_plus_alpha": fl(ceiling, 4),
                       "per_narrative_violations": viol})
        g_ok &= viol == 0 and np.mean(comp) <= np.mean(kap) + np.mean(anyv) + 1e-12
        g_ok &= abs(np.mean(kap) - 0.8 * (1 - rho_ ** s_)) < 0.01
check("I2", "(18), S9", "toy simulation: Comp_u <= min(kappa_u + 1{V_u >= 1}, m_max g_max/|G_u|) in every narrative; "
      "E[Comp] <= E[kappa] + P(V >= 1); E[kappa] = kappa0 (1 - rho^s)", g_ok, rows=g_rows)
R["grounding_rows"] = g_rows

# =====================================================================================================
# J. Base rates and metrics: equations (17), (19)-(22); Supplementary Equations S13, S15
# =====================================================================================================
log("== J. Base rates and metric identities")
tpr, fpr, pi_, ppv = sp.symbols("TPR FPR pi PPV", positive=True)
joint_tp, joint_fp = tpr * pi_, fpr * (1 - pi_)
ppv_expr = joint_tp / (joint_tp + joint_fp)
fpr_max = sp.solve(sp.Eq(ppv_expr, ppv), fpr)[0]
vals = {}
for pv_, tv_, fv_ in ((0.01, 0.95, 0.01), (0.01, 0.95, 0.001), (0.001, 0.95, 0.01), (0.1, 0.95, 0.01)):
    vals[f"pi={pv_},TPR={tv_},FPR={fv_}"] = fl(ppv_expr.subs({pi_: pv_, tpr: tv_, fpr: fv_}), 4)
fm = fl(fpr_max.subs({pi_: 0.01, tpr: 0.95, ppv: 0.9}), 4)
check("J1", "(19), S13", "Bayes PPV; FPR needed for PPV = 0.9 at pi = 0.01, TPR = 0.95",
      sp.simplify(fpr_max - tpr * pi_ * (1 - ppv) / (ppv * (1 - pi_))) == 0 and abs(fm - 0.001066) < 2e-6,
      ppv_values=vals, fpr_max=fm)
R["ppv"] = {"values": vals, "fpr_max": fm}

TP, FP, TN, FN = sp.symbols("TP FP TN FN", positive=True)
prec, rec = TP / (TP + FP), TP / (TP + FN)
f1 = 2 * prec * rec / (prec + rec)
n_all = TP + FP + TN + FN
# Pearson correlation of the indicator pair (prediction, label) from the 2x2 table
Ey, Eyh, Eyyh = (TP + FN) / n_all, (TP + FP) / n_all, TP / n_all
pear = (Eyyh - Ey * Eyh) / sp.sqrt(Ey * (1 - Ey) * Eyh * (1 - Eyh))
mcc = (TP * TN - FP * FN) / sp.sqrt((TP + FP) * (TP + FN) * (TN + FP) * (TN + FN))
num_ok = all(abs(float(pear.subs(d) - mcc.subs(d))) < 1e-12 for d in
             ({TP: a, FP: b, TN: c, FN: e} for a, b, c, e in rng.integers(1, 500, (200, 4))))
check("J2", "(20), S15", "F1 = 2TP/(2TP+FP+FN); MCC equals the Pearson correlation of prediction and label",
      sp.simplify(f1 - 2 * TP / (2 * TP + FP + FN)) == 0
      and sp.simplify(pear ** 2 - mcc ** 2) == 0 and num_ok)
bal = (tpr + (1 - fpr)) / 2
check("J3", "(22)", "membership-inference advantage TPR - FPR = 2 BA - 1", sp.simplify(2 * bal - 1 - (tpr - fpr)) == 0)
Nn, cc_, a_, b_ = sp.symbols("N c a b", positive=True)
kq = sp.Symbol("k", integer=True)
aut_c = sp.summation((cc_ + cc_) / 2, (kq, 1, Nn - 1)) / (Nn - 1)
aut_lin = sp.simplify(sp.summation(((a_ - b_ * kq) + (a_ - b_ * (kq + 1))) / 2, (kq, 1, Nn - 1)) / (Nn - 1))
check("J4", "(21)", "AUT of a constant series is that constant; of a linear decline a - b k it is a - b(N+1)/2",
      sp.simplify(aut_c - cc_) == 0 and sp.simplify(aut_lin - (a_ - b_ * (Nn + 1) / 2)) == 0,
      aut_linear=str(aut_lin))
# narration metrics (equation 17) on random labelled claim sets: CR <= UR <= 1 - CitR, all in [0, 1]
def narration_metrics(claims, G):
    """claims: dicts with true_gt, matched (set of ground-truth ids), ent_cited, ent_all, contra, cites
    (list of bools: does each cited fact support the claim?). G: number of ground-truth facts."""
    n_c = len(claims)
    factp = sum(c["true_gt"] for c in claims) / n_c
    comp = len(set().union(*[c["matched"] for c in claims if c["true_gt"]])) / G
    n_cit = sum(len(c["cites"]) for c in claims)
    citp = sum(sum(c["cites"]) for c in claims) / n_cit
    citr = sum(c["ent_cited"] for c in claims) / n_c
    ur = sum(not c["ent_all"] for c in claims) / n_c
    cr = sum(c["contra"] for c in claims) / n_c
    return factp, comp, citp, citr, ur, cr


ok_m = True
for _ in range(5000):
    G = int(rng.integers(5, 30))
    cl = []
    for _ in range(int(rng.integers(1, 13))):
        ent_all = bool(rng.random() < 0.8)
        ent_cited = ent_all and bool(rng.random() < 0.9)      # cited facts entail => all facts entail
        contra = (not ent_all) and bool(rng.random() < 0.3)   # contradicted => not entailed
        true_gt = bool(rng.random() < (0.95 if ent_all else 0.3))
        cl.append({"true_gt": true_gt, "matched": set(rng.integers(0, G, rng.integers(0, 3)).tolist()),
                   "ent_cited": ent_cited, "ent_all": ent_all, "contra": contra,
                   "cites": [bool(v) for v in rng.random(int(rng.integers(1, 7))) < 0.85]})
    fp_, cp_, ci_p, ci_r, ur_, cr_ = narration_metrics(cl, G)
    ok_m &= 0 <= cr_ <= ur_ <= 1 - ci_r + 1e-12 and all(0 <= v <= 1 for v in (fp_, cp_, ci_p, ci_r))
check("J5", "(17)", "metric relations on 5,000 random labelled claim sets: 0 <= CR <= UR <= 1 - CitR",
      ok_m, claim_sets=5000)

# =====================================================================================================
# K. Generation cost: equation (25); Supplementary Equation S16
# =====================================================================================================
log("== K. Generation cost")
bench = json.load(open(os.path.join(INP, "bench_lm_cpu_s2.json")))["results"] + bench_b["results"] + \
    [json.load(open(os.path.join(INP, "bench_llama32_cpu.json.llama3.2-1B.bf16.json")))]
P_active = {"gemma4-E2B-text": 2.3e9}                       # model card: 2.3 B effective parameters
bw = {}
for b_ in bench:
    pa = P_active.get(b_["model_shape"], b_.get("parameters_total", b_.get("parameters")))
    bw[b_["model_shape"]] = {"decode_tok_s": b_["decode_tokens_per_s"], "P_read": pa,
                             "implied_GB_s": fl(b_["decode_tokens_per_s"] * pa * 2 / 1e9, 4)}
big = [v["implied_GB_s"] for k, v in bw.items() if v["P_read"] >= 1e9]
bmean, bsd = float(np.mean(big)), float(np.std(big, ddof=1))
pred = {}
for name, bpw in (("Q8_0", 8.5), ("Q4_K (4.5 bits)", 4.5)):
    v = bmean * 1e9 / (2.3e9 * bpw / 8)
    t = 1500 / 383.6 + 300 / v
    pred[name] = {"decode_tok_s": fl(v, 3), "seconds_per_narrative": fl(t, 3)}
flops = 2 * 2.3e9 * (1500 + 300)
t_bf16 = 1500 / 383.6 + 300 / 4.25
check("K1", "(25), S16", "decoding is memory-bound: implied bandwidth v_dec P_a b_w is about constant "
      "across models >= 1 B", bsd / bmean < 0.10, implied=bw, mean_GB_s=fl(bmean, 4), cv=fl(bsd / bmean, 3),
      t_gen_bf16_s=fl(t_bf16, 4), predictions_gemma4_e2b=pred, flops_per_narrative=fl(flops, 3))
R["cost"] = {"implied": bw, "mean_GB_s": bmean, "cv": bsd / bmean, "pred": pred, "t_bf16": t_bf16,
             "flops": flops, "ledger_share_of_bf16": R["ledger_ms_per_report"] / 1e3 / t_bf16}
check("K2", "(24)-(25)", "ledger cost per report is a negligible share of generation time",
      R["cost"]["ledger_share_of_bf16"] < 1e-3, share=fl(R["cost"]["ledger_share_of_bf16"], 3))

# =====================================================================================================
R["n_checks"] = len(R["checks"])
R["n_pass"] = sum(c["pass"] for c in R["checks"])
R["wall_seconds"] = round(time.time() - T0, 1)
log(f"== {R['n_pass']} of {R['n_checks']} checks passed in {R['wall_seconds']} s")
with open(os.path.join(OUT, "s3_checks.json"), "w") as fh:
    json.dump(R, fh, indent=1, default=lambda o: float(o) if isinstance(o, (np.floating, mp.mpf)) else str(o))
with open(os.path.join(OUT, "s3_checks_log.txt"), "w") as fh:
    fh.write("\n".join(LOG) + "\n")
