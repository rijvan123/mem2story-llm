# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Fig. 5 - Internal working (R3 diagram 5): (a) narration and validation engine,
(b) integrity and provenance engine."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "figures")
from figstyle import *

H = 11.4
fig, ax = new_fig(H)
fit = []
S = FS_SMALL
purple = "#8a3d6b"

def tb(x, y, w, h, text, kind, fs=S, **kw):
    if "$" not in text:
        fit.append((text[:18], text, fs, w - 0.14))
    return box(ax, x, y, w, h, text, kind=kind, fs=fs, **kw)

# ======================================================================= panel a, row 1 (left -> right)
panel_letter(ax, 0.02, H - 0.02, "a")
r1y, r1h = H - 3.00, 2.62
fx, fw = 0.30, 3.98
box(ax, fx, r1y, fw, r1h, "", kind="derived")
label(ax, fx + fw / 2, r1y + r1h - 0.24, "Evidence facts F", fs=FS, weight="bold")
label(ax, fx + 0.12, r1y + r1h - 0.50, r"$f_k$ = (modality, artefact, value,", fs=S, ha="left", va="top")
label(ax, fx + 0.12, r1y + r1h - 0.79, r"benign quantile $q_k$, window,", fs=S, ha="left", va="top")
t = "source SHA-256)\nE2: 55 memory features, 9 groups\nE1: 60-s windows, event counts\n       and field statistics\nE3: 2,381 PE features, 9 groups"
label(ax, fx + 0.12, r1y + r1h - 1.08, t, fs=S, ha="left", va="top")
fit.append(("facts", t, S, fw - 0.25))

ex, ew = 4.62, 2.33
tb(ex, r1y + 1.42, ew, 1.10, "modality encoders:\nMLP or grouped\nTransformer, ≤ 5 M", "process")
box(ax, ex, r1y + 0.05, ew, 1.10, "", kind="derived")
label(ax, ex + ew / 2, r1y + 0.60, "findings $\\hat{Y}$: detection,\ncategory or family,\ntechniques, timeline", fs=S)
arrow(ax, fx + fw, r1y + 1.97, ex, r1y + 1.97)
arrow(ax, ex + ew / 2, r1y + 1.42, ex + ew / 2, r1y + 1.15)

rx_, rw_ = 7.30, 2.45
tb(rx_, r1y + 0.05, rw_, 0.80, "retrieval: top 3\nATT&CK v20.1 texts", "process")
arrow(ax, ex + ew, r1y + 0.40, rx_, r1y + 0.40)

px, pw = 10.05, 5.85
box(ax, px, r1y, pw, r1h, "", kind="privacy")
label(ax, px + pw / 2, r1y + r1h - 0.24, "Prompt (≤ 1,500 tokens)", fs=FS, weight="bold")
rows = [("fixed rules", "~250"), ("facts with IDs F0001 … (≤ 40 lines)", "~900"),
        ("findings with IDs Y01 …", "~100"), ("retrieved ATT&CK texts (r = 3)", "~250")]
yy = r1y + r1h - 0.60
for a_, b_ in rows:
    label(ax, px + 0.18, yy, a_, fs=S, ha="left")
    label(ax, px + pw - 0.18, yy, b_ + " tokens", fs=S, ha="right")
    yy -= 0.31
t = "evidence strings quoted and escaped:\n<ev n=\"7f3a91c2\">cmd.exe …</ev> is data only"
label(ax, px + 0.18, yy - 0.04, t, fs=S, ha="left", va="top")
fit.append(("prompt", t, S, pw - 0.3))
arrow(ax, rx_ + rw_, r1y + 0.40, px, r1y + 0.40)
arrow(ax, ex + ew, r1y + 1.00, px, r1y + 1.00)
label(ax, (ex + ew + px) / 2, r1y + 1.18, "findings with IDs", fs=S)
poly_arrow(ax, [(fx + fw - 0.55, r1y + r1h), (fx + fw - 0.55, r1y + r1h + 0.22), (px + 0.55, r1y + r1h + 0.22),
                (px + 0.55, r1y + r1h)])
label(ax, (fx + px) / 2 + 1.0, r1y + r1h + 0.22, "facts with IDs and digests", fs=S, bg="white")

# ======================================================================= panel a, row 2 (right -> left)
r2y, r2h = r1y - 2.95, 2.50
lx, lw_ = 12.30, 3.60
tb(lx, r2y + 0.80, lw_, 1.50, "open language model:\n2.3 B effective parameters,\n8-bit, CPU; citation-\nconstrained decoding", "process")
t = "grammar admits only listed IDs;\n≤ 300 new tokens; greedy"
label(ax, lx + lw_ / 2, r2y + 0.42, t, fs=S)
fit.append(("lm note", t, S, lw_ + 0.2))
arrow(ax, px + pw - 1.80, r1y, px + pw - 1.80, r2y + 2.30)

nx, nw = 8.25, 3.60
box(ax, nx, r2y + 0.10, nw, r2h - 0.20, "", kind="generated")
label(ax, nx + nw / 2, r2y + r2h - 0.40, "Narrative N (generated)", fs=FS, weight="bold", bg="white")
label(ax, nx + nw / 2, r2y + 1.05, "“Code was injected into\nthree processes [F0012,\nF0019]. The Security log\nwas cleared [F0031].”",
      fs=S, bg="white")
arrow(ax, lx, r2y + 1.40, nx + nw, r2y + 1.40)

cx_, cw_ = 5.65, 2.15
box(ax, cx_, r2y + 0.70, cw_, 1.40, "", kind="process")
label(ax, cx_ + cw_ / 2, r2y + 1.40, "claims $c_1 \\ldots c_m$,\ntyped observed\nor inferred", fs=S)
arrow(ax, nx, r2y + 1.40, cx_ + cw_, r2y + 1.40)

vx, vw = 2.70, 2.50
tb(vx, r2y + 0.10, vw, r2h - 0.20, "validators\nV1 citation and hash\nV2 value and entity\nV3 entailment score\nV4 ATT&CK v20.1\n       consistency\nV5 timeline and\n       cross-modal",
   "control", align="left", valign="top")
arrow(ax, cx_, r2y + 1.40, vx + vw, r2y + 1.40)

dx_, dw_ = 0.10, 2.15
box(ax, dx_, r2y + 0.10, dw_, r2h - 0.20, "", kind="control")
label(ax, dx_ + dw_ / 2, r2y + 1.88, "score $s(c)$,\nthreshold $\\hat{\\tau}$,\nnovelty gate", fs=S, weight="bold")
fit.append(("score title", "threshold $\\hat{\\tau}$,\nnovelty gate", S, dw_ - 0.20))
for i, (k, t) in enumerate([("validated", "keep"), ("unsupported", "remove, flag"), ("withheld", "withhold, refer")]):
    yk = r2y + 1.08 - i * 0.36
    mark(ax, dx_ + 0.24, yk, k)
    label(ax, dx_ + 0.42, yk, t, fs=S, ha="left")
    fit.append((t, t, S, dw_ - 0.5))
arrow(ax, vx, r2y + 1.40, dx_ + dw_, r2y + 1.40)

# ======================================================================= panel b
pby = r2y - 0.30
panel_letter(ax, 0.02, pby, "b")
ey, eh = pby - 4.00, 3.80
box(ax, 0.35, ey, 4.55, eh, "", kind="ledger")
label(ax, 0.35 + 4.55 / 2, ey + eh - 0.25, "ledger entry e(i)", fs=FS, weight="bold")
fields = ["evidence ID (pseudonymised)", "SHA-256 of the acquired item,\n   fact set or narrative",
          "action: acquire, extract, narrate,\n   validate or report", "model hash and prompt hash",
          "seed and decoding settings", "pseudonymised actor", "timestamp token (local key)", "h(i−1)"]
yy = ey + eh - 0.52
for f_ in fields:
    label(ax, 0.50, yy, "• " + f_, fs=S, ha="left", va="top")
    fit.append((f_[:18], "• " + f_, S, 4.3))
    yy -= 0.285 * (f_.count("\n") + 1) + 0.05

# chain
cyc = ey + eh - 0.45
for i, (t, x) in enumerate([("e(i−1)", 5.35), ("e(i)", 7.05), ("e(i+1)", 8.75)]):
    tb(x, cyc - 0.28, 1.30, 0.56, t, "ledger")
    if i:
        arrow(ax, x - 0.40, cyc, x, cyc, color=purple)
label(ax, 5.35, cyc - 0.62, "h(i) = H(e(i) ‖ h(i−1)), with H = SHA-256", fs=S, ha="left")
fit.append(("formula", "h(i) = H(e(i) ‖ h(i−1)), with H = SHA-256", S, 5.0))

# Merkle tree (root on top)
leaf_y = ey + 0.15
leaves = [5.35 + k * 1.10 for k in range(4)]
for k, lx_ in enumerate(leaves):
    tb(lx_, leaf_y, 0.90, 0.42, f"h{k + 1}", "ledger")
mid_y = leaf_y + 0.78
mids = [(leaves[0] + leaves[1]) / 2 + 0.45, (leaves[2] + leaves[3]) / 2 + 0.45]
for k, m in enumerate(mids):
    tb(m - 0.50, mid_y, 1.00, 0.42, ["h12", "h34"][k], "ledger")
    for j in (0, 1):
        ax.plot([leaves[2 * k + j] + 0.45, m], [leaf_y + 0.42, mid_y], color=purple, lw=1.0)
root_y = mid_y + 0.78
root_x = (mids[0] + mids[1]) / 2
tb(root_x - 0.95, root_y, 1.90, 0.45, "Merkle root R", "ledger")
for m in mids:
    ax.plot([m, root_x], [mid_y + 0.42, root_y], color=purple, lw=1.0)
tb(root_x + 1.25, root_y - 0.12, 1.45, 0.70, "signed\n(local key)", "control")
arrow(ax, root_x + 0.95, root_y + 0.22, root_x + 1.25, root_y + 0.22, color=purple)

# verification and tamper tests
vx0, vw0 = 10.60, 5.30
box(ax, vx0, ey, vw0, eh, "", kind="plain")
label(ax, vx0 + vw0 / 2, ey + eh - 0.25, "Verification walk and tamper tests", fs=FS, weight="bold")
t = "recompute every h(i) from the first entry\nand the Merkle root of each batch; compare\nwith the stored and signed values"
label(ax, vx0 + 0.15, ey + eh - 0.52, t, fs=S, ha="left", va="top")
fit.append(("verify", t, S, vw0 - 0.3))
ex_ = ["one byte of an acquired file changed:\ndigest mismatch",
       "entry deleted or reordered: chain\nbreaks at that entry",
       "generated narrative re-entered as\n‘acquire’: action and store check fails"]
yy = ey + eh - 1.55
for t in ex_:
    mark(ax, vx0 + 0.30, yy - 0.15, "unsupported")
    label(ax, vx0 + 0.52, yy, t, fs=S, ha="left", va="top")
    fit.append((t[:18], t, S, vw0 - 0.7))
    yy -= 0.70

lo = ey - 0.08
ax.set_ylim(lo, H)
fig.set_size_inches(WIDTH_CM * CM, (H - lo) * CM)
print("figure height cm:", round(H - lo, 2))
save(fig, "Fig5_internal_working", OUT_DIR)
check_fit(fit, rep := [])
print("\n".join(rep) or "fit ok", "| bottom", round(ey, 2))
