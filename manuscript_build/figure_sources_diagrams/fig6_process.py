# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Fig. 6 - Process flow diagram (R3 diagram 6): operational order, every decision point and the
standard or legal clause each step implements (grey italic tags).

Layout: a U-shaped main flow (left column down, bottom row right, right column up) plus a separate
period-triggered drift-monitoring loop at the top right that feeds back into fact extraction.
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "figures")
from figstyle import *

H = 9.75
fig, ax = new_fig(H)
fit, dfit = [], []
S = FS_SMALL
TAG_BG = "#ececec"
LINE_H = 0.29          # line pitch of 7 pt text at linespacing 1.15, in cm


def tag(x, y, text, ha="right"):
    label(ax, x, y, text, fs=S, ha=ha, color="#333333", bg=TAG_BG, style="italic")


def step(cx, cy, w, h, text, kind="process", rad=0.12, tag_text=None):
    """Box centred at (cx, cy); optional clause tag as the last line inside the box."""
    if tag_text:
        box(ax, cx - w / 2, cy - h / 2, w, h, "", kind=kind, rad=rad)
        nt = tag_text.count("\n") + 1
        tag_c = cy - h / 2 + 0.07 + nt * LINE_H / 2
        txt_c = (cy + h / 2 + (tag_c + nt * LINE_H / 2)) / 2
        label(ax, cx, txt_c, text, fs=S, bg="white" if STYLE[kind]["hatch"] else None)
        label(ax, cx, tag_c, tag_text, fs=S, color="#333333", style="italic")
        fit.append((text[:18], text, S, w - 0.16))
        fit.append((tag_text[:18], tag_text, S, w - 0.16))
    else:
        box(ax, cx - w / 2, cy - h / 2, w, h, text, kind=kind, fs=S, rad=rad)
        fit.append((text[:18], text, S, w - 0.16))


def dmd(cx, cy, w, h, text):
    diamond(ax, cx, cy, w, h, text, fs=S)
    n = text.count("\n") + 1
    half_txt = n * LINE_H / 2 + 0.03
    allowed = w * (1 - half_txt / (h / 2))
    dfit.append((text.replace("\n", " ")[:18], text, S, allowed))


# =============================================================== left column (top to bottom)
TX = 1.97                      # right edge of the clause-tag column
LX0, LW = 2.05, 3.50           # main column
LC = LX0 + LW / 2
BH, GAP = 0.66, 0.30
yt = H - 0.18

ys = {}
def place(name, h):
    global yt
    c = yt - h / 2
    ys[name] = (c, h)
    yt = c - h / 2 - GAP
    return c

c = place("trigger", 0.62)
step(LC, c, LW, 0.62, "Incident trigger: alert\nor analyst request", rad=0.30)
tag(TX, c + 0.15, "SP 800-61r3"); tag(TX, c - 0.17, "CSF RS.MA-02")

seq = [("acquire", "Acquire memory, event-log\nand PE-file features", "process", ["ISO/IEC 27037", "SP 800-86 §3.1"]),
       ("hash", "Hash (SHA-256); ledger\n‘acquire’ entry", "ledger", ["CSF RS.AN-07", "BSA s. 63(4)"])]
prev = "trigger"
for name, text, kind, tags in seq:
    c = place(name, BH)
    pc, ph = ys[prev]
    arrow(ax, LC, pc - ph / 2, LC, c + BH / 2)
    step(LC, c, LW, BH, text, kind)
    for k, t in enumerate(tags):
        tag(TX, c + (len(tags) - 1) * 0.16 - k * 0.32, t)
    prev = name

DW, DH = 2.60, 1.15
c = place("digest", DH)
pc, ph = ys[prev]
arrow(ax, LC, pc - ph / 2, LC, c + DH / 2)
dmd(LC, c, DW, DH, "digest\nverified?")
tag(TX, c, "ISO/IEC 27037")
prev = "digest"
y_digest = c

seq = [("gap", "Gap and tamper detection;\nflags kept as gap facts", "control", ["SP 800-86 §3.2"]),
       ("minimise", "Minimise fields; HMAC\npseudonyms (user, host, IP)", "privacy", ["GDPR Art. 25(1)", "DPDP r. 6"]),
       ("extract", "Extract typed, hashed\nevidence facts", "derived", ["ISO/IEC 27042"]),
       ("findings", "Findings: detection, family,\ntechnique, timeline", "derived", ["SP 800-86 §3.3"])]
for name, text, kind, tags in seq:
    c = place(name, BH)
    pc, ph = ys[prev]
    arrow(ax, LC, pc - ph / 2, LC, c + BH / 2)
    step(LC, c, LW, BH, text, kind)
    for k, t in enumerate(tags):
        tag(TX, c + (len(tags) - 1) * 0.16 - k * 0.32, t)
    prev = name
label(ax, LC + 0.12, ys["digest"][0] - DH / 2 - 0.13, "yes", fs=S, ha="left")

# narration: bottom-left corner of the U
c = place("narrate", BH)
pc, ph = ys[prev]
arrow(ax, LC, pc - ph / 2, LC, c + BH / 2)
step(LC, c, LW, BH, "Narrate: each sentence\ncites fact IDs", "generated")
tag(TX, c + 0.16, "SP 800-86 §3.3"); tag(TX, c - 0.16, "CSF RS.AN-03")
YB = c                                   # bottom-row centre line
print(f"bottom row at y = {YB:.2f} cm")

# =============================================================== integrity failure branch
qx, qw, qh = 7.05, 3.00, 0.95
arrow(ax, LC + DW / 2, y_digest, qx - qw / 2, y_digest)
label(ax, LC + DW / 2 + 0.10, y_digest + 0.17, "no", fs=S, ha="left")
step(qx, y_digest, qw, qh, "quarantine; re-acquire\nonce; if still failing,\nexclude and log", "threat")
rx = qx - 0.75
poly_arrow(ax, [(rx, y_digest + qh / 2), (rx, ys["acquire"][0]), (LX0 + LW, ys["acquire"][0])])
label(ax, rx + 0.10, (y_digest + qh / 2 + ys["acquire"][0]) / 2 - 0.05, "retry once", fs=S, ha="left")

# =============================================================== bottom row: per-claim validation
RG0, RG1 = 5.80, 11.25
region = FancyBboxPatch((RG0, 0.06), RG1 - RG0, YB + 1.25 + 0.30 + 0.14 - 0.06,
                        boxstyle="round,pad=0,rounding_size=0.15", fc="#f4f4f4", ec="#999999", lw=1.0, zorder=0)
ax.add_patch(region)
label(ax, RG0 + 0.10, 0.27, "for each claim c", fs=S, ha="left", style="italic", color="#333333")
tag(RG1 - 0.10, 0.27, "FRE 702(b), (d); Daubert")

d1x, d1w, d1h = 7.15, 2.20, 1.05
arrow(ax, LX0 + LW, YB, d1x - d1w / 2, YB)
dmd(d1x, YB, d1w, d1h, "supported?")
d2x, d2w, d2h = 9.85, 2.20, 1.05
arrow(ax, d1x + d1w / 2, YB, d2x - d2w / 2, YB)
label(ax, d1x + d1w / 2 + 0.06, YB + 0.17, "yes", fs=S, ha="left")
dmd(d2x, YB, d2w, d2h, "accept?")

oy, oh, ow = YB + 1.25, 0.60, 2.35
for dx, dh, text, mk in [(d1x, d1h, "remove, flag:\nunsupported", "unsupported"),
                         (d2x, d2h, r"withhold: $s(c) > \hat{\tau}$" "\nor novelty gate", "withheld")]:
    arrow(ax, dx, YB + dh / 2, dx, oy - oh / 2)
    label(ax, dx + 0.10, YB + dh / 2 + 0.12, "no", fs=S, ha="left")
    box(ax, dx - ow / 2, oy - oh / 2, ow, oh, "", kind="control")
    mark(ax, dx - ow / 2 + 0.22, oy, mk)
    label(ax, dx + 0.14, oy, text, fs=S)
    fit.append((text[:18], text, S, ow - 0.50))

# =============================================================== right column (bottom to top)
RC, RW = 14.10, 3.50
RX0 = RC - RW / 2
arrow(ax, d2x + d2w / 2, YB, RX0, YB)
label(ax, d2x + d2w / 2 + 0.08, YB + 0.17, "yes", fs=S, ha="left")
kx = (d2x + d2w / 2 + RX0) / 2
mark(ax, d2x + d2w / 2 + 0.18, YB - 0.36, "validated")
label(ax, d2x + d2w / 2 + 0.33, YB - 0.36, "keep:\nvalidated", fs=S, ha="left")
fit.append(("keep validated", "validated", S, RX0 - (d2x + d2w / 2 + 0.33) - 0.04))
rh = 1.10
box(ax, RX0, YB - rh / 2, RW / 2 - 0.05, rh, "report:\nobserved\nevidence", kind="observed", fs=S)
box(ax, RC + 0.05, YB - rh / 2, RW / 2 - 0.05, rh, "", kind="generated")
label(ax, RC + RW / 4 + 0.025, YB, "report:\ngenerated\nnarrative", fs=S, bg="white")
tag(RX0 + RW, 0.27, "SP 800-86 §3.4; FRE 702; BSA s. 63", ha="right")

lh = 1.22
ly = YB + rh / 2 + GAP + lh / 2
arrow(ax, RC, YB + rh / 2, RC, ly - lh / 2)
step(RC, ly, RW, lh, "ledger ‘report’ entry;\nMerkle root; timestamp\nsigned with a local key", "ledger",
     tag_text="CSF RS.AN-06")

rdw, rdh = 2.50, 1.10
ry = ly + lh / 2 + GAP + rdh / 2
arrow(ax, RC, ly + lh / 2, RC, ry - rdh / 2)
dmd(RC, ry, rdw, rdh, "retention\nexpired?")
arrow(ax, RC - rdw / 2, ry, RC - rdw / 2 - 0.35, ry)
label(ax, RC - rdw / 2 - 0.42, ry, "no: retain,\naccess-logged", fs=S, ha="right")
label(ax, RC + 0.12, ry + rdh / 2 + 0.13, "yes", fs=S, ha="left")

dh_ = 1.50
dy = ry + rdh / 2 + GAP + dh_ / 2
arrow(ax, RC, ry + rdh / 2, RC, dy - dh_ / 2)
step(RC, dy, RW, dh_, "dispose of derived and\npseudonymised data; keep\nhash-only ledger digests", "privacy",
     tag_text="DPDP s. 8(7), r. 8(3);\nGDPR Art. 25(2)")
print(f"right column top at y = {dy + dh_ / 2:.2f} cm")

# =============================================================== period-triggered drift loop (top right)
pt_w, pt_h = 2.60, 0.62
pt_c = (RX0 + RW - pt_w / 2, H - 0.18 - pt_h / 2)
step(pt_c[0], pt_c[1], pt_w, pt_h, "Period trigger\n(drift review)", rad=0.30)
mh = 1.22
my = pt_c[1] - pt_h / 2 - GAP - mh / 2
arrow(ax, pt_c[0], pt_c[1] - pt_h / 2, pt_c[0], my + mh / 2)
step(RC, my, RW, mh, "drift monitor: finding and\nclaim error, withholding\nrate, feature shift", "process",
     tag_text="CSF ID.IM-03")
ddw, ddh = 2.70, 1.15
dmx = 10.35
arrow(ax, RX0, my, dmx + ddw / 2, my)
dmd(dmx, my, ddw, ddh, "drift over\nthreshold?")
arrow(ax, dmx, my + ddh / 2, dmx, my + ddh / 2 + 0.32)
label(ax, dmx, my + ddh / 2 + 0.47, "no: wait for the next period", fs=S)
rfh, rfw = 1.22, 3.20
rfy = my - ddh / 2 - GAP - 0.12 - rfh / 2
arrow(ax, dmx, my - ddh / 2, dmx, rfy + rfh / 2)
label(ax, dmx + 0.10, my - ddh / 2 - 0.15, "yes", fs=S, ha="left")
step(dmx, rfy, rfw, rfh, "re-fit encoders, fact\n" r"thresholds and $\hat{\tau}$ on the" "\nlatest labelled period", "process",
     tag_text="ledger new model hashes")
yex = ys["extract"][0]
poly_arrow(ax, [(dmx, rfy - rfh / 2), (dmx, yex), (LX0 + LW, yex)])
label(ax, dmx - 0.10, (rfy - rfh / 2 + yex) / 2, "re-fitting\nloop", fs=S, ha="right")

save(fig, "Fig6_process_flow", OUT_DIR)
rep = []
check_fit(fit, rep)
check_fit(dfit, rep)
print("\n".join(rep) or "fit ok")
