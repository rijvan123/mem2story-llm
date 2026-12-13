# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Fig. 1 - Conceptual diagram (R3 diagram 1). Name-free: the framework is 'the proposed framework'."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "figures")
from figstyle import *

H = 10.6
fig, ax = new_fig(H)
fit = []

def tbox(x, y, w, h, text, kind, fs=FS_SMALL, name="", **kw):
    fit.append((name or text[:20], text, fs, w - 0.2))
    return box(ax, x, y, w, h, text, kind=kind, fs=fs, **kw)

# ------------------------------------------------------------------ row 1
y1 = 6.30
tbox(0.10, y1 + 0.85, 1.75, 1.90, "Malware\nincident\n(Windows\nendpoint)", "process", fs=FS, weight="bold")

ax_x, ax_w = 2.40, 3.62
label(ax, ax_x + ax_w / 2, y1 + 3.62, "Artefacts in three evidence modalities", fs=FS, weight="bold", va="bottom")
tbox(ax_x, y1 + 2.40, ax_w, 1.12, "E2 volatile memory (primary)\nprocesses, DLLs, handles,\ninjected code, kernel modules", "plain")
tbox(ax_x, y1 + 1.20, ax_w, 1.05, "E1 host telemetry\nSysmon, Security, PowerShell\nand System event logs", "plain")
tbox(ax_x, y1 + 0.00, ax_w, 1.05, "E3 static file\nPE header, sections, imports,\nstrings, byte entropy", "plain")
arrow(ax, 1.85, y1 + 1.80, ax_x, y1 + 1.80)
label(ax, 2.20, y1 + 2.12, "leaves", fs=FS_SMALL)

dx, dw = 7.85, 2.95
tbox(dx, y1 + 1.95, dw, 1.85, "Anti-forensic action\nor collection failure\nlog clearing, disabled\nlogging, timestomping,\nhiding, packing, log\nrotation, outages",
     "threat", name="threat")
arrow(ax, dx, y1 + 2.95, ax_x + ax_w + 0.02, y1 + 2.95, color=OI["vermillion"])
label(ax, (dx + ax_x + ax_w) / 2, y1 + 2.20, "removes,\nsuppresses,\nhides or\nalters", fs=FS_SMALL)

ox, ow = 11.10, 4.80
arrow(ax, ax_x + ax_w + 0.02, y1 + 0.80, ox, y1 + 0.80)
label(ax, (ax_x + ax_w + ox) / 2, y1 + 0.52, "acquired and hashed", fs=FS_SMALL)
arrow(ax, dx + dw - 0.30, y1 + 1.95, ox + 0.22, y1 + 1.10, color=OI["vermillion"], ls=(0, (3, 1.5)))
label(ax, dx + 0.95, y1 + 1.45, "leaves gaps and\ninconsistencies", fs=FS_SMALL, ha="center")
box(ax, ox, y1 + 0.00, ow, 3.80, "", kind="observed")
label(ax, ox + ow / 2, y1 + 3.50, "Observed (acquired) evidence", fs=FS, weight="bold")
t = "memory, event-log and PE evidence,\neach with its SHA-256 digest,\nkept in a write-once store"
fit.append(("observed", t, FS_SMALL, ow - 0.2))
label(ax, ox + ow / 2, y1 + 2.62, t, fs=FS_SMALL)
tbox(ox + 0.22, y1 + 0.20, ow - 0.44, 1.45, "gap and tamper flags: what is\nmissing or altered (log cleared,\nchannel silent, cross-view\nmismatch, packed sections)",
     "control", name="flags")

# ------------------------------------------------------------------ row 2
y2, h2 = 2.55, 2.85
fx, fw = 11.10, 4.80
box(ax, fx, y2, fw, h2, "", kind="derived")
label(ax, fx + fw / 2, y2 + h2 - 0.28, "Evidence facts and findings", fs=FS, weight="bold")
t = ("facts (typed, hashed): f = (ID, modality,\nartefact, value, benign quantile,\nwindow, source SHA-256), incl. gap\n"
     "and tamper facts\nfindings: detection, category or family,\nATT&CK v20.1 technique, timeline")
fit.append(("facts", t, FS_SMALL, fw - 0.3))
label(ax, fx + 0.16, y2 + h2 - 0.55, t, fs=FS_SMALL, ha="left", va="top")
arrow(ax, ox + ow / 2, y1, fx + fw / 2, y2 + h2)
label(ax, ox + ow / 2 - 0.12, (y1 + y2 + h2) / 2, "extracted; identifiers\npseudonymised", fs=FS_SMALL, ha="right")

nx, nw = 6.30, 3.80
box(ax, nx, y2 + 0.10, nw, h2 - 0.20, "", kind="generated")
label(ax, nx + nw / 2, y2 + h2 - 0.45, "Narration with fact citations", fs=FS, weight="bold", bg="white")
t = "small open language model;\nevery sentence cites fact IDs:\n“Code was injected into three\nprocesses [F0012, F0019].”"
fit.append(("narration", t, FS_SMALL, nw - 0.3))
label(ax, nx + nw / 2, y2 + 1.18, t, fs=FS_SMALL, bg="white")
arrow(ax, fx, y2 + h2 / 2, nx + nw, y2 + h2 / 2)
label(ax, (fx + nx + nw) / 2, y2 + h2 / 2 + 0.36, "cited\nby", fs=FS_SMALL)

vx, vw = 2.95, 2.35
box(ax, vx, y2 + 0.10, vw, h2 - 0.20, "", kind="control")
label(ax, vx + vw / 2, y2 + h2 - 0.45, "Claim validation", fs=FS, weight="bold")
rows = [("validated", "keep: validated"), ("unsupported", "remove, flag:\nunsupported"),
        ("withheld", "withhold: refer\nto an analyst")]
yy = y2 + 1.90
for k, txt in rows:
    mark(ax, vx + 0.30, yy, k)
    label(ax, vx + 0.52, yy, txt, fs=FS_SMALL, ha="left", va="top" if "\n" in txt else "center")
    if "\n" in txt:
        pass
    yy -= 0.62
arrow(ax, nx, y2 + h2 / 2, vx + vw, y2 + h2 / 2)
label(ax, (nx + vx + vw) / 2, y2 + h2 / 2 + 0.50, "split\ninto\nclaims", fs=FS_SMALL)

rx, rw = 0.05, 1.90
label(ax, rx + rw / 2, y2 + h2 - 0.02, "Forensic report", fs=FS, weight="bold", va="top")
tbox(rx, y2 + 1.18, rw, 1.30, "observed\nevidence\n(facts and\ndigests)", "observed")
tbox(rx, y2 + 0.10, rw, 0.98, "generated\nnarrative\nwith marks", "generated")
arrow(ax, vx, y2 + h2 / 2, rx + rw, y2 + h2 / 2)
label(ax, (vx + rx + rw) / 2, y2 + h2 / 2 + 0.36, "kept\nclaims", fs=FS_SMALL)

# ------------------------------------------------------------------ cross-cutting concepts
cy, ch = 0.70, 1.38
label(ax, 0.10, cy + ch + 0.20, "Cross-cutting concepts", fs=FS, weight="bold", ha="left")
concepts = [("Grounding", "claims rest only on\ncited evidence facts"),
            ("Integrity", "SHA-256 digests, hash\nchain, Merkle root"),
            ("Provenance", "model, prompt, seed and\ndecoding settings logged"),
            ("Uncertainty", "error bound on accepted\nclaims; abstention"),
            ("Privacy", "keyed pseudonyms and\nescaped evidence strings")]
gap = 0.18
cw = (15.80 - 4 * gap) / 5
for i, (h, t) in enumerate(concepts):
    x = 0.10 + i * (cw + gap)
    box(ax, x, cy, cw, ch, "", kind="plain")
    label(ax, x + cw / 2, cy + ch - 0.30, h, fs=FS, weight="bold")
    label(ax, x + cw / 2, cy + 0.50, t, fs=FS_SMALL)
    fit.append((h, t, FS_SMALL, cw - 0.15))

# ------------------------------------------------------------------ style key
ky = 0.10
items = [("observed", "observed (acquired) evidence"), ("derived", "derived evidence"),
         ("generated", "generated text"), ("threat", "threat or failure"), ("control", "check or decision")]
x = 0.10
for kind, txt in items:
    legend_swatch(ax, x, ky, kind, txt)
    x += 0.55 + 0.12 + text_width_cm(txt, FS_SMALL) + 0.40

save(fig, "Fig1_conceptual", OUT_DIR)
check_fit(fit, rep := [])
print("\n".join(rep) or "fit ok")
