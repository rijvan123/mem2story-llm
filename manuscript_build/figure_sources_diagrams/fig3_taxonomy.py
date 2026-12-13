# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Fig. 3 - Technique and modality taxonomy (R3 diagram 3) with the proposed path highlighted
and five near-neighbour studies positioned only on dimensions their papers report (S1 notes)."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "figures")
from figstyle import *

H = 10.2
fig, ax = new_fig(H)
fit = []
S = FS_SMALL

# (text, proposed?, [prior-work markers])
cols = [
    ("Evidence modality\nand artefact", [
        ("E2 volatile memory:\nprocesses, DLLs,\nhandles, injection,\nkernel plugins", True, ["V", "L", "S"]),
        ("E1 host telemetry:\nSysmon, Security,\nSystem, PowerShell", True, ["H"]),
        ("E3 static PE file:\nheader, sections,\nimports, strings", True, []),
        ("audit-log\nprovenance graphs", False, ["O"]),
    ]),
    ("ATT&CK v20.1 anti-\nforensic technique", [
        ("log clearing:\nT1685.005", True, ["H"]),
        ("logging disabled:\nT1685.001, T1685,\nT1690", True, []),
        ("file deletion,\ntimestomp:\nT1070.004, .006", True, []),
        ("rootkit, injection:\nT1014, T1055, .012", True, []),
        ("NTFS attributes,\npacking: T1564.004,\nT1027.002", True, []),
        ("not considered", False, ["V", "S"]),
    ]),
    ("Narration family", [
        ("analyst-written\nreport", False, []),
        ("deterministic\ntemplate (R0)", False, []),
        ("model prompted with\ntool output (R1)", False, ["V", "L", "S", "O"]),
        ("retrieval-augmented,\nself-checked or\nadapted model (R2)", False, []),
        ("citation-constrained,\nfact-grounded\nmodel (proposed)", True, []),
    ]),
    ("Grounding and\nvalidation support", [
        ("none", False, ["V"]),
        ("retrieval context", True, []),
        ("evidence citations", True, ["S"]),
        ("self-consistency\ncheck (R2)", False, []),
        ("entailment (NLI)\ncheck", True, []),
        ("deterministic\nvalidators", True, ["H"]),
        ("conformal\nacceptance", True, []),
    ]),
    ("Forensic use", [
        ("detection", True, ["V", "L"]),
        ("category or family", True, []),
        ("ATT&CK technique", True, []),
        ("timeline", True, ["H"]),
        ("report", True, ["S", "O", "H"]),
    ]),
    ("Robustness", [
        ("anti-forensic masks\nand replays", True, ["H"]),
        ("evidence-borne\nprompt injection", True, []),
        ("temporal drift,\nrealistic base rates", True, []),
        ("none reported", False, ["V", "S"]),
    ]),
]
MSHAPE = {"V": "o", "L": "s", "S": "^", "O": "D", "H": "v"}

gap = 0.13
cw = (15.80 - gap * 5) / 6
ytop = H - 0.10
head_h = 0.78
ymin = [H]
for ci, (head, items) in enumerate(cols):
    x = 0.10 + ci * (cw + gap)
    box(ax, x, ytop - head_h, cw, head_h, head, kind="plane", fs=S, weight="bold")
    fit.append((head, head, S, cw - 0.1))
    y = ytop - head_h - 0.12
    for text, prop, marks in items:
        n_lines = text.count("\n") + 1
        mh = 0.30 if marks else 0.0
        h = 0.26 + 0.27 * n_lines + mh
        y -= h
        kind = "proposed" if prop else "plain"
        box(ax, x, y, cw, h, "", kind=kind)
        label(ax, x + 0.12, y + mh + (h - mh) / 2, text, fs=S, ha="left")
        fit.append((text[:18], text, S, cw - 0.20))
        for k, m in enumerate(marks):
            mx = x + cw - 0.20 - k * 0.32
            my = y + 0.20
            ax.plot([mx], [my], marker="o", markersize=9.0, color="white", markeredgecolor="black",
                    markeredgewidth=0.8, zorder=7)
            label(ax, mx, my - 0.01, m, fs=7.0, weight="bold", z=8)
        ymin[0] = min(ymin[0], y)
        y -= 0.10

# legend
ly = ymin[0] - 0.62
box(ax, 0.10, ly, 0.55, 0.32, "", kind="proposed", rad=0.05)
label(ax, 0.75, ly + 0.16, "used by the proposed framework", fs=S, ha="left")
x = 0.75 + text_width_cm("used by the proposed framework", S) + 0.40
for m, name in [("V", "volGPT"), ("L", "Lang and Schreck"), ("S", "Sanna et al."), ("O", "OCR-APT"), ("H", "HunterAgent")]:
    ax.plot([x], [ly + 0.16], marker="o", markersize=9.0, color="white", markeredgecolor="black",
            markeredgewidth=0.8, zorder=7)
    label(ax, x, ly + 0.15, m, fs=7.0, weight="bold", z=8)
    label(ax, x + 0.22, ly + 0.16, name, fs=S, ha="left")
    x += 0.22 + text_width_cm(name, S) + 0.35

# crop the unused bottom strip so the figure height matches its content
new_h = H - (ly - 0.10)
ax.set_ylim(ly - 0.10, H)
fig.set_size_inches(WIDTH_CM * CM, new_h * CM)
print("figure height cm:", round(new_h, 2))
save(fig, "Fig3_taxonomy", OUT_DIR)
check_fit(fit, rep := [])
print("\n".join(rep) or "fit ok", "| legend end x =", round(x, 2))
