# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Fig. 4 - Layered architecture (R3 diagram 4) with standards and admissibility/privacy-law side planes."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "figures")
from figstyle import *

H = 13.0
fig, ax = new_fig(H)
fit = []
S = FS_SMALL
purple = "#8a3d6b"

lx0, lx1 = 0.10, 2.55            # left plane
rx0, rx1 = 13.45, 15.90          # right plane
cx0, cx1 = 2.75, 13.05           # central column; ledger bus at 13.25

layers = [
    ("L1 Acquisition and gap and tamper detection", [
        [("event-log parser: four\nWindows channels →\n60-s windows", "process"),
         ("memory ingest: 55\nfeatures in 9 Volatility\nplugin groups", "process"),
         ("PE ingest: EMBER v2,\n2,381 features, 9 groups", "process")],
        [("log detectors: clearing events (1102,\n104), channel silence, Sysmon or\naudit-policy change, time order", "control"),
         ("memory and file detectors:\ncross-view mismatch,\npacking indicators", "control")]]),
    ("L2 Preservation", [
        [("SHA-256 digest\nof every item", "ledger"),
         ("hash-chained\nappend-only\nledger", "ledger"),
         ("Merkle batch\nroot, signed\ntimestamp", "ledger"),
         ("write-once store\n(acquired)", "observed"),
         ("derived store;\naccess log", "derived")]]),
    ("L3 Privacy", [
        [("field allow-list\n(minimisation)", "privacy"),
         ("HMAC-SHA-256\npseudonyms: user,\nhost and IP", "privacy"),
         ("key generated once,\nheld apart from the\nevidence store", "privacy"),
         ("retention timer\nand disposal", "privacy")]]),
    ("L4 Evidence facts and findings", [
        [("fact extractor:\nbenign quantiles\n(training period)", "derived"),
         ("modality encoders\n(≤ 5 M parameters)", "process"),
         ("findings: detection,\ncategory or family", "derived"),
         ("ATT&CK v20.1\ntechniques, timeline", "derived")]]),
    ("L5 Narration and validation", [
        [("ATT&CK v20.1 retrieval:\ntechniques in findings,\nthen BM25 (3 texts)", "process"),
         ("prompt builder: facts,\nfindings, quoted and\nescaped strings", "privacy"),
         ("language model with\ncitation-constrained\ndecoding", "generated")],
        [("claim splitter;\nvalidators V1–V5", "control"),
         ("conformal gate: keep,\nremove and flag, withhold", "control"),
         ("report builder;\nanalyst referral", "process")]]),
]
interfaces = ["acquired item, SHA-256 digest, gap and tamper flags",
              "verified read-only copy (digest re-checked on read)",
              "pseudonymised event windows; memory and PE feature vectors",
              "fact set F (IDs, digests) and findings with probabilities"]

row_h, head_h, gap_h = 0.78, 0.36, 0.38
y = H - 0.08
band_mid = []
edges = []
for li, (name, rows) in enumerate(layers):
    rhs = [0.20 + 0.272 * max(t.count("\n") + 1 for t, _ in comps) for comps in rows]
    bh = head_h + sum(r + 0.08 for r in rhs) + 0.06
    y0 = y - bh
    box(ax, cx0, y0, cx1 - cx0, bh, "", kind="plain", rad=0.10)
    label(ax, cx0 + 0.12, y - 0.19, name, fs=FS, weight="bold", ha="left")
    for ri, comps in enumerate(rows):
        n = len(comps)
        g = 0.10
        w = (cx1 - cx0 - 0.24 - g * (n - 1)) / n
        by = y - head_h - sum(r + 0.08 for r in rhs[:ri + 1]) + 0.04
        for k, (t, kk) in enumerate(comps):
            bx = cx0 + 0.12 + k * (w + g)
            box(ax, bx, by, w, rhs[ri], t, kind=kk, fs=S)
            fit.append((t[:16], t, S, w - 0.12))
    band_mid.append((y0 + y) / 2)
    edges.append((y0, y))
    if li < len(interfaces):
        ya, yb = y0, y0 - gap_h
        arrow(ax, cx0 + 0.45, ya, cx0 + 0.45, yb, lw=1.2)
        label(ax, cx0 + 0.65, (ya + yb) / 2, interfaces[li], fs=S, ha="left")
        fit.append((interfaces[li][:16], interfaces[li], S, cx1 - cx0 - 1.0))
    y = y0 - gap_h

# report
ry = y - 0.82
arrow(ax, cx0 + 0.45, y + gap_h, cx0 + 0.45, ry + 0.82, lw=1.2)
label(ax, cx0 + 0.65, y + gap_h / 2 + 0.02, "narrative labelled ‘generated’, claim marks, ledger entries", fs=S, ha="left")
box(ax, cx0 + 0.90, ry, 4.30, 0.72, "report: observed evidence\nsection (facts, digests)", kind="observed", fs=S)
box(ax, cx0 + 5.40, ry, 4.70, 0.72, "report: generated narrative\nwith claim marks", kind="generated", fs=S)

# ledger bus: every layer writes ledger entries e(i) into L2
bus_x = 13.25
ax.plot([bus_x, bus_x], [band_mid[4], band_mid[0]], color=purple, lw=1.4, zorder=1)
for li in (0, 2, 3, 4):
    ax.plot([cx1, bus_x], [band_mid[li], band_mid[li]], color=purple, lw=1.2, zorder=1)
arrow(ax, bus_x, band_mid[1], cx1, band_mid[1], color=purple, lw=1.2)
label(ax, cx1 - 0.05, (edges[3][0] + edges[4][1]) / 2, "ledger entries e(i) → L2", fs=S, color=purple, ha="right")

def plane(x0, x1, title, entries):
    box(ax, x0, ry, x1 - x0, H - 0.08 - ry, "", kind="plane", rad=0.10)
    label(ax, (x0 + x1) / 2, H - 0.30, title, fs=FS, weight="bold", va="top")
    yy = H - 0.30 - 0.30 * (title.count("\n") + 1) - 0.25
    for head, body, tag in entries:
        label(ax, x0 + 0.10, yy, head, fs=S, ha="left", va="top", weight="bold")
        nh = head.count("\n") + 1
        nb = body.count("\n") + 1
        yb = yy - 0.287 * nh
        label(ax, x0 + 0.10, yb, body, fs=S, ha="left", va="top")
        label(ax, x0 + 0.10, yb - 0.287 * nb, tag, fs=S, ha="left", va="top", style="italic", color="#333333")
        for t in (head, body, tag):
            fit.append((t[:16], t, S, x1 - x0 - 0.18))
        yy -= 0.287 * nh + 0.287 * nb + 0.30 + 0.32

plane(lx0, lx1, "Standards", [
    ("ISO/IEC 27037:2012", "identification,\ncollection, acqui-\nsition, preservation", "acts on L1, L2"),
    ("ISO/IEC 27042:2015", "analysis and\ninterpretation", "acts on L4, L5"),
    ("NIST SP 800-86", "collection, exam-\nination, analysis,\nreporting (§3.1–3.4)", "acts on L1–L5"),
    ("NIST SP 800-61r3", "CSF 2.0 RS.AN-03\nanalysis; RS.AN-06,\n-07 integrity and\nprovenance", "acts on L2, L5")])
plane(rx0, rx1, "Admissibility\nand privacy law", [
    ("FRE 702 (2023)", "sufficient facts,\nreliable methods,\nreliably applied;\nDaubert: error rate", "acts on L4, L5"),
    ("BSA 2023 s. 63(4)", "certificate stating\nthe hash value", "acts on L2"),
    ("GDPR Art. 25", "protection by design\nand by default:\npseudonymisation,\nminimisation", "acts on L3"),
    ("DPDP Act 2023,\nRules 2025", "s. 8(5) safeguards;\nr. 6 security; r. 8(3)\none-year logs", "acts on L2, L3")])

lo = ry - 0.08
ax.set_ylim(lo, H)
fig.set_size_inches(WIDTH_CM * CM, (H - lo) * CM)
print("figure height cm:", round(H - lo, 2))
save(fig, "Fig4_architecture", OUT_DIR)
check_fit(fit, rep := [])
print("\n".join(rep) or "fit ok", "| report y", round(ry, 2))
