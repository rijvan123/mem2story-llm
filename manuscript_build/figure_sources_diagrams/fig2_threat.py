# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Fig. 2 - Threat model and trust boundaries (R3 diagram 2), ATT&CK Enterprise v20.1 IDs."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "figures")
from figstyle import *

H = 12.00
fig, ax = new_fig(H)
fit = []
hex_fit = []
S = FS_SMALL
red = OI["vermillion"]

def tb(x, y, w, h, text, kind, fs=S, **kw):
    fit.append((text[:24], text, fs, w - 0.14))
    return box(ax, x, y, w, h, text, kind=kind, fs=fs, **kw)

# ======================================================================= panel a
panel_letter(ax, 0.02, H - 0.02, "a")
# adversaries
ay, ah, aw = H - 0.80, 1.20, 3.05
adv = [(1.60, "A1 malware\noperator: evasion,\nliving off the land"),
       (4.75, "A2 anti-forensic\nattacker: techniques\nin panel " + __import__("os").environ.get("FIG2_REF","b")),
       (7.90, "A5 prompt injector:\ninstructions planted\nin evidence strings"),
       (11.05, "A3 data poisoner:\ntraining, retrieval or\nadaptation data"),
       (14.30, "A4 curious analyst:\nmembership tests,\nrecord extraction")]
for cx, t in adv:
    hexagon(ax, cx, ay, aw, ah, t, fs=S)
    hex_fit.append((t, cx, aw, ah))

# zones and trust boundaries
zt = ay - 1.25          # zone header line
zones = [(0.15, 3.05, "Endpoint"), (3.25, 6.15, "Collector, forwarder"), (6.35, 9.30, "Evidence store"),
         (9.50, 12.75, "Narration, validation"), (12.95, 15.90, "Report and use")]
for x0, x1, name in zones:
    label(ax, (x0 + x1) / 2, zt, name, fs=FS, weight="bold", bg="white")
    fit.append((name, name, FS, x1 - x0))
yb_lo, yb_hi = None, zt + 0.25

top = zt - 0.30      # top of asset boxes
# Z1 endpoint assets
tb(0.20, top - 0.55, 2.80, 0.55, "volatile memory (E2)", "plain")
tb(0.20, top - 1.20, 2.80, 0.55, "event logs (E1)", "plain")
tb(0.20, top - 1.85, 2.80, 0.55, "PE files (E3)", "plain")
# Z2 collector assets
tb(3.30, top - 0.80, 2.80, 0.80, "log forwarder\n(where present)", "process")
tb(3.30, top - 1.80, 2.80, 0.85, "memory and PE\nfeature extraction", "process")
# Z3 evidence store assets (planted strings sit inside acquired evidence and reach the prompt)
p = tb(6.40, top - 0.92, 2.85, 0.92, "evidence strings\n(command lines, file\nnames, PE strings)", "plain")
p.set_edgecolor(red); p.set_linestyle((0, (3, 1.5)))
tb(6.40, top - 1.62, 2.85, 0.62, "derived evidence:\nfacts, findings", "derived")
tb(6.40, top - 2.32, 2.85, 0.62, "acquired evidence\n(write-once)", "observed")
tb(6.40, top - 2.90, 2.85, 0.50, "ledger; HMAC key apart", "ledger")
# Z4 narration assets
tb(9.55, top - 0.68, 3.15, 0.68, "language model (weights\npinned by SHA-256)", "process")
tb(9.55, top - 1.35, 3.15, 0.55, "encoders, retrieval index", "process")
tb(9.55, top - 2.02, 3.15, 0.55, "validators", "process")
tb(9.55, top - 2.69, 3.15, 0.55, "training, adaptation data", "plain")
# Z5 report assets
tb(13.00, top - 0.80, 2.85, 0.80, "observed evidence\nsection", "observed")
tb(13.00, top - 1.72, 2.85, 0.80, "generated narrative\nwith claim marks", "generated")
tb(13.00, top - 2.45, 2.85, 0.58, "analyst or court", "process")

# controls (where they act)
cy, chh = top - 4.05, 1.00
for i, xb in enumerate([3.15, 6.25, 9.40, 12.85]):
    ax.plot([xb, xb], [cy - 0.12, zt + 0.12], color="#555555", lw=1.0, ls=(0, (5, 3)), zorder=1)
    label(ax, xb, cy - 0.30, f"TB{i + 1}", fs=S, weight="bold", color="#333333", bg="white")
ctrl = [(0.20, 2.80, "C1 gap and tamper\ndetection (clearing,\nsilence, skew)"),
        (3.30, 2.80, "C2 SHA-256 digests,\nhash chain, Merkle\nroot, signed time"),
        (6.40, 2.85, "C3 HMAC pseudonyms,\nminimisation, string\nescaping"),
        (9.55, 3.15, "C4 cited decoding,\nvalidators, conformal\ngate, abstention"),
        (13.00, 2.85, "C5 ‘generated’ labels,\nledgered provenance,\nmembership tests")]
for x, w, t in ctrl:
    tb(x, cy, w, chh, t, "control")

# flows across trust boundaries (black)
mid = top - 1.10
for x1, x2 in [(3.00, 3.30), (6.10, 6.40), (9.25, 9.55), (12.70, 13.00)]:
    arrow(ax, x1, mid, x2, mid, lw=1.2)

# adversary arrows (red); diagonals leave from the lower-left edge of the hexagon
abot = ay - ah / 2
d = 0.22 * aw
def lower_left(cx, frac=0.35):
    """Point on the lower-left slanted edge of a hexagon centred at (cx, ay)."""
    x0, y0 = cx - aw / 2, ay
    x1, y1 = cx - aw / 2 + d, abot
    return x0 + (x1 - x0) * frac, y0 + (y1 - y0) * frac
for cx, _ in adv:
    arrow(ax, cx, abot, cx, top, color=red)
arrow(ax, *lower_left(4.75), 2.70, top, color=red)            # A2 -> volatile memory
arrow(ax, *lower_left(14.30), 12.70, top - 0.34, color=red)    # A4 -> language model (membership tests)
# planted strings travel into the prompt: dashed red link across TB3
arrow(ax, 9.25, top - 0.38, 9.55, top - 0.38, color=red, ls=(0, (3, 1.5)))

# hazards
hy, hh = cy - 0.92, 0.95
for hx, hw, ht in [(11.05, 3.05, "H1 hallucinated\nclaim"), (14.30, 3.20, "H2 generated\ntext presented\nas evidence")]:
    hexagon(ax, hx, hy, hw, hh, ht, fs=S)
    hex_fit.append((ht, hx, hw, hh))
label(ax, 9.30, hy, "Hazards:", fs=S, weight="bold", ha="right")

# ======================================================================= panel b
pb_top = hy - hh / 2 - 0.12
panel_letter(ax, 0.02, pb_top + 0.40, "b")
cols = [("ATT&CK ID", 0.45, 1.55), ("(Sub-)technique, v20.1", 2.00, 4.55), ("Evidence", 6.70, 1.25),
        ("Effect", 8.10, 1.45), ("Detector signal", 9.70, 6.15)]
groups = [("Defense Impairment (TA0112)", [
              ("T1685.005", "Clear Windows Event Logs", "E1", "destroys", "event 1102 or 104; events before it missing"),
              ("T1685.001", "Disable or Modify Windows Event Log", "E1", "suppresses", "channel silence; audit-policy change (event 4719)"),
              ("T1685", "Disable or Modify Tools", "E1", "suppresses", "Sysmon stop or configuration change; silence"),
              ("T1690", "Prevent Command History Logging", "E1", "suppresses", "PowerShell script-block events missing")]),
          ("Stealth (TA0005)", [
              ("T1070.004", "File Deletion", "E1, E3", "destroys", "creation events removed; deleted file has no record"),
              ("T1070.006", "Timestomp", "E1", "alters", "file-time changes; out-of-order windows (simulated)"),
              ("T1014", "Rootkit", "E2", "hides", "process and module cross-view mismatch"),
              ("T1055, .012", "Process Injection; Process Hollowing", "E2", "hides", "injected-region and unlinked-module counts"),
              ("T1564.004", "NTFS File Attributes", "E1, E3", "hides", "alternate-data-stream activity, where logged"),
              ("T1027.002", "Software Packing", "E3", "alters", "high section entropy, few imports, packer strings")])]
rh = 0.30
y = pb_top - 0.05
ax.plot([0.15, 15.90], [y, y], color="black", lw=1.0)
for name, x, w in cols:
    label(ax, x, y - rh / 2 - 0.02, name, fs=S, weight="bold", ha="left")
y -= rh + 0.04
ax.plot([0.15, 15.90], [y, y], color="black", lw=0.8)
for gname, rows in groups:
    label(ax, 0.20, y - rh / 2, gname, fs=S, weight="bold", ha="left", style="italic")
    y -= rh
    for r in rows:
        for (name, x, w), v in zip(cols, r):
            label(ax, x, y - rh / 2, v, fs=S, ha="left")
            fit.append((v[:20], v, S, w - 0.05))
        y -= rh
ax.plot([0.15, 15.90], [y, y], color="black", lw=1.0)
print("panel b bottom y =", round(y, 2))

save(fig, "Fig2_threat_model", OUT_DIR)
check_fit(fit, rep := [])
from figstyle import text_width_cm
for t, cx, hw_, hh_ in hex_fit:
    d_ = 0.22 * hw_
    lines = t.split("\n"); n = len(lines)
    lh = S * 1.15 / 72 * 2.54; half_cap = 0.36 * S / 72 * 2.54
    for i, line in enumerate(lines):
        off = abs((i - (n - 1) / 2) * lh) + half_cap
        avail = hw_ - 2 * d_ * min(1.0, off / (hh_ / 2)) - 0.12
        w = text_width_cm(line, S)
        if w > avail:
            rep.append(f"HEX OVERFLOW {line!r}: {w:.2f} > {avail:.2f}")
print("\n".join(rep) or "fit ok")
