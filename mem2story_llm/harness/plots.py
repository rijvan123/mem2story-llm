# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S4 dry-run figures (static PNG, 300 dpi) and the data table behind each one.
Colours: reference categorical slots 1-3 (blue, orange, aqua) in fixed order, text in neutral inks, hairline
grid, one y-scale per panel. Usage: python -I plots.py"""
import csv                                                    # data tables
import json                                                   # inputs
import os                                                     # paths
import sys                                                    # module path

import matplotlib                                             # plotting backend
matplotlib.use("Agg")                                         # files only
import matplotlib.pyplot as plt                               # figures
import numpy as np                                            # arrays

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config as C                                            # paths

OUT = os.path.join(C.OUT, "dryrun")
FIG = os.path.join(OUT, "figures")
S1, S2, S3 = "#257de0", "#f47230", "#00b894"                  # categorical slots 1-3 (light surface)
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"            # text inks and hairline grid
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8, "axes.edgecolor": INK2, "axes.labelcolor": INK,
                     "xtick.color": INK2, "ytick.color": INK2, "axes.grid": True, "grid.color": GRID,
                     "grid.linewidth": 0.6, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.titlesize": 9, "axes.titleweight": "bold", "legend.frameon": False})


def save(fig, name, rows, header):
    """Saves a figure at 300 dpi and the data table behind it."""
    os.makedirs(FIG, exist_ok=True)
    fig.savefig(os.path.join(FIG, name + ".png"), dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    with open(os.path.join(FIG, name + "_data.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)


CONTENDED = ("04:27:20", "04:32:40")   # UTC window in which a background download shared the CPU (S4 log)


def contended_units():
    """Q8_0 narratives of the proposed system that finished inside the CONTENDED window (from the run log)."""
    out = set()
    path = os.path.join(C.LOGS, "dry_narrate.log")
    for line in open(path, encoding="utf-8"):
        p = line.split()
        if len(p) > 2 and p[1] == "P" and CONTENDED[0] <= p[0][11:19] <= CONTENDED[1]:
            out.add(p[2])
    return out


def fig_narration_time(nar):
    """Per-narrative wall time (prefill + decode) for the proposed prompt, by model; S3 predictions marked on the
    two Gemma rows; Q8_0 narratives that shared the CPU with a background download are drawn hollow and left out
    of the median."""
    order = [("gemma4-e2b-q8_0", "Gemma 4 E2B Q8_0", 39.8), ("gemma4-e2b-q4_0", "Gemma 4 E2B Q4_0", 22.9),
             ("qwen3-0.6b-q8_0", "Qwen3-0.6B Q8_0", None), ("qwen3-1.7b-q8_0", "Qwen3-1.7B Q8_0", None),
             ("smollm3-3b-q4_k_m", "SmolLM3-3B Q4_K_M", None)]   # S3 predictions: Q8_0 39.8 s, 4.5-bit 22.9 s
    rows, ticks, fig = [], [], plt.figure(figsize=(6.3, 2.7))
    ax = fig.add_subplot(111)
    busy = contended_units()
    for k, (key, lab, pred) in enumerate(order):
        sel = [n for n in nar if n["model"] == key and n["system"] in ("P", "P_size_sweep")]
        if not sel:
            continue
        w = [n["wall_s"] for n in sel]
        hit = [key == "gemma4-e2b-q8_0" and n["unit_id"] in busy for n in sel]
        y = np.full(len(w), k) + np.linspace(-0.12, 0.12, len(w))       # small vertical spread, no randomness
        ax.scatter([a for a, h in zip(w, hit) if not h], [b for b, h in zip(y, hit) if not h], s=14, color=S1,
                   alpha=0.85, linewidths=0, zorder=3)
        if any(hit):
            ax.scatter([a for a, h in zip(w, hit) if h], [b for b, h in zip(y, hit) if h], s=14, facecolors="white",
                       edgecolors=S1, linewidths=0.9, zorder=3)
        clean = [a for a, h in zip(w, hit) if not h]
        med = float(np.median(clean))
        ax.plot([med] * 2, [k - 0.26, k + 0.26], color=INK, lw=1.6, zorder=4)
        ax.text(med, k - 0.3, f"median {med:.1f} s", ha="center", va="bottom", color=INK, fontsize=6.5)
        if pred:
            ax.plot([pred] * 2, [k - 0.26, k + 0.26], color=S2, lw=1.6, zorder=4)
        ticks.append(f"{lab} (n = {len(w)})")
        rows += [[lab, round(a, 3), bool(h)] for a, h in zip(w, hit)]
    ax.set_yticks(range(len(ticks)), ticks)
    ax.set_ylim(len(order) - 0.5, -0.65)
    ax.set_xlim(5, 42)
    ax.set_xlabel("Seconds per narrative (prompt processing + generation, 4 CPU threads)")
    ax.set_title("Narration time per narrative, proposed prompt with citation grammar", loc="left")
    ax.plot([], [], color=INK, lw=1.6, label="Median (filled points only)")
    ax.plot([], [], color=S2, lw=1.6, label="S3 prediction (Q8_0 39.8 s; 4.5-bit 22.9 s)")
    ax.scatter([], [], s=14, facecolors="white", edgecolors=S1, linewidths=0.9, label="CPU shared with a download")
    ax.legend(fontsize=6.5, loc="lower left")
    save(fig, "fig_s4_narration_time", rows, ["model", "wall_s", "cpu_shared"])


def fig_decode_speed(nar):
    """Mean decoding speed per narrator with the S3 predictions."""
    order = [("gemma4-e2b-q8_0", "Gemma 4 E2B Q8_0", 8.4), ("gemma4-e2b-q4_0", "Gemma 4 E2B Q4_0", 15.8),
             ("qwen3-0.6b-q8_0", "Qwen3-0.6B Q8_0", None), ("qwen3-1.7b-q8_0", "Qwen3-1.7B Q8_0", None),
             ("smollm3-3b-q4_k_m", "SmolLM3-3B Q4_K_M", None)]
    rows, fig = [], plt.figure(figsize=(6.3, 2.4))
    ax = fig.add_subplot(111)
    for k, (key, lab, pred) in enumerate(order):
        v = [n["decode_tok_s"] for n in nar if n["model"] == key and n["system"] in ("P", "P_size_sweep") and n["decode_tok_s"]]
        if not v:
            continue
        m = float(np.mean(v))
        ax.barh(k, m, height=0.45, color=S1, zorder=3)
        ax.text(m + 0.4, k, f"{m:.1f}", va="center", color=INK, fontsize=7)
        if pred:
            ax.plot([pred, pred], [k - 0.32, k + 0.32], color=S2, lw=1.6, zorder=4)
        rows.append([lab, round(m, 2), pred if pred else ""])
    ax.plot([], [], color=S2, lw=1.6, label="S3 prediction")
    ax.legend(loc="lower right", fontsize=7)
    ax.set_yticks(range(len(order)), [l for _, l, _ in order])
    ax.invert_yaxis()
    ax.set_xlabel("Generated tokens per second (mean over narratives)")
    ax.set_title("Decoding speed under the citation grammar", loc="left")
    save(fig, "fig_s4_decode_speed", rows, ["model", "decode_tok_s_mean", "s3_prediction"])


def fig_leakage(data):
    """Mask-only ROC-AUC by mechanism and rate: plain masks and class-matched masks."""
    curve = data["e2_mask_curve"]
    fig, axs = plt.subplots(1, 2, figsize=(6.6, 2.6), sharey=True)
    rows = []
    for mech, col in (("MCAR", S1), ("MAR", S2), ("MNAR", S3)):
        c = [x for x in curve if x["mechanism"] == mech]
        r = [x["rate"] for x in c]
        a = [x["leakage"]["auc"] for x in c]
        lo = [x["leakage"]["ci95"][0] for x in c]
        hi = [x["leakage"]["ci95"][1] for x in c]
        axs[0].plot(r, a, color=col, lw=2, marker="o", ms=4, label=mech)
        axs[0].fill_between(r, lo, hi, color=col, alpha=0.15, lw=0)
        rows += [["plain", mech, x["rate"], x["leakage"]["auc"], *x["leakage"]["ci95"]] for x in c]
        if mech == "MCAR":
            axs[1].plot(r, a, color=col, lw=2, marker="o", ms=4, label="MCAR")
            axs[1].fill_between(r, lo, hi, color=col, alpha=0.15, lw=0)
        else:
            cm = [x["leakage_class_matched"] for x in c]
            if all(cm):
                axs[1].plot(r, [y["auc"] for y in cm], color=col, lw=2, marker="o", ms=4, label=f"{mech}, class-matched")
                axs[1].fill_between(r, [y["ci95"][0] for y in cm], [y["ci95"][1] for y in cm], color=col, alpha=0.15, lw=0)
                rows += [["class_matched_rows", mech, x["rate"], y["auc"], *y["ci95"]] for x, y in zip(c, cm)]
            cr = [x.get("leakage_class_matched_rates_only") for x in c]
            if all(cr):                                        # marginal-only variant: in the data table, not drawn
                rows += [["class_matched_rates_only", mech, x["rate"], y["auc"], *y["ci95"]] for x, y in zip(c, cr)]
    axs[1].axhspan(0.45, 0.55, color=GRID, alpha=0.7, lw=0, zorder=0)
    axs[1].text(0.92, 0.555, "P6 margin", color=INK2, fontsize=6.5, ha="right", va="bottom")
    for ax, t in zip(axs, ("a  Mechanism applied to every record", "b  Class-matched: benign records inherit a\n    malicious record's missingness propensity")):
        ax.axhline(0.5, color=INK2, lw=0.8)
        ax.set_xlabel("Mask rate")
        ax.set_title(t, loc="left", fontsize=8)
    axs[0].legend(fontsize=7, loc="center right", bbox_to_anchor=(1.0, 0.72))
    axs[1].legend(fontsize=7, loc="upper left")
    axs[0].set_ylabel("Mask-only ROC-AUC (95% CI)")
    axs[0].set_ylim(0.4, 1.02)
    save(fig, "fig_s4_missingness_leakage", rows, ["variant", "mechanism", "rate", "auc", "ci_lo", "ci_hi"])


def fig_detectors(data):
    """Detector recall per E1 mask family, with the indicator event kept or removed by the mask (dot plot, so a
    recall of zero stays visible)."""
    from matplotlib.lines import Line2D                        # explicit legend handles
    d = data["e1_mask_detection"]
    fams = [("log_clearing", "Log clearing (T1685.005)"), ("logging_disabled_eventlog", "Event log disabled (T1685.001)"),
            ("logging_disabled_sysmon", "Sysmon stopped (T1685)"), ("logging_disabled_pshistory", "PowerShell history off (T1690)"),
            ("file_deletion", "Log file deleted (T1070.004)"), ("timestomp", "Timestomp, simulated (T1070.006)")]
    fig = plt.figure(figsize=(6.3, 2.8))
    ax = fig.add_subplot(111)
    rows = []
    for k, (f, lab) in enumerate(fams):
        for off, keep, col, mk in ((-0.16, True, S1, "o"), (0.16, False, S2, "D")):
            e = d.get(f"{f}|indicator={keep}")
            if not e:
                continue
            ax.plot([0, e["recall"]], [k + off] * 2, color=col, lw=1.0, zorder=2)
            ax.plot(e["recall"], k + off, marker=mk, ms=5, color=col, zorder=3, linestyle="none")
            ax.text(e["recall"] + 0.025, k + off, f"{e['recall']:.2f} (n = {e['n']})", va="center", fontsize=6.5, color=INK2)
            rows.append([lab, keep, e["recall"], e["n"]])
    ax.legend(handles=[Line2D([], [], color=S1, marker="o", ms=5, lw=1.0, label="Indicator event kept in the log"),
                       Line2D([], [], color=S2, marker="D", ms=5, lw=1.0, label="Indicator event removed by the mask")],
              fontsize=7, loc="center right", bbox_to_anchor=(1.0, 0.36))
    ax.set_yticks(range(len(fams)), [l for _, l in fams])
    ax.set_ylim(len(fams) - 0.5, -0.5)
    ax.set_xlim(-0.02, 1.25)
    ax.set_xlabel("Share of masked incidents with a new gap or tamper fact (detector recall)")
    ax.set_title("E1 gap and tamper detectors on masked D1 incidents (5% subset)", loc="left")
    save(fig, "fig_s4_detector_recall", rows, ["family", "indicator_kept", "recall", "n"])


def fig_epoch_time(models):
    """Full-size encoder epoch time in S4 (real data) against the S0 synthetic benchmark; two epochs per run."""
    t = models["timing_vs_S0"]
    items = [(f"E2 memory MLP\n(S4 {t['E2_records_full']:,} vs S0 {t['S0_E2_records']:,} records)",
              t["E2_MLP_full_epoch_s"], t["S0_E2_MLP_epoch_s"]),
             (f"E3 PE-file MLP\n(S4 {t['E3_records_full']:,} vs S0 {t['S0_E3_records']:,} records)",
              t["E3_MLP_full_epoch_s"], t["S0_E3_MLP_epoch_s"])]
    fig = plt.figure(figsize=(6.3, 2.0))
    ax = fig.add_subplot(111)
    rows = []
    for k, (lab, s4, s0) in enumerate(items):
        for vals, off, col in ((s4, -0.14, S1), (s0, 0.14, S2)):
            ax.plot([min(vals), max(vals)], [k + off] * 2, color=col, lw=1.0, zorder=2)
            ax.scatter(vals, [k + off] * len(vals), color=col, s=22, zorder=3)
        rows += [[lab.split("\n")[0], "S4 real data", x] for x in s4] + [[lab.split("\n")[0], "S0 synthetic", x] for x in s0]
    ax.scatter([], [], color=S1, s=22, label="S4, real data, full size (two epochs)")
    ax.scatter([], [], color=S2, s=22, label="S0, synthetic benchmark (two epochs)")
    ax.legend(fontsize=7, loc="center right", bbox_to_anchor=(1.0, 0.5))
    ax.set_yticks(range(len(items)), [l for l, _, _ in items])
    ax.set_ylim(len(items) - 0.5, -0.5)
    ax.set_xlim(0, 0.8)
    ax.set_xlabel("Seconds per training epoch")
    ax.set_title("Encoder epoch time against the S0 benchmark", loc="left")
    save(fig, "fig_s4_epoch_time", rows, ["encoder", "run", "epoch_s"])


def fig_o1(o1):
    """O1 static track (EMBER2024 sample, dry subset): detection at the threshold that gives 1% FPR on the
    calibration weeks, for the R0 gradient-boosted trees and the proposed encoder."""
    r0, p = o1["R0"], o1["P"]
    items = [("R0 LightGBM", r0["lgbm_test_tpr"], r0["lgbm_test_fpr"], r0["lgbm_challenge_detection"], r0["lgbm_test_auc"]),
             ("Proposed encoder (P)", p["test_tpr"], p["test_fpr"], p["challenge_detection"], p["test_auc"])]
    fig = plt.figure(figsize=(6.3, 2.0))
    ax = fig.add_subplot(111)
    rows = []
    for k, (lab, tpr, fpr, ch, auc) in enumerate(items):
        for off, v, col in ((-0.15, tpr, S1), (0.15, ch, S2)):
            ax.barh(k + off, v, height=0.28, color=col, zorder=3)
            ax.text(v + 0.012, k + off, f"{v:.2f}", va="center", fontsize=6.5, color=INK)
        ax.text(1.02, k, f"test FPR {fpr:.3f}\nROC-AUC {auc:.3f}", va="center", ha="left", fontsize=6.5, color=INK2)
        rows.append([lab, tpr, fpr, ch, auc])
    from matplotlib.patches import Patch                       # explicit legend handles
    ax.legend(handles=[Patch(color=S1, label="Test weeks: malicious files detected (TPR)"),
                       Patch(color=S2, label="Challenge set: evasive malware detected")],
              fontsize=7, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2)
    ax.set_yticks(range(len(items)), [l for l, *_ in items])
    ax.set_ylim(len(items) - 0.5, -0.5)
    ax.set_xlim(0, 1.0)
    ax.set_xlabel("Share detected at the threshold giving 1% FPR on the calibration weeks")
    ax.set_title("O1 static PE track, 5% dry subset", loc="left", pad=18)
    save(fig, "fig_s4_o1_detection", rows, ["model", "test_tpr", "test_fpr", "challenge_detection", "test_auc"])


def main():
    """Draws every S4 figure."""
    data = json.load(open(os.path.join(OUT, "data_summary.json")))
    models = json.load(open(os.path.join(OUT, "models_summary.json")))
    nar = [json.loads(l) for l in open(os.path.join(OUT, "narratives_dryrun.jsonl"))]
    fig_narration_time(nar)
    fig_decode_speed(nar)
    fig_leakage(data)
    fig_detectors(data)
    fig_epoch_time(models)
    fig_o1(json.load(open(os.path.join(OUT, "o1_summary.json"))))
    print(sorted(os.listdir(FIG)))


if __name__ == "__main__":
    main()
