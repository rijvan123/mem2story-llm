# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Shared drawing style for Figs. 1-6 (S2 framework diagrams).

All six diagrams are drawn with Matplotlib so that the final size (16.0 cm text width) and the
font sizes are exact. Arial is requested; the workspace has no Arial, so fontconfig resolves it to
Liberation Sans (metric-compatible with Arial). Colours follow the Okabe-Ito palette, and every
colour meaning is repeated by a line style or fill pattern so it survives grey-scale printing:
observed (acquired) evidence = solid tinted fill + solid outline; generated text = white fill with
diagonal hatching + dashed outline (identical in every figure).
"""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Polygon, FancyArrowPatch, Rectangle
from matplotlib import rcParams

# ---- typography -------------------------------------------------------------------------------
rcParams["font.family"] = "sans-serif"
rcParams["font.sans-serif"] = ["Liberation Sans", "Arial", "DejaVu Sans"]
rcParams["pdf.fonttype"] = 42      # embed TrueType, text stays editable/searchable
rcParams["ps.fonttype"] = 42
rcParams["hatch.linewidth"] = 1.0
rcParams["axes.linewidth"] = 1.0
FS = 7.5        # body text size (pt) at final size; never below 7 pt
FS_SMALL = 7.0
FS_HEAD = 8.0
FS_PANEL = 10.0
CM = 1 / 2.54
WIDTH_CM = 16.0  # A4 text width with 2.5 cm margins

# ---- Okabe-Ito palette --------------------------------------------------------------------------
OI = dict(black="#000000", orange="#E69F00", sky="#56B4E9", green="#009E73", yellow="#F0E442",
          blue="#0072B2", vermillion="#D55E00", purple="#CC79A7", grey="#999999")


def tint(hex_colour, f):
    """Blend a colour with white (f = share of the colour)."""
    h = hex_colour.lstrip("#")
    r, g, b = (int(h[i:i + 2], 16) for i in (0, 2, 4))
    r, g, b = (round(255 - (255 - c) * f) for c in (r, g, b))
    return f"#{r:02x}{g:02x}{b:02x}"


# Box styles: (face, edge, linestyle, hatch). One meaning per style in all figures.
STYLE = {
    "observed":  dict(fc=tint(OI["sky"], 0.30), ec=OI["blue"], ls="-", hatch=None, lw=1.2),
    "derived":   dict(fc=tint(OI["green"], 0.22), ec=OI["green"], ls="-", hatch=None, lw=1.2),
    "generated": dict(fc="white", ec=OI["orange"], ls=(0, (4, 2)), hatch="////", lw=1.3),
    "process":   dict(fc="white", ec=OI["black"], ls="-", hatch=None, lw=1.0),
    "control":   dict(fc=tint(OI["yellow"], 0.30), ec=OI["black"], ls="-", hatch=None, lw=1.0),
    "threat":    dict(fc=tint(OI["vermillion"], 0.18), ec=OI["vermillion"], ls=(0, (6, 1.5, 1.5, 1.5)), hatch=None, lw=1.2),
    "ledger":    dict(fc=tint(OI["purple"], 0.25), ec="#8a3d6b", ls="-", hatch=None, lw=1.2),
    "plane":     dict(fc="#f0f0f0", ec="#666666", ls="-", hatch=None, lw=1.0),
    "decision":  dict(fc=tint(OI["yellow"], 0.45), ec=OI["black"], ls="-", hatch=None, lw=1.0),
    "privacy":   dict(fc=tint(OI["blue"], 0.12), ec=OI["blue"], ls=(0, (1, 1.5)), hatch=None, lw=1.3),
    "highlight": dict(fc="white", ec=OI["black"], ls="-", hatch=None, lw=2.4),
    "proposed":  dict(fc="#e6e6e6", ec=OI["black"], ls="-", hatch=None, lw=2.2),
    "plain":     dict(fc="white", ec="#666666", ls="-", hatch=None, lw=1.0),
}
HATCH_COLOUR = OI["orange"]


def new_fig(h_cm, w_cm=WIDTH_CM):
    fig = plt.figure(figsize=(w_cm * CM, h_cm * CM))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, w_cm)
    ax.set_ylim(0, h_cm)
    ax.set_aspect("equal")
    ax.axis("off")
    return fig, ax


def box(ax, x, y, w, h, text="", kind="process", fs=FS, weight="normal", align="center",
        rad=0.12, valign="center", pad=0.12, color="black", z=2, linespacing=1.15, style="normal"):
    """Rounded box with (x, y) = lower-left corner in cm."""
    st = STYLE[kind]
    p = FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={rad}",
                       fc=st["fc"], ec=st["ec"], lw=st["lw"], ls=st["ls"], zorder=z)
    if st["hatch"]:
        p.set_hatch(st["hatch"])
        p.set_edgecolor(st["ec"])
    ax.add_patch(p)
    if st["hatch"]:  # a white text plate keeps hatched boxes legible
        pass
    if text:
        if align == "center":
            tx, ha = x + w / 2, "center"
        elif align == "left":
            tx, ha = x + pad, "left"
        else:
            tx, ha = x + w - pad, "right"
        if valign == "center":
            ty, va = y + h / 2, "center"
        else:
            ty, va = y + h - pad, "top"
        t = ax.text(tx, ty, text, fontsize=fs, ha=ha, va=va, weight=weight, color=color, zorder=z + 2,
                    linespacing=linespacing, style=style)
        if st["hatch"]:
            t.set_bbox(dict(boxstyle="round,pad=0.12", fc="white", ec="none", alpha=1.0))
    return p


def label(ax, x, y, text, fs=FS, ha="center", va="center", weight="normal", color="black", z=6,
          bg=None, style="normal", rotation=0, linespacing=1.15):
    t = ax.text(x, y, text, fontsize=fs, ha=ha, va=va, weight=weight, color=color, zorder=z,
                style=style, rotation=rotation, linespacing=linespacing)
    if bg:
        t.set_bbox(dict(boxstyle="round,pad=0.10", fc=bg, ec="none"))
    return t


def arrow(ax, x1, y1, x2, y2, text=None, fs=FS_SMALL, color="black", lw=1.1, ls="-", style="-|>",
          tx=None, ty=None, ha="center", va="center", rad=0.0, z=3, ms=8, bg="white", text_color=None):
    a = FancyArrowPatch((x1, y1), (x2, y2), arrowstyle=style, mutation_scale=ms, color=color, lw=lw,
                        linestyle=ls, connectionstyle=f"arc3,rad={rad}", zorder=z, shrinkA=0, shrinkB=0)
    ax.add_patch(a)
    if text:
        if tx is None:
            tx, ty = (x1 + x2) / 2, (y1 + y2) / 2
        label(ax, tx, ty, text, fs=fs, ha=ha, va=va, bg=bg, color=text_color or color)
    return a


def poly_arrow(ax, pts, color="black", lw=1.1, ls="-", ms=8, z=3):
    """Orthogonal connector through points; arrow head on the last segment."""
    for (x1, y1), (x2, y2) in zip(pts[:-2], pts[1:-1]):
        ax.plot([x1, x2], [y1, y2], color=color, lw=lw, ls=ls, zorder=z, solid_capstyle="butt")
    (x1, y1), (x2, y2) = pts[-2], pts[-1]
    arrow(ax, x1, y1, x2, y2, color=color, lw=lw, ls=ls, ms=ms, z=z)


def diamond(ax, cx, cy, w, h, text, fs=FS_SMALL, kind="decision", z=2):
    st = STYLE[kind]
    p = Polygon([(cx, cy + h / 2), (cx + w / 2, cy), (cx, cy - h / 2), (cx - w / 2, cy)], closed=True,
                fc=st["fc"], ec=st["ec"], lw=st["lw"], zorder=z)
    ax.add_patch(p)
    label(ax, cx, cy, text, fs=fs, z=z + 2)
    return p


def hexagon(ax, cx, cy, w, h, text, fs=FS_SMALL, kind="threat", weight="normal", z=2):
    st = STYLE[kind]
    d = 0.22 * w
    pts = [(cx - w / 2 + d, cy + h / 2), (cx + w / 2 - d, cy + h / 2), (cx + w / 2, cy),
           (cx + w / 2 - d, cy - h / 2), (cx - w / 2 + d, cy - h / 2), (cx - w / 2, cy)]
    p = Polygon(pts, closed=True, fc=st["fc"], ec=st["ec"], lw=st["lw"], ls=st["ls"], zorder=z)
    ax.add_patch(p)
    label(ax, cx, cy, text, fs=fs, weight=weight, z=z + 2)
    return p


def panel_letter(ax, x, y, letter):
    import os as _o
    _m = dict(p.split(":") for p in _o.environ.get("LETTER_MAP", "").split(",") if p)
    letter = _m.get(letter, letter)
    ax.text(x, y, letter, fontsize=FS_PANEL, weight="bold", ha="left", va="top", zorder=10)


def legend_swatch(ax, x, y, kind, text, w=0.55, h=0.32, fs=FS_SMALL):
    box(ax, x, y, w, h, "", kind=kind, rad=0.05)
    label(ax, x + w + 0.12, y + h / 2, text, fs=fs, ha="left")


def save(fig, stem, outdir):
    import os as _o
    if _o.environ.get("ADD_LETTER"):
        fig.text(0.004, 0.996, _o.environ["ADD_LETTER"], fontsize=FS_PANEL, weight="bold", ha="left", va="top")
    outdir = _o.environ.get("FIG_OUT", outdir)
    _o.makedirs(outdir, exist_ok=True)
    import os
    os.makedirs(outdir, exist_ok=True)
    fig.savefig(f"{outdir}/{stem}.pdf", facecolor="white")
    fig.savefig(f"{outdir}/{stem}.svg", facecolor="white")
    fig.savefig(f"{outdir}/{stem}.png", dpi=300, facecolor="white")
    fig.savefig(f"{outdir}/{stem}.tif", dpi=300, facecolor="white", pil_kwargs={"compression": "tiff_lzw"})
    plt.close(fig)


# ---- validation marks (shape + colour + word, identical in every figure) -------------------------
MARKS = {"validated": dict(marker="o", color=OI["green"], word="validated"),
         "unsupported": dict(marker="X", color=OI["vermillion"], word="unsupported"),
         "withheld": dict(marker="s", color=OI["purple"], word="withheld")}


def mark(ax, x, y, kind, size=5.5, z=8):
    m = MARKS[kind]
    ax.plot([x], [y], marker=m["marker"], color=m["color"], markersize=size, markeredgecolor="black",
            markeredgewidth=0.6, zorder=z, linestyle="none")


def text_width_cm(text, fs):
    """Rendered width of the longest line in cm (uses the Agg renderer)."""
    from matplotlib.textpath import TextPath
    from matplotlib.font_manager import FontProperties
    fp = FontProperties(family=rcParams["font.sans-serif"][0], size=fs)
    widths = []
    for line in text.split("\n"):
        if not line.strip():
            widths.append(0.0)
            continue
        tp = TextPath((0, 0), line, prop=fp)
        widths.append(tp.get_extents().width / 72 * 2.54)
    return max(widths)


def check_fit(items, report):
    """items: list of (name, text, fs, available_width_cm). Appends overflow warnings to report."""
    for name, text, fs, avail in items:
        w = text_width_cm(text, fs)
        if w > avail:
            report.append(f"OVERFLOW {name}: {w:.2f} cm > {avail:.2f} cm")

# mathtext in the same typeface (subscripts, hats)
rcParams["mathtext.fontset"] = "custom"
rcParams["mathtext.rm"] = "Liberation Sans"
rcParams["mathtext.it"] = "Liberation Sans:italic"
rcParams["mathtext.bf"] = "Liberation Sans:bold"
