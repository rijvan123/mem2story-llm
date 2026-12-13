# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S6 Reference Verification Log: the S1 log with the S6 changes applied, the S6 change list and the composition of the
main reference list after S6 (CSV and XLSX).

  S1_RVL=<S1 log CSV> python -I s6_rvl_full.py <out dir>

Inputs: the S1 log (CSV, as delivered at S1) and out/s6/tables/rvl_s6.csv (written by s6_tables.py).
"""
import csv                                                    # CSV in and out
import json                                                   # summary line
import os                                                     # paths
import sys                                                    # arguments

from openpyxl import Workbook                                 # XLSX
from openpyxl.styles import Alignment, Font, PatternFill      # header style
from openpyxl.utils import get_column_letter                  # column widths

ROOT = "/tmp/s4work"
RVL6 = os.path.join(ROOT, "out", "s6", "tables", "rvl_s6.csv")
DATE = "12-Dec-2026"
COLS = ["Ref #", "Full reference", "DOI", "Index & quartile", "Date verified", "Sections citing it", "Why cited", "Retraction check"]


def bucket(status):
    """Main-list bucket of an entry from its status text, or None when the entry is not in the main list."""
    s = status or ""
    if not (s.startswith("Core") or "Core (" in s):
        return None
    for key, name in (("Exception A", "Exception A"), ("Exception B", "Exception B"), ("Conference", "Conference paper"),
                      ("Journal", "Journal article")):
        if key in s:
            return name
    return "Unclassified"


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    s1 = list(csv.DictReader(open(os.environ["S1_RVL"], encoding="utf-8-sig")))
    s6 = {r["Ref #"]: r for r in csv.DictReader(open(RVL6, encoding="utf-8"))}
    merged, seen = [], set()
    for r in s1:
        rid = r["Ref #"]
        seen.add(rid)
        row = {c: r.get(c, "") for c in COLS}
        row["Status (S1)"] = r.get("Shortlist status (S1)", "")
        if rid in s6:
            ch = s6[rid]
            for c in ("Full reference", "DOI", "Index & quartile", "Retraction check"):
                row[c] = ch[c] or row[c]
            row["Date verified"] = (row["Date verified"] + "; " if row["Date verified"] else "") + ch["Date verified"]
            row["Sections citing it"] = ch["Sections citing it"]
            row["Why cited"] = ch["Why cited"]
            row["Status (S6)"] = ch["Status (S6)"]
        else:
            row["Status (S6)"] = "Unchanged at S6"
        merged.append(row)
    for rid, ch in s6.items():
        if rid in seen:
            continue
        row = {c: ch[c] for c in COLS}
        row["Status (S1)"] = "Not in the S1 log (found at S6)"
        row["Status (S6)"] = ch["Status (S6)"]
        merged.append(row)
    # main list after S6: the S6 status wins where it names the list, else the S1 status
    comp = {}
    main_ids = []
    for row in merged:
        st6 = row["Status (S6)"]
        if st6.startswith("Moved to reserve"):
            continue
        b = bucket(st6) if st6.startswith("Core") else (bucket(row["Status (S1)"]) if st6 == "Unchanged at S6" else None)
        if b:
            comp[b] = comp.get(b, 0) + 1
            main_ids.append(row["Ref #"])
    total = sum(comp.values())
    fields = COLS + ["Status (S1)", "Status (S6)"]
    base = os.path.join(out, f"S6_Reference_Verification_Log_{DATE}")
    with open(base + ".csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(merged)
    wb = Workbook()
    hdr_font, hdr_fill = Font(bold=True, color="FFFFFF"), PatternFill("solid", fgColor="1F3A5F")

    def sheet(ws, head, rows, widths):
        ws.append(head)
        for r in rows:
            ws.append([r.get(h, "") if isinstance(r, dict) else r[i] for i, h in enumerate(head)])
        for c in ws[1]:
            c.font, c.fill = hdr_font, hdr_fill
            c.alignment = Alignment(wrap_text=True, vertical="top")
        for row in ws.iter_rows(min_row=2):
            for c in row:
                c.alignment = Alignment(wrap_text=True, vertical="top")
        for i, wd in enumerate(widths, 1):
            ws.column_dimensions[get_column_letter(i)].width = wd
        ws.freeze_panes = "B2"
        ws.auto_filter.ref = ws.dimensions

    ws = wb.active
    ws.title = "Log (all entries)"
    sheet(ws, fields, merged, [9, 70, 30, 28, 24, 34, 50, 34, 34, 40])
    ws2 = wb.create_sheet("S6 changes")
    ch_rows = [r for r in merged if r["Status (S6)"] != "Unchanged at S6"]
    sheet(ws2, fields, ch_rows, [9, 70, 30, 28, 24, 34, 50, 34, 34, 40])
    ws3 = wb.create_sheet("Main list after S6")
    rule = {"Journal article": "at least 50", "Exception A": "at most 8", "Exception B": "at most 6", "Conference paper": "at most 5"}
    rows3 = [[k, comp.get(k, 0), rule.get(k, "")] for k in ("Journal article", "Exception A", "Exception B", "Conference paper", "Unclassified")
             if comp.get(k, 0) or k != "Unclassified"]
    rows3.append(["Total", total, "55–65 (hard cap 69)"])
    sheet(ws3, ["Bucket", "Entries", "R6 rule"], rows3, [22, 10, 24])
    wb.save(base + ".xlsx")
    json.dump({"entries": len(merged), "changed": len(ch_rows), "main_list": comp, "main_total": total, "main_ids": sorted(main_ids)},
              open(os.path.join(out, "rvl_s6_summary.json"), "w"), indent=1)
    print(json.dumps({"entries": len(merged), "changed": len(ch_rows), "main_list": comp, "main_total": total}))


if __name__ == "__main__":
    main()
