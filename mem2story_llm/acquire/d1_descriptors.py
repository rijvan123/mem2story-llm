#!/usr/bin/env python3
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
# S0 - D1 (Splunk attack_data) descriptor and anti-forensic coverage count.
# Usage: python3 -I d1_coverage.py <attack_data_worktree> <attack_v20_1_crosswalk.csv> <out_dir> <label> <commit>
# Reads only YAML descriptors and Git LFS pointer stubs (no log content is downloaded or executed).
# Two descriptor schemas exist in the repository and both are parsed:
#   current: 'datasets' = list of {name, path, sourcetype, source}, plus 'mitre_technique'
#   legacy (*_old.yml): 'dataset' = list of media URLs, 'sourcetypes' = list; technique taken from the folder
# Writes <out_dir>/d1_descriptors[_label].csv and <out_dir>/d1_antiforensic_coverage[_label].json
import csv
import datetime as dt
import json
import re
import sys
from collections import Counter
from pathlib import Path

import yaml

CHANNELS = {  # channel -> regex on a source / sourcetype string; group(1) tells XML vs classic rendering
    "Sysmon": re.compile(r"^(xml)?wineventlog:microsoft-windows-sysmon/operational$", re.I),
    "Security": re.compile(r"^(xml)?wineventlog:security$", re.I),
    "PowerShell": re.compile(r"^(xml)?wineventlog:(microsoft-windows-powershell/operational|windows powershell)$", re.I),
    "System": re.compile(r"^(xml)?wineventlog:system$", re.I),
}
FILE_HINTS = {"Sysmon": "sysmon", "Security": "security", "PowerShell": "powershell", "System": "system"}
TID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
MEDIA_PREFIX = re.compile(r"^https?://media\.githubusercontent\.com/media/splunk/attack_data/[^/]+/", re.I)
HIDING_FAMILIES = ["T1014", "T1027", "T1036", "T1055", "T1564"]
DESTROYING_CURRENT = ("T1685", "T1690", "T1070")  # v20.1 IDs (and sub-techniques) that remove or suppress evidence


def load_crosswalk(path):
    """S0 crosswalk table: legacy or current technique ID -> its crosswalk row."""
    with open(path, newline="", encoding="utf-8") as fh:
        return {r["legacy_or_current_id"]: r for r in csv.DictReader(fh)}


def pointer_size(repo, rel):
    """(size, kind) of a data file in the clone: size from a Git LFS pointer stub, file size if stored in git, or (None, 'missing')."""
    p = repo / rel.lstrip("/")
    if not rel or not p.is_file():
        return None, "missing"
    head = p.read_bytes()[:300]
    if head.startswith(b"version https://git-lfs.github.com/spec/v1"):
        m = re.search(rb"\nsize (\d+)", head)
        return (int(m.group(1)) if m else None), "lfs_pointer"
    return p.stat().st_size, "in_git"


def year_of(d):
    """Year of a descriptor date (date object or 'YYYY-MM-DD' text); None when there is no date."""
    if isinstance(d, (dt.date, dt.datetime)):
        return d.year
    m = re.match(r"^\s*'?(\d{4})-\d{1,2}-\d{1,2}", str(d or ""))
    return int(m.group(1)) if m else None


def as_list(x):
    """YAML fields may hold a scalar or a list; always return a list."""
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def match_channel(s):
    """(Windows channel, is_xml) for a descriptor source or sourcetype string; (None, False) if it is not a Windows log."""
    s = str(s).strip().strip("'\"")
    for ch, rx in CHANNELS.items():
        m = rx.match(s)
        if m:
            return ch, bool(m.group(1))
    return None, False


def family_of(tid, cur):
    """Evidence-hiding technique family of a legacy or current technique ID, or None."""
    for fam in HIDING_FAMILIES:
        if tid == fam or tid.startswith(fam + ".") or cur == fam or cur.startswith(fam + "."):
            return fam
    return None


def main(repo_dir, cw_path, out_dir, label, commit):
    """Reads every D1 descriptor, maps its technique labels through the S0 crosswalk, classifies its data files and writes the descriptor table and the coverage summary."""
    repo, out = Path(repo_dir), Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    cw = load_crosswalk(cw_path)
    suffix = f"_{label}" if label else ""
    rows, skipped = [], []
    for yml in sorted((repo / "datasets").rglob("*.yml")):
        rel = yml.relative_to(repo).as_posix()
        if yml.name == "TEMPLATE.yml":
            skipped.append((rel, "template"))
            continue
        try:
            d = yaml.safe_load(yml.read_text(encoding="utf-8", errors="replace"))
        except Exception as e:
            skipped.append((rel, f"yaml_error:{type(e).__name__}"))
            continue
        if not isinstance(d, dict):
            skipped.append((rel, "not_a_mapping"))
            continue
        files = []  # (path, channel or None, is_xml)
        raw_sources = [str(x.get("source", "")) for x in as_list(d.get("datasets")) if isinstance(x, dict)] + \
                      [str(x) for x in as_list(d.get("sourcetypes") or d.get("sourcetype"))]
        any_xml_win = any(str(x).strip().strip("'\"").lower().startswith("xmlwineventlog:") for x in raw_sources)
        if isinstance(d.get("datasets"), list):
            schema = "current"
            for ds in d["datasets"]:
                if isinstance(ds, dict):
                    ch, xml = match_channel(ds.get("source", ""))
                    files.append((str(ds.get("path", "")), ch, xml))
        elif d.get("dataset") is not None:
            schema = "legacy"
            st = [match_channel(s) for s in as_list(d.get("sourcetypes") or d.get("sourcetype"))]
            st_ch = [c for c in st if c[0]]
            for url in as_list(d.get("dataset")):
                path = "/" + MEDIA_PREFIX.sub("", str(url)).lstrip("/") if MEDIA_PREFIX.match(str(url)) else str(url)
                ch, xml = None, False
                if len(st_ch) == 1 and len(st) == 1:
                    ch, xml = st_ch[0]
                else:  # several source types: attribute a file to a channel by its file name
                    low = Path(path).name.lower()
                    for c, x in st_ch:
                        if FILE_HINTS[c] in low:
                            ch, xml = c, x
                            break
                files.append((path, ch, xml))
        else:
            skipped.append((rel, "no_dataset_fields"))
            continue
        techs = sorted({str(t).strip().upper() for t in as_list(d.get("mitre_technique")) if t is not None})
        tech_source = "yaml"
        if not techs:
            seg = [p for p in Path(rel).parts if TID_RE.match(p.upper())]
            techs, tech_source = ([seg[0].upper()], "folder") if seg else ([], "none")
        valid = [t for t in techs if TID_RE.match(t)]
        mapped, destroying, impairment, fams = [], [], [], set()
        for t in valid:
            r = cw.get(t) or {}
            cur, tac = r.get("current_id", ""), r.get("current_tactics", "")
            mapped.append(cur or f"{t}?")
            name = r.get("name_in_bundle", "?")
            if cur.startswith(DESTROYING_CURRENT) and (cur in DESTROYING_CURRENT or "." in cur):
                destroying.append(f"{t} {name}")
            elif cur in DESTROYING_CURRENT:
                destroying.append(f"{t} {name}")
            if "TA0112" in tac or cur.startswith("T1070"):
                impairment.append(f"{t} {name}")
            f = family_of(t, cur)
            if f:
                fams.add(f)
        chans, xml_chans = set(), set()
        win_bytes = all_bytes = n_win = n_missing = n_inline = 0
        for path, ch, xml in files:
            size, kind = pointer_size(repo, path)
            n_missing += kind == "missing"
            n_inline += kind == "in_git"
            all_bytes += size or 0
            if ch:
                chans.add(ch)
                n_win += 1
                win_bytes += size or 0
                if xml:
                    xml_chans.add(ch)
        parts = Path(rel).parts
        rows.append({
            "path": rel, "schema": schema, "category": parts[1] if len(parts) > 1 else "",
            "id": str(d.get("id", "")).strip(), "date": str(d.get("date", "")), "year": year_of(d.get("date")) or "",
            "techniques_legacy": ";".join(techs), "technique_source": tech_source,
            "techniques_v20_1": ";".join(mapped), "n_files": len(files),
            "windows_channels": ";".join(sorted(chans)), "n_windows_channels": len(chans),
            "windows_xml_channels": ";".join(sorted(xml_chans)), "n_windows_logs": n_win,
            "windows_bytes_by_pointer": win_bytes, "all_bytes_by_pointer": all_bytes,
            "n_missing_files": n_missing, "n_files_in_git_not_lfs": n_inline, "any_xmlwineventlog_channel": any_xml_win,
            "evidence_destroying_labels": ";".join(destroying),
            "defense_impairment_or_indicator_removal_labels": ";".join(impairment),
            "hiding_families": ";".join(sorted(fams)),
            "file_paths": ";".join(p for p, _, _ in files),
        })

    # legacy descriptors whose files are all also described by a current-schema descriptor (possible duplicates)
    cur_files = {p for r in rows if r["schema"] == "current" for p in r["file_paths"].split(";") if p}
    for r in rows:
        fp = [p for p in r["file_paths"].split(";") if p]
        r["legacy_duplicate_of_current"] = bool(r["schema"] == "legacy" and fp and all(p in cur_files for p in fp))

    fields = [k for k in rows[0].keys() if k != "file_paths"] + ["file_paths"]
    with open(out / f"d1_descriptors{suffix}.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

    def stats(sel, tag):
        """Coverage counts for one descriptor selection (Windows channels, labels, crosswalk status, hiding families)."""
        win = [r for r in sel if r["n_windows_channels"] >= 1]
        winx = [r for r in sel if r["windows_xml_channels"]]
        multi = [r for r in win if r["n_windows_channels"] >= 2]
        only = Counter(r["windows_channels"] for r in win if r["n_windows_channels"] == 1)
        tech_all = {t for r in sel for t in r["techniques_legacy"].split(";") if TID_RE.match(t)}
        status = Counter((cw.get(t) or {}).get("status_in_bundle", "not_in_v20_1") for t in tech_all)
        dw = [r for r in win if r["evidence_destroying_labels"]]
        iw = [r for r in win if r["defense_impairment_or_indicator_removal_labels"]]
        hid = [r for r in sel if r["hiding_families"]]
        hidw = [r for r in win if r["hiding_families"]]

        def labels(rr, key):
            """Label counts over a descriptor selection."""
            return dict(Counter(l for r in rr for l in r[key].split(";") if l).most_common())

        def period(rr):
            """Descriptors by period: 2020-2024, 2025-2026 or undated."""
            return dict(Counter("2020-2024" if isinstance(r["year"], int) and r["year"] <= 2024 else
                                "2025-2026" if isinstance(r["year"], int) else "undated" for r in rr))

        cur_ids = Counter()
        for r in dw:
            for l in r["evidence_destroying_labels"].split(";"):
                c = cw.get(l.split(" ")[0]) or {}
                cur_ids[f"{c.get('current_id', '?')} {c.get('current_name', '?')}"] += 1
        return {
            f"{tag}n_descriptors": len(sel),
            f"{tag}per_year": {str(k): v for k, v in sorted(Counter(r["year"] if r["year"] != "" else "undated" for r in sel).items(), key=lambda kv: str(kv[0]))},
            f"{tag}per_category": dict(Counter(r["category"] for r in sel).most_common()),
            f"{tag}distinct_technique_ids_legacy": len(tech_all),
            f"{tag}technique_ids_status_in_v20_1": dict(status),
            f"{tag}windows_descriptors_xml_or_classic": len(win),
            f"{tag}windows_descriptors_xml_only": len(winx),
            f"{tag}descriptors_with_any_xmlwineventlog_channel": sum(1 for r in sel if r["any_xmlwineventlog_channel"]),
            f"{tag}windows_gb_by_pointer": round(sum(r["windows_bytes_by_pointer"] for r in win) / 1e9, 3),
            f"{tag}windows_multichannel": len(multi),
            f"{tag}windows_single_channel": dict(only),
            f"{tag}all_gb_by_pointer": round(sum(r["all_bytes_by_pointer"] for r in sel) / 1e9, 3),
            f"{tag}descriptors_with_missing_files": sum(1 for r in sel if r["n_missing_files"]),
            f"{tag}evidence_destroying_with_windows_logs": len(dw),
            f"{tag}evidence_destroying_by_period": period(dw),
            f"{tag}evidence_destroying_legacy_labels": labels(dw, "evidence_destroying_labels"),
            f"{tag}evidence_destroying_current_ids": dict(cur_ids.most_common()),
            f"{tag}evidence_destroying_multichannel": sum(1 for r in dw if r["n_windows_channels"] >= 2),
            f"{tag}evidence_destroying_paths": [r["path"] for r in dw],
            f"{tag}TA0112_or_T1070_with_windows_logs": len(iw),
            f"{tag}TA0112_or_T1070_legacy_labels": labels(iw, "defense_impairment_or_indicator_removal_labels"),
            f"{tag}hiding_obfuscation_all": len(hid),
            f"{tag}hiding_obfuscation_with_windows_logs": len(hidw),
            f"{tag}hiding_families_all": dict(Counter(f for r in sel for f in r["hiding_families"].split(";") if f).most_common()),
            f"{tag}timestomp_T1070_006": [r["path"] for r in sel if "T1070.006" in r["techniques_legacy"].split(";")],
            f"{tag}indicator_blocking_T1562_006": [r["path"] for r in sel if "T1562.006" in r["techniques_legacy"].split(";")],
        }

    malware_dirs = sorted(p.name for p in (repo / "datasets" / "malware").iterdir() if p.is_dir()) \
        if (repo / "datasets" / "malware").is_dir() else []
    dedup = [r for r in rows if not r["legacy_duplicate_of_current"]]
    summary = {
        "label": label, "commit": commit,
        "n_yaml_files_in_datasets_incl_template": len(rows) + len(skipped),
        "skipped_yaml": [{"path": p, "reason": why} for p, why in skipped],
        "schema_counts": dict(Counter(r["schema"] for r in rows)),
        "legacy_descriptors_duplicating_current": sum(r["legacy_duplicate_of_current"] for r in rows),
        "definitions": {
            "windows": "descriptor lists a Sysmon, Security, PowerShell or System Windows event-log file "
                       "(XmlWinEventLog; classic WinEventLog counted separately in *_xml_or_classic)",
            "evidence_destroying": "a label that resolves via revoked-by to ATT&CK v20.1 T1685 (incl. sub-techniques), "
                                   "T1690 or T1070 (incl. sub-techniques)",
            "TA0112_or_T1070": "any label resolving to the v20.1 Defense Impairment tactic (TA0112) or T1070",
            "hiding_obfuscation": "labels in T1014, T1027*, T1036*, T1055*, T1564* (TA0005 Stealth)",
            "malware_families": "sub-folders of datasets/malware",
        },
        **stats(rows, "all_"),
        **stats(dedup, "dedup_"),
        "malware_family_folders": len(malware_dirs),
        "malware_family_folder_names": malware_dirs,
    }
    (out / f"d1_antiforensic_coverage{suffix}.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    hide = ("skipped_yaml", "malware_family_folder_names")
    print(json.dumps({k: v for k, v in summary.items() if k not in hide and not k.endswith("_paths")
                      and not k.startswith("dedup_")}, indent=1))
    print("DEDUP:", {k: summary[k] for k in summary if k.startswith("dedup_") and isinstance(summary[k], int)})
    print("skipped:", Counter(why.split(":")[0] for _, why in skipped))


if __name__ == "__main__":
    main(*sys.argv[1:6])
