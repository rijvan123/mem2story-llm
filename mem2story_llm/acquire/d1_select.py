#!/usr/bin/env python3
# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S4 - D1 (Splunk attack_data) file-level selection of Windows event-log files to fetch.

Reads only YAML descriptors and Git LFS pointer stubs of the sparse clone (no log content).
For every descriptor (current and legacy schema, legacy duplicates of current descriptors dropped)
it lists each data file with its Windows channel (Sysmon, Security, PowerShell, System or none),
rendering (XML or classic), pointer SHA-256 and size. Windows-channel files are selected first,
largest descriptors last, until the byte cap is reached.

Usage: python3 -I d1_select.py <attack_data_worktree> <commit> <cap_bytes> <out_csv> <out_summary_json>
"""
import csv
import json
import re
import sys
from pathlib import Path

import yaml

CHANNELS = {  # channel -> pattern on a descriptor 'source' or 'sourcetype'; group 1 = XML rendering
    "Sysmon": re.compile(r"^(xml)?wineventlog:microsoft-windows-sysmon/operational$", re.I),
    "Security": re.compile(r"^(xml)?wineventlog:security$", re.I),
    "PowerShell": re.compile(r"^(xml)?wineventlog:(microsoft-windows-powershell/operational|windows powershell)$", re.I),
    "System": re.compile(r"^(xml)?wineventlog:system$", re.I),
}
FILE_HINTS = {"Sysmon": "sysmon", "Security": "security", "PowerShell": "powershell", "System": "system"}
MEDIA_PREFIX = re.compile(r"^https?://media\.githubusercontent\.com/media/splunk/attack_data/[^/]+/", re.I)


def as_list(x):                                   # YAML fields may hold a scalar or a list
    """YAML fields may hold a scalar or a list; always return a list."""
    return [] if x is None else (x if isinstance(x, list) else [x])


def match_channel(s):                             # -> (channel or None, is_xml)
    """(Windows channel, is_xml) for a descriptor source or sourcetype string; (None, False) otherwise."""
    s = str(s).strip().strip("'\"")
    for ch, rx in CHANNELS.items():
        m = rx.match(s)
        if m:
            return ch, bool(m.group(1))
    return None, False


def pointer(repo, rel):                           # -> (kind, oid, size) of a data file in the clone
    """(kind, oid, size) of a data file in the clone: an LFS pointer, a file stored in git, or missing."""
    p = repo / rel.lstrip("/")
    if not rel or not p.is_file():
        return "missing", "", 0
    head = p.read_bytes()[:400]
    if head.startswith(b"version https://git-lfs.github.com/spec/v1"):
        oid = re.search(rb"\noid sha256:([0-9a-f]{64})", head)
        size = re.search(rb"\nsize (\d+)", head)
        return "lfs", oid.group(1).decode() if oid else "", int(size.group(1)) if size else 0
    return "in_git", "", p.stat().st_size


def files_of(d):                                  # -> schema, [(path, channel, xml, sourcetype)]
    """Schema name and the data files of one descriptor as (path, channel, is_xml, sourcetype)."""
    out = []
    if isinstance(d.get("datasets"), list):       # current schema: list of {name, path, sourcetype, source}
        for ds in d["datasets"]:
            if isinstance(ds, dict):
                ch, xml = match_channel(ds.get("source", ""))
                out.append((str(ds.get("path", "")), ch, xml, str(ds.get("sourcetype", ""))))
        return "current", out
    if d.get("dataset") is not None:              # legacy schema: media URLs plus a list of source types
        st = [match_channel(s) for s in as_list(d.get("sourcetypes") or d.get("sourcetype"))]
        st_ch = [c for c in st if c[0]]
        for url in as_list(d.get("dataset")):
            path = "/" + MEDIA_PREFIX.sub("", str(url)).lstrip("/") if MEDIA_PREFIX.match(str(url)) else str(url)
            ch, xml = None, False
            if len(st_ch) == 1 and len(st) == 1:
                ch, xml = st_ch[0]
            else:                                 # several source types: attribute by file name
                low = Path(path).name.lower()
                for c, x in st_ch:
                    if FILE_HINTS[c] in low:
                        ch, xml = c, x
                        break
            out.append((path, ch, xml, ""))
        return "legacy", out
    return None, out


def main(repo_dir, commit, cap, out_csv, out_json):
    """Selects the D1 descriptors with Windows logs, lists their LFS files (one row per file) and writes the file list and its summary."""
    repo, cap = Path(repo_dir), int(cap)
    rows = []
    for yml in sorted((repo / "datasets").rglob("*.yml")):
        rel = yml.relative_to(repo).as_posix()
        if yml.name == "TEMPLATE.yml":
            continue
        try:
            d = yaml.safe_load(yml.read_text(encoding="utf-8", errors="replace"))
        except yaml.YAMLError:
            continue
        if not isinstance(d, dict):
            continue
        schema, files = files_of(d)
        if schema is None:
            continue
        techs = ";".join(sorted({str(t).strip().upper() for t in as_list(d.get("mitre_technique")) if t}))
        for path, ch, xml, stype in files:
            kind, oid, size = pointer(repo, path)
            rows.append({"descriptor": rel, "schema": schema, "descriptor_id": str(d.get("id", "")).strip(),
                         "date": str(d.get("date", "")), "techniques_legacy": techs, "file": path.lstrip("/"),
                         "channel": ch or "", "xml": int(bool(xml)), "sourcetype": stype, "kind": kind,
                         "oid": oid, "size": size})
    cur = {r["file"] for r in rows if r["schema"] == "current"}           # drop legacy duplicates
    by_desc = {}
    for r in rows:
        by_desc.setdefault(r["descriptor"], []).append(r)
    keep = []
    for desc, rr in by_desc.items():
        if rr[0]["schema"] == "legacy" and all(r["file"] in cur for r in rr):
            continue
        keep.extend(rr)
    seen, uniq = set(), []                        # one row per file (a file can be listed twice)
    for r in keep:
        if r["file"] not in seen:
            seen.add(r["file"])
            uniq.append(r)
    win = [r for r in uniq if r["channel"] and r["kind"] == "lfs" and r["oid"]]
    desc_bytes = {}
    for r in win:
        desc_bytes[r["descriptor"]] = desc_bytes.get(r["descriptor"], 0) + r["size"]
    win.sort(key=lambda r: (desc_bytes[r["descriptor"]], r["descriptor"], r["file"]))  # small descriptors first
    total, chosen_desc = 0, set()
    for r in win:                                 # whole descriptors only, until the cap
        if r["descriptor"] in chosen_desc:
            r["selected"] = 1
            total += r["size"]
            continue
        if total + desc_bytes[r["descriptor"]] <= cap:
            chosen_desc.add(r["descriptor"])
            r["selected"] = 1
            total += r["size"]
        else:
            r["selected"] = 0
    for r in uniq:
        r.setdefault("selected", 0)
        r["url"] = f"https://media.githubusercontent.com/media/splunk/attack_data/{commit}/{r['file']}" \
            if r["kind"] == "lfs" else ""
    fields = ["descriptor", "schema", "descriptor_id", "date", "techniques_legacy", "file", "channel", "xml",
              "sourcetype", "kind", "oid", "size", "selected", "url"]
    with open(out_csv, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(uniq)
    summ = {"commit": commit, "files_listed": len(uniq), "windows_lfs_files": len(win),
            "windows_lfs_bytes": sum(r["size"] for r in win),
            "windows_xml_files": sum(1 for r in win if r["xml"]),
            "windows_descriptors": len(desc_bytes), "selected_descriptors": len(chosen_desc),
            "selected_files": sum(r["selected"] for r in uniq), "selected_bytes": total, "cap_bytes": cap,
            "missing_files": sum(1 for r in uniq if r["kind"] == "missing"),
            "files_by_channel": {c: sum(1 for r in win if r["channel"] == c) for c in CHANNELS}}
    json.dump(summ, open(out_json, "w"), indent=1)
    print(json.dumps(summ, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:6])
