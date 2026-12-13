# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""E1 pipeline per incident: L1 gap and tamper detectors, L3 minimisation and pseudonymisation, L4 60 s
window features and evidence strings.

Order matters: detectors read RecordID and clear-text channel state (L1), then L3 drops everything outside
the allow-list and replaces user, host and IP values (also inside free-text fields), and only then are
features computed (L4), so no model input carries a clear-text identifier.
"""
import math                                                   # entropy
import re                                                     # free-text scrubbing
import time                                                   # ISO window labels
from collections import Counter, defaultdict                  # counters

import numpy as np                                            # feature matrices

import s2proto as P                                           # minimise_event, pseudonym (S2 prototype, unchanged)

# ----------------------------------------------------------------------------------------- feature catalogue
# (artefact name, channel group, event IDs counted); artefacts follow the S2 schema "Channel.detail".
EID_FEATURES = [
    ("Sysmon.1.process_create", "Sysmon", {1}), ("Sysmon.2.file_time_changed", "Sysmon", {2}),
    ("Sysmon.3.network_connect", "Sysmon", {3}), ("Sysmon.5.process_terminate", "Sysmon", {5}),
    ("Sysmon.7.image_load", "Sysmon", {7}), ("Sysmon.8.remote_thread", "Sysmon", {8}),
    ("Sysmon.10.process_access", "Sysmon", {10}), ("Sysmon.11.file_create", "Sysmon", {11}),
    ("Sysmon.12_14.registry", "Sysmon", {12, 13, 14}), ("Sysmon.15.stream_hash", "Sysmon", {15}),
    ("Sysmon.17_18.pipe", "Sysmon", {17, 18}), ("Sysmon.19_21.wmi", "Sysmon", {19, 20, 21}),
    ("Sysmon.22.dns_query", "Sysmon", {22}), ("Sysmon.23_26.file_delete", "Sysmon", {23, 26}),
    ("Sysmon.4_16.state_config_change", "Sysmon", {4, 16}), ("Sysmon.25.process_tamper", "Sysmon", {25}),
    ("Security.4624.logon", "Security", {4624}), ("Security.4625.logon_failure", "Security", {4625}),
    ("Security.4634_4647.logoff", "Security", {4634, 4647}), ("Security.4648.explicit_credentials", "Security", {4648}),
    ("Security.4672.special_privileges", "Security", {4672}), ("Security.4688.process_create", "Security", {4688}),
    ("Security.4689.process_exit", "Security", {4689}), ("Security.4697.service_install", "Security", {4697}),
    ("Security.4698_4702.scheduled_task", "Security", {4698, 4699, 4700, 4701, 4702}),
    ("Security.4719.audit_policy_change", "Security", {4719}),
    ("Security.4720_4756.account_change", "Security", {4720, 4722, 4723, 4724, 4725, 4726, 4728, 4732, 4738, 4756}),
    ("Security.4768_4771.kerberos", "Security", {4768, 4769, 4770, 4771}), ("Security.4776.ntlm", "Security", {4776}),
    ("Security.4656_4663.object_access", "Security", {4656, 4658, 4660, 4663}),
    ("Security.5140_5145.share_access", "Security", {5140, 5145}), ("Security.5156_5158.wfp", "Security", {5156, 5157, 5158}),
    ("Security.1102.log_cleared", "Security", {1102}),
    ("System.104.log_cleared", "System", {104}), ("System.7045.service_install", "System", {7045}),
    ("System.7036.service_state", "System", {7036}), ("System.7040.start_type_change", "System", {7040}),
    ("System.6005_6006.eventlog_start_stop", "System", {6005, 6006}),
    ("PowerShell.4103.module", "PowerShell", {4103}), ("PowerShell.4104.script_block", "PowerShell", {4104}),
    ("PowerShell.4105_4106.invocation", "PowerShell", {4105, 4106}), ("PowerShell.400_403.engine", "PowerShell", {400, 403}),
    ("PowerShell.600_800.provider_pipeline", "PowerShell", {600, 800}),
]
CHANNEL_LIST = ("Sysmon", "Security", "System", "PowerShell")          # E1 groups (event channels)
STAT_FEATURES = [                                                      # field statistics per window
    ("Sysmon.events", "Sysmon"), ("Security.events", "Security"), ("System.events", "System"),
    ("PowerShell.events", "PowerShell"),
    ("Sysmon.other", "Sysmon"), ("Security.other", "Security"), ("System.other", "System"), ("PowerShell.other", "PowerShell"),
    ("Sysmon.distinct_images", "Sysmon"), ("Sysmon.distinct_parent_images", "Sysmon"),
    ("Sysmon.distinct_dest_ips", "Sysmon"), ("Sysmon.lolbin_process", "Sysmon"),
    ("Sysmon.suspicious_cmdline", "Sysmon"), ("Sysmon.cmdline_len_max", "Sysmon"),
    ("Sysmon.cmdline_entropy_max", "Sysmon"), ("Sysmon.user_writable_image", "Sysmon"),
    ("Sysmon.persistence_registry", "Sysmon"),
    ("Security.distinct_users", "Security"), ("Security.lolbin_process", "Security"),
    ("Security.suspicious_cmdline", "Security"), ("Security.cmdline_len_max", "Security"),
]
NAMES = [n for n, _, _ in EID_FEATURES] + [n for n, _ in STAT_FEATURES]   # all window features
GROUPS = [g for _, g, _ in EID_FEATURES] + [g for _, g in STAT_FEATURES]  # their channel groups
IDX = {n: i for i, n in enumerate(NAMES)}                                 # name -> column
EID_LOOKUP = {}                                                           # (channel, event ID) -> column
for _n, _g, _ids in EID_FEATURES:
    for _e in _ids:
        EID_LOOKUP[(_g, _e)] = IDX[_n]

LOLBINS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wmic.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe",
           "certutil.exe", "bitsadmin.exe", "wevtutil.exe", "vssadmin.exe", "schtasks.exe", "reg.exe", "net.exe",
           "net1.exe", "sc.exe", "cscript.exe", "wscript.exe", "msiexec.exe", "installutil.exe", "regasm.exe",
           "regsvcs.exe", "msbuild.exe", "bcdedit.exe", "wbadmin.exe", "fsutil.exe", "nltest.exe", "whoami.exe",
           "netsh.exe", "taskkill.exe", "auditpol.exe", "cmstp.exe", "forfiles.exe", "esentutl.exe", "ntdsutil.exe"}
SUSPICIOUS = ("-enc ", "-encodedcommand", "frombase64string", "downloadstring", "downloadfile", "invoke-expression",
              "iex(", "iex ", "bypass", "-nop", "-w hidden", "windowstyle hidden", "clear-eventlog", "wevtutil cl",
              "wevtutil.exe cl", "delete shadows", "shadowcopy delete", "set-mppreference", "disablerealtimemonitoring",
              "add-mppreference", "auditpol", "sc stop", "sc config", "net user", "net localgroup", "mimikatz",
              "sekurlsa", "procdump", "comsvcs", "minidump", "reg save", "bcdedit", "wbadmin", "-urlcache",
              "/transfer", "invoke-webrequest", "start-bitstransfer", "javascript:")
WRITABLE = ("\\users\\", "\\programdata\\", "\\temp\\", "\\appdata\\", "\\perflogs\\", "\\public\\")
PERSIST = ("\\currentversion\\run", "\\services\\", "\\winlogon\\", "\\image file execution options\\")
WELL_KNOWN_PROFILES = {"public", "default", "all users", "default user", "defaultapppool"}
WELL_KNOWN_PRINCIPALS = {"system", "local service", "network service", "anonymous logon", "nt authority",
                         "nt authority\\system", "nt authority\\local service", "nt authority\\network service",
                         "nt authority\\anonymous logon"}          # built-in principals, not personal data
PSEUDO_TOKEN = re.compile(r"\b(?:u|h|ip)_[0-9a-f]{16}\b", re.I)     # pseudonyms written by L3
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")      # dotted quad not inside a longer token
USERS_DIR = re.compile(r"(\\users\\)([^\\\"' ]+)", re.I)               # C:\Users\<name>\...
FREE_TEXT = ("Image", "ParentImage", "CommandLine", "TargetFilename", "TargetObject")


def iso_minute(minute: int) -> str:
    """Window label: ISO 8601 UTC start of a 60 s window aligned to the minute."""
    return time.strftime("%Y-%m-%dT%H:%M:00Z", time.gmtime(minute * 60))


def entropy(s: str) -> float:
    """Shannon entropy of the characters of s (bits per character)."""
    if not s:
        return 0.0
    c = Counter(s)                                             # character counts
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def basename(p) -> str:
    """Lower-case file name of a Windows path ('' when missing)."""
    return p.replace("/", "\\").rsplit("\\", 1)[-1].lower() if p else ""


# ----------------------------------------------------------------------------------------- L1: load + clean
def clean_events(events):
    """Drop events with implausible times, remove exact duplicates (same channel, host, record and time),
    sort by time. Returns (events, stats)."""
    lo, hi = 946684800.0, 1798761600.0                         # 2000-01-01 .. 2027-01-01 UTC
    seen, out, st = set(), [], Counter()
    for e in events:
        t = e["TimeCreated"]
        if t is None or not (lo <= t < hi):
            st["bad_time"] += 1                                # corrupt or placeholder time
            continue
        if e["RecordID"] is not None:
            k = (e["Channel"], e["Computer"], e["RecordID"], round(t, 3))
        else:
            k = (e["Channel"], e["Computer"], round(t, 3), e["EventID"], e["Image"], e["CommandLine"],
                 e["TargetFilename"], e["TargetObject"])
        if k in seen:
            st["duplicate"] += 1                               # same event exported twice
            continue
        seen.add(k)
        out.append(e)
    out.sort(key=lambda e: e["TimeCreated"])                   # chronological order
    st["kept"] = len(out)
    return out, dict(st)


# ----------------------------------------------------------------------------------------- L1: detectors
def detect_gaps(events, silence_min=10, silence_min_events=10, record_gap_min=1000, record_gap_rel=50,
                record_gap_max_s=3600, record_min_records=20):
    """Gap and tamper detectors (Phi_u). Returns a list of dicts (kind, artefact, group, value, window).
    Parameters are fixed defaults here and are tuned at S5 on training-period data only.
    Record-number gaps: D1 exports are query-filtered, so ordinary gaps are common; a gap is reported only
    when it is at least record_gap_min, at least record_gap_rel times the median gap of that channel and
    host, and the two neighbouring records are at most record_gap_max_s apart (many records vanished
    within a short time, as after clearing or deletion)."""
    phi = []
    if not events:
        return phi
    t_end = events[-1]["TimeCreated"]                          # last event of the incident
    first = {}                                                 # (detector, channel) -> (first time, count)
    for e in events:
        ch, eid = e["Channel"], e["EventID"]
        key = None
        if (ch, eid) in (("Security", 1102), ("System", 104)):
            key = ("cleared", ch, eid)                         # log cleared: earlier records may be gone
        elif ch == "Sysmon" and eid in (4, 16):
            key = ("sysmon_state", ch, eid)                    # Sysmon stopped or reconfigured
        elif ch == "Security" and eid == 4719:
            key = ("audit_policy", ch, eid)                    # audit policy changed
        elif ch == "Sysmon" and eid == 2:
            key = ("timestomp", ch, eid)                       # file creation time changed
        if key:
            t0, n = first.get(key, (e["TimeCreated"], 0))
            first[key] = (t0, n + 1)
    for (det, ch, eid), (t0, n) in sorted(first.items(), key=lambda kv: kv[1][0]):
        w = iso_minute(int(t0 // 60))
        times = f" ({n} events)" if n > 1 else ""
        if det == "cleared":
            phi.append(dict(kind="gap", artefact=f"{ch}.{eid}", group=ch, value=f"cleared (event {eid}){times}", window=w))
        elif det == "sysmon_state":
            phi.append(dict(kind="tamper", artefact=f"{ch}.{eid}", group=ch,
                            value=f"Sysmon state or configuration changed (event {eid}){times}", window=w))
        elif det == "audit_policy":
            phi.append(dict(kind="tamper", artefact=f"{ch}.{eid}", group=ch, value=f"audit policy changed (event {eid}){times}", window=w))
        else:
            phi.append(dict(kind="tamper", artefact=f"{ch}.{eid}", group=ch,
                            value=f"file creation time changed (event {eid}){times}", window=w))
    by_ch = defaultdict(list)                                  # channel silence detector
    for e in events:
        by_ch[e["Channel"]].append(e["TimeCreated"])
    active = [c for c in CHANNEL_LIST if len(by_ch.get(c, ())) >= silence_min_events]
    t_start = events[0]["TimeCreated"]                         # first event of the incident
    if len(active) >= 2:                                       # needs another channel that kept logging
        for c in active:
            first_c = by_ch[c][0]
            if first_c - t_start >= silence_min * 60:          # late start: earlier records may have been cleared
                phi.append(dict(kind="gap", artefact=f"{c}.channel", group=c,
                                value=f"no {c} events for the first {int((first_c - t_start) // 60)} min while other channels were logging",
                                window=iso_minute(int(t_start // 60))))
            last = by_ch[c][-1]
            if t_end - last >= silence_min * 60:
                phi.append(dict(kind="gap", artefact=f"{c}.channel", group=c,
                                value=f"no {c} events for the last {int((t_end - last) // 60)} min while other channels continued",
                                window=iso_minute(int(last // 60))))
    recs = defaultdict(list)                                   # record-number gap detector
    for e in events:
        if e["RecordID"] is not None:
            recs[(e["Channel"], e["Computer"])].append((e["RecordID"], e["TimeCreated"]))
    worst = {}
    for (c, _h), lst in recs.items():
        if len(lst) < record_min_records:
            continue                                           # too few records to judge
        lst.sort()
        gaps = np.array([r1 - r0 - 1 for (r0, _), (r1, _) in zip(lst, lst[1:])])
        thr = max(record_gap_min, record_gap_rel * (float(np.median(gaps)) + 1.0))
        for (r0, t0), (r1, t1) in zip(lst, lst[1:]):
            miss = r1 - r0 - 1                                 # record numbers never seen
            if miss >= thr and abs(t1 - t0) <= record_gap_max_s and miss > worst.get(c, (0,))[0]:
                worst[c] = (miss, min(t0, t1))
    for c, (miss, t0) in sorted(worst.items()):
        phi.append(dict(kind="gap", artefact=f"{c}.records", group=c, value=f"{miss} record numbers missing",
                        window=iso_minute(int(t0 // 60))))
    return phi


# ----------------------------------------------------------------------------------------- L3: privacy
def minimise(events, key):
    """Allow-list minimisation plus HMAC pseudonyms (s2proto.minimise_event), extended to free text:
    known user, host and IP values and C:\\Users\\<name> segments inside paths and command lines.
    Returns (minimised events, clear-text values seen, counts)."""
    users, hosts = set(), set()
    for e in events:                                           # values to scrub, from the structured fields
        if e.get("User"):
            u = e["User"]
            users.add(u)
            if "\\" in u:
                users.add(u.split("\\", 1)[1])                 # bare account name too
        if e.get("Computer"):
            hosts.add(e["Computer"])
            short = e["Computer"].split(".", 1)[0]
            if len(short) >= 4:
                hosts.add(short)                               # short host name
    users = {u for u in users if len(u) >= 3 and u.lower() not in WELL_KNOWN_PRINCIPALS}
    lookup = {v.lower(): P.pseudonym(key, "host", v) for v in hosts}           # value -> pseudonym
    lookup.update({v.lower(): P.pseudonym(key, "user", v) for v in users if v.lower() not in lookup})
    alt = sorted(lookup, key=len, reverse=True)                                # longest match first
    known_rx = re.compile("|".join(map(re.escape, alt)), re.I) if alt else None  # one alternation regex
    out, n_sub = [], Counter()

    def scrub(s):
        """Replaces IPv4 addresses, user and host names inside free text by their keyed pseudonyms and counts the replacements."""
        s2 = IPV4.sub(lambda m: P.pseudonym(key, "ip", m.group(0)), s)          # IPv4 addresses
        if s2 != s:
            n_sub["ip"] += 1
        s3 = USERS_DIR.sub(lambda m: m.group(1) + (m.group(2) if m.group(2).lower() in WELL_KNOWN_PROFILES
                                                     else P.pseudonym(key, "user", m.group(2))), s2)
        if s3 != s2:
            n_sub["profile"] += 1
        if known_rx is not None:
            s4 = known_rx.sub(lambda m: lookup[m.group(0).lower()], s3)          # known user and host values
            if s4 != s3:
                n_sub["known"] += 1
            s3 = s4
        return s3

    for e in events:
        m = P.minimise_event(key, {k: v for k, v in e.items() if v not in (None, "")})   # allow-list + pseudonyms
        for f in FREE_TEXT:
            if m.get(f):
                m[f] = scrub(m[f])                              # identifiers inside free text
        out.append(m)
    return out, {"users": users, "hosts": hosts}, dict(n_sub)


def l3_scan(min_events, clear):
    """DR6 pattern scan: count clear-text IPv4 addresses and known user or host values left after L3."""
    lows = sorted({v.lower() for v in (clear["users"] | clear["hosts"]) if len(v) >= 3}, key=len, reverse=True)
    rx = re.compile("|".join(map(re.escape, lows))) if lows else None          # one alternation regex
    hits = Counter()
    for m in min_events:
        for k, v in m.items():
            if not isinstance(v, str) or k in ("Channel", "Provider"):
                continue
            if IPV4.search(v):
                hits["ipv4"] += 1
            lv = PSEUDO_TOKEN.sub(" ", v.lower())              # ignore text inside pseudonym tokens
            if rx is not None and rx.search(lv):
                hits["known_value"] += 1
    return dict(hits)


# ----------------------------------------------------------------------------------------- L4: windows
def window_features(min_events, keep_strings=3):
    """60 s windows aligned to UTC minutes: counts per event type and field statistics; plus up to
    `keep_strings` evidence strings per window (most suspicious command lines). Returns
    (minutes int64[n], X float32[n, F], strings dict minute -> list of (artefact, text, score))."""
    acc, sets, strs = {}, defaultdict(lambda: defaultdict(set)), defaultdict(list)
    F = len(NAMES)
    for m in min_events:
        minute = int(m["TimeCreated"] // 60)
        x = acc.get(minute)
        if x is None:
            x = acc[minute] = np.zeros(F, np.float64)
        ch, eid = m.get("Channel", "Other"), m.get("EventID")
        if ch not in CHANNEL_LIST:
            continue                                           # other channels are not E1 groups
        x[IDX[f"{ch}.events"]] += 1
        j = EID_LOOKUP.get((ch, eid))
        x[j if j is not None else IDX[f"{ch}.other"]] += 1
        img, cmd = m.get("Image"), m.get("CommandLine")
        if ch == "Sysmon":
            if img:
                sets[minute]["img"].add(img.lower())
            if m.get("ParentImage"):
                sets[minute]["par"].add(m["ParentImage"].lower())
            if m.get("DestinationIp"):
                sets[minute]["ip"].add(m["DestinationIp"])
            if eid == 1 and img and any(w in img.lower() for w in WRITABLE):
                x[IDX["Sysmon.user_writable_image"]] += 1
            tobj = (m.get("TargetObject") or "").lower()
            if eid in (12, 13, 14) and any(p in tobj for p in PERSIST):
                x[IDX["Sysmon.persistence_registry"]] += 1
        if ch == "Security" and m.get("User"):
            sets[minute]["usr"].add(m["User"])
        if eid in (1, 4688) and ch in ("Sysmon", "Security"):  # process creation: command-line statistics
            lol = basename(img) in LOLBINS
            cl = (cmd or "").lower()
            sus = any(s in cl for s in SUSPICIOUS)
            ent = entropy(cmd or "")
            x[IDX[f"{ch}.lolbin_process"]] += lol
            x[IDX[f"{ch}.suspicious_cmdline"]] += sus
            x[IDX[f"{ch}.cmdline_len_max"]] = max(x[IDX[f"{ch}.cmdline_len_max"]], len(cmd or ""))
            if ch == "Sysmon":
                x[IDX["Sysmon.cmdline_entropy_max"]] = max(x[IDX["Sysmon.cmdline_entropy_max"]], ent)
            if cmd and (lol or sus):
                strs[minute].append((f"{ch}.{eid}.CommandLine", cmd[:400], 2 * sus + lol + ent / 10))
    minutes = np.array(sorted(acc), dtype=np.int64)
    X = np.zeros((len(minutes), F), np.float32)
    for i, mi in enumerate(minutes):
        x = acc[mi]
        s = sets.get(mi, {})
        x[IDX["Sysmon.distinct_images"]] = len(s.get("img", ()))
        x[IDX["Sysmon.distinct_parent_images"]] = len(s.get("par", ()))
        x[IDX["Sysmon.distinct_dest_ips"]] = len(s.get("ip", ()))
        x[IDX["Security.distinct_users"]] = len(s.get("usr", ()))
        X[i] = x
    top = {}
    for mi, lst in strs.items():                               # most suspicious distinct strings per window
        seen, keep = set(), []
        for a, t, sc in sorted(lst, key=lambda r: -r[2]):
            if t not in seen:
                seen.add(t)
                keep.append((a, t, round(sc, 3)))
            if len(keep) >= keep_strings:
                break
        top[int(mi)] = keep
    return minutes, X, top


def channels_present(X):
    """Channels with at least one event in the incident (missing channels become gap facts at L4)."""
    return [c for c in CHANNEL_LIST if X.shape[0] and X[:, IDX[f"{c}.events"]].sum() > 0]


def unit_vector(minutes, X, phi):
    """Incident-level input for the finding models: per-feature sum and max over windows, plus size and
    detector counts (the order is fixed by UNIT_NAMES)."""
    if X.shape[0] == 0:
        s = np.zeros(len(NAMES)); mx = np.zeros(len(NAMES))
    else:
        s, mx = X.sum(0), X.max(0)
    span = float(minutes[-1] - minutes[0] + 1) if len(minutes) else 0.0
    det = Counter(f["artefact"].split(".", 1)[1].split(".")[0] if f["artefact"].count(".") else f["artefact"] for f in phi)
    extra = [len(minutes), span, float(len(channels_present(X))),
             sum(1 for f in phi if f["kind"] == "gap"), sum(1 for f in phi if f["kind"] == "tamper")]
    return np.concatenate([s, mx, np.array(extra, np.float64)]).astype(np.float32)


UNIT_NAMES = [f"sum:{n}" for n in NAMES] + [f"max:{n}" for n in NAMES] + \
             ["n_windows", "span_minutes", "n_channels", "n_gap_facts", "n_tamper_facts"]
UNIT_GROUPS = GROUPS + GROUPS + ["incident"] * 5
