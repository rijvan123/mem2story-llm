# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""L1 for host telemetry (E1): streaming parsers for every log format found in D1, D3 and O2.

Each parser yields normalised events: a dict with the allow-listed field names of s2proto.E1_ALLOW
(EventID, Channel, Provider, TimeCreated, Image, ParentImage, CommandLine, TargetFilename, TargetObject,
DestinationIp, User, Computer) plus RecordID, which only the L1 gap detector reads and L3 drops.
TimeCreated is seconds since the Unix epoch (UTC). Downloaded files are read as data only.

Formats (D1 commit 6bb3c1b8): XML events one per line (987 files), classic WinEventLog text (53),
Splunk JSON lines with the XML in _raw (12), Splunk CSV exports with the XML in _raw (2); D3: JSON lines
inside .zip archives; O2: .evtx files read with python-evtx.
"""
import calendar                                               # UTC struct_time -> epoch
import csv                                                    # Splunk CSV exports
import html                                                   # XML entity unescaping
import io                                                     # text wrappers over zip members
import json                                                   # JSON lines
import re                                                     # field extraction
import zipfile                                                # D3 archives (read in memory, never extracted)

csv.field_size_limit(1 << 30)                                 # _raw fields can be long

CHANNELS = {"microsoft-windows-sysmon/operational": "Sysmon", "security": "Security", "system": "System",
            "microsoft-windows-powershell/operational": "PowerShell", "windows powershell": "PowerShell"}

# --------------------------------------------------------------------------------------- XML (one event)
RE_EID = re.compile(r"<EventID[^>]*>\s*(\d+)\s*</EventID>")              # <EventID Qualifiers=''>4688</EventID>
RE_CH = re.compile(r"<Channel>([^<]*)</Channel>")                         # channel name
RE_PROV = re.compile(r"<Provider\s+Name=['\"]([^'\"]*)['\"]")             # provider name
RE_TIME = re.compile(r"<TimeCreated\s+SystemTime=['\"]([^'\"]*)['\"]")    # ISO 8601 UTC time
RE_REC = re.compile(r"<EventRecordID>(\d+)</EventRecordID>")              # record number
RE_COMP = re.compile(r"<Computer>([^<]*)</Computer>")                     # host name
RE_DATA = re.compile(r"<Data\s+Name=['\"]([^'\"]+)['\"]\s*>([^<]*)</Data>")  # named EventData values
RE_UID = re.compile(r"<Security\s+UserID=['\"]([^'\"]*)['\"]")            # SID of the logging account

# fields of interest per source name (Security 4688 uses NewProcessName etc.)
MAP_IMAGE = ("Image", "NewProcessName", "SourceImage")       # process image
MAP_PARENT = ("ParentImage", "ParentProcessName")             # parent image
MAP_TARGET_FILE = ("TargetFilename",)                         # file path
MAP_TARGET_OBJ = ("TargetObject",)                            # registry path


def parse_iso(s: str):
    """'2026-04-24T10:34:55.5178180Z' or '2026-04-24 10:34:55.516' -> epoch seconds (UTC); None if bad."""
    try:
        s = s.strip().strip("'")                              # CSV exports quote the value
        y, mo, d = int(s[0:4]), int(s[5:7]), int(s[8:10])     # date part
        h, mi, se = int(s[11:13]), int(s[14:16]), int(s[17:19])   # time part
        frac = 0.0                                            # fractional seconds
        if len(s) > 19 and s[19] == ".":
            digits = re.match(r"\d+", s[20:])                 # any number of fractional digits
            frac = float("0." + digits.group(0)) if digits else 0.0
        return calendar.timegm((y, mo, d, h, mi, se, 0, 0, 0)) + frac
    except (ValueError, IndexError):
        return None                                           # unparseable time: event skipped later


def canon_channel(ch: str) -> str:
    """Canonical channel name (Sysmon, Security, System, PowerShell) or 'Other'."""
    return CHANNELS.get((ch or "").strip().lower(), "Other")


def _first(d: dict, names):
    """First non-empty field among synonymous names."""
    for n in names:                                           # first non-empty field among synonyms
        v = d.get(n)
        if v and v != "-":
            return v
    return None


def _user(data: dict):
    """User field: Sysmon 'User'; Security events use Subject/Target user and domain."""
    if data.get("User") and data["User"] != "-":
        return data["User"]                                   # Sysmon style DOMAIN\\user
    for dom, usr in (("TargetDomainName", "TargetUserName"), ("SubjectDomainName", "SubjectUserName")):
        u = data.get(usr)
        if u and u not in ("-", "SYSTEM$"):
            dm = data.get(dom)
            return f"{dm}\\{u}" if dm and dm != "-" else u    # DOMAIN\\user when the domain is known
    return None


def normalise(eid, channel, provider, t, rec, computer, data: dict) -> dict:
    """Build the normalised event from parsed parts (no field outside the allow-list except RecordID)."""
    return {"EventID": eid, "Channel": canon_channel(channel), "Provider": provider or "", "TimeCreated": t,
            "RecordID": rec, "Computer": computer or "", "User": _user(data),
            "Image": _first(data, MAP_IMAGE), "ParentImage": _first(data, MAP_PARENT),
            "CommandLine": _first(data, ("CommandLine",)), "TargetFilename": _first(data, MAP_TARGET_FILE),
            "TargetObject": _first(data, MAP_TARGET_OBJ), "DestinationIp": _first(data, ("DestinationIp",))}


def parse_xml_event(x: str):
    """One <Event> XML string -> normalised event, or None when EventID or time is missing."""
    m_e, m_t = RE_EID.search(x), RE_TIME.search(x)            # required parts
    if not m_e or not m_t:
        return None
    t = parse_iso(m_t.group(1))                               # epoch seconds
    if t is None:
        return None
    m_c, m_p, m_r, m_h = RE_CH.search(x), RE_PROV.search(x), RE_REC.search(x), RE_COMP.search(x)
    data = {k: html.unescape(v) for k, v in RE_DATA.findall(x)}   # EventData values, entities decoded
    return normalise(int(m_e.group(1)), m_c.group(1) if m_c else "", m_p.group(1) if m_p else "", t,
                     int(m_r.group(1)) if m_r else None, html.unescape(m_h.group(1)) if m_h else "", data)


def iter_xml_lines(fh):
    """Stream events from a text file of <Event> elements (usually one per line, multi-line tolerated)."""
    buf = []                                                  # lines of the current event
    for line in fh:
        if not buf and "<Event" not in line:
            continue                                          # skip text between events
        buf.append(line)
        if "</Event>" in line:                                # end of element
            s = "".join(buf)
            buf = []
            for part in s.split("</Event>")[:-1]:             # rare: two events on one line
                ev = parse_xml_event(part + "</Event>")
                if ev:
                    yield ev


# --------------------------------------------------------------------------------------- classic text
RE_CLASSIC_HEAD = re.compile(r"^(\d{2})/(\d{2})/(\d{4}) (\d{2}):(\d{2}):(\d{2}) ([AP]M)\s*$")
RE_KV = re.compile(r"^([A-Za-z_]+)=(.*)$")                    # header key=value lines
RE_MSG_FIELD = re.compile(r"^\s*(Image|ParentImage|CommandLine|TargetFilename|TargetObject|DestinationIp|User|"
                          r"New Process Name|Creator Process Name|Process Command Line|Account Name)\s*:\s*(.*)$")
MSG_MAP = {"New Process Name": "NewProcessName", "Creator Process Name": "ParentProcessName",
           "Process Command Line": "CommandLine", "Account Name": "SubjectUserName"}


def _classic_event(ts, kv, msg):
    """One event from a classic WinEventLog text export (key=value header plus Message lines)."""
    data = {}
    for line in msg:                                          # Message continuation lines
        m = RE_MSG_FIELD.match(line)
        if m:
            k = MSG_MAP.get(m.group(1), m.group(1))
            data.setdefault(k, m.group(2).strip())            # first occurrence wins
    try:
        eid = int(kv.get("EventCode", ""))
    except ValueError:
        return None
    rec = kv.get("RecordNumber")
    return normalise(eid, kv.get("LogName", ""), kv.get("SourceName", ""), ts,
                     int(rec) if rec and rec.isdigit() else None, kv.get("ComputerName", ""), data)


def iter_classic(fh):
    """Stream events from Splunk classic WinEventLog text: a 'MM/DD/YYYY hh:mm:ss AM' line starts a record.
    The export carries no time zone; times are read as UTC (assumption logged in the S4 record)."""
    ts, kv, msg, in_msg = None, {}, [], False
    for line in fh:
        line = line.rstrip("\r\n")
        m = RE_CLASSIC_HEAD.match(line)
        if m:                                                 # new record begins
            if ts is not None:
                ev = _classic_event(ts, kv, msg)
                if ev:
                    yield ev
            mo, d, y, h, mi, s, ap = m.groups()
            hh = int(h) % 12 + (12 if ap == "PM" else 0)       # 12-hour clock -> 24-hour
            ts = calendar.timegm((int(y), int(mo), int(d), hh, int(mi), int(s), 0, 0, 0))
            kv, msg, in_msg = {}, [], False
            continue
        if ts is None:
            continue
        if not in_msg:
            k = RE_KV.match(line)
            if k:
                kv[k.group(1)] = k.group(2)
                if k.group(1) == "Message":                   # the rest of the record is message text
                    in_msg = True
                    msg.append(k.group(2))
                continue
        msg.append(line)
    if ts is not None:
        ev = _classic_event(ts, kv, msg)
        if ev:
            yield ev


# --------------------------------------------------------------------------------------- Splunk JSON / CSV
def iter_json_raw(fh):
    """Splunk JSON lines: the full XML event is in '_raw'."""
    for line in fh:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue                                          # malformed line skipped (counted by caller)
        raw = d.get("_raw")
        if isinstance(raw, str) and "<Event" in raw:
            ev = parse_xml_event(raw)
            if ev:
                yield ev


def iter_csv_raw(fh):
    """Splunk CSV export: the full XML event is in the '_raw' column."""
    for row in csv.DictReader(fh):
        raw = row.get("_raw")
        if raw and "<Event" in raw:
            ev = parse_xml_event(raw)
            if ev:
                yield ev


def sniff(path: str) -> str:
    """Decide the D1 file format from its first bytes."""
    with open(path, "rb") as fh:
        head = fh.read(512).lstrip()
    if head.startswith(b"<Event"):
        return "xml"
    if head.startswith(b"{"):
        return "json"
    if RE_CLASSIC_HEAD.match(head.split(b"\n", 1)[0].decode("latin-1").rstrip("\r")):
        return "classic"
    if b"_raw" in head or head.startswith(b'"') or b"," in head.split(b"\n", 1)[0]:
        return "csv"
    return "unknown"


def iter_d1_file(path: str):
    """Yield normalised events from one D1 file (format sniffed)."""
    kind = sniff(path)
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
        if kind == "xml":
            yield from iter_xml_lines(fh)
        elif kind == "classic":
            yield from iter_classic(fh)
        elif kind == "json":
            yield from iter_json_raw(fh)
        elif kind == "csv":
            yield from iter_csv_raw(fh)


# --------------------------------------------------------------------------------------- D3 (OTRF JSON in zip)
def _d3_event(d: dict):
    """OTRF/Mordor JSON record -> normalised event."""
    t = None
    for k in ("@timestamp", "TimeCreated", "UtcTime", "EventTime"):    # @timestamp is UTC ISO 8601
        if d.get(k):
            t = parse_iso(str(d[k]))
            if t is not None:
                break
    try:
        eid = int(d.get("EventID"))
    except (TypeError, ValueError):
        return None
    if t is None:
        return None
    data = {k: str(v) for k, v in d.items() if isinstance(v, (str, int))}
    rec = d.get("RecordNumber")
    return normalise(eid, str(d.get("Channel", "")), str(d.get("SourceName", "")), t,
                     int(rec) if isinstance(rec, int) or (isinstance(rec, str) and rec.isdigit()) else None,
                     str(d.get("Hostname", "") or d.get("host", "")), data)


def iter_d3_zip(path: str):
    """Yield events from every .json member of a D3 archive (read in memory; nothing extracted)."""
    with zipfile.ZipFile(path) as zf:
        for name in zf.namelist():
            if not name.lower().endswith(".json"):
                continue                                      # network captures and other members ignored
            with zf.open(name) as raw:
                for line in io.TextIOWrapper(raw, encoding="utf-8", errors="replace"):
                    line = line.strip()
                    if not line.startswith("{"):
                        continue
                    try:
                        ev = _d3_event(json.loads(line))
                    except json.JSONDecodeError:
                        continue
                    if ev:
                        yield ev


# --------------------------------------------------------------------------------------- O2 (EVTX)
def iter_evtx(path: str):
    """Yield events from an .evtx file with python-evtx (pure Python; XML per record)."""
    import Evtx.Evtx as evtx                                  # optional dependency, imported on use
    with evtx.Evtx(path) as log:
        for rec in log.records():
            try:
                x = rec.xml()
            except Exception:                                 # corrupt record: skipped and counted by caller
                continue
            ev = parse_xml_event(x)
            if ev:
                yield ev
