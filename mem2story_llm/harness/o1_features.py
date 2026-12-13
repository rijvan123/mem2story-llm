# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Own vectoriser for the O1 EMBER2024 raw-feature records (JSON text). The dataset's companion extractor
is not run (acquisition rule: nothing that comes with a dataset is executed), so the vectors below are an
interpretable subset of the raw fields, without the feature-hashed blocks of EMBER feature version 3.
Vocabularies (string-counter keys, header flags, top import libraries) are fixed from training records
only. Groups follow the raw-record families: general, histogram, byteentropy, strings, header, section,
imports, exports, datadirectories, richheader, authenticode, pefilewarnings."""
import math                                                   # log1p
from collections import Counter                               # vocabulary counts

import numpy as np                                            # vectors

OPT_NUM = ("magic", "major_image_version", "minor_image_version", "major_linker_version", "minor_linker_version",
           "major_operating_system_version", "minor_operating_system_version", "major_subsystem_version",
           "minor_subsystem_version", "sizeof_code", "sizeof_headers", "sizeof_image", "sizeof_initialized_data",
           "sizeof_uninitialized_data", "sizeof_stack_reserve", "sizeof_stack_commit", "sizeof_heap_reserve",
           "sizeof_heap_commit", "address_of_entrypoint", "base_of_code", "base_of_data", "image_base",
           "section_alignment", "checksum", "number_of_rvas_and_sizes")
COFF_NUM = ("timestamp", "number_of_sections", "number_of_symbols", "sizeof_optional_header", "pointer_to_symbol_table")
DOS_NUM = ("e_magic", "e_cblp", "e_cp", "e_crlc", "e_cparhdr", "e_minalloc", "e_maxalloc", "e_ss", "e_sp", "e_csum",
           "e_ip", "e_cs", "e_lfarlc", "e_ovno", "e_oemid", "e_oeminfo", "e_lfanew")
AUTH = ("num_certs", "self_signed", "empty_program_name", "no_countersigner", "parse_error", "chain_max_depth",
        "latest_signing_time", "signing_time_diff")
SEC_PROPS = ("CNT_CODE", "CNT_INITIALIZED_DATA", "CNT_UNINITIALIZED_DATA", "MEM_EXECUTE", "MEM_READ", "MEM_WRITE",
             "MEM_DISCARDABLE", "MEM_SHARED")
N_LIBS = 64                                                   # top import libraries (training frequency)


def _num(x):
    """Finite float or 0.0."""
    try:
        v = float(x)
        return v if math.isfinite(v) else 0.0
    except (TypeError, ValueError):
        return 0.0


class Vocab:
    """Training-only vocabularies for the variable parts of the raw records."""

    def fit(self, records):
        """Fixes the vocabularies from training records (string-counter keys, header flags, machines, subsystems, import libraries)."""
        sc, ch, dll, mach, sub, libs = Counter(), Counter(), Counter(), Counter(), Counter(), Counter()
        for d in records:
            sc.update((d.get("strings") or {}).get("string_counts", {}).keys())  # string-counter keys seen in training
            h = d.get("header") or {}
            ch.update((h.get("coff") or {}).get("characteristics", []) or [])  # COFF characteristic flags
            dll.update((h.get("optional") or {}).get("dll_characteristics", []) or [])  # DLL characteristic flags
            mach[(h.get("coff") or {}).get("machine")] += 1   # machine types (top 8 kept)
            sub[(h.get("optional") or {}).get("subsystem")] += 1  # subsystems (top 8 kept)
            libs.update({k.lower() for k in (d.get("imports") or {})})  # imported libraries, case-folded
        self.string_keys = sorted(sc)
        self.characteristics = sorted(ch)
        self.dll_characteristics = sorted(dll)
        self.machines = [m for m, _ in mach.most_common(8) if m]
        self.subsystems = [s for s, _ in sub.most_common(8) if s]
        self.libs = [l for l, _ in libs.most_common(N_LIBS)]
        return self

    def names(self):
        """Feature names and their group, in vector order."""
        n = [("general", f"general.{k}") for k in ("size", "entropy", "is_pe")]
        n += [("general", f"general.start_byte_{i}") for i in range(4)]
        n += [("histogram", f"histogram.{i}") for i in range(256)]
        n += [("byteentropy", f"byteentropy.{i}") for i in range(256)]
        n += [("strings", f"strings.{k}") for k in ("numstrings", "avlength", "printables", "entropy")]
        n += [("strings", f"strings.printabledist.{i}") for i in range(96)]
        n += [("strings", f"strings.count.{k}") for k in self.string_keys]
        n += [("header", f"header.coff.{k}") for k in COFF_NUM]
        n += [("header", f"header.coff.char.{k}") for k in self.characteristics]
        n += [("header", f"header.coff.machine.{k}") for k in self.machines]
        n += [("header", f"header.optional.{k}") for k in OPT_NUM]
        n += [("header", f"header.optional.subsystem.{k}") for k in self.subsystems]
        n += [("header", f"header.optional.dllchar.{k}") for k in self.dll_characteristics]
        n += [("header", f"header.dos.{k}") for k in DOS_NUM]
        n += [("section", f"section.{k}") for k in ("n_sections", "entropy_mean", "entropy_max", "entropy_min",
                                                     "n_high_entropy", "n_zero_size", "n_writable_executable",
                                                     "size_ratio_max", "vsize_ratio_max", "overlay_size",
                                                     "overlay_size_ratio", "overlay_entropy")]
        n += [("section", f"section.entry.{k}") for k in ("size", "entropy", "vsize", "size_ratio", "vsize_ratio")]
        n += [("section", f"section.entry.prop.{k}") for k in SEC_PROPS]
        n += [("imports", f"imports.{k}") for k in ("n_libraries", "n_functions", "n_ordinals")]
        n += [("imports", f"imports.lib.{k}") for k in self.libs]
        n += [("exports", "exports.n")]
        n += [("datadirectories", f"datadirectories.{k}") for k in ("has_relocs", "has_dynamic_relocs")]
        n += [("datadirectories", f"datadirectories.{i}.{k}") for i in range(16) for k in ("size", "present")]
        n += [("richheader", "richheader.n_entries")]
        n += [("authenticode", f"authenticode.{k}") for k in AUTH]
        n += [("pefilewarnings", "pefilewarnings.n")]
        return n

    def vector(self, d):
        """One raw record -> float32 vector in the order of names()."""
        v = []
        g = d.get("general") or {}
        v += [_num(g.get("size")), _num(g.get("entropy")), _num(g.get("is_pe"))]  # general: size, entropy, PE flag
        sb = list(g.get("start_bytes") or [])[:4]             # first four bytes of the file
        v += [_num(x) for x in sb] + [0.0] * (4 - len(sb))
        for key in ("histogram", "byteentropy"):              # byte and byte-entropy histograms
            a = np.asarray(d.get(key) or [0] * 256, float)[:256]
            s = a.sum()
            v += list(a / s) if s > 0 else [0.0] * 256        # normalised to shares
        st = d.get("strings") or {}
        v += [_num(st.get(k)) for k in ("numstrings", "avlength", "printables", "entropy")]  # string statistics
        pd_ = np.asarray(st.get("printabledist") or [0] * 96, float)[:96]
        s = pd_.sum()
        v += list(pd_ / s) if s > 0 else [0.0] * 96           # printable-character distribution as shares
        cnt = st.get("string_counts") or {}
        v += [math.log1p(_num(cnt.get(k))) for k in self.string_keys]  # log counts of the training string patterns
        h = d.get("header") or {}
        coff, opt, dos = h.get("coff") or {}, h.get("optional") or {}, h.get("dos") or {}
        v += [_num(coff.get(k)) for k in COFF_NUM]            # COFF header numbers
        chars = set(coff.get("characteristics") or [])
        v += [float(k in chars) for k in self.characteristics]  # one-hot COFF flags
        v += [float(coff.get("machine") == m) for m in self.machines]  # one-hot machine
        v += [_num(opt.get(k)) for k in OPT_NUM]              # optional-header numbers
        v += [float(opt.get("subsystem") == s_) for s_ in self.subsystems]  # one-hot subsystem
        dch = set(opt.get("dll_characteristics") or [])
        v += [float(k in dch) for k in self.dll_characteristics]  # one-hot DLL flags
        v += [_num(dos.get(k)) for k in DOS_NUM]              # DOS header numbers
        sec = d.get("section") or {}
        ss = sec.get("sections") or []
        ent = [_num(x.get("entropy")) for x in ss]
        props = [set(x.get("props") or []) for x in ss]
        ov = sec.get("overlay") or {}
        v += [float(len(ss)), float(np.mean(ent)) if ent else 0.0, max(ent) if ent else 0.0, min(ent) if ent else 0.0,
              # high-entropy and empty sections
              float(sum(e > 7.0 for e in ent)), float(sum(_num(x.get("size")) == 0 for x in ss)),
              float(sum({"MEM_WRITE", "MEM_EXECUTE"} <= p for p in props)),  # writable and executable sections
              max([_num(x.get("size_ratio")) for x in ss] or [0.0]), max([_num(x.get("vsize_ratio")) for x in ss] or [0.0]),
              _num(ov.get("size")), _num(ov.get("size_ratio")), _num(ov.get("entropy"))]
        entry = next((x for x in ss if x.get("name") == sec.get("entry")), None) or {}  # section holding the entry point
        v += [_num(entry.get(k)) for k in ("size", "entropy", "vsize", "size_ratio", "vsize_ratio")]
        ep = set(entry.get("props") or [])
        v += [float(k in ep) for k in SEC_PROPS]
        imp = d.get("imports") or {}
        funcs = [f for fs in imp.values() for f in (fs or [])]  # imported functions over all libraries
        v += [float(len(imp)), float(len(funcs)), float(sum(":ordinal" in str(f) for f in funcs))]
        libs = {k.lower() for k in imp}
        v += [float(l in libs) for l in self.libs]            # one-hot top-64 training libraries
        v += [float(len(d.get("exports") or []))]
        dd = list(d.get("datadirectories") or [])
        head = dd[0] if dd and "has_relocs" in dd[0] else {}  # relocation flags record, if present
        v += [_num(head.get("has_relocs")), _num(head.get("has_dynamic_relocs"))]
        rest = [x for x in dd if "name" in x][:16]            # the 16 standard data directories
        for i in range(16):
            x = rest[i] if i < len(rest) else {}
            v += [_num(x.get("size")), float(_num(x.get("virtual_address")) > 0)]
        v += [float(len(d.get("richheader") or []) // 2)]     # Rich header entries (pairs of values)
        au = d.get("authenticode") or {}
        v += [_num(au.get(k)) for k in AUTH]                  # Authenticode summary values
        v += [float(len(d.get("pefilewarnings") or []))]
        return np.asarray(v, np.float32)
