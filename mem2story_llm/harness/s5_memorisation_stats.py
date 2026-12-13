# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""S5 verbatim-reproduction summary (Fig. 10c): reference sentences reproduced verbatim by the adapted and the base
model for training-period members and non-members, with a two-sided Mann-Whitney U test of the per-record shares
(members against non-members) and a record-level bootstrap 95% CI (10,000 resamples) of the difference.
Reads derived/s5/narr/lora.jsonl; writes out/s5/memorisation_s5.json. Usage: python -I s5_memorisation_stats.py
"""
import json                                                   # I/O
import os                                                     # paths
import sys                                                    # path

import numpy as np                                            # arrays
from scipy import stats as ST                                 # Mann-Whitney U

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config as C                                            # seed
import s5_config as S                                         # S5 paths
from common import utc_now, write_json                        # helpers


def main():
    rows = [json.loads(l) for l in open(os.path.join(S.S5_DER, "narr", "lora.jsonl"))]
    mem = [r for r in rows if r["system"].startswith("memorisation")]
    rng = np.random.default_rng(C.SEED + 31)
    out = {"utc": utc_now(), "source": "derived/s5/narr/lora.jsonl", "groups": {}, "tests": {}}
    share = {}
    for tag in ("memorisation_adapted", "memorisation_base"):
        for m in (True, False):
            g = [r for r in mem if r["system"] == tag and r["member"] == m]
            v = sum(r["reference_sentences_verbatim"] for r in g)
            n = sum(r["reference_sentences"] for r in g)
            key = f"{tag.split('_')[1]}|{'member' if m else 'non-member'}"
            share[key] = np.array([r["reference_sentences_verbatim"] / r["reference_sentences"] for r in g if r["reference_sentences"]])
            out["groups"][key] = {"records": len(g), "sentences": int(n), "verbatim": int(v), "share": v / n if n else None,
                                  "records_fully_reproduced": int(sum(1 for r in g if r["reference_sentences"] and
                                                                      r["reference_sentences_verbatim"] == r["reference_sentences"])),
                                  "lcs_chars_median": float(np.median([r["lcs_chars"] for r in g])),
                                  "generated_tokens_median": float(np.median([r["gen_n"] for r in g]))}
    for tag in ("adapted", "base"):
        a, b = share[f"{tag}|member"], share[f"{tag}|non-member"]
        if np.ptp(np.r_[a, b]) == 0:
            out["tests"][tag] = {"note": "all shares equal", "mean_member": float(a.mean()), "mean_non_member": float(b.mean())}
            continue
        u = ST.mannwhitneyu(a, b, alternative="two-sided")
        bs = [rng.choice(a, len(a)).mean() - rng.choice(b, len(b)).mean() for _ in range(10000)]
        out["tests"][tag] = {"mean_member": float(a.mean()), "mean_non_member": float(b.mean()), "diff": float(a.mean() - b.mean()),
                             "ci95_bootstrap": [float(np.percentile(bs, 2.5)), float(np.percentile(bs, 97.5))],
                             "mann_whitney_U": float(u.statistic), "p": float(u.pvalue),
                             "rank_biserial": float(2 * u.statistic / (len(a) * len(b)) - 1)}
    write_json(os.path.join(S.S5_OUT, "memorisation_s5.json"), out)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
