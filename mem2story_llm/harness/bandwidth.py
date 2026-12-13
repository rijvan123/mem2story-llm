# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Memory-bandwidth copy benchmark (S3 follow-up K1): copies a 512 MiB float64 array repeatedly, first in one
process, then in 4 processes that start together; reports GB/s counting bytes read plus bytes written
(STREAM "copy" convention). Run alone on the CPU. Usage: python -I bandwidth.py"""
import json                                                   # output
import multiprocessing as mp                                  # parallel copies
import os                                                     # paths
import sys                                                    # module path
import time                                                   # timing

import numpy as np                                            # arrays

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config as C                                            # paths
from common import utc_now, write_json                        # helpers

N = 64 * 1024 * 1024                                          # 64 Mi float64 = 512 MiB
REPS = 8


def worker(barrier, q):
    """One process: copies the array REPS times after the barrier and reports bytes moved and seconds."""
    a = np.ones(N)
    b = np.empty_like(a)
    np.copyto(b, a)                                           # touch pages first
    barrier.wait()                                            # start together
    t0 = time.perf_counter()
    for _ in range(REPS):
        np.copyto(b, a)
    q.put(time.perf_counter() - t0)


def run(nproc):
    """Starts nproc workers together and returns GB/s over all of them (bytes read plus written)."""
    barrier, q = mp.Barrier(nproc), mp.Queue()
    ps = [mp.Process(target=worker, args=(barrier, q)) for _ in range(nproc)]
    for p in ps:
        p.start()
    times = [q.get() for _ in ps]
    for p in ps:
        p.join()
    return nproc * REPS * 2 * N * 8 / max(times) / 1e9      # aggregate read + write rate


def main():
    """Measures one and four processes and writes bandwidth.json."""
    out = {"measured_utc": utc_now(), "array_bytes": N * 8, "reps": REPS,
           "single_process_GBps": round(run(1), 2), "four_processes_GBps": round(run(4), 2)}
    write_json(os.path.join(C.OUT, "dryrun", "bandwidth.json"), out)
    print(json.dumps(out))


if __name__ == "__main__":
    main()
