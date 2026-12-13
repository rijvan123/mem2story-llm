# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Release tests: metadata, provenance files and the ATT&CK crosswalk."""
import csv, json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_metadata_check_passes():
    r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "scripts", "check_metadata.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_zenodo_json_valid():
    z = json.load(open(os.path.join(ROOT, ".zenodo.json")))
    assert z["creators"][0]["name"] == "Beg, Rijvan" and z["license"] == "MIT"


def test_provenance_log_complete():
    rows = list(csv.DictReader(open(os.path.join(ROOT, "provenance", "data_provenance_log.csv"))))
    assert len(rows) == 3368
    assert all(len(r["sha256"]) == 64 for r in rows)


def test_crosswalk_targets_active():
    rows = list(csv.DictReader(open(os.path.join(ROOT, "provenance", "attack_v20_1_crosswalk.csv"))))
    active = {r["legacy_or_current_id"] for r in rows if r["status_in_bundle"] == "active"}
    assert len(active) == 706
    assert all(r["current_id"] in active for r in rows if r["current_id"])


def test_no_keys_or_weights():
    for dp, dns, fns in os.walk(ROOT):
        dns[:] = [d for d in dns if not d.startswith(".git")]
        for f in fns:
            assert not f.endswith((".gguf", ".safetensors", ".pt", ".pkl", ".pem", ".key")), f
        assert os.path.basename(dp) not in ("keys", "data", "derived"), dp
