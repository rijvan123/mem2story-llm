# Project : MemVeritas: Language-Model Narration of Malware Activity from Memory-Centred Multimodal Forensic Evidence with Conformal Claim Validation
# Author  : Rijvan Beg <rijvan.beg@gmail.com>
# Affil.  : Department of Computer Science and Engineering, SRM University-AP, Amaravati-522240, Andhra Pradesh, India
# Code    : https://github.com/rijvan123/mem2story-llm
# Archive : https://doi.org/10.5281/zenodo.25146332
# Licence : MIT — Copyright (c) 2026 Rijvan Beg
"""Key management (L3 and L2): HMAC pseudonym keys per data role and the local Ed25519 signing key.

K_train pseudonymises training-period E1 data only; K_eval pseudonymises test, cross-source and optional
sets. Keys live in KEYS (mode 0700), are never packaged, and only their fingerprints (first 16 hex of
SHA-256 of the key) enter logs and the ledger.
"""
import hashlib                                                # key fingerprints
import os                                                     # file handling
import secrets                                                # cryptographically secure randomness

from cryptography.hazmat.primitives import serialization      # Ed25519 key (de)serialisation
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from config import KEYS                                       # key store location

ROLES = ("train", "eval")                                     # one HMAC key per role


def _path(name: str) -> str:
    """Path of a key file inside the key folder."""
    return os.path.join(KEYS, name)                           # key file path inside the key store


def hmac_key(role: str) -> bytes:
    """Return the 32-byte HMAC key of a role, generating it on first use (never overwritten)."""
    assert role in ROLES, role                                # only the two declared roles
    os.makedirs(KEYS, mode=0o700, exist_ok=True)              # private folder
    p = _path(f"hmac_{role}.key")                             # e.g. keys/hmac_train.key
    if not os.path.exists(p):                                 # first use: create
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # exclusive create, owner-only
        with os.fdopen(fd, "wb") as fh:
            fh.write(secrets.token_bytes(32))                 # 256-bit key
    with open(p, "rb") as fh:
        k = fh.read()                                         # read back
    assert len(k) == 32                                       # sanity check
    return k


def fingerprint(key: bytes) -> str:
    """Public fingerprint of a key (safe to log): first 16 hex of SHA-256(key)."""
    return hashlib.sha256(key).hexdigest()[:16]


def signing_key() -> Ed25519PrivateKey:
    """Local Ed25519 key for ledger batch signatures (created once; public key exported for the record)."""
    os.makedirs(KEYS, mode=0o700, exist_ok=True)              # private folder
    p = _path("ledger_ed25519.pem")                           # PKCS#8 PEM, unencrypted, owner-only
    if not os.path.exists(p):
        sk = Ed25519PrivateKey.generate()                     # new key pair
        pem = sk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                               serialization.NoEncryption())
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(pem)                                     # store private key
    with open(p, "rb") as fh:
        return serialization.load_pem_private_key(fh.read(), password=None)


def public_key_hex(sk: Ed25519PrivateKey) -> str:
    """Raw 32-byte public key as hex (goes into the record so signatures can be checked)."""
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
