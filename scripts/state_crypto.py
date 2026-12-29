#!/usr/bin/env python3
"""Encrypt/decrypt seed bundle (jp.yaml + seen.json) with AES-GCM.
Key from SEED_AES_KEY env (base64 32 bytes, Actions secret in both repos).
Encrypted blob is safe to commit to the public repo."""
import base64, io, os, tarfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def _key():
    return base64.b64decode(os.environ["SEED_AES_KEY"])

def encrypt_bundle(files: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    nonce = os.urandom(12)
    return nonce + AESGCM(_key()).encrypt(nonce, buf.getvalue(), None)

def decrypt_bundle(blob: bytes) -> dict:
    raw = AESGCM(_key()).decrypt(blob[:12], blob[12:], None)
    out = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        for m in tf.getmembers():
            out[m.name] = tf.extractfile(m).read()
    return out
