#!/usr/bin/env python3
"""A second implementation of the derivations, to check the Rust one against.

    pip install "cryptography>=44"
    python3 tools/kat.py    # recompute, and check the Rust tests pin the same
"""
import hashlib
import hmac
import pathlib
import sys

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id


def hkdf32(ikm: bytes, info: bytes) -> bytes:
    prk = hmac.new(bytes(32), ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


salt = b"\x02" * 16
secret = b"AGE-SECRET-KEY-PQ-1EXAMPLE"
pin = "мой PIN 1234".encode()

root = Argon2id(salt=salt, length=32, iterations=3, lanes=1, memory_cost=256 * 1024).derive(pin)
auth = hkdf32(root, b"dv300/v1/auth")
padded = (bytes([len(secret)]) + secret).ljust(128, b"\0")
sealed = ChaCha20Poly1305(hkdf32(root, b"dv300/v1/seal")).encrypt(bytes(12), padded, b"\x01" + salt)

vectors = {
    "hkdf": ("dv300-vault/src/kdf.rs", hkdf32(bytes(32), b"label")),
    "auth": ("dv300-client/src/lib.rs", auth),
    "verifier": ("dv300-client/src/lib.rs", hkdf32(auth, b"dv300/v1/verifier")),
    "sealed": ("dv300-client/src/lib.rs", sealed),
}

repo = pathlib.Path(__file__).resolve().parent.parent
bad = []
for name, (file, value) in vectors.items():
    print(f"{name}: {value.hex()}")
    if value.hex() not in (repo / file).read_text():
        bad.append(name)
if bad:
    sys.exit(f"not in the Rust tests: {', '.join(bad)}")
print("all vectors match")
