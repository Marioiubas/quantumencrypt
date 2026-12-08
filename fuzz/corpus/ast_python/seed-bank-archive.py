"""Envelope encryption for statutory record archives (30-year retention)."""
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ARCHIVE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=3072)


def seal(record: bytes) -> tuple[bytes, bytes, bytes]:
    dek = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(dek).encrypt(nonce, record, None)
    wrapped = ARCHIVE_KEY.public_key().encrypt(
        dek, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    return wrapped, nonce, ciphertext
