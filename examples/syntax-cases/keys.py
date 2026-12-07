"""Key management helpers: cases that line rules get wrong."""
import hashlib

from cryptography.hazmat.primitives.asymmetric import rsa

LEGACY_KEY_BITS = 1024


def legacy_key():
    # A multi-line call whose key size lives in a module constant.
    return rsa.generate_private_key(
        public_exponent=65537,
        key_size=LEGACY_KEY_BITS,
    )


def help_text() -> str:
    return "Never use hashlib.md5(data) for passwords."


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()  # replaced hashlib.sha1(data) in 2024
