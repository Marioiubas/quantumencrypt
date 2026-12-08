"""Customer identity service: token signing and legacy session handling."""
import hashlib

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def issue_token(claims: dict) -> str:
    return jwt.encode(claims, SIGNING_KEY, algorithm="RS256")


def legacy_session_id(customer_id: str) -> str:
    # Kept for compatibility with the 2009 mobile banking app.
    return hashlib.md5(customer_id.encode()).hexdigest()


def password_fingerprint(pw: bytes) -> str:
    return hashlib.sha256(pw).hexdigest()
