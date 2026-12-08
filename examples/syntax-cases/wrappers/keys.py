"""Key helpers that take the key size as a parameter."""
from cryptography.hazmat.primitives.asymmetric import rsa

ARCHIVE_KEY_BITS = 1024


def make_key(bits):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def make_partner_key(bits):
    # Two levels deep: not followed.
    return make_key(bits)


def make_doubled_key(bits):
    bits = bits * 2
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


legacy = make_key(1024)
archive = make_key(ARCHIVE_KEY_BITS)
current = make_key(bits=3072)
partner = make_partner_key(512)
doubled = make_doubled_key(1024)
usage = "make_key(512) is only for tests"
# make_key(768) was the old default
