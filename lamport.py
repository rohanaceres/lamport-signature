"""Lamport one-time signatures, small enough to read in one sitting.

A Lamport key signs exactly one message. Its security rests only on a hash function,
which is why hash-based signatures survive quantum computers (SLH-DSA, NIST FIPS 205,
and the stateful XMSS/LMS schemes build on the same idea). Signing reveals half of the
secret key, so signing a second message with the same key starts giving it away:
see reuse_demo.py.

    sk, pk = keygen()
    sig = sign(b"hello", sk)
    verify(b"hello", sig, pk)   # True

Educational code: no side-channel hardening, no key management. Do not use it to
protect anything real.
"""
import hashlib
import hmac
import secrets

BITS = 256                     # SHA-256 digest bits; one secret pair per bit
SIZE = 32                      # bytes per secret value and per hash


def digest(data):
    return hashlib.sha256(data).digest()


def message_bits(message):
    """The 256 bits of SHA-256(message), most significant bit first."""
    d = digest(message)
    return [(d[i // 8] >> (7 - i % 8)) & 1 for i in range(BITS)]


def keygen():
    """(secret key, public key). Each is two rows of 256 values: row 0 is used where a
    bit of the message hash is 0, row 1 where it is 1. The public key holds the hash of
    every secret value."""
    sk = [[secrets.token_bytes(SIZE) for _ in range(BITS)] for _ in range(2)]
    pk = [[digest(value) for value in row] for row in sk]
    return sk, pk


def sign(message, sk):
    """For each bit of the message hash, reveal the secret value from that bit's row."""
    return [sk[bit][i] for i, bit in enumerate(message_bits(message))]


def verify(message, signature, pk):
    """True when every revealed value hashes to the public value for its bit."""
    if len(signature) != BITS or any(len(part) != SIZE for part in signature):
        return False
    ok = True
    for i, bit in enumerate(message_bits(message)):
        ok &= hmac.compare_digest(digest(signature[i]), pk[bit][i])
    return ok
