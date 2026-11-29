# Lamport signatures, and why you sign only once

[![tests](https://github.com/rohanaceres/lamport-signature/actions/workflows/test.yml/badge.svg)](https://github.com/rohanaceres/lamport-signature/actions/workflows/test.yml)

A small, readable implementation of [Lamport one-time signatures](https://en.wikipedia.org/wiki/Lamport_signature)
in standard-library Python, plus a demo that shows exactly how fast a key falls apart when
it signs more than one message.

## Why it matters

Lamport signatures need nothing but a hash function. No factoring, no discrete logarithms,
so nothing that Shor's algorithm on a quantum computer can break. That idea underpins the
hash-based schemes now being standardised for the post-quantum era: SLH-DSA (SPHINCS+,
NIST FIPS 205) and the stateful XMSS and LMS.

The catch is in the name: **one-time**. Each signature reveals half of the secret key.
Reuse the key and the halves start to add up.

## How it works

- **Secret key:** two rows of 256 random 32-byte values.
- **Public key:** the SHA-256 hash of each of those 512 values.
- **Signing:** hash the message to 256 bits. For bit *i*, reveal the secret value at
  position *i* from row 0 if the bit is 0, or from row 1 if it is 1.
- **Verifying:** hash each revealed value and compare it with the public key at the same
  position and row.

The whole thing is about 60 lines: [`lamport.py`](lamport.py).

## What reusing a key does

```bash
python3 reuse_demo.py
```

```text
  1 signature   256 of 512 secret values known  forges   0.0% of new messages
  2 signatures  378 of 512 secret values known  forges   0.0% of new messages
  4 signatures  481 of 512 secret values known  forges   0.0% of new messages
  6 signatures  502 of 512 secret values known  forges   0.0% of new messages
  7 signatures  507 of 512 secret values known  forges   3.0% of new messages
  8 signatures  510 of 512 secret values known  forges  23.5% of new messages
  9 signatures  511 of 512 secret values known  forges  48.0% of new messages
 14 signatures  512 of 512 secret values known  forges 100.0% of new messages
Key fully exposed after 14 signatures: any message can now be signed.
```

The numbers follow from a simple argument. After *n* signatures, the value an attacker
needs for one position is missing only if all *n* message hashes had the other bit there,
which happens with probability 2<sup>-n</sup>. A new message is forgeable when all 256
positions are covered:

P(forge a random message after *n* signatures) = (1 − 2<sup>−n</sup>)<sup>256</sup>

That gives about 2% after 6 signatures, 13% after 7 and 37% after 8. Over 100 keys, the
whole key was exposed after a median of 10 signatures (`python3 reuse_demo.py --runs 100`).

And the attacker doesn't need a *random* message to be forgeable. With the freedom to tweak
the message (a space, a date, an invoice number), they can try thousands of variants until
one hashes onto values they already hold. At 2% per try, that takes about 50 attempts.

**One signature is safe; after two, 378 of the 512 secret values are already public.**
That is why the practical hash-based schemes either track every key they have used (XMSS,
LMS) or build a huge tree of one-time keys and pick one per message (SLH-DSA).

## Run it

```bash
python3 reuse_demo.py --runs 100       # Python 3.9+, no dependencies
python3 -m unittest discover -s tests
```

## Not for production

This code is for learning. It has no protection against timing attacks, no key storage and
no state tracking. Use a reviewed implementation of SLH-DSA, XMSS or LMS for anything real.

## License

[MIT](LICENSE)
