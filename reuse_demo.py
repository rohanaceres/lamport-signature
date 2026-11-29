"""Why a Lamport key must sign only once.

Each signature reveals, for every one of the 256 positions, the secret value from one of
the two rows. Sign a few different messages with the same key and an attacker who sees
the signatures collects values from both rows. Once both values of a position are known,
that position can be signed either way, and a forgery needs only that every position of
the forged message's hash is covered.

    python3 reuse_demo.py              # one key, signatures until it is fully exposed
    python3 reuse_demo.py --runs 200   # averages over many keys
"""
import argparse
import secrets

import lamport


class Attacker:
    """Collects the secret values that signatures made with one key reveal."""

    def __init__(self):
        self.known = [dict(), dict()]          # row -> {position: secret value}

    def observe(self, message, signature):
        for i, bit in enumerate(lamport.message_bits(message)):
            self.known[bit][i] = signature[i]

    def revealed(self):
        """How many of the 512 secret values are known."""
        return len(self.known[0]) + len(self.known[1])

    def forge(self, message):
        """A valid signature for `message`, or None if some value is still missing."""
        out = []
        for i, bit in enumerate(lamport.message_bits(message)):
            if i not in self.known[bit]:
                return None
            out.append(self.known[bit][i])
        return out


def forge_rate(attacker, tries=200):
    """The share of random new messages the attacker can already sign."""
    return sum(attacker.forge(secrets.token_bytes(16)) is not None for _ in range(tries)) / tries


def expose(seed_messages=None, verbose=True):
    """Sign fresh messages with one key until every secret value is known.
    Returns the number of signatures it took."""
    sk, pk = lamport.keygen()
    attacker = Attacker()
    count = 0
    while attacker.revealed() < 2 * lamport.BITS:
        message = seed_messages[count] if seed_messages else b"message %d" % secrets.randbits(64)
        signature = lamport.sign(message, sk)
        assert lamport.verify(message, signature, pk)
        attacker.observe(message, signature)
        count += 1
        if verbose:
            print("%3d signature%s  %3d of 512 secret values known  forges %5.1f%% of new messages"
                  % (count, " " if count == 1 else "s", attacker.revealed(), 100 * forge_rate(attacker)))
    forged = attacker.forge(b"Transfer everything to the attacker")
    assert forged is not None and lamport.verify(b"Transfer everything to the attacker", forged, pk)
    if verbose:
        print("Key fully exposed after %d signatures: any message can now be signed." % count)
    return count


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--runs", type=int, default=1, help="average over this many keys")
    args = p.parse_args()
    if args.runs == 1:
        expose()
        return
    counts = sorted(expose(verbose=False) for _ in range(args.runs))
    print("Signatures until a key is fully exposed, over %d keys: min %d, median %d, max %d"
          % (args.runs, counts[0], counts[len(counts) // 2], counts[-1]))


if __name__ == "__main__":
    main()
