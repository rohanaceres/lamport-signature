import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import lamport  # noqa: E402
import reuse_demo  # noqa: E402


class Signatures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sk, cls.pk = lamport.keygen()

    def test_a_signature_verifies(self):
        sig = lamport.sign(b"hello", self.sk)
        self.assertTrue(lamport.verify(b"hello", sig, self.pk))

    def test_another_message_does_not(self):
        sig = lamport.sign(b"hello", self.sk)
        self.assertFalse(lamport.verify(b"hello!", sig, self.pk))

    def test_a_changed_signature_does_not(self):
        sig = lamport.sign(b"hello", self.sk)
        sig[17] = bytes(32)
        self.assertFalse(lamport.verify(b"hello", sig, self.pk))

    def test_malformed_signatures_are_refused(self):
        sig = lamport.sign(b"hello", self.sk)
        self.assertFalse(lamport.verify(b"hello", sig[:-1], self.pk))
        self.assertFalse(lamport.verify(b"hello", sig[:-1] + [b"short"], self.pk))

    def test_another_key_does_not_verify(self):
        _, other_pk = lamport.keygen()
        self.assertFalse(lamport.verify(b"hello", lamport.sign(b"hello", self.sk), other_pk))

    def test_keys_are_random(self):
        a, _ = lamport.keygen()
        b, _ = lamport.keygen()
        self.assertNotEqual(a, b)
        self.assertEqual(len({value for row in a for value in row}), 2 * lamport.BITS)

    def test_message_bits(self):
        bits = lamport.message_bits(b"")
        self.assertEqual(len(bits), 256)
        # SHA-256("") starts with 0xe3 = 1110 0011
        self.assertEqual(bits[:8], [1, 1, 1, 0, 0, 0, 1, 1])


class Reuse(unittest.TestCase):
    def test_one_signature_cannot_forge_another_message(self):
        sk, _ = lamport.keygen()
        attacker = reuse_demo.Attacker()
        attacker.observe(b"pay 10", lamport.sign(b"pay 10", sk))
        self.assertEqual(attacker.revealed(), 256)
        self.assertIsNone(attacker.forge(b"pay 1000"))
        self.assertIsNotNone(attacker.forge(b"pay 10"))      # replaying the same message is not a forgery

    def test_reusing_a_key_exposes_it(self):
        count = reuse_demo.expose(verbose=False)
        self.assertGreaterEqual(count, 2)

    def test_forgeries_from_exposed_values_verify(self):
        sk, pk = lamport.keygen()
        attacker = reuse_demo.Attacker()
        for row in range(2):                                   # pretend both rows leaked
            for i in range(lamport.BITS):
                attacker.known[row][i] = sk[row][i]
        forged = attacker.forge(b"anything at all")
        self.assertTrue(lamport.verify(b"anything at all", forged, pk))

    def test_grinding_finds_a_forgeable_wording(self):
        sk, pk = lamport.keygen()
        attacker = reuse_demo.Attacker()
        for n in range(8):                                     # about 37% of wordings work
            attacker.observe(b"honest %d" % n, lamport.sign(b"honest %d" % n, sk))
        attempts, message, signature = reuse_demo.grind(attacker, limit=10000)
        self.assertTrue(message.startswith(reuse_demo.TARGET))
        self.assertTrue(lamport.verify(message, signature, pk))

    def test_grinding_gives_up_after_its_limit(self):
        sk, _ = lamport.keygen()
        attacker = reuse_demo.Attacker()
        attacker.observe(b"only one", lamport.sign(b"only one", sk))
        self.assertIsNone(reuse_demo.grind(attacker, limit=50))


if __name__ == "__main__":
    unittest.main()
