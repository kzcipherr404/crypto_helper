import unittest

from factorization import fermat_factorization
from frequency import suggest_caesar_shift
from modular import chinese_remainder_theorem, mod_inverse
from rsa import compute_private_key, rsa_decrypt, rsa_encrypt
from vigenere import vigenere_decrypt, vigenere_encrypt
from xor import break_repeating_key_xor, brute_force_single_byte_xor, hamming_distance, repeating_key_xor, xor_decrypt, xor_encrypt


class ToolkitTests(unittest.TestCase):
    def test_rsa_round_trip(self):
        key = compute_private_key(61, 53, 17)
        ciphertext = rsa_encrypt(65, key.e, key.n)
        self.assertEqual(ciphertext, 2790)
        self.assertEqual(rsa_decrypt(ciphertext, key.d, key.n), 65)

    def test_modular_helpers(self):
        self.assertEqual(mod_inverse(17, 3120), 2753)
        self.assertEqual(chinese_remainder_theorem([2, 3, 2], [3, 5, 7]), 23)

    def test_fermat_factorization(self):
        self.assertEqual(fermat_factorization(5959), (59, 101))

    def test_xor_helpers(self):
        ciphertext = xor_encrypt("hello", "K")
        self.assertEqual(ciphertext.hex(), "232e272724")
        self.assertEqual(xor_decrypt(ciphertext, "K"), b"hello")

    def test_single_byte_xor_bruteforce(self):
        ciphertext = "1b37373331363f78151b7f2b783431333d78397828372d36"
        best = brute_force_single_byte_xor(ciphertext, encoding="hex", top=1)[0]
        self.assertEqual(best.key, 0x58)
        self.assertIn(b"Cooking", best.plaintext)

    def test_repeating_key_xor_helpers(self):
        self.assertEqual(
            hamming_distance(b"this is a test", b"wokka wokka!!!"),
            37,
        )
        plaintext = (b"Burning with clear English plaintext " * 8).strip()
        ciphertext = repeating_key_xor(plaintext, b"ICE")
        best = break_repeating_key_xor(ciphertext, key_size=3)[0]
        self.assertEqual(best.key, b"ICE")
        self.assertIn(b"Burning", best.plaintext)

    def test_vigenere_round_trip(self):
        ciphertext = vigenere_encrypt("attack at dawn", "lemon")
        self.assertEqual(ciphertext, "lxfopv ef rnhr")
        self.assertEqual(vigenere_decrypt(ciphertext, "lemon"), "attack at dawn")

    def test_caesar_suggestion(self):
        suggestions = suggest_caesar_shift("Wkh txlfn eurzq ira", top=1)
        self.assertEqual(suggestions[0][0], 3)


if __name__ == "__main__":
    unittest.main()
