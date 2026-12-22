"""
Tests unitaires pour les fonctions cryptographiques de PassGuard.
"""

import base64
import os
import unittest

from core.crypto import (
    derive_key,
    encrypt_data,
    decrypt_data,
    AuthenticationError,
    InvalidVaultFormatError,
)
from core.generator import generate_password, calculate_entropy


class TestCrypto(unittest.TestCase):
    def setUp(self):
        self.password = "MonSuperMotDePasseMaitre123!"
        self.wrong_password = "MauvaisMotDePasse"
        self.sample_data = b'{"secret_api_key": "sk-1234567890abcdef"}'

    def test_key_derivation_reproducible(self):
        """Vérifie que la dérivation Argon2id est déterministe avec le même sel."""
        salt = os.urandom(16)
        key1 = derive_key(self.password, salt, time_cost=1, memory_cost=8192, parallelism=1)
        key2 = derive_key(self.password, salt, time_cost=1, memory_cost=8192, parallelism=1)
        self.assertEqual(key1, key2)
        self.assertEqual(len(key1), 32)

    def test_key_derivation_unique_per_salt(self):
        """Vérifie que deux sels différents produisent deux clés différentes."""
        salt1 = os.urandom(16)
        salt2 = os.urandom(16)
        key1 = derive_key(self.password, salt1, time_cost=1, memory_cost=8192, parallelism=1)
        key2 = derive_key(self.password, salt2, time_cost=1, memory_cost=8192, parallelism=1)
        self.assertNotEqual(key1, key2)

    def test_encrypt_decrypt_roundtrip(self):
        """Vérifie que les données chiffrées sont exactement restaurées après déchiffrement."""
        envelope = encrypt_data(self.sample_data, self.password)
        self.assertIn("kdf", envelope)
        self.assertIn("cipher", envelope)
        self.assertIn("payload", envelope)

        decrypted = decrypt_data(envelope, self.password)
        self.assertEqual(decrypted, self.sample_data)

    def test_decrypt_with_wrong_password_fails(self):
        """Vérifie qu'un mot de passe incorrect lève une AuthenticationError."""
        envelope = encrypt_data(self.sample_data, self.password)
        with self.assertRaises(AuthenticationError):
            decrypt_data(envelope, self.wrong_password)

    def test_tampered_ciphertext_fails(self):
        """Vérifie que l'altération d'un seul bit du texte chiffré déclenche une erreur d'authentification."""
        envelope = encrypt_data(self.sample_data, self.password)
        raw_payload = bytearray(base64.b64decode(envelope["payload"]))

        # Altération du premier octet
        raw_payload[0] ^= 0xFF
        envelope["payload"] = base64.b64encode(raw_payload).decode("ascii")

        with self.assertRaises(AuthenticationError):
            decrypt_data(envelope, self.password)

    def test_tampered_nonce_fails(self):
        """Vérifie que l'altération du nonce (IV) fait échouer la vérification cryptographique."""
        envelope = encrypt_data(self.sample_data, self.password)
        nonce_key = "nonce_chacha" if "nonce_chacha" in envelope["cipher"] else "nonce"
        raw_nonce = bytearray(base64.b64decode(envelope["cipher"][nonce_key]))
        raw_nonce[0] ^= 0x01
        envelope["cipher"][nonce_key] = base64.b64encode(raw_nonce).decode("ascii")

        with self.assertRaises(AuthenticationError):
            decrypt_data(envelope, self.password)

    def test_invalid_vault_format(self):
        """Vérifie la détection d'enveloppe non valide."""
        with self.assertRaises(InvalidVaultFormatError):
            decrypt_data({"version": 99}, self.password)

    def test_password_generator(self):
        """Vérifie les contraintes du générateur de mots de passe."""
        pwd = generate_password(length=20, include_uppercase=True, include_lowercase=True, include_digits=True, include_symbols=True)
        self.assertEqual(len(pwd), 20)
        self.assertTrue(any(c.isupper() for c in pwd))
        self.assertTrue(any(c.islower() for c in pwd))
        self.assertTrue(any(c.isdigit() for c in pwd))

        # Test calcul d'entropie
        entropy, label, color = calculate_entropy(pwd)
        self.assertGreater(entropy, 90)
        self.assertEqual(label, "Très fort")


if __name__ == "__main__":
    unittest.main()
