"""
Tests unitaires pour les améliorations cryptographiques :
1. Enveloppe v3 : combine_secret_v3 (SHA-512 préfixé en longueur) + liaison AAD des métadonnées KDF.
2. Rétrocompatibilité totale des coffres v2.
3. Certificat TLS local ECDSA P-384 signé SHA-384 (sans RSA-2048 ni P-256).
"""

import base64
import os
import shutil
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from core.crypto import (
    ASSOCIATED_DATA_V2_AES,
    ASSOCIATED_DATA_V2_CHACHA,
    AuthenticationError,
    combine_secret,
    combine_secret_v3,
    decrypt_data,
    derive_key,
    derive_keys_hkdf,
    encrypt_data,
    pad_data,
)
from core.ssl_helper import generate_self_signed_cert


class TestV7CryptoAndTlsUpgrade(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.master_pwd = "MotDePasseMaitreV3-2026!$"
        self.keyfile = os.urandom(256)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_combine_secret_v3_domain_and_length_framing(self):
        """Vérifie que combine_secret_v3 produit 512 bits et empêche toute collision de concaténation."""
        s1 = combine_secret_v3("ab", b"cd")
        s2 = combine_secret_v3("abc", b"d")
        self.assertEqual(len(s1), 64)
        self.assertEqual(len(s2), 64)
        self.assertNotEqual(s1, s2)

        # Sans keyfile, retourne les octets UTF-8 du mot de passe
        self.assertEqual(combine_secret_v3("test-pwd"), b"test-pwd")

    def test_v3_kdf_metadata_tampering_fails(self):
        """Vérifie que toute altération des métadonnées KDF échoue grâce à l'AAD canonique."""
        envelope = encrypt_data(b"DonneesCritiquesV3", self.master_pwd, self.keyfile)
        self.assertEqual(envelope["version"], 3)
        self.assertEqual(envelope["kdf"]["keyfile_kdf"], "sha512-framed")

        # Altération d'un champ non secret du KDF -> doit lever AuthenticationError
        tampered = {
            **envelope,
            "kdf": {**envelope["kdf"], "keyfile_kdf": "tampered"},
        }
        with self.assertRaises(AuthenticationError):
            decrypt_data(tampered, self.master_pwd, self.keyfile)

    def test_v2_envelope_backward_compatibility(self):
        """Vérifie qu'un coffre historique v2 (SHA-256 non encadré, AAD statiques) reste déchiffrable."""
        raw_data = b'{"legacy": "v2-vault-ok"}'
        salt = os.urandom(32)
        secret = combine_secret(self.master_pwd, self.keyfile)
        master_seed = derive_key(secret, salt, key_len=64)
        key_aes, key_chacha = derive_keys_hkdf(master_seed, salt)

        padded = pad_data(raw_data)
        nonce_aes = os.urandom(12)
        inner = AESGCM(key_aes).encrypt(nonce_aes, padded, ASSOCIATED_DATA_V2_AES)
        nonce_chacha = os.urandom(12)
        outer = ChaCha20Poly1305(key_chacha).encrypt(nonce_chacha, inner, ASSOCIATED_DATA_V2_CHACHA)

        v2_envelope = {
            "version": 2,
            "kdf": {
                "algorithm": "argon2id+hkdf-sha512",
                "salt": base64.b64encode(salt).decode("ascii"),
                "time_cost": 4,
                "memory_cost": 131072,
                "parallelism": 4,
                "seed_len": 64,
                "requires_keyfile": True,
            },
            "cipher": {
                "algorithm": "cascade-aes256gcm-chacha20poly1305",
                "nonce_aes": base64.b64encode(nonce_aes).decode("ascii"),
                "nonce_chacha": base64.b64encode(nonce_chacha).decode("ascii"),
            },
            "payload": base64.b64encode(outer).decode("ascii"),
        }

        self.assertEqual(decrypt_data(v2_envelope, self.master_pwd, self.keyfile), raw_data)

    def test_tls_cert_uses_ecdsa_p384_sha384(self):
        """Vérifie que le certificat TLS local utilise ECDSA P-384 signé en SHA-384."""
        cert_path = os.path.join(self.test_dir, "cert.pem")
        key_path = os.path.join(self.test_dir, "key.pem")
        generate_self_signed_cert(cert_path, key_path, local_ips=["192.168.1.42"])

        with open(cert_path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())

        pub_key = cert.public_key()
        self.assertIsInstance(pub_key, ec.EllipticCurvePublicKey)
        self.assertIsInstance(pub_key.curve, ec.SECP384R1)
        self.assertIsInstance(cert.signature_hash_algorithm, hashes.SHA384)

        key_usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        self.assertTrue(key_usage.digital_signature)
        self.assertFalse(key_usage.key_encipherment)


if __name__ == "__main__":
    unittest.main()
