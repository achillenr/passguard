"""
Tests unitaires pour la Forteresse Cryptographique PassGuard v6.0 :
1. Double Chiffrement en Cascade (AES-256-GCM + ChaCha20-Poly1305).
2. Séparation de Domaine par HKDF-SHA512 (RFC 5869).
3. Padding Aléatoire (Masquage de métadonnées et alignement 4 Ko).
4. Protection Mémoire Vive (ProtectedSecret anti-RAM-dump).
5. Rétrocompatibilité totale avec les coffres version 1.
"""

import base64
import json
import os
import shutil
import tempfile
import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

from core.crypto import (
    encrypt_data,
    decrypt_data,
    pad_data,
    unpad_data,
    derive_key,
    derive_keys_hkdf,
    combine_secret,
    combine_secret_v3,
    build_v3_aad,
    ProtectedSecret,
    AuthenticationError,
    InvalidVaultFormatError,
    PAD_BLOCK_SIZE,
    ASSOCIATED_DATA_V1,
    ASSOCIATED_DATA_V2_AES,
    ASSOCIATED_DATA_V2_CHACHA,
    ASSOCIATED_DATA_V3_AES,
    ASSOCIATED_DATA_V3_CHACHA,
)
from core.vault import Vault, VaultEntry


class TestV6CryptoFortress(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.vault_path = os.path.join(self.test_dir, "test_v6.vault")
        self.master_pwd = "MonSuperMotDePasseMaitreV62026!$"
        self.duress_pwd = "MotDePasseSousContrainte999!"
        self.keyfile_bytes = os.urandom(256)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    # -------------------------------------------------------------
    # 1. CASCADE MULTI-CHIFFREURS & HKDF
    # -------------------------------------------------------------
    def test_cascade_roundtrip_v2(self):
        """Vérifie le cycle complet de chiffrement/déchiffrement en cascade v2."""
        raw_data = b"DonneesConfidentiellesPassGuardV6_" * 20

        envelope = encrypt_data(raw_data, self.master_pwd, self.keyfile_bytes)

        # Vérification des métadonnées de l'enveloppe v3
        self.assertEqual(envelope.get("version"), 3)
        self.assertEqual(envelope["kdf"]["algorithm"], "argon2id+hkdf-sha512")
        self.assertEqual(envelope["kdf"]["keyfile_kdf"], "sha512-framed")
        self.assertEqual(envelope["kdf"]["seed_len"], 64)
        self.assertEqual(envelope["cipher"]["algorithm"], "cascade-aes256gcm-chacha20poly1305")
        self.assertIn("nonce_aes", envelope["cipher"])
        self.assertIn("nonce_chacha", envelope["cipher"])

        # Déchiffrement réussi
        decrypted = decrypt_data(envelope, self.master_pwd, self.keyfile_bytes)
        self.assertEqual(decrypted, raw_data)

    def test_hkdf_domain_separation(self):
        """Vérifie que les clés AES et ChaCha20 sont mathématiquement distinctes."""
        seed = os.urandom(64)
        salt = os.urandom(32)

        key_aes, key_chacha = derive_keys_hkdf(seed, salt)
        self.assertEqual(len(key_aes), 32)
        self.assertEqual(len(key_chacha), 32)
        self.assertNotEqual(key_aes, key_chacha)

    def test_tamper_outer_layer_fails(self):
        """Vérifie que la modification d'un octet extérieur est rejetée par ChaCha20-Poly1305."""
        raw_data = b"SecretData"
        envelope = encrypt_data(raw_data, self.master_pwd)

        payload_bytes = bytearray(base64.b64decode(envelope["payload"]))
        payload_bytes[10] ^= 0xFF  # Altération d'un octet
        envelope["payload"] = base64.b64encode(bytes(payload_bytes)).decode("ascii")

        with self.assertRaises(AuthenticationError):
            decrypt_data(envelope, self.master_pwd)

    def test_tamper_inner_layer_fails(self):
        """Vérifie que si la couche externe est déchiffrée mais la couche interne AES altérée, elle est rejetée."""
        raw_data = b"SecretDataVeryImportant"
        envelope = encrypt_data(raw_data, self.master_pwd, self.keyfile_bytes)

        # Extraction des clés
        salt = base64.b64decode(envelope["kdf"]["salt"])
        secret = combine_secret_v3(self.master_pwd, self.keyfile_bytes)
        master_seed = derive_key(secret, salt, key_len=64)
        key_aes, key_chacha = derive_keys_hkdf(master_seed, salt)

        nonce_chacha = base64.b64decode(envelope["cipher"]["nonce_chacha"])
        raw_outer = base64.b64decode(envelope["payload"])
        aad_chacha = build_v3_aad(ASSOCIATED_DATA_V3_CHACHA, envelope["kdf"])

        # Déchiffrement de la couche externe ChaCha
        inner_ciphertext = bytearray(ChaCha20Poly1305(key_chacha).decrypt(nonce_chacha, raw_outer, aad_chacha))

        # Altération de la couche intérieure AES-GCM
        inner_ciphertext[5] ^= 0x42

        # Re-chiffrement avec ChaCha
        forged_outer = ChaCha20Poly1305(key_chacha).encrypt(nonce_chacha, bytes(inner_ciphertext), aad_chacha)
        envelope["payload"] = base64.b64encode(forged_outer).decode("ascii")

        # Doit échouer car le tag AES-GCM intérieur sera invalide
        with self.assertRaises(AuthenticationError):
            decrypt_data(envelope, self.master_pwd, self.keyfile_bytes)

    # -------------------------------------------------------------
    # 2. PADDING ALÉATOIRE & MASQUAGE DE TAILLE
    # -------------------------------------------------------------
    def test_random_padding_alignment(self):
        """Vérifie que la taille rembourrée est toujours un multiple exact de 4 096 octets."""
        test_sizes = [1, 50, 500, 2048, 3800, 4096, 7500]

        for sz in test_sizes:
            data = os.urandom(sz)
            padded = pad_data(data)
            # La taille doit être un multiple de 4 096 octets
            self.assertEqual(len(padded) % PAD_BLOCK_SIZE, 0, f"Échec pour taille originale {sz}")
            # Doit inclure au minimum 256 octets d'aléa pur de masquage
            self.assertGreaterEqual(len(padded), sz + 4 + 256)

            # Restauration parfaite
            unpadded = unpad_data(padded)
            self.assertEqual(unpadded, data)

    # -------------------------------------------------------------
    # 3. RÉTROCOMPATIBILITÉ VERSION 1 (AES-256-GCM) VERS VERSION 2
    # -------------------------------------------------------------
    def test_v1_envelope_decrypt_and_upgrade(self):
        """Vérifie qu'un coffre généré au format v1 historique est lu sans erreur et mis à niveau."""
        salt_v1 = os.urandom(16)
        nonce_v1 = os.urandom(12)
        secret_v1 = combine_secret(self.master_pwd, self.keyfile_bytes)
        derived_key_v1 = derive_key(secret_v1, salt_v1, key_len=32)

        raw_payload = json.dumps({"entries": [{"title": "OldAccount", "password": "PassV1"}]}).encode("utf-8")
        ciphertext_v1 = AESGCM(derived_key_v1).encrypt(nonce_v1, raw_payload, ASSOCIATED_DATA_V1)

        v1_envelope = {
            "version": 1,
            "kdf": {
                "algorithm": "argon2id",
                "salt": base64.b64encode(salt_v1).decode("ascii"),
                "time_cost": 4,
                "memory_cost": 131072,
                "parallelism": 4,
                "key_len": 32,
                "requires_keyfile": True,
            },
            "cipher": {
                "algorithm": "aes-256-gcm",
                "nonce": base64.b64encode(nonce_v1).decode("ascii"),
            },
            "payload": base64.b64encode(ciphertext_v1).decode("ascii"),
        }

        # 1. Déchiffrement v1 réussi
        decrypted = decrypt_data(v1_envelope, self.master_pwd, self.keyfile_bytes)
        self.assertEqual(decrypted, raw_payload)

        # 2. Sauvegarde dans un Vault et mise à niveau en v2
        with open(self.vault_path, "w", encoding="utf-8") as f:
            json.dump(v1_envelope, f)

        opened_vault = Vault.open_vault(self.vault_path, self.master_pwd, keyfile_bytes=self.keyfile_bytes)
        self.assertEqual(len(opened_vault.entries), 1)
        self.assertEqual(opened_vault.entries[0].title, "OldAccount")
        self.assertEqual(opened_vault.entries[0].password, "PassV1")

        # Sauvegarde -> doit migrer en v3
        opened_vault.save()

        with open(self.vault_path, "r", encoding="utf-8") as f:
            new_envelope = json.load(f)

        self.assertEqual(new_envelope.get("version"), 3)
        self.assertEqual(new_envelope["cipher"]["algorithm"], "cascade-aes256gcm-chacha20poly1305")

        # Ré-ouverture de la version 2 migrée
        reopened_vault = Vault.open_vault(self.vault_path, self.master_pwd, keyfile_bytes=self.keyfile_bytes)
        self.assertEqual(reopened_vault.entries[0].password, "PassV1")

    # -------------------------------------------------------------
    # 4. SÉCURITÉ EN MÉMOIRE VIVE (ProtectedSecret)
    # -------------------------------------------------------------
    def test_protected_secret_in_memory(self):
        """Vérifie que les secrets en mémoire vive ne sont pas stockés en clair."""
        secret_str = "MonSecretHautementCritique999!"
        ps = ProtectedSecret(secret_str)

        # Valeur en clair accessible via accesseur
        self.assertEqual(ps.get_value(), secret_str)
        self.assertEqual(str(ps), secret_str)
        self.assertEqual(ps, secret_str)

        # Dans le tas mémoire (attributs de l'objet), le mot de passe n'est PAS en clair
        self.assertNotIn(secret_str.encode("utf-8"), ps._encrypted_blob)
        self.assertEqual(repr(ps), "<ProtectedSecret: [ENCRYPTED_IN_RAM]>")

        # Intégration dans VaultEntry
        entry = VaultEntry.create("MonCompte", "user1", secret_str)
        # Vérification qu'aucun attribut direct ne stocke la chaîne en clair (type str)
        str_values = [v for v in entry.__dict__.values() if isinstance(v, str)]
        self.assertNotIn(secret_str, str_values)
        self.assertIsInstance(entry._password_obj, ProtectedSecret)
        self.assertNotIn(secret_str.encode("utf-8"), entry._password_obj._encrypted_blob)

    # -------------------------------------------------------------
    # 5. COFFRE-LEURRE AVEC CASCADE
    # -------------------------------------------------------------
    def test_duress_vault_with_cascade(self):
        """Vérifie que le coffre-leurre bénéficie également de la cascade v2."""
        vault = Vault.create_new(self.vault_path, self.master_pwd, keyfile_bytes=self.keyfile_bytes)
        vault.add_entry(VaultEntry.create("VraiCompte", "me", "VraiMotDePasse123$"))
        vault.setup_duress_vault(self.duress_pwd)

        # Vérification du fichier sur disque
        with open(self.vault_path, "r", encoding="utf-8") as f:
            disk_env = json.load(f)

        self.assertEqual(disk_env.get("version"), 3)
        duress_sub = disk_env["duress"]["envelope"]
        self.assertEqual(duress_sub.get("version"), 3)
        self.assertEqual(duress_sub["cipher"]["algorithm"], "cascade-aes256gcm-chacha20poly1305")

        # Ouverture réelle
        real = Vault.open_vault(self.vault_path, self.master_pwd, keyfile_bytes=self.keyfile_bytes)
        self.assertFalse(real.is_duress)
        self.assertEqual(real.entries[0].title, "VraiCompte")

        # Ouverture sous contrainte
        duress = Vault.open_vault(self.vault_path, self.duress_pwd, keyfile_bytes=self.keyfile_bytes)
        self.assertTrue(duress.is_duress)
        self.assertNotIn("VraiCompte", [e.title for e in duress.entries])


if __name__ == "__main__":
    unittest.main()
