"""
Tests unitaires pour les fonctionnalités avancées de PassGuard v2.0 :
Fichier-Clé USB, Moteur TOTP RFC 6238, Générateur Diceware, Import/Export CSV.
"""

import os
import shutil
import tempfile
import unittest

from core.crypto import (
    generate_keyfile,
    read_keyfile,
    AuthenticationError,
)
from core.vault import Vault, VaultEntry
from core.passphrase import generate_passphrase, load_diceware_wordlist
from core.totp import generate_totp, normalize_secret, validate_secret
from core.importer import export_to_csv, import_from_csv


class TestV2Features(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.vault_path = os.path.join(self.test_dir, "test_v2.vault")
        self.keyfile_path = os.path.join(self.test_dir, "test.key")
        self.wrong_keyfile_path = os.path.join(self.test_dir, "wrong.key")
        self.master_pwd = "MonSuperMotDePasseMaitre123!"

        generate_keyfile(self.keyfile_path)
        generate_keyfile(self.wrong_keyfile_path)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_keyfile_generation_and_reading(self):
        """Vérifie la génération d'un fichier-clé de 256 octets."""
        key_bytes = read_keyfile(self.keyfile_path)
        self.assertEqual(len(key_bytes), 256)
        wrong_bytes = read_keyfile(self.wrong_keyfile_path)
        self.assertEqual(len(wrong_bytes), 256)
        self.assertNotEqual(key_bytes, wrong_bytes)

    def test_vault_with_keyfile_success(self):
        """Vérifie qu'un coffre créé avec un fichier-clé s'ouvre avec le bon mot de passe et le bon fichier-clé."""
        vault = Vault.create_new(self.vault_path, self.master_pwd, keyfile_path=self.keyfile_path)
        entry = VaultEntry.create("ServiceSecret", "agent007", "TopSecret!", totp_secret="JBSWY3DPEHPK3PXP")
        vault.add_entry(entry)

        # Réouverture avec bon mot de passe ET bon keyfile
        reopened = Vault.open_vault(self.vault_path, self.master_pwd, keyfile_path=self.keyfile_path)
        self.assertEqual(len(reopened.entries), 1)
        self.assertEqual(reopened.entries[0].title, "ServiceSecret")
        self.assertEqual(reopened.entries[0].totp_secret, "JBSWY3DPEHPK3PXP")

    def test_vault_with_keyfile_missing_keyfile_fails(self):
        """Vérifie qu'un coffre protégé par fichier-clé refuse l'ouverture sans le fichier-clé."""
        Vault.create_new(self.vault_path, self.master_pwd, keyfile_path=self.keyfile_path)

        with self.assertRaises(AuthenticationError):
            Vault.open_vault(self.vault_path, self.master_pwd, keyfile_path=None)

    def test_vault_with_keyfile_wrong_keyfile_fails(self):
        """Vérifie qu'un mauvais fichier-clé fait échouer l'authentification."""
        Vault.create_new(self.vault_path, self.master_pwd, keyfile_path=self.keyfile_path)

        with self.assertRaises(AuthenticationError):
            Vault.open_vault(self.vault_path, self.master_pwd, keyfile_path=self.wrong_keyfile_path)

    def test_passphrase_generator(self):
        """Vérifie la génération de passphrases Diceware en français."""
        phrase, entropy = generate_passphrase(num_words=5, separator="-", capitalize_words=True, include_number=True)
        parts = phrase.split("-")
        self.assertEqual(len(parts), 6)  # 5 mots + 1 nombre inséré
        self.assertGreater(entropy, 50.0)

        # Vérification sans nombre
        wordlist = load_diceware_wordlist()
        self.assertEqual(len(wordlist), 7776)
        p2, e2 = generate_passphrase(num_words=4, separator=" ")
        words = p2.split(" ")
        self.assertEqual(len(words), 4)
        for w in words:
            self.assertIn(w, wordlist)

    def test_totp_rfc6238(self):
        """Vérifie la conformité TOTP RFC 6238."""
        # Clé de test Base32 classique "JBSWY3DPEHPK3PXP" (ASCII "Hello!\xde\xad\xbe\xef")
        secret = "JBSWY3DPEHPK3PXP"
        self.assertTrue(validate_secret(secret))
        self.assertEqual(normalize_secret(" jb sw-y3dp ehpk 3pxp "), secret)

        # Génération de code pour un timestamp fixe
        code = generate_totp(secret, interval=30, digits=6, for_time=1234567890.0)
        self.assertEqual(len(code), 6)
        self.assertTrue(code.isdigit())

        # Test d'une clé sous forme d'URI otpauth
        uri = "otpauth://totp/GitHub:user?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
        self.assertEqual(normalize_secret(uri), secret)
        code_from_uri = generate_totp(uri, interval=30, digits=6, for_time=1234567890.0)
        self.assertEqual(code, code_from_uri)

    def test_import_export_csv(self):
        """Vérifie l'export et l'import de données au format CSV."""
        e1 = VaultEntry.create("Banque", "client99", "PwdBanque123!", url="https://banque.fr", totp_secret="KVKFK=== ")
        e2 = VaultEntry.create("GitLab", "developer", "GitLabPass99!", url="https://gitlab.com")

        csv_path = os.path.join(self.test_dir, "export.csv")
        export_to_csv([e1, e2], csv_path)
        self.assertTrue(os.path.exists(csv_path))

        imported = import_from_csv(csv_path)
        self.assertEqual(len(imported), 2)
        self.assertEqual(imported[0].title, "Banque")
        self.assertEqual(imported[0].username, "client99")
        self.assertEqual(imported[1].title, "GitLab")


if __name__ == "__main__":
    unittest.main()
