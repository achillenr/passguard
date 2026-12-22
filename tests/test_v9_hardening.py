"""
Tests unitaires pour les durcissements v9 :
1. Passphrase Diceware (défaut 6 mots, support liste externe, option accents).
2. Protection contre l'injection de formules CSV.
3. Restauration atomique des sauvegardes et rotation des pre_restore.
"""

import csv
import os
import shutil
import tempfile
import unittest

from core.backup import create_vault_backup, list_vault_backups, restore_vault_backup
from core.importer import export_to_bitwarden_csv, export_to_csv
from core.passphrase import (
    DEFAULT_NUM_WORDS,
    FRENCH_WORDS,
    generate_passphrase,
    load_diceware_wordlist,
)
from core.vault import VaultEntry


class TestV9Hardening(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_passphrase_default_entropy_and_accents(self):
        """Vérifie le défaut à 6 mots, le chargement externe Diceware et l'option accents."""
        self.assertEqual(DEFAULT_NUM_WORDS, 6)
        phrase, entropy = generate_passphrase()
        self.assertEqual(len(phrase.split("-")), 6)
        self.assertGreater(entropy, 55)

        # Avec accents : le dictionnaire est plus grand donc l'entropie augmente
        base_words = load_diceware_wordlist(include_accents=False)
        acc_words = load_diceware_wordlist(include_accents=True)
        self.assertGreater(len(acc_words), len(base_words))

        # Chargement d'une liste Diceware externe format '11111\tmot'
        wl_path = os.path.join(self.test_dir, "diceware_test.txt")
        with open(wl_path, "w", encoding="utf-8") as f:
            f.write("11111\talpha\n11112\tbravo\n11113\tcharlie\n11114\tdelta\n")
        ext_phrase, ext_entropy = generate_passphrase(num_words=4, wordlist_path=wl_path)
        self.assertEqual(len(ext_phrase.split("-")), 4)
        self.assertAlmostEqual(ext_entropy, 8.0, places=3)  # 4 * log2(4)

    def test_passphrase_base_list_ascii_clean(self):
        """Vérifie que la liste de base par défaut est sans accents."""
        for word in FRENCH_WORDS:
            self.assertTrue(word.isascii(), f"Mot non-ASCII dans FRENCH_WORDS : {word}")

    def test_csv_formula_injection_sanitized(self):
        """Vérifie que les cellules débutant par =, +, -, @ sont neutralisées à l'export CSV."""
        malicious = VaultEntry.create(
            title="=CMD|' /C calc'!A0",
            username="+admin",
            password="-password",
            url="@https://example.com",
            notes="normal",
        )
        csv_path = os.path.join(self.test_dir, "safe.csv")
        export_to_csv([malicious], csv_path)
        with open(csv_path, "r", encoding="utf-8-sig") as f:
            rows = list(csv.reader(f))
        self.assertEqual(rows[1][0], "'=CMD|' /C calc'!A0")
        self.assertEqual(rows[1][1], "'+admin")
        self.assertEqual(rows[1][2], "'-password")
        self.assertEqual(rows[1][3], "'@https://example.com")
        self.assertEqual(rows[1][4], "normal")

        bw_path = os.path.join(self.test_dir, "safe_bw.csv")
        export_to_bitwarden_csv([malicious], bw_path)
        with open(bw_path, "r", encoding="utf-8-sig") as f:
            bw_rows = list(csv.reader(f))
        self.assertEqual(bw_rows[1][3], "'=CMD|' /C calc'!A0")

    def test_atomic_backup_restore_and_rotation(self):
        """Vérifie la restauration atomique et l'absence de fichier .restore.tmp résiduel."""
        vault_path = os.path.join(self.test_dir, "test.vault")
        with open(vault_path, "wb") as f:
            f.write(b"v1-original")
        bak = create_vault_backup(vault_path)
        with open(vault_path, "wb") as f:
            f.write(b"v2-modified")

        restore_vault_backup(bak, vault_path, max_backups=2)
        with open(vault_path, "rb") as f:
            self.assertEqual(f.read(), b"v1-original")
        self.assertFalse(os.path.exists(f"{vault_path}.restore.tmp"))
        self.assertLessEqual(len(list_vault_backups(vault_path)), 2)


if __name__ == "__main__":
    unittest.main()
