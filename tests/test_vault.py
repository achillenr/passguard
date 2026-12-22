"""
Tests unitaires pour la persistance et les opérations du coffre-fort Vault.
"""

import os
import shutil
import tempfile
import unittest

from core.crypto import AuthenticationError
from core.vault import Vault, VaultEntry


class TestVault(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.vault_path = os.path.join(self.test_dir, "test_vault.vault")
        self.master_pwd = "MonMotDePasseMaitreTresSecurise2026!"

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_create_and_open_vault(self):
        """Vérifie la création d'un nouveau coffre puis son ouverture."""
        vault = Vault.create_new(self.vault_path, self.master_pwd)
        self.assertTrue(os.path.exists(self.vault_path))
        self.assertEqual(len(vault.entries), 0)

        # Ajout d'une entrée
        entry = VaultEntry.create(
            title="GitHub",
            username="dev_user",
            password="StrongPassword123!",
            url="https://github.com",
            notes="Clé de commit signée",
            category="Travail",
        )
        vault.add_entry(entry)
        self.assertEqual(len(vault.entries), 1)

        # Réouverture avec le bon mot de passe
        reopened = Vault.open_vault(self.vault_path, self.master_pwd)
        self.assertEqual(len(reopened.entries), 1)
        loaded_entry = reopened.entries[0]
        self.assertEqual(loaded_entry.title, "GitHub")
        self.assertEqual(loaded_entry.username, "dev_user")
        self.assertEqual(loaded_entry.password, "StrongPassword123!")
        self.assertEqual(loaded_entry.category, "Travail")

    def test_open_with_wrong_password_fails(self):
        """Vérifie qu'un mot de passe incorrect empêche le déchiffrement."""
        Vault.create_new(self.vault_path, self.master_pwd)
        with self.assertRaises(AuthenticationError):
            Vault.open_vault(self.vault_path, "MauvaisMotDePasse")

    def test_entry_crud_operations(self):
        """Vérifie l'ajout, la modification, la recherche et la suppression d'entrées."""
        vault = Vault.create_new(self.vault_path, self.master_pwd)
        e1 = VaultEntry.create("Google", "test@gmail.com", "pwd1", category="Personnel")
        e2 = VaultEntry.create("Banque", "client123", "pwd2", category="Finance")
        vault.add_entry(e1)
        vault.add_entry(e2)

        # Recherche
        results = vault.search("banque")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].title, "Banque")

        # Mise à jour
        vault.update_entry(e1.id, "Google Workspace", "pro@gmail.com", "new_pwd123!", category="Travail")
        updated = vault.get_entry(e1.id)
        self.assertIsNotNone(updated)
        self.assertEqual(updated.title, "Google Workspace")
        self.assertEqual(updated.username, "pro@gmail.com")

        # Suppression
        vault.delete_entry(e2.id)
        self.assertEqual(len(vault.entries), 1)
        self.assertIsNone(vault.get_entry(e2.id))

    def test_change_master_password(self):
        """Vérifie le changement de mot de passe maître."""
        vault = Vault.create_new(self.vault_path, self.master_pwd)
        vault.add_entry(VaultEntry.create("Service", "user", "secret"))

        new_pwd = "NouveauMotDePasseMaitreSuperSecurise999!"
        vault.change_master_password(new_pwd)

        # L'ancien mot de passe ne doit plus fonctionner
        with self.assertRaises(AuthenticationError):
            Vault.open_vault(self.vault_path, self.master_pwd)

        # Le nouveau doit fonctionner
        reopened = Vault.open_vault(self.vault_path, new_pwd)
        self.assertEqual(len(reopened.entries), 1)
        self.assertEqual(reopened.entries[0].title, "Service")


if __name__ == "__main__":
    unittest.main()
