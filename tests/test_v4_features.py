"""
Tests unitaires pour les fonctionnalités avancées de PassGuard v4.0 :
Auto-Type (frappe native sécurisée), Emergency Kit (fiche de secours),
et Sauvegardes Automatiques Versionnées (Auto-Backup & Rotation).
"""

import os
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch

from core.vault import Vault, VaultEntry
from core.autotype import execute_autotype
from core.backup import (
    create_vault_backup,
    list_vault_backups,
    cleanup_old_backups,
    restore_vault_backup,
    get_backup_directory,
)
from core.emergency import (
    generate_emergency_kit_html,
    export_emergency_kit_to_file,
    compute_sha256,
)
from web.server import app, active_vault


class TestV4Features(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.vault_path = os.path.join(self.test_dir, "test_v4.vault")
        self.master_pwd = "MonMotDePasseMaitreTresSecurise2026!"
        self.keyfile_bytes = os.urandom(256)
        self.vault = Vault.create_new(
            self.vault_path,
            self.master_pwd,
            keyfile_bytes=self.keyfile_bytes,
        )

        app.config["TESTING"] = True
        self.client = app.test_client()

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_autotype_sequence_execution(self):
        """Vérifie que la séquence d'auto-type découpe et appelle correctement les touches."""
        typed_chars = []
        typed_vks = []

        def mock_unicode(char, key_delay=0.0):
            typed_chars.append(char)

        def mock_vk(vk_code, key_delay=0.0):
            typed_vks.append(vk_code)

        with patch("core.autotype.send_unicode_char", side_effect=mock_unicode), \
             patch("core.autotype.send_vk_key", side_effect=mock_vk):
            execute_autotype(
                username="alice@example.com",
                password="SecretPassword123!",
                sequence="{USERNAME}{TAB}{PASSWORD}{ENTER}",
                key_delay=0.0,
            )

        # Vérification des caractères saisis
        full_typed = "".join(typed_chars)
        self.assertEqual(full_typed, "alice@example.comSecretPassword123!")
        # Vérification des touches spéciales TAB (0x09) et ENTER (0x0D)
        self.assertEqual(len(typed_vks), 2)
        self.assertEqual(typed_vks[0], 0x09)  # VK_TAB
        self.assertEqual(typed_vks[1], 0x0D)  # VK_RETURN

    def test_emergency_kit_generation(self):
        """Vérifie la génération HTML de la fiche de secours d'urgence."""
        html = generate_emergency_kit_html(
            vault_path=self.vault_path,
            keyfile_bytes=self.keyfile_bytes,
        )

        self.assertIn("PassGuard", html)
        self.assertIn("Fiche de Secours Confidentielle", html)
        self.assertIn("test_v4.vault", html)
        self.assertIn("python -c &quot;import base64;", html)
        self.assertIn("COMMANDE DE RECONSTITUTION RAPIDE", html)

        # Test d'export vers fichier
        kit_file = export_emergency_kit_to_file(
            vault_path=self.vault_path,
            keyfile_bytes=self.keyfile_bytes,
        )
        self.assertTrue(os.path.exists(kit_file))
        with open(kit_file, "r", encoding="utf-8") as f:
            content = f.read()
            self.assertIn("Emergency Kit", content)

    def test_auto_backup_creation_and_rotation(self):
        """Vérifie la création automatique de sauvegardes versionnées et leur rotation."""
        # 1. Ajout d'une entrée -> doit déclencher Vault.save() et créer un backup
        e = VaultEntry.create("Banque", "client1", "PassBanque123!")
        self.vault.add_entry(e)

        backups = list_vault_backups(self.vault_path)
        self.assertGreaterEqual(len(backups), 1)
        self.assertTrue(backups[0]["filename"].endswith(".vault.bak"))

        # 2. Test rotation manuelle
        backup_dir = get_backup_directory(self.vault_path)
        for i in range(12):
            dummy_path = os.path.join(backup_dir, f"test_v4_dummy_{i:02d}.vault.bak")
            with open(dummy_path, "w") as f:
                f.write("dummy backup")
            time.sleep(0.01)

        # Nettoyage avec limite de 5
        removed = cleanup_old_backups(self.vault_path, max_backups=5)
        self.assertGreater(removed, 0)
        remaining = list_vault_backups(self.vault_path)
        self.assertLessEqual(len(remaining), 5)

    def test_restore_vault_backup(self):
        """Vérifie la restauration d'une sauvegarde antérieure."""
        e1 = VaultEntry.create("SiteA", "u1", "p1")
        self.vault.add_entry(e1)

        # Création explicite d'un backup de cet état initial
        backup_path = create_vault_backup(self.vault_path)
        self.assertIsNotNone(backup_path)

        # Modification du coffre (suppression de l'entrée)
        self.vault.entries.clear()
        self.vault.save()
        self.assertEqual(len(self.vault.entries), 0)

        # Restauration
        restore_vault_backup(backup_path, self.vault_path)

        # Réouverture
        restored_vault = Vault.open_vault(
            self.vault_path,
            self.master_pwd,
            keyfile_bytes=self.keyfile_bytes,
        )
        self.assertEqual(len(restored_vault.entries), 1)
        self.assertEqual(restored_vault.entries[0].title, "SiteA")

    def test_web_endpoints_emergency_kit_and_backups(self):
        """Vérifie les routes API /api/emergency_kit et /api/backups."""
        import web.server as srv
        # 1. Si verrouillé -> 403
        srv.active_vault = None
        res_kit_locked = self.client.get("/api/emergency_kit")
        self.assertEqual(res_kit_locked.status_code, 403)

        res_bk_locked = self.client.get("/api/backups")
        self.assertEqual(res_bk_locked.status_code, 403)

        # 2. Si déverrouillé et authentifié -> 200
        srv.active_vault = self.vault
        token = srv.create_session_token()
        headers = {"Authorization": f"Bearer {token}"}
        res_kit_unlocked = self.client.get("/api/emergency_kit", headers=headers)
        self.assertEqual(res_kit_unlocked.status_code, 200)
        self.assertIn(b"Emergency Kit", res_kit_unlocked.data)

        res_bk_unlocked = self.client.get("/api/backups", headers=headers)
        self.assertEqual(res_bk_unlocked.status_code, 200)
        data = res_bk_unlocked.get_json()
        self.assertIn("backups", data)


    def test_web_server_usb_removal_auto_lock(self):
        """Vérifie que le retrait de la clé USB verrouille automatiquement le serveur web."""
        import web.server as srv
        fake_usb_key = os.path.join(self.test_dir, "fake_usb.key")
        with open(fake_usb_key, "wb") as f:
            f.write(os.urandom(256))

        vault_with_keyfile = Vault.create_new(
            os.path.join(self.test_dir, "usb_vault.vault"),
            self.master_pwd,
            keyfile_path=fake_usb_key,
        )
        srv.active_vault = vault_with_keyfile

        # Tant que le fichier clé existe, le coffre reste ouvert
        self.assertTrue(srv.check_usb_presence())
        self.assertIsNotNone(srv.active_vault)

        # Simulation du débranchement de la clé USB (suppression du fichier)
        os.remove(fake_usb_key)

        # La vérification de présence doit immédiatement verrouiller le coffre web
        self.assertFalse(srv.check_usb_presence())
        self.assertIsNone(srv.active_vault)

        # Vérification qu'une requête HTTP est désormais rejetée avec 403
        res = self.client.get("/api/entries")
        self.assertEqual(res.status_code, 403)


if __name__ == "__main__":
    unittest.main()
