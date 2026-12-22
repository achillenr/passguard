"""
Tests unitaires pour les fonctionnalités avancées de PassGuard v3.0 :
Historique des mots de passe, Corbeille sécurisée, Pièces jointes,
Moteur d'Audit de Santé et API REST Web.
"""

import os
import shutil
import tempfile
import unittest

from core.vault import Vault, VaultEntry
from core.audit import analyze_vault_health
from web.server import app


class TestV3Features(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.vault_path = os.path.join(self.test_dir, "test_v3.vault")
        self.master_pwd = "MonMotDePasseMaitreTresSecurise2026!"
        self.vault = Vault.create_new(self.vault_path, self.master_pwd)

        # Configuration client de test Flask
        app.config["TESTING"] = True
        self.client = app.test_client()

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_password_history(self):
        """Vérifie que les anciens mots de passe sont archivés dans l'historique."""
        e = VaultEntry.create("ServiceA", "userA", "InitialPass123!")
        self.vault.add_entry(e)

        # Première modification de mot de passe
        self.vault.update_entry(e.id, "ServiceA", "userA", "SecondPass456!")
        entry = self.vault.get_entry(e.id)
        self.assertEqual(len(entry.history), 1)
        self.assertEqual(entry.history[0]["password"], "InitialPass123!")
        self.assertEqual(entry.password, "SecondPass456!")

        # Deuxième modification
        self.vault.update_entry(e.id, "ServiceA", "userA", "ThirdPass789!")
        entry = self.vault.get_entry(e.id)
        self.assertEqual(len(entry.history), 2)
        self.assertEqual(entry.history[1]["password"], "SecondPass456!")

    def test_soft_delete_and_restore(self):
        """Vérifie le fonctionnement de la corbeille (déplacement et restauration)."""
        e1 = VaultEntry.create("Service1", "user1", "Pass1!")
        e2 = VaultEntry.create("Service2", "user2", "Pass2!")
        self.vault.add_entry(e1)
        self.vault.add_entry(e2)

        self.assertEqual(len(self.vault.active_entries), 2)
        self.assertEqual(len(self.vault.trash_entries), 0)

        # Déplacement dans la corbeille
        self.vault.soft_delete_entry(e1.id)
        self.assertEqual(len(self.vault.active_entries), 1)
        self.assertEqual(len(self.vault.trash_entries), 1)

        # Restauration
        self.vault.restore_entry(e1.id)
        self.assertEqual(len(self.vault.active_entries), 2)
        self.assertEqual(len(self.vault.trash_entries), 0)

    def test_empty_trash(self):
        """Vérifie le vidage complet de la corbeille."""
        e1 = VaultEntry.create("ServiceA", "uA", "PassA")
        e2 = VaultEntry.create("ServiceB", "uB", "PassB")
        self.vault.add_entry(e1)
        self.vault.add_entry(e2)

        self.vault.soft_delete_entry(e1.id)
        self.assertEqual(len(self.vault.trash_entries), 1)

        purged_count = self.vault.empty_trash()
        self.assertEqual(purged_count, 1)
        self.assertEqual(len(self.vault.trash_entries), 0)
        self.assertEqual(len(self.vault.active_entries), 1)
        self.assertIsNone(self.vault.get_entry(e1.id))

    def test_encrypted_attachments(self):
        """Vérifie l'ajout et la suppression de pièces jointes binaires chiffrées."""
        e = VaultEntry.create("ServeurSSH", "root", "SecretKey123!")
        self.vault.add_entry(e)

        dummy_ssh_key = b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA...\n"
        ok = self.vault.add_attachment(e.id, "id_ed25519", dummy_ssh_key)
        self.assertTrue(ok)

        entry = self.vault.get_entry(e.id)
        self.assertEqual(len(entry.attachments), 1)
        att = entry.attachments[0]
        self.assertEqual(att["name"], "id_ed25519")
        self.assertEqual(att["size"], len(dummy_ssh_key))

        # Suppression de la pièce jointe
        self.vault.remove_attachment(e.id, att["id"])
        entry = self.vault.get_entry(e.id)
        self.assertEqual(len(entry.attachments), 0)

    def test_audit_health_engine(self):
        """Vérifie l'analyse de santé, calcul des doublons, mots de passe faibles et score."""
        # Compte fort
        e1 = VaultEntry.create("StrongSite", "user", "K$9vP#2mZ@8qL!5wXy")
        # Compte faible
        e2 = VaultEntry.create("WeakSite", "user", "123456")
        # Deux comptes partageant le même mot de passe (doublon)
        e3 = VaultEntry.create("DuplSite1", "user", "CommonPassword123!")
        e4 = VaultEntry.create("DuplSite2", "user", "CommonPassword123!")

        self.vault.add_entry(e1)
        self.vault.add_entry(e2)
        self.vault.add_entry(e3)
        self.vault.add_entry(e4)

        report = analyze_vault_health(self.vault, check_hibp_online=False)
        self.assertEqual(report["total"], 4)
        self.assertLess(report["score"], 85)  # Pénalisé par mot de passe faible et doublon
        self.assertEqual(len(report["weak_entries"]), 1)
        self.assertEqual(report["weak_entries"][0]["title"], "WeakSite")
        self.assertEqual(len(report["reused_groups"]), 1)
        self.assertEqual(report["reused_groups"][0]["count"], 2)

    def test_flask_web_endpoints(self):
        """Vérifie les routes principales de l'API Flask."""
        # 1. Statut minimal (pas de fuite d'IP locale, chemin ou duress sans auth)
        res = self.client.get("/api/status")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("unlocked", data)
        self.assertNotIn("local_ip", data)
        self.assertNotIn("vault_path", data)
        self.assertNotIn("is_duress", data)
        self.assertNotIn("duress_enabled", data)

        # 2. Génération de mot de passe via API
        gen_res = self.client.post("/api/generate", json={"type": "password", "length": 20})
        self.assertEqual(gen_res.status_code, 200)
        gen_data = gen_res.get_json()
        self.assertEqual(len(gen_data["result"]), 20)

        # 3. Génération de passphrase via API
        gen_pass = self.client.post("/api/generate", json={"type": "passphrase", "num_words": 4})
        self.assertEqual(gen_pass.status_code, 200)
        pass_data = gen_pass.get_json()
        self.assertIn("-", pass_data["result"])


    def test_vault_keyfile_bytes(self):
        """Vérifie le déverrouillage et la sauvegarde avec keyfile_bytes en mémoire."""
        key_bytes = os.urandom(256)
        kf_vault_path = os.path.join(self.test_dir, "test_kf_bytes.vault")
        vault = Vault.create_new(kf_vault_path, self.master_pwd, keyfile_bytes=key_bytes)
        vault.add_entry(VaultEntry.create("TestMemKey", "user", "pass"))
        vault.lock()

        # Réouverture avec keyfile_bytes
        opened = Vault.open_vault(kf_vault_path, self.master_pwd, keyfile_bytes=key_bytes)
        self.assertEqual(len(opened.active_entries), 1)
        self.assertEqual(opened.active_entries[0].title, "TestMemKey")

        # Sauvegarde après modification avec keyfile_bytes en mémoire
        opened.add_entry(VaultEntry.create("SecondEntry", "u2", "p2"))
        opened.lock()

        # Vérification qu'on peut réouvrir
        reopened = Vault.open_vault(kf_vault_path, self.master_pwd, keyfile_bytes=key_bytes)
        self.assertEqual(len(reopened.active_entries), 2)

    def test_web_unlock_with_base64_keyfile(self):
        """Vérifie le déverrouillage de l'API web avec fichier clé uploadé en base64."""
        import base64
        from unittest.mock import patch

        key_bytes = os.urandom(256)
        kf_vault_path = os.path.join(self.test_dir, "test_web_kf.vault")
        Vault.create_new(kf_vault_path, self.master_pwd, keyfile_bytes=key_bytes)

        key_b64 = base64.b64encode(key_bytes).decode("ascii")

        # Mock get_target_vault_info pour cibler notre vault de test sans clé USB locale
        with patch("web.server.get_target_vault_info", return_value=(kf_vault_path, None, True, False)):
            # 1. Tentative sans clé USB alors qu'elle est requise -> doit échouer
            res_fail = self.client.post("/api/unlock", json={
                "password": self.master_pwd,
                "use_server_keyfile": True,
            })
            self.assertEqual(res_fail.status_code, 401)

            # 2. Tentative avec clé uploadée en base64 -> doit réussir
            res_ok = self.client.post("/api/unlock", json={
                "password": self.master_pwd,
                "use_server_keyfile": False,
                "keyfile_b64": key_b64,
            })
            self.assertEqual(res_ok.status_code, 200)
            self.assertTrue(res_ok.get_json()["success"])

            # 3. Verrouillage
            lock_res = self.client.post("/api/lock")
            self.assertEqual(lock_res.status_code, 200)


if __name__ == "__main__":
    unittest.main()
