"""
Tests unitaires pour les Pièces Jointes Chiffrées (Encrypted Attachments) de PassGuard.
Vérifie l'intégration dans l'enveloppe cryptographique cascade, l'intégrité octet par octet,
l'absence de résidu en clair sur disque et les routes REST API.
"""

import io
import json
import os
import shutil
import tempfile
import unittest

from core.vault import Vault, VaultEntry
from web.server import app, active_vault
import web.server as ws


class TestEncryptedAttachments(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.vault_path = os.path.join(self.test_dir, "test_attachments.vault")
        self.master_pwd = "MasterPasswordSecure2026!"

        self.vault = Vault.create_new(self.vault_path, self.master_pwd)
        self.entry = VaultEntry.create("Banque Nationale", "client_42", "PassBanque987!")
        self.vault.add_entry(self.entry)

        # Configuration Flask Test Client avec session authentifiée
        app.config["TESTING"] = True
        self.client = app.test_client()
        ws.active_vault = self.vault
        self.session_token = ws.create_session_token()
        self.client.environ_base["HTTP_AUTHORIZATION"] = f"Bearer {self.session_token}"

    def tearDown(self):
        ws.force_lock_vault()
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_add_and_retrieve_attachment_integrity(self):
        """Vérifie qu'un fichier binaire chiffré est restitué à l'identique octet par octet."""
        # Simulation d'un fichier PDF binaire avec octets non-ASCII
        sample_pdf_bytes = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Title (Passeport Confidentiel) >>\nendobj\n"
        att = self.vault.add_attachment(
            entry_id=self.entry.id,
            filename="passeport_scan.pdf",
            data_bytes=sample_pdf_bytes,
            mime_type="application/pdf",
        )
        self.assertIsNotNone(att)
        self.assertEqual(att["name"], "passeport_scan.pdf")
        self.assertEqual(att["size"], len(sample_pdf_bytes))

        # Récupération immédiate
        retrieved = self.vault.get_attachment(self.entry.id, att["id"])
        self.assertIsNotNone(retrieved)
        self.assertEqual(retrieved["name"], "passeport_scan.pdf")
        self.assertEqual(retrieved["data"], sample_pdf_bytes)

        # Vérification après rechargement complet du coffre depuis le disque
        reopened = Vault.open_vault(self.vault_path, self.master_pwd)
        att_reloaded = reopened.get_attachment(self.entry.id, att["id"])
        self.assertIsNotNone(att_reloaded)
        self.assertEqual(att_reloaded["data"], sample_pdf_bytes)

    def test_attachment_never_in_plaintext_on_disk(self):
        """Vérifie que les octets de la pièce jointe n'apparaissent nulle part en clair dans le fichier .vault."""
        unique_secret_marker = b"TOP_SECRET_PASSEPORT_BIOMETRIQUE_9999_NEVER_LEAK"
        self.vault.add_attachment(self.entry.id, "secret.key", unique_secret_marker)

        # Lecture brute du fichier .vault sur le disque dur
        with open(self.vault_path, "rb") as f:
            raw_vault_disk_bytes = f.read()

        # Le marqueur secret ne doit PAS être présent dans le fichier brut
        self.assertNotIn(unique_secret_marker, raw_vault_disk_bytes)

    def test_remove_attachment(self):
        """Vérifie la suppression propre d'une pièce jointe."""
        att = self.vault.add_attachment(self.entry.id, "doc.txt", b"Contenu confidentiel")
        self.assertIsNotNone(att)

        # Suppression
        ok = self.vault.remove_attachment(self.entry.id, att["id"])
        self.assertTrue(ok)

        # Vérification qu'il n'existe plus
        self.assertIsNone(self.vault.get_attachment(self.entry.id, att["id"]))
        entry = self.vault.get_entry(self.entry.id)
        self.assertEqual(len(entry.attachments), 0)

    def test_api_upload_download_delete(self):
        """Vérifie le cycle complet de téléversement, téléchargement et suppression via l'API Web Flask."""
        binary_content = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRFakePngSecretImage"

        # 1. Upload via multipart/form-data
        data = {
            "file": (io.BytesIO(binary_content), "carte_bancaire.png"),
        }
        res_post = self.client.post(
            f"/api/entries/{self.entry.id}/attachments",
            data=data,
            content_type="multipart/form-data",
        )
        self.assertEqual(res_post.status_code, 200)
        post_json = res_post.get_json()
        self.assertTrue(post_json["success"])
        att_id = post_json["attachment"]["id"]
        self.assertEqual(post_json["attachment"]["name"], "carte_bancaire.png")

        # 2. Vérification que le détail du compte liste la pièce jointe sans le blob base64 lourd
        res_detail = self.client.get(f"/api/entries/{self.entry.id}")
        self.assertEqual(res_detail.status_code, 200)
        detail_json = res_detail.get_json()
        attachments = detail_json["entry"]["attachments"]
        self.assertEqual(len(attachments), 1)
        self.assertEqual(attachments[0]["id"], att_id)
        self.assertNotIn("data_b64", attachments[0])

        # 3. Téléchargement déchiffré à la volée
        res_download = self.client.get(f"/api/entries/{self.entry.id}/attachments/{att_id}")
        self.assertEqual(res_download.status_code, 200)
        self.assertEqual(res_download.data, binary_content)
        self.assertIn("carte_bancaire.png", res_download.headers.get("Content-Disposition", ""))

        # 4. Suppression
        res_del = self.client.delete(f"/api/entries/{self.entry.id}/attachments/{att_id}")
        self.assertEqual(res_del.status_code, 200)

        # 5. Tentative de téléchargement après suppression (doit renvoyer 404)
        res_download_404 = self.client.get(f"/api/entries/{self.entry.id}/attachments/{att_id}")
        self.assertEqual(res_download_404.status_code, 404)

    def test_create_entry_with_password_and_file(self):
        """Vérifie la création d'un compte avec mot de passe ET fichier joint simultanés."""
        doc_bytes = b"Cl\xc3\xa9 Priv\xc3\xa9e OpenSSH id_ed25519"
        data = {
            "title": "Serveur Dédié OVH",
            "username": "root",
            "password": "RootPassword456!",
            "category": "Travail",
            "file": (io.BytesIO(doc_bytes), "id_ed25519"),
        }
        res = self.client.post("/api/entries", data=data, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        res_json = res.get_json()
        entry_id = res_json["entry"]["id"]

        entry = self.vault.get_entry(entry_id)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.title, "Serveur Dédié OVH")
        self.assertEqual(entry.password, "RootPassword456!")
        self.assertEqual(len(entry.attachments), 1)
        self.assertEqual(entry.attachments[0]["name"], "id_ed25519")

    def test_create_entry_pure_document_no_password(self):
        """Vérifie l'import direct d'un document seul sans mot de passe requis."""
        pdf_bytes = b"%PDF-Scan-Passeport-2026"
        data = {
            "title": "Mon Passeport Biométrique",
            "file": (io.BytesIO(pdf_bytes), "passeport.pdf"),
        }
        res = self.client.post("/api/entries", data=data, content_type="multipart/form-data")
        self.assertEqual(res.status_code, 200)
        res_json = res.get_json()
        entry_id = res_json["entry"]["id"]

        entry = self.vault.get_entry(entry_id)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.title, "Mon Passeport Biométrique")
        self.assertEqual(entry.category, "Documents")
        self.assertEqual(entry.password, "")
        self.assertEqual(len(entry.attachments), 1)

        # Téléchargement du document
        att_id = entry.attachments[0]["id"]
        res_dl = self.client.get(f"/api/entries/{entry_id}/attachments/{att_id}")
        self.assertEqual(res_dl.status_code, 200)
        self.assertEqual(res_dl.data, pdf_bytes)


if __name__ == "__main__":
    unittest.main()
