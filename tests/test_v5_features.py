"""
Tests unitaires pour les fonctionnalités avancées de PassGuard v5.0 :
1. Générateur SSL/TLS local (certificats auto-signés avec SANs).
2. Coffre-Leurre & Déni Plausible (Duress Decoy Vault, isolation cryptographique Slot 1 / Slot 2).
3. Endpoints API Web REST (Duress, CORS, HTTPS detection).
4. Extension Navigateur Manifest v3 (fichiers, intégrité du manifest et des icônes).
"""

import json
import os
import shutil
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from core.vault import Vault, VaultEntry
from core.crypto import AuthenticationError
from core.ssl_helper import generate_self_signed_cert, ensure_ssl_certificates
import web.server as server_mod


class TestV5Features(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.vault_path = os.path.join(self.test_dir, "test_v5.vault")
        self.master_pwd = "MonVraiMotDePasseMaitre2026!"
        self.duress_pwd = "MotDePasseSousContrainte99!"
        self.keyfile_bytes = os.urandom(256)

        # Création d'un coffre réel avec entrées sensibles
        self.vault = Vault.create_new(
            self.vault_path,
            self.master_pwd,
            keyfile_bytes=self.keyfile_bytes,
        )
        self.vault.add_entry(VaultEntry.create("Banque Principale", "demo.banque", "SecretBancaire123$", category="Finance"))
        self.vault.add_entry(VaultEntry.create("Compte Crypto", "0xCryptoOwner", "PrivateSeedPhrase999!", category="Finance"))

        server_mod.app.config["TESTING"] = True
        self.client = server_mod.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)
        server_mod.active_vault = None

    # -------------------------------------------------------------
    # 1. TESTS SSL / TLS (Option 1)
    # -------------------------------------------------------------
    def test_ssl_certificate_generation(self):
        """Vérifie la génération autonome d'un certificat X.509 auto-signé avec SANs."""
        cert_path = os.path.join(self.test_dir, "cert.pem")
        key_path = os.path.join(self.test_dir, "key.pem")

        generate_self_signed_cert(
            cert_path,
            key_path,
            local_ips=["192.168.1.50"],
            valid_days=30,
        )

        self.assertTrue(os.path.exists(cert_path))
        self.assertTrue(os.path.exists(key_path))
        self.assertGreater(os.path.getsize(cert_path), 500)
        self.assertGreater(os.path.getsize(key_path), 200)  # Clé privée ECDSA P-384 PKCS8 PEM (~306 octets)

        # Chargement et validation cryptographique du certificat
        with open(cert_path, "rb") as f:
            cert_data = f.read()
            cert = x509.load_pem_x509_certificate(cert_data)

        # Vérification des SANs
        san_ext = cert.extensions.get_extension_for_oid(x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san_values = [str(x) for x in san_ext.value]
        self.assertTrue(any("localhost" in s for s in san_values))
        self.assertTrue(any("127.0.0.1" in s for s in san_values))
        self.assertTrue(any("192.168.1.50" in s for s in san_values))

        # Chargement de la clé privée
        with open(key_path, "rb") as f:
            key_data = f.read()
            priv_key = serialization.load_pem_private_key(key_data, password=None)
            self.assertIsNotNone(priv_key)

    def test_ensure_ssl_certificates(self):
        """Vérifie que ensure_ssl_certificates réutilise ou crée les certificats sans erreur."""
        certs_dir = os.path.join(self.test_dir, "certs")
        c1, k1 = ensure_ssl_certificates(certs_dir=certs_dir, extra_ip="10.0.0.5")
        self.assertTrue(os.path.exists(c1))
        self.assertTrue(os.path.exists(k1))

        # Second appel : réutilise les certificats existants
        c2, k2 = ensure_ssl_certificates(certs_dir=certs_dir)
        self.assertEqual(c1, c2)
        self.assertEqual(k1, k2)

    # -------------------------------------------------------------
    # 2. TESTS COFFRE-LEURRE & DÉNI PLAUSIBLE (Option 4)
    # -------------------------------------------------------------
    def test_duress_vault_setup_and_isolation(self):
        """
        Vérifie la configuration du leurre, l'ouverture avec mot de passe réel
        vs mot de passe de contrainte, et l'étanchéité totale des données.
        """
        self.assertFalse(self.vault.is_duress_enabled())

        # 1. Configuration du coffre-leurre
        self.vault.setup_duress_vault(self.duress_pwd)
        self.assertTrue(self.vault.is_duress_enabled())

        # 2. Déverrouillage avec le mot de passe réel
        real_vault = Vault.open_vault(
            self.vault_path,
            self.master_pwd,
            keyfile_bytes=self.keyfile_bytes,
        )
        self.assertFalse(real_vault.is_duress)
        self.assertEqual(len(real_vault.entries), 2)
        titles = [e.title for e in real_vault.entries]
        self.assertIn("Banque Principale", titles)
        self.assertIn("Compte Crypto", titles)

        # 3. Déverrouillage avec le mot de passe de contrainte (Duress)
        duress_vault = Vault.open_vault(
            self.vault_path,
            self.duress_pwd,
            keyfile_bytes=self.keyfile_bytes,
        )
        self.assertTrue(duress_vault.is_duress)
        # Ne doit contenir AUCUNE des entrées réelles !
        duress_titles = [e.title for e in duress_vault.entries]
        self.assertNotIn("Banque Principale", duress_titles)
        self.assertNotIn("Compte Crypto", duress_titles)
        self.assertGreater(len(duress_vault.entries), 0)  # Contient les comptes leurres crédibles

        # 4. Modification en mode contrainte : n'affecte PAS le coffre réel
        duress_vault.add_entry(VaultEntry.create("Faux Compte Facebook", "fake_user", "FakePass123!"))
        duress_vault.save()

        # Ré-ouverture normale : les données réelles sont intactes
        recheck_real = Vault.open_vault(
            self.vault_path,
            self.master_pwd,
            keyfile_bytes=self.keyfile_bytes,
        )
        self.assertFalse(recheck_real.is_duress)
        self.assertEqual(len(recheck_real.entries), 2)
        self.assertNotIn("Faux Compte Facebook", [e.title for e in recheck_real.entries])

        # 5. Tentative avec un mauvais mot de passe
        with self.assertRaises(AuthenticationError):
            Vault.open_vault(
                self.vault_path,
                "MauvaisMotDePasseTotalementInvalide!",
                keyfile_bytes=self.keyfile_bytes,
            )

    def test_duress_vault_disable(self):
        """Vérifie la désactivation du coffre-leurre."""
        self.vault.setup_duress_vault(self.duress_pwd)
        self.assertTrue(self.vault.is_duress_enabled())

        self.vault.disable_duress_vault()
        self.assertFalse(self.vault.is_duress_enabled())

        # Le mot de passe de contrainte doit désormais être rejeté
        with self.assertRaises(AuthenticationError):
            Vault.open_vault(
                self.vault_path,
                self.duress_pwd,
                keyfile_bytes=self.keyfile_bytes,
            )

    # -------------------------------------------------------------
    # 3. TESTS API REST (Duress, CORS, Status)
    # -------------------------------------------------------------
    def test_api_duress_endpoints(self):
        """Vérifie les endpoints REST /api/duress/status et /api/duress/setup (avec session)."""
        server_mod.active_vault = self.vault
        token = server_mod.create_session_token()
        headers = {"Authorization": f"Bearer {token}"}

        # Statut initial (ne divulgue jamais is_duress_active)
        res = self.client.get("/api/duress/status", headers=headers)
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertFalse(data["enabled"])
        self.assertNotIn("is_duress_active", data)

        # Configuration via API
        res = self.client.post(
            "/api/duress/setup",
            json={"password": "MonLeurrePassword123!"},
            headers=headers,
        )
        self.assertEqual(res.status_code, 200)
        self.assertTrue(self.vault.is_duress_enabled())

        # Statut après config
        res = self.client.get("/api/duress/status", headers=headers)
        data = res.get_json()
        self.assertTrue(data["enabled"])

        # Désactivation via API
        res = self.client.post(
            "/api/duress/setup",
            json={"action": "disable"},
            headers=headers,
        )
        self.assertEqual(res.status_code, 200)
        self.assertFalse(self.vault.is_duress_enabled())

    def test_cors_headers_and_options_preflight(self):
        """Vérifie que CORS est strict (pas de wildcard '*') et refuse les origines externes."""
        # Origine externe malveillante -> refusée en preflight
        res_evil = self.client.options("/api/entries", headers={"Origin": "https://evil.example"})
        self.assertEqual(res_evil.status_code, 403)
        self.assertIsNone(res_evil.headers.get("Access-Control-Allow-Origin"))

        # Origine locale autorisée -> écho exact sans wildcard '*'
        res_local = self.client.options("/api/entries", headers={"Origin": "http://127.0.0.1:5000"})
        self.assertIn(res_local.status_code, (200, 204))
        self.assertEqual(res_local.headers.get("Access-Control-Allow-Origin"), "http://127.0.0.1:5000")

        res_get = self.client.get("/api/status", headers={"Origin": "https://evil.example"})
        self.assertIsNone(res_get.headers.get("Access-Control-Allow-Origin"))

    # -------------------------------------------------------------
    # 4. TESTS EXTENSION NAVIGATEUR (Option 3)
    # -------------------------------------------------------------
    def test_browser_extension_integrity(self):
        """Vérifie la validité des fichiers de l'extension Manifest v3."""
        ext_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "extension")
        self.assertTrue(os.path.exists(ext_dir))

        # Manifest
        manifest_path = os.path.join(ext_dir, "manifest.json")
        self.assertTrue(os.path.exists(manifest_path))
        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)

        self.assertEqual(manifest.get("manifest_version"), 3)
        self.assertEqual(manifest.get("name"), "PassGuard — Remplissage Sécurisé")
        self.assertIn("activeTab", manifest.get("permissions", []))
        self.assertIn("alarms", manifest.get("permissions", []))

        # Scripts
        self.assertTrue(os.path.exists(os.path.join(ext_dir, "popup", "popup.html")))
        self.assertTrue(os.path.exists(os.path.join(ext_dir, "popup", "popup.js")))
        self.assertTrue(os.path.exists(os.path.join(ext_dir, "scripts", "content.js")))
        self.assertTrue(os.path.exists(os.path.join(ext_dir, "scripts", "background.js")))

        # Icônes PNG (vérification des octets magiques PNG)
        for icon_name in ["icon16.png", "icon48.png", "icon128.png"]:
            icon_path = os.path.join(ext_dir, "icons", icon_name)
            self.assertTrue(os.path.exists(icon_path))
            with open(icon_path, "rb") as f:
                header = f.read(8)
                self.assertEqual(header, b"\x89PNG\r\n\x1a\n", f"Format PNG invalide pour {icon_name}")


if __name__ == "__main__":
    unittest.main()
