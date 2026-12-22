"""
Tests unitaires de sécurité (Audit v8) :
1. Authentification par jeton/cookie sur toutes les routes API sensibles.
2. CORS strict (pas de wildcard '*'), rejet des origines externes.
3. En-têtes de sécurité HTTP (CSP, X-Frame-Options, nosniff, Cache-Control: no-store).
4. Minimisation de /api/status et absence de fuite du mode Duress.
5. Protection rate-limit / verrouillage anti-bruteforce sur /api/unlock.
6. Verrouillage automatique par inactivité.
7. Échappement XSS dans core/emergency.py.
8. Isolation par instance et effacement wipe() de ProtectedSecret.
9. Politique de mot de passe maître (>= 12 caractères).
"""

import os
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch

from core.crypto import ProtectedSecret
from core.emergency import generate_emergency_kit_html
from core.vault import Vault, VaultEntry
import web.server as ws


class TestV8SecurityAudit(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.vault_path = os.path.join(self.test_dir, "audit.vault")
        self.master_pwd = "AuditStrongMasterPassword2026!"
        self.duress_pwd = "AuditDuressPassword2026!"
        self.vault = Vault.create_new(self.vault_path, self.master_pwd)
        self.vault.add_entry(VaultEntry.create("CompteReel", "alice", "ReelSecret123!"))

        ws.app.config["TESTING"] = True
        self.client = ws.app.test_client()
        ws.force_lock_vault()
        ws._failed_unlocks.clear()
        ws._last_activity_ts = time.monotonic()

    def tearDown(self):
        ws.force_lock_vault()
        ws._failed_unlocks.clear()
        ws._last_activity_ts = time.monotonic()
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_protected_endpoints_require_session(self):
        """Sans session valide, les endpoints sensibles doivent renvoyer 401/403."""
        # Coffre verrouillé -> 403
        self.assertEqual(self.client.get("/api/entries").status_code, 403)
        self.assertEqual(self.client.get("/api/emergency_kit").status_code, 403)

        # Coffre déverrouillé en mémoire mais appel sans jeton -> 401
        ws.active_vault = self.vault
        ws._last_activity_ts = time.monotonic()
        self.assertEqual(self.client.get("/api/entries").status_code, 401)
        self.assertEqual(self.client.get("/api/emergency_kit").status_code, 401)
        self.assertEqual(self.client.post("/api/trash/empty").status_code, 401)
        self.assertEqual(self.client.post("/api/lock").status_code, 401)

    def test_unlock_issues_httponly_cookie_and_token_revoked_on_lock(self):
        """Vérifie le cycle complet unlock -> cookie HttpOnly/SameSite -> lock -> révocation."""
        with patch("web.server.get_target_vault_info", return_value=(self.vault_path, None, False, False)):
            res = self.client.post("/api/unlock", json={"password": self.master_pwd})
            self.assertEqual(res.status_code, 200)
            body = res.get_json()
            token = body.get("session_token")
            self.assertTrue(token)

            set_cookie = res.headers.get("Set-Cookie", "")
            self.assertIn("HttpOnly", set_cookie)
            self.assertIn("SameSite=Strict", set_cookie)

            # Accès autorisé avec le jeton
            res_entries = self.client.get("/api/entries", headers={"Authorization": f"Bearer {token}"})
            self.assertEqual(res_entries.status_code, 200)

            # Verrouillage révoque immédiatement la session
            res_lock = self.client.post("/api/lock", headers={"Authorization": f"Bearer {token}"})
            self.assertEqual(res_lock.status_code, 200)
            self.assertEqual(
                self.client.get("/api/entries", headers={"Authorization": f"Bearer {token}"}).status_code,
                403,
            )

    def test_security_headers_and_strict_cors(self):
        """Vérifie les en-têtes HTTP de sécurité et le rejet CORS des origines externes."""
        res = self.client.get("/api/status", headers={"Origin": "https://attacker.example"})
        self.assertEqual(res.status_code, 200)
        self.assertIsNone(res.headers.get("Access-Control-Allow-Origin"))
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(res.headers.get("Referrer-Policy"), "no-referrer")
        self.assertIn("no-store", res.headers.get("Cache-Control", ""))
        self.assertIn("frame-ancestors 'none'", res.headers.get("Content-Security-Policy", ""))

        # Origine extension navigateur autorisée
        res_ext = self.client.get("/api/status", headers={"Origin": "chrome-extension://abcdef"})
        self.assertEqual(res_ext.headers.get("Access-Control-Allow-Origin"), "chrome-extension://abcdef")
        self.assertEqual(res_ext.headers.get("Vary"), "Origin")

    def test_status_minimized_and_duress_not_leaked(self):
        """Vérifie que /api/status et /api/duress/status ne divulguent pas le mode contrainte."""
        self.vault.setup_duress_vault(self.duress_pwd)
        duress_vault = Vault.open_vault(self.vault_path, self.duress_pwd)
        self.assertTrue(duress_vault.is_duress)

        ws.active_vault = duress_vault
        token = ws.create_session_token()

        # /api/status public ne doit exposer ni chemin, ni IP, ni duress
        st = self.client.get("/api/status").get_json()
        for forbidden in ("vault_path", "server_keyfile_path", "local_ip", "is_duress", "duress_enabled", "entry_count"):
            self.assertNotIn(forbidden, st)

        # /api/duress/status ne doit pas trahir qu'on est sous contrainte
        ds = self.client.get("/api/duress/status", headers={"Authorization": f"Bearer {token}"}).get_json()
        self.assertEqual(ds, {"enabled": False})

    def test_unlock_rate_limiting(self):
        """Vérifie le blocage HTTP 429 après MAX_FAILED_UNLOCKS échecs."""
        with patch("web.server.get_target_vault_info", return_value=(self.vault_path, None, False, False)):
            for _ in range(ws.MAX_FAILED_UNLOCKS):
                r = self.client.post("/api/unlock", json={"password": "WrongPassword123!"})
                self.assertEqual(r.status_code, 401)
            blocked = self.client.post("/api/unlock", json={"password": "WrongPassword123!"})
            self.assertEqual(blocked.status_code, 429)

    def test_idle_timeout_auto_locks(self):
        """Vérifie que le coffre se verrouille automatiquement après inactivité."""
        ws.active_vault = self.vault
        ws.create_session_token()
        ws._last_activity_ts = time.monotonic() - (ws.IDLE_TIMEOUT_SECONDS + 5)

        self.assertFalse(ws.check_idle_timeout())
        self.assertIsNone(ws.active_vault)
        self.assertEqual(len(ws.active_sessions), 0)

    def test_emergency_kit_escapes_html_xss(self):
        """Vérifie l'échappement HTML des noms/chemins de coffre dans la fiche de secours."""
        xss_path = os.path.join(self.test_dir, "<img src=x onerror=alert(1)>.vault")
        html = generate_emergency_kit_html(vault_path=xss_path, keyfile_bytes=None)
        self.assertNotIn("<img src=x onerror=alert(1)>", html)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html)

    def test_protected_secret_per_instance_key_and_wipe(self):
        """Vérifie que chaque ProtectedSecret a sa propre clé et que wipe() efface l'accès."""
        s1 = ProtectedSecret("SecretUn123!")
        s2 = ProtectedSecret("SecretDeux456!")
        self.assertNotEqual(s1._key, s2._key)
        self.assertEqual(s1.get_value(), "SecretUn123!")

        s1.wipe()
        self.assertEqual(s1.get_value(), "")
        self.assertIsNone(s1._key)

    def test_master_password_minimum_length_12(self):
        """Vérifie que Vault.create_new impose au moins 12 caractères."""
        short_path = os.path.join(self.test_dir, "short.vault")
        with self.assertRaises(ValueError):
            Vault.create_new(short_path, "Short123!")


if __name__ == "__main__":
    unittest.main()
