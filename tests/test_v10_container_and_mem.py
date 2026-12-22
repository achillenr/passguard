"""
Tests unitaires pour :
1. Mémoire sécurisée (SecureBuffer : tampon C mutable, ctypes.memset, context manager).
2. Conteneur binaire à déni plausible (PGV4 : 2 slots fixes, zéro en-tête JSON, zéro clé "duress").
3. Intégration transparente dans Vault (create_plausible_deniability_vault / open_vault / save).
"""

import os
import shutil
import tempfile
import unittest

from core.container import (
    create_container,
    is_binary_container,
    open_container,
    update_container_slot,
)
from core.crypto import AuthenticationError, ProtectedSecret
from core.secure_mem import SecureBuffer
from core.vault import Vault, VaultEntry


class TestV10ContainerAndSecureMem(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.master_pwd = "PlausibleMasterPwd2026!$"
        self.duress_pwd = "PlausibleDuressPwd2026!$"
        self.keyfile = os.urandom(256)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    # -------------------------------------------------------------
    # 1. SECURE BUFFER (ctypes + VirtualLock / mlock + memset)
    # -------------------------------------------------------------
    def test_secure_buffer_lifecycle_and_wipe(self):
        secret = b"SuperSecretMasterKeyBytes_32Byte"
        buf = SecureBuffer(secret)
        self.assertEqual(buf.read_bytes(), secret)
        self.assertEqual(len(buf), len(secret))
        self.assertNotIn("SuperSecret", repr(buf))

        buf.wipe()
        self.assertTrue(buf.is_wiped)
        self.assertEqual(buf.read_bytes(), b"")
        self.assertEqual(len(buf), 0)

    def test_secure_buffer_context_manager(self):
        with SecureBuffer(b"TemporarySecret") as buf:
            self.assertEqual(buf.read_bytes(), b"TemporarySecret")
        self.assertTrue(buf.is_wiped)
        self.assertEqual(buf.read_bytes(), b"")

    def test_protected_secret_uses_secure_buffer(self):
        ps = ProtectedSecret("MySensitiveToken2026!")
        self.assertIsInstance(ps._key_buf, SecureBuffer)
        self.assertEqual(ps.get_value(), "MySensitiveToken2026!")
        ps.wipe()
        self.assertEqual(ps.get_value(), "")
        self.assertIsNone(ps._key_buf)

    # -------------------------------------------------------------
    # 2. CONTENEUR BINAIRE PGV4 (DÉNI PLAUSIBLE SUR DISQUE)
    # -------------------------------------------------------------
    def test_container_has_no_header_and_indistinguishable_slots(self):
        """Deux conteneurs (avec et sans leurre) ont exactement la même taille et aucun marqueur JSON."""
        slot_sz = 8192
        c_single = create_container(
            b"real-data",
            self.master_pwd,
            slot_size=slot_sz,
            time_cost=1,
            memory_cost=8192,
            parallelism=1,
        )
        c_dual = create_container(
            b"real-data",
            self.master_pwd,
            duress_bytes=b"decoy-data",
            duress_password=self.duress_pwd,
            slot_size=slot_sz,
            time_cost=1,
            memory_cost=8192,
            parallelism=1,
        )

        self.assertEqual(len(c_single), 2 * slot_sz)
        self.assertEqual(len(c_dual), 2 * slot_sz)
        self.assertTrue(is_binary_container(c_single))
        self.assertTrue(is_binary_container(c_dual))
        self.assertNotIn(b"duress", c_dual.lower())
        self.assertNotIn(b"passguard", c_dual.lower())
        self.assertNotIn(b"real-data", c_dual)
        self.assertNotIn(b"decoy-data", c_dual)

        # Ouverture slot 0 et slot 1
        data0, idx0 = open_container(c_dual, self.master_pwd, time_cost=1, memory_cost=8192, parallelism=1)
        self.assertEqual((data0, idx0), (b"real-data", 0))

        data1, idx1 = open_container(c_dual, self.duress_pwd, time_cost=1, memory_cost=8192, parallelism=1)
        self.assertEqual((data1, idx1), (b"decoy-data", 1))

        # Mauvais mot de passe -> AuthenticationError
        with self.assertRaises(AuthenticationError):
            open_container(c_dual, "WrongPassword123!", time_cost=1, memory_cost=8192, parallelism=1)

    def test_container_slot_swap_fails(self):
        """L'échange physique des slots 0 et 1 est détecté grâce à l'AAD liée à slot_index."""
        slot_sz = 8192
        c = create_container(
            b"slot0-secret",
            self.master_pwd,
            duress_bytes=b"slot1-secret",
            duress_password=self.duress_pwd,
            slot_size=slot_sz,
            time_cost=1,
            memory_cost=8192,
            parallelism=1,
        )
        swapped = c[slot_sz:] + c[:slot_sz]
        with self.assertRaises(AuthenticationError):
            open_container(swapped, self.master_pwd, time_cost=1, memory_cost=8192, parallelism=1)

    def test_container_update_preserves_other_slot(self):
        """Mettre à jour le slot 0 ne modifie aucun octet du slot 1."""
        slot_sz = 8192
        c = create_container(
            b"v1",
            self.master_pwd,
            duress_bytes=b"decoy",
            duress_password=self.duress_pwd,
            slot_size=slot_sz,
            time_cost=1,
            memory_cost=8192,
            parallelism=1,
        )
        updated = update_container_slot(
            c, 0, b"v2-updated", self.master_pwd, time_cost=1, memory_cost=8192, parallelism=1
        )
        self.assertEqual(updated[slot_sz:], c[slot_sz:])
        data0, idx0 = open_container(updated, self.master_pwd, time_cost=1, memory_cost=8192, parallelism=1)
        self.assertEqual((data0, idx0), (b"v2-updated", 0))

    # -------------------------------------------------------------
    # 3. INTÉGRATION DANS VAULT
    # -------------------------------------------------------------
    def test_vault_plausible_deniability_roundtrip(self):
        """Vérifie création, réouverture normale/leurre et isolation sur disque d'un coffre PGV4."""
        vp = os.path.join(self.test_dir, "pd.vault")
        vault = Vault.create_plausible_deniability_vault(
            vp,
            self.master_pwd,
            duress_password=self.duress_pwd,
            keyfile_bytes=self.keyfile,
            slot_size=16384,
        )
        vault.add_entry(VaultEntry.create("BanqueReelle", "alice", "SecretBanque999!"))

        with open(vp, "rb") as f:
            raw = f.read()
        self.assertEqual(len(raw), 32768)
        self.assertTrue(is_binary_container(raw))
        self.assertNotIn(b"duress", raw.lower())
        self.assertNotIn(b"BanqueReelle", raw)

        # Ouverture réelle
        real = Vault.open_vault(vp, self.master_pwd, keyfile_bytes=self.keyfile)
        self.assertFalse(real.is_duress)
        self.assertEqual(real.entries[0].title, "BanqueReelle")

        # Ouverture sous contrainte (slot 1)
        decoy = Vault.open_vault(vp, self.duress_pwd, keyfile_bytes=self.keyfile)
        self.assertTrue(decoy.is_duress)
        self.assertNotIn("BanqueReelle", [e.title for e in decoy.entries])

        # Modification du leurre n'affecte pas le slot 0
        decoy.add_entry(VaultEntry.create("FauxCompte", "bob", "FakePass2026!"))
        recheck = Vault.open_vault(vp, self.master_pwd, keyfile_bytes=self.keyfile)
        self.assertEqual([e.title for e in recheck.entries], ["BanqueReelle"])


if __name__ == "__main__":
    unittest.main()
