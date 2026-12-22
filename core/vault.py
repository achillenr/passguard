"""
Gestionnaire de coffre-fort (Vault) PassGuard v3.0 étendu :
Historique des mots de passe, Corbeille sécurisée (soft-delete),
Pièces jointes chiffrées (clés SSH, scans, notes) et 2FA/TOTP.
"""

from dataclasses import dataclass, asdict, field
from datetime import datetime
import json
import os
import uuid
import base64
from typing import List, Optional, Dict, Any

from core.crypto import (
    encrypt_data,
    decrypt_data,
    read_keyfile,
    AuthenticationError,
    InvalidVaultFormatError,
    ProtectedSecret,
)
from core.container import (
    DEFAULT_SLOT_SIZE,
    create_container,
    is_binary_container,
    open_container,
    update_container_slot,
)


class VaultEntry:
    def __init__(
        self,
        id: str,
        title: str,
        username: str,
        password: Any,
        url: str = "",
        notes: str = "",
        category: str = "Général",
        totp_secret: Any = "",
        created_at: str = "",
        updated_at: str = "",
        history: Optional[List[Dict[str, str]]] = None,
        attachments: Optional[List[Dict[str, Any]]] = None,
        is_deleted: bool = False,
        deleted_at: str = "",
    ):
        self.id = id
        self.title = title
        self.username = username
        self._password_obj = ProtectedSecret(password)
        self.url = url
        self.notes = notes
        self.category = category
        self._totp_obj = ProtectedSecret(totp_secret)
        self.created_at = created_at
        self.updated_at = updated_at
        self.history = history if history is not None else []
        self.attachments = attachments if attachments is not None else []
        self.is_deleted = is_deleted
        self.deleted_at = deleted_at

    @property
    def password(self) -> str:
        return self._password_obj.get_value()

    @password.setter
    def password(self, val: Any) -> None:
        self._password_obj = ProtectedSecret(val)

    @property
    def totp_secret(self) -> str:
        return self._totp_obj.get_value()

    @totp_secret.setter
    def totp_secret(self, val: Any) -> None:
        self._totp_obj = ProtectedSecret(val)

    @classmethod
    def create(
        cls,
        title: str,
        username: str,
        password: str,
        url: str = "",
        notes: str = "",
        category: str = "Général",
        totp_secret: str = "",
    ) -> "VaultEntry":
        now = datetime.now().isoformat()
        return cls(
            id=str(uuid.uuid4()),
            title=title.strip(),
            username=username.strip(),
            password=password,
            url=url.strip(),
            notes=notes.strip(),
            category=category.strip() or "Général",
            totp_secret=totp_secret.strip(),
            created_at=now,
            updated_at=now,
            history=[],
            attachments=[],
            is_deleted=False,
            deleted_at="",
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "username": self.username,
            "password": self.password,
            "url": self.url,
            "notes": self.notes,
            "category": self.category,
            "totp_secret": self.totp_secret,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "history": self.history,
            "attachments": self.attachments,
            "is_deleted": self.is_deleted,
            "deleted_at": self.deleted_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "VaultEntry":
        return cls(
            id=data.get("id", str(uuid.uuid4())),
            title=data.get("title", ""),
            username=data.get("username", ""),
            password=data.get("password", ""),
            url=data.get("url", ""),
            notes=data.get("notes", ""),
            category=data.get("category", "Général"),
            totp_secret=data.get("totp_secret", ""),
            created_at=data.get("created_at", datetime.now().isoformat()),
            updated_at=data.get("updated_at", datetime.now().isoformat()),
            history=data.get("history", []),
            attachments=data.get("attachments", []),
            is_deleted=bool(data.get("is_deleted", False)),
            deleted_at=data.get("deleted_at", ""),
        )


class Vault:
    def __init__(
        self,
        filepath: str,
        master_password: Optional[str],
        keyfile_path: Optional[str] = None,
        keyfile_bytes: Optional[bytes] = None,
    ):
        self.filepath = os.path.abspath(filepath)
        self._master_pwd_obj: Optional[ProtectedSecret] = (
            ProtectedSecret(master_password) if master_password is not None else None
        )
        self.keyfile_path: Optional[str] = os.path.abspath(keyfile_path) if keyfile_path else None
        self._keyfile_bytes: Optional[bytes] = keyfile_bytes
        self.entries: List[VaultEntry] = []
        self.is_unlocked: bool = True
        self.is_duress: bool = False
        self._duress_data: Optional[Dict[str, Any]] = None
        self._real_envelope: Optional[Dict[str, Any]] = None
        self._is_binary_container: bool = False
        self._container_bytes: Optional[bytes] = None
        self._container_slot_size: int = DEFAULT_SLOT_SIZE

    @property
    def _master_password(self) -> Optional[str]:
        return self._master_pwd_obj.get_value() if self._master_pwd_obj else None

    @_master_password.setter
    def _master_password(self, val: Optional[str]) -> None:
        self._master_pwd_obj = ProtectedSecret(val) if val is not None else None

    @property
    def active_entries(self) -> List[VaultEntry]:
        """Retourne uniquement les entrées actives (hors corbeille)."""
        return [e for e in self.entries if not e.is_deleted]

    @property
    def trash_entries(self) -> List[VaultEntry]:
        """Retourne les entrées placées dans la corbeille."""
        return [e for e in self.entries if e.is_deleted]

    @classmethod
    def create_new(
        cls,
        filepath: str,
        master_password: str,
        keyfile_path: Optional[str] = None,
        keyfile_bytes: Optional[bytes] = None,
    ) -> "Vault":
        if not master_password or len(master_password) < 12:
            raise ValueError("Le mot de passe maître doit comporter au moins 12 caractères.")

        vault = cls(filepath, master_password, keyfile_path=keyfile_path, keyfile_bytes=keyfile_bytes)
        vault.entries = []
        vault.save()
        return vault

    @classmethod
    def create_plausible_deniability_vault(
        cls,
        filepath: str,
        master_password: str,
        duress_password: Optional[str] = None,
        decoy_entries: Optional[List[VaultEntry]] = None,
        keyfile_path: Optional[str] = None,
        keyfile_bytes: Optional[bytes] = None,
        slot_size: int = DEFAULT_SLOT_SIZE,
    ) -> "Vault":
        """
        Crée un conteneur binaire à 2 slots fixes (PGV4) sans en-tête ni clé JSON "duress".
        Si aucun mot de passe de contrainte n'est fourni, le slot 1 contient de l'aléa pur CSPRNG.
        """
        if not master_password or len(master_password) < 12:
            raise ValueError("Le mot de passe maître doit comporter au moins 12 caractères.")
        if duress_password is not None:
            if len(duress_password) < 12:
                raise ValueError("Le mot de passe de contrainte doit comporter au moins 12 caractères.")
            if duress_password == master_password:
                raise ValueError("Le mot de passe de contrainte doit être différent du mot de passe maître.")

        actual_kf = keyfile_bytes
        if actual_kf is None and keyfile_path:
            actual_kf = read_keyfile(keyfile_path)

        vault = cls(filepath, master_password, keyfile_path=keyfile_path, keyfile_bytes=actual_kf)
        vault._is_binary_container = True
        vault._container_slot_size = slot_size
        vault.entries = []

        primary_bytes = json.dumps(
            {"version": 4, "entries": [], "saved_at": datetime.now().isoformat()},
            ensure_ascii=False,
        ).encode("utf-8")

        duress_bytes = None
        if duress_password is not None:
            if decoy_entries is None:
                decoy_entries = [
                    VaultEntry.create("Forum Vélo & VTT", "cycliste75", "VeloPassion2024!", category="Loisirs"),
                    VaultEntry.create("Météo France", "user@example.com", "SoleilEtPluie12!", category="Général"),
                ]
            duress_bytes = json.dumps(
                {
                    "version": 4,
                    "entries": [e.to_dict() for e in decoy_entries],
                    "saved_at": datetime.now().isoformat(),
                },
                ensure_ascii=False,
            ).encode("utf-8")

        container = create_container(
            primary_bytes=primary_bytes,
            password=master_password,
            keyfile_bytes=actual_kf,
            duress_bytes=duress_bytes,
            duress_password=duress_password,
            slot_size=slot_size,
        )
        vault._container_bytes = container

        os.makedirs(os.path.dirname(vault.filepath), exist_ok=True)
        tmp_path = f"{vault.filepath}.tmp"
        with open(tmp_path, "wb") as f:
            f.write(container)
        os.replace(tmp_path, vault.filepath)
        return vault

    @classmethod
    def open_vault(
        cls,
        filepath: str,
        master_password: str,
        keyfile_path: Optional[str] = None,
        keyfile_bytes: Optional[bytes] = None,
    ) -> "Vault":
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Le fichier de coffre '{filepath}' n'existe pas.")

        actual_keyfile_bytes = keyfile_bytes
        if actual_keyfile_bytes is None and keyfile_path:
            actual_keyfile_bytes = read_keyfile(keyfile_path)

        with open(filepath, "rb") as f:
            raw_file = f.read()

        # 0. Conteneur binaire PGV4 à déni plausible (2 slots fixes, zéro en-tête JSON)
        if is_binary_container(raw_file):
            raw_bytes, slot_index = open_container(
                raw_file, master_password, keyfile_bytes=actual_keyfile_bytes
            )
            try:
                vault_content = json.loads(raw_bytes.decode("utf-8"))
            except json.JSONDecodeError as exc:
                raise InvalidVaultFormatError("Le contenu déchiffré est corrompu.") from exc

            vault = cls(filepath, master_password, keyfile_path=keyfile_path, keyfile_bytes=actual_keyfile_bytes)
            vault._is_binary_container = True
            vault._container_bytes = raw_file
            vault._container_slot_size = len(raw_file) // 2
            vault.is_duress = slot_index == 1
            vault.entries = [
                VaultEntry.from_dict(item)
                for item in vault_content.get("entries", [])
            ]
            return vault

        try:
            envelope = json.loads(raw_file.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise InvalidVaultFormatError("Le fichier de coffre n'est pas un JSON valide.") from exc

        # 1. Tentative de déchiffrement du coffre principal (Slot 1)
        try:
            raw_bytes = decrypt_data(envelope, master_password, actual_keyfile_bytes)
            vault_content = json.loads(raw_bytes.decode("utf-8"))
            vault = cls(filepath, master_password, keyfile_path=keyfile_path, keyfile_bytes=actual_keyfile_bytes)
            vault.is_duress = False
            vault._duress_data = envelope.get("duress")
            vault.entries = [
                VaultEntry.from_dict(item)
                for item in vault_content.get("entries", [])
            ]
            return vault
        except AuthenticationError as auth_exc:
            # 2. Si le mot de passe maître échoue, tester le coffre-leurre (Slot 2 Duress)
            duress_info = envelope.get("duress")
            if duress_info and duress_info.get("enabled") and "envelope" in duress_info:
                try:
                    duress_raw = decrypt_data(duress_info["envelope"], master_password, actual_keyfile_bytes)
                    duress_content = json.loads(duress_raw.decode("utf-8"))
                    vault = cls(filepath, master_password, keyfile_path=keyfile_path, keyfile_bytes=actual_keyfile_bytes)
                    vault.is_duress = True
                    vault._real_envelope = envelope
                    vault._duress_data = duress_info
                    vault.entries = [
                        VaultEntry.from_dict(item)
                        for item in duress_content.get("entries", [])
                    ]
                    return vault
                except Exception:
                    pass
            # Ni le mot de passe réel ni le leurre ne sont valides
            raise auth_exc
        except json.JSONDecodeError as exc:
            raise InvalidVaultFormatError("Le contenu déchiffré est corrompu.") from exc

    def save(self) -> None:
        if not self.is_unlocked or self._master_password is None:
            raise RuntimeError("Impossible de sauvegarder : le coffre est verrouillé.")

        actual_keyfile_bytes = self._keyfile_bytes
        if actual_keyfile_bytes is None and self.keyfile_path:
            actual_keyfile_bytes = read_keyfile(self.keyfile_path)

        payload_obj = {
            "version": 4,
            "entries": [entry.to_dict() for entry in self.entries],
            "saved_at": datetime.now().isoformat(),
        }
        json_bytes = json.dumps(payload_obj, ensure_ascii=False, indent=2).encode("utf-8")

        if self._is_binary_container:
            if self._container_bytes is None:
                if os.path.exists(self.filepath):
                    with open(self.filepath, "rb") as f:
                        self._container_bytes = f.read()
                else:
                    self._container_bytes = create_container(
                        json_bytes,
                        self._master_password,
                        keyfile_bytes=actual_keyfile_bytes,
                        slot_size=self._container_slot_size,
                    )
            slot_idx = 1 if self.is_duress else 0
            updated = update_container_slot(
                self._container_bytes,
                slot_idx,
                json_bytes,
                self._master_password,
                keyfile_bytes=actual_keyfile_bytes,
            )
            self._container_bytes = updated
            os.makedirs(os.path.dirname(self.filepath), exist_ok=True)
            temp_filepath = f"{self.filepath}.tmp"
            with open(temp_filepath, "wb") as f:
                f.write(updated)
            os.replace(temp_filepath, self.filepath)
            try:
                from core.backup import create_vault_backup
                create_vault_backup(self.filepath)
            except Exception:
                pass
            return

        if self.is_duress:
            # Mode leurre : chiffrer uniquement le slot leurre et laisser le slot 1 intact
            duress_sub_envelope = encrypt_data(json_bytes, self._master_password, actual_keyfile_bytes)
            base_envelope = self._real_envelope
            if not base_envelope and os.path.exists(self.filepath):
                try:
                    with open(self.filepath, "r", encoding="utf-8") as f:
                        base_envelope = json.load(f)
                except Exception:
                    pass
            if not base_envelope:
                base_envelope = {}

            base_envelope["duress"] = {
                "enabled": True,
                "envelope": duress_sub_envelope,
                "updated_at": datetime.now().isoformat(),
            }
            final_envelope = base_envelope
        else:
            # Mode normal : chiffrer le slot 1 et conserver le leurre s'il est configuré
            final_envelope = encrypt_data(json_bytes, self._master_password, actual_keyfile_bytes)
            if self._duress_data:
                final_envelope["duress"] = self._duress_data

        os.makedirs(os.path.dirname(self.filepath), exist_ok=True)

        temp_filepath = f"{self.filepath}.tmp"
        with open(temp_filepath, "w", encoding="utf-8") as f:
            json.dump(final_envelope, f, indent=2)

        os.replace(temp_filepath, self.filepath)

        # Sauvegarde automatique versionnée
        try:
            from core.backup import create_vault_backup
            create_vault_backup(self.filepath)
        except Exception:
            pass

    def add_entry(self, entry: VaultEntry) -> None:
        self.entries.append(entry)
        self.save()

    def update_entry(
        self,
        entry_id: str,
        title: str,
        username: str,
        password: str,
        url: str = "",
        notes: str = "",
        category: str = "Général",
        totp_secret: str = "",
    ) -> bool:
        for entry in self.entries:
            if entry.id == entry_id:
                # Historique : Si le mot de passe change, archiver l'ancien
                if entry.password and entry.password != password:
                    if not hasattr(entry, "history") or entry.history is None:
                        entry.history = []
                    entry.history.append({
                        "password": entry.password,
                        "changed_at": datetime.now().isoformat(),
                    })
                    # Conserver au maximum 5 anciens mots de passe
                    if len(entry.history) > 5:
                        entry.history = entry.history[-5:]

                entry.title = title.strip()
                entry.username = username.strip()
                entry.password = password
                entry.url = url.strip()
                entry.notes = notes.strip()
                entry.category = category.strip() or "Général"
                entry.totp_secret = totp_secret.strip()
                entry.updated_at = datetime.now().isoformat()
                self.save()
                return True
        return False

    def soft_delete_entry(self, entry_id: str) -> bool:
        """Déplace un compte vers la corbeille au lieu de le détruire immédiatement."""
        for entry in self.entries:
            if entry.id == entry_id:
                entry.is_deleted = True
                entry.deleted_at = datetime.now().isoformat()
                self.save()
                return True
        return False

    def restore_entry(self, entry_id: str) -> bool:
        """Restaure un compte depuis la corbeille."""
        for entry in self.entries:
            if entry.id == entry_id:
                entry.is_deleted = False
                entry.deleted_at = ""
                entry.updated_at = datetime.now().isoformat()
                self.save()
                return True
        return False

    def delete_entry(self, entry_id: str) -> bool:
        """Supprime définitivement une entrée du coffre."""
        original_count = len(self.entries)
        self.entries = [e for e in self.entries if e.id != entry_id]
        if len(self.entries) < original_count:
            self.save()
            return True
        return False

    def empty_trash(self) -> int:
        """Supprime définitivement tous les comptes se trouvant dans la corbeille."""
        trash_count = len(self.trash_entries)
        self.entries = [e for e in self.entries if not e.is_deleted]
        if trash_count > 0:
            self.save()
        return trash_count

    def add_attachment(
        self,
        entry_id: str,
        filename: str,
        data_bytes: bytes,
        mime_type: str = "",
    ) -> Optional[Dict[str, Any]]:
        """Ajoute une pièce jointe binaire chiffrée (scan, clé SSH, certificat) à un compte."""
        entry = self.get_entry(entry_id)
        if not entry:
            return None
        if not hasattr(entry, "attachments") or entry.attachments is None:
            entry.attachments = []

        safe_name = os.path.basename(filename) or "piece_jointe.bin"
        if not mime_type:
            import mimetypes
            mime_type = mimetypes.guess_type(safe_name)[0] or "application/octet-stream"

        b64_data = base64.b64encode(data_bytes).decode("ascii")
        att = {
            "id": str(uuid.uuid4()),
            "name": safe_name,
            "size": len(data_bytes),
            "mime_type": mime_type,
            "data_b64": b64_data,
            "added_at": datetime.now().isoformat(),
        }
        entry.attachments.append(att)
        self.save()
        return att

    def get_attachment(self, entry_id: str, attachment_id: str) -> Optional[Dict[str, Any]]:
        """Récupère une pièce jointe spécifique (métadonnées + contenu binaire décodé)."""
        entry = self.get_entry(entry_id)
        if not entry or not hasattr(entry, "attachments") or not entry.attachments:
            return None
        for a in entry.attachments:
            if a.get("id") == attachment_id:
                try:
                    data = base64.b64decode(a.get("data_b64", ""))
                    return {
                        "id": a.get("id"),
                        "name": a.get("name"),
                        "size": a.get("size", len(data)),
                        "mime_type": a.get("mime_type") or "application/octet-stream",
                        "data": data,
                        "added_at": a.get("added_at"),
                    }
                except Exception:
                    return None
        return None

    def remove_attachment(self, entry_id: str, attachment_id: str) -> bool:
        """Supprime une pièce jointe d'un compte."""
        entry = self.get_entry(entry_id)
        if not entry or not hasattr(entry, "attachments"):
            return False
        orig_len = len(entry.attachments)
        entry.attachments = [a for a in entry.attachments if a.get("id") != attachment_id]
        if len(entry.attachments) < orig_len:
            self.save()
            return True
        return False

    def get_entry(self, entry_id: str) -> Optional[VaultEntry]:
        for entry in self.entries:
            if entry.id == entry_id:
                return entry
        return None

    def search(self, query: str, include_trash: bool = False) -> List[VaultEntry]:
        pool = self.entries if include_trash else self.active_entries
        if not query:
            return list(pool)
        q = query.lower()
        return [
            e for e in pool
            if q in e.title.lower()
            or q in e.username.lower()
            or q in e.url.lower()
            or q in e.notes.lower()
            or q in e.category.lower()
        ]

    def change_master_password(
        self,
        new_password: str,
        new_keyfile_path: Optional[str] = None,
        clear_keyfile: bool = False,
        new_keyfile_bytes: Optional[bytes] = None,
    ) -> None:
        if not new_password or len(new_password) < 12:
            raise ValueError("Le nouveau mot de passe maître doit comporter au moins 12 caractères.")

        self._master_password = new_password
        if clear_keyfile:
            self.keyfile_path = None
            self._keyfile_bytes = None
        elif new_keyfile_bytes is not None:
            self._keyfile_bytes = new_keyfile_bytes
            self.keyfile_path = None
        elif new_keyfile_path:
            self.keyfile_path = os.path.abspath(new_keyfile_path)
            self._keyfile_bytes = None

        self.save()

    def lock(self) -> None:
        if self._master_pwd_obj is not None:
            self._master_pwd_obj.wipe()
            self._master_pwd_obj = None
        self._keyfile_bytes = None
        for entry in self.entries:
            if getattr(entry, "_password_obj", None) is not None:
                entry._password_obj.wipe()
            if getattr(entry, "_totp_obj", None) is not None:
                entry._totp_obj.wipe()
        self.entries.clear()
        self.is_unlocked = False
        self.is_duress = False
        self._duress_data = None
        self._real_envelope = None
        self._container_bytes = None

    def setup_duress_vault(
        self,
        duress_password: str,
        decoy_entries: Optional[List[VaultEntry]] = None,
    ) -> None:
        """Configure un coffre-leurre chiffré avec un mot de passe sous contrainte."""
        if self.is_duress:
            raise RuntimeError("Impossible de configurer un leurre depuis le mode contrainte.")
        if not duress_password or len(duress_password) < 12:
            raise ValueError("Le mot de passe de contrainte doit comporter au moins 12 caractères.")
        if duress_password == self._master_password:
            raise ValueError("Le mot de passe de contrainte doit être différent du mot de passe maître.")

        actual_keyfile_bytes = self._keyfile_bytes
        if actual_keyfile_bytes is None and self.keyfile_path:
            actual_keyfile_bytes = read_keyfile(self.keyfile_path)

        if decoy_entries is None:
            decoy_entries = [
                VaultEntry.create("Forum Vélo & VTT", "cycliste75", "VeloPassion2024!", category="Loisirs"),
                VaultEntry.create("Météo France", "user@example.com", "SoleilEtPluie12!", category="Général"),
                VaultEntry.create("Newsletter Tech", "newsletter@example.com", "TechNewsPass99!", category="News"),
            ]

        duress_payload = {
            "version": 4,
            "is_decoy": True,
            "entries": [e.to_dict() for e in decoy_entries],
            "created_at": datetime.now().isoformat(),
        }
        json_bytes = json.dumps(duress_payload, ensure_ascii=False, indent=2).encode("utf-8")
        duress_envelope = encrypt_data(json_bytes, duress_password, actual_keyfile_bytes)

        self._duress_data = {
            "enabled": True,
            "envelope": duress_envelope,
            "created_at": datetime.now().isoformat(),
        }
        self.save()

    def disable_duress_vault(self) -> None:
        """Désactive et supprime le coffre-leurre."""
        if self.is_duress:
            raise RuntimeError("Impossible de désactiver le leurre depuis le mode contrainte.")
        self._duress_data = None
        self.save()

    def is_duress_enabled(self) -> bool:
        """Indique si un coffre-leurre est configuré."""
        return bool(self._duress_data and self._duress_data.get("enabled"))
