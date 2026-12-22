"""
Fenêtre principale et contrôleur de cycle de vie de PassGuard.
Prend en charge le verrouillage automatique en cas d'inactivité utilisateur (5 minutes).
"""

import json
import os
import customtkinter as ctk

from core.vault import Vault
from gui.auth_view import AuthView
from gui.vault_view import VaultView

INACTIVITY_TIMEOUT_MS = 5 * 60 * 1000  # 5 minutes
CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".passguard")
CONFIG_FILE = os.path.join(CONFIG_DIR, "config.json")


def load_app_config() -> dict:
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def save_app_config(cfg: dict) -> None:
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    except Exception:
        pass


class PassGuardApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("PassGuard v7.2 — Forteresse Cryptographique")
        self.geometry("1120x740")
        self.minsize(980, 640)
        self.configure(fg_color="#0d1117")

        self.app_config = load_app_config()
        last_vault = self.app_config.get("last_vault_path")

        if last_vault and os.path.exists(last_vault):
            self.default_vault_path = last_vault
        else:
            self.default_vault_path = os.path.join(CONFIG_DIR, "vault.vault")

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.current_view = None
        self.active_vault = None
        self._inactivity_timer_id = None

        # Surveillance de l'inactivité utilisateur
        self.bind_all("<Key>", self._on_user_activity)
        self.bind_all("<Button>", self._on_user_activity)
        self.bind_all("<Motion>", self._on_user_activity)

        # Gestion propre de la fermeture
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self.show_auth_view()

    def show_auth_view(self, notice: str = ""):
        self._cancel_inactivity_timer()
        if self.current_view is not None:
            self.current_view.destroy()

        self.current_view = AuthView(
            self,
            default_vault_path=self.default_vault_path,
            on_vault_unlocked=self._on_vault_unlocked,
        )
        self.current_view.grid(row=0, column=0, sticky="nsew")

        if notice and hasattr(self.current_view, "unlock_error_label"):
            self.current_view.unlock_error_label.configure(text=notice, text_color="#e67e22")

    def _on_vault_unlocked(self, vault: Vault):
        self.active_vault = vault
        # Persistance du dernier coffre et de la clé utilisés
        self.app_config["last_vault_path"] = vault.filepath
        if vault.keyfile_path:
            self.app_config["last_keyfile_path"] = vault.keyfile_path
        save_app_config(self.app_config)

        if self.current_view is not None:
            self.current_view.destroy()

        self.current_view = VaultView(
            self,
            vault=vault,
            on_lock=self._on_vault_locked,
        )
        self.current_view.grid(row=0, column=0, sticky="nsew")
        self._reset_inactivity_timer()

    def _on_vault_locked(self):
        self._cancel_inactivity_timer()
        self.active_vault = None
        self.show_auth_view()

    def _on_user_activity(self, event=None):
        if self.active_vault is not None:
            self._reset_inactivity_timer()

    def _reset_inactivity_timer(self):
        self._cancel_inactivity_timer()
        if self.active_vault is not None:
            self._inactivity_timer_id = self.after(INACTIVITY_TIMEOUT_MS, self._on_inactivity_timeout)

    def _cancel_inactivity_timer(self):
        if self._inactivity_timer_id is not None:
            self.after_cancel(self._inactivity_timer_id)
            self._inactivity_timer_id = None

    def _on_inactivity_timeout(self):
        if self.active_vault is not None:
            self.active_vault.lock()
            self.active_vault = None
            self.show_auth_view("🔒 Coffre verrouillé automatiquement après 5 minutes d'inactivité.")

    def _on_close(self):
        self._cancel_inactivity_timer()
        if self.active_vault:
            self.active_vault.lock()
        self.destroy()
