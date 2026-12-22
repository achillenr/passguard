"""
Vue d'authentification pour PassGuard : Déverrouillage et création de coffre-fort.
Prend en charge les mots de passe maîtres et les Fichiers-Clés USB (2FA physique).
"""

import os
import threading
from tkinter import filedialog, messagebox
import customtkinter as ctk
from typing import Callable

from core.crypto import AuthenticationError, InvalidVaultFormatError, generate_keyfile
from core.vault import Vault
from core.generator import calculate_entropy


class AuthView(ctk.CTkFrame):
    def __init__(
        self,
        parent,
        default_vault_path: str,
        on_vault_unlocked: Callable[[Vault], None],
    ):
        super().__init__(parent, fg_color="#0d1117")
        self.parent = parent
        self.default_vault_path = default_vault_path
        self.on_vault_unlocked = on_vault_unlocked

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build_ui()

    def _build_ui(self):
        self.center_card = ctk.CTkFrame(
            self,
            width=540,
            corner_radius=16,
            fg_color="#161f2c",
            border_width=1,
            border_color="#30363d",
        )
        self.center_card.grid(row=0, column=0, padx=20, pady=20)
        self.center_card.grid_columnconfigure(0, weight=1)

        logo_label = ctk.CTkLabel(
            self.center_card,
            text="🛡️ PassGuard v7.2",
            font=ctk.CTkFont(size=30, weight="bold"),
            text_color="#f0f6fc",
        )
        logo_label.grid(row=0, column=0, padx=30, pady=(28, 6))

        subtitle_label = ctk.CTkLabel(
            self.center_card,
            text="Forteresse Cryptographique (Argon2id + Cascade AES-256 / ChaCha20 + 2FA USB)",
            font=ctk.CTkFont(size=12),
            text_color="#8b949e",
        )
        subtitle_label.grid(row=1, column=0, padx=30, pady=(0, 18))

        # Onglets
        self.tabview = ctk.CTkTabview(
            self.center_card,
            width=480,
            fg_color="#111827",
            segmented_button_selected_color="#3b82f6",
            segmented_button_selected_hover_color="#2563eb",
            segmented_button_unselected_color="#1f2937",
            segmented_button_unselected_hover_color="#374151",
            corner_radius=12,
        )
        self.tabview.grid(row=2, column=0, padx=20, pady=(0, 20))

        self.tab_unlock = self.tabview.add("Déverrouiller")
        self.tab_create = self.tabview.add("Créer un Coffre")

        self._build_unlock_tab()
        self._build_create_tab()

        # Ouvrir l'onglet "Déverrouiller" par défaut
        self.tabview.set("Déverrouiller")
        self._check_vault_keyfile_requirement(self.default_vault_path)

    def _build_unlock_tab(self):
        tab = self.tab_unlock
        tab.grid_columnconfigure(0, weight=1)

        # 1. Emplacement du coffre
        ctk.CTkLabel(tab, text="Emplacement du coffre :", anchor="w").grid(row=0, column=0, pady=(6, 2), sticky="w")
        path_frame = ctk.CTkFrame(tab, fg_color="transparent")
        path_frame.grid(row=1, column=0, pady=(0, 8), sticky="ew")
        path_frame.grid_columnconfigure(0, weight=1)

        self.unlock_path_entry = ctk.CTkEntry(path_frame, fg_color="#0b1017", border_color="#30363d", corner_radius=8)
        self.unlock_path_entry.insert(0, self.default_vault_path)
        self.unlock_path_entry.grid(row=0, column=0, padx=(0, 6), sticky="ew")

        ctk.CTkButton(path_frame, text="Parcourir", width=75, fg_color="#1f2937", hover_color="#374151", corner_radius=6, command=self._browse_unlock_path).grid(row=0, column=1)

        # 2. Mot de passe maître
        ctk.CTkLabel(tab, text="Mot de passe maître :", anchor="w").grid(row=2, column=0, pady=(4, 2), sticky="w")
        pwd_frame = ctk.CTkFrame(tab, fg_color="transparent")
        pwd_frame.grid(row=3, column=0, pady=(0, 8), sticky="ew")
        pwd_frame.grid_columnconfigure(0, weight=1)

        self.unlock_pwd_entry = ctk.CTkEntry(pwd_frame, show="•", placeholder_text="Entrez votre mot de passe maître", fg_color="#0b1017", border_color="#30363d", corner_radius=8)
        self.unlock_pwd_entry.grid(row=0, column=0, padx=(0, 6), sticky="ew")
        self.unlock_pwd_entry.bind("<Return>", lambda e: self._do_unlock())

        self.unlock_toggle_btn = ctk.CTkButton(
            pwd_frame,
            text="👁",
            width=36,
            fg_color="#1f2937",
            hover_color="#374151",
            corner_radius=6,
            command=lambda: self._toggle_show_pwd(self.unlock_pwd_entry, self.unlock_toggle_btn),
        )
        self.unlock_toggle_btn.grid(row=0, column=1)

        # 3. Fichier-Clé USB (Optionnel)
        self.unlock_keyfile_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            tab,
            text="Exiger un Fichier-Clé (Clé USB / 2FA)",
            variable=self.unlock_keyfile_var,
            command=self._toggle_unlock_keyfile_ui,
        ).grid(row=4, column=0, pady=(4, 4), sticky="w")

        self.unlock_kf_frame = ctk.CTkFrame(tab, fg_color="transparent")
        self.unlock_kf_frame.grid_columnconfigure(0, weight=1)

        self.unlock_kf_entry = ctk.CTkEntry(self.unlock_kf_frame, placeholder_text="Chemin vers le fichier .key sur votre clé USB", fg_color="#0b1017", border_color="#30363d", corner_radius=8)
        self.unlock_kf_entry.grid(row=0, column=0, padx=(0, 6), sticky="ew")

        ctk.CTkButton(self.unlock_kf_frame, text="Parcourir", width=75, fg_color="#1f2937", hover_color="#374151", corner_radius=6, command=self._browse_unlock_keyfile).grid(row=0, column=1)

        # Message d'erreur
        self.unlock_error_label = ctk.CTkLabel(tab, text="", text_color="#ef4444", font=ctk.CTkFont(size=12))
        self.unlock_error_label.grid(row=6, column=0, pady=(6, 8))

        self.unlock_btn = ctk.CTkButton(
            tab,
            text="🔓 Déverrouiller le Coffre-Fort",
            height=42,
            font=ctk.CTkFont(size=14, weight="bold"),
            fg_color="#10b981",
            hover_color="#059669",
            corner_radius=8,
            command=self._do_unlock,
        )
        self.unlock_btn.grid(row=7, column=0, pady=(0, 15), sticky="ew")

    def _build_create_tab(self):
        tab = self.tab_create
        tab.grid_columnconfigure(0, weight=1)

        # 1. Emplacement
        ctk.CTkLabel(tab, text="Emplacement du nouveau coffre :", anchor="w").grid(row=0, column=0, pady=(6, 2), sticky="w")
        path_frame = ctk.CTkFrame(tab, fg_color="transparent")
        path_frame.grid(row=1, column=0, pady=(0, 8), sticky="ew")
        path_frame.grid_columnconfigure(0, weight=1)

        self.create_path_entry = ctk.CTkEntry(path_frame, fg_color="#0b1017", border_color="#30363d", corner_radius=8)
        self.create_path_entry.insert(0, self.default_vault_path)
        self.create_path_entry.grid(row=0, column=0, padx=(0, 6), sticky="ew")

        ctk.CTkButton(path_frame, text="Choisir", width=75, fg_color="#1f2937", hover_color="#374151", corner_radius=6, command=self._browse_create_path).grid(row=0, column=1)

        # 2. Mots de passe
        ctk.CTkLabel(tab, text="Mot de passe maître :", anchor="w").grid(row=2, column=0, pady=(4, 2), sticky="w")
        self.create_pwd_entry = ctk.CTkEntry(tab, show="•", placeholder_text="Minimum 8 caractères recommandés", fg_color="#0b1017", border_color="#30363d", corner_radius=8)
        self.create_pwd_entry.grid(row=3, column=0, pady=(0, 3), sticky="ew")
        self.create_pwd_entry.bind("<KeyRelease>", lambda e: self._update_create_strength())

        self.create_strength_label = ctk.CTkLabel(tab, text="", font=ctk.CTkFont(size=11))
        self.create_strength_label.grid(row=4, column=0, pady=(0, 6), sticky="w")

        ctk.CTkLabel(tab, text="Confirmer le mot de passe maître :", anchor="w").grid(row=5, column=0, pady=(4, 2), sticky="w")
        self.create_pwd_confirm_entry = ctk.CTkEntry(tab, show="•", placeholder_text="Retapez votre mot de passe maître", fg_color="#0b1017", border_color="#30363d", corner_radius=8)
        self.create_pwd_confirm_entry.grid(row=6, column=0, pady=(0, 8), sticky="ew")
        self.create_pwd_confirm_entry.bind("<Return>", lambda e: self._do_create())

        # 3. Fichier-Clé USB (Optionnel)
        self.create_keyfile_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            tab,
            text="Lier ce coffre à un Fichier-Clé (Clé USB / 2FA)",
            variable=self.create_keyfile_var,
            command=self._toggle_create_keyfile_ui,
        ).grid(row=7, column=0, pady=(4, 4), sticky="w")

        self.create_kf_frame = ctk.CTkFrame(tab, fg_color="transparent")
        self.create_kf_frame.grid_columnconfigure(0, weight=1)

        self.create_kf_entry = ctk.CTkEntry(self.create_kf_frame, placeholder_text="Fichier-clé (.key) sur votre clé USB", fg_color="#0b1017", border_color="#30363d", corner_radius=8)
        self.create_kf_entry.grid(row=0, column=0, padx=(0, 6), sticky="ew")

        ctk.CTkButton(self.create_kf_frame, text="⚡ Générer", width=80, fg_color="#f59e0b", hover_color="#d97706", corner_radius=6, command=self._generate_new_keyfile).grid(row=0, column=1, padx=(0, 5))
        ctk.CTkButton(self.create_kf_frame, text="Parcourir", width=75, fg_color="#1f2937", hover_color="#374151", corner_radius=6, command=self._browse_create_keyfile).grid(row=0, column=2)

        # Message d'erreur
        self.create_error_label = ctk.CTkLabel(tab, text="", text_color="#ef4444", font=ctk.CTkFont(size=12))
        self.create_error_label.grid(row=9, column=0, pady=(6, 8))

        self.create_btn = ctk.CTkButton(
            tab,
            text="✨ Créer et Chiffrer le Coffre",
            height=42,
            font=ctk.CTkFont(size=14, weight="bold"),
            fg_color="#3b82f6",
            hover_color="#2563eb",
            corner_radius=8,
            command=self._do_create,
        )
        self.create_btn.grid(row=10, column=0, pady=(0, 15), sticky="ew")

    def _toggle_unlock_keyfile_ui(self):
        if self.unlock_keyfile_var.get():
            self.unlock_kf_frame.grid(row=5, column=0, pady=(0, 8), sticky="ew")
        else:
            self.unlock_kf_frame.grid_forget()

    def _toggle_create_keyfile_ui(self):
        if self.create_keyfile_var.get():
            self.create_kf_frame.grid(row=8, column=0, pady=(0, 8), sticky="ew")
        else:
            self.create_kf_frame.grid_forget()

    def _toggle_show_pwd(self, entry_widget, btn_widget):
        current = entry_widget.cget("show")
        if current == "•":
            entry_widget.configure(show="")
            btn_widget.configure(text="🔒")
        else:
            entry_widget.configure(show="•")
            btn_widget.configure(text="👁")

    def _browse_unlock_path(self):
        f = filedialog.askopenfilename(
            title="Sélectionner un coffre PassGuard",
            filetypes=[("PassGuard Vault", "*.vault"), ("Tous les fichiers", "*.*")],
        )
        if f:
            self.unlock_path_entry.delete(0, "end")
            self.unlock_path_entry.insert(0, f)
            self._check_vault_keyfile_requirement(f)

    def _check_vault_keyfile_requirement(self, vault_path: str):
        if not vault_path or not os.path.exists(vault_path):
            return
        try:
            import json
            with open(vault_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            requires_kf = data.get("kdf", {}).get("requires_keyfile", False)
            if requires_kf:
                self.unlock_keyfile_var.set(True)
                self._toggle_unlock_keyfile_ui()
                # Recherche automatique du fichier-clé sur les clés USB / disques connectés
                current_kf = self.unlock_kf_entry.get().strip()
                if not current_kf or not os.path.exists(current_kf):
                    for drive in ["E:", "D:", "F:", "G:", "H:", "C:"]:
                        candidate = os.path.join(f"{drive}\\", "passguard.key")
                        if os.path.exists(candidate):
                            self.unlock_kf_entry.delete(0, "end")
                            self.unlock_kf_entry.insert(0, candidate)
                            break
                self.unlock_error_label.configure(
                    text="ℹ Ce coffre est protégé par 2FA physique (Clé USB).",
                    text_color="#3498db",
                )
        except Exception:
            pass

    def _browse_create_path(self):
        f = filedialog.asksaveasfilename(
            title="Emplacement du nouveau coffre",
            defaultextension=".vault",
            filetypes=[("PassGuard Vault", "*.vault")],
        )
        if f:
            self.create_path_entry.delete(0, "end")
            self.create_path_entry.insert(0, f)

    def _browse_unlock_keyfile(self):
        f = filedialog.askopenfilename(
            title="Sélectionner le fichier-clé (Clé USB)",
            filetypes=[("Fichier-Clé PassGuard", "*.key"), ("Tous les fichiers", "*.*")],
        )
        if f:
            self.unlock_kf_entry.delete(0, "end")
            self.unlock_kf_entry.insert(0, f)

    def _browse_create_keyfile(self):
        f = filedialog.askopenfilename(
            title="Sélectionner un fichier-clé existant",
            filetypes=[("Fichier-Clé PassGuard", "*.key"), ("Tous les fichiers", "*.*")],
        )
        if f:
            self.create_kf_entry.delete(0, "end")
            self.create_kf_entry.insert(0, f)

    def _generate_new_keyfile(self):
        f = filedialog.asksaveasfilename(
            title="Enregistrer le nouveau fichier-clé (sur votre Clé USB)",
            defaultextension=".key",
            initialfile="passguard.key",
            filetypes=[("Fichier-Clé PassGuard", "*.key")],
        )
        if f:
            try:
                generate_keyfile(f)
                self.create_kf_entry.delete(0, "end")
                self.create_kf_entry.insert(0, f)
                messagebox.showinfo(
                    "Fichier-Clé généré !",
                    f"Votre fichier-clé (256 octets d'entropie) a été créé avec succès dans :\n{f}\n\n"
                    "⚠️ Pensez à en faire une copie de secours sur une seconde clé USB !"
                )
            except Exception as e:
                messagebox.showerror("Erreur", f"Impossible de générer le fichier-clé : {e}")

    def _update_create_strength(self):
        pwd = self.create_pwd_entry.get()
        if pwd:
            entropy, strength, color = calculate_entropy(pwd)
            self.create_strength_label.configure(
                text=f"Force : {strength} ({entropy:.0f} bits d'entropie)",
                text_color=color,
            )
        else:
            self.create_strength_label.configure(text="")

    def _do_unlock(self):
        path = self.unlock_path_entry.get().strip()
        pwd = self.unlock_pwd_entry.get()
        kf_path = self.unlock_kf_entry.get().strip() if self.unlock_keyfile_var.get() else None

        if not path or not os.path.exists(path):
            self.unlock_error_label.configure(text="Le fichier de coffre spécifié n'existe pas.")
            return
        if not pwd:
            self.unlock_error_label.configure(text="Veuillez saisir votre mot de passe maître.")
            return
        if self.unlock_keyfile_var.get() and (not kf_path or not os.path.exists(kf_path)):
            self.unlock_error_label.configure(text="Veuillez sélectionner un fichier-clé valide.")
            return

        self.unlock_error_label.configure(text="Dérivation Argon2id 128Mo en cours...", text_color="#f39c12")
        self.unlock_btn.configure(state="disabled")

        def run_unlock():
            try:
                vault = Vault.open_vault(path, pwd, keyfile_path=kf_path)
                self.after(0, lambda v=vault: self._on_unlock_success(v))
            except AuthenticationError as exc:
                err_msg = str(exc)
                self.after(0, lambda m=err_msg: self._on_unlock_error(m))
            except InvalidVaultFormatError as exc:
                err_msg = f"Format invalide : {exc}"
                self.after(0, lambda m=err_msg: self._on_unlock_error(m))
            except Exception as exc:
                err_msg = f"Erreur : {exc}"
                self.after(0, lambda m=err_msg: self._on_unlock_error(m))

        threading.Thread(target=run_unlock, daemon=True).start()

    def _on_unlock_success(self, vault: Vault):
        self.unlock_pwd_entry.delete(0, "end")
        self.unlock_btn.configure(state="normal")
        self.unlock_error_label.configure(text="")
        self.on_vault_unlocked(vault)

    def _on_unlock_error(self, message: str):
        self.unlock_btn.configure(state="normal")
        self.unlock_error_label.configure(text=message, text_color="#e74c3c")

    def _do_create(self):
        path = self.create_path_entry.get().strip()
        pwd = self.create_pwd_entry.get()
        confirm = self.create_pwd_confirm_entry.get()
        kf_path = self.create_kf_entry.get().strip() if self.create_keyfile_var.get() else None

        if not path:
            self.create_error_label.configure(text="Veuillez spécifier l'emplacement du fichier.")
            return
        if len(pwd) < 8:
            self.create_error_label.configure(text="Le mot de passe doit comporter au moins 8 caractères.")
            return
        if pwd != confirm:
            self.create_error_label.configure(text="Les deux mots de passe ne correspondent pas.")
            return
        if self.create_keyfile_var.get() and (not kf_path or not os.path.exists(kf_path)):
            self.create_error_label.configure(text="Veuillez sélectionner ou générer un fichier-clé valide.")
            return

        self.create_error_label.configure(text="Initialisation et dérivation Argon2id 128Mo...", text_color="#f39c12")
        self.create_btn.configure(state="disabled")

        def run_create():
            try:
                vault = Vault.create_new(path, pwd, keyfile_path=kf_path)
                self.after(0, lambda v=vault: self._on_create_success(v))
            except Exception as exc:
                err_msg = f"Erreur de création : {exc}"
                self.after(0, lambda m=err_msg: self._on_create_error(m))

        threading.Thread(target=run_create, daemon=True).start()

    def _on_create_success(self, vault: Vault):
        self.create_pwd_entry.delete(0, "end")
        self.create_pwd_confirm_entry.delete(0, "end")
        self.create_btn.configure(state="normal")
        self.create_error_label.configure(text="")
        self.on_vault_unlocked(vault)

    def _on_create_error(self, message: str):
        self.create_btn.configure(state="normal")
        self.create_error_label.configure(text=message, text_color="#e74c3c")
