"""
Dialogue d'ajout et de modification d'une entrée de coffre-fort avec 2FA/TOTP et audit HIBP.
"""

import os
import threading
import customtkinter as ctk
from typing import Optional, Callable

from core.vault import VaultEntry
from core.generator import calculate_entropy
from core.totp import validate_secret, normalize_secret
from core.hibp import check_pwned_password
from gui.generator_dialog import PasswordGeneratorDialog

CATEGORIES = ["Général", "Personnel", "Travail", "Finance", "Réseaux sociaux", "Web", "Documents"]


class EntryDialog(ctk.CTkToplevel):
    def __init__(
        self,
        parent,
        entry: Optional[VaultEntry] = None,
        on_save: Optional[Callable[[dict], None]] = None,
    ):
        super().__init__(parent)
        self.parent = parent
        self.entry = entry
        self.on_save = on_save

        self.is_edit_mode = entry is not None
        self.title("Modifier le compte" if self.is_edit_mode else "Ajouter un nouveau compte")
        self.geometry("580x700")
        self.resizable(False, False)
        self.grab_set()

        self._show_pwd = False
        self._build_ui()
        self._load_data()

        self.configure(fg_color="#161f2c")
        self.grid_columnconfigure(1, weight=1)

        # En-tête
        title_text = "Modifier la fiche" if self.is_edit_mode else "Nouvelle fiche sécurisée"
        header = ctk.CTkLabel(
            self,
            text=title_text,
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color="#f0f6fc",
        )
        header.grid(row=0, column=0, columnspan=2, padx=20, pady=(15, 10), sticky="w")

        # 1. Titre / Service
        ctk.CTkLabel(self, text="Titre / Service * :", anchor="w").grid(row=1, column=0, padx=(20, 10), pady=6, sticky="w")
        self.title_entry = ctk.CTkEntry(self, placeholder_text="ex: GitHub, Google, Contrat PDF...", fg_color="#0b1017", border_color="#30363d", corner_radius=8)
        self.title_entry.grid(row=1, column=1, padx=(0, 20), pady=6, sticky="ew")

        # 2. Catégorie
        ctk.CTkLabel(self, text="Catégorie :", anchor="w").grid(row=2, column=0, padx=(20, 10), pady=6, sticky="w")
        self.category_var = ctk.StringVar(value="Général")
        self.category_menu = ctk.CTkOptionMenu(self, values=CATEGORIES, variable=self.category_var, fg_color="#1f2937", button_color="#374151", corner_radius=8)
        self.category_menu.grid(row=2, column=1, padx=(0, 20), pady=6, sticky="ew")

        # 3. Identifiant / Email
        ctk.CTkLabel(self, text="Identifiant / Email :", anchor="w").grid(row=3, column=0, padx=(20, 10), pady=6, sticky="w")
        self.username_entry = ctk.CTkEntry(self, placeholder_text="ex: contact@exemple.fr ou pseudo", fg_color="#0b1017", border_color="#30363d", corner_radius=8)
        self.username_entry.grid(row=3, column=1, padx=(0, 20), pady=6, sticky="ew")

        # 4. Mot de passe
        ctk.CTkLabel(self, text="Mot de passe * :", anchor="w").grid(row=4, column=0, padx=(20, 10), pady=6, sticky="w")

        pwd_frame = ctk.CTkFrame(self, fg_color="transparent")
        pwd_frame.grid(row=4, column=1, padx=(0, 20), pady=6, sticky="ew")
        pwd_frame.grid_columnconfigure(0, weight=1)

        self.password_entry = ctk.CTkEntry(pwd_frame, show="•", fg_color="#0b1017", border_color="#30363d", corner_radius=8)
        self.password_entry.grid(row=0, column=0, padx=(0, 6), sticky="ew")
        self.password_entry.bind("<KeyRelease>", lambda e: self._update_strength())

        self.toggle_pwd_btn = ctk.CTkButton(
            pwd_frame,
            text="👁",
            width=36,
            fg_color="#1f2937",
            hover_color="#374151",
            corner_radius=6,
            command=self._toggle_password_visibility,
        )
        self.toggle_pwd_btn.grid(row=0, column=1, padx=(0, 6))

        gen_pwd_btn = ctk.CTkButton(
            pwd_frame,
            text="⚡ Générer",
            width=80,
            fg_color="#3b82f6",
            hover_color="#2563eb",
            corner_radius=6,
            command=self._open_generator,
        )
        gen_pwd_btn.grid(row=0, column=2)

        # Indicateur de force & Bouton HIBP
        audit_frame = ctk.CTkFrame(self, fg_color="transparent")
        audit_frame.grid(row=5, column=1, padx=(0, 20), pady=(0, 6), sticky="ew")
        audit_frame.grid_columnconfigure(0, weight=1)

        self.strength_label = ctk.CTkLabel(audit_frame, text="", font=ctk.CTkFont(size=11), anchor="w")
        self.strength_label.grid(row=0, column=0, sticky="w")

        self.hibp_btn = ctk.CTkButton(
            audit_frame,
            text="🔍 Tester fuite HIBP",
            width=135,
            height=26,
            font=ctk.CTkFont(size=11),
            fg_color="#f59e0b",
            hover_color="#d97706",
            corner_radius=6,
            command=self._check_hibp,
        )
        self.hibp_btn.grid(row=0, column=1, sticky="e")

        self.hibp_result_label = ctk.CTkLabel(self, text="", font=ctk.CTkFont(size=11), anchor="w")
        self.hibp_result_label.grid(row=6, column=1, padx=(0, 20), pady=(0, 6), sticky="w")

        # 5. Clé secrète 2FA (TOTP)
        ctk.CTkLabel(self, text="Clé secrète 2FA (TOTP) :", anchor="w").grid(row=7, column=0, padx=(20, 10), pady=6, sticky="w")
        self.totp_entry = ctk.CTkEntry(self, placeholder_text="JBSWY3DPEHPK3PXP ou otpauth://...", fg_color="#0b1017", border_color="#30363d", corner_radius=8)
        self.totp_entry.grid(row=7, column=1, padx=(0, 20), pady=6, sticky="ew")

        # 6. URL
        ctk.CTkLabel(self, text="URL / Site :", anchor="w").grid(row=8, column=0, padx=(20, 10), pady=6, sticky="w")
        self.url_entry = ctk.CTkEntry(self, placeholder_text="https://...", fg_color="#0b1017", border_color="#30363d", corner_radius=8)
        self.url_entry.grid(row=8, column=1, padx=(0, 20), pady=6, sticky="ew")

        # 7. Notes
        ctk.CTkLabel(self, text="Notes sécurisées :", anchor="nw").grid(row=9, column=0, padx=(20, 10), pady=6, sticky="nw")
        self.notes_box = ctk.CTkTextbox(self, height=90, fg_color="#0b1017", border_color="#30363d", border_width=1, corner_radius=8)
        self.notes_box.grid(row=9, column=1, padx=(0, 20), pady=6, sticky="ew")

        # 8. Document / Fichier joint (optionnel)
        ctk.CTkLabel(self, text="Document joint :", anchor="w").grid(row=10, column=0, padx=(20, 10), pady=6, sticky="w")
        file_pick_frame = ctk.CTkFrame(self, fg_color="transparent")
        file_pick_frame.grid(row=10, column=1, padx=(0, 20), pady=6, sticky="ew")
        file_pick_frame.grid_columnconfigure(1, weight=1)

        self.selected_file_path = None
        self.pick_file_btn = ctk.CTkButton(
            file_pick_frame,
            text="📎 Choisir un fichier...",
            width=140,
            fg_color="#3b82f6",
            hover_color="#2563eb",
            corner_radius=6,
            command=self._pick_file,
        )
        self.pick_file_btn.grid(row=0, column=0, padx=(0, 8), sticky="w")

        self.file_label = ctk.CTkLabel(file_pick_frame, text="Aucun document joint", font=ctk.CTkFont(size=11), text_color="#8b949e", anchor="w")
        self.file_label.grid(row=0, column=1, sticky="ew")

        # Message d'erreur
        self.error_label = ctk.CTkLabel(self, text="", text_color="#ef4444", font=ctk.CTkFont(size=12))
        self.error_label.grid(row=11, column=0, columnspan=2, padx=20, pady=(4, 0))

        # Boutons Sauvegarder / Annuler
        actions_frame = ctk.CTkFrame(self, fg_color="transparent")
        actions_frame.grid(row=12, column=0, columnspan=2, padx=20, pady=(12, 15), sticky="ew")
        actions_frame.grid_columnconfigure((0, 1), weight=1)

        cancel_btn = ctk.CTkButton(
            actions_frame,
            text="Annuler",
            fg_color="#1f2937",
            hover_color="#374151",
            corner_radius=8,
            command=self.destroy,
        )
        cancel_btn.grid(row=0, column=0, padx=8, sticky="ew")

        save_btn = ctk.CTkButton(
            actions_frame,
            text="Enregistrer",
            fg_color="#10b981",
            hover_color="#059669",
            corner_radius=8,
            command=self._save,
        )
        save_btn.grid(row=0, column=1, padx=8, sticky="ew")

    def _load_data(self):
        if self.entry:
            self.title_entry.insert(0, self.entry.title)
            self.category_var.set(self.entry.category or "Général")
            self.username_entry.insert(0, self.entry.username)
            self.password_entry.insert(0, self.entry.password)
            if hasattr(self.entry, "totp_secret") and self.entry.totp_secret:
                self.totp_entry.insert(0, self.entry.totp_secret)
            self.url_entry.insert(0, self.entry.url)
            self.notes_box.insert("1.0", self.entry.notes)
            self._update_strength()

    def _toggle_password_visibility(self):
        self._show_pwd = not self._show_pwd
        self.password_entry.configure(show="" if self._show_pwd else "•")
        self.toggle_pwd_btn.configure(text="🔒" if self._show_pwd else "👁")

    def _update_strength(self):
        pwd = self.password_entry.get()
        if pwd:
            entropy, strength, color = calculate_entropy(pwd)
            self.strength_label.configure(
                text=f"Force : {strength} ({entropy:.0f} bits d'entropie)",
                text_color=color,
            )
        else:
            self.strength_label.configure(text="")
        self.hibp_result_label.configure(text="")

    def _open_generator(self):
        def on_chosen(new_pwd: str):
            self.password_entry.delete(0, "end")
            self.password_entry.insert(0, new_pwd)
            self._update_strength()

        PasswordGeneratorDialog(self, on_password_selected=on_chosen)

    def _check_hibp(self):
        pwd = self.password_entry.get()
        if not pwd:
            self.hibp_result_label.configure(text="Veuillez d'abord saisir un mot de passe.", text_color="#e74c3c")
            return

        self.hibp_result_label.configure(text="Interrogation anonymisée K-Anonymat en cours...", text_color="#f39c12")
        self.hibp_btn.configure(state="disabled")

        def run_check():
            try:
                count, msg = check_pwned_password(pwd)
                color = "#e74c3c" if count > 0 else "#2ecc71"
                self.after(0, lambda m=msg, c=color: self._on_hibp_done(m, c))
            except Exception as exc:
                err_msg = f"Erreur de connexion : {exc}"
                self.after(0, lambda m=err_msg: self._on_hibp_done(m, "#e74c3c"))

        threading.Thread(target=run_check, daemon=True).start()

    def _on_hibp_done(self, message: str, color: str):
        self.hibp_btn.configure(state="normal")
        self.hibp_result_label.configure(text=message, text_color=color)

    def _pick_file(self):
        from tkinter import filedialog
        path = filedialog.askopenfilename(parent=self, title="Sélectionnez un document à chiffrer")
        if path:
            self.selected_file_path = path
            fname = os.path.basename(path)
            self.file_label.configure(text=f"📎 {fname}", text_color="#2ecc71")
            if not self.title_entry.get().strip():
                self.title_entry.insert(0, fname)
            if self.category_var.get() == "Général":
                self.category_var.set("Documents")

    def _save(self):
        title = self.title_entry.get().strip()
        pwd = self.password_entry.get()
        raw_totp = self.totp_entry.get().strip()

        if not title and self.selected_file_path:
            title = os.path.basename(self.selected_file_path)

        if not title:
            self.error_label.configure(text="Le titre du compte ou un document est obligatoire.")
            return
        if not pwd and not self.selected_file_path:
            self.error_label.configure(text="Le mot de passe ou un document joint est obligatoire.")
            return

        totp_clean = ""
        if raw_totp:
            totp_clean = normalize_secret(raw_totp)
            if not validate_secret(totp_clean):
                self.error_label.configure(text="La clé secrète TOTP est invalide (Base32 attendu).")
                return

        data = {
            "title": title,
            "category": self.category_var.get(),
            "username": self.username_entry.get().strip(),
            "password": pwd,
            "url": self.url_entry.get().strip(),
            "notes": self.notes_box.get("1.0", "end-1c").strip(),
            "totp_secret": totp_clean,
            "attachment_path": self.selected_file_path,
        }

        if self.on_save:
            self.on_save(data)
        self.destroy()
