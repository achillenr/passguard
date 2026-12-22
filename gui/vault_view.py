"""
Vue principale du coffre-fort déverrouillé : Tableau de bord, 2FA/TOTP en direct,
recherche, audit HIBP et import/export.
"""

import base64
import time
from datetime import datetime
import os
import threading
import uuid
import webbrowser
import customtkinter as ctk
from tkinter import messagebox, filedialog
from typing import Optional, Callable, List

from core.vault import Vault, VaultEntry
from core.totp import generate_totp, get_remaining_seconds, validate_secret
from core.hibp import check_pwned_password
from core.importer import export_to_csv, export_to_json, import_from_csv, export_to_bitwarden_csv
from core.backup import list_vault_backups, restore_vault_backup, get_backup_directory
from core.emergency import export_emergency_kit_to_file
from gui.entry_dialog import EntryDialog
from gui.generator_dialog import PasswordGeneratorDialog
from gui.audit_dialog import AuditDialog


class VaultView(ctk.CTkFrame):
    def __init__(
        self,
        parent,
        vault: Vault,
        on_lock: Callable[[], None],
    ):
        super().__init__(parent)
        self.parent = parent
        self.vault = vault
        self.on_lock = on_lock

        self.selected_entry_id: Optional[str] = None
        self._clipboard_timer_id = None
        self._totp_timer_id = None
        self._show_detail_pwd = False
        self._entry_cards = {}

        # Sécurité : Minuteur d'inactivité (10 min par défaut) et Détection USB
        self._auto_lock_seconds = 600
        self._last_activity_time = time.time()
        self._inactivity_timer_id = None
        self._stop_usb_monitor = threading.Event()
        self._usb_thread: Optional[threading.Thread] = None

        if self.vault.keyfile_path:
            self._usb_thread = threading.Thread(target=self._watch_usb_device, daemon=True)
            self._usb_thread.start()

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)

        self._build_header()
        self._build_main_area()
        self._refresh_entry_list()
        self._start_totp_ticker()
        self._bind_activity_events()
        self._schedule_inactivity_check()

    def _build_header(self):
        header_frame = ctk.CTkFrame(self, height=64, corner_radius=0, fg_color="#161f2c")
        header_frame.grid(row=0, column=0, columnspan=2, sticky="ew")
        header_frame.grid_columnconfigure(1, weight=1)

        # Infos coffre
        info_subframe = ctk.CTkFrame(header_frame, fg_color="transparent")
        info_subframe.grid(row=0, column=0, padx=20, pady=10, sticky="w")

        title_lbl = ctk.CTkLabel(
            info_subframe,
            text="🛡️ PassGuard Vault v7.2",
            font=ctk.CTkFont(size=19, weight="bold"),
            text_color="#f0f6fc",
        )
        title_lbl.pack(anchor="w")

        filename = os.path.basename(self.vault.filepath)
        kf_info = " • 🔑 2FA USB Actif" if self.vault.keyfile_path else ""
        self.status_lbl = ctk.CTkLabel(
            info_subframe,
            text=f"Fichier : {filename}{kf_info} | {len(self.vault.entries)} fiches",
            font=ctk.CTkFont(size=11),
            text_color="#8b949e",
        )
        self.status_lbl.pack(anchor="w")

        # Actions d'en-tête
        actions_subframe = ctk.CTkFrame(header_frame, fg_color="transparent")
        actions_subframe.grid(row=0, column=1, padx=20, pady=10, sticky="e")

        audit_btn = ctk.CTkButton(
            actions_subframe,
            text="📊 Audit",
            width=80,
            fg_color="#3b82f6",
            hover_color="#2563eb",
            corner_radius=6,
            command=self._open_audit_dialog,
        )
        audit_btn.pack(side="left", padx=2)

        web_btn = ctk.CTkButton(
            actions_subframe,
            text="🌐 Web",
            width=70,
            fg_color="#6366f1",
            hover_color="#4f46e5",
            corner_radius=6,
            command=self._open_web_access_info,
        )
        web_btn.pack(side="left", padx=2)

        kit_btn = ctk.CTkButton(
            actions_subframe,
            text="📄 Secours",
            width=85,
            fg_color="#f59e0b",
            hover_color="#d97706",
            corner_radius=6,
            command=self._open_emergency_kit,
        )
        kit_btn.pack(side="left", padx=2)

        backups_btn = ctk.CTkButton(
            actions_subframe,
            text="💾 Backups",
            width=85,
            fg_color="#1f2937",
            hover_color="#374151",
            corner_radius=6,
            command=self._open_backups_dialog,
        )
        backups_btn.pack(side="left", padx=2)

        import_btn = ctk.CTkButton(
            actions_subframe,
            text="📥 Import",
            width=70,
            fg_color="#1f2937",
            hover_color="#374151",
            corner_radius=6,
            command=self._do_import,
        )
        import_btn.pack(side="left", padx=2)

        export_btn = ctk.CTkButton(
            actions_subframe,
            text="📤 Export",
            width=70,
            fg_color="#1f2937",
            hover_color="#374151",
            corner_radius=6,
            command=self._do_export,
        )
        export_btn.pack(side="left", padx=2)

        duress_btn = ctk.CTkButton(
            actions_subframe,
            text="🎭 Leurre",
            width=75,
            fg_color="#1f2937",
            hover_color="#374151",
            corner_radius=6,
            command=self._open_duress_dialog,
        )
        duress_btn.pack(side="left", padx=2)

        change_pwd_btn = ctk.CTkButton(
            actions_subframe,
            text="🔑 Mot de passe",
            width=100,
            fg_color="#1f2937",
            hover_color="#374151",
            corner_radius=6,
            command=self._prompt_change_master_password,
        )
        change_pwd_btn.pack(side="left", padx=2)

        lock_btn = ctk.CTkButton(
            actions_subframe,
            text="🔒 Verrouiller",
            width=95,
            fg_color="#ef4444",
            hover_color="#dc2626",
            corner_radius=6,
            command=self._lock_vault,
        )
        lock_btn.pack(side="left", padx=(4, 0))

    def _build_main_area(self):
        # Panneau gauche
        left_panel = ctk.CTkFrame(self, width=350, corner_radius=0, fg_color="#111827")
        left_panel.grid(row=1, column=0, sticky="nsew")
        left_panel.grid_rowconfigure(2, weight=1)
        left_panel.grid_columnconfigure(0, weight=1)

        # Outils gauche
        toolbar_frame = ctk.CTkFrame(left_panel, fg_color="transparent")
        toolbar_frame.grid(row=0, column=0, padx=15, pady=(15, 8), sticky="ew")
        toolbar_frame.grid_columnconfigure(0, weight=1)

        self.search_entry = ctk.CTkEntry(
            toolbar_frame,
            placeholder_text="🔍 Rechercher un compte ou doc...",
            fg_color="#0b1017",
            border_color="#30363d",
            corner_radius=8,
        )
        self.search_entry.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        self.search_entry.bind("<KeyRelease>", lambda e: self._refresh_entry_list())

        new_entry_btn = ctk.CTkButton(
            toolbar_frame,
            text="➕",
            width=42,
            font=ctk.CTkFont(size=16, weight="bold"),
            fg_color="#10b981",
            hover_color="#059669",
            corner_radius=8,
            command=self._open_new_entry_dialog,
        )
        new_entry_btn.grid(row=0, column=1)

        # Filtre catégorie
        filter_frame = ctk.CTkFrame(left_panel, fg_color="transparent")
        filter_frame.grid(row=1, column=0, padx=15, pady=(0, 10), sticky="ew")
        filter_frame.grid_columnconfigure(0, weight=1)

        self.cat_filter_var = ctk.StringVar(value="Toutes les catégories")
        self.cat_filter_menu = ctk.CTkOptionMenu(
            filter_frame,
            values=["Toutes les catégories", "📁 Documents", "Général", "Personnel", "Travail", "Finance", "Réseaux sociaux", "Web", "🗑️ Corbeille"],
            variable=self.cat_filter_var,
            fg_color="#1f2937",
            button_color="#374151",
            button_hover_color="#4b5563",
            corner_radius=8,
            command=lambda val: self._refresh_entry_list(),
        )
        self.cat_filter_menu.grid(row=0, column=0, sticky="ew")

        # Liste scrollable
        self.scroll_list = ctk.CTkScrollableFrame(left_panel, corner_radius=10, fg_color="#0b1017")
        self.scroll_list.grid(row=2, column=0, padx=15, pady=(0, 15), sticky="nsew")
        self.scroll_list.grid_columnconfigure(0, weight=1)

        # Générateur en bas
        gen_tool_btn = ctk.CTkButton(
            left_panel,
            text="⚡ Générateur (Mots de passe & Diceware)",
            fg_color="#3b82f6",
            hover_color="#2563eb",
            corner_radius=8,
            command=lambda: PasswordGeneratorDialog(self),
        )
        gen_tool_btn.grid(row=3, column=0, padx=15, pady=(0, 15), sticky="ew")

        # Panneau droit
        self.detail_panel = ctk.CTkScrollableFrame(
            self,
            corner_radius=12,
            fg_color="#161f2c",
            border_width=1,
            border_color="#1f2937",
        )
        self.detail_panel.grid(row=1, column=1, sticky="nsew", padx=(10, 20), pady=15)
        self.detail_panel.grid_columnconfigure(0, weight=1)

        self._show_empty_detail_view()

    def _show_empty_detail_view(self):
        for widget in self.detail_panel.winfo_children():
            widget.destroy()

        empty_box = ctk.CTkFrame(self.detail_panel, fg_color="transparent")
        empty_box.pack(expand=True, fill="both", pady=80)

        empty_icon = ctk.CTkLabel(
            empty_box,
            text="🛡️",
            font=ctk.CTkFont(size=44),
        )
        empty_icon.pack(pady=(0, 10))

        empty_lbl = ctk.CTkLabel(
            empty_box,
            text="Sélectionnez un compte ou document dans la liste\nou créez-en un nouveau avec le bouton ➕.",
            font=ctk.CTkFont(size=14),
            text_color="#8b949e",
            justify="center",
        )
        empty_lbl.pack()

    def _get_entry_icon(self, cat: str, title: str) -> str:
        c = (cat or "").lower()
        t = (title or "").lower()
        if "doc" in c or t.endswith((".pdf", ".docx", ".key", ".crt", ".pem", ".txt", ".json", ".csv", ".zip")):
            return "📁"
        if "finan" in c or "banque" in c:
            return "💳"
        if "travail" in c or "pro" in c:
            return "💼"
        if "perso" in c:
            return "👤"
        if "socia" in c or "réseau" in c or "reseau" in c:
            return "💬"
        if "web" in c:
            return "🌐"
        return "🔑"

    def _refresh_entry_list(self):
        query = self.search_entry.get().strip().lower()
        selected_cat = self.cat_filter_var.get()

        self._entry_cards = {}
        for widget in self.scroll_list.winfo_children():
            widget.destroy()

        if selected_cat == "🗑️ Corbeille":
            entries = self.vault.trash_entries
            if query:
                entries = [e for e in entries if query in e.title.lower() or query in e.username.lower()]
            if entries:
                empty_trash_btn = ctk.CTkButton(
                    self.scroll_list,
                    text="🗑️ Vider la corbeille",
                    fg_color="#ef4444",
                    hover_color="#dc2626",
                    height=28,
                    corner_radius=6,
                    font=ctk.CTkFont(size=11, weight="bold"),
                    command=self._empty_trash_action,
                )
                empty_trash_btn.pack(fill="x", padx=5, pady=(0, 8))
        else:
            entries = self.vault.active_entries
            if query:
                entries = self.vault.search(query, include_trash=False)
            if selected_cat != "Toutes les catégories":
                if selected_cat == "📁 Documents":
                    entries = [e for e in entries if e.category == "Documents" or (getattr(e, "attachments", None) and len(e.attachments) > 0)]
                else:
                    entries = [e for e in entries if e.category == selected_cat]

        filename = os.path.basename(self.vault.filepath)
        kf_info = " • 🔑 2FA USB" if self.vault.keyfile_path else ""
        self.status_lbl.configure(text=f"Fichier : {filename}{kf_info} | {len(self.vault.active_entries)} fiches ({len(entries)} affichées)")

        if not entries:
            no_match_lbl = ctk.CTkLabel(
                self.scroll_list,
                text="Aucun élément trouvé",
                text_color="#8b949e",
                font=ctk.CTkFont(size=12, slant="italic"),
            )
            no_match_lbl.pack(pady=24)
            return

        for entry in entries:
            is_selected = (entry.id == self.selected_entry_id)
            card_bg = "#1e3a5f" if is_selected else "#161f2c"
            border_col = "#3b82f6" if is_selected else "#21262d"

            btn_frame = ctk.CTkFrame(
                self.scroll_list,
                corner_radius=8,
                fg_color=card_bg,
                border_width=1,
                border_color=border_col,
            )
            btn_frame.pack(fill="x", pady=4, padx=2)
            btn_frame.grid_columnconfigure(0, weight=1)

            icon = self._get_entry_icon(entry.category, entry.title)
            title_text = entry.title or "(Sans titre)"
            user_text = entry.username or "Sans identifiant"

            badges = []
            if getattr(entry, "totp_secret", ""):
                badges.append("⏱️ 2FA")
            if getattr(entry, "attachments", None) and len(entry.attachments) > 0:
                badges.append(f"📎 {len(entry.attachments)}")
            badge_suffix = ("  " + "  ".join(badges)) if badges else ""

            lbl_title = ctk.CTkLabel(
                btn_frame,
                text=f"{icon}  {title_text}{badge_suffix}",
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color="#ffffff" if is_selected else "#f0f6fc",
                anchor="w",
            )
            lbl_title.grid(row=0, column=0, padx=12, pady=(7, 1), sticky="w")

            lbl_sub = ctk.CTkLabel(
                btn_frame,
                text=f"{user_text} • {entry.category}",
                font=ctk.CTkFont(size=11),
                text_color="#93c5fd" if is_selected else "#8b949e",
                anchor="w",
            )
            lbl_sub.grid(row=1, column=0, padx=12, pady=(0, 7), sticky="w")

            self._entry_cards[entry.id] = {
                "frame": btn_frame,
                "title": lbl_title,
                "sub": lbl_sub,
            }

            for w in [btn_frame, lbl_title, lbl_sub]:
                w.bind("<Button-1>", lambda event, eid=entry.id: self._select_entry(eid))

    def _select_entry(self, entry_id: str):
        if self.selected_entry_id == entry_id and hasattr(self, "detail_pwd_entry") and self.detail_pwd_entry.winfo_exists():
            return

        old_id = self.selected_entry_id
        if old_id and old_id in self._entry_cards:
            old_w = self._entry_cards[old_id]
            if old_w["frame"].winfo_exists():
                old_w["frame"].configure(fg_color="#161f2c", border_color="#21262d")
                old_w["title"].configure(text_color="#f0f6fc")
                old_w["sub"].configure(text_color="#8b949e")

        self.selected_entry_id = entry_id
        if entry_id in self._entry_cards:
            new_w = self._entry_cards[entry_id]
            if new_w["frame"].winfo_exists():
                new_w["frame"].configure(fg_color="#1e3a5f", border_color="#3b82f6")
                new_w["title"].configure(text_color="#ffffff")
                new_w["sub"].configure(text_color="#93c5fd")

        self._show_detail_pwd = False
        self._display_entry_details()

    def _set_clipboard_banner(self, text: str, color: str = "#2ecc71"):
        if hasattr(self, "clipboard_banner") and self.clipboard_banner.winfo_exists():
            self.clipboard_banner.configure(text=text, text_color=color)

    def _display_entry_details(self):
        for widget in self.detail_panel.winfo_children():
            widget.destroy()

        entry = self.vault.get_entry(self.selected_entry_id)
        if not entry:
            self._show_empty_detail_view()
            return

        PAD_X = 20

        # === 1. En-tête de la fiche ===
        header_card = ctk.CTkFrame(self.detail_panel, fg_color="transparent")
        header_card.pack(fill="x", padx=PAD_X, pady=(16, 12))
        header_card.grid_columnconfigure(0, weight=1)

        title_box = ctk.CTkFrame(header_card, fg_color="transparent")
        title_box.grid(row=0, column=0, sticky="w")

        title_lbl = ctk.CTkLabel(
            title_box,
            text=entry.title or "(Sans titre)",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color="#f0f6fc",
        )
        title_lbl.pack(side="left", padx=(0, 10))

        cat_badge = ctk.CTkLabel(
            title_box,
            text=f" {entry.category} ",
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#1f2937",
            text_color="#60a5fa",
            corner_radius=6,
        )
        cat_badge.pack(side="left")

        btn_box = ctk.CTkFrame(header_card, fg_color="transparent")
        btn_box.grid(row=0, column=1, sticky="e")

        if getattr(entry, "is_deleted", False):
            restore_btn = ctk.CTkButton(
                btn_box,
                text="♻️ Restaurer",
                width=95,
                height=32,
                fg_color="#10b981",
                hover_color="#059669",
                corner_radius=6,
                command=lambda: self._restore_selected_entry(entry.id),
            )
            restore_btn.pack(side="left", padx=4)

            perm_del_btn = ctk.CTkButton(
                btn_box,
                text="🗑️ Détruire",
                width=85,
                height=32,
                fg_color="#ef4444",
                hover_color="#dc2626",
                corner_radius=6,
                command=lambda: self._permanent_delete_entry(entry.id),
            )
            perm_del_btn.pack(side="left", padx=4)
        else:
            autotype_btn = ctk.CTkButton(
                btn_box,
                text="⚡ Saisie Auto",
                width=95,
                height=32,
                fg_color="#f59e0b",
                hover_color="#d97706",
                corner_radius=6,
                command=lambda: self._trigger_autotype(entry),
            )
            autotype_btn.pack(side="left", padx=4)

            edit_btn = ctk.CTkButton(
                btn_box,
                text="✏️ Modifier",
                width=85,
                height=32,
                fg_color="#3b82f6",
                hover_color="#2563eb",
                corner_radius=6,
                command=self._open_edit_entry_dialog,
            )
            edit_btn.pack(side="left", padx=4)

            del_btn = ctk.CTkButton(
                btn_box,
                text="🗑️ Supprimer",
                width=85,
                height=32,
                fg_color="#ef4444",
                hover_color="#dc2626",
                corner_radius=6,
                command=self._confirm_delete_entry,
            )
            del_btn.pack(side="left", padx=4)

        # Ligne séparatrice subtile
        sep = ctk.CTkFrame(self.detail_panel, height=1, fg_color="#1f2937")
        sep.pack(fill="x", padx=PAD_X, pady=(0, 16))

        # === 2. Identifiant / Email ===
        ctk.CTkLabel(
            self.detail_panel,
            text="IDENTIFIANT / EMAIL",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#8b949e",
            anchor="w",
        ).pack(fill="x", padx=PAD_X, pady=(0, 4))

        u_frame = ctk.CTkFrame(self.detail_panel, fg_color="transparent")
        u_frame.pack(fill="x", padx=PAD_X, pady=(0, 14))
        u_frame.grid_columnconfigure(0, weight=1)

        u_entry = ctk.CTkEntry(
            u_frame,
            fg_color="#0b1017",
            border_color="#30363d",
            corner_radius=8,
            height=36,
            font=ctk.CTkFont(size=13),
        )
        u_entry.insert(0, entry.username or "")
        u_entry.configure(state="readonly")
        u_entry.grid(row=0, column=0, sticky="ew", padx=(0, 8))

        ctk.CTkButton(
            u_frame,
            text="Copier",
            width=75,
            height=36,
            fg_color="#1f2937",
            hover_color="#374151",
            corner_radius=6,
            command=lambda: self._copy_to_clipboard(entry.username, "Identifiant"),
        ).grid(row=0, column=1)

        # === 3. Mot de passe ===
        ctk.CTkLabel(
            self.detail_panel,
            text="MOT DE PASSE",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#8b949e",
            anchor="w",
        ).pack(fill="x", padx=PAD_X, pady=(0, 4))

        p_frame = ctk.CTkFrame(self.detail_panel, fg_color="transparent")
        p_frame.pack(fill="x", padx=PAD_X, pady=(0, 14))
        p_frame.grid_columnconfigure(0, weight=1)

        self.detail_pwd_entry = ctk.CTkEntry(
            p_frame,
            font=ctk.CTkFont(family="Consolas", size=13),
            fg_color="#0b1017",
            border_color="#30363d",
            corner_radius=8,
            height=36,
        )
        self.detail_pwd_entry.insert(0, entry.password or "")
        self.detail_pwd_entry.configure(show="" if self._show_detail_pwd else "•", state="readonly")
        self.detail_pwd_entry.grid(row=0, column=0, sticky="ew", padx=(0, 6))

        self.detail_toggle_btn = ctk.CTkButton(
            p_frame,
            text="🔒" if self._show_detail_pwd else "👁",
            width=36,
            height=36,
            fg_color="#1f2937",
            hover_color="#374151",
            corner_radius=6,
            command=self._toggle_detail_pwd_visibility,
        )
        self.detail_toggle_btn.grid(row=0, column=1, padx=(0, 6))

        ctk.CTkButton(
            p_frame,
            text="Copier",
            width=75,
            height=36,
            fg_color="#10b981",
            hover_color="#059669",
            corner_radius=6,
            command=lambda: self._copy_to_clipboard(entry.password, "Mot de passe", is_secret=True),
        ).grid(row=0, column=2, padx=(0, 6))

        self.audit_btn = ctk.CTkButton(
            p_frame,
            text="🛡️ HIBP",
            width=70,
            height=36,
            fg_color="#f59e0b",
            hover_color="#d97706",
            corner_radius=6,
            command=lambda: self._check_entry_hibp(entry.password),
        )
        self.audit_btn.grid(row=0, column=3)

        # === 4. Code 2FA / TOTP (si configuré) ===
        totp_secret = getattr(entry, "totp_secret", "")
        if totp_secret and validate_secret(totp_secret):
            ctk.CTkLabel(
                self.detail_panel,
                text="CODE 2FA (TOTP)",
                font=ctk.CTkFont(size=11, weight="bold"),
                text_color="#8b949e",
                anchor="w",
            ).pack(fill="x", padx=PAD_X, pady=(0, 4))

            totp_card = ctk.CTkFrame(
                self.detail_panel,
                fg_color="#132231",
                border_width=1,
                border_color="#3b82f6",
                corner_radius=10,
            )
            totp_card.pack(fill="x", padx=PAD_X, pady=(0, 14))
            totp_card.grid_columnconfigure(0, weight=1)

            sub_totp = ctk.CTkFrame(totp_card, fg_color="transparent")
            sub_totp.pack(fill="x", padx=14, pady=10)
            sub_totp.grid_columnconfigure(0, weight=1)

            self.totp_code_lbl = ctk.CTkLabel(
                sub_totp,
                text="--- ---",
                font=ctk.CTkFont(family="Consolas", size=22, weight="bold"),
                text_color="#60a5fa",
                anchor="w",
            )
            self.totp_code_lbl.grid(row=0, column=0, sticky="w")

            self.totp_timer_lbl = ctk.CTkLabel(
                sub_totp,
                text="Renouvellement dans --s",
                font=ctk.CTkFont(size=12),
                text_color="#8b949e",
                anchor="w",
            )
            self.totp_timer_lbl.grid(row=1, column=0, sticky="w")

            self.copy_totp_btn = ctk.CTkButton(
                sub_totp,
                text="Copier 2FA",
                width=90,
                height=34,
                fg_color="#3b82f6",
                hover_color="#2563eb",
                corner_radius=6,
                command=self._copy_totp_code,
            )
            self.copy_totp_btn.grid(row=0, column=1, rowspan=2, padx=5)

            self._update_totp_widget(totp_secret)

        # === 5. Site Web / URL ===
        ctk.CTkLabel(
            self.detail_panel,
            text="SITE WEB / URL",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#8b949e",
            anchor="w",
        ).pack(fill="x", padx=PAD_X, pady=(0, 4))

        url_frame = ctk.CTkFrame(self.detail_panel, fg_color="transparent")
        url_frame.pack(fill="x", padx=PAD_X, pady=(0, 14))
        url_frame.grid_columnconfigure(0, weight=1)

        url_entry = ctk.CTkEntry(
            url_frame,
            fg_color="#0b1017",
            border_color="#30363d",
            corner_radius=8,
            height=36,
            font=ctk.CTkFont(size=13),
        )
        url_entry.insert(0, entry.url or "")
        url_entry.configure(state="readonly")
        url_entry.grid(row=0, column=0, sticky="ew", padx=(0, 8))

        if entry.url:
            ctk.CTkButton(
                url_frame,
                text="Ouvrir ↗",
                width=75,
                height=36,
                fg_color="#1f2937",
                hover_color="#374151",
                corner_radius=6,
                command=lambda: webbrowser.open(entry.url),
            ).grid(row=0, column=1)

        # === 6. Notes confidentielles ===
        ctk.CTkLabel(
            self.detail_panel,
            text="NOTES SÉCURISÉES",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#8b949e",
            anchor="w",
        ).pack(fill="x", padx=PAD_X, pady=(0, 4))

        notes_box = ctk.CTkTextbox(
            self.detail_panel,
            height=90,
            fg_color="#0b1017",
            border_color="#30363d",
            border_width=1,
            corner_radius=8,
        )
        notes_box.insert("1.0", entry.notes or "")
        notes_box.configure(state="disabled")
        notes_box.pack(fill="x", padx=PAD_X, pady=(0, 14))

        # === 7. Historique des mots de passe ===
        history = getattr(entry, "history", [])
        if history:
            ctk.CTkLabel(
                self.detail_panel,
                text="HISTORIQUE DES MOTS DE PASSE",
                font=ctk.CTkFont(size=11, weight="bold"),
                text_color="#8b949e",
                anchor="w",
            ).pack(fill="x", padx=PAD_X, pady=(0, 4))

            hist_box = ctk.CTkTextbox(
                self.detail_panel,
                height=65,
                fg_color="#0b1017",
                border_color="#30363d",
                border_width=1,
                corner_radius=8,
            )
            hist_lines = [f"• {h.get('password')} (modifié le {h.get('changed_at', '')[:10]})" for h in history]
            hist_box.insert("1.0", "\n".join(hist_lines))
            hist_box.configure(state="disabled")
            hist_box.pack(fill="x", padx=PAD_X, pady=(0, 14))

        # === 8. Pièces jointes chiffrées ===
        attachments = getattr(entry, "attachments", []) or []
        ctk.CTkLabel(
            self.detail_panel,
            text=f"PIÈCES JOINTES CHIFFRÉES ({len(attachments)})",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#8b949e",
            anchor="w",
        ).pack(fill="x", padx=PAD_X, pady=(0, 4))

        att_card = ctk.CTkFrame(self.detail_panel, fg_color="transparent")
        att_card.pack(fill="x", padx=PAD_X, pady=(0, 14))

        def _get_file_icon(name: str) -> str:
            ext = (name or "").split(".")[-1].lower()
            if ext in ("pdf",):
                return "📄"
            if ext in ("png", "jpg", "jpeg", "webp", "gif"):
                return "🖼️"
            if ext in ("key", "pem", "pub", "crt", "cer"):
                return "🔑"
            if ext in ("zip", "tar", "gz", "7z", "rar"):
                return "📦"
            if ext in ("txt", "md", "json", "csv"):
                return "📝"
            return "📎"

        if attachments:
            for att in attachments:
                sub_att = ctk.CTkFrame(att_card, fg_color="#0b1017", border_width=1, border_color="#30363d", corner_radius=8)
                sub_att.pack(fill="x", pady=3)
                size_kb = att.get("size", 0) / 1024
                file_icon = _get_file_icon(att.get("name", ""))
                name_lbl = ctk.CTkLabel(sub_att, text=f"{file_icon}  {att.get('name')}  ({size_kb:.1f} Ko)", font=ctk.CTkFont(size=12, weight="bold"), anchor="w")
                name_lbl.pack(side="left", padx=10, pady=6)

                del_att_btn = ctk.CTkButton(
                    sub_att,
                    text="✕",
                    width=30,
                    height=26,
                    fg_color="#ef4444",
                    hover_color="#dc2626",
                    corner_radius=6,
                    command=lambda aid=att.get("id"), aname=att.get("name"): self._remove_attachment(entry.id, aid, aname),
                )
                del_att_btn.pack(side="right", padx=(4, 8), pady=6)

                export_att_btn = ctk.CTkButton(
                    sub_att,
                    text="⬇️ Exporter",
                    width=85,
                    height=26,
                    fg_color="#1f2937",
                    hover_color="#374151",
                    corner_radius=6,
                    command=lambda aid=att.get("id"), aname=att.get("name"): self._export_attachment(entry.id, aid, aname),
                )
                export_att_btn.pack(side="right", padx=2, pady=6)
        else:
            no_att_lbl = ctk.CTkLabel(att_card, text="Aucun document confidentiel rattaché.", font=ctk.CTkFont(size=12), text_color="#8b949e", anchor="w")
            no_att_lbl.pack(anchor="w", pady=2)

        add_att_btn = ctk.CTkButton(
            att_card,
            text="➕ Joindre un fichier chiffré",
            height=32,
            fg_color="#3b82f6",
            hover_color="#2563eb",
            corner_radius=6,
            command=lambda: self._add_attachment(entry.id),
        )
        add_att_btn.pack(anchor="w", pady=(8, 2))

        # === 9. Dates ===
        created_str = entry.created_at[:19].replace("T", " ") if entry.created_at else "Inconnue"
        updated_str = entry.updated_at[:19].replace("T", " ") if entry.updated_at else "Inconnue"

        dates_lbl = ctk.CTkLabel(
            self.detail_panel,
            text=f"Créé le : {created_str}  •  Modifié le : {updated_str}",
            font=ctk.CTkFont(size=11),
            text_color="#8b949e",
            anchor="w",
        )
        dates_lbl.pack(fill="x", padx=PAD_X, pady=(8, 4))

        # === 10. Notification presse-papier ===
        self.clipboard_banner = ctk.CTkLabel(
            self.detail_panel,
            text="",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#2ecc71",
            anchor="w",
        )
        self.clipboard_banner.pack(fill="x", padx=PAD_X, pady=(0, 16))

    def _start_totp_ticker(self):
        self._tick_totp()

    def _tick_totp(self):
        if self.selected_entry_id:
            entry = self.vault.get_entry(self.selected_entry_id)
            if entry and getattr(entry, "totp_secret", ""):
                self._update_totp_widget(entry.totp_secret)
        self._totp_timer_id = self.after(1000, self._tick_totp)

    def _update_totp_widget(self, secret: str):
        if not hasattr(self, "totp_code_lbl") or not self.totp_code_lbl.winfo_exists():
            return
        try:
            token = generate_totp(secret)
            formatted = f"{token[:3]} {token[3:]}"
            remaining = get_remaining_seconds()
            self.totp_code_lbl.configure(text=formatted)
            self.totp_timer_lbl.configure(
                text=f"Expire dans {remaining}s...",
                text_color="#e74c3c" if remaining <= 5 else "#95a5a6",
            )
            self._current_totp_raw = token
        except Exception:
            self.totp_code_lbl.configure(text="Clé 2FA Invalide")
            self._current_totp_raw = ""

    def _copy_totp_code(self):
        if hasattr(self, "_current_totp_raw") and self._current_totp_raw:
            self.clipboard_clear()
            self.clipboard_append(self._current_totp_raw)
            self.clipboard_banner.configure(text="✔ Code 2FA copié dans le presse-papier !", text_color="#3498db")

    def _check_entry_hibp(self, pwd: str):
        self.clipboard_banner.configure(text="Interrogation anonymisée HIBP (K-Anonymat)...", text_color="#f39c12")
        self.audit_btn.configure(state="disabled")

        def run():
            try:
                count, msg = check_pwned_password(pwd)
                color = "#e74c3c" if count > 0 else "#2ecc71"
                self.after(0, lambda m=msg, c=color: self._on_hibp_done(m, c))
            except Exception as exc:
                err_msg = f"Erreur d'interrogation : {exc}"
                self.after(0, lambda m=err_msg: self._on_hibp_done(m, "#e74c3c"))

        threading.Thread(target=run, daemon=True).start()

    def _on_hibp_done(self, msg: str, color: str):
        self.audit_btn.configure(state="normal")
        self.clipboard_banner.configure(text=msg, text_color=color)

    def _toggle_detail_pwd_visibility(self):
        self._show_detail_pwd = not self._show_detail_pwd
        if hasattr(self, "detail_pwd_entry"):
            self.detail_pwd_entry.configure(show="" if self._show_detail_pwd else "•")
            self.detail_toggle_btn.configure(text="🔒" if self._show_detail_pwd else "👁")

    def _copy_to_clipboard(self, text: str, label: str, is_secret: bool = False):
        if not text:
            return
        self.clipboard_clear()
        self.clipboard_append(text)

        if is_secret:
            if self._clipboard_timer_id is not None:
                self.after_cancel(self._clipboard_timer_id)

            self.clipboard_banner.configure(
                text=f"✔ {label} copié ! Effacement automatique du presse-papier dans 30 secondes pour votre sécurité.",
                text_color="#e67e22",
            )
            self._clipboard_timer_id = self.after(30000, self._auto_clear_clipboard)
        else:
            self.clipboard_banner.configure(text=f"✔ {label} copié dans le presse-papier.", text_color="#2ecc71")

    def _auto_clear_clipboard(self):
        self.clipboard_clear()
        self.clipboard_banner.configure(
            text="ℹ Le presse-papier a été effacé automatiquement pour votre sécurité.",
            text_color="#95a5a6",
        )
        self._clipboard_timer_id = None

    def _add_attachment(self, entry_id: str):
        from tkinter import filedialog, messagebox
        filepath = filedialog.askopenfilename(
            parent=self,
            title="Sélectionnez un document à chiffrer dans le compte",
        )
        if not filepath:
            return
        try:
            with open(filepath, "rb") as f:
                data = f.read()
            if len(data) > 15 * 1024 * 1024:
                messagebox.showerror("Erreur", "Le fichier dépasse la limite maximale autorisée de 15 Mo.", parent=self)
                return
            filename = os.path.basename(filepath)
            self.vault.add_attachment(entry_id, filename, data)
            self._display_entry_details()
            self._set_clipboard_banner(f"✔ Fichier '{filename}' chiffré et ajouté.")
        except Exception as exc:
            messagebox.showerror("Erreur", f"Impossible d'ajouter la pièce jointe : {exc}", parent=self)

    def _export_attachment(self, entry_id: str, attachment_id: str, filename: str):
        from tkinter import filedialog, messagebox
        att = self.vault.get_attachment(entry_id, attachment_id)
        if not att:
            messagebox.showerror("Erreur", "Pièce jointe introuvable.", parent=self)
            return
        save_path = filedialog.asksaveasfilename(
            parent=self,
            title="Exporter le document déchiffré",
            initialfile=filename,
        )
        if not save_path:
            return
        try:
            with open(save_path, "wb") as f:
                f.write(att["data"])
            messagebox.showinfo("Succès", f"Fichier '{filename}' exporté et déchiffré avec succès.", parent=self)
        except Exception as exc:
            messagebox.showerror("Erreur", f"Impossible d'exporter le fichier : {exc}", parent=self)

    def _remove_attachment(self, entry_id: str, attachment_id: str, filename: str):
        from tkinter import messagebox
        if not messagebox.askyesno("Confirmation", f"Supprimer définitivement la pièce jointe '{filename}' ?", parent=self):
            return
        if self.vault.remove_attachment(entry_id, attachment_id):
            self._display_entry_details()
            self._set_clipboard_banner("Pièce jointe supprimée.")

    def _open_new_entry_dialog(self):
        def on_save(data: dict):
            entry = VaultEntry.create(
                title=data["title"],
                username=data["username"],
                password=data["password"],
                url=data["url"],
                notes=data["notes"],
                category=data["category"],
                totp_secret=data.get("totp_secret", ""),
            )
            att_path = data.get("attachment_path")
            if att_path and os.path.exists(att_path):
                try:
                    with open(att_path, "rb") as f:
                        fbytes = f.read()
                    import mimetypes
                    mime = mimetypes.guess_type(att_path)[0] or "application/octet-stream"
                    entry.attachments.append({
                        "id": str(uuid.uuid4()),
                        "name": os.path.basename(att_path),
                        "size": len(fbytes),
                        "mime_type": mime,
                        "data_b64": base64.b64encode(fbytes).decode("ascii"),
                        "added_at": datetime.now().isoformat(),
                    })
                except Exception:
                    pass
            self.vault.add_entry(entry)
            self.selected_entry_id = entry.id
            self._refresh_entry_list()
            self._display_entry_details()

        EntryDialog(self, on_save=on_save)

    def _open_edit_entry_dialog(self):
        if not self.selected_entry_id:
            return
        entry = self.vault.get_entry(self.selected_entry_id)
        if not entry:
            return

        def on_save(data: dict):
            self.vault.update_entry(
                entry_id=entry.id,
                title=data["title"],
                username=data["username"],
                password=data["password"],
                url=data["url"],
                notes=data["notes"],
                category=data["category"],
                totp_secret=data.get("totp_secret", ""),
            )
            self._refresh_entry_list()
            self._display_entry_details()

        EntryDialog(self, entry=entry, on_save=on_save)

    def _confirm_delete_entry(self):
        if not self.selected_entry_id:
            return
        entry = self.vault.get_entry(self.selected_entry_id)
        if not entry:
            return

        confirmed = messagebox.askyesno(
            "Déplacer vers la corbeille",
            f"Voulez-vous déplacer le compte '{entry.title}' vers la corbeille ?",
        )
        if confirmed:
            self.vault.soft_delete_entry(self.selected_entry_id)
            self.selected_entry_id = None
            self._refresh_entry_list()
            self._show_empty_detail_view()
            messagebox.showinfo("Corbeille", "Le compte a été déplacé dans la corbeille.")

    def _restore_selected_entry(self, entry_id: str):
        self.vault.restore_entry(entry_id)
        self._refresh_entry_list()
        self._display_entry_details()
        messagebox.showinfo("Restauration", "Le compte a été restauré dans la liste active.")

    def _permanent_delete_entry(self, entry_id: str):
        confirmed = messagebox.askyesno(
            "Destruction définitive",
            "Êtes-vous sûr de vouloir détruire définitivement ce compte ? Cette action est irréversible.",
        )
        if confirmed:
            self.vault.delete_entry(entry_id)
            self.selected_entry_id = None
            self._refresh_entry_list()
            self._show_empty_detail_view()

    def _empty_trash_action(self):
        confirmed = messagebox.askyesno(
            "Vider la corbeille",
            "Voulez-vous supprimer définitivement tous les comptes de la corbeille ?",
        )
        if confirmed:
            count = self.vault.empty_trash()
            self.selected_entry_id = None
            self._refresh_entry_list()
            self._show_empty_detail_view()
            messagebox.showinfo("Corbeille", f"{count} compte(s) définitivement purgé(s).")

    def _open_audit_dialog(self):
        AuditDialog(self, self.vault)

    def _open_web_access_info(self):
        from web.server import get_local_ip
        import web.server as srv
        srv.active_vault = self.vault
        local_ip = get_local_ip()
        self._ensure_web_server_running()
        url = f"http://{local_ip}:5000"
        messagebox.showinfo(
            "Accès Web & Mobile Actif",
            f"Le serveur Web PassGuard est en cours d'exécution !\n\n"
            f"📱 Depuis votre Smartphone (sur votre Wi-Fi) :\n{url}\n\n"
            f"💻 Depuis ce PC :\nhttp://localhost:5000\n\n"
            "Sécurité : Si vous débranchez votre clé USB de ce PC, l'accès web sera immédiatement coupé et verrouillé !"
        )
        webbrowser.open("http://localhost:5000")

    def _ensure_web_server_running(self):
        if getattr(self, "_web_server_started", False):
            return
        self._web_server_started = True
        def start():
            from web.server import app
            app.run(host="0.0.0.0", port=5000, debug=False, use_reloader=False)
        threading.Thread(target=start, daemon=True).start()

    def _prompt_change_master_password(self):
        dialog = ctk.CTkInputDialog(
            text="Entrez votre nouveau mot de passe maître (min. 8 caractères) :",
            title="Changer le mot de passe maître",
        )
        new_pwd = dialog.get_input()
        if new_pwd is not None:
            if len(new_pwd) < 8:
                messagebox.showerror("Erreur", "Le mot de passe doit comporter au moins 8 caractères.")
                return
            try:
                self.vault.change_master_password(new_pwd)
                messagebox.showinfo("Succès", "Mot de passe maître mis à jour et coffre re-chiffré avec succès !")
            except Exception as e:
                messagebox.showerror("Erreur", f"Échec du re-chiffrement : {e}")

    def _open_duress_dialog(self):
        if self.vault.is_duress:
            messagebox.showinfo(
                "Coffre-Leurre",
                "Le mode leurre est actuellement actif.\n\n"
                "Pour modifier les mots de passe de ce coffre, utilisez les options normales.",
            )
            return

        dialog = ctk.CTkToplevel(self)
        dialog.title("🎭 Coffre-Leurre (Plausible Deniability)")
        dialog.geometry("500x440")
        dialog.resizable(False, False)
        dialog.transient(self)
        dialog.grab_set()

        ctk.CTkLabel(
            dialog,
            text="🎭 Protection par Coffre-Leurre",
            font=ctk.CTkFont(size=16, weight="bold"),
        ).pack(pady=(20, 8))

        status_text = "Statut : ACTIF ✔" if self.vault.is_duress_enabled() else "Statut : DÉSACTIVÉ ❌"
        status_color = "#2ecc71" if self.vault.is_duress_enabled() else "#e74c3c"
        ctk.CTkLabel(
            dialog,
            text=status_text,
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=status_color,
        ).pack(pady=(0, 10))

        desc = (
            "En cas de menace physique ou contrainte, ce second mot de passe "
            "ouvrira un coffre fictif contenant des comptes factices crédibles.\n\n"
            "Il est cryptographiquement impossible pour un attaquant de prouver "
            "l'existence de votre véritable coffre."
        )
        ctk.CTkLabel(
            dialog,
            text=desc,
            font=ctk.CTkFont(size=11),
            text_color="#95a5a6",
            wraplength=440,
            justify="left",
        ).pack(padx=25, pady=(0, 15))

        pwd_frame = ctk.CTkFrame(dialog, fg_color="transparent")
        pwd_frame.pack(fill="x", padx=30, pady=5)

        ctk.CTkLabel(pwd_frame, text="Nouveau mot de passe de contrainte (min. 8 car.) :", anchor="w").pack(fill="x")
        pwd_entry = ctk.CTkEntry(pwd_frame, show="•")
        pwd_entry.pack(fill="x", pady=(2, 8))

        ctk.CTkLabel(pwd_frame, text="Confirmer le mot de passe :", anchor="w").pack(fill="x")
        confirm_entry = ctk.CTkEntry(pwd_frame, show="•")
        confirm_entry.pack(fill="x", pady=(2, 12))

        def save_duress():
            p1 = pwd_entry.get().strip()
            p2 = confirm_entry.get().strip()
            if not p1 or len(p1) < 8:
                messagebox.showerror("Erreur", "Le mot de passe de contrainte doit comporter au moins 8 caractères.", parent=dialog)
                return
            if p1 != p2:
                messagebox.showerror("Erreur", "Les deux mots de passe ne correspondent pas.", parent=dialog)
                return
            try:
                self.vault.setup_duress_vault(p1)
                messagebox.showinfo("Succès", "Coffre-leurre configuré avec succès !", parent=dialog)
                dialog.destroy()
            except Exception as e:
                messagebox.showerror("Erreur", str(e), parent=dialog)

        def disable_duress():
            if messagebox.askyesno("Confirmer", "Désactiver le coffre-leurre ?", parent=dialog):
                try:
                    self.vault.disable_duress_vault()
                    messagebox.showinfo("Succès", "Le coffre-leurre a été désactivé.", parent=dialog)
                    dialog.destroy()
                except Exception as e:
                    messagebox.showerror("Erreur", str(e), parent=dialog)

        btn_box = ctk.CTkFrame(dialog, fg_color="transparent")
        btn_box.pack(fill="x", padx=30, pady=10)

        ctk.CTkButton(btn_box, text="💾 Enregistrer", fg_color="#27ae60", hover_color="#219955", command=save_duress).pack(side="left", expand=True, fill="x", padx=3)
        if self.vault.is_duress_enabled():
            ctk.CTkButton(btn_box, text="❌ Désactiver", fg_color="#c0392b", hover_color="#962d22", command=disable_duress).pack(side="left", expand=True, fill="x", padx=3)
        ctk.CTkButton(btn_box, text="Fermer", fg_color="#7f8c8d", hover_color="#95a5a6", command=dialog.destroy).pack(side="left", expand=True, fill="x", padx=3)

    def _do_import(self):
        f = filedialog.askopenfilename(
            title="Importer des comptes depuis un fichier CSV",
            filetypes=[("Fichier CSV", "*.csv"), ("Tous les fichiers", "*.*")],
        )
        if f:
            try:
                imported = import_from_csv(f)
                if not imported:
                    messagebox.showinfo("Importation", "Aucun compte n'a été trouvé dans le fichier CSV.")
                    return
                for entry in imported:
                    self.vault.entries.append(entry)
                self.vault.save()
                self._refresh_entry_list()
                messagebox.showinfo("Importation réussie", f"{len(imported)} comptes ont été importés et chiffrés dans le coffre !")
            except Exception as e:
                messagebox.showerror("Erreur d'import", f"Impossible d'importer le fichier : {e}")

    def _do_export(self):
        f = filedialog.asksaveasfilename(
            title="Exporter vos comptes",
            defaultextension=".csv",
            filetypes=[
                ("CSV Compatible Bitwarden & Mobile (*.csv)", "*.csv"),
                ("Fichier CSV Standard (*.csv)", "*.csv"),
                ("Fichier JSON (*.json)", "*.json"),
            ],
        )
        if f:
            try:
                if f.endswith(".json"):
                    export_to_json(self.vault.entries, f)
                else:
                    # Exporte au format universel avec compatibilité Bitwarden et standard
                    export_to_bitwarden_csv(self.vault.entries, f)
                messagebox.showinfo(
                    "Exportation réussie",
                    f"Vos {len(self.vault.entries)} comptes ont été exportés dans :\n{f}\n\n"
                    "Ce fichier est compatible avec Bitwarden, KeePass, Strongbox et Excel.\n\n"
                    "⚠️ ATTENTION : Ce fichier contient vos identifiants en clair ! Supprimez-le après importation."
                )
            except Exception as e:
                messagebox.showerror("Erreur d'export", f"Impossible d'exporter les données : {e}")

    def _lock_vault(self):
        self._stop_usb_monitor.set()
        if self._inactivity_timer_id is not None:
            self.after_cancel(self._inactivity_timer_id)
            self._inactivity_timer_id = None
        if self._clipboard_timer_id is not None:
            self.after_cancel(self._clipboard_timer_id)
            self.clipboard_clear()
        if self._totp_timer_id is not None:
            self.after_cancel(self._totp_timer_id)
        self.vault.lock()
        try:
            import web.server as srv
            if srv.active_vault:
                srv.active_vault.lock()
                srv.active_vault = None
        except Exception:
            pass
        self.on_lock()

    def _watch_usb_device(self):
        """Surveille en continu la présence physique du lecteur / fichier clé USB."""
        while not self._stop_usb_monitor.is_set():
            time.sleep(1.0)
            if self._stop_usb_monitor.is_set():
                break
            if self.vault.keyfile_path and not os.path.exists(self.vault.keyfile_path):
                # La clé USB a été débranchée !
                self.after(0, self._on_usb_unplugged)
                break

    def _on_usb_unplugged(self):
        """Déclenché lorsque la clé USB est débranchée à chaud."""
        if not self.vault.is_unlocked:
            return
        self._lock_vault()
        messagebox.showwarning(
            "Sécurité Clé USB",
            "⚠️ La clé USB contenant votre passguard.key a été débranchée !\n\n"
            "Le coffre a été immédiatement verrouillé et la mémoire vive a été purgée.",
        )

    def _bind_activity_events(self):
        """Attache la surveillance d'activité utilisateur (clavier, souris)."""
        top = self.winfo_toplevel()
        top.bind_all("<Key>", self._on_user_activity, add="+")
        top.bind_all("<Button>", self._on_user_activity, add="+")
        top.bind_all("<Motion>", self._on_user_activity, add="+")

    def _on_user_activity(self, event=None):
        """Réinitialise l'horloge d'inactivité à chaque interaction."""
        self._last_activity_time = time.time()

    def _schedule_inactivity_check(self):
        """Vérifie périodiquement si le délai d'inactivité a été dépassé."""
        if not self.vault.is_unlocked:
            return
        elapsed = time.time() - self._last_activity_time
        if elapsed >= self._auto_lock_seconds:
            self._lock_vault()
            messagebox.showinfo(
                "Verrouillage Automatique",
                f"Le coffre a été verrouillé suite à {int(self._auto_lock_seconds // 60)} minutes d'inactivité.",
            )
            return
        self._inactivity_timer_id = self.after(10000, self._schedule_inactivity_check)

    def _trigger_autotype(self, entry: VaultEntry):
        """Lance la saisie automatique globale avec compte à rebours 3s."""
        countdown_win = ctk.CTkToplevel(self)
        countdown_win.title("⚡ Saisie Automatique")
        countdown_win.geometry("400x220")
        countdown_win.attributes("-topmost", True)
        countdown_win.resizable(False, False)

        title_lbl = ctk.CTkLabel(
            countdown_win,
            text=f"⚡ Auto-Type : {entry.title}",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#e67e22",
        )
        title_lbl.pack(pady=(18, 6))

        info_lbl = ctk.CTkLabel(
            countdown_win,
            text="Basculez sur la fenêtre de connexion (navigateur, appli)...\nPlacez le curseur dans le premier champ.",
            font=ctk.CTkFont(size=12),
            text_color="#bdc3c7",
        )
        info_lbl.pack(pady=4)

        count_lbl = ctk.CTkLabel(
            countdown_win,
            text="3",
            font=ctk.CTkFont(size=40, weight="bold"),
            text_color="#f39c12",
        )
        count_lbl.pack(pady=8)

        def step(remaining):
            if not countdown_win.winfo_exists():
                return
            if remaining > 0:
                count_lbl.configure(text=str(remaining))
                self.after(1000, lambda: step(remaining - 1))
            else:
                count_lbl.configure(text="Saisie en cours...", font=ctk.CTkFont(size=16, weight="bold"))
                countdown_win.after(300, countdown_win.destroy)

                def run_autotype():
                    time.sleep(0.15)
                    from core.autotype import execute_autotype
                    execute_autotype(
                        username=entry.username,
                        password=entry.password,
                        sequence="{USERNAME}{TAB}{PASSWORD}{ENTER}",
                    )

                threading.Thread(target=run_autotype, daemon=True).start()

        self.after(1000, lambda: step(2))

    def _open_emergency_kit(self):
        """Génère la fiche de secours Emergency Kit et l'ouvre dans le navigateur."""
        try:
            kit_path = export_emergency_kit_to_file(
                vault_path=self.vault.filepath,
                keyfile_bytes=getattr(self.vault, "_keyfile_bytes", None),
                keyfile_path=self.vault.keyfile_path,
            )
            abs_url = f"file:///{os.path.abspath(kit_path).replace(os.sep, '/')}"
            webbrowser.open(abs_url)
            messagebox.showinfo(
                "Fiche de Secours Générée",
                f"Votre Fiche de Secours d'Urgence a été générée avec succès :\n{kit_path}\n\n"
                "Elle a été ouverte dans votre navigateur pour impression ou enregistrement en PDF.",
            )
        except Exception as exc:
            messagebox.showerror("Erreur", f"Impossible de générer la fiche de secours : {exc}")

    def _open_backups_dialog(self):
        """Ouvre la boîte de dialogue de gestion des sauvegardes versionnées."""
        backups = list_vault_backups(self.vault.filepath)
        dlg = ctk.CTkToplevel(self)
        dlg.title("💾 Sauvegardes Automatiques Versionnées")
        dlg.geometry("560x420")
        dlg.attributes("-topmost", True)
        dlg.resizable(False, False)

        top_frame = ctk.CTkFrame(dlg, fg_color="transparent")
        top_frame.pack(fill="x", padx=15, pady=(15, 10))

        title = ctk.CTkLabel(
            top_frame,
            text="💾 Sauvegardes Versionnées (.vault.bak)",
            font=ctk.CTkFont(size=16, weight="bold"),
        )
        title.pack(side="left")

        folder_btn = ctk.CTkButton(
            top_frame,
            text="📁 Ouvrir dossier",
            width=110,
            fg_color="#34495e",
            hover_color="#2c3e50",
            command=lambda: os.startfile(get_backup_directory(self.vault.filepath)) if hasattr(os, "startfile") else webbrowser.open(get_backup_directory(self.vault.filepath)),
        )
        folder_btn.pack(side="right")

        scroll = ctk.CTkScrollableFrame(dlg, width=520, height=310)
        scroll.pack(fill="both", expand=True, padx=15, pady=(0, 15))

        if not backups:
            no_lbl = ctk.CTkLabel(
                scroll,
                text="Aucune sauvegarde disponible pour le moment.\nLes sauvegardes sont créées automatiquement à chaque modification du coffre.",
                text_color="#7f8c8d",
            )
            no_lbl.pack(pady=40)
            return

        for idx, b in enumerate(backups):
            row = ctk.CTkFrame(scroll, fg_color="#1c2833", corner_radius=6)
            row.pack(fill="x", pady=4, padx=5)

            info_f = ctk.CTkFrame(row, fg_color="transparent")
            info_f.pack(side="left", padx=10, pady=8)

            lbl_date = ctk.CTkLabel(
                info_f,
                text=f"📅 {b['created_at']}   ({b['size']} octets)",
                font=ctk.CTkFont(size=12, weight="bold"),
            )
            lbl_date.pack(anchor="w")

            lbl_name = ctk.CTkLabel(
                info_f,
                text=b["filename"],
                font=ctk.CTkFont(family="Consolas", size=10),
                text_color="#95a5a6",
            )
            lbl_name.pack(anchor="w")

            def make_restore_cmd(bk_path=b["filepath"], bk_date=b["created_at"]):
                def do_restore():
                    if messagebox.askyesno(
                        "Confirmer la Restauration",
                        f"Êtes-vous sûr de vouloir restaurer la sauvegarde du {bk_date} ?\n\n"
                        "Une copie préventive de votre coffre actuel sera automatiquement conservée.",
                    ):
                        try:
                            restore_vault_backup(bk_path, self.vault.filepath)
                            # Réouverture du coffre
                            self.vault = Vault.open_vault(
                                self.vault.filepath,
                                self.vault._master_password,
                                keyfile_path=self.vault.keyfile_path,
                                keyfile_bytes=getattr(self.vault, "_keyfile_bytes", None),
                            )
                            self._refresh_entry_list()
                            dlg.destroy()
                            messagebox.showinfo("Restauration Réussie", "Le coffre a été restauré avec succès !")
                        except Exception as exc:
                            messagebox.showerror("Erreur", f"Échec de la restauration : {exc}")
                return do_restore

            res_btn = ctk.CTkButton(
                row,
                text="Restaurer",
                width=85,
                fg_color="#27ae60",
                hover_color="#219955",
                command=make_restore_cmd(),
            )
            res_btn.pack(side="right", padx=10, pady=8)
