"""
Dialogue d'audit de santé et de sécurité du coffre-fort pour PassGuard.
"""

import threading
import customtkinter as ctk
from core.vault import Vault
from core.audit import analyze_vault_health


class AuditDialog(ctk.CTkToplevel):
    def __init__(self, parent, vault: Vault):
        super().__init__(parent)
        self.parent = parent
        self.vault = vault

        self.title("Tableau de Bord : Audit de Santé du Coffre-Fort")
        self.geometry("620x680")
        self.resizable(False, False)
        self.grab_set()

        self._build_ui()
        self._run_audit(check_hibp=False)

    def _build_ui(self):
        self.grid_columnconfigure(0, weight=1)

        # En-tête
        ctk.CTkLabel(
            self,
            text="📊 Diagnostic de Sécurité du Coffre",
            font=ctk.CTkFont(size=20, weight="bold"),
        ).grid(row=0, column=0, padx=20, pady=(20, 5))

        # Carte Score
        score_card = ctk.CTkFrame(self, corner_radius=12)
        score_card.grid(row=1, column=0, padx=20, pady=10, sticky="ew")
        score_card.grid_columnconfigure(0, weight=1)

        self.score_lbl = ctk.CTkLabel(
            score_card,
            text="-- / 100",
            font=ctk.CTkFont(size=38, weight="bold"),
            text_color="#2ecc71",
        )
        self.score_lbl.pack(pady=(15, 2))

        self.rating_lbl = ctk.CTkLabel(
            score_card,
            text="Analyse en cours...",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#95a5a6",
        )
        self.rating_lbl.pack(pady=(0, 15))

        # Bouton Audit HIBP en masse
        self.hibp_btn = ctk.CTkButton(
            self,
            text="🔍 Vérifier les fuites en masse (K-Anonymat HIBP)",
            fg_color="#e67e22",
            hover_color="#d35400",
            command=lambda: self._run_audit(check_hibp=True),
        )
        self.hibp_btn.grid(row=2, column=0, padx=20, pady=(0, 10), sticky="ew")

        # Zone scrollable de détails des alertes
        self.scroll_details = ctk.CTkScrollableFrame(self, height=360, corner_radius=8)
        self.scroll_details.grid(row=3, column=0, padx=20, pady=(0, 15), sticky="nsew")
        self.scroll_details.grid_columnconfigure(0, weight=1)

        # Bouton fermer
        ctk.CTkButton(
            self,
            text="Fermer",
            fg_color="#34495e",
            hover_color="#2c3e50",
            command=self.destroy,
        ).grid(row=4, column=0, padx=20, pady=(0, 20), sticky="ew")

    def _run_audit(self, check_hibp: bool = False):
        self.rating_lbl.configure(text="Analyse en cours...", text_color="#f39c12")
        self.hibp_btn.configure(state="disabled")

        def task():
            report = analyze_vault_health(self.vault, check_hibp_online=check_hibp)
            self.after(0, lambda: self._display_report(report))

        threading.Thread(target=task, daemon=True).start()

    def _display_report(self, report: dict):
        self.hibp_btn.configure(state="normal")
        self.score_lbl.configure(text=f"{report['score']} / 100", text_color=report["color"])
        self.rating_lbl.configure(text=report["rating"], text_color=report["color"])

        for w in self.scroll_details.winfo_children():
            w.destroy()

        if report["total"] == 0:
            ctk.CTkLabel(self.scroll_details, text="Le coffre ne contient aucun compte actif.").pack(pady=20)
            return

        # 1. Mots de passe faibles
        weak = report["weak_entries"]
        if weak:
            sec_lbl = ctk.CTkLabel(
                self.scroll_details,
                text=f"⚠️ {len(weak)} mot(s) de passe faible(s) détecté(s) :",
                font=ctk.CTkFont(weight="bold"),
                text_color="#e74c3c",
                anchor="w",
            )
            sec_lbl.pack(fill="x", pady=(10, 4))
            for item in weak:
                lbl = ctk.CTkLabel(
                    self.scroll_details,
                    text=f"  • {item['title']} ({item['username']}) — Entropie : {item['entropy']} bits ({item['strength']})",
                    font=ctk.CTkFont(size=11),
                    anchor="w",
                )
                lbl.pack(fill="x", padx=10, pady=1)

        # 2. Mots de passe réutilisés
        reused = report["reused_groups"]
        if reused:
            sec_lbl = ctk.CTkLabel(
                self.scroll_details,
                text=f"⚠️ Mots de passe réutilisés ({len(reused)} groupe(s)) :",
                font=ctk.CTkFont(weight="bold"),
                text_color="#f39c12",
                anchor="w",
            )
            sec_lbl.pack(fill="x", pady=(10, 4))
            for g in reused:
                titles = ", ".join(e["title"] for e in g["entries"])
                lbl = ctk.CTkLabel(
                    self.scroll_details,
                    text=f"  • Partagé entre {g['count']} comptes : {titles}",
                    font=ctk.CTkFont(size=11),
                    anchor="w",
                )
                lbl.pack(fill="x", padx=10, pady=1)

        # 3. Mots de passe compromis dans des fuites
        breached = report.get("breached_entries", [])
        if breached:
            sec_lbl = ctk.CTkLabel(
                self.scroll_details,
                text=f"🚨 Mots de passe apparus dans des fuites publiques :",
                font=ctk.CTkFont(weight="bold"),
                text_color="#e74c3c",
                anchor="w",
            )
            sec_lbl.pack(fill="x", pady=(10, 4))
            for item in breached:
                lbl = ctk.CTkLabel(
                    self.scroll_details,
                    text=f"  • {item['title']} : présent dans {item['breach_count']:,} bases piratées !",
                    font=ctk.CTkFont(size=11),
                    anchor="w",
                )
                lbl.pack(fill="x", padx=10, pady=1)

        # 4. Comptes sans 2FA
        missing_2fa = report["missing_2fa_entries"]
        if missing_2fa:
            sec_lbl = ctk.CTkLabel(
                self.scroll_details,
                text=f"ℹ️ {len(missing_2fa)} compte(s) sans clé 2FA/TOTP configurée.",
                font=ctk.CTkFont(size=11),
                text_color="#95a5a6",
                anchor="w",
            )
            sec_lbl.pack(fill="x", pady=(15, 4))

        if not weak and not reused and not breached:
            ctk.CTkLabel(
                self.scroll_details,
                text="✅ Parfait ! Aucun doublon ni mot de passe faible dans votre coffre.",
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color="#27ae60",
            ).pack(pady=30)
