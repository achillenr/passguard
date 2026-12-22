"""
Dialogue avancé de génération de mots de passe et phrases de passe (Diceware) pour PassGuard.
"""

import customtkinter as ctk
from typing import Optional, Callable

from core.generator import generate_password, calculate_entropy
from core.passphrase import generate_passphrase


class PasswordGeneratorDialog(ctk.CTkToplevel):
    def __init__(
        self,
        parent,
        on_password_selected: Optional[Callable[[str], None]] = None,
    ):
        super().__init__(parent)
        self.parent = parent
        self.on_password_selected = on_password_selected

        self.title("Générateur Cryptographique de Mots de Passe & Passphrases")
        self.geometry("560x540")
        self.resizable(False, False)
        self.grab_set()

        self._build_ui()
        self._regenerate_password()

    def _build_ui(self):
        self.configure(fg_color="#161f2c")
        self.grid_columnconfigure(0, weight=1)

        # Onglets : Mot de passe classique vs Passphrase Diceware
        self.tabview = ctk.CTkTabview(
            self,
            width=520,
            fg_color="#111827",
            segmented_button_selected_color="#3b82f6",
            segmented_button_selected_hover_color="#2563eb",
            segmented_button_unselected_color="#1f2937",
            segmented_button_unselected_hover_color="#374151",
            corner_radius=10,
        )
        self.tabview.grid(row=0, column=0, padx=20, pady=(10, 5))

        self.tab_pwd = self.tabview.add("Mot de passe aléatoire")
        self.tab_passphrase = self.tabview.add("Phrase de passe (Diceware)")

        self._build_pwd_tab()
        self._build_passphrase_tab()

        # Cadre d'affichage du résultat en bas
        result_card = ctk.CTkFrame(self, fg_color="#0b1017", border_width=1, border_color="#30363d", corner_radius=10)
        result_card.grid(row=1, column=0, padx=20, pady=10, sticky="ew")
        result_card.grid_columnconfigure(0, weight=1)

        self.preview_entry = ctk.CTkEntry(
            result_card,
            font=ctk.CTkFont(family="Consolas", size=15),
            justify="center",
            height=40,
            fg_color="#0b1017",
            border_color="#30363d",
            corner_radius=8,
        )
        self.preview_entry.grid(row=0, column=0, padx=(10, 5), pady=10, sticky="ew")

        copy_btn = ctk.CTkButton(
            result_card,
            text="Copier",
            width=80,
            fg_color="#10b981",
            hover_color="#059669",
            corner_radius=6,
            command=self._copy_result,
        )
        copy_btn.grid(row=0, column=1, padx=(5, 10), pady=10)

        # Entropie et badge de force
        info_frame = ctk.CTkFrame(self, fg_color="transparent")
        info_frame.grid(row=2, column=0, padx=20, pady=2, sticky="ew")
        info_frame.grid_columnconfigure((0, 1), weight=1)

        self.entropy_label = ctk.CTkLabel(
            info_frame,
            text="Entropie : 0 bits",
            font=ctk.CTkFont(size=12),
        )
        self.entropy_label.grid(row=0, column=0, sticky="w")

        self.strength_badge = ctk.CTkLabel(
            info_frame,
            text="Force : Fort",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#2ecc71",
        )
        self.strength_badge.grid(row=0, column=1, sticky="e")

        # Boutons d'action en bas
        actions_frame = ctk.CTkFrame(self, fg_color="transparent")
        actions_frame.grid(row=3, column=0, padx=20, pady=(10, 15), sticky="ew")
        actions_frame.grid_columnconfigure((0, 1), weight=1)

        regen_btn = ctk.CTkButton(
            actions_frame,
            text="🔄 Regénérer",
            fg_color="#34495e",
            hover_color="#2c3e50",
            command=self._on_regenerate_clicked,
        )
        regen_btn.grid(row=0, column=0, padx=5, sticky="ew")

        if self.on_password_selected:
            apply_btn = ctk.CTkButton(
                actions_frame,
                text="✔ Utiliser ce mot de passe",
                fg_color="#27ae60",
                hover_color="#219955",
                command=self._apply_and_close,
            )
            apply_btn.grid(row=0, column=1, padx=5, sticky="ew")
        else:
            close_btn = ctk.CTkButton(
                actions_frame,
                text="Fermer",
                fg_color="#7f8c8d",
                hover_color="#95a5a6",
                command=self.destroy,
            )
            close_btn.grid(row=0, column=1, padx=5, sticky="ew")

    def _build_pwd_tab(self):
        tab = self.tab_pwd
        tab.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(tab, text="Longueur :").grid(row=0, column=0, padx=10, pady=8, sticky="w")

        self.length_label = ctk.CTkLabel(tab, text="18 caractères", font=ctk.CTkFont(weight="bold"))
        self.length_label.grid(row=0, column=2, padx=10, pady=8, sticky="e")

        self.length_slider = ctk.CTkSlider(
            tab,
            from_=8,
            to=64,
            number_of_steps=56,
            command=self._on_length_slider_change,
        )
        self.length_slider.set(18)
        self.length_slider.grid(row=0, column=1, padx=10, pady=8, sticky="ew")

        options_frame = ctk.CTkFrame(tab, fg_color="transparent")
        options_frame.grid(row=1, column=0, columnspan=3, padx=10, pady=5, sticky="ew")
        options_frame.grid_columnconfigure((0, 1), weight=1)

        self.upper_var = ctk.BooleanVar(value=True)
        self.lower_var = ctk.BooleanVar(value=True)
        self.digits_var = ctk.BooleanVar(value=True)
        self.symbols_var = ctk.BooleanVar(value=True)
        self.exclude_ambig_var = ctk.BooleanVar(value=False)

        ctk.CTkCheckBox(options_frame, text="Majuscules (A-Z)", variable=self.upper_var, command=self._regenerate_password).grid(row=0, column=0, pady=4, sticky="w")
        ctk.CTkCheckBox(options_frame, text="Minuscules (a-z)", variable=self.lower_var, command=self._regenerate_password).grid(row=0, column=1, pady=4, sticky="w")
        ctk.CTkCheckBox(options_frame, text="Chiffres (0-9)", variable=self.digits_var, command=self._regenerate_password).grid(row=1, column=0, pady=4, sticky="w")
        ctk.CTkCheckBox(options_frame, text="Symboles (!@#$)", variable=self.symbols_var, command=self._regenerate_password).grid(row=1, column=1, pady=4, sticky="w")
        ctk.CTkCheckBox(options_frame, text="Exclure ambigus (l, 1, O, 0)", variable=self.exclude_ambig_var, command=self._regenerate_password).grid(row=2, column=0, columnspan=2, pady=4, sticky="w")

    def _build_passphrase_tab(self):
        tab = self.tab_passphrase
        tab.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(tab, text="Nombre de mots :").grid(row=0, column=0, padx=10, pady=8, sticky="w")

        self.words_label = ctk.CTkLabel(tab, text="5 mots", font=ctk.CTkFont(weight="bold"))
        self.words_label.grid(row=0, column=2, padx=10, pady=8, sticky="e")

        self.words_slider = ctk.CTkSlider(
            tab,
            from_=3,
            to=7,
            number_of_steps=4,
            command=self._on_words_slider_change,
        )
        self.words_slider.set(5)
        self.words_slider.grid(row=0, column=1, padx=10, pady=8, sticky="ew")

        # Séparateur
        ctk.CTkLabel(tab, text="Séparateur :").grid(row=1, column=0, padx=10, pady=8, sticky="w")
        self.separator_var = ctk.StringVar(value="-")
        sep_menu = ctk.CTkOptionMenu(
            tab,
            values=["-", "Espace", "_", ".", "#"],
            variable=self.separator_var,
            command=lambda v: self._regenerate_passphrase(),
        )
        sep_menu.grid(row=1, column=1, padx=10, pady=8, sticky="w")

        # Options
        opts_frame = ctk.CTkFrame(tab, fg_color="transparent")
        opts_frame.grid(row=2, column=0, columnspan=3, padx=10, pady=5, sticky="ew")
        opts_frame.grid_columnconfigure((0, 1), weight=1)

        self.capitalize_var = ctk.BooleanVar(value=True)
        self.number_var = ctk.BooleanVar(value=True)

        ctk.CTkCheckBox(opts_frame, text="Majuscule au début de chaque mot", variable=self.capitalize_var, command=self._regenerate_passphrase).grid(row=0, column=0, pady=4, sticky="w")
        ctk.CTkCheckBox(opts_frame, text="Insérer un nombre aléatoire (ex: 42)", variable=self.number_var, command=self._regenerate_passphrase).grid(row=0, column=1, pady=4, sticky="w")

    def _on_length_slider_change(self, value):
        self.length_label.configure(text=f"{int(value)} caractères")
        self._regenerate_password()

    def _on_words_slider_change(self, value):
        self.words_label.configure(text=f"{int(value)} mots")
        self._regenerate_passphrase()

    def _on_regenerate_clicked(self):
        current_tab = self.tabview.get()
        if current_tab == "Phrase de passe (Diceware)":
            self._regenerate_passphrase()
        else:
            self._regenerate_password()

    def _regenerate_password(self):
        if not any([self.upper_var.get(), self.lower_var.get(), self.digits_var.get(), self.symbols_var.get()]):
            self.lower_var.set(True)

        length = int(self.length_slider.get())
        pwd = generate_password(
            length=length,
            include_uppercase=self.upper_var.get(),
            include_lowercase=self.lower_var.get(),
            include_digits=self.digits_var.get(),
            include_symbols=self.symbols_var.get(),
            exclude_ambiguous=self.exclude_ambig_var.get(),
        )
        self.preview_entry.delete(0, "end")
        self.preview_entry.insert(0, pwd)

        entropy, strength, color = calculate_entropy(pwd)
        self.entropy_label.configure(text=f"Entropie : {entropy:.1f} bits")
        self.strength_badge.configure(text=f"Force : {strength}", text_color=color)

    def _regenerate_passphrase(self):
        num_words = int(self.words_slider.get())
        sep = self.separator_var.get()
        if sep == "Espace":
            sep = " "

        phrase, entropy = generate_passphrase(
            num_words=num_words,
            separator=sep,
            capitalize_words=self.capitalize_var.get(),
            include_number=self.number_var.get(),
        )
        self.preview_entry.delete(0, "end")
        self.preview_entry.insert(0, phrase)

        strength = "Très fort" if entropy >= 60 else "Fort"
        color = "#27ae60" if entropy >= 60 else "#2ecc71"
        self.entropy_label.configure(text=f"Entropie : {entropy:.1f} bits (Diceware)")
        self.strength_badge.configure(text=f"Force : {strength}", text_color=color)

    def _copy_result(self):
        res = self.preview_entry.get()
        if res:
            self.clipboard_clear()
            self.clipboard_append(res)
            self.entropy_label.configure(text="✔ Copié dans le presse-papier !")

    def _apply_and_close(self):
        res = self.preview_entry.get()
        if self.on_password_selected and res:
            self.on_password_selected(res)
        self.destroy()
