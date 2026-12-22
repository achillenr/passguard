"""
Module d'importation et d'exportation pour PassGuard.
Prend en charge le format CSV universel (compatible Bitwarden, Chrome, KeePass) et JSON.
"""

import csv
import json
from typing import List
from core.vault import VaultEntry


CSV_HEADERS = ["title", "username", "password", "url", "notes", "category", "totp_secret"]
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _sanitize_csv_cell(value) -> str:
    """Neutralise l'injection de formules CSV (Excel / LibreOffice)."""
    text = "" if value is None else str(value)
    if text.startswith(_FORMULA_PREFIXES):
        return f"'{text}"
    return text


def export_to_csv(entries: List[VaultEntry], filepath: str) -> None:
    """Exporte les entrées dans un fichier CSV (avec protection contre l'injection de formules)."""
    with open(filepath, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(CSV_HEADERS)
        for e in entries:
            writer.writerow([
                _sanitize_csv_cell(e.title),
                _sanitize_csv_cell(e.username),
                _sanitize_csv_cell(e.password),
                _sanitize_csv_cell(e.url),
                _sanitize_csv_cell(e.notes),
                _sanitize_csv_cell(e.category),
                _sanitize_csv_cell(getattr(e, "totp_secret", "")),
            ])


def export_to_bitwarden_csv(entries: List[VaultEntry], filepath: str) -> None:
    """Exporte les entrées au format CSV standard Bitwarden / KeePass / Mobile."""
    headers = [
        "folder", "favorite", "type", "name", "notes", "fields",
        "reprompt", "login_uri", "login_username", "login_password", "login_totp"
    ]
    with open(filepath, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        for e in entries:
            writer.writerow([
                _sanitize_csv_cell(e.category or "Général"),
                0,
                "login",
                _sanitize_csv_cell(e.title),
                _sanitize_csv_cell(e.notes or ""),
                "",
                0,
                _sanitize_csv_cell(e.url or ""),
                _sanitize_csv_cell(e.username or ""),
                _sanitize_csv_cell(e.password or ""),
                _sanitize_csv_cell(getattr(e, "totp_secret", "") or ""),
            ])


def export_to_json(entries: List[VaultEntry], filepath: str) -> None:
    """Exporte les entrées dans un fichier JSON non chiffré."""
    data = [e.to_dict() for e in entries]
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump({"entries": data}, f, ensure_ascii=False, indent=2)


def import_from_csv(filepath: str) -> List[VaultEntry]:
    """
    Importe des entrées depuis un fichier CSV.
    Reconnaît les en-têtes standard de Chrome, Firefox, Bitwarden ou PassGuard.
    """
    new_entries: List[VaultEntry] = []
    with open(filepath, "r", encoding="utf-8-sig", errors="replace") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            return []

        # Normalisation des noms de colonnes en minuscules
        field_map = {fn.strip().lower(): fn for fn in reader.fieldnames}

        def get_val(row, *aliases):
            for a in aliases:
                col = field_map.get(a.lower())
                if col and row.get(col):
                    return row[col].strip()
            return ""

        for row in reader:
            title = get_val(row, "title", "name", "service", "titre")
            username = get_val(row, "username", "login", "user", "identifiant", "email")
            password = get_val(row, "password", "motdepasse", "secret", "mot de passe")
            url = get_val(row, "url", "uri", "site", "adresse", "website")
            notes = get_val(row, "notes", "comments", "remarques")
            category = get_val(row, "category", "folder", "groupe", "catégorie") or "Général"
            totp = get_val(row, "totp_secret", "totp", "otp", "2fa")

            if title or username or password:
                entry = VaultEntry.create(
                    title=title or url or "Compte sans titre",
                    username=username,
                    password=password,
                    url=url,
                    notes=notes,
                    category=category,
                    totp_secret=totp,
                )
                new_entries.append(entry)

    return new_entries
