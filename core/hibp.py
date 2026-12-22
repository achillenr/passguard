"""
Client de vérification des fuites de mots de passe Have I Been Pwned.
Utilise le modèle mathématique de K-Anonymat (Zero-Knowledge vis-à-vis du service tiers).
"""

import hashlib
import urllib.request
import urllib.error
from typing import Tuple


def check_pwned_password(password: str) -> Tuple[int, str]:
    """
    Vérifie si un mot de passe apparaît dans des fuites de données publiques.
    
    Retourne (nombre_occurrences, message_explicatif).
    Grâce au K-Anonymat, seuls les 5 premiers caractères du hash SHA-1 sont transmis.
    Le mot de passe en clair ne quitte JAMAIS votre machine.
    """
    if not password:
        return 0, "Mot de passe vide."

    # 1. Calcul du hash SHA-1 en majuscules
    sha1_hash = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    prefix = sha1_hash[:5]
    suffix = sha1_hash[5:]

    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    headers = {
        "User-Agent": "PassGuard-SecureVault-Client",
        "Add-Padding": "true",  # Protection supplémentaire contre l'analyse de trafic
    }

    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=6) as response:  # nosec B310 - fixed HTTPS HIBP endpoint
            content = response.read().decode("utf-8")
    except urllib.error.URLError as exc:
        raise ConnectionError(f"Impossible de joindre le service de vérification : {exc}") from exc
    except Exception as exc:
        raise RuntimeError(f"Erreur lors de la vérification : {exc}") from exc

    # 2. Recherche locale du suffixe parmi la liste renvoyée
    for line in content.splitlines():
        parts = line.strip().split(":")
        if len(parts) >= 2:
            returned_suffix, count_str = parts[0], parts[1]
            if returned_suffix == suffix:
                count = int(count_str)
                return count, f"⚠️ Ce mot de passe a été compromis dans {count:,} fuites de données publiques !"

    return 0, "✅ Aucun compromis détecté dans les bases de fuites connues."
