"""
Générateur de mots de passe cryptographiquement sécurisé pour PassGuard.
Utilise le CSPRNG système (module secrets de Python).
"""

import math
import secrets
import string
from typing import Tuple

AMBIGUOUS_CHARS = "l1IO0o"
SPECIAL_SYMBOLS = "!@#$%^&*()-_=+[]{}|;:,.<>?"


def generate_password(
    length: int = 16,
    include_uppercase: bool = True,
    include_lowercase: bool = True,
    include_digits: bool = True,
    include_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """
    Génère un mot de passe sécurisé et imprévisible.
    Garantit la présence d'au moins un caractère de chaque type sélectionné.
    """
    if length < 6:
        raise ValueError("La longueur minimale d'un mot de passe est de 6 caractères.")

    pools = []
    required_chars = []

    if include_lowercase:
        chars = string.ascii_lowercase
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in AMBIGUOUS_CHARS)
        if chars:
            pools.append(chars)
            required_chars.append(secrets.choice(chars))

    if include_uppercase:
        chars = string.ascii_uppercase
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in AMBIGUOUS_CHARS)
        if chars:
            pools.append(chars)
            required_chars.append(secrets.choice(chars))

    if include_digits:
        chars = string.digits
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in AMBIGUOUS_CHARS)
        if chars:
            pools.append(chars)
            required_chars.append(secrets.choice(chars))

    if include_symbols:
        chars = SPECIAL_SYMBOLS
        if exclude_ambiguous:
            chars = "".join(c for c in chars if c not in AMBIGUOUS_CHARS)
        if chars:
            pools.append(chars)
            required_chars.append(secrets.choice(chars))

    if not pools:
        raise ValueError("Au moins un jeu de caractères doit être sélectionné.")

    all_allowed = "".join(pools)
    remaining_length = length - len(required_chars)

    if remaining_length < 0:
        # Si la longueur demandée est inférieure au nombre de catégories choisies
        password_chars = required_chars[:length]
    else:
        password_chars = required_chars + [secrets.choice(all_allowed) for _ in range(remaining_length)]

    # Mélange sécurisé avec Fisher-Yates basé sur SystemRandom
    rng = secrets.SystemRandom()
    rng.shuffle(password_chars)

    return "".join(password_chars)


def calculate_entropy(password: str) -> Tuple[float, str, str]:
    """
    Calcule l'entropie théorique en bits d'un mot de passe : E = L * log2(R).
    Retourne (bits, description_fr, code_couleur_hex).
    """
    if not password:
        return 0.0, "Vide", "#888888"

    pool_size = 0
    has_lower = any(c in string.ascii_lowercase for c in password)
    has_upper = any(c in string.ascii_uppercase for c in password)
    has_digit = any(c in string.digits for c in password)
    has_symbol = any(c in SPECIAL_SYMBOLS or (c in string.punctuation) for c in password)

    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += 32

    if pool_size == 0:
        pool_size = 256  # Autres caractères Unicode

    entropy = len(password) * math.log2(pool_size)

    if entropy < 36:
        return entropy, "Très faible", "#e74c3c"
    elif entropy < 55:
        return entropy, "Faible", "#e67e22"
    elif entropy < 75:
        return entropy, "Moyen", "#f1c40f"
    elif entropy < 100:
        return entropy, "Fort", "#2ecc71"
    else:
        return entropy, "Très fort", "#27ae60"
