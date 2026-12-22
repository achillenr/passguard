"""
Moteur d'authentification à deux facteurs TOTP (Time-Based One-Time Password).
Implémente la norme RFC 6238 et RFC 4226 en pur Python.
"""

import base64
import hashlib
import hmac
import struct
import time
from urllib.parse import urlparse, parse_qs
from typing import Optional, Tuple


def normalize_secret(secret_or_uri: str) -> str:
    """
    Extrait et nettoie la clé secrète Base32.
    Prend en charge les chaînes brutes ou les URI otpauth://totp/...
    """
    s = secret_or_uri.strip()
    if s.lower().startswith("otpauth://"):
        parsed = urlparse(s)
        qs = parse_qs(parsed.query)
        if "secret" in qs and qs["secret"]:
            s = qs["secret"][0]

    # Suppression des espaces et tirets fréquents dans les clés manuelles
    s = s.replace(" ", "").replace("-", "").upper()
    return s


def validate_secret(secret: str) -> bool:
    """Vérifie si la clé secrète est un Base32 valide."""
    clean = normalize_secret(secret)
    if not clean:
        return False
    # Ajout du padding Base32 si manquant
    missing_padding = len(clean) % 8
    if missing_padding:
        clean += "=" * (8 - missing_padding)
    try:
        base64.b32decode(clean, casefold=True)
        return True
    except Exception:
        return False


def generate_totp(
    secret: str,
    interval: int = 30,
    digits: int = 6,
    for_time: Optional[float] = None,
) -> str:
    """
    Génère le code TOTP à 6 chiffres pour l'instant T (par défaut maintenant).
    Conforme à la spécification RFC 6238.
    """
    clean_secret = normalize_secret(secret)
    missing_padding = len(clean_secret) % 8
    if missing_padding:
        clean_secret += "=" * (8 - missing_padding)

    try:
        key_bytes = base64.b32decode(clean_secret, casefold=True)
    except Exception as exc:
        raise ValueError(f"Clé secrète TOTP Base32 invalide : {exc}") from exc

    if for_time is None:
        for_time = time.time()

    counter = int(for_time // interval)
    counter_bytes = struct.pack(">Q", counter)

    # HMAC-SHA1
    hmac_hash = hmac.new(key_bytes, counter_bytes, hashlib.sha1).digest()

    # Dynamic truncation (RFC 4226 section 5.4)
    offset = hmac_hash[-1] & 0x0F
    code_int = struct.unpack(">I", hmac_hash[offset : offset + 4])[0] & 0x7FFFFFFF
    token = code_int % (10 ** digits)

    return f"{token:0{digits}d}"


def get_remaining_seconds(interval: int = 30, for_time: Optional[float] = None) -> int:
    """Retourne le nombre de secondes restantes avant le prochain renouvellement du code."""
    if for_time is None:
        for_time = time.time()
    return interval - (int(for_time) % interval)
