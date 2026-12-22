"""
Module de cryptographie renforcé de grade militaire pour PassGuard v6.0 :
1. Dérivation de clé Argon2id (128 Mo RAM, 4 passes) générant une graine maîtresse de 512 bits.
2. Séparation stricte de domaine par HKDF-SHA512 (RFC 5869).
3. Double chiffrement en cascade multi-chiffreurs : AES-256-GCM + ChaCha20-Poly1305.
4. Masquage de métadonnées par padding aléatoire (alignement sur des blocs de 4 096 octets).
5. Chiffrement éphémère en mémoire vive (RAM) via ProtectedSecret (anti-RAM-dump).
6. Rétrocompatibilité totale avec les coffres version 1 (AES-GCM simple).
"""

import base64
import ctypes
import hashlib
import json
import os
import secrets
from typing import Dict, Any, Optional, Tuple

from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

from core.secure_mem import SecureBuffer


# --- Paramètres cryptographiques v6.0 ---
DEFAULT_ARGON2_TIME_COST = 4
DEFAULT_ARGON2_MEMORY_COST = 131072  # 128 Mio (en KiB)
DEFAULT_ARGON2_PARALLELISM = 4

ARGON2_KEY_LEN = 32         # 256 bits (utilisé en v1)
ARGON2_SEED_LEN = 64        # 512 bits (utilisé en v2 pour HKDF)

SALT_SIZE = 32              # 256 bits d'aléa pour le sel v2
SALT_SIZE_V1 = 16           # 128 bits pour rétrocompatibilité v1
NONCE_SIZE = 12             # 96 bits (standard AEAD AES-GCM et ChaCha20-Poly1305)
KEYFILE_SIZE = 256          # 2048 bits d'entropie pour la clé USB matérielle

PAD_BLOCK_SIZE = 4096       # Alignement de taille par blocs de 4 Ko
MIN_PAD_SIZE = 256          # Minimum de 256 octets d'aléa pur de masquage

ASSOCIATED_DATA = b"PassGuard-v1"
ASSOCIATED_DATA_V1 = b"PassGuard-v1"
ASSOCIATED_DATA_V2_AES = b"PassGuard-v2-InnerAES"
ASSOCIATED_DATA_V2_CHACHA = b"PassGuard-v2-OuterChaCha"
ASSOCIATED_DATA_V3_AES = b"PassGuard-v3-InnerAES"
ASSOCIATED_DATA_V3_CHACHA = b"PassGuard-v3-OuterChaCha"
COMBINE_DOMAIN_V3 = b"PassGuard-v3-Combine"


class CryptoError(Exception):
    """Erreur de base pour les opérations cryptographiques."""
    pass


class AuthenticationError(CryptoError):
    """Levée lorsque le mot de passe est faux ou le coffre corrompu/falsifié."""
    pass


class InvalidVaultFormatError(CryptoError):
    """Levée lorsque la structure du fichier de coffre est invalide."""
    pass


def secure_wipe(buffer: bytearray) -> None:
    """Écrase les octets en mémoire avec des zéros."""
    if isinstance(buffer, bytearray):
        for i in range(len(buffer)):
            buffer[i] = 0


# --- Protection en Mémoire Vive (RAM) ---
class ProtectedSecret:
    """
    Stockage chiffré en mémoire vive (RAM) avec clé éphémère par instance stockée
    dans un SecureBuffer (VirtualLock / mlock + effacement via ctypes.memset).

    Limite connue de Python : les objets `str` et `bytes` créés temporairement
    par `get_value()` restent immuables jusqu'au garbage collector.
    """

    def __init__(self, plaintext: Any):
        if isinstance(plaintext, ProtectedSecret):
            raw_str = plaintext.get_value()
        else:
            raw_str = str(plaintext if plaintext is not None else "")

        raw_bytes = raw_str.encode("utf-8")
        self._key_buf: Optional[SecureBuffer] = SecureBuffer(secrets.token_bytes(32))
        self._nonce: Optional[bytes] = secrets.token_bytes(NONCE_SIZE)
        aesgcm = AESGCM(self._key_buf.read_bytes())
        self._encrypted_blob: Optional[bytes] = aesgcm.encrypt(
            self._nonce, raw_bytes, b"ProtectedSecret-RAM"
        )

    @property
    def _key(self) -> Optional[bytes]:
        if self._key_buf is None or self._key_buf.is_wiped:
            return None
        return self._key_buf.read_bytes()

    def get_value(self) -> str:
        """Déchiffre temporairement le secret à la demande."""
        key = self._key
        if not key or not self._nonce or self._encrypted_blob is None:
            return ""
        aesgcm = AESGCM(key)
        decrypted = aesgcm.decrypt(self._nonce, self._encrypted_blob, b"ProtectedSecret-RAM")
        return decrypted.decode("utf-8")

    def wipe(self) -> None:
        """Efface la clé éphémère via ctypes.memset et libère le blob chiffré."""
        if self._key_buf is not None:
            self._key_buf.wipe()
            self._key_buf = None
        self._nonce = None
        self._encrypted_blob = None

    def __repr__(self) -> str:
        return "<ProtectedSecret: [ENCRYPTED_IN_RAM]>"

    def __str__(self) -> str:
        return self.get_value()

    def __eq__(self, other) -> bool:
        if isinstance(other, ProtectedSecret):
            return self.get_value() == other.get_value()
        return self.get_value() == other

    def __bool__(self) -> bool:
        return bool(self.get_value())

    def __len__(self) -> int:
        return len(self.get_value())


def generate_keyfile(filepath: str) -> None:
    """Génère un fichier-clé de 256 octets d'aléa pur CSPRNG (pour clé USB)."""
    key_bytes = secrets.token_bytes(KEYFILE_SIZE)
    os.makedirs(os.path.dirname(os.path.abspath(filepath)), exist_ok=True)
    with open(filepath, "wb") as f:
        f.write(key_bytes)


def read_keyfile(filepath: str) -> bytes:
    """Lit les octets d'un fichier-clé."""
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Le fichier-clé '{filepath}' est introuvable. Vérifiez que votre clé USB est bien branchée.")
    with open(filepath, "rb") as f:
        data = f.read()
    if len(data) == 0:
        raise ValueError("Le fichier-clé est vide.")
    return data


def combine_secret(password: str, keyfile_bytes: Optional[bytes] = None) -> bytes:
    """
    Combine le mot de passe maître et le fichier-clé en un secret maître homogène.
    Si un fichier-clé est fourni, dérive un hash SHA-256 du mot de passe combiné aux octets du keyfile.
    """
    if isinstance(password, ProtectedSecret):
        password = password.get_value()
    if not isinstance(password, str) or len(password) == 0:
        raise ValueError("Le mot de passe maître ne peut pas être vide.")

    pw_bytes = password.encode("utf-8")
    if keyfile_bytes:
        hasher = hashlib.sha256()
        hasher.update(pw_bytes)
        hasher.update(keyfile_bytes)
        return hasher.digest()
    return pw_bytes


def combine_secret_v3(password: str, keyfile_bytes: Optional[bytes] = None) -> bytes:
    """
    Combine le mot de passe maître et le fichier-clé (v3) via SHA-512 avec
    séparation de domaine et préfixes de longueur (uint32 big-endian).
    Évite toute ambiguïté de concaténation et préserve 512 bits d'entropie avant Argon2id.
    """
    if isinstance(password, ProtectedSecret):
        password = password.get_value()
    if not isinstance(password, str) or len(password) == 0:
        raise ValueError("Le mot de passe maître ne peut pas être vide.")

    pw_bytes = password.encode("utf-8")
    if keyfile_bytes:
        hasher = hashlib.sha512()
        hasher.update(COMBINE_DOMAIN_V3)
        hasher.update(len(pw_bytes).to_bytes(4, "big"))
        hasher.update(pw_bytes)
        hasher.update(len(keyfile_bytes).to_bytes(4, "big"))
        hasher.update(keyfile_bytes)
        return hasher.digest()
    return pw_bytes


def build_v3_aad(layer_label: bytes, kdf_info: Dict[str, Any]) -> bytes:
    """
    Construit les données associées (AAD) canoniques pour la version 3 en liant
    cryptographiquement les métadonnées KDF à chaque couche AEAD.
    """
    canonical_kdf = {
        "version": 3,
        "algorithm": kdf_info.get("algorithm", "argon2id+hkdf-sha512"),
        "keyfile_kdf": kdf_info.get("keyfile_kdf", "sha512-framed"),
        "salt": kdf_info["salt"],
        "time_cost": int(kdf_info["time_cost"]),
        "memory_cost": int(kdf_info["memory_cost"]),
        "parallelism": int(kdf_info["parallelism"]),
        "seed_len": int(kdf_info.get("seed_len", ARGON2_SEED_LEN)),
        "requires_keyfile": bool(kdf_info.get("requires_keyfile", False)),
    }
    encoded_kdf = json.dumps(canonical_kdf, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return layer_label + b"|" + encoded_kdf


def derive_key(
    secret: bytes,
    salt: bytes,
    time_cost: int = DEFAULT_ARGON2_TIME_COST,
    memory_cost: int = DEFAULT_ARGON2_MEMORY_COST,
    parallelism: int = DEFAULT_ARGON2_PARALLELISM,
    key_len: int = ARGON2_KEY_LEN,
) -> bytes:
    """
    Dérive une clé cryptographique ou graine maîtresse à partir du secret maître (mot de passe +/- keyfile)
    en utilisant l'algorithme Argon2id résistant aux attaques par GPU/ASIC.
    """
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if not isinstance(secret, (bytes, bytearray)) or len(secret) == 0:
        raise ValueError("Le secret maître ne peut pas être vide.")
    if len(salt) < 16:
        raise ValueError("Le sel doit contenir au moins 16 octets.")

    try:
        key = hash_secret_raw(
            secret=secret,
            salt=salt,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            hash_len=key_len,
            type=Type.ID,
        )
        return key
    except Exception as exc:
        raise CryptoError(f"Erreur lors de la dérivation de clé : {exc}") from exc


def derive_keys_hkdf(master_seed: bytes, salt: bytes) -> Tuple[bytes, bytes]:
    """
    Dérive deux clés indépendantes de 256 bits via HKDF-SHA512 (RFC 5869)
    avec séparation stricte de domaine pour la cascade AES-256 + ChaCha20.
    """
    hkdf_aes = HKDF(
        algorithm=hashes.SHA512(),
        length=32,
        salt=salt,
        info=b"passguard-v2-cascade-aes-gcm",
    )
    key_aes = hkdf_aes.derive(master_seed)

    hkdf_chacha = HKDF(
        algorithm=hashes.SHA512(),
        length=32,
        salt=salt,
        info=b"passguard-v2-cascade-chacha20-poly1305",
    )
    key_chacha = hkdf_chacha.derive(master_seed)
    return key_aes, key_chacha


def pad_data(data_bytes: bytes, block_size: int = PAD_BLOCK_SIZE, min_pad: int = MIN_PAD_SIZE) -> bytes:
    """
    Ajoute un préfixe de longueur (4 octets big-endian) et un bourrage
    d'octets cryptographiquement aléatoires pour aligner la taille sur un multiple de block_size.
    Masque complètement la taille réelle et le nombre de comptes stockés.
    """
    length_prefix = len(data_bytes).to_bytes(4, "big")
    payload = length_prefix + data_bytes
    total_len = len(payload) + min_pad
    remainder = total_len % block_size
    pad_len = (block_size - remainder) if remainder != 0 else 0
    pad_bytes = secrets.token_bytes(min_pad + pad_len)
    return payload + pad_bytes


def unpad_data(padded_bytes: bytes) -> bytes:
    """
    Extrait les données réelles à partir du préfixe de longueur et vérifie l'intégrité.
    """
    if len(padded_bytes) < 4:
        raise InvalidVaultFormatError("Données déchiffrées trop courtes pour contenir le préfixe de longueur.")
    real_len = int.from_bytes(padded_bytes[:4], "big")
    if 4 + real_len > len(padded_bytes):
        raise InvalidVaultFormatError("Longueur déclarée dans le préfixe invalide ou données corrompues.")
    return padded_bytes[4 : 4 + real_len]


def encrypt_data(
    data_bytes: bytes,
    password: str,
    keyfile_bytes: Optional[bytes] = None,
) -> Dict[str, Any]:
    """
    Chiffre des données avec la cascade double AES-256-GCM + ChaCha20-Poly1305
    après combinaison SHA-512 préfixée en longueur (si fichier-clé), dérivation Argon2id
    (graine 512 bits) et expansion HKDF-SHA512.
    Lie les métadonnées KDF dans l'AAD de chaque couche et applique un padding aléatoire (Version 3).
    """
    if not isinstance(data_bytes, (bytes, bytearray)):
        raise TypeError("Les données à chiffrer doivent être de type bytes.")

    salt = secrets.token_bytes(SALT_SIZE)
    secret = combine_secret_v3(password, keyfile_bytes)

    kdf_info: Dict[str, Any] = {
        "algorithm": "argon2id+hkdf-sha512",
        "keyfile_kdf": "sha512-framed",
        "salt": base64.b64encode(salt).decode("ascii"),
        "time_cost": DEFAULT_ARGON2_TIME_COST,
        "memory_cost": DEFAULT_ARGON2_MEMORY_COST,
        "parallelism": DEFAULT_ARGON2_PARALLELISM,
        "seed_len": ARGON2_SEED_LEN,
        "requires_keyfile": bool(keyfile_bytes is not None),
    }

    # 1. Graine maîtresse de 64 octets (512 bits) via Argon2id
    master_seed = derive_key(
        secret=secret,
        salt=salt,
        time_cost=DEFAULT_ARGON2_TIME_COST,
        memory_cost=DEFAULT_ARGON2_MEMORY_COST,
        parallelism=DEFAULT_ARGON2_PARALLELISM,
        key_len=ARGON2_SEED_LEN,
    )

    # 2. Séparation de domaine via HKDF-SHA512
    key_aes, key_chacha = derive_keys_hkdf(master_seed, salt)

    # 3. Padding aléatoire masquant la taille exacte
    padded_payload = pad_data(bytes(data_bytes))

    # 4. Couche 1 (Intérieure) : AES-256-GCM avec AAD liée aux métadonnées KDF
    aad_aes = build_v3_aad(ASSOCIATED_DATA_V3_AES, kdf_info)
    nonce_aes = secrets.token_bytes(NONCE_SIZE)
    aesgcm = AESGCM(key_aes)
    inner_ciphertext = aesgcm.encrypt(nonce_aes, padded_payload, aad_aes)

    # 5. Couche 2 (Extérieure) : ChaCha20-Poly1305 avec AAD liée aux métadonnées KDF
    aad_chacha = build_v3_aad(ASSOCIATED_DATA_V3_CHACHA, kdf_info)
    nonce_chacha = secrets.token_bytes(NONCE_SIZE)
    chacha = ChaCha20Poly1305(key_chacha)
    outer_ciphertext = chacha.encrypt(nonce_chacha, inner_ciphertext, aad_chacha)

    del key_aes, key_chacha, master_seed

    return {
        "version": 3,
        "kdf": kdf_info,
        "cipher": {
            "algorithm": "cascade-aes256gcm-chacha20poly1305",
            "nonce_aes": base64.b64encode(nonce_aes).decode("ascii"),
            "nonce_chacha": base64.b64encode(nonce_chacha).decode("ascii"),
        },
        "payload": base64.b64encode(outer_ciphertext).decode("ascii"),
    }


def decrypt_data(
    envelope: Dict[str, Any],
    password: str,
    keyfile_bytes: Optional[bytes] = None,
) -> bytes:
    """
    Déchiffre et vérifie l'intégrité de l'enveloppe chiffrée avec le mot de passe maître
    et le fichier-clé optionnel. Supporte les coffres v3 (SHA-512 encadré + AAD KDF),
    v2 (Cascade) et v1 (AES-GCM).
    """
    if not isinstance(envelope, dict):
        raise InvalidVaultFormatError("L'enveloppe chiffrée doit être un dictionnaire valide.")

    raw_version = envelope.get("version", 1)
    try:
        version = int(raw_version)
    except (ValueError, TypeError):
        version = raw_version

    try:
        kdf_info = envelope["kdf"]
        cipher_info = envelope["cipher"]
        payload_b64 = envelope["payload"]

        requires_keyfile = bool(kdf_info.get("requires_keyfile", False))
        if requires_keyfile and keyfile_bytes is None:
            raise AuthenticationError("Ce coffre-fort requiert un Fichier-Clé (Clé USB) pour être déverrouillé.")

        salt = base64.b64decode(kdf_info["salt"])
        time_cost = int(kdf_info["time_cost"])
        memory_cost = int(kdf_info["memory_cost"])
        parallelism = int(kdf_info["parallelism"])

        raw_ciphertext = base64.b64decode(payload_b64)
    except (KeyError, ValueError, TypeError) as exc:
        raise InvalidVaultFormatError(f"Structure de l'enveloppe corrompue : {exc}") from exc

    # --- DÉCHIFFREMENT VERSION 3 (SHA-512 FRAMED + AAD KDF + CASCADE) ---
    if version == 3:
        seed_len = int(kdf_info.get("seed_len", ARGON2_SEED_LEN))
        try:
            nonce_aes = base64.b64decode(cipher_info["nonce_aes"])
            nonce_chacha = base64.b64decode(cipher_info["nonce_chacha"])
            secret = combine_secret_v3(password, keyfile_bytes)
        except (KeyError, ValueError, TypeError) as exc:
            raise InvalidVaultFormatError(f"Paramètres v3 invalides : {exc}") from exc

        master_seed = derive_key(
            secret=secret,
            salt=salt,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            key_len=seed_len,
        )
        key_aes, key_chacha = derive_keys_hkdf(master_seed, salt)
        aad_chacha = build_v3_aad(ASSOCIATED_DATA_V3_CHACHA, kdf_info)
        aad_aes = build_v3_aad(ASSOCIATED_DATA_V3_AES, kdf_info)

        try:
            chacha = ChaCha20Poly1305(key_chacha)
            inner_ciphertext = chacha.decrypt(nonce_chacha, raw_ciphertext, aad_chacha)

            aesgcm = AESGCM(key_aes)
            padded_payload = aesgcm.decrypt(nonce_aes, inner_ciphertext, aad_aes)

            real_bytes = unpad_data(padded_payload)
            return real_bytes
        except InvalidTag as exc:
            raise AuthenticationError("Mot de passe maître ou fichier-clé incorrect, ou coffre corrompu.") from exc
        finally:
            del key_aes, key_chacha, master_seed

    # --- DÉCHIFFREMENT VERSION 2 (CASCADE AES-256 + ChaCha20 + HKDF + PADDING) ---
    elif version == 2:
        secret = combine_secret(password, keyfile_bytes)
        seed_len = int(kdf_info.get("seed_len", ARGON2_SEED_LEN))
        try:
            nonce_aes = base64.b64decode(cipher_info["nonce_aes"])
            nonce_chacha = base64.b64decode(cipher_info["nonce_chacha"])
        except (KeyError, ValueError) as exc:
            raise InvalidVaultFormatError(f"Nonces de cascade invalides : {exc}") from exc

        # 1. Dérivation de la graine maîtresse (512 bits)
        master_seed = derive_key(
            secret=secret,
            salt=salt,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            key_len=seed_len,
        )

        # 2. Séparation de domaine HKDF
        key_aes, key_chacha = derive_keys_hkdf(master_seed, salt)

        try:
            # 3. Déchiffrement Couche 2 (Extérieure) : ChaCha20-Poly1305
            chacha = ChaCha20Poly1305(key_chacha)
            inner_ciphertext = chacha.decrypt(nonce_chacha, raw_ciphertext, ASSOCIATED_DATA_V2_CHACHA)

            # 4. Déchiffrement Couche 1 (Intérieure) : AES-256-GCM
            aesgcm = AESGCM(key_aes)
            padded_payload = aesgcm.decrypt(nonce_aes, inner_ciphertext, ASSOCIATED_DATA_V2_AES)

            # 5. Débourrage et récupération des données exactes
            real_bytes = unpad_data(padded_payload)
            return real_bytes
        except InvalidTag as exc:
            raise AuthenticationError("Mot de passe maître ou fichier-clé incorrect, ou coffre corrompu.") from exc
        finally:
            del key_aes, key_chacha, master_seed

    # --- DÉCHIFFREMENT VERSION 1 (RÉTROCOMPATIBILITÉ AES-256-GCM CLASSIQUE) ---
    elif version == 1:
        secret = combine_secret(password, keyfile_bytes)
        key_len = int(kdf_info.get("key_len", ARGON2_KEY_LEN))
        try:
            nonce = base64.b64decode(cipher_info["nonce"])
        except (KeyError, ValueError) as exc:
            raise InvalidVaultFormatError(f"Nonce invalide : {exc}") from exc

        derived_key = derive_key(
            secret=secret,
            salt=salt,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
            key_len=key_len,
        )

        aesgcm = AESGCM(derived_key)
        try:
            decrypted_bytes = aesgcm.decrypt(nonce, raw_ciphertext, ASSOCIATED_DATA_V1)
            return decrypted_bytes
        except InvalidTag as exc:
            raise AuthenticationError("Mot de passe maître ou fichier-clé incorrect, ou coffre corrompu.") from exc
        finally:
            del derived_key

    else:
        raise InvalidVaultFormatError(f"Version de coffre non supportée : {version}")
