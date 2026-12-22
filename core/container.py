"""
Conteneur binaire à déni plausible (PassGuard PGV4) :
- Aucun en-tête en clair, aucun JSON, aucune clé "duress" visible sur disque.
- Exactement 2 slots de taille fixe et identique (par défaut 2 x 256 Kio = 512 Kio).
- Chaque slot est soit un coffre chiffré (Argon2id + HKDF-SHA512 + AES-256-GCM + ChaCha20-Poly1305),
  soit rempli d'aléa cryptographique pur CSPRNG indistinguable du bruit blanc.
- Chaque slot lie cryptographiquement son indice et son sel dans l'AAD AEAD.
"""

import secrets
from typing import Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from core.crypto import (
    ARGON2_SEED_LEN,
    AuthenticationError,
    DEFAULT_ARGON2_MEMORY_COST,
    DEFAULT_ARGON2_PARALLELISM,
    DEFAULT_ARGON2_TIME_COST,
    NONCE_SIZE,
    SALT_SIZE,
    combine_secret_v3,
    derive_key,
    derive_keys_hkdf,
)

DEFAULT_SLOT_SIZE = 262144  # 256 Kio par slot (512 Kio au total)
SLOT_HEADER_SIZE = SALT_SIZE + NONCE_SIZE + NONCE_SIZE  # 32 + 12 + 12 = 56 octets
AEAD_OVERHEAD = 16 + 16  # Tag AES-GCM (16) + Tag ChaCha20-Poly1305 (16)
LENGTH_PREFIX_SIZE = 4  # uint32 big-endian
MIN_CONTAINER_SIZE = 2 * 1024


def _slot_aad(slot_index: int, salt: bytes, layer: bytes) -> bytes:
    return b"PassGuard-PGV4|" + layer + b"|" + slot_index.to_bytes(1, "big") + salt


def max_slot_payload_size(slot_size: int = DEFAULT_SLOT_SIZE) -> int:
    """Retourne la taille maximale des données utiles stockables dans un slot."""
    return slot_size - SLOT_HEADER_SIZE - AEAD_OVERHEAD - LENGTH_PREFIX_SIZE


def is_binary_container(raw_bytes: bytes) -> bool:
    """Détecte heuristiquement un conteneur binaire PGV4 (absence d'en-tête JSON)."""
    if not raw_bytes or len(raw_bytes) < MIN_CONTAINER_SIZE:
        return False
    if len(raw_bytes) % 2 != 0:
        return False
    stripped = raw_bytes[:64].lstrip()
    return not stripped.startswith(b"{")


def encrypt_slot(
    data_bytes: bytes,
    password: str,
    keyfile_bytes: Optional[bytes] = None,
    slot_index: int = 0,
    slot_size: int = DEFAULT_SLOT_SIZE,
    time_cost: int = DEFAULT_ARGON2_TIME_COST,
    memory_cost: int = DEFAULT_ARGON2_MEMORY_COST,
    parallelism: int = DEFAULT_ARGON2_PARALLELISM,
) -> bytes:
    """Chiffre une charge utile dans un slot binaire de taille strictement fixe."""
    if slot_index not in (0, 1):
        raise ValueError("slot_index doit être 0 ou 1.")
    max_len = max_slot_payload_size(slot_size)
    if len(data_bytes) > max_len:
        raise ValueError(
            f"Données trop volumineuses pour ce slot ({len(data_bytes)} > {max_len} octets)."
        )

    salt = secrets.token_bytes(SALT_SIZE)
    nonce_aes = secrets.token_bytes(NONCE_SIZE)
    nonce_chacha = secrets.token_bytes(NONCE_SIZE)

    secret = combine_secret_v3(password, keyfile_bytes)
    master_seed = derive_key(
        secret=secret,
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        key_len=ARGON2_SEED_LEN,
    )
    key_aes, key_chacha = derive_keys_hkdf(master_seed, salt)

    try:
        # Bourrage aléatoire exact jusqu'à remplir intégralement le slot
        pad_len = max_len - len(data_bytes)
        plaintext = len(data_bytes).to_bytes(4, "big") + bytes(data_bytes) + secrets.token_bytes(pad_len)

        aad_aes = _slot_aad(slot_index, salt, b"InnerAES")
        inner_ct = AESGCM(key_aes).encrypt(nonce_aes, plaintext, aad_aes)

        aad_chacha = _slot_aad(slot_index, salt, b"OuterChaCha")
        outer_ct = ChaCha20Poly1305(key_chacha).encrypt(nonce_chacha, inner_ct, aad_chacha)

        slot = salt + nonce_aes + nonce_chacha + outer_ct
        if len(slot) != slot_size:
            raise RuntimeError(f"Taille de slot inattendue : {len(slot)} != {slot_size}")
        return slot
    finally:
        del key_aes, key_chacha, master_seed


def decrypt_slot(
    slot_bytes: bytes,
    password: str,
    keyfile_bytes: Optional[bytes] = None,
    slot_index: int = 0,
    time_cost: int = DEFAULT_ARGON2_TIME_COST,
    memory_cost: int = DEFAULT_ARGON2_MEMORY_COST,
    parallelism: int = DEFAULT_ARGON2_PARALLELISM,
) -> bytes:
    """Tente de déchiffrer un slot binaire PGV4."""
    if len(slot_bytes) < SLOT_HEADER_SIZE + AEAD_OVERHEAD + LENGTH_PREFIX_SIZE:
        raise AuthenticationError("Mot de passe maître ou fichier-clé incorrect, ou coffre corrompu.")

    salt = slot_bytes[:SALT_SIZE]
    nonce_aes = slot_bytes[SALT_SIZE : SALT_SIZE + NONCE_SIZE]
    nonce_chacha = slot_bytes[SALT_SIZE + NONCE_SIZE : SLOT_HEADER_SIZE]
    outer_ct = slot_bytes[SLOT_HEADER_SIZE:]

    secret = combine_secret_v3(password, keyfile_bytes)
    master_seed = derive_key(
        secret=secret,
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        key_len=ARGON2_SEED_LEN,
    )
    key_aes, key_chacha = derive_keys_hkdf(master_seed, salt)

    try:
        aad_chacha = _slot_aad(slot_index, salt, b"OuterChaCha")
        inner_ct = ChaCha20Poly1305(key_chacha).decrypt(nonce_chacha, outer_ct, aad_chacha)

        aad_aes = _slot_aad(slot_index, salt, b"InnerAES")
        plaintext = AESGCM(key_aes).decrypt(nonce_aes, inner_ct, aad_aes)

        real_len = int.from_bytes(plaintext[:4], "big")
        if 4 + real_len > len(plaintext):
            raise AuthenticationError("Mot de passe maître ou fichier-clé incorrect, ou coffre corrompu.")
        return plaintext[4 : 4 + real_len]
    except InvalidTag as exc:
        raise AuthenticationError("Mot de passe maître ou fichier-clé incorrect, ou coffre corrompu.") from exc
    finally:
        del key_aes, key_chacha, master_seed


def create_container(
    primary_bytes: bytes,
    password: str,
    keyfile_bytes: Optional[bytes] = None,
    duress_bytes: Optional[bytes] = None,
    duress_password: Optional[str] = None,
    slot_size: int = DEFAULT_SLOT_SIZE,
    time_cost: int = DEFAULT_ARGON2_TIME_COST,
    memory_cost: int = DEFAULT_ARGON2_MEMORY_COST,
    parallelism: int = DEFAULT_ARGON2_PARALLELISM,
) -> bytes:
    """
    Crée un conteneur binaire à 2 slots identiques (sans métadonnée en clair).
    Si aucun coffre-leurre n'est fourni, le slot 1 est rempli d'aléa pur CSPRNG.
    """
    slot0 = encrypt_slot(
        primary_bytes,
        password,
        keyfile_bytes=keyfile_bytes,
        slot_index=0,
        slot_size=slot_size,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
    )
    if duress_bytes is not None and duress_password:
        slot1 = encrypt_slot(
            duress_bytes,
            duress_password,
            keyfile_bytes=keyfile_bytes,
            slot_index=1,
            slot_size=slot_size,
            time_cost=time_cost,
            memory_cost=memory_cost,
            parallelism=parallelism,
        )
    else:
        slot1 = secrets.token_bytes(slot_size)
    return slot0 + slot1


def open_container(
    container_bytes: bytes,
    password: str,
    keyfile_bytes: Optional[bytes] = None,
    time_cost: int = DEFAULT_ARGON2_TIME_COST,
    memory_cost: int = DEFAULT_ARGON2_MEMORY_COST,
    parallelism: int = DEFAULT_ARGON2_PARALLELISM,
) -> Tuple[bytes, int]:
    """
    Teste successivement le slot 0 puis le slot 1.
    Retourne (plaintext_bytes, slot_index) où slot_index vaut 0 (normal) ou 1 (leurre).
    """
    if len(container_bytes) < MIN_CONTAINER_SIZE or len(container_bytes) % 2 != 0:
        raise AuthenticationError("Mot de passe maître ou fichier-clé incorrect, ou coffre corrompu.")

    slot_size = len(container_bytes) // 2
    slot0 = container_bytes[:slot_size]
    slot1 = container_bytes[slot_size:]

    for idx, slot in ((0, slot0), (1, slot1)):
        try:
            plaintext = decrypt_slot(
                slot,
                password,
                keyfile_bytes=keyfile_bytes,
                slot_index=idx,
                time_cost=time_cost,
                memory_cost=memory_cost,
                parallelism=parallelism,
            )
            return plaintext, idx
        except AuthenticationError:
            continue

    raise AuthenticationError("Mot de passe maître ou fichier-clé incorrect, ou coffre corrompu.")


def update_container_slot(
    container_bytes: bytes,
    slot_index: int,
    data_bytes: bytes,
    password: str,
    keyfile_bytes: Optional[bytes] = None,
    time_cost: int = DEFAULT_ARGON2_TIME_COST,
    memory_cost: int = DEFAULT_ARGON2_MEMORY_COST,
    parallelism: int = DEFAULT_ARGON2_PARALLELISM,
) -> bytes:
    """Met à jour uniquement le slot spécifié en laissant l'autre strictement intact."""
    if slot_index not in (0, 1):
        raise ValueError("slot_index doit être 0 ou 1.")
    if len(container_bytes) < MIN_CONTAINER_SIZE or len(container_bytes) % 2 != 0:
        raise ValueError("Conteneur binaire invalide.")

    slot_size = len(container_bytes) // 2
    new_slot = encrypt_slot(
        data_bytes,
        password,
        keyfile_bytes=keyfile_bytes,
        slot_index=slot_index,
        slot_size=slot_size,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
    )
    if slot_index == 0:
        return new_slot + container_bytes[slot_size:]
    return container_bytes[:slot_size] + new_slot
