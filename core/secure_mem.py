"""
Primitives de mémoire sécurisée (best-effort) pour PassGuard :
- Stockage des clés sensibles dans un tampon C mutable (`ctypes.create_string_buffer`).
- Verrouillage mémoire OS (`VirtualLock` sous Windows, `mlock` sous POSIX) pour limiter
  la pagination vers le swap / pagefile.
- Effacement effectif par `ctypes.memset` lors de `wipe()`, sortie de contexte ou GC.

Note : en Python, les objets `str` et `bytes` créés temporairement lors de l'affichage
ou de la sérialisation JSON restent immuables jusqu'au passage du garbage collector.
"""

import ctypes
import sys
from typing import Optional


def _get_libc():
    if sys.platform == "win32":
        return None
    try:
        libc_name = "libc.so.6" if sys.platform.startswith("linux") else "libc.dylib"
        return ctypes.CDLL(libc_name)
    except OSError:
        try:
            import ctypes.util
            found = ctypes.util.find_library("c")
            return ctypes.CDLL(found) if found else None
        except Exception:
            return None


_LIBC = _get_libc()


def lock_memory_region(addr: int, size: int) -> bool:
    """Verrouille une région mémoire pour éviter sa pagination sur disque."""
    if size <= 0:
        return False
    try:
        if sys.platform == "win32":
            res = ctypes.windll.kernel32.VirtualLock(
                ctypes.c_void_p(addr), ctypes.c_size_t(size)
            )
            return bool(res)
        if _LIBC is not None and hasattr(_LIBC, "mlock"):
            res = _LIBC.mlock(ctypes.c_void_p(addr), ctypes.c_size_t(size))
            return res == 0
    except Exception:
        return False
    return False


def unlock_memory_region(addr: int, size: int) -> bool:
    """Déverrouille une région mémoire précédemment verrouillée."""
    if size <= 0:
        return False
    try:
        if sys.platform == "win32":
            res = ctypes.windll.kernel32.VirtualUnlock(
                ctypes.c_void_p(addr), ctypes.c_size_t(size)
            )
            return bool(res)
        if _LIBC is not None and hasattr(_LIBC, "munlock"):
            res = _LIBC.munlock(ctypes.c_void_p(addr), ctypes.c_size_t(size))
            return res == 0
    except Exception:
        return False
    return False


def zero_ctypes_buffer(buf: ctypes.Array) -> None:
    """Écrase un tampon C mutable avec des zéros via ctypes.memset."""
    size = ctypes.sizeof(buf)
    if size > 0:
        ctypes.memset(ctypes.addressof(buf), 0, size)


class SecureBuffer:
    """
    Tampon mémoire C mutable verrouillé (mlock / VirtualLock quand l'OS le permet)
    et effacé via ctypes.memset à la libération.
    """

    def __init__(self, data: bytes):
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("SecureBuffer attend un objet bytes ou bytearray.")
        self._size = len(data)
        self._wiped = False
        self._locked = False
        self._buf: Optional[ctypes.Array] = None

        if self._size > 0:
            self._buf = ctypes.create_string_buffer(bytes(data), self._size)
            self._locked = lock_memory_region(ctypes.addressof(self._buf), self._size)

    @property
    def is_locked(self) -> bool:
        return self._locked

    @property
    def is_wiped(self) -> bool:
        return self._wiped

    def __len__(self) -> int:
        return 0 if self._wiped else self._size

    def read_bytes(self) -> bytes:
        """Retourne une copie immuable `bytes` pour usage cryptographique ponctuel."""
        if self._wiped or self._buf is None:
            return b""
        return self._buf.raw[: self._size]

    def wipe(self) -> None:
        """Écrase le tampon avec des zéros puis déverrouille la mémoire."""
        if self._wiped:
            return
        if self._buf is not None:
            addr = ctypes.addressof(self._buf)
            zero_ctypes_buffer(self._buf)
            if self._locked:
                unlock_memory_region(addr, self._size)
                self._locked = False
            self._buf = None
        self._wiped = True

    def __enter__(self) -> "SecureBuffer":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.wipe()

    def __del__(self) -> None:
        try:
            self.wipe()
        except Exception:
            pass

    def __repr__(self) -> str:
        state = "WIPED" if self._wiped else ("LOCKED" if self._locked else "ACTIVE")
        return f"<SecureBuffer: [{state}, {len(self)}B]>"
