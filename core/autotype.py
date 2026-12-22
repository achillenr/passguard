"""
Moteur de Saisie Automatique (Auto-Type) natif Windows pour PassGuard.
Permet d'injecter des identifiants et mots de passe directement dans n'importe
quelle application (navigateur web, invite de commande, logiciel distant)
via l'API SendInput en mode Unicode, sans jamais polluer le presse-papier.
"""

import sys
import time
from typing import Optional, Callable

# Configuration ctypes pour Windows
IS_WINDOWS = sys.platform == "win32"

if IS_WINDOWS:
    import ctypes
    from ctypes import wintypes

    INPUT_KEYBOARD = 1
    KEYEVENTF_KEYUP = 0x0002
    KEYEVENTF_UNICODE = 0x0004

    VK_TAB = 0x09
    VK_RETURN = 0x0D
    VK_SPACE = 0x20
    VK_BACK = 0x08

    class KEYBDINPUT(ctypes.Structure):
        _fields_ = [
            ("wVk", wintypes.WORD),
            ("wScan", wintypes.WORD),
            ("dwFlags", wintypes.DWORD),
            ("time", wintypes.DWORD),
            ("dwExtraInfo", ctypes.c_size_t),
        ]

    class MOUSEINPUT(ctypes.Structure):
        _fields_ = [
            ("dx", wintypes.LONG),
            ("dy", wintypes.LONG),
            ("mouseData", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("time", wintypes.DWORD),
            ("dwExtraInfo", ctypes.c_size_t),
        ]

    class HARDWAREINPUT(ctypes.Structure):
        _fields_ = [
            ("uMsg", wintypes.DWORD),
            ("wParamL", wintypes.WORD),
            ("wParamH", wintypes.WORD),
        ]

    class INPUT_UNION(ctypes.Union):
        _fields_ = [
            ("ki", KEYBDINPUT),
            ("mi", MOUSEINPUT),
            ("hi", HARDWAREINPUT),
        ]

    class INPUT(ctypes.Structure):
        _fields_ = [
            ("type", wintypes.DWORD),
            ("u", INPUT_UNION),
        ]


def send_unicode_char(char: str, key_delay: float = 0.01) -> None:
    """Envoie un caractère Unicode via SendInput."""
    if not IS_WINDOWS:
        return

    code = ord(char)
    inp_down = INPUT(
        type=INPUT_KEYBOARD,
        u=INPUT_UNION(ki=KEYBDINPUT(wVk=0, wScan=code, dwFlags=KEYEVENTF_UNICODE, time=0, dwExtraInfo=0)),
    )
    inp_up = INPUT(
        type=INPUT_KEYBOARD,
        u=INPUT_UNION(ki=KEYBDINPUT(wVk=0, wScan=code, dwFlags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)),
    )
    arr = (INPUT * 2)(inp_down, inp_up)
    ctypes.windll.user32.SendInput(2, arr, ctypes.sizeof(INPUT))
    if key_delay > 0:
        time.sleep(key_delay)


def send_vk_key(vk_code: int, key_delay: float = 0.03) -> None:
    """Envoie une touche virtuelle Windows (TAB, ENTER, etc.)."""
    if not IS_WINDOWS:
        return

    inp_down = INPUT(
        type=INPUT_KEYBOARD,
        u=INPUT_UNION(ki=KEYBDINPUT(wVk=vk_code, wScan=0, dwFlags=0, time=0, dwExtraInfo=0)),
    )
    inp_up = INPUT(
        type=INPUT_KEYBOARD,
        u=INPUT_UNION(ki=KEYBDINPUT(wVk=vk_code, wScan=0, dwFlags=KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)),
    )
    arr = (INPUT * 2)(inp_down, inp_up)
    ctypes.windll.user32.SendInput(2, arr, ctypes.sizeof(INPUT))
    if key_delay > 0:
        time.sleep(key_delay)


def type_string(text: str, key_delay: float = 0.015) -> None:
    """Tape une chaîne de caractères en simulant le clavier en Unicode."""
    for ch in text:
        send_unicode_char(ch, key_delay=key_delay)


def execute_autotype(
    username: str,
    password: str,
    sequence: str = "{USERNAME}{TAB}{PASSWORD}{ENTER}",
    key_delay: float = 0.015,
    on_step_callback: Optional[Callable[[str], None]] = None,
) -> None:
    """
    Exécute une séquence d'Auto-Type en remplaçant les balises :
    {USERNAME}, {PASSWORD}, {TAB}, {ENTER}, {DELAY:ms}.
    """
    pos = 0
    length = len(sequence)

    while pos < length:
        if sequence[pos] == "{":
            end_pos = sequence.find("}", pos)
            if end_pos != -1:
                token = sequence[pos + 1 : end_pos].upper()
                pos = end_pos + 1

                if token == "USERNAME":
                    if on_step_callback:
                        on_step_callback("Saisie de l'identifiant...")
                    type_string(username, key_delay=key_delay)
                elif token == "PASSWORD":
                    if on_step_callback:
                        on_step_callback("Saisie du mot de passe...")
                    type_string(password, key_delay=key_delay)
                elif token == "TAB":
                    if IS_WINDOWS:
                        send_vk_key(VK_TAB, key_delay=key_delay)
                    time.sleep(0.05)
                elif token == "ENTER":
                    if IS_WINDOWS:
                        send_vk_key(VK_RETURN, key_delay=key_delay)
                    time.sleep(0.05)
                elif token.startswith("DELAY:"):
                    try:
                        ms = int(token.split(":")[1])
                        time.sleep(ms / 1000.0)
                    except ValueError:
                        pass
                continue

        # Caractère littéral
        send_unicode_char(sequence[pos], key_delay=key_delay)
        pos += 1
