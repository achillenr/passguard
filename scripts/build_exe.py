"""
Empaquetage autonome de PassGuard en exécutable Windows portable (PyInstaller).
"""

import os
import subprocess
import sys
from pathlib import Path


def build() -> None:
    root = Path(__file__).resolve().parent.parent
    print("=" * 60)
    print("PassGuard — Génération de l'exécutable Windows autonome")
    print("=" * 60)

    try:
        import PyInstaller  # noqa: F401
        print("[OK] PyInstaller détecté.")
    except ImportError:
        print("[*] Installation de PyInstaller...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "pyinstaller"])

    import customtkinter

    ctk_path = Path(customtkinter.__file__).resolve().parent
    web_path = root / "web"
    sep = ";" if os.name == "nt" else ":"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--onedir",
        "--windowed",
        "--name", "PassGuard",
        "--add-data", f"{ctk_path}{sep}customtkinter",
        "--add-data", f"{web_path}{sep}web",
        "--hidden-import", "argon2",
        "--hidden-import", "cryptography",
        "--hidden-import", "flask",
        str(root / "run.py"),
    ]

    print(f"[*] Compilation : {' '.join(cmd)}")
    subprocess.check_call(cmd, cwd=root)

    dist_exe = root / "dist" / "PassGuard" / "PassGuard.exe"
    print("\n" + "=" * 60)
    print(f"[OK] Exécutable généré : {dist_exe}")
    print("=" * 60)


if __name__ == "__main__":
    build()
