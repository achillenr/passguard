"""
Point d'entrée unifié de PassGuard (interface bureau, serveur web local et tests).
"""

import argparse
import sys
import unittest
from pathlib import Path


def _run_gui() -> int:
    import customtkinter as ctk
    from gui.app import PassGuardApp

    ctk.set_appearance_mode("Dark")
    ctk.set_default_color_theme("blue")
    app = PassGuardApp()
    app.mainloop()
    return 0


def _run_web(args: argparse.Namespace) -> int:
    from web.server import run_web_server

    if args.http_only:
        run_web_server(host=args.host, http_port=args.port, enable_https=False, enable_http=True)
    elif args.https_only:
        run_web_server(host=args.host, https_port=args.port, enable_https=True, enable_http=False)
    else:
        run_web_server(
            host=args.host,
            http_port=args.port,
            https_port=args.https_port,
            enable_https=True,
            enable_http=True,
        )
    return 0


def _run_tests() -> int:
    root = Path(__file__).resolve().parent
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(root / "tests"), pattern="test_*.py")
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="passguard",
        description="PassGuard — Gestionnaire de mots de passe local (GUI, serveur web HTTPS, tests)",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("gui", help="Lancer l'application de bureau CustomTkinter (défaut)")

    web_p = sub.add_parser("web", help="Lancer le serveur web local (PC & mobile Wi-Fi)")
    web_p.add_argument("--host", default="0.0.0.0", help="Adresse d'écoute (défaut : 0.0.0.0)")
    web_p.add_argument("--port", type=int, default=5000, help="Port HTTP principal (défaut : 5000)")
    web_p.add_argument("--https-port", type=int, default=5001, help="Port HTTPS (défaut : 5001)")
    mode = web_p.add_mutually_exclusive_group()
    mode.add_argument("--http-only", action="store_true", help="Désactiver HTTPS")
    mode.add_argument("--https-only", action="store_true", help="Servir uniquement en HTTPS")

    sub.add_parser("test", help="Exécuter la suite de tests unitaires")

    args = parser.parse_args(argv)
    if args.command in (None, "gui"):
        return _run_gui()
    if args.command == "web":
        return _run_web(args)
    if args.command == "test":
        return _run_tests()
    return 1


if __name__ == "__main__":
    sys.exit(main())
