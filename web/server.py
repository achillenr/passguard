"""
Serveur Web Flask pour PassGuard v3.0 : API REST et accès mobile sur Wi-Fi local.
"""

import base64
from functools import wraps
import io
import json
import mimetypes
import os
import secrets
import socket
import sys
import threading
import time
from datetime import datetime
from typing import Dict, List, Optional
from urllib.parse import urlparse
import uuid

# Ajout du chemin parent si lancé directement
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)

from flask import Flask, jsonify, request, render_template, send_file

from core.vault import Vault, VaultEntry
from core.crypto import AuthenticationError, InvalidVaultFormatError
from core.totp import generate_totp, get_remaining_seconds, validate_secret
from core.audit import analyze_vault_health
from core.generator import generate_password, calculate_entropy
from core.passphrase import generate_passphrase

app = Flask(
    __name__,
    template_folder=os.path.join(current_dir, "templates"),
    static_folder=os.path.join(current_dir, "static"),
)

CONFIG_FILE = os.path.join(os.path.expanduser("~"), ".passguard", "config.json")
SESSION_COOKIE_NAME = "passguard_session"
IDLE_TIMEOUT_SECONDS = int(os.environ.get("PASSGUARD_IDLE_TIMEOUT", "900"))
MAX_FAILED_UNLOCKS = 5
UNLOCK_WINDOW_SECONDS = 60.0

active_vault: Optional[Vault] = None
active_sessions: Dict[str, float] = {}
_state_lock = threading.Lock()
_unlock_semaphore = threading.BoundedSemaphore(1)
_failed_unlocks: Dict[str, List[float]] = {}
_last_activity_ts: float = time.monotonic()


def force_lock_vault(reason: str = "") -> None:
    """Verrouille immédiatement le coffre actif et révoque toutes les sessions."""
    global active_vault
    with _state_lock:
        if reason:
            print(f"[!] Verrouillage : {reason}")
        if active_vault is not None:
            active_vault.lock()
            active_vault = None
        active_sessions.clear()


def create_session_token() -> str:
    """Crée un jeton de session cryptographiquement sûr et met à jour l'activité."""
    global _last_activity_ts
    token = secrets.token_urlsafe(32)
    now = time.monotonic()
    with _state_lock:
        _last_activity_ts = now
        active_sessions[token] = now + IDLE_TIMEOUT_SECONDS
    return token


def _cleanup_expired_sessions(now: float) -> None:
    expired = [tok for tok, exp in active_sessions.items() if now >= exp]
    for tok in expired:
        active_sessions.pop(tok, None)


def extract_session_token(req) -> Optional[str]:
    """Extrait le jeton de session depuis Authorization Bearer, X-PassGuard-Token ou cookie."""
    auth_header = req.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        token = auth_header[7:].strip()
        if token:
            return token
    header_token = req.headers.get("X-PassGuard-Token", "").strip()
    if header_token:
        return header_token
    cookie_token = req.cookies.get(SESSION_COOKIE_NAME, "").strip()
    if cookie_token:
        return cookie_token
    return None


def is_authenticated(req, touch: bool = True) -> bool:
    """Vérifie que la requête possède une session active valide et que le coffre est ouvert."""
    global _last_activity_ts
    token = extract_session_token(req)
    if not token or active_vault is None or not active_vault.is_unlocked:
        return False

    now = time.monotonic()
    with _state_lock:
        _cleanup_expired_sessions(now)
        matched = None
        for active_tok in active_sessions:
            if secrets.compare_digest(token, active_tok):
                matched = active_tok
                break
        if matched is None:
            return False
        if touch:
            _last_activity_ts = now
            active_sessions[matched] = now + IDLE_TIMEOUT_SECONDS
    return True


def _is_allowed_origin(origin: str) -> bool:
    """Autorise uniquement localhost/127.0.0.1, l'hôte courant ou les extensions navigateur."""
    if not origin:
        return False
    if origin.startswith(("chrome-extension://", "moz-extension://", "edge-extension://")):
        return True
    try:
        parsed = urlparse(origin)
        host = (parsed.hostname or "").lower()
        if parsed.scheme in ("http", "https") and host in ("127.0.0.1", "localhost"):
            return True
        if parsed.netloc and parsed.netloc.lower() == request.host.lower():
            return True
    except Exception:
        return False
    return False


def _is_rate_limited(client_ip: str) -> bool:
    """Vérifie si l'IP a dépassé le nombre maximal d'échecs de déverrouillage récents."""
    now = time.monotonic()
    with _state_lock:
        attempts = [t for t in _failed_unlocks.get(client_ip, []) if now - t < UNLOCK_WINDOW_SECONDS]
        _failed_unlocks[client_ip] = attempts
        return len(attempts) >= MAX_FAILED_UNLOCKS


def _record_failed_unlock(client_ip: str) -> None:
    now = time.monotonic()
    with _state_lock:
        attempts = [t for t in _failed_unlocks.get(client_ip, []) if now - t < UNLOCK_WINDOW_SECONDS]
        attempts.append(now)
        _failed_unlocks[client_ip] = attempts


def _clear_failed_unlocks(client_ip: str) -> None:
    with _state_lock:
        _failed_unlocks.pop(client_ip, None)


def require_auth(fn):
    """Protège les endpoints API sensibles (session valide + protection CSRF)."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not is_authenticated(request, touch=True):
            if active_vault is None or not active_vault.is_unlocked:
                return jsonify({"error": "Coffre verrouillé"}), 403
            return jsonify({"error": "Non authentifié ou session expirée."}), 401

        # Protection CSRF sur les méthodes mutantes utilisant un cookie de session
        if request.method in ("POST", "PUT", "DELETE"):
            has_header_token = bool(
                request.headers.get("Authorization", "").startswith("Bearer ")
                or request.headers.get("X-PassGuard-Token", "").strip()
            )
            if not has_header_token:
                origin = request.headers.get("Origin", "")
                if origin and not _is_allowed_origin(origin):
                    return jsonify({"error": "Origine CSRF non autorisée."}), 403

        return fn(*args, **kwargs)
    return wrapper


def check_idle_timeout() -> bool:
    """Verrouille le coffre automatiquement après une période d'inactivité."""
    if active_vault is not None and active_vault.is_unlocked:
        if (time.monotonic() - _last_activity_ts) > IDLE_TIMEOUT_SECONDS:
            force_lock_vault("Inactivité prolongée détectée — verrouillage automatique.")
            return False
    return True


def check_usb_presence() -> bool:
    """
    Vérifie la présence physique de la clé USB UNIQUEMENT si le coffre
    a été déverrouillé en s'appuyant sur la clé USB branchée sur le PC.
    Si le coffre a été déverrouillé en téléversant la clé depuis le téléphone
    (clé en mémoire vive), cette vérification ne s'applique pas.
    """
    global active_vault
    if active_vault is not None and active_vault.is_unlocked:
        if active_vault.keyfile_path and not os.path.exists(active_vault.keyfile_path):
            force_lock_vault("Clé USB physique déconnectée du PC serveur ! Verrouillage immédiat.")
            return False
    return True


def _usb_monitor_loop():
    while True:
        time.sleep(1.0)
        try:
            check_usb_presence()
            check_idle_timeout()
        except Exception:
            pass

_usb_monitor_thread = threading.Thread(target=_usb_monitor_loop, daemon=True)
_usb_monitor_thread.start()


@app.before_request
def before_request_security_checks():
    check_usb_presence()
    check_idle_timeout()
    if request.method == "OPTIONS":
        origin = request.headers.get("Origin", "")
        if origin and not _is_allowed_origin(origin):
            return jsonify({"error": "Origine CORS refusée."}), 403


@app.after_request
def add_security_and_cors_headers(response):
    # En-têtes de sécurité HTTP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'"
    )
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store, private"
        response.headers["Pragma"] = "no-cache"

    # CORS strict (jamais de wildcard '*')
    origin = request.headers.get("Origin", "")
    if origin and _is_allowed_origin(origin):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
        response.headers["Access-Control-Allow-Headers"] = (
            "Content-Type, Authorization, X-PassGuard-Token, X-Requested-With"
        )
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
        response.headers["Vary"] = "Origin"
    return response


@app.route("/<path:dummy>", methods=["OPTIONS"])
@app.route("/", methods=["OPTIONS"])
def options_handler(dummy=None):
    origin = request.headers.get("Origin", "")
    if origin and not _is_allowed_origin(origin):
        return jsonify({"error": "Origine CORS refusée."}), 403
    return "", 204


def get_local_ip() -> str:
    """Détecte l'adresse IP locale de la machine sur le réseau Wi-Fi."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def get_target_vault_info():
    """Récupère le chemin du coffre et de la clé USB configurés."""
    last_vault = None
    last_keyfile = None
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                cfg = json.load(f)
                last_vault = cfg.get("last_vault_path")
                last_keyfile = cfg.get("last_keyfile_path")
        except Exception:
            pass

    if not last_vault or not os.path.exists(last_vault):
        default_dir = os.path.join(os.path.expanduser("~"), ".passguard")
        last_vault = os.path.join(default_dir, "vault.vault")

    requires_kf = False
    if os.path.exists(last_vault):
        try:
            with open(last_vault, "r", encoding="utf-8") as f:
                envelope = json.load(f)
                requires_kf = bool(envelope.get("kdf", {}).get("requires_keyfile", False))
        except Exception:
            pass

    has_kf_server = bool(last_keyfile and os.path.exists(last_keyfile))
    return last_vault, last_keyfile, requires_kf, has_kf_server


@app.route("/")
def index():
    """Sert l'application Web moderne."""
    return render_template("index.html")


@app.route("/manifest.json")
def manifest():
    """Manifeste PWA pour installation directe sur écran d'accueil mobile."""
    return jsonify({
        "name": "PassGuard Vault",
        "short_name": "PassGuard",
        "description": "Coffre-fort de mots de passe et documents sécurisés",
        "start_url": "/",
        "display": "standalone",
        "background_color": "#0d1117",
        "theme_color": "#0d1117",
        "icons": [
            {
                "src": "/icon.png",
                "sizes": "128x128",
                "type": "image/png"
            }
        ]
    })


@app.route("/icon.png")
def serve_icon():
    """Icône de l'application pour mobile et favoris."""
    icon_path = os.path.join(parent_dir, "extension", "icons", "icon128.png")
    if os.path.exists(icon_path):
        return send_file(icon_path, mimetype="image/png")
    return "", 404


@app.route("/api/status", methods=["GET"])
def api_status():
    global active_vault
    vault_path, _keyfile_path, requires_kf, has_kf = get_target_vault_info()
    authenticated = is_authenticated(request, touch=False)
    unlocked = active_vault is not None and active_vault.is_unlocked

    payload = {
        "unlocked": unlocked,
        "authenticated": authenticated,
        "vault_filename": os.path.basename(vault_path) if vault_path else "Aucun",
        "requires_keyfile": requires_kf,
        "has_server_keyfile": has_kf,
        "is_https": request.is_secure,
    }
    if authenticated and unlocked and active_vault is not None:
        payload.update({
            "entry_count": len(active_vault.active_entries),
            "trash_count": len(active_vault.trash_entries),
            "http_port": 5000,
            "https_port": 5001,
        })
    return jsonify(payload)


@app.route("/api/unlock", methods=["POST"])
def api_unlock():
    global active_vault
    client_ip = request.remote_addr or "unknown"
    if _is_rate_limited(client_ip):
        return (
            jsonify({"error": "Trop de tentatives échouées. Veuillez patienter avant de réessayer."}),
            429,
            {"Retry-After": str(int(UNLOCK_WINDOW_SECONDS))},
        )

    data = request.get_json() or {}
    password = data.get("password", "").strip()
    use_server_kf = data.get("use_server_keyfile", True)
    keyfile_b64 = data.get("keyfile_b64")

    vault_path, server_kf, requires_kf, has_kf = get_target_vault_info()

    if not os.path.exists(vault_path):
        return jsonify({"error": "Le fichier de coffre spécifié est introuvable sur le serveur."}), 404
    if not password:
        return jsonify({"error": "Veuillez saisir votre mot de passe maître."}), 400

    uploaded_kf_bytes = None
    if keyfile_b64:
        try:
            clean_b64 = keyfile_b64.split(",", 1)[1] if "," in keyfile_b64 else keyfile_b64
            uploaded_kf_bytes = base64.b64decode(clean_b64)
        except Exception:
            return jsonify({"error": "Le fichier clé envoyé est invalide (décodage base64 échoué)."}), 400

    actual_kf = server_kf if (use_server_kf and has_kf and not uploaded_kf_bytes) else None

    if not _unlock_semaphore.acquire(blocking=False):
        return jsonify({"error": "Un déverrouillage est déjà en cours. Veuillez patienter."}), 429

    try:
        opened = Vault.open_vault(
            vault_path,
            password,
            keyfile_path=actual_kf,
            keyfile_bytes=uploaded_kf_bytes,
        )
        _clear_failed_unlocks(client_ip)
        with _state_lock:
            if active_vault is not None:
                active_vault.lock()
            active_vault = opened
            active_sessions.clear()
        token = create_session_token()
        resp = jsonify({
            "success": True,
            "message": "Coffre déverrouillé avec succès !",
            "entry_count": len(opened.active_entries),
            "session_token": token,
        })
        resp.set_cookie(
            SESSION_COOKIE_NAME,
            token,
            httponly=True,
            secure=request.is_secure,
            samesite="Strict",
            max_age=IDLE_TIMEOUT_SECONDS,
            path="/",
        )
        return resp
    except AuthenticationError as exc:
        _record_failed_unlock(client_ip)
        return jsonify({"error": str(exc)}), 401
    except InvalidVaultFormatError as exc:
        return jsonify({"error": f"Format invalide : {exc}"}), 400
    except Exception as exc:
        return jsonify({"error": f"Erreur inattendue : {exc}"}), 500
    finally:
        _unlock_semaphore.release()


@app.route("/api/lock", methods=["POST"])
@require_auth
def api_lock():
    force_lock_vault()
    resp = jsonify({"success": True, "message": "Coffre verrouillé."})
    resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return resp


@app.route("/api/entries", methods=["GET"])
@require_auth
def api_get_entries():
    global active_vault
    if not active_vault or not active_vault.is_unlocked:
        return jsonify({"error": "Coffre verrouillé"}), 403

    query = request.args.get("q", "").strip()
    category = request.args.get("category", "").strip()

    entries = active_vault.search(query) if query else list(active_vault.active_entries)
    if category and category != "Toutes":
        entries = [e for e in entries if e.category == category]

    result = []
    for e in entries:
        d = e.to_dict()
        d.pop("password", None)  # Ne pas renvoyer le mot de passe dans la liste générale
        d["has_totp"] = bool(getattr(e, "totp_secret", ""))
        d["history_count"] = len(getattr(e, "history", []))
        d["attachments_count"] = len(getattr(e, "attachments", []))
        result.append(d)

    return jsonify({"entries": result})


@app.route("/api/entries/<entry_id>", methods=["GET"])
@require_auth
def api_get_entry_detail(entry_id):
    global active_vault
    if not active_vault or not active_vault.is_unlocked:
        return jsonify({"error": "Coffre verrouillé"}), 403

    entry = active_vault.get_entry(entry_id)
    if not entry:
        return jsonify({"error": "Compte introuvable"}), 404

    d = entry.to_dict()
    # Nettoyage des pièces jointes pour ne pas alourdir la réponse JSON (data_b64 exclu)
    clean_attachments = []
    for a in getattr(entry, "attachments", []):
        clean_attachments.append({
            "id": a.get("id"),
            "name": a.get("name"),
            "size": a.get("size", 0),
            "mime_type": a.get("mime_type") or "application/octet-stream",
            "added_at": a.get("added_at", ""),
        })
    d["attachments"] = clean_attachments

    # Calcul du TOTP actuel si disponible
    if getattr(entry, "totp_secret", "") and validate_secret(entry.totp_secret):
        try:
            token = generate_totp(entry.totp_secret)
            d["totp_token"] = f"{token[:3]} {token[3:]}"
            d["totp_remaining"] = get_remaining_seconds()
        except Exception:
            d["totp_token"] = None
    return jsonify({"entry": d})


@app.route("/api/entries", methods=["POST"])
@require_auth
def api_add_entry():
    global active_vault
    if not active_vault or not active_vault.is_unlocked:
        return jsonify({"error": "Coffre verrouillé"}), 403

    file_bytes = b""
    file_name = ""
    file_mime = ""

    if request.is_json:
        data = request.get_json() or {}
        title = data.get("title", "").strip()
        username = data.get("username", "").strip()
        password = data.get("password", "")
        url = data.get("url", "").strip()
        notes = data.get("notes", "").strip()
        category = data.get("category", "Général").strip()
        totp_secret = data.get("totp_secret", "").strip()

        att_data = data.get("attachment")
        if isinstance(att_data, dict) and att_data.get("data_b64"):
            try:
                file_bytes = base64.b64decode(att_data["data_b64"])
                file_name = att_data.get("name") or "piece_jointe.bin"
                file_mime = att_data.get("mime_type") or mimetypes.guess_type(file_name)[0] or "application/octet-stream"
            except Exception:
                return jsonify({"error": "Données de pièce jointe invalides."}), 400
    else:
        title = request.form.get("title", "").strip()
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        url = request.form.get("url", "").strip()
        notes = request.form.get("notes", "").strip()
        category = request.form.get("category", "Général").strip()
        totp_secret = request.form.get("totp_secret", "").strip()

        if "file" in request.files:
            uploaded_file = request.files["file"]
            if uploaded_file and uploaded_file.filename:
                file_name = os.path.basename(uploaded_file.filename)
                file_bytes = uploaded_file.read()
                file_mime = uploaded_file.mimetype or mimetypes.guess_type(file_name)[0] or "application/octet-stream"

    # Si un fichier est fourni sans titre, le titre prend le nom du document
    if not title and file_name:
        title = file_name

    # Si c'est un fichier stocké sans mot de passe, classer en Documents
    if file_bytes and not password:
        if not category or category == "Général":
            category = "Documents"

    # Validation
    if not title:
        return jsonify({"error": "Le titre du compte ou le document est obligatoire."}), 400
    if not password and not file_bytes:
        return jsonify({"error": "Veuillez spécifier un mot de passe ou joindre un document."}), 400

    entry = VaultEntry.create(
        title=title,
        username=username,
        password=password,
        url=url,
        notes=notes,
        category=category,
        totp_secret=totp_secret,
    )

    if file_bytes:
        if len(file_bytes) > 15 * 1024 * 1024:
            return jsonify({"error": "Le document dépasse la limite maximale autorisée de 15 Mo."}), 400
        att = {
            "id": str(uuid.uuid4()),
            "name": file_name,
            "size": len(file_bytes),
            "mime_type": file_mime,
            "data_b64": base64.b64encode(file_bytes).decode("ascii"),
            "added_at": datetime.now().isoformat(),
        }
        entry.attachments.append(att)

    active_vault.add_entry(entry)
    return jsonify({"success": True, "entry": entry.to_dict()})


@app.route("/api/entries/<entry_id>", methods=["PUT"])
@require_auth
def api_update_entry(entry_id):
    global active_vault
    if not active_vault or not active_vault.is_unlocked:
        return jsonify({"error": "Coffre verrouillé"}), 403

    data = request.get_json() or {}
    title = data.get("title", "").strip()
    password = data.get("password", "")

    if not title or not password:
        return jsonify({"error": "Le titre et le mot de passe sont obligatoires."}), 400

    ok = active_vault.update_entry(
        entry_id=entry_id,
        title=title,
        username=data.get("username", "").strip(),
        password=password,
        url=data.get("url", "").strip(),
        notes=data.get("notes", "").strip(),
        category=data.get("category", "Général").strip(),
        totp_secret=data.get("totp_secret", "").strip(),
    )
    if not ok:
        return jsonify({"error": "Compte introuvable"}), 404
    return jsonify({"success": True})


@app.route("/api/entries/<entry_id>", methods=["DELETE"])
@require_auth
def api_delete_entry(entry_id):
    global active_vault
    if not active_vault or not active_vault.is_unlocked:
        return jsonify({"error": "Coffre verrouillé"}), 403

    ok = active_vault.soft_delete_entry(entry_id)
    if not ok:
        return jsonify({"error": "Compte introuvable"}), 404
    return jsonify({"success": True, "message": "Compte déplacé dans la corbeille."})


@app.route("/api/entries/<entry_id>/attachments", methods=["POST"])
@require_auth
def api_add_attachment(entry_id):
    global active_vault
    if not active_vault or not active_vault.is_unlocked:
        return jsonify({"error": "Coffre verrouillé"}), 403

    entry = active_vault.get_entry(entry_id)
    if not entry:
        return jsonify({"error": "Compte introuvable"}), 404

    filename = ""
    file_bytes = b""
    mime_type = ""

    if "file" in request.files:
        f = request.files["file"]
        filename = f.filename or "piece_jointe.bin"
        file_bytes = f.read()
        mime_type = f.mimetype or mimetypes.guess_type(filename)[0] or "application/octet-stream"
    else:
        data = request.get_json(silent=True) or {}
        filename = data.get("filename", "piece_jointe.bin")
        b64_str = data.get("data_b64", "")
        mime_type = data.get("mime_type", "")
        if b64_str:
            try:
                file_bytes = base64.b64decode(b64_str)
            except Exception:
                return jsonify({"error": "Format Base64 invalide."}), 400

    if not file_bytes:
        return jsonify({"error": "Aucun fichier ou contenu binaire reçu."}), 400

    # Limite de sécurité : 15 Mo par fichier
    if len(file_bytes) > 15 * 1024 * 1024:
        return jsonify({"error": "Le fichier dépasse la taille maximale autorisée (15 Mo)."}), 400

    att = active_vault.add_attachment(entry_id, filename, file_bytes, mime_type)
    if not att:
        return jsonify({"error": "Impossible d'attacher ce fichier au compte."}), 500

    return jsonify({
        "success": True,
        "attachment": {
            "id": att["id"],
            "name": att["name"],
            "size": att["size"],
            "mime_type": att["mime_type"],
            "added_at": att["added_at"],
        },
        "message": f"Fichier '{att['name']}' chiffré et rattaché avec succès.",
    })


@app.route("/api/entries/<entry_id>/attachments/<attachment_id>", methods=["GET"])
@require_auth
def api_download_attachment(entry_id, attachment_id):
    global active_vault
    if not active_vault or not active_vault.is_unlocked:
        return jsonify({"error": "Coffre verrouillé"}), 403

    att = active_vault.get_attachment(entry_id, attachment_id)
    if not att:
        return jsonify({"error": "Pièce jointe introuvable"}), 404

    mime = att.get("mime_type") or "application/octet-stream"
    name = att.get("name") or "piece_jointe.bin"

    return send_file(
        io.BytesIO(att["data"]),
        mimetype=mime,
        as_attachment=True,
        download_name=name,
    )


@app.route("/api/entries/<entry_id>/attachments/<attachment_id>", methods=["DELETE"])
@require_auth
def api_delete_attachment(entry_id, attachment_id):
    global active_vault
    if not active_vault or not active_vault.is_unlocked:
        return jsonify({"error": "Coffre verrouillé"}), 403

    ok = active_vault.remove_attachment(entry_id, attachment_id)
    if not ok:
        return jsonify({"error": "Pièce jointe introuvable"}), 404

    return jsonify({"success": True, "message": "Pièce jointe supprimée."})


@app.route("/api/trash", methods=["GET"])
@require_auth
def api_get_trash():
    global active_vault
    if not active_vault or not active_vault.is_unlocked:
        return jsonify({"error": "Coffre verrouillé"}), 403

    return jsonify({
        "trash": [e.to_dict() for e in active_vault.trash_entries]
    })


@app.route("/api/trash/<entry_id>/restore", methods=["POST"])
@require_auth
def api_restore_trash(entry_id):
    global active_vault
    if not active_vault or not active_vault.is_unlocked:
        return jsonify({"error": "Coffre verrouillé"}), 403

    ok = active_vault.restore_entry(entry_id)
    if not ok:
        return jsonify({"error": "Compte introuvable dans la corbeille"}), 404
    return jsonify({"success": True, "message": "Compte restauré."})


@app.route("/api/trash/empty", methods=["POST"])
@require_auth
def api_empty_trash():
    global active_vault
    if not active_vault or not active_vault.is_unlocked:
        return jsonify({"error": "Coffre verrouillé"}), 403

    count = active_vault.empty_trash()
    return jsonify({"success": True, "count": count, "message": f"{count} comptes définitivement purgés."})


@app.route("/api/health", methods=["GET"])
@require_auth
def api_health():
    global active_vault
    if not active_vault or not active_vault.is_unlocked:
        return jsonify({"error": "Coffre verrouillé"}), 403

    check_hibp = request.args.get("hibp", "false").lower() == "true"
    report = analyze_vault_health(active_vault, check_hibp_online=check_hibp)
    return jsonify(report)


@app.route("/api/generate", methods=["POST"])
def api_generate():
    data = request.get_json() or {}
    gen_type = data.get("type", "password")

    if gen_type == "passphrase":
        num_words = int(data.get("num_words", 5))
        sep = data.get("separator", "-")
        cap = bool(data.get("capitalize", True))
        num = bool(data.get("include_number", True))
        phrase, entropy = generate_passphrase(num_words, sep, cap, num)
        return jsonify({
            "result": phrase,
            "entropy": round(entropy, 1),
            "strength": "Très fort" if entropy >= 60 else "Fort",
        })
    else:
        length = int(data.get("length", 18))
        pwd = generate_password(
            length=length,
            include_uppercase=bool(data.get("uppercase", True)),
            include_lowercase=bool(data.get("lowercase", True)),
            include_digits=bool(data.get("digits", True)),
            include_symbols=bool(data.get("symbols", True)),
            exclude_ambiguous=bool(data.get("exclude_ambiguous", False)),
        )
        entropy, strength, color = calculate_entropy(pwd)
        return jsonify({
            "result": pwd,
            "entropy": round(entropy, 1),
            "strength": strength,
            "color": color,
        })


@app.route("/api/emergency_kit", methods=["GET"])
@require_auth
def api_emergency_kit():
    global active_vault
    if not active_vault or not active_vault.is_unlocked:
        return jsonify({"error": "Coffre verrouillé"}), 403

    from core.emergency import generate_emergency_kit_html
    html = generate_emergency_kit_html(
        vault_path=active_vault.filepath,
        keyfile_bytes=getattr(active_vault, "_keyfile_bytes", None),
        keyfile_path=active_vault.keyfile_path,
    )
    return html, 200, {"Content-Type": "text/html; charset=utf-8"}


@app.route("/api/backups", methods=["GET"])
@require_auth
def api_backups():
    global active_vault
    if not active_vault or not active_vault.is_unlocked:
        return jsonify({"error": "Coffre verrouillé"}), 403

    from core.backup import list_vault_backups
    backups = list_vault_backups(active_vault.filepath)
    return jsonify({"backups": backups})


@app.route("/api/duress/status", methods=["GET"])
@require_auth
def api_duress_status():
    global active_vault
    # Ne jamais révéler si la session actuelle est ouverte sous contrainte
    if active_vault.is_duress:
        return jsonify({"enabled": False})
    return jsonify({
        "enabled": active_vault.is_duress_enabled(),
    })


@app.route("/api/duress/setup", methods=["POST"])
@require_auth
def api_duress_setup():
    global active_vault
    if active_vault.is_duress:
        return jsonify({"error": "Action interdite"}), 403

    data = request.get_json() or {}
    action = data.get("action", "enable")
    if action == "disable":
        active_vault.disable_duress_vault()
        return jsonify({"success": True, "message": "Coffre-leurre désactivé."})

    pwd = data.get("password", "").strip()
    if not pwd or len(pwd) < 12:
        return jsonify({"error": "Le mot de passe de contrainte doit comporter au moins 12 caractères."}), 400

    try:
        active_vault.setup_duress_vault(pwd)
        return jsonify({"success": True, "message": "Coffre-leurre configuré avec succès !"})
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


def run_web_server(host="127.0.0.1", http_port=5000, https_port=5001, enable_https=True, enable_http=True):
    ip = get_local_ip()
    ssl_ctx = None

    if enable_https:
        try:
            from core.ssl_helper import ensure_ssl_certificates
            cert_path, key_path = ensure_ssl_certificates(extra_ip=ip)
            ssl_ctx = (cert_path, key_path)
        except Exception as exc:
            print(f"[!] Avertissement certificats SSL : {exc}")
            ssl_ctx = None

    if host == "0.0.0.0" and enable_http:  # nosec B104 - warning check only
        print("[!] AVERTISSEMENT SÉCURITÉ : HTTP en clair exposé sur le réseau local.")

    print("\n" + "=" * 62)
    print(f"PassGuard Web Server Actif (bind: {host})")
    print("=" * 62)
    if enable_http:
        display_host = "127.0.0.1" if host == "127.0.0.1" else ip
        print(f"[*] Accès Standard (HTTP)  : http://{display_host}:{http_port}")
    if ssl_ctx and enable_https:
        display_host = "127.0.0.1" if host == "127.0.0.1" else ip
        print(f"[*] Accès Sécurisé (HTTPS) : https://{display_host}:{https_port}")
        print(f"    (ECDSA P-384 / SHA-384)")
    print("=" * 62 + "\n")

    from werkzeug.serving import run_simple

    if ssl_ctx and enable_https and enable_http:
        def _https_worker():
            try:
                run_simple(host, https_port, app, ssl_context=ssl_ctx, threaded=True)
            except Exception as e:
                print(f"[!] Erreur serveur HTTPS sur port {https_port}: {e}")

        t = threading.Thread(target=_https_worker, daemon=True)
        t.start()

    if enable_http:
        run_simple(host, http_port, app, threaded=True)
    elif ssl_ctx and enable_https:
        run_simple(host, https_port, app, ssl_context=ssl_ctx, threaded=True)


if __name__ == "__main__":
    http_only = "--http" in sys.argv or "--http-only" in sys.argv
    https_only = "--https-only" in sys.argv
    lan_mode = "--lan" in sys.argv
    unsafe_http_lan = "--unsafe-http-lan" in sys.argv

    if lan_mode:
        # Sur le réseau local, HTTPS uniquement par défaut
        run_web_server(
            host="0.0.0.0",  # nosec B104 - explicit opt-in --lan HTTPS mode
            enable_https=True,
            enable_http=unsafe_http_lan,
            https_port=5001,
        )
    elif http_only:
        run_web_server(host="127.0.0.1", enable_https=False, enable_http=True)
    elif https_only:
        run_web_server(host="127.0.0.1", enable_https=True, enable_http=False, https_port=5001)
    else:
        run_web_server(host="127.0.0.1", enable_https=True, enable_http=True)

