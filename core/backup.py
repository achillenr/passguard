"""
Gestionnaire de Sauvegardes Automatiques Versionnées (Auto-Backup) pour PassGuard.
Crée des instantanés chiffrés horodatés du coffre-fort et gère la rotation des versions.
"""

from datetime import datetime
import os
import shutil
from typing import List, Dict, Any, Optional


def get_backup_directory(vault_filepath: str) -> str:
    """Retourne le dossier dédié aux sauvegardes du coffre."""
    vault_dir = os.path.dirname(os.path.abspath(vault_filepath))
    backup_dir = os.path.join(vault_dir, ".passguard_backups")
    os.makedirs(backup_dir, exist_ok=True)
    return backup_dir


def create_vault_backup(vault_filepath: str, max_backups: int = 10) -> Optional[str]:
    """
    Crée une copie de secours horodatée du coffre et effectue la rotation
    des versions pour conserver au maximum `max_backups` sauvegardes.
    """
    if not os.path.exists(vault_filepath):
        return None

    backup_dir = get_backup_directory(vault_filepath)
    vault_name = os.path.splitext(os.path.basename(vault_filepath))[0]
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    backup_filename = f"{vault_name}_{timestamp}.vault.bak"
    backup_path = os.path.join(backup_dir, backup_filename)

    try:
        shutil.copy2(vault_filepath, backup_path)
    except Exception as exc:
        print(f"[!] Erreur lors de la création du backup : {exc}")
        return None

    # Rotation : suppression des anciennes versions excédentaires
    try:
        cleanup_old_backups(vault_filepath, max_backups=max_backups)
    except Exception:
        pass

    return backup_path


def cleanup_old_backups(vault_filepath: str, max_backups: int = 10) -> int:
    """Supprime les sauvegardes les plus anciennes au-delà de `max_backups`."""
    backups = list_vault_backups(vault_filepath)
    removed = 0
    if len(backups) > max_backups:
        # Les sauvegardes sont déjà triées de la plus récente à la plus ancienne
        excess = backups[max_backups:]
        for b in excess:
            try:
                os.remove(b["filepath"])
                removed += 1
            except Exception:
                pass
    return removed


def list_vault_backups(vault_filepath: str) -> List[Dict[str, Any]]:
    """
    Liste toutes les sauvegardes existantes pour un coffre donné,
    triées de la plus récente à la plus ancienne.
    """
    backup_dir = get_backup_directory(vault_filepath)
    vault_name = os.path.splitext(os.path.basename(vault_filepath))[0]
    prefix = f"{vault_name}_"

    results = []
    if not os.path.exists(backup_dir):
        return results

    for fname in os.listdir(backup_dir):
        if fname.startswith(prefix) and fname.endswith(".vault.bak"):
            fpath = os.path.join(backup_dir, fname)
            try:
                stat = os.stat(fpath)
                mtime = stat.st_mtime
                size = stat.st_size
                created_dt = datetime.fromtimestamp(mtime)
                results.append({
                    "filename": fname,
                    "filepath": fpath,
                    "timestamp": mtime,
                    "created_at": created_dt.strftime("%d/%m/%Y %H:%M:%S"),
                    "size": size,
                })
            except Exception:
                continue

    # Tri décroissant par date
    results.sort(key=lambda x: x["timestamp"], reverse=True)
    return results


def restore_vault_backup(backup_filepath: str, target_vault_filepath: str, max_backups: int = 10) -> bool:
    """
    Restaure une sauvegarde spécifique de manière atomique (fichier temporaire + os.replace).
    Une sauvegarde de précaution du fichier actuel est créée avant le remplacement,
    puis soumise à la rotation `max_backups`.
    """
    if not os.path.exists(backup_filepath):
        raise FileNotFoundError(f"La sauvegarde '{backup_filepath}' n'existe pas.")

    # 1. Sauvegarde préventive de l'état actuel si le fichier cible existe
    if os.path.exists(target_vault_filepath):
        pre_restore_dir = get_backup_directory(target_vault_filepath)
        vault_name = os.path.splitext(os.path.basename(target_vault_filepath))[0]
        pre_restore_name = f"{vault_name}_pre_restore_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}.vault.bak"
        shutil.copy2(target_vault_filepath, os.path.join(pre_restore_dir, pre_restore_name))

    # 2. Restauration atomique via fichier temporaire + os.replace
    target_dir = os.path.dirname(os.path.abspath(target_vault_filepath))
    os.makedirs(target_dir, exist_ok=True)
    tmp_path = f"{target_vault_filepath}.restore.tmp"
    try:
        with open(backup_filepath, "rb") as src, open(tmp_path, "wb") as dst:
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(tmp_path, target_vault_filepath)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        raise

    # 3. Rotation des sauvegardes (inclut les pre_restore)
    try:
        cleanup_old_backups(target_vault_filepath, max_backups=max_backups)
    except Exception:
        pass
    return True
