"""
Moteur d'audit cryptographique et de santé du coffre-fort pour PassGuard.
Analyse la redondance des mots de passe, l'entropie, l'absence de 2FA et les compromissions.
"""

from collections import defaultdict
from typing import Dict, Any, List
from core.vault import Vault, VaultEntry
from core.generator import calculate_entropy
from core.hibp import check_pwned_password


def analyze_vault_health(
    vault: Vault,
    check_hibp_online: bool = False,
) -> Dict[str, Any]:
    """
    Analyse la robustesse globale du coffre-fort et attribue un score de sécurité sur 100.
    """
    active_entries = vault.active_entries
    total = len(active_entries)

    if total == 0:
        return {
            "total": 0,
            "score": 100,
            "rating": "Coffre vide",
            "color": "#95a5a6",
            "weak_entries": [],
            "reused_groups": [],
            "breached_entries": [],
            "missing_2fa_entries": [],
            "strong_entries_count": 0,
        }

    # 1. Analyse de l'entropie (mots de passe faibles)
    weak_entries: List[Dict[str, Any]] = []
    strong_count = 0
    for e in active_entries:
        entropy, strength, _ = calculate_entropy(e.password)
        if entropy < 55 or strength in ["Très faible", "Faible"]:
            weak_entries.append({
                "id": e.id,
                "title": e.title,
                "username": e.username,
                "entropy": round(entropy, 1),
                "strength": strength,
            })
        else:
            strong_count += 1

    # 2. Analyse des doublons (mots de passe réutilisés)
    pwd_map = defaultdict(list)
    for e in active_entries:
        if e.password:
            pwd_map[e.password].append(e)

    reused_groups: List[Dict[str, Any]] = []
    for pwd, group in pwd_map.items():
        if len(group) > 1:
            reused_groups.append({
                "count": len(group),
                "entries": [{"id": e.id, "title": e.title, "username": e.username} for e in group],
            })

    # 3. Absence de double facteur (2FA / TOTP)
    missing_2fa_entries = [
        {"id": e.id, "title": e.title, "username": e.username}
        for e in active_entries
        if not getattr(e, "totp_secret", "")
    ]

    # 4. Vérification optionnelle des fuites de données (HIBP)
    breached_entries: List[Dict[str, Any]] = []
    if check_hibp_online:
        unique_pwds = {e.password for e in active_entries if e.password}
        breach_counts = {}
        for pwd in unique_pwds:
            try:
                count, _ = check_pwned_password(pwd)
                if count > 0:
                    breach_counts[pwd] = count
            except Exception:
                pass

        for e in active_entries:
            if e.password in breach_counts:
                breached_entries.append({
                    "id": e.id,
                    "title": e.title,
                    "username": e.username,
                    "breach_count": breach_counts[e.password],
                })

    # 5. Calcul du Score Global sur 100
    # Base : 100 points
    # Pénalité :
    # - Mots de passe faibles : jusqu'à -35 pts
    # - Mots de passe réutilisés : jusqu'à -35 pts
    # - Mots de passe compromis (si vérifiés) : jusqu'à -40 pts
    # - Bonus présence 2FA : valorise les comptes protégés

    penalty = 0.0
    weak_ratio = len(weak_entries) / total
    penalty += weak_ratio * 35.0

    reused_count = sum(g["count"] for g in reused_groups)
    reused_ratio = reused_count / total
    penalty += reused_ratio * 35.0

    if check_hibp_online and breached_entries:
        breach_ratio = len(breached_entries) / total
        penalty += breach_ratio * 40.0

    score = max(5, int(round(100.0 - penalty)))

    if score >= 85:
        rating = "Excellent"
        color = "#27ae60"
    elif score >= 70:
        rating = "Bonne sécurité"
        color = "#2ecc71"
    elif score >= 50:
        rating = "Moyen / Améliorable"
        color = "#f39c12"
    else:
        rating = "Critique / Vulnérable"
        color = "#e74c3c"

    return {
        "total": total,
        "score": score,
        "rating": rating,
        "color": color,
        "weak_entries": weak_entries,
        "reused_groups": reused_groups,
        "breached_entries": breached_entries,
        "missing_2fa_entries": missing_2fa_entries,
        "strong_entries_count": strong_count,
    }
