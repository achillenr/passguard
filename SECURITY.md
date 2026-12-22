# Politique de Sécurité — PassGuard

Merci de contribuer à la sécurité de **PassGuard**.

## Versions supportées

| Version / Branche | Support sécurité |
| :--- | :--- |
| `main` (enveloppe coffre v3) | ✅ Supporté |
| Anciennes enveloppes v1 / v2 | ✅ Déchiffrement rétrocompatible (migration v3 à la sauvegarde) |

## Signaler une vulnérabilité

Si vous découvrez une faille de sécurité :

1. **Ne créez pas d'issue publique** détaillant l'exploit.
2. Utilisez les **Security Advisories** privées de GitHub (`Security` → `Report a vulnerability` sur le dépôt `achillenr/passguard`).
3. Incluez si possible :
   - une description claire du problème et de son impact ;
   - les étapes de reproduction (ou un PoC minimal) ;
   - la version / le commit concerné.

Nous nous engageons à accuser réception sous **72 heures** et à publier un correctif dès qu'il est validé par la suite de tests.

## Architecture de sécurité (résumé)

- **Dérivation de clé** : Argon2id (`128 Mio` RAM, 4 passes, parallélisme 4) → graine 512 bits.
- **Fichier-clé optionnel** : 256 octets CSPRNG combinés au mot de passe maître via `SHA-512` préfixé et séparé par domaine (`v3`).
- **Chiffrement authentifié en cascade** : `HKDF-SHA512` → `AES-256-GCM` + `ChaCha20-Poly1305` avec liaison canonique des métadonnées KDF dans l'AAD et bourrage aléatoire aligné sur 4 096 octets.
- **TLS local** : certificats auto-signés `ECDSA P-384` signés `SHA-384`.
- **Serveur web** : écoute sur `127.0.0.1` par défaut (`--lan` en HTTPS uniquement), sessions `HttpOnly; SameSite=Strict` + Bearer, CORS strict, CSRF, CSP, `Cache-Control: no-store`, limitation anti-bruteforce et verrouillage automatique par inactivité.
- **Extension navigateur** : priorité HTTPS, vérification anti-phishing du domaine et refus de remplissage de mot de passe sur HTTP non chiffré (hors `localhost`).

## Limites connues et modèle de menace

- **Environnement local** : PassGuard protège vos données au repos et sur le réseau local, mais ne peut pas protéger un poste déjà compromis par un keylogger ou un malware disposant des droits administrateur/root.
- **Mémoire Python** : les types `str` et `bytes` étant immuables en Python, des copies temporaires peuvent subsister en RAM jusqu'au passage du garbage collector malgré le chiffrement éphémère par instance (`ProtectedSecret`) et l'appel à `wipe()`.
- **Coffre-leurre (Duress)** : l'API ne divulgue jamais si la session est ouverte sous contrainte. Pour un vrai déni plausible sur disque (sans clé JSON `"duress"`), utilisez le conteneur binaire à 2 slots fixes `PGV4` via `Vault.create_plausible_deniability_vault()`.
- **Serveur WSGI** : l'accès web intégré repose sur `werkzeug.serving.run_simple`, adapté à un usage personnel local.
- **Audit indépendant** : ce projet est un logiciel open-source qui n'a pas encore fait l'objet d'un audit formel par un cabinet tiers.
