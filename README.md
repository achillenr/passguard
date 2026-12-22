# PassGuard

[![CI](https://github.com/achillenr/passguard/actions/workflows/ci.yml/badge.svg)](https://github.com/achillenr/passguard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Gestionnaire de mots de passe local en Python combinant une application de bureau (`CustomTkinter`), un serveur web local mobile-friendly (`Flask` avec HTTPS auto-signé), une extension navigateur Manifest V3 et une architecture cryptographique en cascade.

## Sécurité et cryptographie

- **Dérivation de clé** : Argon2id (`argon2-cffi`, 128 Mio RAM, 4 passes) avec sel unique de 256 bits et support optionnel d'un fichier-clé physique (clé USB).
- **Chiffrement authentifié en cascade (v3)** : double couche AES-256-GCM + ChaCha20-Poly1305 avec séparation de domaine HKDF-SHA512, combinaison mot de passe / fichier-clé en SHA-512 encadré, métadonnées KDF liées cryptographiquement dans l'AAD et rembourrage aléatoire aligné sur 4 096 octets (rétrocompatibilité complète avec les coffres v1 et v2).
- **Certificats HTTPS locaux** : certificats X.509 auto-signés (SAN) générés en **ECDSA P-384 (`SECP384R1`)** signés en **SHA-384**.
- **Protection mémoire** : masquage en mémoire des secrets sensibles (`ProtectedSecret` avec clé éphémère par instance et effacement via `wipe()` au verrouillage) et verrouillage automatique en cas de déconnexion de la clé USB ou d'inactivité prolongée.
- **Durcissement serveur web & extension** : écoute sur `127.0.0.1` par défaut (`--lan` en HTTPS uniquement), authentification par session (`HttpOnly; SameSite=Strict` + jeton Bearer), CORS strict sans wildcard `*`, en-têtes CSP / `X-Frame-Options` / `Cache-Control: no-store`, limitation anti-bruteforce et protection anti-DoS mémoire sur `/api/unlock`, et mot de passe maître d'au moins 12 caractères.
- **Coffre-leurre (Duress) & déni plausible (`PGV4`)** : mot de passe secondaire ouvrant un coffre isolé sous contrainte, avec mode **conteneur binaire à 2 slots fixes** (`Vault.create_plausible_deniability_vault`) sans en-tête ni clé JSON `"duress"` visible sur disque.

### Fichier-clé (facteur de possession optionnel)

PassGuard permet d'associer un **fichier-clé** à un coffre-fort afin d'ajouter une seconde barrière d'authentification (facteur *« ce que vous possédez »*, par exemple stocké sur une clé USB dédiée).

- **Fonctionnement** : le fichier-clé contient 256 octets générés aléatoirement (CSPRNG). Il est combiné cryptographiquement au mot de passe maître avant la dérivation Argon2id.
- **Activation optionnelle** : un coffre créé sans fichier-clé s'ouvre uniquement avec le mot de passe maître.
- **Obligation au déverrouillage** : dès lors qu'un coffre est créé avec un fichier-clé (`requires_keyfile: true`), celui-ci doit être accessible sur le poste (localement ou via le support amovible) à chaque ouverture. Sans ce fichier, le déverrouillage est impossible même avec le bon mot de passe maître.
- **Sauvegarde** : conservez une copie de secours du fichier-clé dans un emplacement sûr et distinct du fichier `.vault`. Sa perte entraîne l'inaccessibilité définitive des données.

## Fonctionnalités

- **Application desktop** (`gui/`) : gestion des identifiants, catégories, recherche instantanée, générateur de mots de passe et passphrases Diceware en français, auto-type clavier, historique des 5 derniers mots de passe et corbeille sécurisée (*soft delete*).
- **Serveur web local & accès mobile** (`web/`) : interface responsive sur Wi-Fi local avec certificats X.509 auto-signés ECDSA P-384 / SHA-384 (SAN) générés automatiquement et déverrouillage assisté par fichier-clé branché sur le PC.
- **2FA / TOTP** : génération de codes RFC 6238 avec compte à rebours en direct.
- **Audit de santé du coffre** : score sur 100, détection des doublons, calcul d'entropie et vérification Have I Been Pwned via k-anonymat.
- **Pièces jointes chiffrées** : stockage chiffré de fichiers binaires (clés SSH, certificats, phrases de récupération) dans le coffre `.vault`.
- **Sauvegardes & kit d'urgence** : rotation automatique de backups versionnés, import/export CSV et génération d'une fiche de secours HTML imprimable.
- **Extension navigateur** (`extension/`) : extension Manifest V3 (Chrome / Edge / Brave) communiquant en local avec le serveur PassGuard.

## Architecture

```text
passguard/
├── core/                # Moteur crypto, coffre, TOTP, HIBP, audit, backups, SSL, auto-type
├── gui/                 # Interface de bureau CustomTkinter
├── web/                 # Serveur Flask local (API REST + interface web responsive)
├── extension/           # Extension navigateur Manifest V3
├── scripts/
│   └── build_exe.py     # Packaging autonome Windows (PyInstaller)
├── tests/               # Suite de 78 tests unitaires (unittest)
├── run.py               # Point d'entrée CLI unifié (gui | web | test)
├── pyproject.toml
├── requirements.txt
└── Makefile
```

## Installation

```powershell
python -m venv .venv
.\.venv\Scripts\activate
make install
# ou sans make :
pip install -r requirements.txt
```

## Commandes

Un seul point d'entrée (`Makefile` ou `python run.py`) pilote l'ensemble du projet :

| Action | Via `Makefile` | Commande directe |
| :--- | :--- | :--- |
| Afficher l'aide | `make help` | `python run.py --help` |
| Installer les dépendances | `make install` | `pip install -r requirements.txt` |
| Lancer l'application bureau | `make run` | `python run.py gui` |
| Lancer le serveur web (HTTP + HTTPS) | `make web` | `python run.py web` |
| Lancer le serveur web (HTTP seul) | `make web-http` | `python run.py web --http-only` |
| Exécuter les 78 tests unitaires | `make test` | `python run.py test` |
| Construire l'exécutable Windows | `make build` | `python scripts/build_exe.py` |
| Nettoyer les artefacts | `make clean` | — |

### Extension navigateur (Chrome / Edge / Brave)

1. Ouvrir `chrome://extensions` (ou `edge://extensions`).
2. Activer le **Mode développeur**.
3. Cliquer sur **Charger l'extension non empaquetée** et sélectionner le dossier `extension/`.

## Licence

Distribué sous licence [MIT](LICENSE).
