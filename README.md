# rat-project

Framework client-serveur **sécurisé (TLS)** avec gestion multi-sessions, développé en binôme
dans un cadre **pédagogique (Master cybersécurité, ESGI)** et destiné à un **lab local de
machines contrôlées**.

> Usage strictement pédagogique et en environnement local contrôlé.

## Architecture

```
┌─────────────────┐       TLS (1.2+)        ┌──────────────────────────────┐
│   Serveur       │ ◄─────────────────────► │       Client (agent)         │
│  rat-server     │   protocole framing     │      rat-client              │
│  (console op.)  │   4 octets + JSON       │   (écolution locale)         │
└─────────────────┘                         └──────────────────────────────┘
```

- **Serveur** : multi-agents (1 thread / connexion), authentification par clé,
  anti-brute-force, audit log, transfert de fichiers sécurisé, CLI interactive.
- **Client** : se connecte en TLS, exécute les commandes du plan de contrôle
  localement (shell, screenshot, webcam, audio, search, hashdump, keylogger…),
  transfère des fichiers vers le serveur ou reçoit des fichiers depuis le serveur.

## Prérequis

- Python 3.11+
- Poetry 2.x

## Installation

```bash
poetry install
```

## Lancement

### Serveur

```bash
poetry run rat-server
```

### Agent (client)

```bash
poetry run rat-client
```

> Les deux doivent partager la même configuration (`.env` ou variables d'environnement :
> `RAT_HOST`, `RAT_PORT`, `RAT_AUTH_KEY`, `RAT_TLS_CERT`).

## Tests

```bash
poetry run pytest
```

## Documentation

- `docs/protocol.md` — spécification du protocole (framing, messages, erreurs)
- `docs/serveur.md` — guide d'administration du serveur
