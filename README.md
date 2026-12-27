# rat-project

Framework client-serveur **sécurisé (TLS)** avec gestion multi-sessions, développé en binôme
dans un cadre **pédagogique (Master cybersécurité, ESGI)** et destiné à un **lab local de
machines contrôlées**.

Ce dépôt contient la **partie serveur** et le **protocole partagé** (`shared/`). Le client est
développé séparément par le binôme.

> Usage strictement pédagogique et en environnement local contrôlé.

## Prérequis

- Python 3.11+
- Poetry 2.x

## Installation

```bash
poetry install
```

## Lancement (serveur)

```bash
poetry run rat-server
```

## Tests

```bash
poetry run pytest
```

La documentation complète (architecture, protocole, guide binôme) sera dans `docs/`.
