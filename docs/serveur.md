# Serveur — architecture et utilisation

Partie **serveur** du framework (le client est développé séparément). Voir
[`protocol.md`](protocol.md) pour le protocole.

## Architecture

```
shared/        code commun client/serveur
  protocol.py       cadrage TCP (préfixe de longueur + JSON)
  messages.py       enveloppe Message, (dé)sérialisation, validation
  configuration.py  Config.from_env() (variables RAT_*)
  logging_setup.py  logging centralisé (console + logs/<name>.log)
  exceptions.py     ProtocolError et sous-classes (.code)
  files.py          transfert de fichiers sécurisé (racine, SHA-256, taille)

server/
  session.py    Session + SessionManager (thread-safe, ids "S-N")
  server.py     build_tls_context, _route (pure), TLSServer (multi-sessions)
  cli.py        InteractiveCLI (console de supervision)
  main.py       point d'entrée rat-server
```

### Modèle de concurrence

- `TLSServer.start()` lie la socket et lance une boucle `accept` dans un thread.
- Chaque connexion est traitée dans **son propre thread** (`handle_client`).
- Les sessions sont partagées via `SessionManager`, protégé par un verrou.
- `_route(msg, session, config)` est une **fonction pure** (aucune I/O réseau),
  ce qui rend le routage testable unitairement.

## Prérequis

- Python ≥ 3.11, Poetry.
- `poetry install`
- Certificats TLS de lab dans `certs/` (auto-signés), par exemple :

```
openssl req -x509 -newkey rsa:2048 -keyout certs/server.key -out certs/server.pem \
  -days 365 -nodes -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

- Copier `.env.example` en `.env` et renseigner `RAT_AUTH_KEY` (et au besoin
  `RAT_UPLOAD_DIR`, racine des fichiers reçus).

## Lancement

```
poetry run rat-server
```

Console de supervision :

```
rat > help
rat > sessions
rat > interact S-1
rat (S-1) > info
rat (S-1) > back
rat > quit
```

## Tests et qualité

```
poetry run pytest                      # suite de tests
poetry run pre-commit run --all-files  # lint + format + nettoyage
```

Le test TLS de bout en bout génère un certificat éphémère avec `openssl` ; il est
ignoré automatiquement si `openssl` est absent.
