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

## Sécurité

- **TLS** : module standard `ssl`, `minimum_version = TLSv1_2`, certificat
  auto-signé. mTLS optionnel via `RAT_TLS_CA` (vérification du certificat client).
- **Authentification** : clé pré-partagée (`RAT_AUTH_KEY`), comparée en **temps
  constant** (`hmac.compare_digest`) pour résister aux **attaques temporelles**.
  `COMMAND` et les transferts de fichiers exigent une session authentifiée.
- **Anti-brute-force** : après `RAT_AUTH_MAX_ATTEMPTS` échecs, l'IP source est
  **verrouillée** pendant `RAT_AUTH_LOCKOUT_SECONDS` (code `ERR_AUTH_LOCKED`,
  rejet **avant** toute vérification de clé), ce qui ralentit une attaque en ligne.
- **Transferts confinés** : chemin résolu sous `RAT_UPLOAD_DIR` (anti-traversée),
  taille maximale, intégrité **SHA-256**.
- **Trames bornées** à `max_frame_size` (1 MiB par défaut) contre les trames géantes.
- **Journal d'audit** : connexions, authentifications (succès/échec), commandes et
  transferts sont tracés et horodatés dans `logs/audit.log` (désactivable via
  `RAT_AUDIT_ENABLED`). Les valeurs issues du client sont neutralisées (anti-injection).

## Robustesse

- `recv_timeout` (30 s) borne le **handshake** ; `idle_timeout` (300 s) ferme une
  **session inactive**.
- `max_sessions` (`RAT_MAX_SESSIONS`, 0 = illimité) **plafonne** les sessions
  concurrentes ; au-delà, le serveur répond `ERR_SERVER_BUSY` puis ferme proprement.
- **Arrêt propre** : `Ctrl-C` en console ; mode **headless** (sans terminal
  interactif) géré via `SIGINT`/`SIGTERM`.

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

## Configuration (variables `RAT_*`)

| Variable | Défaut | Rôle |
|---|---|---|
| `RAT_HOST` | `127.0.0.1` | adresse d'écoute |
| `RAT_PORT` | `9000` | port d'écoute |
| `RAT_TLS_ENABLED` | `true` | active TLS |
| `RAT_TLS_CERT` | `certs/server.pem` | certificat serveur |
| `RAT_TLS_KEY` | `certs/server.key` | clé privée serveur |
| `RAT_TLS_CA` | *(vide)* | CA pour mTLS (optionnel) |
| `RAT_AUTH_KEY` | *(vide)* | clé pré-partagée d'authentification |
| `RAT_MAX_FRAME_SIZE` | `1 MiB` | taille max d'une trame |
| `RAT_RECV_TIMEOUT` | `30` | timeout handshake (s) |
| `RAT_IDLE_TIMEOUT` | `300` | timeout d'inactivité (s) |
| `RAT_MAX_SESSIONS` | `0` | plafond de sessions (0 = illimité) |
| `RAT_UPLOAD_DIR` | `uploads` | racine des fichiers reçus |
| `RAT_AUDIT_ENABLED` | `true` | journal d'audit de sécurité (`logs/audit.log`) |
| `RAT_AUTH_MAX_ATTEMPTS` | `5` | échecs d'auth avant verrouillage (0 = désactivé) |
| `RAT_AUTH_LOCKOUT_SECONDS` | `60` | durée du verrouillage anti-brute-force (s) |

## Tests et qualité

```
poetry run pytest                      # suite de tests
poetry run pre-commit run --all-files  # lint + format + nettoyage
```

Le test TLS de bout en bout génère un certificat éphémère avec `openssl` ; il est
ignoré automatiquement si `openssl` est absent.

Intégration continue : `.github/workflows/ci.yml` lance `ruff` + `pytest` sur
**ubuntu-latest** et **windows-latest** (Python 3.11 et 3.12).
