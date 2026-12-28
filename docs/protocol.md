# Protocole RAT (lab ESGI)

Framework client-serveur **TCP + TLS** pour un lab pédagogique local. Ce document
décrit le protocole complet : transport, messages, commandes du plan de contrôle
côté agent, et transferts de fichiers.

> Toute la cryptographie repose sur le module standard `ssl` (TLS 1.2+). Aucune
> crypto maison.

## 1. Transport et cadrage (framing)

Le flux TCP ne préserve pas les frontières de message. Chaque message est donc
encadré par un **préfixe de longueur de 4 octets, entier non signé big-endian**,
suivi de la charge utile JSON encodée en UTF-8 :

```
+-----------------------------+-------------------------------+
| longueur (4 octets, >I)     | JSON UTF-8 (longueur octets)  |
+-----------------------------+-------------------------------+
```

- Taille maximale d'une trame : `MAX_FRAME_SIZE = 1 MiB`.
- Implémentation : `shared/protocol.py`
  (`encode_frame`, `decode_frame`, `recv_frame`, `send_frame`).

## 2. Enveloppe des messages

Sérialisation : `shared/messages.py`. JSON compact, UTF-8.

| Champ         | Oblig. | Description                                            |
|---------------|:------:|--------------------------------------------------------|
| `version`     |   ✔    | Version du protocole (`"1.0"`).                        |
| `type`        |   ✔    | Type de message (voir §3).                             |
| `request_id`  |   ✔    | Identifiant unique de requête (UUID4).                 |
| `timestamp`   |   ✔    | Horodatage UTC ISO-8601 (`…Z`).                        |
| `payload`     |   ✔    | Objet JSON (données propres au type).                  |
| `session_id`  |        | Identifiant de session (`"S-1"`…).                     |
| `client_id`   |        | Identifiant logique du client.                         |
| `status`      |        | `"ok"` / `"error"` sur les réponses.                   |
| `in_reply_to` |        | `request_id` de la requête corrélée.                   |
| `error`       |        | Objet `{ "code", "message" }` sur les erreurs.         |

## 3. Types de messages

```
HELLO / HELLO_ACK      poignée de main applicative
AUTH / AUTH_RESULT     authentification par clé pré-partagée
PING / PONG            maintien / mesure de liveness
COMMAND / RESULT       plan de contrôle (help, info)
FILE_OFFER / FILE_CHUNK / FILE_ACK / FILE_DONE   transfert de fichier
ERROR                  erreur corrélée (status = "error")
BYE                    fin de session propre
```

## 4. Déroulé d'une session

```
Client                           Serveur
  | ---- HELLO ------------------> |
  | <--- HELLO_ACK -------------- |   (server_version, session_id)
  | ---- AUTH { key } -----------> |   porte d'authentification
  | <--- AUTH_RESULT / ERROR ---- |   hmac.compare_digest (temps constant)
  | ---- PING { nonce } ---------> |
  | <--- PONG { nonce } --------- |
  | ---- COMMAND { command } ----> |   relayé à l'agent (voir §5)
  | <--- RESULT / ERROR --------- |
  | ---- BYE --------------------> |
  | <--- BYE -------------------- |   fermeture
```

- Une `COMMAND` avant authentification est refusée (`ERR_UNAUTHENTICATED`).
- Le serveur ne gère que `help` et `info` en local ; les autres commandes
  autorisées sont **relayées vers l'agent** qui les exécute et renvoie le
  résultat en `RESULT` (voir §5).

## 5. Commandes du plan de contrôle (agent)

| Commande          | Description                                                        |
|-------------------|-------------------------------------------------------------------|
| `help`            | Liste les commandes disponibles côté agent.                        |
| `download <fichier>` | Le client lit un fichier local et le transmet au serveur.       |
| `upload`          | Le serveur envoie un fichier au client (via FILE_*).              |
| `shell <cmd>`     | Exécute une commande shell (cwd persistant, `cd` supporté).         |
| `ipconfig`        | Renvoie la configuration réseau (IP, masque, passerelle).          |
| `screenshot`      | Capture de l'écran → PNG dans `downloads/`.                        |
| `search <patron> <chemin>` | Recherche d'occurrence d'un texte dans un fichier.         |
| `hashdump`        | Dump de hashes d'usagers (Windows : SAM/LDR ; Linux : /etc/shadow). |
| `keylogger <duree>`| Enregistre les frappes clavier pour une durée donnée (s).         |
| `webcam_snapshot` | Capture une frame de caméra → PNG dans `downloads/`.              |
| `webcam_stream [n]` | Capture n frames de caméra → PNG dans `downloads/`.            |
| `record_audio <duree>` | Enregistre l'audio du micro pour une durée donnée (s).       |

### Flux serveur → agent → serveur (commande)

```
Serveur (CLI)                    Agent
  | ---- COMMAND {command, args} ==> |
  |                                      |  exécute localement
  | <--- RESULT {ok, output, error} <--|
```

### Flux download (agent → serveur)

```
Agent                            Serveur
  | ---- FILE_OFFER {name, size, sha256, chunk_size} ==> |
  | <--- FILE_ACK {ready, chunk_size} ------------------ |
  | ---- FILE_CHUNK {index, data} =====================> |
  | <--- FILE_ACK {index, received} -------------------- |
  |   (répété pour chaque chunk)                        |
  | ---- FILE_DONE {} =================================> |
  | <--- FILE_DONE {stored, name, size} ---------------- |
```

### Flux upload (serveur → agent)

```
Serveur (CLI)                    Agent
  | ---- FILE_OFFER {name, size, sha256, chunk_size} ==> |
  | <--- FILE_ACK {ready, chunk_size} ------------------ |
  | ---- FILE_CHUNK {index, data} =====================> |
  | <--- FILE_ACK {index, received} -------------------- |
  |   (répété pour chaque chunk)                        |
  | ---- FILE_DONE {} =================================> |
  | <--- FILE_DONE {stored, name, size} ---------------- |
```

Le fichier reçu par l'agent est écrit dans `downloads/` (dossier relatif au cwd).
Le fichier envoyé par l'agent est stocké sous la racine `RAT_UPLOAD_DIR` du serveur.

## 6. Authentification

Clé pré-partagée de lab, fournie par l'environnement (`RAT_AUTH_KEY`, jamais
codée en dur). La comparaison utilise `hmac.compare_digest` (temps constant,
contre les attaques temporelles). Une clé serveur vide refuse toute
authentification.

## 7. Transfert de fichiers (`shared/files.py`)

1. `FILE_OFFER` — `{ name, size, sha256, chunk_size }`.
2. `FILE_CHUNK` — `{ index, data (base64) }`, répété.
3. `FILE_ACK`  — accusé de réception (optionnel par chunk).
4. `FILE_DONE` — clôture ; le récepteur vérifie **taille** et **SHA-256**.

Garde-fous de sécurité :

- **Racine autorisée + anti-traversée** : `resolve_safe_path(root, name)` refuse
  tout chemin sortant de la racine (`..`, chemin absolu, lettre de lecteur) →
  `ERR_PATH_TRAVERSAL`.
- **Taille maximale** : contrôlée à l'offre et à chaque chunk → `ERR_FILE_TOO_LARGE`.
- **Intégrité** : SHA-256 recalculé et comparé → `ERR_CHECKSUM_MISMATCH`.

Côté serveur, la réception **exige une session authentifiée** et écrit sous la
racine `RAT_UPLOAD_DIR`. L'état de réception est porté par la session, si bien que
`_route` reste une fonction pure : la machine à états et l'écriture disque vivent
dans la couche serveur (`TLSServer._handle_file_message`).

## 8. Codes d'erreur

| Code                     | Sens                                              |
|--------------------------|---------------------------------------------------|
| `ERR_INTERNAL`           | Erreur interne générique.                         |
| `ERR_FRAME_TOO_LARGE`    | Trame supérieure à la limite.                     |
| `ERR_TIMEOUT`            | Flux fermé avant trame complète / délai dépassé.  |
| `ERR_INVALID_JSON`       | JSON invalide ou malformé.                        |
| `ERR_MISSING_FIELD`      | Champ obligatoire absent.                         |
| `ERR_UNKNOWN_TYPE`       | Type de message inconnu.                          |
| `ERR_UNSUPPORTED_VERSION`| Version de protocole non supportée.               |
| `ERR_AUTH_FAILED`        | Clé d'authentification invalide.                  |
| `ERR_UNAUTHENTICATED`    | Action exigeant une authentification préalable.   |
| `ERR_UNKNOWN_COMMAND`    | Commande hors de la liste autorisée.              |
| `ERR_UNEXPECTED_TYPE`    | Type inattendu côté serveur.                      |
| `ERR_PATH_TRAVERSAL`     | Chemin hors de la racine autorisée.               |
| `ERR_FILE_TOO_LARGE`     | Fichier au-delà de la taille maximale.            |
| `ERR_CHECKSUM_MISMATCH`  | Empreinte SHA-256 non concordante.                |
