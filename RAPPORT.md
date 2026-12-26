# Rapport technique — LABCONSOLE

## 1. Présentation du projet

LABCONSOLE est un prototype de **télésupport consenti** développé en Python.
Il permet à un administrateur de laboratoire de voir les agents disponibles,
d'ouvrir une session avec l'un d'eux et de réaliser des opérations
d'administration encadrées : informations système et réseau, recherche dans un
dossier de travail, transferts de fichiers, capture d'écran optionnelle et
consultation de fichiers via un shell virtuel en lecture seule.

L'interface reprend la forme demandée dans le cahier des charges :

```text
lab > sessions
  [1] Agent 1 - Windows
  [2] Agent 2 - Linux
lab > interact 1
lab agent 1 > help
```

Le projet répond aux objectifs techniques du sujet — socket TCP chiffrée,
serveur multi-clients, port configurable, gestion des erreurs, fonctionnement
Windows/Linux — mais **écarte volontairement deux fonctions du RAT** :
le keylogger et le shell système arbitraire. La section 2 explique ce choix et
montre ce qui les remplace.

---

## 2. Cadrage éthique et légal

Un RAT (Remote Access Trojan) est conçu pour se cacher, persister et prendre le
contrôle d'un poste à l'insu de son utilisateur. Le keylogger enregistre les
frappes clavier, ce qui permet de récupérer mots de passe, messages et données
personnelles. Le shell système distant donne un contrôle complet sur la
machine. Ces capacités sont précisément celles utilisées dans des attaques
informatiques.

Dans un cadre scolaire, on peut étudier les mêmes briques techniques
(chiffrement, authentification, protocole, multi-clients, transferts) sans
construire un outil furtif de surveillance. LABCONSOLE est donc un outil
d'administration **visible et consenti**, comparable à un outil de télésupport
de laboratoire.

En France, l'accès ou le maintien frauduleux dans un système de traitement
automatisé de données est notamment réprimé par l'article 323-1 du code pénal.
L'utilisation doit se limiter à des machines dont on est propriétaire ou pour
lesquelles on dispose d'une autorisation explicite. Une capture d'écran et un
journal d'audit peuvent contenir des données personnelles : il faut respecter
le principe de minimisation et ne collecter que ce qui est nécessaire au
laboratoire.

| Fonction initialement demandée | Décision dans LABCONSOLE | Justification |
|---|---|---|
| Keylogger | **Non implémenté** ; remplacé par le journal d'audit serveur | Un keylogger capture des secrets à l'insu de la personne. Le journal décrit seulement les actions d'administration. |
| Shell bash/cmd interactif | **Remplacé par un shell virtuel en lecture seule** limité à la sandbox | Un shell système arbitraire annule les barrières de l'outil. Le shell virtuel permet de manipuler et consulter les fichiers du laboratoire sans exécuter de commandes système. |
| Persistance / furtivité | **Absentes** | L'agent est visible, demande un consentement, ne s'installe pas et ne se reconnecte pas automatiquement. |
| Capture d'écran | Présente mais **désactivée par défaut** (`--allow-screenshot`) | L'écran peut contenir des données sensibles ; l'activation doit être consciente et limitée à une VM de test. |

---

## 3. Architecture générale

Le projet comporte trois briques principales et un outil de génération de
certificats :

- `protocol.py` : constantes, encodage des trames, preuves HMAC, transport
  bloquant de l'agent et fonctions d'affichage ;
- `server.py` : serveur TCP asynchrone, console administrateur, authentification,
  journal d'audit, réception des fichiers, envoi des fichiers autorisés ;
- `agent.py` : agent visible, sandbox, collecte d'informations système/réseau,
  recherche, transferts, capture optionnelle, shell virtuel ;
- `tools/make_certs.py` : génération d'une CA locale et des certificats serveur
  et agent avec OpenSSL ;
- `tests/test_lab.py` : tests unitaires et tests de bout en bout.

```mermaid
flowchart LR
    Admin[Administrateur] -->|Console stdin| S[server.py]
    S -->|TLS 1.3 + mTLS + HMAC| A1[agent.py — Windows]
    S -->|TLS 1.3 + mTLS + HMAC| A2[agent.py — Linux]
    A1 --> SB1[(Sandbox Windows)]
    A2 --> SB2[(Sandbox Linux)]
    S --> R[(received/)]
    S --> SH[(shared/)]
    S --> L[(logs/audit.jsonl)]
    SH -.->|source autorisée| S
```

Le serveur est construit sur `asyncio` : une tâche par connexion lit en continu
les trames de l'agent, pendant qu'une autre tâche gère la console. Les agents
utilisent une socket TLS bloquante, ce qui correspond bien à un programme
simple lancé dans un terminal. La saisie de la console est lue dans un thread
démon qui pousse les lignes dans une file `asyncio.Queue`, ce qui évite de
bloquer la boucle d'événements.

### Cycle de vie d'une session

1. L'agent ouvre une connexion TCP vers le serveur et négocie TLS 1.3 avec
   présentation de son certificat client.
2. Le serveur envoie `hello` avec un nonce aléatoire de 32 octets.
3. L'agent renvoie `auth` avec son identifiant éphémère, son nonce, son nom
   d'hôte, sa plateforme et une preuve HMAC-SHA256.
4. Le serveur vérifie le certificat client, la preuve, les limites et l'unicité
   de l'identifiant. Il répond `auth_ok` avec sa propre preuve HMAC.
5. L'agent vérifie à son tour la preuve serveur. La session est alors
   enregistrée dans le dictionnaire des sessions et numérotée (`Agent 1`, ...).
6. La console envoie des requêtes `req`. L'agent répond par `res` ou, pour les
   fichiers, par des `chunk` suivis d'un `res` final.
7. À la déconnexion, à une erreur de protocole ou à un délai dépassé, les
   requêtes en attente sont annulées, la session est retirée de la liste et
   l'événement est écrit dans le journal d'audit.

```mermaid
sequenceDiagram
    participant A as Agent
    participant S as Serveur
    A->>S: TCP + TLS 1.3 (certificat client)
    S->>A: hello { nonce_s }
    A->>S: auth { agent_id, nonce_a, hôte, plateforme, HMAC(jeton, agent, nonce_s, nonce_a, agent_id) }
    S->>S: vérifie certificat, HMAC, unicité, limite
    S->>A: auth_ok { session, HMAC(jeton, serveur, nonce_s, nonce_a, agent_id) }
    A->>A: vérifie la preuve serveur
    S->>A: req { id, cmd, args }
    A->>S: chunk* puis res { ok, data }
```

---

## 4. Protocole applicatif

### 4.1 Trames

Chaque trame est constituée de :

```text
+--------------------------+----------------------------------------+
| longueur (4 octets, BE)  | charge utile JSON UTF-8                |
+--------------------------+----------------------------------------+
```

- Taille maximale d'une trame : **1 Mio** (`MAX_FRAME`).
- Un message JSON doit être un objet.
- Les identifiants de requête sont des entiers croissants propres à chaque
  connexion ; une réponse tardive après un délai dépassé est ignorée.
- Types de trames : `hello`, `auth`, `auth_ok`, `auth_error`, `req`, `res`,
  `chunk`, `up_chunk`, `up_end`.

### 4.2 Transferts de fichiers

Un fichier est découpé en morceaux de **128 Kio** (`CHUNK_SIZE`), encodés en
base64 pour rester dans des trames JSON. La taille maximale est de **64 Mio**
(`MAX_TRANSFER_BYTES`).

**Download (agent → serveur)**

1. Le serveur envoie `req {cmd: "download", args: {path}}`.
2. L'agent vérifie le chemin dans sa sandbox, ouvre le fichier, envoie des
   trames `chunk`, puis un `res` final contenant la taille et le SHA-256.
3. Le serveur écrit dans un fichier `.part` du dossier `received/`, calcule
   taille et SHA-256 au fil de l'eau, puis renomme atomiquement en fichier
   final si tout correspond.

**Upload (serveur → agent)**

1. Le serveur vérifie que la source est un fichier de `shared/`, lit son
   contenu et calcule son SHA-256.
2. Il envoie `req {cmd: "upload", args: {path, size, sha256}}`, puis des
   `up_chunk` et enfin `up_end`.
3. L'agent écrit dans un fichier temporaire `.upload-*.part` situé dans le
   dossier de destination de la sandbox. Il consomme tout le flux même en cas
   d'erreur, pour ne pas désynchroniser le protocole.
4. À la fin, il vérifie taille et SHA-256, puis renomme atomiquement. Sinon il
   supprime le temporaire et répond par une erreur.

**Capture d'écran**

La capture suit le même fonctionnement que le download : chunks puis `res`
final avec taille, SHA-256 et dimensions. Le serveur vérifie en plus la
signature PNG avant de publier le fichier dans `received/screenshots/`.

### 4.3 Recherche et shell virtuel

La recherche valide le motif (pas de séparateur, 128 caractères maximum), puis
parcourt la sandbox avec `os.walk`, sans suivre les liens symboliques. Le
nombre de fichiers visités et de résultats est plafonné.

Le shell virtuel est une boucle de commandes côté agent :

| Commande | Rôle | Limite |
|---|---|---|
| `pwd` | répertoire courant virtuel | relatif à la sandbox |
| `ls [chemin]` | liste un dossier | 500 entrées |
| `cd <chemin>` | change de dossier | reste dans la sandbox, `..` autorisé seulement à l'intérieur |
| `cat <fichier>` | affiche le contenu texte | 32 Kio maximum |
| `stat <chemin>` | type, taille, date de modification | — |
| `sha256 <fichier>` | empreinte SHA-256 | 64 Mio maximum |
| `tree [chemin] [profondeur]` | arborescence | 200 entrées, profondeur 1 à 4 |
| `help`, `exit` | aide ou retour à la session agent | — |

Aucune commande n'est passée à un interpréteur système. La sortie est nettoyée
par le serveur avant affichage : les caractères de contrôle (par exemple
`ESC`) sont remplacés par leur représentation `\x1b`, ce qui évite les
injections de séquences ANSI dans la console.

---

## 5. Sécurité

### 5.1 Pourquoi TLS 1.3 uniquement ?

TLS 1.3 supprime les suites d'algorithmes obsolètes, impose la confidentialité
persistante par défaut et réduit le nombre d'échanges de la poignée de main.
Les deux côtés fixent `minimum_version = TLSv1_3`. Une tentative en TLS 1.2
échoue donc dès la négociation.

### 5.2 Pourquoi mTLS **et** un jeton ?

- **mTLS** assure que seuls les clients possédant un certificat signé par la CA
  du laboratoire peuvent ouvrir une session TLS, et que l'agent parle bien au
  serveur dont le certificat contient le nom attendu.
- Le **jeton applicatif** ajoute une authentification mutuelle au niveau de
  l'application, indépendante des certificats : même si un certificat agent
  était copié, le jeton resterait nécessaire. Les nonces et HMAC empêchent un
  rejeu passif de la preuve.
- Le jeton n'est jamais transmis sur le réseau ; il sert de clé HMAC.

### 5.3 Prévention du path traversal

Toutes les opérations de l'agent passent par `Sandbox.resolve`. Les étapes
sont les suivantes :

1. refus des types non textuels, des octets nuls et des caractères de contrôle ;
2. remplacement de `\` par `/` pour un comportement homogène ;
3. refus des chemins absolus POSIX et des lecteurs Windows (`C:`, UNC) ;
4. traitement des `.` et `..` par rapport à un répertoire courant virtuel
   initialement vide ; toute remontée au-dessus de la racine est refusée ;
5. refus du caractère `:` (flux de données alternatifs NTFS, lecteurs) ;
6. résolution du chemin réel, puis vérification que le résultat reste sous la
   racine avec `Path.relative_to`.

L'étape 6 est essentielle : un lien symbolique placé dans la sandbox et
pointant vers `/etc/shadow` ou `C:\Windows\...` est résolu vers sa cible réelle
et refusé. La recherche ne suit pas les liens symboliques. Côté serveur,
`upload` applique une politique encore plus stricte : aucune remontée `..`
n'est acceptée, même à l'intérieur de `shared/`.

### 5.4 Journal d'audit au lieu du keylogger

Le journal `logs/audit.jsonl` contient des événements structurés :
`server_started`, `auth_failed`, `agent_connected`, `agent_disconnected`,
`command`, `server_stopped`. Une entrée `command` contient la session, l'agent,
la commande, ses arguments résumés et `ok` vrai ou faux. Il ne contient ni le
jeton, ni le contenu des fichiers, ni aucune frappe clavier.

La console permet de consulter les dernières entrées avec `journal [n]`. Le
journal est utile pour la traçabilité pédagogique : on peut montrer qui a
fait quoi et à quel moment, sans surveiller les personnes.

### 5.5 Réduction de la surface d'attaque

- l'agent ne lance aucune commande système arbitraire ; seule la commande
  réseau fixe est exécutée pour `ipconfig` ;
- les noms de fichiers enregistrés côté serveur sont générés par le serveur et
  assainis ; un agent ne peut pas écrire hors de `received/` ;
- les fichiers `.part` sont supprimés en cas d'échec ;
- les sorties distantes sont plafonnées en taille et nettoyées ;
- l'écoute réseau non locale exige `--allow-lan` ; par défaut le serveur
  n'écoute que sur `127.0.0.1` ;
- le nombre d'agents simultanés est limité ;
- les erreurs d'authentification sont génériques et ne révèlent pas si le
  jeton ou l'identifiant est en cause.

---

## 6. Tests et validation

Les tests sont dans `tests/test_lab.py` et s'exécutent avec :

```bash
python -m unittest discover -s tests -v
```

| Famille | Ce qui est vérifié |
|---|---|
| `ProtocolTests` | preuves HMAC liées au rôle, aux nonces et au jeton ; encodage/décodage ; limites de trames ; base64 strict |
| `SandboxTests` | chemins relatifs autorisés ; `..` interne ; refus des traversées, chemins absolus, lecteurs Windows, UNC, `:`, contrôles ; lien symbolique sortant refusé (ignoré si le système interdit sa création) |
| `AgentUnitTests` | capture désactivée ; chunks PNG et métadonnées avec une capture factice injectée ; upload multi-morceaux ; mauvais hachage ; dépassement de taille ; synchronisation conservée après rejet ; absence de `.part` ; recherche limitée à la sandbox |
| `ServerUnitTests` | pipeline `screenshot` côté serveur avec un PNG synthétique : enregistrement, dimensions, SHA-256, refus d'une empreinte incorrecte, refus d'un faux PNG et suppression des `.part` |
| `E2ESecurityTests` | client sans certificat refusé par mTLS ; limite d'agents ; mauvais jeton puis nouvel agent valide ; mauvais nom d'hôte TLS ; refus du consentement ; obligation du jeton et de `--allow-lan` |
| `E2EWorkflowTests` | serveur et agents réels sur la boucle locale : deux agents simultanés, help, ipconfig, search, download, upload, refus de traversée, capture désactivée, shell virtuel, logout, coupure brutale, journal d'audit, fermeture propre |

Résultat dans l'environnement de rédaction (Windows, Python 3.14.7) :

```text
Ran 18 tests in 9.0s
OK (skipped=1)
```

Le seul test ignoré est la création d'un lien symbolique, qui exige un
privilège Windows non disponible dans le compte de test. Sous Linux, le test
s'exécute normalement. La capture d'écran réelle n'a pas été déclenchée
pendant les tests pour ne pas capturer l'écran de la machine de rédaction : le
chemin complet (chunks, taille, SHA-256, dimensions, refus d'un faux PNG et
d'une empreinte incorrecte) a été validé avec une image PNG synthétique.

La suite n'a pas été exécutée sur une VM Linux dans cet environnement ; le code
utilise uniquement des modules portables et prévoit les commandes réseau
`ip`/`ifconfig` et la capture via Pillow. Une exécution de la suite sur la VM
Linux cible reste recommandée avant la démonstration.

---

## 7. Limites et améliorations possibles

Le prototype est volontairement contenu. Les améliorations réalistes pour un
projet plus avancé seraient :

1. **Un certificat client par agent** (CN unique) et une révocation simple par
   liste ou CRL, pour identifier et retirer un poste sans régénérer toute la
   CA.
2. **Rotation du jeton** et stockage dans un gestionnaire de secrets plutôt
   qu'une variable d'environnement.
3. **Heartbeat applicatif** pour détecter plus rapidement une coupure réseau
   silencieuse.
4. **Bac à sable noyau** (conteneur, compte dédié, AppContainer/Windows
   Sandbox) autour de l'agent pour limiter les effets d'une faille de l'outil
   lui-même.
5. **Journal d'audit infalsifiable** (écriture distante, signature ou
   horodatage) si le projet évolue vers un vrai contexte d'exploitation.
6. **Interface graphique** ou export CSV des sessions, sans ajouter de
   capacités de surveillance.
7. **Intégration continue Linux/Windows** pour exécuter la suite sur les deux
   systèmes à chaque modification.

Ces améliorations sont des améliorations de sûreté et d'ingénierie ; elles ne
consistent pas à ajouter de la furtivité, de la persistance ou de la capture
clavier.

---

## 8. Questions probables à l'oral

**Pourquoi TLS 1.3 et pas un simple chiffrement maison ?**
Parce que TLS est un standard éprouvé qui assure confidentialité, intégrité et
authentification. Réinventer un chiffrement ou un échange de clés est une
source classique de failles.

**À quoi sert le jeton si les certificats sont déjà là ?**
Le mTLS protège le canal et authentifie le client ; le jeton ajoute une preuve
applicative mutuelle. Même avec un certificat agent volé, il faut aussi le
jeton. Les nonces et HMAC empêchent qu'une preuve observée soit rejouée.

**Comment empêchez-vous `download ../../etc/passwd` ?**
Le chemin est modélisé relativement à la sandbox, les remontées au-dessus de la
racine sont refusées, puis le chemin réel est calculé et vérifié avec
`relative_to`. Un lien symbolique vers l'extérieur est également refusé.

**Pourquoi ne pas avoir fait le keylogger ou un vrai shell ?**
Ce sont les fonctions les plus dangereuses d'un RAT : elles permettent de
capturer des secrets et de prendre le contrôle d'un poste sans consentement.
Le journal d'audit et le shell virtuel en lecture seule conservent l'objectif
pédagogique et l'utilité d'administration sans ces risques.

**Comment savez-vous qu'un fichier n'a pas été altéré ?**
Les deux côtés calculent le SHA-256. Le serveur vérifie la taille et
l'empreinte avant de renommer le `.part`, et l'agent fait de même avant
`os.replace` pour un upload. Un écart supprime le fichier temporaire.

**Quelle est la différence avec un outil comme TeamViewer ?**
Le principe est proche — télésupport consenti — mais LABCONSOLE est un
prototype pédagogique en ligne de commande, sans persistance ni service
d'installation, avec un périmètre fonctionnel volontairement réduit et un
journal d'audit local.

---

## 9. Conclusion

LABCONSOLE met en œuvre les compétences techniques attendues sur un projet de
communication réseau : sockets TCP, TLS, authentification mutuelle,
protocole binaire cadré, serveur asynchrone multi-clients, transferts de
fichiers avec contrôle d'intégrité, tests automatisés et gestion des erreurs.
Il montre aussi qu'un outil d'administration peut être conçu avec des
barrières explicites : consentement, visibilité, absence de persistance,
confinement des chemins, journal d'audit et refus des fonctions de
surveillance intrusives.
