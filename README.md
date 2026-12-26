# LABCONSOLE — télésupport consenti pour projet scolaire

LABCONSOLE est un **prototype de télésupport pour laboratoire** : un serveur
Python administre plusieurs agents Windows/Linux avec une interface en ligne de
commande, des transferts de fichiers, une recherche dans un dossier de travail,
des informations système/réseau, une capture d'écran optionnelle et un shell
virtuel limité à ce dossier.

> **Ce n'est pas un RAT furtif.** Le cahier des charges initial mentionnait un
> keylogger et un shell système arbitraire. Ces deux fonctions sont
> volontairement absentes : un keylogger capture les frappes (mots de passe,
> messages) à l'insu des personnes, et un shell arbitraire permet de prendre le
> contrôle complet d'un poste. Le projet conserve l'interface et les fonctions
> d'administration utiles, avec des garde-fous vérifiables :
>
> - agent **visible**, consentement explicite au démarrage, arrêt manuel ;
> - **aucune persistance**, aucun démarrage automatique, aucune reconnexion ;
> - **aucune capture des frappes clavier** ; les actions d'administration sont
>   tracées dans un journal d'audit côté serveur ;
> - **aucune commande bash/cmd** : le « shell » est un shell virtuel en lecture
>   seule qui reste dans la sandbox ;
> - opérations de fichiers limitées à une **sandbox** côté agent et à des
>   dossiers dédiés côté serveur ;
> - capture d'écran **désactivée par défaut**, activée par `--allow-screenshot`.

Ce document explique l'installation, l'utilisation et les choix de sécurité.
Le fichier [docs/RAPPORT.md](docs/RAPPORT.md) contient un rapport technique
plus détaillé, utilisable pour l'oral ou le dossier écrit.

---

## 1. Fonctionnalités

| Interface | Fonction | Comportement |
|---|---|---|
| `lab >` | `sessions` | liste les agents connectés : `Agent 1 - Windows`, `Agent 2 - Linux`, etc. |
| `lab >` | `interact <id>` | ouvre la session avec un agent |
| `lab >` | `journal [n]` | montre les `n` dernières entrées d'audit (10 par défaut) |
| `lab >` | `help`, `quit` | aide et fermeture propre du serveur |
| `lab agent N >` | `help` | aide de la session |
| `lab agent N >` | `ipconfig` | informations système et réseau de l'agent |
| `lab agent N >` | `search <motif>` | recherche de fichiers dans la sandbox (ex. `*.txt`) |
| `lab agent N >` | `download <chemin>` | transfère un fichier de l'agent vers `received/` sur le serveur |
| `lab agent N >` | `upload <source> [destination]` | envoie un fichier de `shared/` vers la sandbox de l'agent |
| `lab agent N >` | `screenshot` | capture PNG dans `received/screenshots/` (si activée sur l'agent) |
| `lab agent N >` | `shell` | entre dans le shell virtuel en lecture seule |
| `lab agent N >` | `logout` | ferme la session et arrête proprement l'agent |
| `lab agent N >` | `exit` | revient au menu principal sans arrêter l'agent |
| `lab agent N (shell) >` | `help`, `pwd`, `ls`, `cd`, `cat`, `stat`, `sha256`, `tree`, `exit` | consultation uniquement dans la sandbox |

Le motif de `search` ne doit pas contenir de séparateur (`/` ou `\`). La
recherche est insensible à la casse, limitée à 200 résultats, et ignore les
liens symboliques. Les chemins sont **relatifs à la sandbox** et utilisent `/`
comme séparateur, y compris sous Windows (ex. `docs/notes.txt`).

Le shell virtuel n'est **pas** bash ou cmd : `ls`, `cat`, etc. sont réécrits en
Python et refusent tout ce qui n'est pas dans la liste ci-dessus. `rm`, `del`,
`powershell`, `bash`, `sudo`, etc. renvoient une erreur.

### Fichiers et dossiers créés

| Dossier | Rôle |
|---|---|
| `certs/` | CA locale et certificats TLS (générés par le script) |
| `shared/` | seuls fichiers que le serveur accepte d'envoyer par `upload` |
| `received/` | fichiers reçus par `download` et captures d'écran |
| `received/screenshots/` | captures PNG |
| `agent_sandbox/` | dossier de travail de l'agent (chemin modifiable avec `--sandbox`) |
| `logs/audit.jsonl` | journal d'audit du serveur (une ligne JSON par événement) |

---

## 2. Prérequis

- **Python 3.11 ou plus récent** (testé ici avec Python 3.14.7 sous Windows).
- **OpenSSL** en ligne de commande pour générer les certificats :
  - Linux : paquet `openssl` ;
  - Windows : OpenSSL est fourni avec Git for Windows ; le script cherche aussi
    `openssl.exe` dans les emplacements habituels de Git.
- **Pillow** uniquement pour `screenshot` (facultatif pour le reste).
  L'agent n'en a pas besoin s'il tourne sans `--allow-screenshot`.
- Aucune dépendance Python externe pour le serveur, le protocole, les
  transferts ou le shell virtuel : uniquement la bibliothèque standard.

---

## 3. Installation

Depuis le dossier `labconsole/` :

### Windows PowerShell

```powershell
cd labconsole
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python tools\make_certs.py --out certs
```

### Linux

```bash
cd labconsole
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python tools/make_certs.py --out certs
```

Le script de certificats produit :

| Fichier | À copier sur |
|---|---|
| `ca.crt` | serveur **et** chaque agent |
| `server.crt`, `server.key` | serveur uniquement |
| `agent.crt`, `agent.key` | agents uniquement |
| `ca.key` | **nulle part ailleurs que sur la machine d'administration** |

> Ne mettez jamais `ca.key`, `server.key`, `agent.key`, `certs/`, `shared/`,
> `received/`, `logs/` ou votre jeton dans un dépôt Git. Le fichier
> [.gitignore](.gitignore) les ignore déjà.

### Autoriser une adresse IP ou un nom de laboratoire

Par défaut, le certificat serveur contient `DNS:localhost` et `IP:127.0.0.1`.
Pour un agent situé sur une autre machine du laboratoire, le nom ou l'adresse
utilisé dans `--host` doit figurer dans le certificat serveur :

```bash
python tools/make_certs.py --out certs --force --san IP:192.168.56.10 --san DNS:lab.local
```

`--force` régénère toute la chaîne (CA, serveur, agent). Il faut alors
**redistribuer** `ca.crt`, `agent.crt` et `agent.key` sur les agents. Sans
`--force`, le script refuse d'écraser des certificats existants.

Les certificats serveur et agent sont valables **365 jours** (la CA, 10 ans).
Après expiration, régénérez la chaîne avec `--force` et redéployez les
certificats.

---

## 4. Jeton partagé

Le serveur et les agents partagent un secret transmis par variable
d'environnement, jamais par ligne de commande. Il doit faire au moins 16
caractères ; 32 octets aléatoires sont recommandés.

PowerShell :

```powershell
$env:LAB_AGENT_TOKEN = (python -c "import secrets; print(secrets.token_urlsafe(32))")
```

Bash :

```bash
export LAB_AGENT_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
```

Affichez ou copiez la valeur par un canal sûr (gestionnaire de mots de passe,
saisie manuelle) et définissez **la même valeur** dans le terminal serveur et
dans chaque terminal agent. Deux tirages différents produisent deux jetons
différents et l'agent sera refusé. Pour utiliser un autre nom de variable :
`--token-env MON_NOM` sur le serveur et l'agent.

---

## 5. Démarrage rapide (même machine)

### Terminal 1 — serveur

```powershell
cd labconsole
.\.venv\Scripts\Activate.ps1
$env:LAB_AGENT_TOKEN = "remplacez-par-un-jeton-de-32-octets-minimum"
python server.py
```

Le serveur écoute par défaut sur `127.0.0.1:8443`. Pour un autre port :
`python server.py --port 9443`.

### Terminal 2 — agent

```powershell
cd labconsole
.\.venv\Scripts\Activate.ps1
$env:LAB_AGENT_TOKEN = "le-meme-jeton-que-le-serveur"
python agent.py --host 127.0.0.1 --port 8443 --certs certs --sandbox agent_sandbox
```

Windows comme Linux affichent une bannière de consentement ; il faut taper
`OUI` pour continuer. En laboratoire automatisé seulement, `--yes` accepte sans
invite (la bannière reste affichée). Pour autoriser la capture d'écran, ajoutez
`--allow-screenshot`.

```bash
# Linux
python3 agent.py --host 127.0.0.1 --port 8443 --certs certs --sandbox agent_sandbox
```

### Terminal 3 ou session serveur — utiliser la console

Exemple de session avec un agent Windows et un second agent Linux connecté
(voir la section 6 pour le second poste) :

```text
lab > sessions
Sessions actives (2) :
   1  Agent 1 - Windows     hôte=POSTE-LABO  adresse=127.0.0.1:52344
   2  Agent 2 - Linux       hôte=VM-LABO     adresse=127.0.0.1:52352
lab > interact 1
Session avec l'agent 1 (Windows, hôte POSTE-LABO). Tapez 'help' pour l'aide, 'exit' pour revenir.
lab agent 1 > help
Commandes disponibles dans une session agent :
  ...
lab agent 1 > search *.txt
2 résultat(s) pour '*.txt' dans la sandbox de l'agent :
  hello.txt  (13 o)
  docs/notes.txt  (13 o)
lab agent 1 > download docs/notes.txt
Téléchargé : docs/notes.txt -> C:\...\received\20261226T120000Z_agent1_notes.txt (13 o, SHA-256 vérifié)
lab agent 1 > upload consigne.txt docs/consigne.txt
Envoyé : consigne.txt -> agent 1:docs/consigne.txt (40 o, SHA-256 vérifié)
lab agent 1 > shell
Mode shell bac à sable (lecture seule). Tapez 'help' pour les commandes, 'exit' pour revenir à la session agent.
lab agent 1 (shell) > ls
Contenu de / :
  [F]      13 o  hello.txt
  [D]             docs/
lab agent 1 (shell) > exit
lab agent 1 > logout
[info] Agent 1 déconnecté (logout).
lab > quit
[serveur] Fermeture...
```

Les sorties ci-dessus sont illustratives ; les tailles, adresses et noms
d'hôte dépendent de votre laboratoire. L'agent réel s'arrête aussi avec
`Ctrl+C` ou `logout` ; le serveur s'arrête avec `quit`, `exit` ou `Ctrl+C`.

---

## 6. Deux machines sur un réseau de laboratoire

1. Générez les certificats avec l'adresse IP du serveur dans les SAN, par
   exemple `--san IP:192.168.56.10`, puis copiez sur le serveur `ca.crt`,
   `server.crt`, `server.key`.
2. Copiez sur chaque agent le code (`agent.py`, `protocol.py`, éventuellement
   les modules serveur si vous copiez tout le dossier), `ca.crt`, `agent.crt`,
   `agent.key` — **jamais** `ca.key`, `server.key` ni le dossier `shared/` du
   serveur.
3. Lancez le serveur avec une écoute explicite :

   ```powershell
   $env:LAB_AGENT_TOKEN = "le-jeton-commun"
   python server.py --bind 0.0.0.0 --allow-lan --port 8443
   ```

   Sans `--allow-lan`, une adresse non locale est refusée. Sur le réseau, le
   port 8443 doit être autorisé pour le serveur dans le pare-feu, **uniquement
   sur le réseau privé du laboratoire**.
4. Sur la VM Linux, installez Python et Pillow si besoin, définissez le même
   jeton, puis :

   ```bash
   python3 agent.py --host 192.168.56.10 --port 8443 \
     --certs certs --sandbox ~/lab_sandbox
   ```

   Le certificat serveur doit contenir `IP:192.168.56.10` (ou le nom DNS
   utilisé). Sinon l'agent refuse la connexion : c'est le contrôle d'hôte
   attendu.

**N'exposez pas ce prototype sur Internet.** Utilisez un réseau isolé
(laboratoire, machines virtuelles, réseau invité) ou un VPN. Le prototype n'a
pas de révocation de certificats, de rotation automatique du jeton ni de
protection contre un serveur compromis.

---

## 7. Sécurité : ce qui est réellement mis en place

### 7.1 Transport et authentification

- **TLS 1.3 uniquement** pour le transport TCP ; les versions antérieures sont
  refusées par les deux extrémités.
- **mTLS** : le serveur vérifie le certificat client signé par la CA locale, et
  l'agent vérifie le certificat serveur ainsi que son nom d'hôte. Un client
  sans certificat est rejeté avant toute requête.
- **Jeton applicatif** : après la poignée de main TLS, le serveur envoie un
  nonce aléatoire, l'agent renvoie un HMAC-SHA256 lié à son identité et à un
  nonce agent, puis le serveur prouve à son tour qu'il connaît le jeton. Le
  jeton n'est jamais envoyé sur le réseau et les nonces empêchent le rejeu.
- Le jeton est lu dans une variable d'environnement, pas dans `argv` (visible
  dans la liste des processus).
- Nombre maximal d'agents configurable (`--max-agents`, 16 par défaut, 128 au
  maximum). Les identifiants d'agents sont éphémères et leur unicité est
  contrôlée.

### 7.2 Fichiers

- Chaque fichier est découpé en morceaux de 128 Kio, transportés en base64
  dans des trames plafonnées à 1 Mio.
- Taille maximale d'un fichier : 64 Mio. Les dépassements sont refusés avant et
  pendant le transfert.
- **SHA-256** vérifié des deux côtés. Côté agent, l'upload est d'abord écrit
  dans un fichier temporaire `.upload-*.part`, puis renommé atomiquement
  seulement si la taille et l'empreinte sont correctes. Un échec supprime le
  temporaire. Côté serveur, `download` et `screenshot` utilisent le même
  schéma `.part` et vérifient l'intégrité avant publication.
- Les noms de fichiers enregistrés côté serveur sont générés à partir d'un
  horodatage, du numéro de session et d'un nom assaini : un agent ne peut pas
  choisir un chemin arbitraire dans `received/`.
- `upload` ne lit que dans `shared/`, avec refus des chemins absolus, des
  remontées `..` et des liens qui sortent du dossier. `download` et le shell
  sont confinés à la sandbox de l'agent.
- Aucun fichier reçu n'est exécuté par le serveur.

### 7.3 Confinement de l'agent

- Les chemins sont interprétés comme relatifs à la racine de la sandbox.
- Sont refusés : chemins absolus POSIX, lecteurs Windows (`C:`), UNC, `:`,
  caractères de contrôle, sortie par `..`, et liens symboliques dont la cible
  réelle sort de la sandbox. La vérification est faite après résolution du
  chemin réel.
- La recherche ignore les liens symboliques et ne parcourt pas les dossiers
  liés vers l'extérieur.
- Le shell virtuel n'exécute que `help`, `pwd`, `ls`, `cd`, `cat`, `stat`,
  `sha256`, `tree`. `cat` est limité à 32 Kio, `ls` à 500 entrées, `tree` à
  200 entrées et une profondeur de 4.
- La commande réseau est une commande **fixe** choisie par l'agent
  (`ipconfig /all` sous Windows, `ip -brief address` ou `ifconfig -a` sous
  Linux), sans shell ni entrée utilisateur. Les adresses sont aussi obtenues
  par les fonctions socket.

### 7.4 Consentement, visibilité, journal

- Bannière visible et consentement `OUI` au lancement (sauf `--yes` de
  démonstration). L'agent reste dans un terminal visible ; `Ctrl+C` l'arrête.
- Pas d'installation, pas de service, pas de clé de registre, pas de tâche
  planifiée, pas de redémarrage automatique, pas de reconnexion automatique.
- `--allow-screenshot` est indispensable pour la capture d'écran ; sans cette
  option, l'agent répond par une erreur explicite.
- `logs/audit.jsonl` trace les connexions, échecs d'authentification,
  déconnexions et commandes (nom, arguments, succès/échec). La commande
  `journal` en affiche les dernières entrées. Le jeton et le contenu des
  fichiers n'y sont **pas** écrits.
- Les sorties venant de l'agent sont nettoyées avant affichage (caractères de
  contrôle échappés) pour éviter les injections de séquences ANSI.

### 7.5 Limites et menaces hors périmètre

Ce prototype est pédagogique, pas un outil de production :

- un administrateur ou un processus malveillant déjà présent sur la machine
  du serveur peut lire le jeton, les clés privées et le journal ; le prototype
  ne protège pas contre une machine d'administration compromise ;
- la sandbox est une barrière **applicative** : l'agent s'exécute avec les
  droits de l'utilisateur qui le lance et n'est pas un bac à sable noyau. Ne
  lancez pas un agent avec des droits administrateur/root inutiles ;
- la commande `ipconfig` peut afficher des informations réseau (adresses MAC,
  DNS, etc.) : ne l'activez que sur des machines de laboratoire ;
- la capture d'écran montre tout l'écran de la session graphique et peut
  contenir des données sensibles ; utilisez une VM de test dédiée ;
- pas de révocation/CRL, pas de rotation automatique, pas de certificate
  pinning au-delà de la vérification CA + nom d'hôte, pas de heartbeat
  applicatif (une coupure réseau brutale peut mettre quelques instants avant
  d'être détectée par TCP) ;
- `logs/audit.jsonl` n'est pas signé : un attaquant local avec accès en
  écriture au dossier pourrait le modifier ;
- le prototype n'a pas été conçu pour résister à un audit de sécurité
  professionnel ni pour être exposé sur Internet.

---

## 8. Tests

La suite couvre le protocole, le confinement des chemins, les transferts par
morceaux, l'intégrité, la capture d'écran (avec une image PNG synthétique
injectée, **aucune capture de l'écran réel n'est faite**, y compris le
pipeline d'enregistrement et de validation côté serveur), le shell virtuel,
plusieurs agents simultanés, une coupure brutale, un mauvais jeton, un nom
d'hôte TLS incorrect, l'absence de certificat client et la limite d'agents.

Depuis `labconsole/` :

```powershell
python -m unittest discover -s tests -v
```

Résultat obtenu dans l'environnement de rédaction (Windows, Python 3.14.7,
OpenSSL 4.1.0) :

```text
Ran 18 tests in 9.0s
OK (skipped=1)
```

Le test ignoré est `test_symlink_escape_is_rejected` : la création d'un lien
symbolique demandait un privilège Windows non accordé au compte de test. Le
contrôle correspondant reste implémenté et sera exécuté sans ce privilège sur
Linux ou avec le mode développeur Windows. Les répertoires de test sont créés
sous `labconsole/.test-tmp/` puis supprimés.

**Compatibilité Linux** : le code n'utilise que des modules portables et
adapte les commandes réseau et les chemins. La suite n'a toutefois pas pu être
exécutée sur une VM Linux dans l'environnement de rédaction ; lancez-la sur
votre VM Linux avant la démonstration :

```bash
python3 -m unittest discover -s tests -v
```

Pour la capture d'écran réelle sous Linux, il faut une session graphique
(X11/XCB ou environnement compatible avec `PIL.ImageGrab`) et Pillow installé.
Sans affichage, la commande renvoie une erreur propre sans interrompre
l'agent.

---

## 9. Dépannage

| Symptôme | Piste |
|---|---|
| `variable d'environnement LAB_AGENT_TOKEN ... absente ou trop courte` | Définir le jeton dans **chaque** terminal, avec la même valeur ; 16 caractères minimum. |
| `authentification refusée par le serveur` | Les deux jetons ne correspondent pas, ou la variable n'est pas celle utilisée par `--token-env`. |
| `certificat serveur refusé (nom d'hôte ou autorité de certification)` | `--host` ne correspond à aucun SAN du certificat serveur, ou `ca.crt` n'est pas le bon. Regénérer avec `--san` puis redéployer `ca.crt` et les certificats. |
| `fichiers TLS manquants` | Exécuter `python tools/make_certs.py --out certs`. |
| `impossible d'écouter sur ...` | Port déjà utilisé ou réservé ; choisir un autre `--port`. |
| `--bind 0.0.0.0 ... --allow-lan` | Requis pour écouter hors boucle locale ; uniquement en réseau de laboratoire de confiance. |
| `capture d'écran désactivée` | Relancer l'agent avec `--allow-screenshot`, installer Pillow, et vérifier la session graphique. |
| `capture d'écran impossible` sous Linux | Vérifier `DISPLAY`/session X11 et l'installation de Pillow (`pip install Pillow`). |
| `chemin absolu interdit` ou `sortie de la sandbox refusée` | Utiliser un chemin relatif à la sandbox, avec `/` (ex. `docs/notes.txt`). |
| Fichiers d'upload bloqués | Le source doit être dans `shared/` sur le serveur ; le dossier parent de la destination doit exister dans la sandbox. |
| `Délai dépassé` | L'agent ne répond pas (réseau coupé, commande bloquée) ; le serveur ferme la session pour éviter une désynchronisation. |

---

## 10. Arborescence du projet

```text
labconsole/
├── README.md
├── requirements.txt
├── .gitignore
├── protocol.py          # trames, constantes, preuves HMAC, transport bloquant
├── server.py            # serveur asyncio, console, audit, transferts
├── agent.py             # agent, sandbox, shell virtuel, capture optionnelle
├── tools/
│   └── make_certs.py    # CA locale + certificats serveur/agent via OpenSSL
├── tests/
│   └── test_lab.py      # tests unitaires et de bout en bout
└── docs/
    └── RAPPORT.md       # rapport technique pour le projet scolaire
```

Les dossiers `certs/`, `shared/`, `received/`, `logs/` et `agent_sandbox/`
sont créés à l'usage et ne sont pas fournis dans une archive propre.
