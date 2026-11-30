# entractl

Interroger **Microsoft Entra ID** (Azure Active Directory) ou l'**Active Directory local** depuis le terminal, rapidement et simplement.

- **Un seul binaire Linux statique**, sans dépendance (bibliothèque standard Go uniquement). Démarrage en ~3 ms.
- **Deux annuaires** :
  - **Entra ID** par Microsoft Graph (par défaut). Aucun enregistrement d'application n'est requis, car la connexion emprunte le client public d'Azure CLI. Si votre organisation bloque Azure CLI, ce mode est bloqué aussi : voir [Authentification](#authentification).
  - **Active Directory local** par LDAP (`entractl login --ldap`), comme AD Explorer ou `Get-ADUser`. **Aucun service Azure** n'intervient : ni Azure CLI, ni Graph, ni Entra. Voir [Active Directory local (LDAP)](#active-directory-local-ldap-sans-azure).
- **Pensé pour WSL** : la connexion Entra ouvre le navigateur Windows (et profite de la session SSO existante), avec repli automatique sur le *device code*. En LDAP, entractl réutilise votre session Windows (Kerberos) par PowerShell, sans mot de passe.
- **Rapide** : HTTP/2 avec connexions persistantes, `$select` minimal, `$batch` (une seule requête pour `find`), comptages en parallèle, jeton mis en cache et rafraîchi en silence.
- **Simple** : pas besoin de guillemets (`entractl user jean tremblay`), recherche floue, sortie en tableau lisible, ou en JSON/TSV/CSV pour les scripts.
- **Lecture seule** : l'outil n'effectue que des requêtes `GET` (sauf `POST /$batch`, qui ne contient que des `GET`), et en LDAP seulement des recherches.

## Installation (WSL / Linux)

Prérequis : `git` et Go ≥ 1.20 (`go version`).

```bash
git clone https://github.com/boisvertmathieu/entractl.git
cd entractl
./install.sh            # compile et installe dans ~/.local/bin + complétion bash
```

Ou avec `make` :

```bash
make build              # produit bin/entractl
make install            # copie dans ~/.local/bin (PREFIX=/usr/local make install pour changer)
make completion         # complétion bash
```

Pour installer Go sur Ubuntu/WSL si nécessaire :

```bash
sudo apt update && sudo apt install -y golang-go     # Ubuntu 24.04+
# ou la version officielle : https://go.dev/dl/
```

Mise à jour : `git pull && ./install.sh`.

## Démarrage rapide

```bash
entractl login                 # ouvre le navigateur Windows pour se connecter
entractl whoami                # compte et locataire connectés
entractl user jean tremblay    # fiche d'un utilisateur (ou liste si plusieurs correspondent)
entractl memberof me -t        # tous mes groupes, y compris imbriqués
entractl members "Équipe TI"   # membres d'un groupe
entractl find paie             # recherche dans utilisateurs, groupes, applications et appareils
```

Sans Azure (Active Directory local) :

```bash
entractl login --ldap          # vérifie la connexion à l'AD et en fait l'annuaire par défaut
entractl user me               # les mêmes commandes, servies par les contrôleurs de domaine
```

## Active Directory local (LDAP), sans Azure

AD Explorer et les cmdlets `Get-ADUser` et `Get-ADGroup` n'interrogent pas Entra ID : ils lisent l'**Active Directory local** en LDAP, directement sur les contrôleurs de domaine. Dans une organisation hybride, Entra Connect synchronise cet AD vers Entra ID : on y trouve donc les mêmes utilisateurs, groupes, gestionnaires et appartenances.

Le backend LDAP d'entractl fait la même chose qu'AD Explorer. Il ne passe jamais par Azure : ni Azure CLI, ni Microsoft Graph, ni `login.microsoftonline.com`.

```bash
entractl login --ldap          # teste la connexion et rend LDAP permanent (backend = ldap)
entractl whoami                # domaine, contrôleur de domaine, compte, mode d'authentification
entractl users -f "(department=Finances)" -c
entractl members "VPN Users" -t -o csv
entractl ldap "(&(objectCategory=person)(lockoutTime>=1))" -s sAMAccountName,lockoutTime
```

Pour une seule commande sans changer la configuration : `entractl --ldap user jean tremblay`. Pour revenir à Entra ID : `entractl config set backend graph`.

### Authentification LDAP

| Mode | Paramètre | Fonctionnement |
|---|---|---|
| Session Windows (défaut sous WSL) | `ldap_auth windows` | entractl lance `powershell.exe` (Windows PowerShell 5.1, toujours présent) et interroge l'AD par ADSI (`System.DirectoryServices`), avec **le jeton Kerberos de votre session Windows**. C'est le mécanisme d'AD Explorer en mode « utilisateur courant » : aucun mot de passe, aucun certificat à installer, et la signature et le chiffrement LDAP exigés par les contrôleurs de domaine sont respectés. Un seul processus PowerShell sert toutes les requêtes d'une commande, ce qui ajoute environ une seconde au démarrage. Le module RSAT `ActiveDirectory` n'est pas nécessaire. |
| Liaison simple | `ldap_auth simple` | Connexion LDAP native depuis Linux (LDAPS par défaut, ou StartTLS), avec votre compte et votre mot de passe. Utile hors WSL ou si PowerShell est verrouillé. Le mot de passe est demandé à chaque commande (il n'est jamais enregistré), ou fourni par `ldap_password_cmd` ou `ENTRACTL_LDAP_PASSWORD`. |

Liaison simple, exemple :

```bash
entractl config set ldap_auth simple
entractl config set ldap_user jean.tremblay@corp.example.com    # ou CORP\jtremblay
entractl config set ldap_server corp.example.com                # domaine ou contrôleur de domaine
entractl config set ldap_ca_file ~/corp-root-ca.pem             # AC qui signe les certificats des DC
entractl login --ldap
```

Sans `ldap_server`, le contrôleur de domaine est découvert par DNS (`_ldap._tcp.dc._msdcs.<domaine>`, domaine tiré de `ldap_user`). Le certificat des contrôleurs de domaine est généralement émis par l'autorité de certification interne de l'entreprise, que Windows connaît mais pas WSL : exportez la racine (format Base-64) et indiquez-la dans `ldap_ca_file`, ou installez-la dans `/usr/local/share/ca-certificates/` puis lancez `sudo update-ca-certificates`. `ldap_tls none` existe pour les cas particuliers, mais le mot de passe circule alors en clair et la plupart des contrôleurs de domaine refusent ce mode.

### Commandes en mode LDAP

| Commande | Équivalent PowerShell | Remarques |
|---|---|---|
| `user`, `users` | `Get-ADUser` | Accepte login (`jtremblay`, `CORP\jtremblay`), UPN, courriel, nom, DN, GUID ou SID. La recherche floue utilise la résolution de noms ambigus d'AD (`anr`), qui comprend « prénom nom ». |
| `group`, `groups` | `Get-ADGroup` | Type affiché comme dans AD : `Security, global`, `Distribution, universal`… |
| `members <groupe> [-t]` | `Get-ADGroupMember [-Recursive]` | `-t` utilise la règle `LDAP_MATCHING_RULE_IN_CHAIN`, calculée par le contrôleur de domaine. Les membres dont c'est le groupe principal (ex. *Domain Users*) sont inclus. |
| `memberof <utilisateur> [-t]` | `Get-ADPrincipalGroupMembership` | Le groupe principal est inclus. |
| `manager [--chain]`, `reports` | attributs `manager`, `directReports` | |
| `owners [group\|device] <nom>` | attribut `managedBy` | |
| `device`, `devices` | `Get-ADComputer` | |
| `find <texte>` | | Utilisateurs, groupes et ordinateurs en une seule recherche. |
| `ldap <filtre>` | `Get-ADObject -LDAPFilter` | Recherche brute (JSON par défaut) ; `-s` attributs, `-q base=<DN>`, `-q scope=base\|one\|sub`. |
| `whoami`, `login --ldap` | | Connexion, contrôleur de domaine, compte. |

Différences avec le mode Entra :

- `-f` prend un **filtre LDAP** (`-f "(title=Analyste*)"`) au lieu d'un filtre OData. `-s` prend des noms d'attributs AD (`sAMAccountName`, `title`, `physicalDeliveryOfficeName`…). `--orderby` trie sur un attribut (`--orderby "whenCreated desc"`).
- La sortie JSON reprend les noms d'attributs AD, convertis en types lisibles : GUID et SID en texte, dates (`whenCreated`, `pwdLastSet`, `lastLogonTimestamp`…) en ISO 8601. S'y ajoutent les champs `objectType`, `enabled`, `lockedOut` et `passwordExpired`, ainsi que `groupCategory` et `groupScope` pour les groupes, nommés comme dans `Get-ADUser` et `Get-ADGroup`. `user` contient un objet `manager`.
- `sp`, `sps`, `app`, `apps`, `roles` et `get` n'existent que dans Entra ID et ne sont pas disponibles en mode LDAP.

Paramètres : `backend`, `ldap_auth`, `ldap_server`, `ldap_base`, `ldap_user`, `ldap_tls`, `ldap_ca_file`, `ldap_password_cmd` (voir `entractl config`).

## Commandes

| Commande | Description |
|---|---|
| `user <nom\|upn\|courriel\|id\|me>` (`u`) | Fiche détaillée d'un utilisateur, avec son gestionnaire. Si plusieurs utilisateurs correspondent, affiche la liste. |
| `users [recherche]` | Liste ou recherche d'utilisateurs. |
| `group <nom\|courriel\|id>` (`g`) | Fiche d'un groupe : type, nombre de membres (directs et imbriqués), propriétaires. |
| `groups [recherche]` | Liste ou recherche de groupes. |
| `members <groupe> [-t]` (`m`) | Membres d'un groupe (`-t` : membres imbriqués inclus). |
| `memberof <utilisateur\|me> [-t]` (`mo`) | Groupes et rôles d'un utilisateur (`-t` : appartenance transitive). |
| `owners [group\|app\|sp\|device] <nom\|id>` | Propriétaires d'un groupe (par défaut), d'une inscription d'application, d'un principal de service ou d'un appareil. |
| `manager <utilisateur\|me> [--chain]` | Gestionnaire d'un utilisateur ; `--chain` remonte toute la hiérarchie. |
| `reports <utilisateur\|me>` | Subordonnés directs. |
| `device <nom\|id>` / `devices [recherche]` | Appareils (OS, conformité, dernière connexion…). |
| `sp <nom\|appId\|id>` / `sps [recherche]` | Principaux de service (applications d'entreprise). |
| `app <nom\|appId\|id>` / `apps [recherche]` | Inscriptions d'applications, avec l'expiration des secrets et certificats. |
| `roles [rôle]` | Rôles d'annuaire actifs, ou membres d'un rôle. |
| `find <texte>` (`f`) | Recherche simultanée dans tous les types d'objets (une seule requête `$batch`). |
| `get <chemin-graph>` | `GET` brut sur n'importe quel point de terminaison Microsoft Graph (JSON par défaut). |
| `ldap <filtre-ldap>` | Recherche brute dans l'Active Directory local (JSON par défaut). Fonctionne quel que soit le backend. |
| `login` / `logout` / `whoami` | Gestion de la session (`login --ldap` : Active Directory local). |
| `config [list\|get\|set\|unset\|path]` | Paramètres. |
| `completion bash\|zsh` | Script de complétion. |

### Options

| Option | Effet |
|---|---|
| `-o, --output table\|json\|tsv\|csv` | Format de sortie (tableau par défaut). |
| `-n, --top N` | Nombre maximal de résultats (100 par défaut). |
| `-a, --all` | Tous les résultats (suit la pagination). |
| `-s, --select a,b,c` | Propriétés à récupérer et afficher. |
| `-f, --filter '<odata>'` | Filtre OData `$filter` (requêtes avancées activées automatiquement). |
| `--orderby '<odata>'` | Tri OData `$orderby`. |
| `-c, --count` | Affiche seulement le nombre de résultats (via `$count`). |
| `-t, --transitive` | Appartenances imbriquées (`members`, `memberof`). |
| `-q, --query k=v` | Paramètre de requête supplémentaire (`get`). |
| `-H, --no-headers` | Sans ligne d'en-tête. |
| `--beta` | Utilise le point de terminaison Graph `beta`. |
| `--ldap` | Interroge l'Active Directory local en LDAP pour cette commande (`login --ldap` : de façon permanente). |
| `--debug` | Affiche les requêtes HTTP, leur durée et leur taille sur stderr. |

Les options peuvent être placées n'importe où sur la ligne. Les arguments libres sont concaténés : `entractl user jean tremblay` équivaut à `entractl user "jean tremblay"`.

### Exemples

```bash
# Comptes désactivés d'un département, exportés en CSV
entractl users -f "accountEnabled eq false and department eq 'Finances'" -a -o csv > desactives.csv

# Nombre d'utilisateurs invités
entractl users -f "userType eq 'Guest'" -c

# UPN de tous les membres (imbriqués) d'un groupe, pour un script
entractl members "VPN Users" -t -a -o tsv -H | cut -f4

# Secrets d'une application et leur date d'expiration
entractl app "Mon API"

# Hiérarchie complète au-dessus de moi
entractl manager me --chain

# Propriétés choisies, en JSON, traité avec jq
entractl user jean.tremblay@contoso.com -s displayName,employeeId,officeLocation -o json | jq .

# N'importe quel point de terminaison Graph
entractl get /me/ownedObjects
entractl get /groups -q '$filter=securityEnabled eq true' -n 5 -o table
entractl get /users/jean.tremblay@contoso.com/licenseDetails
```

## Recherche et résolution des noms

Les commandes acceptent un identifiant (GUID), un UPN/courriel ou un nom :

1. GUID ou UPN : lecture directe (une seule requête).
2. Sinon, correspondance exacte sur `displayName`.
3. Sinon, recherche floue `$search` (mots, préfixes) sur le nom, le courriel et l'UPN. Si le locataire ou le type d'objet ne la supporte pas, l'outil se rabat sur `startswith()`.

Si plusieurs objets correspondent, la liste des candidats est affichée avec leurs identifiants.

## Authentification

Cette section concerne Entra ID (Microsoft Graph). Pour l'Active Directory local, voir [Authentification LDAP](#authentification-ldap).

Par défaut, entractl se connecte à Entra ID **avec l'identifiant d'application public d'Azure CLI** (`04b07795-8ddb-461a-bbee-02f9e1bf7b46`). Pour Entra ID, c'est donc Azure CLI qui se connecte : les journaux de connexion affichent « Microsoft Azure CLI », et les politiques qui visent Azure CLI s'appliquent (accès conditionnel, attribution obligatoire, application désactivée). **Si votre organisation bloque Azure CLI, la connexion par défaut est bloquée elle aussi**, avec par exemple `AADSTS53003` ou `AADSTS50105`. entractl affiche alors les deux solutions :

- interroger l'**Active Directory local** sans Azure : `entractl login --ldap` ;
- obtenir de vos administrateurs une **inscription d'application** pour Entra ID (voir plus bas), puis `entractl config set client_id <id>`.

N'essayez pas de contourner le blocage avec l'identifiant d'une autre application Microsoft : passez par l'une de ces deux voies.

| Mode | Commande | Quand l'utiliser |
|---|---|---|
| Navigateur (défaut) | `entractl login` | Code d'autorisation + PKCE. Sous WSL, ouvre le navigateur Windows par `wslview`, `rundll32.exe`, `explorer.exe` ou `powershell.exe` ; la redirection revient sur `http://localhost:<port>` grâce au transfert localhost de WSL2. Compatible avec l'authentification unique et les politiques d'accès conditionnel exigeant un appareil inscrit. |
| Device code | `entractl login --device` | Pas de navigateur disponible (SSH, conteneur), ou transfert localhost désactivé. |
| Azure CLI | `entractl login --az` | Réutilise une session `az login` existante (`az account get-access-token`). |
| Jeton fourni | `ENTRACTL_ACCESS_TOKEN=...` | Automatisation : utilise ce jeton d'accès Graph tel quel. |

Options de connexion : `--tenant <id|domaine>` pour cibler un locataire, `-u <upn>` pour présélectionner un compte.

Les jetons sont stockés dans `~/.cache/entractl/token.json` (permissions `0600`, dossier `0700`), comme le fait Azure CLI sous Linux. Le jeton d'accès est réutilisé jusqu'à son expiration, puis renouvelé en silence avec le jeton d'actualisation. `entractl logout` supprime le cache.

### Utiliser votre propre inscription d'application

Si le client Azure CLI est bloqué dans votre locataire et que vous avez besoin d'Entra ID (applications, principaux de service, rôles, licences…), demandez une inscription d'application :

1. Plateforme **Applications mobiles et de bureau**, URI de redirection `http://localhost`.
2. **Autoriser les flux de clients publics** : Oui (nécessaire pour `--device`).
3. Permissions déléguées Microsoft Graph, par exemple `User.Read.All`, `GroupMember.Read.All`, `Device.Read.All`, `Application.Read.All`, `RoleManagement.Read.Directory` (avec consentement administrateur).

Puis :

```bash
entractl config set client_id <id-application>
entractl config set tenant <id-locataire-ou-domaine>
entractl login
```

Les données visibles dépendent toujours des droits du compte connecté dans Entra ID.

## Configuration

```bash
entractl config                  # liste des paramètres
entractl config set output json  # format par défaut
entractl config set top 50       # nombre de résultats par défaut
entractl config set cloud usgov  # cloud national : global, usgov, usgov-dod, china
entractl config path             # emplacement des fichiers
```

Chaque paramètre peut être surchargé par une variable d'environnement `ENTRACTL_<PARAMÈTRE>` : `ENTRACTL_TENANT`, `ENTRACTL_CLIENT_ID`, `ENTRACTL_CLOUD`, `ENTRACTL_OUTPUT`, `ENTRACTL_TOP`, `ENTRACTL_AUTH_MODE`, `ENTRACTL_BACKEND`, `ENTRACTL_LDAP_SERVER`, etc.

Autres variables utiles :

| Variable | Effet |
|---|---|
| `HTTPS_PROXY`, `NO_PROXY` | Proxy HTTP(S) sortant. |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | Autorités de certification supplémentaires (proxy avec inspection TLS). |
| `BROWSER` | Commande à utiliser pour ouvrir le navigateur. |
| `NO_COLOR` | Désactive le gras dans les tableaux. |
| `ENTRACTL_GRAPH_URL`, `ENTRACTL_AUTHORITY_URL` | Points de terminaison personnalisés (proxy inverse, tests). |
| `ENTRACTL_CONFIG_DIR`, `ENTRACTL_CACHE_DIR` | Emplacement de la configuration et du cache de jetons. |
| `ENTRACTL_LDAP_PASSWORD` | Mot de passe de liaison simple LDAP (automatisation ; préférez `ldap_password_cmd`). |
| `ENTRACTL_POWERSHELL` | Chemin de `powershell.exe` pour l'authentification Windows (détecté automatiquement sous WSL). |

## Skill IA (GitHub Copilot, Claude Code)

Le dépôt inclut un skill au format ouvert [Agent Skills](https://agentskills.io) qui apprend à un agent IA à utiliser `entractl`, en priorité pour la **recherche dans l'Active Directory local par LDAP** : vérification de la connexion, choix de la commande, filtres LDAP, appartenances imbriquées, échappement des DN, sortie JSON, gestion des ambiguïtés. Un fichier de recettes donne des exemples prêts à l'emploi : groupes d'un utilisateur, membres d'un groupe, groupes SR imbriqués dans un groupe tâche ST, chemin d'imbrication qui explique un accès, comparaison de deux utilisateurs, audits de groupes et de comptes. Le backend Entra ID (filtres OData, chemins Graph) reste couvert.

```
.github/skills/entractl/          emplacement lu par GitHub Copilot
├── SKILL.md                      instructions principales (LDAP en priorité)
└── references/
    ├── ldap-recipes.md           recettes LDAP : groupes, membres, imbrication SR/ST, audits
    ├── ldap-queries.md           syntaxe des filtres LDAP, attributs AD
    └── graph-queries.md          filtres OData, propriétés, chemins Graph
.claude/skills/entractl ->        lien symbolique pour Claude Code (même contenu)
```

### Dans ce dépôt

Le skill est chargé automatiquement par GitHub Copilot (Copilot CLI, mode agent de VS Code et, selon leur version, de Visual Studio et JetBrains) et par Claude Code. Posez vos questions en langage naturel (« quels groupes SR sont imbriqués dans le groupe tâche ST-Paie ? », « pourquoi Jean a-t-il accès à ST-Paie ? », « combien de membres dans le groupe VPN, imbriqués compris ? ») ou invoquez-le explicitement avec `/entractl`.

### Partout (skill personnel)

```bash
./install.sh --skill    # binaire + skill dans ~/.copilot/skills et ~/.claude/skills
make skill              # skill seulement (SKILL_DIRS="..." pour d'autres emplacements)
```

Avec GitHub CLI 2.90 ou plus récent, `gh skill` peut aussi l'installer directement depuis GitHub :

```bash
gh skill install boisvertmathieu/entractl entractl --allow-hidden-dirs --scope user
```

Dans Copilot CLI, `/skills reload` recharge les skills et `/skills get entractl` confirme que le skill est trouvé. Dans VS Code, la page **Chat: Open Customizations > Skills** liste les skills détectés.

### Approbation des commandes

Les commandes de requête sont en lecture seule. Si `entractl whoami` ne trouve aucune session, l'agent lance lui-même `entractl login --ldap` : avec l'authentification Windows, cette commande n'est pas interactive ; elle vérifie la connexion à l'AD et fait de LDAP l'annuaire par défaut. Il s'abstient si un mot de passe serait demandé (`ldap_auth simple` sans `ldap_password_cmd`) et vous laisse alors faire. La connexion Entra (`entractl login`) reste à faire par l'utilisateur, car elle ouvre le navigateur.

- **Claude Code** et **Copilot CLI** : le champ `allowed-tools` (`Bash(entractl:*) shell(entractl:*)`) autorise l'agent à exécuter `entractl` sans confirmation, et uniquement `entractl`. Chaque outil applique la règle dans sa propre syntaxe ; l'autre est ignorée, ou peut produire un simple avertissement.
- **VS Code** ignore `allowed-tools`. Pour éviter une confirmation à chaque commande, ajoutez une règle dans vos paramètres **utilisateur** :

  ```json
  "chat.tools.terminal.autoApprove": { "entractl": true, "jq": true }
  ```

- **VS Code sous Windows hors WSL** : le skill indique à l'agent de passer par `wsl -e bash -lc '...'`. Ouvrir le dossier avec l'extension WSL (`code .` depuis WSL) reste plus simple.

Les agents infonuagiques (Copilot cloud agent, revue de code) voient le skill mais n'ont ni le binaire ni de session Entra : il est fait pour les sessions locales.

Sous Windows, un clone fait hors WSL sans prise en charge des liens symboliques transforme `.claude/skills/entractl` en simple fichier : Claude Code ne verra alors pas le skill (Copilot, lui, lit `.github/skills`). Clonez le dépôt dans WSL.

## Dépannage

- **Le navigateur ne s'ouvre pas sous WSL** : installez `wslu` (`sudo apt install wslu`, qui fournit `wslview`) ou utilisez `entractl login --device`.
- **La page de redirection `localhost` est inaccessible** : le transfert localhost de WSL2 est peut-être désactivé (`localhostForwarding=false` dans `.wslconfig`). Utilisez `--device`.
- **`AADSTS53003`, `AADSTS50105`, `AADSTS500014`** : l'organisation bloque le client Azure CLI qu'emprunte entractl. Utilisez `entractl login --ldap` (Active Directory local) ou une inscription d'application (voir [Authentification](#authentification)).
- **`AADSTS50076`** ou autre exigence d'accès conditionnel : préférez la connexion par navigateur, qui transmet l'état de l'appareil Windows, plutôt que `--device`.
- **`Authorization_RequestDenied`** : le compte connecté n'a pas le droit de lire cette information.
- **`x509: certificate signed by unknown authority`** : ajoutez le certificat de votre proxy à `/usr/local/share/ca-certificates/` puis `sudo update-ca-certificates`, ou définissez `SSL_CERT_FILE`.
- **LDAP, `cannot reach a domain controller from Windows`** : vérifiez le VPN. Le poste doit joindre un contrôleur de domaine, comme pour AD Explorer.
- **LDAP, `Constrained Language Mode`** : une politique AppLocker ou WDAC restreint PowerShell et bloque ADSI. Utilisez `entractl config set ldap_auth simple`.
- **LDAP, `powershell.exe not found` / `exec format error`** : l'interopérabilité WSL est désactivée (`[interop] enabled=false` dans `/etc/wsl.conf`). Réactivez-la ou utilisez `ldap_auth simple`.
- **LDAP, `certificate signed by an unknown authority`** : indiquez la racine de l'AC interne avec `entractl config set ldap_ca_file <fichier.pem>`.
- **LDAP, `strongerAuthRequired`** : le contrôleur de domaine refuse le LDAP non protégé. Utilisez `ldap_tls ldaps` ou `starttls`, ou `ldap_auth windows`.
- **LDAP, `cannot reach <dc>:636`** en liaison simple : sous WSL2 en mode NAT, certains VPN bloquent le trafic de la VM. Le mode `networkingMode=mirrored` de `.wslconfig` règle généralement le problème. Sinon, `ldap_auth windows` passe par Windows.
- `--debug` affiche chaque requête (HTTP ou LDAP), son code de retour et sa durée.

## Développement

```bash
make test     # tests unitaires et de bout en bout (faux serveurs Graph/Entra et LDAP, faux PowerShell)
make vet
make build
```

Structure :

```
main.go                 point d'entrée
.github/skills/entractl/ skill IA (Copilot ; lien depuis .claude/skills pour Claude Code)
internal/cli/           commandes, analyse des arguments, résolution des noms
internal/graph/         client Microsoft Graph (pagination, $batch, $count, nouvelles tentatives)
internal/auth/          OAuth 2.0 : PKCE, device code, refresh token, Azure CLI, cache
internal/ldap/          client LDAP natif (BER, LDAPS/StartTLS, pagination) et pont PowerShell/ADSI
internal/output/        rendu tableau / détail / JSON / TSV / CSV
internal/config/        paramètres
```

## Licence

MIT
