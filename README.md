# entractl

Interroger **Microsoft Entra ID** (Azure Active Directory) depuis le terminal, rapidement et simplement.

- **Un seul binaire Linux statique**, sans dépendance (bibliothèque standard Go uniquement). Démarrage en ~3 ms.
- **Aucun enregistrement d'application requis** : la connexion passe par le client public d'Azure CLI, déjà autorisé dans les locataires Entra.
- **Pensé pour WSL** : la connexion ouvre le navigateur Windows (et profite de la session SSO existante). Repli automatique sur le *device code*.
- **Rapide** : HTTP/2 avec connexions persistantes, `$select` minimal, `$batch` (une seule requête pour `find`), comptages en parallèle, jeton mis en cache et rafraîchi en silence.
- **Simple** : pas besoin de guillemets (`entractl user jean tremblay`), recherche floue, sortie en tableau lisible, ou en JSON/TSV/CSV pour les scripts.
- **Lecture seule** : l'outil n'effectue que des requêtes `GET` (sauf `POST /$batch`, qui ne contient que des `GET`).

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
| `login` / `logout` / `whoami` | Gestion de la session. |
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

| Mode | Commande | Quand l'utiliser |
|---|---|---|
| Navigateur (défaut) | `entractl login` | Code d'autorisation + PKCE. Sous WSL, ouvre le navigateur Windows par `wslview`, `rundll32.exe`, `explorer.exe` ou `powershell.exe` ; la redirection revient sur `http://localhost:<port>` grâce au transfert localhost de WSL2. Compatible avec l'authentification unique et les politiques d'accès conditionnel exigeant un appareil inscrit. |
| Device code | `entractl login --device` | Pas de navigateur disponible (SSH, conteneur), ou transfert localhost désactivé. |
| Azure CLI | `entractl login --az` | Réutilise une session `az login` existante (`az account get-access-token`). |
| Jeton fourni | `ENTRACTL_ACCESS_TOKEN=...` | Automatisation : utilise ce jeton d'accès Graph tel quel. |

Options de connexion : `--tenant <id|domaine>` pour cibler un locataire, `-u <upn>` pour présélectionner un compte.

Les jetons sont stockés dans `~/.cache/entractl/token.json` (permissions `0600`, dossier `0700`), comme le fait Azure CLI sous Linux. Le jeton d'accès est réutilisé jusqu'à son expiration, puis renouvelé en silence avec le jeton d'actualisation. `entractl logout` supprime le cache.

### Utiliser votre propre inscription d'application

Si le client Azure CLI est bloqué dans votre locataire, créez une inscription d'application :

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

Chaque paramètre peut être surchargé par une variable d'environnement : `ENTRACTL_TENANT`, `ENTRACTL_CLIENT_ID`, `ENTRACTL_CLOUD`, `ENTRACTL_OUTPUT`, `ENTRACTL_TOP`, `ENTRACTL_AUTH_MODE`.

Autres variables utiles :

| Variable | Effet |
|---|---|
| `HTTPS_PROXY`, `NO_PROXY` | Proxy HTTP(S) sortant. |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | Autorités de certification supplémentaires (proxy avec inspection TLS). |
| `BROWSER` | Commande à utiliser pour ouvrir le navigateur. |
| `NO_COLOR` | Désactive le gras dans les tableaux. |
| `ENTRACTL_GRAPH_URL`, `ENTRACTL_AUTHORITY_URL` | Points de terminaison personnalisés (proxy inverse, tests). |
| `ENTRACTL_CONFIG_DIR`, `ENTRACTL_CACHE_DIR` | Emplacement de la configuration et du cache de jetons. |

## Skill IA (GitHub Copilot, Claude Code)

Le dépôt inclut un skill au format ouvert [Agent Skills](https://agentskills.io) qui apprend à un agent IA à utiliser `entractl` : vérification de la session, choix de la commande, sortie JSON, gestion des ambiguïtés, codes de retour, filtres OData et chemins Graph utiles.

```
.github/skills/entractl/          emplacement lu par GitHub Copilot
├── SKILL.md                      instructions principales
└── references/graph-queries.md   filtres OData, propriétés, chemins Graph
.claude/skills/entractl ->        lien symbolique pour Claude Code (même contenu)
```

### Dans ce dépôt

Le skill est chargé automatiquement par GitHub Copilot (Copilot CLI, mode agent de VS Code et, selon leur version, de Visual Studio et JetBrains) et par Claude Code. Posez vos questions en langage naturel (« qui est le gestionnaire de Jean Tremblay ? », « combien de membres dans le groupe VPN, imbriqués compris ? ») ou invoquez-le explicitement avec `/entractl`.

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

Les commandes de requête sont en lecture seule. La connexion (`entractl login`) reste à faire par l'utilisateur, car elle est interactive.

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
- **`AADSTS50076` / `AADSTS53003`** (accès conditionnel) : préférez la connexion par navigateur, qui transmet l'état de l'appareil Windows, plutôt que `--device`.
- **`Authorization_RequestDenied`** : le compte connecté n'a pas le droit de lire cette information.
- **`x509: certificate signed by unknown authority`** : ajoutez le certificat de votre proxy à `/usr/local/share/ca-certificates/` puis `sudo update-ca-certificates`, ou définissez `SSL_CERT_FILE`.
- `--debug` affiche chaque requête, son code de retour et sa durée.

## Développement

```bash
make test     # tests unitaires et de bout en bout (faux serveur Graph/Entra)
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
internal/output/        rendu tableau / détail / JSON / TSV / CSV
internal/config/        paramètres
```

## Licence

MIT
