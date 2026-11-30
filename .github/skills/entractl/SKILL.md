---
name: entractl
description: Query on-premises Active Directory over LDAP (like AD Explorer, Get-ADUser or Get-ADGroupMember) and Microsoft Entra ID from the terminal with the entractl CLI. Use whenever the user asks about directory data - a user's groups (direct or nested), the members of a group, nested groups (SR groups inside ST task groups, parent/child groups), why someone has an access, whether a user is in a group, comparing two users' accesses, managers, direct reports, OUs, disabled/locked/inactive accounts, computers, group owners (managedBy), or raw LDAP filters. Also Entra-only data (enterprise apps, app registrations, directory roles, Graph GET). Triggers on French requests too (utilisateur, groupe, membres, appartenance, groupes imbriqués, groupe SR, groupe ST, groupe de tâche, accès, gestionnaire, compte désactivé, unité d'organisation, ordinateur, annuaire, Active Directory, AD, LDAP, Entra).
license: MIT
compatibility: Requires the entractl CLI on PATH (built from its repository) and a reachable domain controller (Windows sign-in through WSL, where the agent opens the LDAP session itself with `entractl login --ldap`, or `ldap_auth simple`), or an Entra session opened by the user with `entractl login`. Meant for local sessions (GitHub Copilot CLI, VS Code agent mode, Claude Code) on Linux or WSL; cloud agents have no directory access.
allowed-tools: Bash(entractl:*) shell(entractl:*)
---

# entractl: search Active Directory over LDAP

`entractl` is a read-only directory CLI. This skill focuses on its **LDAP backend**: it queries the on-premises Active Directory domain controllers directly (like AD Explorer, `Get-ADUser`, `Get-ADGroupMember`), with no Azure service involved. The Microsoft Graph backend (Entra ID) is covered briefly at the end. Every command only reads; nothing in the directory is modified. Run it with your terminal/shell tool.

## Before the first query

1. Check the CLI is installed: `command -v entractl`.
   - If the terminal is Windows (PowerShell or cmd, e.g. VS Code opened outside WSL), entractl lives inside WSL: run every command as `wsl -e bash -lc '<command>'`. Keep pipes (`| jq`, `| sort`) inside the quotes.
   - If it is still missing, tell the user to build it from the repository (`./install.sh`, requires Go ≥ 1.20) and stop. Do not install it in a cloud or CI sandbox: it would reach no domain controller there.
2. Check the session: `entractl whoami -o json`.
   - `"backend": "ldap (on-premises Active Directory)"`: LDAP is ready, run the commands as shown below. Note `baseDN` and `domain`: they help build and recognize DNs.
   - **No session** (`not logged in`, `session expired`, an error or an empty result): **run `entractl login --ldap` yourself**, then `entractl whoami -o json` again. With Windows sign-in (the default under WSL) it is not interactive: no browser, no password. It checks the connection to Active Directory and makes LDAP the default backend, so later commands need no `--ldap`. Run it once; if it fails, report the error instead of retrying.
     - Exception, password needed: if `entractl config get ldap_auth` prints `simple` and `entractl config get ldap_password_cmd` prints nothing, the login would ask for a password on the terminal. Do not run it, and never type or ask for a password: ask the user to run `entractl login --ldap` in their own terminal, or to configure `ldap_password_cmd`.
     - If the login stops on a password prompt or fails with `no terminal to ask for the password`, same thing: hand over to the user.
   - **An Entra account is signed in** (`whoami` shows a Graph session) and the question is about Active Directory (logins, OUs, SR/ST groups, DNs...): keep their default backend and add **`--ldap`** to every command, starting with `entractl --ldap whoami -o json`.
   - **Never run `entractl login` without `--ldap`** (Entra sign-in): it opens a browser or shows a device code and waits for the user. Ask the user to run it when Entra-only data is needed.
   - `cannot reach a domain controller`: the machine does not reach AD (VPN off?). `Constrained Language Mode`: PowerShell is locked down, the user can run `entractl config set ldap_auth simple`. Report these, do not work around them.

## Rules for agents

- **Read with `-o json`** (the raw `ldap` command is JSON by default). Use `jq` if installed (`command -v jq`). For plain lists of names or logins, `-s name -o tsv -H` (one value per line, no header) is shorter and needs no `jq`.
- **Keep results small**: `-s attr1,attr2` (AD attribute names), `-n N` for samples, `-c` when only a number is needed. Lists stop at 100 results by default: stderr then says `(N results shown, more available ...)`. Add `-a` when completeness matters (diffs, audits, "is X in the list"), and mention any truncation.
- **`-f` filters the listed objects** with an LDAP filter, server-side: the users or groups for `users`/`groups`, the *members* for `members`, the *groups* for `memberof`, the matches for `ldap`. Combine it with `members`/`memberof` to answer "which SR groups are in this ST group" or "which ST groups does this user get" in one request.
- **`-t` (nested)** uses `LDAP_MATCHING_RULE_IN_CHAIN` (`1.2.840.113556.1.4.1941`): the domain controller walks every nesting level in one request. Without `-t`, only direct membership.
- **`memberof` accepts users only.** For the parent groups of a group or a computer, read its `memberOf` (`entractl group <g> -o json`) or use a raw search: `entractl ldap '(&(objectClass=group)(member=<DN>))'` (add the in-chain rule for all levels). See [references/ldap-recipes.md](./references/ldap-recipes.md).
- **Identify once, then reuse**: after the first lookup, pass the `sAMAccountName` (users) or the `distinguishedName` (any object) as argument: they never match more than one object. A DN passed as an *argument* needs no escaping.
- **DNs inside a filter must be escaped** (RFC 4515): `\` → `\5c`, `(` → `\28`, `)` → `\29`, `*` → `\2a`. AD often names people `CN=Tremblay\, Jean,...`, which becomes `CN=Tremblay\5c, Jean,...` in a filter. Use the `esc` helper from the recipes file. An unescaped `\,` fails with `invalid escape`.
- **Quote filters with single quotes** (`'(&(a=b)(!(c=d)))'`). When a filter contains a shell variable, use double quotes.
- **Ambiguity**: a name matching several objects exits 1 with `ambiguous ...` and prints candidates (name, login, DN) on stderr. Pick the right DN if the context makes it obvious, otherwise ask the user.
- **Exit codes**: 0 success, 1 error (not found, ambiguous, LDAP error), 2 usage error (e.g. bad filter syntax), 130 interrupted.
- **Privacy**: directory data is personal data. Fetch only what the question needs, prefer counts and samples over whole lists, and do not write exports to disk unless asked.
- `insufficientAccessRights` or empty attributes you expected: the signed-in account cannot read them. Report it.

## LDAP command reference

Arguments are joined, so quotes are optional: `entractl user jean tremblay`. Flags may appear anywhere. Objects can be named by login (`jtremblay`, `CORP\jtremblay`), UPN, mail, DN, GUID, SID or name (exact match first, then AD ambiguous name resolution, then substrings).

| Need | Command | PowerShell equivalent |
|---|---|---|
| One user (detail, manager, direct group count) | `entractl user <login\|upn\|name\|DN\|me> -o json` | `Get-ADUser -Properties *` |
| Search users | `entractl users [text] [-f '<filter>'] -n 20 -o json` | `Get-ADUser -Filter` |
| One group (type, scope, member counts, `memberOf`) | `entractl group <name\|DN> -o json` | `Get-ADGroup` |
| Search groups | `entractl groups [text] [-f '<filter>'] -o json` | `Get-ADGroup -Filter` |
| Members of a group (`-t` all levels) | `entractl members <group> [-t] [-f '<filter on members>']` | `Get-ADGroupMember [-Recursive]` |
| Groups of a user (`-t` all levels) | `entractl memberof <user\|me> [-t] [-f '<filter on groups>']` | `Get-ADPrincipalGroupMembership` |
| Is user X in group G (any level)? | `entractl members <G> -t -f '(sAMAccountName=<x>)' -c` → `1` or `0` | |
| Manager / whole chain / direct reports | `entractl manager <u> [--chain]` / `entractl reports <u>` | `manager`, `directReports` |
| Owner (managedBy) of a group or computer | `entractl owners [group\|device] <name>` | `managedBy` |
| Computers | `entractl device <name>` / `entractl devices [text] [-f ...]` | `Get-ADComputer` |
| Users, groups and computers at once | `entractl find <text> -o json` | |
| Anything else (raw search) | `entractl ldap '<filter>' [-s attrs] [-q base=<DN>] [-q scope=base\|one\|sub]` | `Get-ADObject -LDAPFilter` |
| Count | add `-c` to any list | `(…).Count` |

Flags: `-o table|json|tsv|csv`, `-n N`, `-a`, `-s attrs`, `-f '<LDAP filter>'`, `--orderby 'attr [desc]'`, `-c`, `-t`, `-H` (no headers), `--ldap` (LDAP for this command), `--debug` (each LDAP search and its duration on stderr).

Not available over LDAP (Entra-only): `sp`, `sps`, `app`, `apps`, `roles`, `get`.

## Nested groups: SR groups in ST task groups

Access is commonly granted by nesting groups: **SR groups are nested (as members) in ST task groups**, and accounts usually receive an ST group's rights through the SR groups they belong to. The two families are recognized by the start of the group name.

1. **Confirm the naming first**, once per conversation: `entractl groups -f '(cn=ST*)' -n 10 -s name,description -o json` (same with `SR*`). Then use the exact prefix with its separator, e.g. `(cn=ST-*)` or `(cn=ST_*)`: a bare `SR*` also matches unrelated names such as `SRV-...`. The examples below use `ST-` and `SR-`; adapt them.
2. Core questions:

| Question | Command |
|---|---|
| SR groups directly in an ST group | `entractl members "ST-Paie" -f '(&(objectClass=group)(cn=SR-*))' -s name,description -o json` |
| SR groups at any level under an ST group | `entractl members "ST-Paie" -t -f '(&(objectClass=group)(cn=SR-*))' -s name -o json` |
| All groups nested under an ST group | `entractl members "ST-Paie" -t -f '(objectClass=group)' -s name -o json` |
| People who effectively get the ST group | `entractl members "ST-Paie" -t -f '(objectCategory=person)' -s sAMAccountName,displayName -o json` (`-c` to count) |
| ST groups containing an SR group | `entractl group "SR-Paie-Lecture" -o json \| jq -r '.memberOf[]?'` (direct), all levels: see recipes |
| ST groups a user effectively has | `entractl memberof jtremblay -t -f '(cn=ST-*)' -s name -o json` |
| SR groups a user is directly in | `entractl memberof jtremblay -f '(cn=SR-*)' -s name -o json` |
| Accounts placed directly in an ST group (bypassing SR) | `entractl members "ST-Paie" -f '(objectCategory=person)' -s sAMAccountName -o json` |
| SR groups nested in no group at all | `entractl groups -f '(&(cn=SR-*)(!(memberOf=*)))' -s name -a -o json` |
| Which SR gives a user a given ST (the path) | see "Why does X have access to G" in the recipes |

## More recipes

[references/ldap-recipes.md](./references/ldap-recipes.md) has ready-to-run examples for: a user's groups (direct, nested, security only, indirect only), group members (users only, enabled only, disabled, computers, export), membership tests and the nesting path behind an access, SR/ST mapping and audits, parent and child groups of any group, comparing two users or two groups, team-wide group usage, groups owned by someone, OU contents, inactive/locked/expiring accounts, and computers.

[references/ldap-queries.md](./references/ldap-queries.md) is the cheatsheet for LDAP filter syntax, `userAccountControl`/`groupType` bit tests, timestamps and AD attribute names.

## JSON output (LDAP)

- AD attribute names (`sAMAccountName`, `title`, `memberOf`...). `distinguishedName` is the identifier (there is no `id`).
- Derived fields: `objectType` (`user`, `group`, `computer`, `contact`...), `enabled`, `lockedOut` and `passwordExpired` (user detail), `groupCategory` (`Security`/`Distribution`) and `groupScope` (`Global`/`DomainLocal`/`Universal`). `find` adds `entractlType`.
- GUIDs and SIDs are text; dates (`whenCreated`, `pwdLastSet`, `lastLogonTimestamp`, `accountExpires`...) are ISO 8601. Multi-valued attributes (`memberOf`, `member`, `proxyAddresses`, `objectClass`) are always arrays.
- `user` includes a `manager` object; `group` includes `memberOf` (direct parent groups, as DNs). Member counts appear in the table view only: use `members <g> -c` and `members <g> -t -c`.
- `members` includes accounts whose primary group is the group (e.g. Domain Users), and `memberof` includes the user's primary group, like the PowerShell cmdlets.
- `manager --chain`: an array from the user (`_level` 0) up to the top. `-c`: a bare integer.

## Worked examples

```bash
# "Quels sont les groupes de Jean Tremblay, y compris imbriqués ?"
entractl memberof jtremblay -t -a -s name -o tsv -H

# "Quels groupes SR sont imbriqués dans le groupe tâche ST-Paie ?"
entractl members "ST-Paie" -f '(&(objectClass=group)(cn=SR-*))' -s name,description -o json

# "Qui a réellement l'accès ST-Paie, et combien sont-ils ?"
entractl members "ST-Paie" -t -f '(objectCategory=person)' -c
entractl members "ST-Paie" -t -f '(objectCategory=person)' -n 20 -s sAMAccountName,displayName -o json

# "Jean est-il membre de ST-Paie, même indirectement ?"  (1 = yes, 0 = no)
entractl members "ST-Paie" -t -f '(sAMAccountName=jtremblay)' -c

# "Comptes désactivés encore présents dans ST-Paie"
entractl members "ST-Paie" -t -f '(&(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=2))' -s sAMAccountName,displayName -o json

# "Qui est le gestionnaire de Jean et quel est son titre ?"
entractl user jtremblay -o json | jq '{name: .displayName, title, manager: .manager.displayName}'
```

## Entra ID (Microsoft Graph) backend

Used when `whoami` shows an Entra account and the question concerns cloud-only data. The user signs in with `entractl login` (or `--device`, or `--az`). If the organization blocks Azure CLI (`AADSTS53003`, `AADSTS50105`, `AADSTS500014`), the Entra sign-in is blocked too, because entractl signs in as the Azure CLI public client: do not look for another client id, suggest `entractl login --ldap` for AD data or an app registration from the administrators.

Same commands as above (with Graph names: `jobTitle`, `id`, `@odata.type`, OData `-f "department eq 'Finance'"`), plus:

| Need | Command |
|---|---|
| Enterprise apps (service principals) | `entractl sp <name\|appId\|id>` / `entractl sps [text]` |
| App registrations, secret/cert expiry | `entractl app <name> -o json` (`passwordCredentials[].endDateTime`) / `entractl apps [text]` |
| Directory roles / members of a role | `entractl roles` / `entractl roles "<role name>" -o json` |
| Any Graph GET | `entractl get <path> [-q k=v] [-a]` |

OData filters, `$search` and useful Graph paths: [references/graph-queries.md](./references/graph-queries.md). `Authorization_RequestDenied` means the account lacks the right: report it.

## Troubleshooting

| Symptom | Action |
|---|---|
| `invalid escape "\, "` (or similar) in a filter | Escape the DN value: `\` → `\5c` (see `esc` in the recipes). |
| Exit 2 with a filter error | Check parentheses and quoting; wrap the filter in single quotes. |
| `ambiguous ...` | Choose a DN or login from the candidates on stderr, or ask the user. |
| `no user matches ...` / `group ... not found` | Try a shorter term, `entractl find <text>`, or `entractl groups <text>`. |
| `(N results shown, more available ...)` | Re-run with `-a`, or narrow with `-f`. |
| `memberof` cannot find a group or computer | `memberof` takes users only: use `entractl ldap '(&(objectClass=group)(member=<DN>))'`. |
| `is not available with the LDAP backend` | Entra-only command; use `entractl ldap '<filter>'` or tell the user it needs Entra ID. |
| `cannot reach a domain controller` | The machine cannot reach AD (VPN?); report it. |
| `Constrained Language Mode` | PowerShell is locked down; the user can switch to `entractl config set ldap_auth simple`. |
| Password prompt / `no terminal to ask for the password` | Simple bind without `ldap_password_cmd`: ask the user to run the command or configure it. |
| `not logged in` / `session expired` | Run `entractl login --ldap` (unless a password would be asked); for Entra-only data, ask the user to run `entractl login`. |
| `entractl login --ldap` fails | Report the error (VPN, PowerShell, password); do not retry in a loop. |
