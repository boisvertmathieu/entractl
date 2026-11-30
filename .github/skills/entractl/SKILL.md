---
name: entractl
description: Query Microsoft Entra ID (Azure AD) or on-premises Active Directory (LDAP, like AD Explorer or Get-ADUser) from the terminal with the entractl CLI. Use whenever the user asks about directory data - a person's account, job title, manager, direct reports or org chart; group members or a user's group/role memberships; who owns a group or app; devices; enterprise applications (service principals); app registrations and secret/certificate expiry; directory roles; or any Microsoft Graph read (GET). Also triggers on French requests (utilisateur, groupe, membres, gestionnaire, appartenance, appareil, application, rôle, annuaire, Entra, Azure AD, Active Directory).
license: MIT
compatibility: Requires the entractl CLI on PATH (built from its repository) and a session opened by the user with `entractl login` (Entra ID) or `entractl login --ldap` (on-premises Active Directory). Meant for local sessions (GitHub Copilot CLI, VS Code agent mode, Claude Code) on Linux or WSL; cloud agents have no Entra session.
allowed-tools: Bash(entractl:*) shell(entractl:*)
---

# entractl: query Entra ID or Active Directory

`entractl` is a read-only directory CLI with two backends: Microsoft Graph (Entra ID, the default) and LDAP (on-premises Active Directory, queried directly on the domain controllers with no Azure service involved). Every query command only reads; nothing in the directory is modified. Run it with your terminal/shell tool.

## Before the first query

1. Check the CLI is installed: `command -v entractl`.
   - If the terminal is Windows (PowerShell or cmd, e.g. VS Code opened outside WSL), entractl lives inside WSL: run every command as `wsl -e bash -lc '<command>'`, for example `wsl -e bash -lc 'entractl whoami -o json'`. Keep pipes such as `| jq` inside the quotes.
   - If it is still missing, tell the user to build it from the repository (`./install.sh`, requires Go ≥ 1.20) and stop. Do not try to install it in a cloud or CI sandbox: it would have no signed-in session there.
2. Check the session: `entractl whoami -o json`.
   - If the result has `"backend": "ldap (on-premises Active Directory)"`, the LDAP backend is active: also follow [LDAP backend](#ldap-backend-on-premises-active-directory) below.
   - On `not logged in` or `session expired`, **do not run `entractl login` yourself**: it is interactive (browser or device code) and waits for the user. Ask the user to run `entractl login` in their own terminal (or `entractl login --device` if no browser, `entractl login --az` to reuse an Azure CLI session), then retry.
   - If the organization blocks Azure CLI (`AADSTS53003`, `AADSTS50105`, `AADSTS500014`, or the user says so), the default Entra sign-in is blocked too, because entractl signs in as the Azure CLI public client. Do not look for another client id to get around the block. Suggest `entractl login --ldap` for on-premises AD data (users, groups, managers, memberships, computers), or an app registration from their administrators for Entra-only data.

## Rules for agents

- **Always add `-o json`** when you need to read or reason over results. Use `jq` if it is installed (`command -v jq`); otherwise read the JSON directly. Use the default table only when showing results verbatim to the user.
- **Keep results small**: add `-n N` for lists, `-c` when only a number is needed, `-s field1,field2` to fetch only the properties you need. Use `-a` (all pages) only when the user really needs everything.
- **Truncation**: when more results exist, stderr contains `(N results shown, more available ...)`. Mention it, or re-run with `-a` / a narrower search.
- **Prefer ids or UPNs** once known: they resolve in one request and are never ambiguous.
- **Ambiguity**: if a name matches several objects, the command exits 1 with `ambiguous ...` and prints the candidates (name + id) on stderr. Pick the right id if the context makes it obvious, otherwise ask the user which one.
- **Exit codes**: 0 success, 1 error (Graph error, not found, ambiguous), 2 usage error, 130 interrupted.
- **Privacy**: directory data is personal data. Fetch only what the question requires, do not dump whole user lists into the conversation, and do not write exports to disk unless the user asks.
- `Authorization_RequestDenied` means the signed-in account lacks the right to read that data: report it, do not try to work around it.

## Command reference

Arguments are joined, so quotes are optional: `entractl user jean tremblay`. Flags may appear anywhere.

| Need | Command |
|---|---|
| One user (detail incl. manager) | `entractl user <name\|upn\|mail\|id\|me> -o json` |
| Search/list users | `entractl users [text] -n 20 -o json` |
| One group (type, member counts, owners) | `entractl group <name\|mail\|id>` |
| Search/list groups | `entractl groups [text] -o json` |
| Group members (`-t` nested) | `entractl members <group> [-t] -o json` |
| A user's groups and roles (`-t` nested) | `entractl memberof <user\|me> [-t] -o json` |
| Is X in group G (incl. nested)? | `entractl memberof <X> -t -o json \| jq -r '.[].displayName'` then check for G |
| Manager / whole chain | `entractl manager <user> -o json` / `entractl manager <user> --chain -o json` |
| Direct reports | `entractl reports <user> -o json` |
| Owners | `entractl owners [group\|app\|sp\|device] <name\|id> -o json` (default kind: group) |
| Devices | `entractl device <name\|id>` / `entractl devices [text] -o json` |
| Enterprise apps (service principals) | `entractl sp <name\|appId\|id>` / `entractl sps [text]` |
| App registrations, secret/cert expiry | `entractl app <name\|appId\|id>` / `entractl apps [text]` |
| Directory roles / members of a role | `entractl roles` / `entractl roles "<role name>" -o json` |
| Search every object type at once | `entractl find <text> -o json` (one `$batch` request) |
| Count | add `-c`, e.g. `entractl members <group> -t -c`, `entractl users -f "userType eq 'Guest'" -c` |
| Anything else in Graph (GET only) | `entractl get <path> [-q k=v] [-a]` (JSON by default) |

Useful flags: `-o table|json|tsv|csv`, `-n N`, `-a`, `-s props`, `-f '<OData filter>'`, `--orderby '<expr>'`, `-c`, `-t`, `-H` (no headers), `--beta` (Graph beta endpoint), `--debug` (HTTP trace on stderr).

OData filter syntax, `$search` behaviour and ready-to-use `get` paths: see [references/graph-queries.md](./references/graph-queries.md).

## LDAP backend (on-premises Active Directory)

Active when `whoami` reports `"backend": "ldap ..."`, or for one command with `--ldap`. With Windows sign-in (the default under WSL), entractl uses the user's Windows session through PowerShell, so no login or password is needed. With `ldap_auth simple`, a password is asked on the terminal: if it is not configured (`ldap_password_cmd`), ask the user to run the command themselves.

- Same commands: `user`, `users`, `group`, `groups`, `members [-t]`, `memberof [-t]`, `manager [--chain]`, `reports`, `owners [group|device]`, `device`, `devices`, `find`, `whoami`.
- Not available (Entra-only): `sp`, `sps`, `app`, `apps`, `roles`, `get`. For anything else, use a raw search: `entractl ldap '<LDAP filter>' -s attr1,attr2 [-q base=<DN>] [-q scope=base|one|sub]` (JSON by default; works with either backend).
- `-f` takes an **LDAP filter**, not OData: `-f '(department=Finance)'`, disabled accounts `-f '(userAccountControl:1.2.840.113556.1.4.803:=2)'`. `-s` takes AD attribute names: `sAMAccountName`, `title` (not `jobTitle`), `physicalDeliveryOfficeName`, `employeeID`...
- Users can be given as login (`jtremblay`, `CORP\jtremblay`), UPN, mail, DN, GUID, SID or name.
- JSON uses AD attribute names. `distinguishedName` is the identifier (no `id`). Mixed lists carry `objectType` (`user`, `group`, `computer`...) instead of `@odata.type`, and `find` adds `entractlType`. GUIDs, SIDs and dates are converted to text and ISO 8601. Derived fields: `enabled`, `lockedOut`, `passwordExpired`, `groupCategory`, `groupScope`. `user` includes a `manager` object.
- `members` includes accounts whose primary group is the group (e.g. Domain Users), and `memberof` includes the primary group, like `Get-ADGroupMember` / `Get-ADPrincipalGroupMembership`.

LDAP filters, attribute names and raw search examples: see [references/ldap-queries.md](./references/ldap-queries.md).

## JSON output shapes

- Detail commands (`user`, `group`, `device`, `sp`, `app`, `manager`, `whoami`): one JSON object with Graph property names (`displayName`, `userPrincipalName`, `id`...). `user` includes a `manager` object.
- Group member/owner counts and app secret summaries appear in the table view only. In JSON, use `members <g> -c` / `members <g> -t -c`, and read `passwordCredentials` / `keyCredentials` (`endDateTime`) from `entractl app <x> -o json`.
- List commands: a JSON array. Mixed collections (`members`, `memberof`, `owners`, `reports`, `roles <r>`) carry `@odata.type` (`#microsoft.graph.user`, `#microsoft.graph.group`, `#microsoft.graph.directoryRole`...).
- `manager --chain`: an array ordered from the user (index 0) up to the top of the hierarchy.
- `find`: an array where `entractlType` gives the object kind.
- `get`: the object, or for collections the `value` array (one page unless `-a` or `-n`).
- `-c`: a bare integer on stdout.

## Worked examples

```bash
# "Who is Jean Tremblay's manager, and what is his title?"
entractl user jean tremblay -o json | jq '{name: .displayName, title: .jobTitle, manager: .manager.displayName}'

# "How many people are in the VPN group, including nested groups?"
entractl members "VPN Users" -t -c

# "Which of my groups are security groups?"
entractl memberof me -t -o json | jq -r '.[] | select(."@odata.type"=="#microsoft.graph.group" and .securityEnabled) | .displayName'

# "Which secrets of app 'Billing API' expire soon?"
entractl app "Billing API" -o json | jq '.passwordCredentials[] | {displayName, endDateTime}'

# "Disabled accounts in Finance" (count first, then a small sample)
entractl users -f "accountEnabled eq false and department eq 'Finance'" -c
entractl users -f "accountEnabled eq false and department eq 'Finance'" -n 20 -s displayName,userPrincipalName -o json

# "What licenses does this user have?"
entractl get /users/jean.tremblay@contoso.com/licenseDetails -s skuPartNumber
```

## Troubleshooting

| Symptom | Action |
|---|---|
| `not logged in` / `session expired` | Ask the user to run `entractl login`. |
| `ambiguous ...` | Choose an id from the candidates on stderr, or ask the user. |
| `no user matches ...` | Try a shorter or different term, `entractl find <text>`, or a UPN. |
| `Request_UnsupportedQuery` on `-f` | The property is not filterable or the operator unsupported; simplify the filter or filter client-side with `jq`. |
| `Authorization_RequestDenied` | The account lacks permission; report it. |
| `AADSTS53003` / `AADSTS50105` at login | Azure CLI is blocked in the organization; suggest `entractl login --ldap` or an app registration. |
| `is not available with the LDAP backend` | Entra-only command; use `entractl ldap '<filter>'` or tell the user it needs Entra ID. |
| `cannot reach a domain controller` | The user's machine cannot reach AD (VPN?); report it. |
| `Constrained Language Mode` | PowerShell is locked down; the user can switch to `entractl config set ldap_auth simple`. |
| Throttling (429) | Retries are automatic; reduce `-a` usage if it persists. |
