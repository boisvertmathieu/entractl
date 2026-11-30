# LDAP search recipes for entractl

Ready-to-run examples for the LDAP backend (on-premises Active Directory). If `entractl whoami -o json` does not report `"backend": "ldap ..."`, add `--ldap` to each command.

Conventions used below:

- `jtremblay` is a login (`sAMAccountName`), `ST-Paie` an ST task group, `SR-Paie-Lecture` an SR group. The `ST-`/`SR-` prefixes are examples: confirm the real naming first (see [SR and ST groups](#4-sr-groups-nested-in-st-task-groups)).
- Filters are in single quotes. When one contains a shell variable, it is in double quotes.
- Lists stop at 100 results unless `-a` is given; stderr says so when more exist.

## Contents

0. [DNs in filters: the `esc` helper](#0-dns-in-filters-the-esc-helper)
1. [A user's groups](#1-a-users-groups)
2. [Members of a group](#2-members-of-a-group)
3. [Membership tests and the path behind an access](#3-membership-tests-and-the-path-behind-an-access)
4. [SR groups nested in ST task groups](#4-sr-groups-nested-in-st-task-groups)
5. [Parent and child groups of any group](#5-parent-and-child-groups-of-any-group)
6. [Comparing users and groups](#6-comparing-users-and-groups)
7. [Teams and managers](#7-teams-and-managers)
8. [Group audits](#8-group-audits)
9. [Account audits](#9-account-audits)
10. [OUs, owners and computers](#10-ous-owners-and-computers)
11. [Performance tips](#11-performance-tips)

## 0. DNs in filters: the `esc` helper

Many recipes put a distinguishedName inside a filter, e.g. `(member=<DN>)`. Values in a filter must escape `\ ( ) *` as `\5c \28 \29 \2a`. AD DNs frequently contain `\,` (`CN=Tremblay\, Jean,OU=...`), which must become `\5c,`. Define this helper in the same shell command as the query (each tool call may start a fresh shell):

```bash
esc() { sed -e 's/\\/\\5c/g' -e 's/(/\\28/g' -e 's/)/\\29/g' -e 's/\*/\\2a/g'; }

# DN of a user, a group, a computer, escaped for a filter (no jq needed)
U=$(entractl user jtremblay -s distinguishedName -o tsv -H | esc)
G=$(entractl group "ST-Paie" -s distinguishedName -o tsv -H | esc)
C=$(entractl device PC001 -s distinguishedName -o tsv -H | esc)
```

A DN given as a command *argument* (`entractl members "CN=SR-Paie,OU=Groupes,DC=corp,DC=example,DC=com"`) is used as is: no escaping.

The in-chain rule `1.2.840.113556.1.4.1941` makes the domain controller follow nesting at every level:

| Filter | Matches |
|---|---|
| `(memberOf=$G)` | direct members of G |
| `(memberOf:1.2.840.113556.1.4.1941:=$G)` | members of G at any level (what `members -t` uses) |
| `(member=$X)` | groups that contain X directly |
| `(member:1.2.840.113556.1.4.1941:=$X)` | groups that contain X at any level (what `memberof -t` uses) |

## 1. A user's groups

```bash
# Direct groups (includes the primary group, usually Domain Users)
entractl memberof jtremblay -s name,description -o json

# All groups, including nested ones, as a plain list of names
entractl memberof jtremblay -t -a -s name -o tsv -H

# How many groups, direct and nested
entractl memberof jtremblay -c
entractl memberof jtremblay -t -c

# Security groups only (not distribution lists)
entractl memberof jtremblay -t -a -f '(groupType:1.2.840.113556.1.4.803:=2147483648)' -s name -o tsv -H

# Distribution lists only
entractl memberof jtremblay -t -a -f '(!(groupType:1.2.840.113556.1.4.803:=2147483648))' -s name,mail -o json

# Groups whose name or description mentions a word
entractl memberof jtremblay -t -a -f '(|(cn=*paie*)(description=*paie*))' -s name,description -o json

# Groups received only through nesting (in -t but not direct)
comm -13 <(entractl memberof jtremblay -a -s name -o tsv -H | sort) \
         <(entractl memberof jtremblay -t -a -s name -o tsv -H | sort)

# Groups of the signed-in user
entractl memberof me -t -a -s name -o tsv -H

# With group type and scope, for a readable table
entractl memberof jtremblay -t -a
```

The JSON of `memberof` carries `groupCategory` and `groupScope` for each group: `jq -r '.[] | select(.groupScope=="DomainLocal") | .name'`.

## 2. Members of a group

```bash
# Direct members (users, groups, computers, contacts mixed; objectType tells which)
entractl members "ST-Paie" -s name,objectClass,sAMAccountName -o json

# All members at every level, counted, then a sample
entractl members "ST-Paie" -t -c
entractl members "ST-Paie" -t -n 20 -s sAMAccountName,displayName -o json

# People only (no groups, no computers), at every level
entractl members "ST-Paie" -t -a -f '(objectCategory=person)' -s sAMAccountName,displayName,title -o json

# Enabled people only
entractl members "ST-Paie" -t -a -f '(&(objectCategory=person)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' -s sAMAccountName,displayName -o json

# Member groups only (direct child groups)
entractl members "ST-Paie" -f '(objectClass=group)' -s name,description -o json

# Computers in a group
entractl members "GG-Postes-Paie" -t -f '(objectClass=computer)' -s name,operatingSystem -o json

# Members from a given department or with a given title
entractl members "ST-Paie" -t -a -f '(&(objectCategory=person)(department=Finances))' -s sAMAccountName,displayName -o json
entractl members "ST-Paie" -t -a -f '(title=*gestionnaire*)' -s sAMAccountName,title -o json

# Logins of every member, one per line (for a script or a comparison)
entractl members "ST-Paie" -t -a -f '(objectCategory=person)' -s sAMAccountName -o tsv -H

# CSV export, only if the user asked for a file
entractl members "ST-Paie" -t -a -f '(objectCategory=person)' -s sAMAccountName,displayName,mail,department -o csv > membres.csv

# Members of a group given by DN (e.g. two groups share the same name)
entractl members "CN=SR-Paie-Lecture,OU=Groupes,DC=corp,DC=example,DC=com" -s sAMAccountName -o json
```

Do not read the group's `member` attribute for this: AD returns at most 1500 values per read. `members` searches the other way (`memberOf`) and has no such limit.

## 3. Membership tests and the path behind an access

```bash
# Is jtremblay in ST-Paie at any level? Prints 1 (yes) or 0 (no)
entractl members "ST-Paie" -t -f '(sAMAccountName=jtremblay)' -c

# Directly? (1 or 0)
entractl members "ST-Paie" -f '(sAMAccountName=jtremblay)' -c

# Which of several users are in the group (one query)
entractl members "ST-Paie" -t -f '(|(sAMAccountName=jtremblay)(sAMAccountName=mgagnon)(sAMAccountName=lroy))' -s sAMAccountName -o tsv -H

# Is a group (SR) nested in another (ST) at any level? (1 or 0)
entractl members "ST-Paie" -t -f '(&(objectClass=group)(cn=SR-Paie-Lecture))' -c
```

**Why does jtremblay have access to ST-Paie?** The groups on the path are those that are below ST-Paie *and* contain the user, both at any level. One query lists them all:

```bash
esc() { sed -e 's/\\/\\5c/g' -e 's/(/\\28/g' -e 's/)/\\29/g' -e 's/\*/\\2a/g'; }
U=$(entractl user jtremblay -s distinguishedName -o tsv -H | esc)
G=$(entractl group "ST-Paie" -s distinguishedName -o tsv -H | esc)
entractl ldap "(&(objectClass=group)(memberOf:1.2.840.113556.1.4.1941:=$G)(member:1.2.840.113556.1.4.1941:=$U))" -s name,memberOf
```

Each result's `memberOf` shows its parents, which orders the chain (ST-Paie → SR-... → ... → user). An empty result while the membership test returns 1 means the user is a direct member. To get only the first step under ST-Paie, replace the first in-chain clause by `(memberOf=$G)`.

## 4. SR groups nested in ST task groups

SR groups are members of ST task groups; accounts usually get an ST group's rights through their SR groups.

**Confirm the naming once** (prefix, separator, OU):

```bash
entractl groups -f '(cn=ST*)' -n 10 -s name,description,distinguishedName -o json
entractl groups -f '(cn=SR*)' -n 10 -s name,description,distinguishedName -o json
entractl groups -f '(cn=ST-*)' -c          # how many ST groups
entractl groups -f '(cn=SR-*)' -c          # how many SR groups
```

Then use the exact prefix (`ST-*`, `ST_*`...). If both families live in dedicated OUs, a base is also precise: `entractl ldap '(objectClass=group)' -q base=OU=Taches,OU=Groupes,DC=corp,DC=example,DC=com -s name`.

### From an ST group down

```bash
# SR groups directly in the ST group
entractl members "ST-Paie" -f '(&(objectClass=group)(cn=SR-*))' -s name,description -o json

# SR groups at any level under the ST group
entractl members "ST-Paie" -t -a -f '(&(objectClass=group)(cn=SR-*))' -s name -o tsv -H

# Every group under the ST group, whatever its name (reveals unexpected nesting)
entractl members "ST-Paie" -t -a -f '(objectClass=group)' -s name,memberOf -o json

# People who effectively get the ST group, through any SR
entractl members "ST-Paie" -t -a -f '(objectCategory=person)' -s sAMAccountName,displayName -o json

# Size of each SR group in the ST group (people at any level)
entractl members "ST-Paie" -f '(&(objectClass=group)(cn=SR-*))' -a -s distinguishedName -o tsv -H |
  while IFS= read -r dn; do
    printf '%s\t%s\n' "$(entractl members "$dn" -t -f '(objectCategory=person)' -c)" "${dn%%,*}"
  done
```

### From an SR group up

```bash
# ST groups that directly contain the SR group (memberOf of the SR group)
entractl group "SR-Paie-Lecture" -o json | jq -r '.memberOf[]? | select(startswith("CN=ST-"))'

# ST groups that contain the SR group at any level
esc() { sed -e 's/\\/\\5c/g' -e 's/(/\\28/g' -e 's/)/\\29/g' -e 's/\*/\\2a/g'; }
S=$(entractl group "SR-Paie-Lecture" -s distinguishedName -o tsv -H | esc)
entractl ldap "(&(objectClass=group)(cn=ST-*)(member:1.2.840.113556.1.4.1941:=$S))" -s name,description

# Members of the SR group (who gets those ST groups through it)
entractl members "SR-Paie-Lecture" -t -a -f '(objectCategory=person)' -s sAMAccountName,displayName -o json
```

### For a user

```bash
# ST groups the user effectively has (any path)
entractl memberof jtremblay -t -a -f '(cn=ST-*)' -s name,description -o json

# SR groups the user is directly in
entractl memberof jtremblay -a -f '(cn=SR-*)' -s name -o tsv -H

# Which SR leads to which ST (direct SR → ST links)
entractl memberof jtremblay -a -f '(cn=SR-*)' -s name,memberOf -o json |
  jq -r '.[] | .name as $sr | (.memberOf // [])[] | select(startswith("CN=ST-")) | "\($sr) -> \(split(",")[0] | ltrimstr("CN="))"'
```

For the path to one specific ST group, including deeper nesting, use the query in [section 3](#3-membership-tests-and-the-path-behind-an-access).

### Whole SR → ST map

```bash
# One line per link: SR group <TAB> ST group (direct nesting)
entractl groups -f '(cn=SR-*)' -a -s name,memberOf -o json |
  jq -r '.[] | .name as $sr | (.memberOf // [])[] | select(startswith("CN=ST-")) | [$sr, (split(",")[0] | ltrimstr("CN="))] | @tsv'

# Number of SR groups in each ST group
entractl groups -f '(cn=SR-*)' -a -s name,memberOf -o json |
  jq -r '[.[] | (.memberOf // [])[] | select(startswith("CN=ST-")) | split(",")[0] | ltrimstr("CN=")] | group_by(.) | map("\(length)\t\(.[0])") | .[]' | sort -rn
```

`split(",")[0]` extracts the CN; it is enough for group names, which rarely contain an escaped comma.

### SR/ST audits

```bash
# Accounts placed directly in an ST group, bypassing SR groups
entractl members "ST-Paie" -f '(objectCategory=person)' -s sAMAccountName,displayName -o json

# Every ST group that has people as direct members
entractl groups -f '(cn=ST-*)' -a -s distinguishedName -o tsv -H |
  while IFS= read -r dn; do
    n=$(entractl members "$dn" -f '(objectCategory=person)' -c)
    [ "$n" -gt 0 ] && printf '%s\t%s\n' "$n" "${dn%%,*}"
  done

# SR groups nested in no group (giving no ST access)
entractl groups -f '(&(cn=SR-*)(!(memberOf=*)))' -a -s name,description -o json

# ST groups with no member at all
entractl groups -f '(&(cn=ST-*)(!(member=*)))' -a -s name -o json

# SR groups with no member at all
entractl groups -f '(&(cn=SR-*)(!(member=*)))' -a -s name -o json

# Inverted nesting: ST groups that are members of an SR group
entractl groups -f '(&(cn=ST-*)(memberOf=*))' -a -s name,memberOf -o json |
  jq -r '.[] | .name as $st | .memberOf[] | select(startswith("CN=SR-")) | "\($st) is inside \(split(",")[0] | ltrimstr("CN="))"'

# ST groups nested in other ST groups
entractl groups -f '(&(cn=ST-*)(memberOf=*))' -a -s name,memberOf -o json |
  jq -r '.[] | .name as $st | .memberOf[] | select(startswith("CN=ST-")) | "\($st) is inside \(split(",")[0] | ltrimstr("CN="))"'

# Disabled accounts that still get an ST group
entractl members "ST-Paie" -t -a -f '(&(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=2))' -s sAMAccountName,displayName -o json
```

## 5. Parent and child groups of any group

`memberof` takes users only; for a group, use its `memberOf` attribute or a raw search.

```bash
# Direct parent groups
entractl group "SR-Paie-Lecture" -o json | jq -r '.memberOf[]?'

# All ancestor groups (every level)
esc() { sed -e 's/\\/\\5c/g' -e 's/(/\\28/g' -e 's/)/\\29/g' -e 's/\*/\\2a/g'; }
G=$(entractl group "SR-Paie-Lecture" -s distinguishedName -o tsv -H | esc)
entractl ldap "(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=$G))" -s name -a

# Direct child groups
entractl members "ST-Paie" -f '(objectClass=group)' -s name -o json

# All descendant groups (every level)
entractl members "ST-Paie" -t -a -f '(objectClass=group)' -s name,memberOf -o json

# Groups of a computer (direct / every level)
C=$(entractl device PC001 -s distinguishedName -o tsv -H | esc)
entractl ldap "(&(objectClass=group)(member=$C))" -s name
entractl ldap "(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=$C))" -s name -a
```

To draw the nesting tree under a group, walk it level by level with `members <DN> -f '(objectClass=group)' -s distinguishedName -o tsv -H`, keeping a list of visited DNs: AD allows circular nesting.

## 6. Comparing users and groups

```bash
# Groups jtremblay has that mgagnon lacks (<), and the reverse (>)
diff <(entractl memberof jtremblay -t -a -s name -o tsv -H | sort) \
     <(entractl memberof mgagnon   -t -a -s name -o tsv -H | sort)

# Only what mgagnon lacks ("give me the same access as Jean")
comm -23 <(entractl memberof jtremblay -a -s name -o tsv -H | sort) \
         <(entractl memberof mgagnon   -a -s name -o tsv -H | sort)
```

Compare **direct** groups (no `-t`) when preparing an access request: those are the groups to add; the nested ones follow.

```bash
# People in group A but not in group B
comm -23 <(entractl members "ST-Paie" -t -a -f '(objectCategory=person)' -s sAMAccountName -o tsv -H | sort) \
         <(entractl members "ST-RH"   -t -a -f '(objectCategory=person)' -s sAMAccountName -o tsv -H | sort)

# People in both groups
comm -12 <(entractl members "ST-Paie" -t -a -f '(objectCategory=person)' -s sAMAccountName -o tsv -H | sort) \
         <(entractl members "ST-RH"   -t -a -f '(objectCategory=person)' -s sAMAccountName -o tsv -H | sort)

# People in both groups, in one LDAP query
esc() { sed -e 's/\\/\\5c/g' -e 's/(/\\28/g' -e 's/)/\\29/g' -e 's/\*/\\2a/g'; }
A=$(entractl group "ST-Paie" -s distinguishedName -o tsv -H | esc)
B=$(entractl group "ST-RH" -s distinguishedName -o tsv -H | esc)
entractl ldap "(&(objectCategory=person)(memberOf:1.2.840.113556.1.4.1941:=$A)(memberOf:1.2.840.113556.1.4.1941:=$B))" -s sAMAccountName,displayName -a
```

## 7. Teams and managers

```bash
# Manager, and the whole chain up to the top
entractl manager jtremblay -o json
entractl manager jtremblay --chain -o json

# Direct reports
entractl reports mgagnon -s sAMAccountName,displayName,title -o json

# Everyone whose manager is mgagnon, enabled only (raw search)
esc() { sed -e 's/\\/\\5c/g' -e 's/(/\\28/g' -e 's/)/\\29/g' -e 's/\*/\\2a/g'; }
M=$(entractl user mgagnon -s distinguishedName -o tsv -H | esc)
entractl ldap "(&(objectCategory=person)(manager=$M)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" -s sAMAccountName,title

# Most common direct groups in a team (what a newcomer usually needs)
entractl reports mgagnon -f '(objectCategory=person)' -s sAMAccountName -o tsv -H |
  while IFS= read -r u; do entractl memberof "$u" -a -s name -o tsv -H; done |
  sort | uniq -c | sort -rn | head -20

# ST groups of each team member
entractl reports mgagnon -f '(objectCategory=person)' -s sAMAccountName -o tsv -H |
  while IFS= read -r u; do
    printf '%s\t%s\n' "$u" "$(entractl memberof "$u" -t -a -f '(cn=ST-*)' -s name -o tsv -H | paste -sd, -)"
  done
```

## 8. Group audits

```bash
# Detail of a group: type, scope, direct and nested member counts, managedBy
entractl group "ST-Paie"

# Groups whose name or description contains a word
entractl groups paie -s name,description -o json
entractl groups -f '(description=*paie*)' -s name,description -o json

# Empty groups
entractl groups -f '(!(member=*))' -a -s name -c

# Groups without owner (managedBy)
entractl groups -f '(!(managedBy=*))' -c

# Security groups by scope
entractl groups -f '(groupType:1.2.840.113556.1.4.803:=2147483650)' -c   # security, global
entractl groups -f '(groupType:1.2.840.113556.1.4.803:=2147483652)' -c   # security, domain local
entractl groups -f '(groupType:1.2.840.113556.1.4.803:=2147483656)' -c   # security, universal

# Protected / privileged groups (adminCount=1) and their members
entractl groups -f '(adminCount=1)' -s name -o json
entractl members "Domain Admins" -t -s sAMAccountName,displayName,userAccountControl -o json   # JSON adds "enabled"

# Groups created or changed recently (GeneralizedTime)
entractl groups -f "(whenCreated>=$(date -u -d '30 days ago' +%Y%m%d%H%M%S).0Z)" -s name,whenCreated --orderby 'whenCreated desc' -o json
entractl groups -f "(&(cn=ST-*)(whenChanged>=$(date -u -d '7 days ago' +%Y%m%d%H%M%S).0Z))" -s name,whenChanged -o json

# Groups in an OU (direct children only)
entractl ldap '(objectClass=group)' -q base=OU=Groupes,DC=corp,DC=example,DC=com -q scope=one -s name -a
```

`whenChanged` changes on any modification, including membership: it shows activity, not who changed what (that is in the domain controllers' security logs, not in LDAP).

## 9. Account audits

```bash
# Disabled / enabled accounts (count first)
entractl users -f '(userAccountControl:1.2.840.113556.1.4.803:=2)' -c
entractl users -f '(&(department=Finances)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' -n 20 -s sAMAccountName,displayName -o json

# Locked out (approximate: lockoutTime stays set until the next logon) / precise state of one account
entractl users -f '(lockoutTime>=1)' -s sAMAccountName,lockoutTime -o json
entractl user jtremblay -o json | jq '{enabled, lockedOut, passwordExpired, pwdLastSet, lastLogonTimestamp}'

# Password never expires
entractl users -f '(userAccountControl:1.2.840.113556.1.4.803:=65536)' -s sAMAccountName -o json

# Never logged on
entractl users -f '(&(!(lastLogonTimestamp=*))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))' -s sAMAccountName,whenCreated -o json

# Inactive for 90 days (lastLogonTimestamp is a FILETIME, replicated with up to 14 days of delay)
ft=$(( ($(date -d '90 days ago' +%s) + 11644473600) * 10000000 ))
entractl users -f "(&(lastLogonTimestamp<=$ft)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" -s sAMAccountName,lastLogonTimestamp -c

# Accounts expiring in the next 30 days (0 and 9223372036854775807 mean "never")
now=$(( ($(date +%s) + 11644473600) * 10000000 ))
end=$(( ($(date -d '30 days' +%s) + 11644473600) * 10000000 ))
entractl users -f "(&(accountExpires>=$now)(accountExpires<=$end))" -s sAMAccountName,accountExpires -o json

# Created in the last 30 days
entractl users -f "(whenCreated>=$(date -u -d '30 days ago' +%Y%m%d%H%M%S).0Z)" -s sAMAccountName,displayName,whenCreated --orderby 'whenCreated desc' -o json

# By employee id, mail domain, title
entractl users -f '(employeeID=12345)' -o json
entractl users -f '(mail=*@contoso.com)' -c
entractl users -f '(title=Directeur*)' -s sAMAccountName,title,department -o json

# Service accounts (with an SPN)
entractl ldap '(&(objectCategory=person)(servicePrincipalName=*))' -s sAMAccountName,servicePrincipalName -a
```

## 10. OUs, owners and computers

```bash
# OUs directly under the domain root, then under one OU
entractl ldap '(objectClass=organizationalUnit)' -q scope=one -s name,description
entractl ldap '(objectClass=organizationalUnit)' -q base=OU=Utilisateurs,DC=corp,DC=example,DC=com -q scope=one -s name

# Users in an OU (and its sub-OUs)
entractl ldap '(&(objectCategory=person)(objectClass=user))' -q base=OU=Finances,OU=Utilisateurs,DC=corp,DC=example,DC=com -s sAMAccountName,displayName -c

# Where an object lives: the DN gives its OU
entractl user jtremblay -s distinguishedName -o tsv -H

# Owner of a group / computer, and every group a person manages
entractl owners "ST-Paie" -o json
entractl owners device PC001 -o json
esc() { sed -e 's/\\/\\5c/g' -e 's/(/\\28/g' -e 's/)/\\29/g' -e 's/\*/\\2a/g'; }
U=$(entractl user jtremblay -s distinguishedName -o tsv -H | esc)
entractl ldap "(&(objectClass=group)(managedBy=$U))" -s name,description -a

# Computers: by name, OS, inactivity
entractl device PC001 -o json
entractl devices -f '(operatingSystem=*Server*)' -s name,operatingSystem,operatingSystemVersion -o json
entractl devices -f '(operatingSystem=Windows 10*)' -c
ft=$(( ($(date -d '90 days ago' +%s) + 11644473600) * 10000000 ))
entractl devices -f "(lastLogonTimestamp<=$ft)" -s name,lastLogonTimestamp -c
```

## 11. Performance tips

- Count before listing (`-c`), then sample (`-n 20`), and use `-a` only for completeness.
- Always pass `-s` with the attributes you need; without it, `ldap` returns every attribute.
- `-t` and the in-chain rule are computed by the domain controller in one request, but they are costlier than direct lookups on very large groups: use direct membership when it answers the question.
- Combine conditions in one `-f` rather than filtering a large list with `jq`.
- Loops (`while read`) run one search per line: keep them on small lists (a team, the SR groups of one ST).
- `--debug` shows each LDAP search and its duration.
