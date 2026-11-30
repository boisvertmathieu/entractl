# On-premises Active Directory (LDAP backend) cheatsheet for entractl

Applies when `entractl whoami -o json` shows `"backend": "ldap (on-premises Active Directory)"`, or when a command carries `--ldap`. Nothing goes through Azure: entractl queries the domain controllers directly, like AD Explorer or `Get-ADUser`.

## Identifying objects

`user`, `group`, `device`, `members`, `memberof`, `manager`, `reports` and `owners` accept:

- a login: `jtremblay` or `CORP\jtremblay`;
- a UPN or mail: `jean.tremblay@corp.example.com`;
- a distinguished name: `CN=Tremblay\, Jean,OU=Staff,DC=corp,DC=example,DC=com`;
- an `objectGUID` or `objectSid` (`S-1-5-21-...`);
- a name. An exact `sAMAccountName`, `name` or `displayName` is tried first, then AD ambiguous name resolution (`anr`: prefixes of first name, last name, login, mail, so "jean tremb" works), then substrings.

Once known, prefer the login or the `distinguishedName`: they never match more than one object.

## `-f` / `--filter` (LDAP filter, RFC 4515)

Parentheses are optional for a single condition (`-f department=Finance`). Combine with `&`, `|`, `!`. Escape `*` `(` `)` `\` in values as `\2a` `\28` `\29` `\5c`.

| Goal | Filter |
|---|---|
| Department / title | `(department=Finance)`, `(title=Director*)` |
| Disabled accounts | `(userAccountControl:1.2.840.113556.1.4.803:=2)` |
| Enabled accounts | `(!(userAccountControl:1.2.840.113556.1.4.803:=2))` |
| Password never expires | `(userAccountControl:1.2.840.113556.1.4.803:=65536)` |
| Locked out (approximate) | `(lockoutTime>=1)` |
| Never logged on | `(!(lastLogonTimestamp=*))` |
| Mail domain | `(mail=*@contoso.com)` |
| Employee id | `(employeeID=12345)` |
| In an OU | use `entractl ldap ... -q base=OU=Finance,DC=corp,DC=example,DC=com` |
| Privileged accounts and groups | `(adminCount=1)` |
| Security groups | `(groupType:1.2.840.113556.1.4.803:=2147483648)` |
| Universal groups | `(groupType:1.2.840.113556.1.4.803:=8)` |
| Empty groups | `(!(member=*))` |
| Nested membership of X | `(memberOf:1.2.840.113556.1.4.1941:=<DN of group X>)` |
| Servers | `(operatingSystem=*Server*)` (with `devices`) |

Timestamps in filters are raw values: `whenCreated` uses GeneralizedTime (`(whenCreated>=20260101000000.0Z)`). `pwdLastSet`, `lastLogonTimestamp`, `accountExpires` and `lockoutTime` use Windows FILETIME integers. In the output, entractl converts all of them to ISO 8601.

`lastLogonTimestamp` is replicated with a delay of up to 14 days: treat it as approximate.

## Attribute names (`-s`, JSON keys)

| Meaning | AD attribute | Graph equivalent |
|---|---|---|
| Login | `sAMAccountName` | `onPremisesSamAccountName` |
| UPN | `userPrincipalName` | `userPrincipalName` |
| Name | `displayName`, `givenName`, `sn`, `cn`/`name` | `displayName`, `givenName`, `surname` |
| Job title | `title` | `jobTitle` |
| Department, company | `department`, `company` | same |
| Office | `physicalDeliveryOfficeName` | `officeLocation` |
| Phones | `telephoneNumber`, `mobile` | `businessPhones`, `mobilePhone` |
| City, country | `l`, `co` (`c` = ISO code) | `city`, `country` |
| Employee id | `employeeID` | `employeeId` |
| Manager | `manager` (DN) | `manager` |
| Group memberships | `memberOf` (direct, DNs) | `memberOf` |
| Group members | `member` (DNs; capped at 1500 per read, so use `members`) | `members` |
| Owner of a group or computer | `managedBy` | `owners` |
| Unique id | `objectGUID`, `objectSid`, `distinguishedName` | `id`, `securityIdentifier` |

Derived JSON fields added by entractl: `objectType` (`user`, `group`, `computer`, `contact`...), `enabled`, `lockedOut` and `passwordExpired` (detail view), `groupCategory` (`Security`/`Distribution`) and `groupScope` (`Global`/`DomainLocal`/`Universal`).

## Raw searches

```bash
entractl ldap "(&(objectCategory=person)(objectClass=user)(department=Finance))" -s sAMAccountName,title -n 20
entractl ldap "(objectClass=organizationalUnit)" -q base=DC=corp,DC=example,DC=com -q scope=one -s name
entractl ldap "(objectClass=*)" -q base="CN=Jean Tremblay,OU=Staff,DC=corp,DC=example,DC=com" -q scope=base
entractl ldap "(servicePrincipalName=*)" -c
```

Without `-s`, all attributes are returned: add `-s` to keep the output small.
