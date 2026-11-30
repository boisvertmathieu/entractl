# Microsoft Graph query cheatsheet for entractl

## Free-text search (positional argument)

`entractl users <text>`, `groups <text>`, `devices <text>`, `sps <text>`, `apps <text>` and `find <text>` use Graph `$search`:

- Matches the start of words: `tremb` matches "Jean Tremblay", "jean.tremblay@...".
- Users: searched on `displayName`, `mail`, `userPrincipalName`. Groups: `displayName`, `description`, `mail`. Others: `displayName`.
- If the tenant rejects `$search`, entractl falls back to `startswith()` on the same properties (start of the whole value only).

## `-f` / `--filter` (OData `$filter`)

entractl sends `ConsistencyLevel: eventual` and `$count=true` with every filter, so advanced operators work (`ne`, `not`, `endsWith`, `in`, counting).

Strings use single quotes; double a quote inside a value: `'O''Brien'`.

| Goal | Filter |
|---|---|
| Guests | `userType eq 'Guest'` |
| Disabled accounts | `accountEnabled eq false` |
| Department / title | `department eq 'Finance'`, `startswith(jobTitle,'Director')` |
| Domain | `endsWith(mail,'@contoso.com')` |
| Several values | `department in ('Finance','HR')` |
| Synced from on-premises AD | `onPremisesSyncEnabled eq true` |
| Cloud-only | `onPremisesSyncEnabled ne true` |
| Created after a date | `createdDateTime ge 2026-01-01T00:00:00Z` |
| Employee id | `employeeId eq '12345'` |
| Has a given proxy address | `proxyAddresses/any(p:p eq 'smtp:jean@contoso.com')` |
| Licensed users | `assignedLicenses/$count ne 0` |
| Security groups | `securityEnabled eq true and mailEnabled eq false` |
| Microsoft 365 groups | `groupTypes/any(t:t eq 'Unified')` |
| Dynamic groups | `groupTypes/any(t:t eq 'DynamicMembership')` |
| Role-assignable groups | `isAssignableToRole eq true` |
| Windows devices | `operatingSystem eq 'Windows'` |
| Non-compliant devices | `isCompliant eq false` |
| Stale devices | `approximateLastSignInDateTime le 2026-01-01T00:00:00Z` |
| Apps by appId | `appId eq '00000000-0000-0000-0000-000000000000'` |

Sorting: `--orderby displayName` (add `desc` for descending). Some properties cannot be sorted together with `$search`.

## Properties worth selecting (`-s`)

- User: `id,displayName,givenName,surname,userPrincipalName,mail,jobTitle,department,companyName,officeLocation,employeeId,employeeType,mobilePhone,businessPhones,city,country,usageLocation,userType,accountEnabled,createdDateTime,onPremisesSamAccountName,onPremisesSyncEnabled,proxyAddresses`
- Group: `id,displayName,description,mail,groupTypes,securityEnabled,mailEnabled,visibility,membershipRule,isAssignableToRole,onPremisesSyncEnabled,createdDateTime`
- Device: `id,deviceId,displayName,operatingSystem,operatingSystemVersion,trustType,isCompliant,isManaged,accountEnabled,approximateLastSignInDateTime,registrationDateTime`
- Service principal: `id,appId,displayName,servicePrincipalType,accountEnabled,appRoleAssignmentRequired,appOwnerOrganizationId`
- Application: `id,appId,displayName,signInAudience,createdDateTime,passwordCredentials,keyCredentials`

## Handy `entractl get` paths

All are GET; add `-a` to follow paging, `-n N` to cap, `-o table` for a quick look.

| Purpose | Path |
|---|---|
| My profile | `/me` |
| Objects I own | `/me/ownedObjects` |
| A user's licenses | `/users/<upn>/licenseDetails` |
| A user's app role assignments | `/users/<upn>/appRoleAssignments` |
| Who has access to an enterprise app | `/servicePrincipals/<id>/appRoleAssignedTo` |
| Group's nested parent groups | `/groups/<id>/transitiveMemberOf` |
| Tenant info and verified domains | `/organization` |
| Domains | `/domains` |
| Subscribed licenses (SKUs) | `/subscribedSkus` |
| Role definitions (built-in and custom) | `/roleManagement/directory/roleDefinitions` |
| Role assignments for a principal | `/roleManagement/directory/roleAssignments` with `-f "principalId eq '<id>'"` |
| Administrative units | `/directory/administrativeUnits` |
| Deleted users (recycle bin) | `/directory/deletedItems/microsoft.graph.user` |
| Sign-in logs (needs AuditLog permission) | `/auditLogs/signIns` with `-n 20` |
| Directory audit logs (needs AuditLog permission) | `/auditLogs/directoryAudits` with `-n 20` |

Graph property and endpoint reference: https://learn.microsoft.com/graph/api/overview
