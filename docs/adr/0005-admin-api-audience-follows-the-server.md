---
status: accepted
---

# Issue and revoke require the admin API audience when the server does

Keycloak 26.8 added the `kc-admin-api` client scope. Unless the server option
`admin.audienceCheckEnabled` is turned off, its admin REST API accepts a token only when it
carries that scope and the realm's admin API base URL (`<base>/admin/realms/<realm>`) as an
audience. Issuing a magic link is account-takeover-equivalent (see 0002), so the issue and
revoke endpoints must not be looser than the admin API beside them: before this change a
token holding the issue role was enough, with or without the audience.

Issue and revoke now apply the same check. When it is on, a token without the scope and the
audience is refused with `401` and a JSON error that names the missing audience, the status
Keycloak's own admin API returns for the same token. The check runs after the token is
authenticated and before the role check, as in the admin API, and before anything is minted,
sent or recorded, so a refused call sends no email, stores no link and emits no admin event.
It is required on top of the issue role, including a role set through the
`skycloak-magic-link-issue-role` realm attribute.

The check follows the server and has no switch of its own. It applies only where the server has
it: the presence of Keycloak's admin audience mapper tells 26.8 and later from older versions
(25 and 26.0 through 26.6 have no such scope and behave as before), and the server's own
`audienceCheckEnabled` option, on by default, decides whether it is on. One JAR therefore
serves every supported Keycloak version, and an operator who turns the server option off turns
it off here too. A separate extension option would let the two drift apart, and a wrong
default either way leaves the gap open or locks out older servers.

A dedicated magic-link audience is a possible later feature; it is not part of this decision.

Consequence: after upgrading the extension on Keycloak 26.8 or later, callers of issue and
revoke must request the admin API audience (give the calling client the `kc-admin-api` scope)
or they are refused.
