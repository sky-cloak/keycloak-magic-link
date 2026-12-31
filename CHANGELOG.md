# Changelog

All notable changes to this project are documented here. The format loosely follows
[Keep a Changelog](https://keepachangelog.com/), and the project adheres to the versioning policy
in [VERSIONING.md](./VERSIONING.md).

## [Unreleased]

## [0.4.0] - 2026-12-02

### Upgrade note

On Keycloak 26.8 and later, Mode B callers must request the admin API audience, or issue and revoke
are refused with `401`. Give the calling client the `kc-admin-api` client scope (see
[the README](./README.md#admin-api-audience-keycloak-268-and-later)). Keycloak 25 and 26.0 through
26.6 are unaffected, and so is a 26.8 server with `admin.audienceCheckEnabled` turned off.

### Changed

- **Mode B issue and revoke apply the server's admin audience check.** Keycloak 26.8 accepts an
  admin API token only when it carries the `kc-admin-api` scope and the realm's admin API audience,
  unless `admin.audienceCheckEnabled` is off. `POST /realms/{realm}/skycloak-magic-link` and
  `DELETE /realms/{realm}/skycloak-magic-link/{id}` now require the same, on top of the issue role,
  and refuse a token without it with `401` and a JSON error naming the missing audience. A refused
  call mints, sends, revokes and records nothing. The check follows the server's own setting; there
  is no separate switch. See `docs/adr/0005-admin-api-audience-follows-the-server.md`.

### Testing

- CI matrix restores Keycloak 26.6.3 beside 26.8.2, and the Mode B integration test covers refused,
  accepted, and check-off cases on 26.8.2.

## [0.3.1] - 2026-12-02

### Security

- The default build target is now Keycloak 26.8.2, and CI tests against 26.8.2 in place of 26.6.3.
  Keycloak jars are `provided` scope, so this does not change what the extension ships; it moves the
  compile-time Keycloak version past published Keycloak advisories. Patch your Keycloak server to
  pick up the actual fixes.

### Changed

- Keycloak 26.8 stopped saving `EXECUTE_ACTION_TOKEN` events by default. On a realm that keeps the
  default saved types, the extension now stores its magic-link success event itself, so a Mode A
  sign-in stays auditable. A realm with its own saved-types list is left as configured.
- The demo `docker-compose.yml` runs Keycloak 26.8.2.

### Fixed

- The health endpoint reports the running version. The 0.3.0 release reported `0.2.1`.

## [0.3.0] - 2026-06-20

Breaking release. Magic-link is now a Keycloak login-flow authenticator plus an admin-authenticated
issuance API, built on Keycloak action tokens; the previous unauthenticated `POST /request` endpoint
is removed.

### Added
- **Login-flow authenticator (Mode A).** A standalone passwordless email step ("Magic Link
  (Skycloak)") for the browser flow: the user enters their email on the Keycloak login page, gets a
  link, and clicking it in the same browser completes the original authorization request with a
  PKCE-bound code. Same-device is enforced by default via a `SKYCLOAK_MAGIC_DEVICE` cookie. Per-flow
  `AuthenticatorConfig` tunes lifespan, same-device, auto-create-user, and rate limits.
- **Admin issuance API (Mode B).** `POST /realms/{realm}/skycloak-magic-link` mints a link for a user
  (requires the realm-management role `manage-users`, overridable per realm via the
  `skycloak-magic-link-issue-role` attribute); it emails the link, or returns it when `send=false`.
  `DELETE /realms/{realm}/skycloak-magic-link/{id}` revokes a pending link.
- **Scanner-safe consume.** Under same-device the consume is single-step and scanner-safe by
  construction (the device-cookie check precedes the single-use burn). Admin-issued and any-device
  links carry no cookie, so they use a two-step confirm page (GET shows it without burning, POST
  completes), which email security scanners that follow GET links cannot trip.
- A successful sign-in sets `emailVerified=true` (clicking a link proves control of the address).
- **Native audit events.** Issue and revoke emit Keycloak admin events; consume emits `LOGIN` and
  `LOGIN_ERROR` user events. No event carries the link or token.
- **Themed email.** The magic-link email renders from FreeMarker theme-resources
  (`skycloak-magic-link-email.ftl`, html + text, i18n), overridable per realm, with a built-in fallback.

### Changed
- Authenticator configuration is per-flow (`AuthenticatorConfig`), not server-global SPI flags.
- Keycloak 24 is no longer supported; the CI matrix is now 25.0.6, 26.0.7, and the current 26.6.x.

### Removed
- **The unauthenticated `POST /request` endpoint** and the `GET /consume` opaque-token endpoint.
  Self-service is now the authenticator; programmatic issuance is the admin API.
- The realm-resource id and path moved from `magic-link` to `skycloak-magic-link` (avoids colliding
  with other magic-link extensions and namespaces our ids).
- The global SPI configuration flags (`--spi-realm-restapi-extension-magic-link-*`).

## [0.2.1]

### Fixed
- **Per-email rate-limit bypass via email casing.** The `POST /request` per-email window keyed on
  the submitted email verbatim, but Keycloak resolves users case-insensitively, so varying the
  casing or whitespace of one address (`Victim@Example.com`, `VICTIM@EXAMPLE.COM`, ...) minted a
  fresh window per variant and let an attacker amplify magic-link mail to a victim past the
  configured limit. The email is now normalized once (lower-case with `Locale.ROOT` + trim) and the
  same normalized value is used for both the rate-limit key and the user lookup, collapsing every
  variant onto a single window.

## [0.2.0]

### Added
- **Cluster-wide token store.** Magic-link tokens are now stored in Keycloak's
  `SingleUseObjectProvider` (Infinispan), the same mechanism Keycloak uses for its own action
  tokens, replacing the previous per-node in-memory map. A link issued on one replica is now
  consumable on any other, and tokens survive a rolling restart. The atomic `remove` on consume
  provides cluster-wide single-use semantics.
- **`POST /request` rate limiting.** A sliding 60-second window limits requests per client IP
  (default 5/min) and per submitted email (default 3/min), also backed by the cluster-wide store.
  Breaches return `429 Too Many Requests` with a `Retry-After` header. The limit is evaluated
  before any user lookup and keys the email window on the submitted email hash, so a `429` is
  indistinguishable for existing and non-existing accounts and never sends an email. New options:
  `requests-per-minute-per-ip` and `requests-per-minute-per-email`.

### Changed
- `GET /health` now reports `tokenStore`, `requestsPerMinutePerIp`, and
  `requestsPerMinutePerEmail`. The per-node `tokensPending` / `totalIssued` / `totalConsumed`
  counters are removed: the cluster-wide store does not expose live counts.

### Fixed
- Configuration flag prefix corrected to `--spi-realm-restapi-extension-magic-link-...` (the SPI
  is named `realm-restapi-extension`). The previously documented `realm-restapi-provider` prefix
  never took effect.

### Notes
- Cold-restart caveat: in a single-node `start-dev` the Infinispan cache is in-heap, so a full
  cold restart of a lone node clears in-flight links, the same as Keycloak's action tokens. This
  is not durability loss across a cluster or a rolling restart.

## [0.1.0]

MVP. REST-driven passwordless email magic-link sign-in for Keycloak:

- `POST /request` issues a single-use, time-bound token and emails the consume link via the
  realm's SMTP configuration; always returns `202` (no account enumeration).
- `GET /consume` validates the token and completes the standard OIDC authorization-code flow,
  redirecting to the client's registered redirect URI.
- `GET /health` exposes liveness and configuration.
- Tokens are 32 bytes of entropy, stored hashed, single-use, with a configurable lifespan.
- Builds and integration-tests against Keycloak 24, 25, and 26.
