# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

Each module is tagged separately and the versions move together: `v2.5.0`
for the core module, and `oidc/v2.5.0`, `paseto/v2.5.0`, `pgstore/v2.5.0`,
`redisstore/v2.5.0`, `prometheus/v2.5.0` and `webauthn/v2.5.0` for the
sub-modules.

## [Unreleased]

## [2.5.0] — 2026-11-29

Cryptographic hardening from a review of iam's cryptography
([docs/crypto.md](docs/crypto.md)). Every long-lived key can now be rotated,
and a signing key can be revoked by ID
([#39](https://github.com/kararnab/iam/issues/39)). Passkeys get an algorithm
policy, so RSA (or any algorithm) can be turned off
([#41](https://github.com/kararnab/iam/issues/41)). Recovery codes are longer
and, with `MFA.Keys`, keyed ([#42](https://github.com/kararnab/iam/issues/42)).
Everything is additive: with only the existing `Key` fields set and
`webauthn.Config.Algorithms` empty, behaviour and stored formats are the
same as in v2.4.0. Once `Keys` is set, values are sealed (and recovery
codes hashed) in formats v2.4.0 cannot read, so roll back only before then.
No schema changes. The sub-modules require core `v2.5.0`.

### Added

- Package `keyring`: seals small values under rotatable keys with IDs.
  `Keys[0]` seals and every key opens. Values name their key (a version
  byte plus the ID). Values sealed before keyrings, with no prefix, open
  with the legacy single key. Derivation and cipher are unchanged:
  HMAC-SHA256(key, label), then AES-256-GCM.
- `MFAConfig.Keys` for the key that seals TOTP secrets and login
  challenges. A factor moves to the active key after its next accepted
  code, or at once with the new `iam.MFAKeys.ResealTOTP`, which is also on
  `iam.Services`. Resealing uses the new optional store interface
  `mfa.SecretResealer`, an atomic swap of the secret alone (implemented by
  `memstore.MFA` and `pgstore.MFA`, and checked by `storetest.MFA`). A
  whole-factor `PutTOTP` could undo a concurrent step advance or bring back
  a used recovery code, so it is never used for this. New error
  `iam.ErrMFAResealUnsupported`.
- Stronger MFA recovery codes ([#42](https://github.com/kararnab/iam/issues/42)).
  New codes carry 80 random bits (`xxxx-xxxx-xxxx-xxxx`, was 50). With
  `MFA.Keys` set they are stored as an HMAC under the active MFA key,
  tagged with its ID (`keyring.Ring.Tag`), so a database copy alone can't be
  brute-forced. With only the legacy `MFA.Key`, they are stored as the
  unkeyed v2.4.0 hash. Codes from v2.4.0 keep working. New
  `MFAKeys.RecoveryCodesUnderOldKeys` counts codes a key removal would
  break; `mfa.GenerateRecoveryCodes`, `mfa.NormalizeRecoveryCode` and
  `mfa.MaxRecoveryCodeLen`. `mfa.NewRecoveryCodes` is deprecated.
- `httpauth.CSRFConfig.Keys`: `Keys[0]` issues CSRF tokens and every key is
  accepted.
- `oidc.CodeFlowConfig.Keys` and `webauthn.Config.Keys` for the flow cookie
  and the ceremony state.
- `keys.MemoryProvider.Revoke(id)` removes one old signing key at once (new
  error `keys.ErrUnknownKey`). The active key can't be revoked: rotate
  first.
- `keys.Key.NotAfter` retires a key at a set time: it stops issuing and
  verifying, and `PublicJWKS` leaves it out, even while the provider still
  holds it. The JWT and PASETO issuers and verifiers honour it.
- `jwt.RemoteKeysConfig.MaxStale`: past it, with every fetch failing,
  `RemoteKeys` trusts no key until a fetch succeeds. Blocking the fetch can
  then no longer keep a withdrawn key alive. Zero keeps today's behaviour.
- `webauthn.Config.Algorithms`: the credential algorithms accepted, most
  preferred first ([#41](https://github.com/kararnab/iam/issues/41)).
  Registration offers only these, and at login a stored credential with
  any other algorithm is refused before its signature is checked. The
  error wraps `provider.ErrInvalidCredentials` and the new
  `webauthn.ErrAlgorithmNotAllowed`. Empty keeps go-webauthn's default list
  (RSA included), as before.
- `webauthn.Algorithm` with constants (ES256 … RS512, ML-DSA-44/65/87),
  `RecommendedAlgorithms` (EdDSA and ES256, with ML-DSA first on Go 1.27+),
  `SupportedAlgorithms`, `CredentialAlgorithm(cred)` and
  `Provider.AlgorithmAllowed`, to find credentials a narrower policy would
  refuse.
- `docs/crypto.md`: every primitive iam uses, where it is used and how its
  key rotates, plus post-quantum notes
  ([#43](https://github.com/kararnab/iam/issues/43)).
- Tests: `TestCoreCryptoImports` (the core imports no RSA, ECDSA or legacy
  primitives, and SHA-1 only for TOTP), and JWT algorithm-confusion and
  header-key-injection tables covering every signing algorithm an attacker
  could use against HS256 and EdDSA keys.

### Changed

- The `MFA.Key`, `CSRFConfig.Key`, `CodeFlowConfig.Key` and
  `webauthn.Config.Key` fields are now the legacy key: still accepted, and
  still the sealing key when `Keys` is empty.
- CI pins govulncheck (v1.10.0) instead of `@latest`.

## [2.4.0] — 2026-11-16

Fixes for gaps found while integrating iam into CodeAtlas, where the
application had to copy iam's internal throttle keys or write SQL against
iam's tables. Everything is additive or opt-in; no existing method or
interface changes. `pgstore` adds migration 0005 (`iam_rate_limits`) in
both the full and the session set. The sub-modules require core `v2.4.0`.

### Added

- `iam.Passwords` (`ChangePassword`), implemented by the Service from `New`:
  a signed-in subject changes their password. The current password is
  checked under the login throttles and keys, so the change form and the
  sign-in form share one budget; a rejected new password costs no attempt;
  other sessions and outstanding reset tokens are revoked. New error
  `iam.ErrPasswordsNotConfigured`, audit event `password_changed`, metrics
  `password_changed` and `password_change_failure`
  ([#31](https://github.com/kararnab/iam/issues/31)).
- `iam.RecoveryConfig.AllowReset`: an application rule (such as a
  per-account cap on reset emails) asked just before `StartPasswordReset`
  issues a token. Declining answers `(nil, nil)` with the throttles counted
  exactly as for an unknown login; the audit reason is `declined`
  ([#32](https://github.com/kararnab/iam/issues/32)).
- `iam.InviteAdmin` (`ListPendingInvites`, `RevokePendingInvite`,
  `ReplaceInvite`) and the optional store interface `invite.Manager`
  (`ListUsable`, `DeleteUsable`, `Replace`), implemented by
  `memstore.Invites` and `pgstore.Invites`, with the conformance suite
  `storetest.InviteManager`. New error `iam.ErrInvitesNotManaged`, audit
  event `invite_revoked`
  ([#33](https://github.com/kararnab/iam/issues/33)).
- `pgstore.Limiter`: a shared `ratelimit.Limiter` on PostgreSQL (table
  `iam_rate_limits`, migration 0005), with `PurgeExpired`, for
  multi-instance deployments without Redis. The conformance suite
  `storetest.Limiter` states `ratelimit.Memory`'s semantics; Memory,
  `redisstore.Limiter` and `pgstore.Limiter` all pass it
  ([#34](https://github.com/kararnab/iam/issues/34)).
- `iam.NewServices` and `iam.Services`: the default implementation with
  `Recovery`, `MFA`, `Passwords` and `InviteAdmin` typed, so no type
  assertion is needed ([#36](https://github.com/kararnab/iam/issues/36)).

### Changed

- `httpauth`: when a credential check fails because the request's own
  context ended (the client went away, or a deadline passed), the error
  passed to the `ErrorHandler` also wraps `context.Canceled` or
  `context.DeadlineExceeded`. It still wraps `httpauth.ErrUnavailable`, with
  status 503, so existing handlers behave as before; handlers can now tell an
  abandoned request from a store outage
  ([#35](https://github.com/kararnab/iam/issues/35)).

## [2.3.0] — 2026-10-10

Fixes for gaps found while integrating iam into an application
([kararnab/LibraryZ#22](https://github.com/kararnab/LibraryZ/pull/22)). Everything is additive or
opt-in, except that bearer-only `httpauth` middlewares no longer reject
cross-origin requests (see Changed). The sub-modules require core
`v2.3.0`.

### Added

- `iam.Config.LoadSubjectOnAccess`: `VerifyAccessToken` loads the subject
  from the `UserStore`, so roles, attributes and `Disabled` are current on
  every bearer request instead of being the ones in the token. A subject
  that is gone or disabled makes the token invalid and revokes its session;
  a store failure is `ErrUnavailable`
  ([#26](https://github.com/kararnab/iam/issues/26)).
- `iam.SignUpRequest.Profile`, passed untouched to `CreateSubject` as
  `iam.SignupGrant.Profile`, so stores can save the sign-up form's own
  fields (display name, ...) in the write that creates the subject
  ([#24](https://github.com/kararnab/iam/issues/24)).
- `iam.SubjectDeleter` (optional, implemented by `memstore.Users` and
  `pgstore.Users`): `SignUp` deletes the subject it created when a later
  step fails ([#25](https://github.com/kararnab/iam/issues/25)).
- `session.Purger` (implemented by `pgstore.Sessions`) and
  `storetest.Purger`, a contract and conformance test for purging expired
  sessions ([#27](https://github.com/kararnab/iam/issues/27)).
  `storetest.Users` also checks `iam.SubjectDeleter` when implemented.

### Changed

- `httpauth`: a middleware that doesn't accept cookie mode no longer applies
  `http.CrossOriginProtection`. With no ambient credential the check
  protected nothing, and it rejected legitimate cross-origin single-page
  and Wasm clients unless CSRF protection was disabled outright
  ([#23](https://github.com/kararnab/iam/issues/23)). Cookie and mixed-mode
  middlewares are unchanged.
- `storetest.Users` compares roles regardless of order
  ([#28](https://github.com/kararnab/iam/issues/28)).

### Fixed

- `SignUp` no longer leaves an orphaned subject behind when linking the
  identity or starting the session fails, for stores that implement
  `iam.SubjectDeleter` ([#25](https://github.com/kararnab/iam/issues/25)).

## [2.2.0] — 2026-10-04

Every item of the v2.1 roadmap. Nothing is removed or changed
incompatibly: `iam.Service` keeps its methods (the new features are the
separate interfaces `iam.Recovery` and `iam.MFA`, implemented by the
Service from `New`), and every new feature is off until configured. The
sub-modules require core `v2.2.0`; `webauthn` is a new module.

### Added

- `pgstore.SessionMigrations` and `pgstore.MigrateSessions`: only the tables
  that do not hold pgstore's own users (`iam_sessions`, `iam_rotated_tokens`,
  `iam_invites`, and the new `iam_one_time_tokens`, `iam_mfa_totp` and
  `iam_passkeys`), for applications that implement `iam.UserStore` over
  their own tables.
  `pgstore.UserMigrations` and `pgstore.MigrateUsers` hold the user tables.
  Each partial set has its own tracker table; mixing a partial set with
  `Migrate` on one database returns `pgstore.ErrMigrationSetConflict`
  ([#8](https://github.com/kararnab/iam/issues/8)).
- **Password reset and email verification** ([#12](https://github.com/kararnab/iam/issues/12),
  [docs](docs/recovery.md)): `iam.Recovery` (`StartPasswordReset`,
  `CompletePasswordReset`, `StartEmailVerification`,
  `CompleteEmailVerification`), implemented by the Service from `New` and
  enabled by `Config.Recovery`. Reset requests reveal nothing about which
  logins exist and are throttled; completing a reset revokes every session.
  New package `onetime` (tokens and `Store`), `memstore.Tokens`,
  `pgstore.Tokens`, `storetest.Tokens`, `provider.PasswordSetter`
  (implemented by the password provider), and audit and metric events for
  both flows. The demo app has both flows, with end-to-end tests.
- **Passkeys and security keys** ([#14](https://github.com/kararnab/iam/issues/14),
  [docs](docs/passkeys.md)): new module `github.com/kararnab/iam/webauthn/v2`
  (on `go-webauthn/webauthn`), an identity provider with
  `BeginRegistration`/`FinishRegistration`, username-less
  `BeginLogin` + `Service.Login`, `Credentials` and `RemoveCredential`.
  Each credential is a linked identity; user verification and resident
  keys are required; cloned authenticators (counter regressions) are
  rejected; ceremony state is sealed, so no store is needed. Core package
  `passkey` (`Credential`, `Store`), `memstore.Passkeys`,
  `pgstore.Passkeys`, `storetest.Passkeys`.
- **TOTP multi-factor authentication** ([#13](https://github.com/kararnab/iam/issues/13),
  [docs](docs/mfa.md)): `iam.MFA` (`BeginTOTPEnrollment`,
  `ConfirmTOTPEnrollment`, `DisableTOTP`, `TOTPEnabled`, `CompleteMFA`,
  `VerifyMFA`, `RegenerateRecoveryCodes`), implemented by the Service from
  `New` and enabled by `Config.MFA`. With a confirmed factor, `Login`
  returns `*MFARequiredError` (a sealed challenge) instead of a session, so
  callers unaware of MFA fail closed. Codes are replay-protected and
  throttled; recovery codes are single-use and hashed; secrets are sealed
  with AES-GCM. `SessionInfo.MFA` and `httpauth.Middleware.RequireMFA` mark
  and require MFA sessions. New package `mfa` (RFC 6238, recovery codes,
  `Store`), `memstore.MFA`, `pgstore.MFA`, `storetest.MFA`, and audit and
  metric events. The demo app has enrollment, MFA login and step-up, with
  end-to-end tests.
- **OIDC authorization-code flow** ([#11](https://github.com/kararnab/iam/issues/11),
  [docs](docs/providers.md#signing-in-with-a-redirect-oidccodeflow)):
  `oidc.CodeFlow` (`NewCodeFlow`, `Start`, `Redirect`, `Callback`) with
  PKCE S256, state and nonce kept in an AES-GCM-encrypted `__Host-` cookie
  (no server-side store), an RFC 9207 issuer check, and local-path-only
  return addresses. `Callback` returns the params for `Service.Login`,
  `SignUp` or `LinkIdentity`. The `oidc` module now requires
  `golang.org/x/oauth2` directly (it was already indirect).
- **JWKS for EdDSA access tokens** ([#15](https://github.com/kararnab/iam/issues/15),
  [docs](docs/tokens.md#publishing-keys-jwks)): `jwt.PublicJWKS` and
  `jwt.JWKSHandler` publish the Ed25519 public keys of a `keys.Provider`
  (never HS256 secrets); `jwt.NewRemoteKeys` is a verification-only provider
  over a remote set, with background refresh and rate-limited fetches on
  unknown key IDs. `keys.Finder` lets a provider look keys up itself;
  `keys.Find` prefers it.
- `docs/stores.md`: using `pgstore` from a `database/sql` application (one
  pgx pool with `stdlib.OpenDBFromPool`, or a second small pool).

### Schema changes

From this release on, every entry that changes the `pgstore` schema names
the tables it touches, so applications that copy the SQL know when to act.

- `pgstore` migration 0002 adds **`iam_one_time_tokens`** (password-reset
  and verification tokens). It is in `Migrations` and in
  `SessionMigrations`; no existing table changes.
- `pgstore` migration 0003 adds **`iam_mfa_totp`** (TOTP factors). It is in
  `Migrations` and in `SessionMigrations`; no existing table changes.
- `pgstore` migration 0004 adds **`iam_passkeys`** (WebAuthn credentials).
  It is in `Migrations` and in `SessionMigrations`; no existing table
  changes.

## [2.1.0] — 2026-10-03

The sub-modules have no changes of their own; they are released together
with the core module and require core `v2.1.0`.

### Added

- `iam.ErrUnavailable`: wraps a store failure while checking a session or
  a subject, so callers can answer "try again" instead of "signed out".
  `httpauth.ErrUnavailable` wraps it.
- `storetest.UsersWith` and `storetest.UsersOptions`, for user stores that
  allow one role per subject or require a role.
- `session.Manager.Inspect`: checks a refresh token without rotating it.

### Changed

- `httpauth.Middleware.Protect` answers **503** (`ErrUnavailable` to the
  `ErrorHandler`) when a store fails while it checks a cookie or bearer
  credential. Before, the request silently became anonymous, so a signed-in
  user looked signed out during an outage. Invalid credentials are still
  anonymous.
- `ValidateSession`, `RotateSession`, `Refresh`, `Logout` and
  `VerifyAccessToken` (with `VerifySessionOnAccess`) return errors wrapping
  `ErrUnavailable` for store failures, instead of passing the raw error or
  reporting `ErrInvalidSession`.
- `storetest.Users` creates its second subject from a different identity
  and email, so stores with unique emails can run it.
- `Refresh` loads the subject **before** rotating the refresh token.
- CI lints every module with golangci-lint (`.golangci.yml`: the standard
  set plus gosec, errorlint, gocritic, bodyclose, nilerr, misspell,
  unconvert, copyloopvar; gofmt and goimports). It replaces the separate
  gofmt and staticcheck steps.
- The quickstart example sets server timeouts.
- README: replaced the Go Report Card badge (service shut down) with a
  Go version badge.

### Fixed

- `ValidateSession`, `RotateSession` and `Refresh` revoked the session when
  loading the subject failed for any reason, so a transient database error
  signed the user out. They now revoke only when the subject is gone or
  disabled.
- `RotateSession` rotated the secret before loading the subject, so a failure
  there discarded the client's only valid secret. It now checks the subject
  first.
- `Refresh` rotated the refresh token before loading the subject, so a
  transient failure there lost the new token, and the client's retry with
  the old one revoked the whole session as reuse (#7).
- pgstore: the deferred rollback in `Migrate` no longer drops its error
  unchecked.

## [2.0.0] — 2026-10-02

First release as a reusable library, extracted from the AuthSystemDemo
application (`github.com/kararnab/authdemo/pkg/iam`). Numbering starts at 2
because the repository's earlier tags (`v1.0-nodejs`, `v1.1-golang`) belong
to the demo application. Module paths therefore end in `/v2`, as Go
requires for major versions above 1.

### Added

- Importable module `github.com/kararnab/iam/v2` whose only dependency is
  `golang.org/x/crypto`. Optional modules: `oidc`, `paseto`, `pgstore`,
  `redisstore`, `prometheus`.
- Two session modes: HttpOnly cookie sessions (default) and bearer access
  tokens with rotating refresh tokens. One service can allow both.
- Refresh-token rotation with reuse detection: replaying a rotated token
  revokes the session. Optional grace window for concurrent refreshes.
- Session listing and revocation per subject, and "log out everywhere
  (else)".
- Canonical subject IDs and identity linking (`IdentityStore`,
  `Service.LinkIdentity`): one subject, many provider identities.
- `password`: argon2id hashing (PHC format, configurable, bounded
  concurrency), bcrypt verification with transparent upgrade, length policy,
  and a username/password provider.
- Invite-only sign-up with single-use, expiring, optionally email-bound
  invites, switchable to open or closed (`Service.SignUp`, `CreateInvite`,
  `RevokeInvite`).
- Login throttling per login and per IP with growing back-off, on by
  default, plus `LockoutHooks`.
- `policy.RBAC`, `policy.AnyOf`, `policy.AllOf`, `policy.Func`,
  `policy.DenyAll`.
- `httpauth`: standard-library middleware with authentication (cookie or
  bearer), `RequireAuth`, `RequireRole`, `RequirePermission`, CSRF and
  cross-origin protection, cookie helpers, context helpers, and
  trusted-proxy client IPs.
- Standard-library JWT (`token/jwt`): HS256 and EdDSA, pinned algorithm per
  key, `kid` lookup, issuer, audience and leeway, `typ: at+jwt`.
- Audit event set covering logins, logouts, refreshes, reuse detection,
  revocations, denials, sign-ups, invites and throttling; `audit.SlogLogger`,
  `audit.Multi`.
- `metrics.Recorder` with a fixed event set; Prometheus
  `iam_events_total{event}`.
- Stores: `memstore` (in memory), `pgstore` (PostgreSQL, with embedded
  migrations and `Migrate`), `redisstore` (sessions and a shared rate
  limiter), and the `storetest` conformance suite.
- OIDC provider for any issuer and for Google, with nonce support.
- PASETO v4 (`v4.local`, `v4.public`).
- Documentation: README with a five-minute guide, one page per extension
  point, SECURITY.md, and an OpenAPI spec for the demo.
- CI on Go 1.26 and 1.27: vet, gofmt, staticcheck, govulncheck,
  `go test -race`, integration tests on PostgreSQL and Redis, and weekly
  fuzzing.

### Changed (breaking, relative to `authdemo/pkg/iam`)

- Module path `github.com/kararnab/authdemo/pkg/iam/...` became
  `github.com/kararnab/iam/v2/...`, and sub-modules
  `github.com/kararnab/iam/<module>/v2`.
- `service.New(service.Options)` became `iam.New(iam.Config)`; the `service`
  package is gone.
- `iam.Service`: `Authenticate` became `Login` (returns `LoginResult`),
  `Refresh` returns a rotated `TokenPair`, `Revoke` became `Logout`, and
  `VerifyAccessToken` also returns the session. New methods:
  `ValidateSession`, `RotateSession`, `ListSessions`, `RevokeSession`,
  `RevokeAllSessions`, `LinkIdentity`, `SignUp`, `CreateInvite`,
  `RevokeInvite`.
- `Subject.ID` is the application's canonical ID, not the provider's.
  Roles come only from the application's store.
- `provider.Identity.Roles` removed; `EmailVerified` added.
- `provider/inhouse` became `password.Provider`; the provider name
  `internal` became `password`.
- `session` package redesigned: public ID separate from the secret, hashed
  storage, `Store` with atomic `Rotate`, concrete `Manager`.
- `policy.ResourceContext` renamed `policy.Resource`. A policy engine is
  now required.
- `token.Claims` gained session, ID, issuer, audience and time fields.
  `jwt.NewIssuer` and `jwt.NewVerifier` take a `keys.Provider` and a
  `jwt.Config`. `keys.Key` gained `Alg`, `Secret`, `PrivateKey` and
  `PublicKey`. `MemoryProvider.Rotate` returns an error.
- PASETO moved from v2.local to v4 in its own module.
- Audit event names changed (for example `auth_success` became
  `login_success`), and `audit.Event` gained fields.
- `metrics.IAMMetrics` replaced by `metrics.Recorder`; Prometheus metric
  names changed from `authdemo_iam_*` to `iam_events_total{event}`.
- Minimum Go version raised to 1.26.

### Removed

- `policy.DefaultPolicy` (allowed every resource type except `admin`).
- `token.MultiVerifier`, `token.SingleVerifier`.
- `audit/stdout` and `pkg/log` (zerolog); use `audit.SlogLogger` and
  `log/slog`.
- `provider/google` (use `oidc.NewGoogle`); the `google.golang.org/api`
  dependency.
- `pkg/secret_store` (moved into the demo; the hard-coded secret store is
  gone).

### Fixed

- `Refresh` issued access tokens without roles or attributes.
- Session secrets and refresh tokens were stored in plain text.
- The JWT verifier accepted any HMAC algorithm, did not check the audience,
  and accepted empty subjects; short HMAC keys were allowed.
- Rotating signing keys had no effect: the issuer kept the startup key.
- The OIDC provider skipped the issuer check.
- Data race in the in-memory session store (map write under a read lock).
- Login timing revealed whether a username existed.
- A nil metrics implementation panicked.
- JWT and PHC hash decoding accepted non-canonical encodings (found by
  fuzzing).

### Security

- The demo no longer signs tokens with a hard-coded key or seeds a known
  admin password unless started with `-dev`. **Rotate any secret that was
  ever committed**: `.env` (`JWT_SECRET_KEY`) was tracked in git history
  before this release.

[Unreleased]: https://github.com/kararnab/iam/compare/v2.5.0...HEAD
[2.5.0]: https://github.com/kararnab/iam/releases/tag/v2.5.0
[2.4.0]: https://github.com/kararnab/iam/releases/tag/v2.4.0
[2.3.0]: https://github.com/kararnab/iam/releases/tag/v2.3.0
[2.2.0]: https://github.com/kararnab/iam/releases/tag/v2.2.0
[2.1.0]: https://github.com/kararnab/iam/releases/tag/v2.1.0
[2.0.0]: https://github.com/kararnab/iam/releases/tag/v2.0.0
