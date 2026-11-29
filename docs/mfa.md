# Multi-factor authentication (TOTP)

Time-based one-time passwords (RFC 6238: HMAC-SHA1, 6 digits, 30 seconds),
which every authenticator app supports, plus single-use recovery codes.

```go
svc, _ := iam.New(iam.Config{
    // ...
    MFA: iam.MFAConfig{
        Store:  memstore.NewMFA(), // or pgstore.NewMFA(pool)
        Keys:   []keyring.Key{{ID: "2026-12", Secret: mfaKey}}, // >= 32 bytes, long-lived: seals TOTP secrets
        Issuer: "My App",          // shown in authenticator apps
    },
})
m := svc.(iam.MFA) // or use iam.NewServices and its typed MFA field
```

| Setting | Default |
|---|---|
| `MFA.ChallengeTTL` | 5 minutes (max 15) to enter the code after the password |
| `MFA.Skew` | 1 step (30 s) either side of now (max 2) |
| `MFA.ExemptProviders` | none: every provider's logins ask for a code |

Without `MFA.Store`, nothing changes and the methods return
`iam.ErrMFANotConfigured`. `MFA` is a separate interface from
`iam.Service`, so adding it did not break code that implements `Service`.

## Enrollment

```go
e, err := m.BeginTOTPEnrollment(ctx, subject.ID, email) // e.URI → QR code, e.Secret → text
codes, err := m.ConfirmTOTPEnrollment(ctx, subject.ID, codeFromApp)
// Show codes once: ten "xxxx-xxxx-xxxx-xxxx" recovery codes (80 bits each).
```

A factor is pending until confirmed, and pending factors do not affect
login. `BeginTOTPEnrollment` on a confirmed factor gives
`ErrMFAAlreadyEnrolled`. `DisableTOTP`, `RegenerateRecoveryCodes` and
`TOTPEnabled` complete the set. Authorize these calls yourself (the subject,
signed in); before `DisableTOTP`, ask for a fresh code with `VerifyMFA`.

## Login

Once a subject has a confirmed factor, a correct password no longer starts
a session. `Login` returns `*iam.MFARequiredError` (wrapping
`iam.ErrMFARequired`), so code that does not know about MFA **fails
closed**:

```go
res, err := svc.Login(ctx, req)
var need *iam.MFARequiredError
if errors.As(err, &need) {
    // 401 {"mfa_required": true, "challenge": need.Challenge}
}

// Then, with the code the user typed (or a recovery code):
res, err = m.CompleteMFA(ctx, iam.MFARequest{Challenge: challenge, Code: code, Client: auth.ClientInfo(r)})
auth.StartSession(w, res) // res.Session.MFA is true
```

- The challenge is sealed (AES-GCM, from `MFA.Key`) and holds the subject,
  session mode and provider, with a short expiry. It is useless without a
  valid code.
- **Codes cannot be replayed:** a TOTP code is accepted only for a time step
  later than the last one used (`Store.AdvanceTOTP` is atomic). Recovery
  codes are single-use (`Store.UseRecoveryCode` is atomic) and stored as
  hashes; case, spaces and dashes do not matter when typed.
- **Wrong codes are throttled** per subject with the per-login limiter
  (`RateLimit.PerLogin`, key `mfa:<subject>`). While throttled, even the
  right code is refused (`*RateLimitError`).
- Disabled subjects cannot complete a challenge.
- `ExemptProviders` skips the second factor for providers that enforce
  their own, such as a corporate OIDC issuer.
- Password reset does not bypass MFA: the next login still asks for a code.

## Step-up and marking sessions

- `m.VerifyMFA(ctx, subjectID, code, client)` checks a code for a signed-in
  subject, before a sensitive action. It is throttled and replay-protected
  like login.
- Sessions started through `CompleteMFA` have `SessionInfo.MFA` set (and
  keep it through `RotateSession`). `httpauth.Middleware.RequireMFA` rejects
  other sessions with 403. Bearer access tokens do not carry the flag; for
  bearer requests it is known only with `Config.VerifySessionOnAccess`.

## Secrets at rest

The raw TOTP secret is shown once, at enrollment. IAM seals it with a key
derived from the active MFA key (AES-256-GCM, bound to the subject ID)
before it reaches the store. A database leak doesn't reveal it, and a
sealed secret copied to another subject doesn't open.

Recovery codes carry 80 random bits and are stored only as hashes. With
`MFA.Keys` set, each hash is an HMAC under the active MFA key, tagged with
the key's ID, so a copy of the database can't be used to brute-force them
without the key. With only the legacy `MFA.Key`, they're stored as the
unkeyed SHA-256 hash of v2.4.0, so that configuration stays readable by
v2.4.0. Codes issued by v2.4.0 (50 bits, unkeyed) keep working until used
or regenerated.

### Rotating the MFA key

`MFA.Keys[0]` seals and every key in `MFA.Keys` opens. Each sealed secret
names its key. To rotate:

1. Put the new key first and keep the old ones:
   `Keys: []keyring.Key{{ID: "2027-01", Secret: next}, {ID: "2026-12", Secret: current}}`.
2. Factors move to the new key on their own after their next accepted
   code. To move them all at once, call `ResealTOTP` for every subject with
   a factor (`svcs.MFAKeys.ResealTOTP(ctx, subjectID)`, or
   `svc.(iam.MFAKeys)`). Your application knows its subjects, so it runs
   that loop.
3. Recovery codes can't be moved: only their hashes are stored. Before
   removing a key, check `RecoveryCodesUnderOldKeys(ctx, subjectID)`. If
   it isn't zero, ask the user to regenerate their codes, or accept that
   those codes stop working (the user can still sign in with TOTP and
   regenerate).
4. Once every factor has moved, remove the old key.

Moving a factor needs a store that implements `mfa.SecretResealer`, an
atomic swap of the secret alone; `memstore.MFA` and `pgstore.MFA` do. With
a store that doesn't, factors keep working on their old key, so that key
has to stay.

**Coming from v2.4.0:** `MFA.Key` is the legacy key. Keep it set and add
`MFA.Keys`; factors sealed under `MFA.Key` keep opening and move as above.
Remove `MFA.Key` only after they all have. With only `MFA.Key` set,
nothing changes. Once `Keys` is set, new values use a format v2.4.0 can't
open.

A factor whose key is missing from both fails closed. The code is
refused, and the user needs recovery codes or an administrator's
`DisableTOTP`.

## Stores

`mfa.Store`: one factor per subject; `AdvanceTOTP` and `UseRecoveryCode`
must be atomic. `memstore.MFA` and `pgstore.MFA` (table `iam_mfa_totp`,
migration 0003) implement it, and `storetest.MFA` is the conformance suite.

## Events

Audit: `mfa_challenge`, `mfa_success`, `mfa_failure` (`reason`),
`mfa_enrolled`, `mfa_disabled`, `mfa_recovery_code_used` (`remaining`),
`mfa_recovery_codes_issued`; a completed MFA login also logs
`login_success` with `mfa`. Metrics: `mfa_challenge`, `mfa_success`,
`mfa_failure`.
