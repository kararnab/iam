# Passkeys and security keys (WebAuthn)

The `webauthn` module adds WebAuthn sign-in as an ordinary identity
provider. Ceremonies are verified by
[go-webauthn](https://github.com/go-webauthn/webauthn); the core stays
dependency-free.

```sh
go get github.com/kararnab/iam/webauthn/v2
```

```go
pk, err := webauthn.New(webauthn.Config{
    RPID:          "example.com",                     // your registrable domain
    RPDisplayName: "Example",
    RPOrigins:     []string{"https://app.example.com"},
    Credentials:   memstore.NewPasskeys(),            // or pgstore.NewPasskeys(pool)
    Identities:    users,                             // the same store as iam.Config.Users
    Keys:          []keyring.Key{{ID: "2026-12", Secret: stateKey}}, // >= 32 bytes, same on every instance
})
svc, _ := iam.New(iam.Config{
    Providers: []provider.AuthProvider{passwords, pk},
    // With TOTP configured, passkeys already prove two factors:
    MFA: iam.MFAConfig{ /* ... */ ExemptProviders: []string{pk.Name()}},
    // ...
})
```

## Model

Each credential is an **identity** of its subject: provider `"passkey"`,
provider ID = the base64url credential ID (`webauthn.ProviderID`). It is
linked through your `iam.IdentityStore`, so one subject can have a
password, a Google login and several passkeys. The credential itself
(public key, signature counter, flags, transports, a label) is kept in a
`passkey.Store`.

## Registering a passkey (signed in)

```go
// POST /passkeys/options
opts, state, err := pk.BeginRegistration(ctx, webauthn.User{SubjectID: s.ID, Name: email})
// → browser: navigator.credentials.create(PublicKeyCredential.parseCreationOptionsFromJSON(opts.publicKey))

// POST /passkeys
cred, err := pk.FinishRegistration(ctx, s.ID, state, credentialJSON, "MacBook")
```

- Resident keys and **user verification are required** (a passkey is
  possession plus PIN or biometrics); attestation is not requested.
- The subject's existing credentials are excluded, so one authenticator is
  not registered twice; a credential ID registered to anyone is refused.
- `FinishRegistration` checks that the state was issued for the same
  subject, so a state cannot be replayed into another account.
- `Credentials(ctx, subjectID)` lists them; `RemoveCredential` deletes one
  and unlinks its identity.

## Signing in

```go
// POST /passkeys/login/options (anonymous)
opts, state, err := pk.BeginLogin(ctx)
// → browser: navigator.credentials.get(...)

// POST /passkeys/login
res, err := svc.Login(ctx, iam.AuthRequest{
    Provider: pk.Name(),
    Params:   map[string]string{"state": state, "response": string(assertionJSON)},
    Client:   auth.ClientInfo(r),
})
```

Sign-in is username-less (discoverable credentials). `Authenticate`
checks the origin, RP ID, challenge, signature and user verification, that
the authenticator's user handle matches the credential's subject, and that
the signature counter did not go backwards (a cloned authenticator); then
it records the new counter and time. Failures wrap
`provider.ErrInvalidCredentials`, so `Login` throttles them per IP and
audits them like wrong passwords.

## Algorithms

`Config.Algorithms` lists the credential algorithms you accept, most
preferred first:

```go
pk, err := webauthn.New(webauthn.Config{
    // ...
    Algorithms: webauthn.RecommendedAlgorithms(), // EdDSA, ES256 (+ ML-DSA with Go 1.27)
})
```

- **Registration** offers only these (`pubKeyCredParams`), in this order.
- **Login** refuses a stored credential with any other algorithm *before*
  its signature is checked. The error wraps both
  `provider.ErrInvalidCredentials` (so throttling and audit treat it as a
  failed sign-in) and `webauthn.ErrAlgorithmNotAllowed`, which you can
  detect to tell the user to sign in another way and register a new
  passkey.
- **Empty** (the default) accepts go-webauthn's whole default list: ES256,
  ES384, ES512, RS256, RS384, RS512, PS256, PS384, PS512 and EdDSA. This
  matches earlier releases.

`RecommendedAlgorithms` leaves out RSA. Platform authenticators and security
keys in general use make EdDSA or ES256 credentials; RS256 mostly comes from
TPM-backed Windows Hello. Built with Go 1.27 or later, it puts ML-DSA-44,
-65 and -87 first, so an authenticator that can make a post-quantum
credential does. `SupportedAlgorithms` lists what the current build can
verify; ML-DSA needs Go 1.27's `crypto/mldsa`.

**Turning an algorithm off later**, for example RSA after a cryptographic
advisory:

1. Find the credentials that will stop working:
   `webauthn.CredentialAlgorithm(cred)` reads a stored credential's
   algorithm, and `pk.AlgorithmAllowed(alg)` tells you whether it is still
   accepted. Ask those users to register a new passkey while they still can.
2. Remove the algorithm from `Algorithms`. Registration stops offering it at
   once, and its credentials are refused at login.
3. Users with no other way to sign in use your recovery flow (password
   reset, or recovery codes with TOTP), then register a new passkey.
   Delete the old credential with `RemoveCredential`.

## Ceremony state

The challenge and its options are sealed (AES-GCM, key derived from
the active key and the provider name, bound to the ceremony kind) into the
opaque `state`, with a 5-minute expiry (`Timeout`, max 15 minutes). No
server-side store is needed, and any instance with the same keys can finish
a ceremony. A login state cannot finish a registration and vice versa. To
rotate the state key, put the new key first in `Keys` and remove the old one
after `Timeout`. `Key` (v2.4.0) is still accepted as the legacy key.

## Stores

`passkey.Store` (core package `passkey`): `Create` (`ErrConflict` on a
duplicate ID), `Get`, `ListBySubject`, `Touch`, `Delete`.
`memstore.Passkeys` and `pgstore.Passkeys` (table `iam_passkeys`,
migration 0004) implement it, and `storetest.Passkeys` is the conformance
suite. Only public keys are stored.

## Testing

The module's tests drive both ceremonies through `iam.Service.Login` with a
software authenticator (P-256, "none" attestation), and check every
rejection: wrong origin, foreign challenge, another subject's user handle,
a forged signature, an unknown credential, missing user verification, a
cloned counter, mixed-up and expired states.
