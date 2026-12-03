# Hostpanel Sign in with Microsoft plugin

[Hostpanel](https://github.com/innovayse/hostpanel) |
[Documentation](https://hostpanel.innovayse.com/docs/) |
[Operator guide](docs/operator-guide.md) |
[Discord](https://discord.gg/NfqTkyTgD)

Lets clients sign in to [Hostpanel](https://github.com/innovayse/hostpanel) with a work, school or personal Microsoft
account through Microsoft Entra ID. Owned and published by Innovayse. It implements the SDK's sign-in contract
(`ISignInPlugin` in `Hostpanel.Sdk.Plugins.SignIn`, capability `signIn`). It is an external plugin: a separate .NET
class library that references only the published `Hostpanel.Sdk` package and is never added to the host.

- Plugin id: `microsoft-signin`, type `App`, manifest version 2, capability `signIn`. Provider key: `microsoft`.
- SDK: `Hostpanel.Sdk` **3.19.0** from nuget.org, pinned in `Directory.Packages.props`, the first release with
  `ISignInPlugin`. Minimum host 0.12.0.
- Target: `net8.0`. No dependency beyond the SDK and the framework: the JSON web token is verified with
  `System.Security.Cryptography` and `System.Text.Json`.
- License: proprietary, all rights reserved by Innovayse (see `LICENSE`).
- Icon: `assets/icon.png` is a placeholder copied from another plugin; replace it with the final artwork before release.

## Who does what

The host owns the flow: it creates the `state`, the `nonce` and the PKCE verifier, stores them bound to the browser,
accepts the callback at `/api/portal/auth/external/microsoft/callback`, refuses an unknown or reused state, and decides what
the identity maps to (sign-in only through a linked identity, linking only while signed in, matching by email only
when the email is verified, creating a client, unlinking without removing the last way to sign in). The plugin keeps
no state and decides nothing about accounts.

| Call | Microsoft endpoint | What the plugin does |
|---|---|---|
| `CreateChallengeAsync` | `GET https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize` (built, not called) | `client_id`, `response_type=code`, `redirect_uri`, `response_mode=query`, `scope=openid email profile`, `state`, `nonce`, `code_challenge` with `code_challenge_method=S256`, `prompt=select_account`, and `login_hint` when the host gives one. |
| `CompleteAsync` | `POST /{tenant}/oauth2/v2.0/token` | Redeems the code with the PKCE verifier and the client secret (in the form body). |
| | `GET /{tenant}/discovery/v2.0/keys` | Reads the signing keys; cached for 24 hours, read again on an unknown `kid` at most once every five minutes. |
| | `GET /{domain}/v2.0/.well-known/openid-configuration` | Only for a domain tenant setting: resolves the tenant id from the metadata issuer. |
| `IsConfigured` | none | True when the tenant, the client id and the secret are set and well-formed. |

Failures are answered as `SignInFailureReason`: a callback `error` is `AccessDenied`; `invalid_grant` or a token that
does not verify is `InvalidToken`; `invalid_client`/`unauthorized_client` or an unknown domain is `NotConfigured`; a
5xx, a 429, a timeout or a dropped connection is `ProviderUnavailable`; a token without `oid` is `IdentityIncomplete`.

## Token verification

1. The token is a compact JWS with `alg` exactly `RS256` and a `kid`; any other algorithm (including `none`) is refused.
2. The signature is verified with the RSA key (2048 bits at least) of that `kid` from the tenant's key set.
3. `ver` is `2.0`; `aud` is exactly the client id (one audience); `exp` and `nbf` hold with two minutes of skew; `nonce`
   equals the attempt's nonce (compared in fixed time).
4. Issuer: `tid` must be a GUID written in lower case, and `iss` must equal
   `https://login.microsoftonline.com/{tid}/v2.0` exactly. This is the multi-tenant metadata issuer
   (`https://login.microsoftonline.com/{tenantid}/v2.0`) with the token's own `tid` substituted, so a token whose
   issuer names another tenant than its `tid` is refused.
5. Tenant rule: a tenant id or domain setting requires `tid` to be that tenant; `organizations` refuses the personal
   account tenant `9188040d-6c67-4c5b-b112-36a304b66dad`; `consumers` requires exactly that tenant; `common` takes
   any. When the allow-list is set, `tid` must be on it as well.

## The identity

- **Subject: `{tid}:{oid}`.** Microsoft's claims reference recommends `sub` or `oid` to identify a user and never the
  email, UPN or `preferred_username`, which are mutable and can be reused. `oid` is immutable, never reused, and the
  same for every application in the tenant; `sub` is pairwise per application id, so a new app registration (for
  example a replaced client id) would give every user a new `sub` and unlink everyone. `oid` is unique within a tenant
  and the same person has a different `oid` in each tenant (a guest is a new user, as Microsoft advises), so the
  subject carries the tenant id. Both are GUIDs; the subject is 73 characters.
- **Email.** Microsoft documents the `email` claim as "not guaranteed to be correct and mutable over time", and does
  not assert verification with it. The plugin reports `EmailVerified = true` only when the optional claim `xms_edov`
  ("email domain owner verified") is present and true; otherwise false. The host therefore never matches an existing
  client by an unverified Microsoft email. Add the `email` and `xms_edov` optional claims to the app registration for
  verified emails (see the operator guide).
- **Names.** `given_name` and `family_name` when present (they need the `profile` scope).

## Assumptions to verify

These come from Microsoft's documentation and have not been checked against a live tenant:

1. The v2.0 id_token of every account type carries `ver` `2.0`, a single string `aud`, `tid` and, with the `profile`
   scope, `oid` (including personal accounts, whose `tid` is `9188040d-6c67-4c5b-b112-36a304b66dad`). A token without
   `oid` is refused as `IdentityIncomplete`.
2. The issuer of every v2.0 id_token is exactly `https://login.microsoftonline.com/{tid}/v2.0`, with `tid` in lower
   case, for work, school and personal accounts alike, including when the authority is `common`, `organizations` or
   `consumers`. Tenants in national clouds (other hosts) are not supported.
3. `xms_edov` is emitted as a JSON boolean when configured as an optional claim (the plugin also accepts the text
   `true` and `1`), only together with `email`, and is the right signal for a verified email for both work accounts
   and personal Microsoft accounts. Without it, no Microsoft email is treated as verified, so personal accounts never
   match an existing client by email unless the claim arrives for them too.
4. The key set at `/{tenant}/discovery/v2.0/keys` publishes RSA keys with `kty` `RSA`, `n`, `e` and `kid`, and an
   id_token's `kid` is always among the keys of the tenant segment the flow used (including `common`).
5. The token endpoint answers a refused, expired or reused code and a PKCE mismatch with `invalid_grant`, and a wrong
   secret with `invalid_client` (HTTP 400 or 401).
6. The domain metadata at `/{domain}/v2.0/.well-known/openid-configuration` answers 400 for an unknown domain and an
   issuer naming the tenant id for a verified domain.
7. Host 0.12.0 is the first release that supports the `signIn` capability and ships SDK 3.19.0.
8. `prompt=select_account` is wanted on every sign-in; remove it if the panel should sign people in silently.

## Layout

See [rules/plugin.md](rules/plugin.md). `src/` holds the plugin in `Domain/` (tenant setting, issuer policy, claim
and identity rules), `Application/` (the entry point `MicrosoftSignInPlugin`, the flow and the token verifier) and
`Infrastructure/` (settings, the HTTP client and the key cache); `tests/` mirrors it, with `StubHttpServer` answering
token and key set replies shaped like Microsoft's documentation and an RSA key generated by the tests.

## Building and releasing

Build and test in a container (see [rules/testing.md](rules/testing.md)). CI (`.github/workflows/ci.yml`) builds with
warnings as errors, runs the tests and stages the package. A version tag `vX.Y.Z` runs `release.yml`, which signs the
package in the protected `release` environment and uploads it to the marketplace (see
[rules/plugin.md](rules/plugin.md#signing-and-release)).
