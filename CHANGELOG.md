# Changelog

All notable changes to this plugin are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the plugin follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-02

### Added

- Sign in with Microsoft (`microsoft-signin`, type `App`, capability `signIn`, provider key `microsoft`) built on
  `Hostpanel.Sdk` 3.19.0 (`ISignInPlugin`), for host 0.12.0 or later.
- Work and school accounts of Microsoft Entra ID and personal Microsoft accounts through the v2.0 OpenID Connect
  authorization code flow with PKCE (S256), `state`, `nonce` and `response_mode=query`.
- Tenant setting: a tenant id, a verified domain, `organizations`, `common` or `consumers`, and an optional allow-list
  of tenant ids.
- The id_token is verified before any claim is used: RS256 signature against the tenant's published keys (cached,
  read again on an unknown key id at most every five minutes), exact v2.0 issuer built from the token's `tid`, the
  tenant rule of the setting (a personal account is refused under `organizations`), audience, expiry and not-before
  with a two-minute skew, and nonce.
- The identity subject is `{tid}:{oid}`; the email is reported verified only when Microsoft's `xms_edov` claim says so.
- The client secret is a secret setting and is never logged, thrown or returned; logs carry only the failure reason.
