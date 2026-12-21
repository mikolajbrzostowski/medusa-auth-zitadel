# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added

- PKCE (S256) and `nonce` on every authorization request; the nonce is verified on callback.
- `allowedCallbackUrls` option and `requireVerifiedEmail` option.
- Allowed id_token signing algorithms are read from OIDC discovery (asymmetric only, default `RS256`).
- Request timeouts (10 s), discovery refresh (1 h TTL) and retry after a failed discovery load.
- Test suite (Vitest), ESLint, Prettier, `publint` and `attw` checks, CI and release workflows.

### Changed

- **Breaking:** a per-request `callback_url` is rejected unless it equals `callbackUrl` or is listed in
  `allowedCallbackUrls`.
- **Breaking:** `issuer` and `callbackUrl` must be https URLs (http allowed for localhost only).
- **Breaking:** the userinfo fallback was removed; identity comes only from the verified id_token.
- Callback failures return a generic error to the client and log details server-side.
- `openid` is always included in the requested scope.
- Build target lowered to Node 20; `exports` now provides separate ESM and CJS type declarations.
