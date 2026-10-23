# Plan: `medusa-auth-zitadel` — Zitadel OIDC Auth Provider for Medusa v2

## Summary

Build a standalone, publishable npm package that registers a Medusa v2 **Auth Module Provider** for **Zitadel** using the OIDC Authorization Code flow. The package is consumed by adding one entry to the Auth Module's `providers` array in `medusa-config.ts`.

Deliverable for this session (confirmed with user): **the package source + build config + README, verified to compile.** No `npm publish`, no GitHub repo creation, no git commits — those require the user's credentials and are documented in the README instead.

## Current State Analysis

- `/Users/mikolaj/projects/medusa-auth-zitadel/` is **completely empty** (greenfield, no git repo, no `package.json`).
- No project memory exists for this workspace.

### Grounded findings from Medusa docs + source

The Auth Module Provider contract was verified against the official docs and Medusa's own `auth-google` provider (`packages/modules/providers/auth-google/src/services/google.ts`, current `develop`):

| Element | Fact |
|---|---|
| Base class | `AbstractAuthModuleProvider` from `@medusajs/framework/utils` |
| Module definition | `ModuleProvider(Modules.AUTH, { services: [Service] })` from `@medusajs/framework/utils` |
| Required statics | `static identifier`, `static DISPLAY_NAME`, `static validateOptions(options)` |
| Methods to implement | `authenticate(req, authIdentityService)`, `validateCallback(req, authIdentityService)`, `register(...)` |
| Optional methods | `update(...)` — base class supplies defaults; Medusa's Google provider does not implement it |
| Identity lookup/create | `authIdentityService.retrieve({ entity_id })` / `.create({ entity_id, user_metadata })` |
| State handling | `authIdentityService.setState(key, value)` in `authenticate`; `.getState(key)` in `validateCallback` |
| Callback route | `POST /auth/{actor_type}/{provider_id}/callback` (e.g. `/auth/customer/zitadel/callback`) |
| id_token verification | Medusa's current Google provider verifies signatures via `jsonwebtoken` + `jwks-rsa` (commit "verify OAuth id_token signatures via JWKS") — this is the pattern to follow |

### Grounded findings on Zitadel

| Element | Fact |
|---|---|
| Discovery | `{issuer}/.well-known/openid-configuration` (issuer = base domain, e.g. `https://your-instance.zitadel.cloud`) |
| Authorize / Token / Userinfo | `/oauth/v2/authorize`, `/oauth/v2/token`, `/oauth/v2/userinfo` — all discoverable, so they must **not** be hardcoded (self-hosted instances use custom domains) |
| JWKS | `/oauth/v2/keys`, exposed as `jwks_uri` in the discovery document |
| Client auth (token endpoint) | **`client_secret_basic` is Zitadel's default for "Web" apps**; `client_secret_post` also supported |
| Signing algorithm | `RS256` |

### Naming

`medusa-auth-zitadel` already follows Medusa's `medusa-{name}` plugin convention, so it is eligible for the Integrations directory as-is.

## Proposed Changes

### Files to create

```text
medusa-auth-zitadel/
├── src/
│   ├── index.ts                 # ModuleProvider definition + public re-exports
│   ├── services/
│   │   └── zitadel-auth.ts      # ZitadelAuthService
│   └── types/
│       └── index.ts             # ZitadelAuthProviderOptions
├── .gitignore
├── package.json
├── tsconfig.json
├── tsup.config.ts
└── README.md
```

This keeps the structure requested in the spec and makes the package root a valid module provider (so users write `resolve: "medusa-auth-zitadel"`). The `tsup.config.ts` file is added beyond the spec so build externalisation and declaration output are reproducible.

---

### 1. `src/types/index.ts`

Defines the public options contract. camelCase per Medusa convention (user-confirmed).

```ts
export type ZitadelClientAuthMethod = "client_secret_basic" | "client_secret_post"

export interface ZitadelAuthProviderOptions {
  /** Zitadel instance issuer URL, e.g. "https://myinstance.zitadel.cloud". Required. */
  issuer: string
  /** OIDC client ID of the Zitadel application. Required. */
  clientId: string
  /** OIDC client secret of the Zitadel application. Required. */
  clientSecret: string
  /** URL Zitadel redirects to after authentication. Required. */
  callbackUrl: string
  /** Requested scopes. Default: "openid profile email". */
  scope?: string
  /** Token endpoint client authentication method. Default: "client_secret_basic" (Zitadel's default for Web apps). */
  clientAuthMethod?: ZitadelClientAuthMethod
}
```

**Why:** the spec requires `issuer`, `client_id`, `client_secret`, `redirect_uri`; names are camelCased to match Medusa's own `GoogleAuthProviderOptions` (`clientId`, `clientSecret`, `callbackUrl`). `scope` and `clientAuthMethod` are added because Zitadel's default client auth method differs from Google's and must be selectable.

---

### 2. `src/services/zitadel-auth.ts`

The core service. Structure mirrors `auth-google/src/services/google.ts`, with these deliberate differences:

- **OIDC discovery instead of hardcoded URLs.** `getDiscovery_()` fetches `{issuer}/.well-known/openid-configuration` once, memoises it (plus an in-flight promise so concurrent calls do not double-fetch), asserts the returned `issuer` equals the configured issuer (trailing slashes normalised), and constructs the `JwksClient` from the discovered `jwks_uri`.
- **`id_token` verification first, `userinfo` fallback.** If the token response has an `id_token`, verify it (RS256, `audience = clientId`, `issuer = discovery.issuer`) via JWKS. Otherwise, if an `access_token` and `userinfo_endpoint` exist, call userinfo and use those claims. This covers Zitadel clients where an id_token is not returned.
- **Configurable token-endpoint auth**, defaulting to `client_secret_basic` (Zitadel Web-app default) with `client_secret_post` supported.

Skeleton (implement fully; this is the complete behavioural contract):

```ts
import crypto from "crypto"
import { promisify } from "util"
import {
  AuthIdentityProviderService,
  AuthenticationInput,
  AuthenticationResponse,
  Logger,
} from "@medusajs/framework/types"
import { AbstractAuthModuleProvider, MedusaError } from "@medusajs/framework/utils"
import jwt, { type JwtHeader, type JwtPayload } from "jsonwebtoken"
import jwksClient, { JwksClient } from "jwks-rsa"

import { ZitadelAuthProviderOptions } from "../types"

const verifyJwt = promisify<
  string,
  jwt.Secret | jwt.GetPublicKeyOrSecret,
  jwt.VerifyOptions,
  JwtPayload | string | undefined
>(jwt.verify)

type InjectedDependencies = { logger: Logger }

interface OidcDiscoveryDocument {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  userinfo_endpoint?: string
  jwks_uri: string
}

interface ZitadelTokenResponse {
  id_token?: string
  access_token?: string
}

export class ZitadelAuthService extends AbstractAuthModuleProvider {
  static identifier = "zitadel"
  static DISPLAY_NAME = "Zitadel"

  protected config_: ZitadelAuthProviderOptions
  protected logger_: Logger
  protected jwks_?: JwksClient
  protected discovery_?: OidcDiscoveryDocument
  protected discoveryPromise_?: Promise<OidcDiscoveryDocument>

  static validateOptions(options: ZitadelAuthProviderOptions) {
    for (const key of ["issuer", "clientId", "clientSecret", "callbackUrl"] as const) {
      if (!options?.[key]) {
        throw new MedusaError(
          MedusaError.Types.INVALID_DATA,
          `Zitadel auth provider: "${key}" is required in the provider options.`
        )
      }
    }
  }

  constructor({ logger }: InjectedDependencies, options: ZitadelAuthProviderOptions) {
    // @ts-ignore
    super(...arguments)
    this.config_ = options
    this.logger_ = logger
  }

  // --- discovery -----------------------------------------------------------

  protected get issuer_(): string {
    return this.config_.issuer.replace(/\/+$/, "")
  }

  protected async getDiscovery_(): Promise<OidcDiscoveryDocument> {
    if (this.discovery_) return this.discovery_
    if (!this.discoveryPromise_) {
      this.discoveryPromise_ = this.loadDiscovery_()
    }
    return this.discoveryPromise_
  }

  private async loadDiscovery_(): Promise<OidcDiscoveryDocument> {
    const url = `${this.issuer_}/.well-known/openid-configuration`
    const res = await fetch(url)
    if (!res.ok) {
      throw new MedusaError(
        MedusaError.Types.INVALID_DATA,
        `Could not fetch Zitadel OIDC discovery document from ${url}: ${res.status} ${res.statusText}`
      )
    }
    const doc = (await res.json()) as OidcDiscoveryDocument
    if (doc.issuer?.replace(/\/+$/, "") !== this.issuer_) {
      throw new MedusaError(
        MedusaError.Types.INVALID_DATA,
        `Zitadel discovery document issuer "${doc.issuer}" does not match configured issuer "${this.issuer_}"`
      )
    }
    this.jwks_ = jwksClient({ jwksUri: doc.jwks_uri, cache: true, rateLimit: true })
    this.discovery_ = doc
    return doc
  }

  protected getSigningKey_ = (
    header: JwtHeader,
    callback: (err: Error | null, key?: string) => void
  ) => {
    if (!header.kid) {
      callback(new Error("id_token is missing 'kid' header"))
      return
    }
    this.jwks_!.getSigningKey(header.kid, (err, key) => {
      if (err || !key) {
        callback(err ?? new Error("Unable to resolve Zitadel signing key"))
        return
      }
      callback(null, key.getPublicKey())
    })
  }

  // --- provider methods ----------------------------------------------------

  async register(): Promise<AuthenticationResponse> {
    throw new MedusaError(
      MedusaError.Types.NOT_ALLOWED,
      "Zitadel does not support registration. Use the `authenticate` method instead."
    )
  }

  async authenticate(
    req: AuthenticationInput,
    authIdentityService: AuthIdentityProviderService
  ): Promise<AuthenticationResponse> {
    const query = (req.query ?? {}) as Record<string, string>
    const body = (req.body ?? {}) as Record<string, string>

    if (query.error) {
      return { success: false, error: `${query.error_description}, read more at: ${query.error_uri}` }
    }

    const discovery = await this.getDiscovery_()
    const stateKey = crypto.randomBytes(32).toString("hex")
    const callbackUrl = body?.callback_url ?? this.config_.callbackUrl
    await authIdentityService.setState(stateKey, { callback_url: callbackUrl })

    const authUrl = new URL(discovery.authorization_endpoint)
    authUrl.searchParams.set("client_id", this.config_.clientId)
    authUrl.searchParams.set("redirect_uri", callbackUrl)
    authUrl.searchParams.set("response_type", "code")
    authUrl.searchParams.set("scope", this.config_.scope ?? "openid profile email")
    authUrl.searchParams.set("state", stateKey)

    return { success: true, location: authUrl.toString() }
  }

  async validateCallback(
    req: AuthenticationInput,
    authIdentityService: AuthIdentityProviderService
  ): Promise<AuthenticationResponse> {
    const query = (req.query ?? {}) as Record<string, string>
    const body = (req.body ?? {}) as Record<string, string>

    if (query.error) {
      return { success: false, error: `${query.error_description}, read more at: ${query.error_uri}` }
    }

    const code = query?.code ?? body?.code
    if (!code) return { success: false, error: "No code provided" }

    const state = await authIdentityService.getState((query?.state ?? body?.state) as string)
    if (!state) return { success: false, error: "No state provided, or session expired" }

    const discovery = await this.getDiscovery_()

    try {
      const tokens = await this.exchangeCode_(discovery, code, state.callback_url)
      return await this.verify_(tokens, discovery, authIdentityService)
    } catch (error) {
      return { success: false, error: (error as Error).message }
    }
  }

  // --- internals -----------------------------------------------------------

  protected async exchangeCode_(
    discovery: OidcDiscoveryDocument,
    code: string,
    redirectUri: string
  ): Promise<ZitadelTokenResponse> {
    const params = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
    })
    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
    }

    const method = this.config_.clientAuthMethod ?? "client_secret_basic"
    if (method === "client_secret_basic") {
      const credentials = `${encodeURIComponent(this.config_.clientId)}:${encodeURIComponent(
        this.config_.clientSecret
      )}`
      headers.Authorization = `Basic ${Buffer.from(credentials).toString("base64")}`
    } else {
      params.set("client_id", this.config_.clientId)
      params.set("client_secret", this.config_.clientSecret)
    }

    const res = await fetch(discovery.token_endpoint, { method: "POST", headers, body: params })
    if (!res.ok) {
      throw new MedusaError(
        MedusaError.Types.INVALID_DATA,
        `Could not exchange token with Zitadel: ${res.status} ${res.statusText}`
      )
    }
    return (await res.json()) as ZitadelTokenResponse
  }

  protected async verify_(
    tokens: ZitadelTokenResponse,
    discovery: OidcDiscoveryDocument,
    authIdentityService: AuthIdentityProviderService
  ): Promise<AuthenticationResponse> {
    let payload: JwtPayload

    if (tokens.id_token) {
      const decoded = await verifyJwt(tokens.id_token, this.getSigningKey_, {
        algorithms: ["RS256"],
        audience: this.config_.clientId,
        issuer: discovery.issuer,
      })
      if (!decoded || typeof decoded === "string") {
        throw new MedusaError(MedusaError.Types.UNAUTHORIZED, "Invalid id_token")
      }
      payload = decoded
    } else if (tokens.access_token && discovery.userinfo_endpoint) {
      const res = await fetch(discovery.userinfo_endpoint, {
        headers: { Authorization: `Bearer ${tokens.access_token}` },
      })
      if (!res.ok) {
        throw new MedusaError(
          MedusaError.Types.UNAUTHORIZED,
          `Could not fetch Zitadel userinfo: ${res.status} ${res.statusText}`
        )
      }
      payload = (await res.json()) as JwtPayload
    } else {
      return { success: false, error: "Zitadel returned neither an id_token nor a userinfo endpoint" }
    }

    if (!payload.sub) {
      return { success: false, error: "Zitadel response is missing the 'sub' claim" }
    }

    const entity_id = String(payload.sub)
    const userMetadata = Object.fromEntries(
      Object.entries({
        name: payload.name,
        email: payload.email,
        email_verified: payload.email_verified,
        given_name: payload.given_name,
        family_name: payload.family_name,
        preferred_username: payload.preferred_username,
        picture: payload.picture,
        locale: payload.locale,
      }).filter(([, value]) => value !== undefined)
    ) as Record<string, unknown>

    let authIdentity
    try {
      authIdentity = await authIdentityService.retrieve({ entity_id })
    } catch (error) {
      if ((error as MedusaError).type === MedusaError.Types.NOT_FOUND) {
        authIdentity = await authIdentityService.create({ entity_id, user_metadata: userMetadata })
      } else {
        return { success: false, error: (error as Error).message }
      }
    }

    return { success: true, authIdentity }
  }
}

export default ZitadelAuthService
```

Notes for the implementer:
- Do **not** pass `provider` to `authIdentityService.create` — matches Medusa's current Google provider; the framework sets it.
- `provider_id` used in routes comes from the `id` in `medusa-config.ts`, not from `static identifier`.
- Normalising trailing slashes on `issuer` sidesteps a common Zitadel misconfiguration where the discovery `issuer` has no trailing slash.

---

### 3. `src/index.ts`

```ts
import { ModuleProvider, Modules } from "@medusajs/framework/utils"
import { ZitadelAuthService } from "./services/zitadel-auth"

export * from "./types"
export { ZitadelAuthService }
export default ModuleProvider(Modules.AUTH, {
  services: [ZitadelAuthService],
})
```

**Why:** the package root must export the `ModuleProvider` definition as its default export so `resolve: "medusa-auth-zitadel"` works in `medusa-config.ts`. Types and the service class are re-exported for consumers who want them.

---

### 4. `package.json`

```json
{
  "name": "medusa-auth-zitadel",
  "version": "1.0.0",
  "description": "Zitadel (OIDC) authentication provider for Medusa v2",
  "license": "MIT",
  "main": "dist/index.js",
  "module": "dist/index.mjs",
  "types": "dist/index.d.ts",
  "exports": {
    ".": {
      "types": "./dist/index.d.ts",
      "import": "./dist/index.mjs",
      "require": "./dist/index.js"
    }
  },
  "files": ["dist"],
  "keywords": ["medusa", "medusa-v2", "medusa-plugin", "auth", "authentication", "zitadel", "oidc", "oauth2"],
  "scripts": {
    "build": "tsup",
    "dev": "tsup --watch",
    "typecheck": "tsc --noEmit",
    "prepublishOnly": "npm run build"
  },
  "peerDependencies": {
    "@medusajs/framework": "^2.0.0"
  },
  "dependencies": {
    "jsonwebtoken": "^9.0.2",
    "jwks-rsa": "^3.1.0"
  },
  "devDependencies": {
    "@medusajs/framework": "^2.0.0",
    "@types/jsonwebtoken": "^9.0.7",
    "@types/node": "^20.0.0",
    "tsup": "^8.0.0",
    "typescript": "^5.6.0"
  }
}
```

`version: 1.0.0` follows the spec. `@medusajs/framework` is both a peer dependency (so consumers supply it) and a dev dependency (so the package builds against it) — this matches how `@medusajs/auth-google` treats the framework.

**Dependencies are not installed from the network during this session unless the user's machine has access** — the plan's verification step runs `npm install` and reports the outcome.

---

### 5. `tsup.config.ts`

```ts
import { defineConfig } from "tsup"

export default defineConfig({
  entry: ["src/index.ts"],
  format: ["cjs", "esm"],
  dts: true,
  clean: true,
  sourcemap: true,
  target: "node20",
  external: ["@medusajs/framework"],
})
```

**Why a config file instead of the spec's inline `tsup src/index.ts --format cjs,esm --dts`:** it externalises the peer dependency and emits sourcemaps deterministically. The `build` script still resolves to plain `tsup`.

---

### 6. `tsconfig.json`

```json
{
  "compilerOptions": {
    "target": "ES2021",
    "lib": ["ES2021"],
    "module": "ESNext",
    "moduleResolution": "Bundler",
    "declaration": true,
    "strict": true,
    "esModuleInterop": true,
    "skipLibCheck": true,
    "forceConsistentCasingInFileNames": true,
    "resolveJsonModule": true,
    "outDir": "dist",
    "rootDir": "src"
  },
  "include": ["src"],
  "exclude": ["node_modules", "dist"]
}
```

`moduleResolution: "Bundler"` avoids `Node16`'s CJS/ESM import-extension constraints while `tsup` still emits both formats. `esModuleInterop` is required for `import jwt from "jsonwebtoken"` and `import crypto from "crypto"`.

---

### 7. `.gitignore`

```text
node_modules
dist
*.log
.env
.env.*
.DS_Store
```

---

### 8. `README.md`

Sections to write (prose + code, no badges required):

1. **Title / one-liner** — "Zitadel authentication provider for Medusa v2".
2. **Requirements** — Medusa v2 (`@medusajs/framework` ^2.x), a running Zitadel instance (Cloud or self-hosted), Node 20+.
3. **Installation** — `npm install medusa-auth-zitadel`.
4. **Zitadel setup** — create a Project, add a **Web** application, choose **Code** with **`client_secret_basic`**, set the redirect URI to the `callbackUrl` value, copy the client ID/secret.
5. **Configuration** — `medusa-config.ts` snippet:

```ts
import { defineConfig, Modules } from "@medusajs/framework/utils"

module.exports = defineConfig({
  modules: [
    {
      resolve: "@medusajs/medusa/auth",
      options: {
        providers: [
          { resolve: "@medusajs/medusa/auth-emailpass", id: "emailpass" },
          {
            resolve: "medusa-auth-zitadel",
            id: "zitadel",
            options: {
              issuer: process.env.ZITADEL_ISSUER,
              clientId: process.env.ZITADEL_CLIENT_ID,
              clientSecret: process.env.ZITADEL_CLIENT_SECRET,
              callbackUrl: process.env.ZITADEL_CALLBACK_URL,
            },
          },
        ],
      },
    },
  ],
})
```

6. **Options table** — `issuer`, `clientId`, `clientSecret`, `callbackUrl` (required); `scope`, `clientAuthMethod` (optional, with defaults).
7. **Environment variables table.**
8. **Actor types** — note that passing `providers` replaces the default list, and how to allow `zitadel` for a given actor type via `projectConfig.http.authMethodsPerActor`.
9. **Authentication flow / usage** — the three calls:
   - `POST /auth/customer/zitadel` with `{ "callback_url": "..." }` → returns `location`.
   - Browser goes to `location`, Zitadel redirects back to `callback_url` with `?code=&state=`.
   - `POST /auth/customer/zitadel/callback` with `{ "code", "state" }` → returns `{ token, authIdentity }`.
10. **Claim mapping table** — `sub` → `entity_id`; `email`, `email_verified`, `name`, `given_name`, `family_name`, `preferred_username`, `picture`, `locale` → `user_metadata`.
11. **Troubleshooting** — issuer mismatch in discovery, wrong `clientAuthMethod`, redirect-URI mismatch.
12. **Publishing** (documented for the user, not executed) — `npm login`, `npm publish --access public`, then submit to the Medusa Integrations directory.
13. **License** — MIT.

## Assumptions & Decisions

| # | Decision | Rationale |
|---|---|---|
| 1 | Package exposes `resolve: "medusa-auth-zitadel"` (root export is the `ModuleProvider`) | Standard for standalone npm module-provider packages |
| 2 | camelCase options (`issuer`, `clientId`, `clientSecret`, `callbackUrl`) | User-confirmed; matches Medusa's `auth-google` |
| 3 | JWKS-verified `id_token` via OIDC discovery, with `userinfo` fallback | User-confirmed; matches Medusa's current `auth-google`; robust for self-hosted Zitadel with custom domains |
| 4 | Endpoints are discovered, never hardcoded | Zitadel self-hosted instances use arbitrary domains |
| 5 | `clientAuthMethod` defaults to `client_secret_basic` | Zitadel's default for Web applications (differs from Google) |
| 6 | `version` set to `1.0.0` | As specified in the user's spec |
| 7 | No `register` support (throws `NOT_ALLOWED`) | Zitadel SSO requires prior provisioning of the user in Zitadel |
| 8 | `update()` not implemented | Base class provides it; Medusa's Google provider omits it |
| 9 | **Not** executed: `npm publish`, GitHub repo creation, git commits | Requires user credentials / is outside read-only Plan Mode |
| 10 | No test suite or CI | Per user's chosen deliverable ("package only") |

## Verification

Run from `/Users/mikolaj/projects/medusa-auth-zitadel`:

1. `npm install` — expect dependencies (`jsonwebtoken`, `jwks-rsa`, `tsup`, `typescript`, `@medusajs/framework`, type packages) to install without errors.
2. `npm run typecheck` — `tsc --noEmit` must report **0 errors**.
3. `npm run build` — must produce `dist/index.js`, `dist/index.mjs`, `dist/index.d.ts`, `dist/index.d.mts` (or equivalent declaration files) and exit 0.
4. Inspect `dist/index.d.ts` to confirm `ZitadelAuthProviderOptions` is exported and the default export type is a module provider.
5. `node -e "const m = require('./dist/index.js'); console.log(m.ZitadelAuthService.identifier, m.ZitadelAuthService.DISPLAY_NAME)"` — expect `zitadel Zitadel`.
6. **Manual end-to-end (documented in the README, not run here — needs a Zitadel instance):** create a Medusa v2 app, `npm install <path-to-this-package>`, add the provider to `medusa-config.ts`, then `POST /auth/customer/zitadel` → follow `location` → `POST /auth/customer/zitadel/callback` → expect `{ token, authIdentity }`.
