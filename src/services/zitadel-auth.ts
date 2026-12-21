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

const FETCH_TIMEOUT_MS = 10_000
const STATE_TTL_SECONDS = 600
const CLOCK_TOLERANCE_SECONDS = 30
const ALLOWED_ALGS = /^(RS|PS|ES)(256|384|512)$/
const GENERIC_AUTH_ERROR = "Authentication with Zitadel failed"

const b64url = (buf: Buffer) => buf.toString("base64url")

function parseUrl(value: unknown): URL | null {
  if (typeof value !== "string") return null
  try {
    return new URL(value)
  } catch {
    return null
  }
}

function isSecureOrLocal(url: URL): boolean {
  return (
    url.protocol === "https:" ||
    (url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))
  )
}
const DISCOVERY_TTL_MS = 60 * 60 * 1000

type InjectedDependencies = {
  logger: Logger
}

interface OidcDiscoveryDocument {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  jwks_uri: string
  id_token_signing_alg_values_supported?: string[]
}

interface ZitadelTokenResponse {
  id_token?: string
}

export class ZitadelAuthService extends AbstractAuthModuleProvider {
  static identifier = "zitadel"
  static DISPLAY_NAME = "Zitadel"

  protected config_: ZitadelAuthProviderOptions
  protected logger_: Logger
  protected jwks_?: JwksClient
  protected discovery_?: OidcDiscoveryDocument
  protected discoveryPromise_?: Promise<OidcDiscoveryDocument>
  protected discoveryLoadedAt_ = 0

  static validateOptions(options: ZitadelAuthProviderOptions) {
    const fail = (message: string): never => {
      throw new MedusaError(MedusaError.Types.INVALID_DATA, `Zitadel auth provider: ${message}`)
    }

    for (const key of ["issuer", "clientId", "clientSecret", "callbackUrl"] as const) {
      const value = options?.[key]
      if (typeof value !== "string" || !value.trim()) {
        fail(`"${key}" is required in the provider options.`)
      }
    }

    for (const key of ["issuer", "callbackUrl"] as const) {
      const url = parseUrl(options[key])
      if (!url || !isSecureOrLocal(url)) {
        fail(`"${key}" must be a valid https URL (http is only allowed for localhost).`)
      }
    }

    if (
      options.scope !== undefined &&
      (typeof options.scope !== "string" || !options.scope.trim())
    ) {
      fail(`"scope" must be a non-empty string.`)
    }

    if (
      options.clientAuthMethod !== undefined &&
      !["client_secret_basic", "client_secret_post"].includes(options.clientAuthMethod)
    ) {
      fail(`"clientAuthMethod" must be "client_secret_basic" or "client_secret_post".`)
    }

    if (options.allowedCallbackUrls !== undefined) {
      const list = options.allowedCallbackUrls
      if (
        !Array.isArray(list) ||
        list.some((u) => {
          const url = parseUrl(u)
          return !url || !isSecureOrLocal(url)
        })
      ) {
        fail(`"allowedCallbackUrls" must be an array of valid https URLs.`)
      }
    }
  }

  constructor({ logger }: InjectedDependencies, options: ZitadelAuthProviderOptions) {
    // The base class declares no constructor parameters but reads the container
    // from its first argument at runtime (documented Medusa pattern).
    // @ts-expect-error base class declares no constructor parameters
    // eslint-disable-next-line prefer-rest-params
    super(...arguments)
    this.config_ = options
    this.logger_ = logger
  }

  // --- discovery -----------------------------------------------------------

  protected get issuer_(): string {
    return this.config_.issuer.replace(/\/+$/, "")
  }

  protected async getDiscovery_(): Promise<OidcDiscoveryDocument> {
    const fresh = this.discovery_ && Date.now() - this.discoveryLoadedAt_ < DISCOVERY_TTL_MS
    if (fresh) {
      return this.discovery_!
    }
    if (!this.discoveryPromise_) {
      // Never cache a failed load: clear the in-flight promise either way so the
      // next login attempt retries. A stale document is kept on refresh failure.
      this.discoveryPromise_ = this.loadDiscovery_()
        .catch((error) => {
          if (this.discovery_) {
            this.logger_.warn(
              `Zitadel discovery refresh failed, using cached document: ${(error as Error).message}`
            )
            return this.discovery_
          }
          throw error
        })
        .finally(() => {
          this.discoveryPromise_ = undefined
        })
    }
    return this.discoveryPromise_
  }

  private async loadDiscovery_(): Promise<OidcDiscoveryDocument> {
    const url = `${this.issuer_}/.well-known/openid-configuration`
    const res = await fetch(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) })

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

    if (!this.jwks_ || this.discovery_?.jwks_uri !== doc.jwks_uri) {
      this.jwks_ = jwksClient({
        jwksUri: doc.jwks_uri,
        cache: true,
        rateLimit: true,
        timeout: FETCH_TIMEOUT_MS,
      })
    }
    this.discovery_ = doc
    this.discoveryLoadedAt_ = Date.now()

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

    if (!this.jwks_) {
      callback(new Error("Zitadel JWKS client is not initialised"))
      return
    }

    this.jwks_.getSigningKey(header.kid, (err, key) => {
      if (err || !key) {
        callback(err ?? new Error("Unable to resolve Zitadel signing key"))
        return
      }
      callback(null, key.getPublicKey())
    })
  }

  protected formatProviderError_(query: Record<string, string>): string {
    const parts = [query.error, query.error_description].filter(Boolean)
    const message = parts.join(": ")
    return query.error_uri ? `${message}, read more at: ${query.error_uri}` : message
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
    const query: Record<string, string> = req.query ?? {}
    const body: Record<string, string> = req.body ?? {}

    if (query.error) {
      return { success: false, error: this.formatProviderError_(query) }
    }

    const requested = body?.callback_url
    const allowed = [this.config_.callbackUrl, ...(this.config_.allowedCallbackUrls ?? [])]
    if (requested !== undefined && !allowed.includes(requested)) {
      return { success: false, error: "callback_url is not allowed" }
    }
    const callbackUrl = requested ?? this.config_.callbackUrl

    const discovery = await this.getDiscovery_()
    const stateKey = crypto.randomBytes(32).toString("hex")
    const codeVerifier = b64url(crypto.randomBytes(32))
    const codeChallenge = b64url(crypto.createHash("sha256").update(codeVerifier).digest())
    const nonce = crypto.randomBytes(16).toString("hex")

    await authIdentityService.setState(
      stateKey,
      { callback_url: callbackUrl, code_verifier: codeVerifier, nonce },
      STATE_TTL_SECONDS
    )

    const scopes = new Set(
      (this.config_.scope ?? "openid profile email").split(/\s+/).filter(Boolean)
    )
    scopes.add("openid")

    const authUrl = new URL(discovery.authorization_endpoint)
    authUrl.searchParams.set("client_id", this.config_.clientId)
    authUrl.searchParams.set("redirect_uri", callbackUrl)
    authUrl.searchParams.set("response_type", "code")
    authUrl.searchParams.set("scope", [...scopes].join(" "))
    authUrl.searchParams.set("state", stateKey)
    authUrl.searchParams.set("nonce", nonce)
    authUrl.searchParams.set("code_challenge", codeChallenge)
    authUrl.searchParams.set("code_challenge_method", "S256")

    return { success: true, location: authUrl.toString() }
  }

  async validateCallback(
    req: AuthenticationInput,
    authIdentityService: AuthIdentityProviderService
  ): Promise<AuthenticationResponse> {
    const query: Record<string, string> = req.query ?? {}
    const body: Record<string, string> = req.body ?? {}

    if (query.error) {
      return { success: false, error: this.formatProviderError_(query) }
    }

    const code = query?.code ?? body?.code
    if (typeof code !== "string" || !code) {
      return { success: false, error: "No code provided" }
    }

    const stateKey = query?.state ?? body?.state
    if (typeof stateKey !== "string" || !stateKey) {
      return { success: false, error: "No state provided, or session expired" }
    }

    // getState consumes the entry, so a state value can be used only once.
    const state = await authIdentityService.getState(stateKey)
    if (
      !state ||
      typeof state.callback_url !== "string" ||
      typeof state.code_verifier !== "string" ||
      typeof state.nonce !== "string"
    ) {
      return { success: false, error: "No state provided, or session expired" }
    }

    const discovery = await this.getDiscovery_()

    try {
      const tokens = await this.exchangeCode_(
        discovery,
        code,
        state.callback_url,
        state.code_verifier
      )
      return await this.verify_(tokens, discovery, state.nonce, authIdentityService)
    } catch (error) {
      this.logger_.warn(`Zitadel callback validation failed: ${(error as Error).message}`)
      return { success: false, error: GENERIC_AUTH_ERROR }
    }
  }

  // --- internals -----------------------------------------------------------

  protected async exchangeCode_(
    discovery: OidcDiscoveryDocument,
    code: string,
    redirectUri: string,
    codeVerifier: string
  ): Promise<ZitadelTokenResponse> {
    const params = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      code_verifier: codeVerifier,
    })

    const headers: Record<string, string> = {
      "Content-Type": "application/x-www-form-urlencoded",
    }

    const method = this.config_.clientAuthMethod ?? "client_secret_basic"
    if (method === "client_secret_basic") {
      const credentials = `${encodeURIComponent(
        this.config_.clientId
      )}:${encodeURIComponent(this.config_.clientSecret)}`
      headers.Authorization = `Basic ${Buffer.from(credentials).toString("base64")}`
    } else {
      params.set("client_id", this.config_.clientId)
      params.set("client_secret", this.config_.clientSecret)
    }

    const res = await fetch(discovery.token_endpoint, {
      method: "POST",
      headers,
      body: params,
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    })

    if (!res.ok) {
      throw new MedusaError(
        MedusaError.Types.INVALID_DATA,
        `Could not exchange token with Zitadel: ${res.status} ${res.statusText}`
      )
    }

    let body: unknown
    try {
      body = await res.json()
    } catch {
      throw new MedusaError(
        MedusaError.Types.INVALID_DATA,
        "Zitadel token endpoint returned a non-JSON response"
      )
    }

    const idToken = (body as ZitadelTokenResponse | null)?.id_token
    if (typeof idToken !== "string" || !idToken) {
      throw new MedusaError(
        MedusaError.Types.INVALID_DATA,
        "Zitadel token response did not contain an id_token"
      )
    }

    return { id_token: idToken }
  }

  protected async verify_(
    tokens: ZitadelTokenResponse,
    discovery: OidcDiscoveryDocument,
    expectedNonce: string,
    authIdentityService: AuthIdentityProviderService
  ): Promise<AuthenticationResponse> {
    const supported = (discovery.id_token_signing_alg_values_supported ?? []).filter((alg) =>
      ALLOWED_ALGS.test(alg)
    ) as jwt.Algorithm[]

    const decoded = await verifyJwt(tokens.id_token!, this.getSigningKey_, {
      algorithms: supported.length ? supported : ["RS256"],
      audience: this.config_.clientId,
      issuer: discovery.issuer,
      clockTolerance: CLOCK_TOLERANCE_SECONDS,
    })

    if (!decoded || typeof decoded === "string") {
      throw new MedusaError(MedusaError.Types.UNAUTHORIZED, "Invalid id_token")
    }

    const payload: JwtPayload = decoded

    if (payload.nonce !== expectedNonce) {
      throw new MedusaError(MedusaError.Types.UNAUTHORIZED, "id_token nonce mismatch")
    }

    // Multiple audiences require azp to identify us as the authorized party.
    if (
      Array.isArray(payload.aud) &&
      payload.aud.length > 1 &&
      payload.azp !== this.config_.clientId
    ) {
      throw new MedusaError(MedusaError.Types.UNAUTHORIZED, "id_token azp mismatch")
    }

    if (this.config_.requireVerifiedEmail && payload.email_verified !== true) {
      return { success: false, error: "Zitadel account email is not verified" }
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
        authIdentity = await authIdentityService.create({
          entity_id,
          user_metadata: userMetadata,
        })
      } else {
        throw error // handled by validateCallback: logged, generic message to the client
      }
    }

    return { success: true, authIdentity }
  }
}

export default ZitadelAuthService
