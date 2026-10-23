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

type InjectedDependencies = {
  logger: Logger
}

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

  constructor(
    { logger }: InjectedDependencies,
    options: ZitadelAuthProviderOptions
  ) {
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
    if (this.discovery_) {
      return this.discovery_
    }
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

    this.jwks_ = jwksClient({
      jwksUri: doc.jwks_uri,
      cache: true,
      rateLimit: true,
    })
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
    const query: Record<string, string> = req.query ?? {}
    const body: Record<string, string> = req.body ?? {}

    if (query.error) {
      return {
        success: false,
        error: `${query.error_description}, read more at: ${query.error_uri}`,
      }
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
    const query: Record<string, string> = req.query ?? {}
    const body: Record<string, string> = req.body ?? {}

    if (query.error) {
      return {
        success: false,
        error: `${query.error_description}, read more at: ${query.error_uri}`,
      }
    }

    const code = query?.code ?? body?.code
    if (!code) {
      return { success: false, error: "No code provided" }
    }

    const state = await authIdentityService.getState(
      (query?.state ?? body?.state) as string
    )
    if (!state) {
      return { success: false, error: "No state provided, or session expired" }
    }

    const discovery = await this.getDiscovery_()

    try {
      const tokens = await this.exchangeCode_(
        discovery,
        code,
        state.callback_url as string
      )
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
    })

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
      return {
        success: false,
        error: "Zitadel returned neither an id_token nor a userinfo endpoint",
      }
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
        return { success: false, error: (error as Error).message }
      }
    }

    return { success: true, authIdentity }
  }
}

export default ZitadelAuthService
