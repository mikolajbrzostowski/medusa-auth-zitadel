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
  /**
   * Extra callback URLs that may be passed per request as `callback_url`, in addition to `callbackUrl`.
   * Any other per-request `callback_url` is rejected. Exact string match. Default: none.
   */
  allowedCallbackUrls?: string[]
  /** Reject logins whose id_token does not have `email_verified: true`. Default: false. */
  requireVerifiedEmail?: boolean
}
