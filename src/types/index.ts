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
