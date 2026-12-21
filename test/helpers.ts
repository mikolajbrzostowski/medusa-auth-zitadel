import crypto from "crypto"
import jwt from "jsonwebtoken"
import { vi } from "vitest"

export const ISSUER = "https://zitadel.test"
export const CLIENT_ID = "client-1"
export const KID = "kid-1"

export const keys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 })
export const otherKeys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 })

export const discoveryDoc = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/oauth/v2/authorize`,
  token_endpoint: `${ISSUER}/oauth/v2/token`,
  userinfo_endpoint: `${ISSUER}/oauth/v2/userinfo`,
  jwks_uri: `${ISSUER}/oauth/v2/keys`,
}

export function jwk(publicKey: crypto.KeyObject, kid = KID) {
  return { ...publicKey.export({ format: "jwk" }), kid, use: "sig", alg: "RS256" }
}

export function signIdToken(
  claims: Record<string, unknown> = {},
  opts: {
    key?: crypto.KeyObject
    kid?: string
    alg?: jwt.Algorithm
    expiresIn?: number
    issuer?: string
    audience?: string
  } = {}
) {
  return jwt.sign(
    { sub: "user-1", email: "a@b.c", name: "Jane", email_verified: true, ...claims },
    opts.key ?? keys.privateKey,
    {
      algorithm: opts.alg ?? "RS256",
      keyid: opts.kid ?? KID,
      issuer: opts.issuer ?? ISSUER,
      audience: opts.audience ?? CLIENT_ID,
      expiresIn: opts.expiresIn ?? 300,
    }
  )
}

type Handler = (url: string, init?: RequestInit) => Response | Promise<Response>

/** Keys served by the mocked jwks-rsa client (jwks-rsa uses its own HTTP stack, not global fetch). */
export const jwksState = { keys: new Map<string, crypto.KeyObject>(), requests: 0 }
export function resetJwks() {
  jwksState.keys = new Map([[KID, keys.publicKey]])
  jwksState.requests = 0
}

export function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  })
}

/** Installs a fetch mock. `overrides` map a URL to a handler; defaults serve discovery + JWKS. */
export function mockFetch(overrides: Record<string, Handler> = {}) {
  const fn = vi.fn(async (input: any, init?: RequestInit) => {
    const url = typeof input === "string" ? input : (input.url ?? String(input))
    if (overrides[url]) return overrides[url](url, init)
    if (url === `${ISSUER}/.well-known/openid-configuration`) return json(discoveryDoc)
    return new Response("not found", { status: 404, statusText: "Not Found" })
  })
  vi.stubGlobal("fetch", fn)
  return fn
}

export function makeAuthIdentityService(existing?: Record<string, any>) {
  const states = new Map<string, any>()
  const history: any[] = []
  const identities = new Map<string, any>(Object.entries(existing ?? {}))
  return {
    states,
    history,
    identities,
    setState: vi.fn(async (k: string, v: any) => (history.push(v), void states.set(k, v))),
    getState: vi.fn(async (k: string) => {
      const v = states.get(k)
      states.delete(k) // Medusa consumes state on read
      return v ?? null
    }),
    retrieve: vi.fn(async ({ entity_id }: any) => {
      const i = identities.get(entity_id)
      if (!i) {
        const { MedusaError } = await import("@medusajs/framework/utils")
        throw new MedusaError(MedusaError.Types.NOT_FOUND, "not found")
      }
      return i
    }),
    create: vi.fn(async (data: any) => {
      const i = { id: `au_${data.entity_id}`, ...data }
      identities.set(data.entity_id, i)
      return i
    }),
    update: vi.fn(),
  } as any
}

export const logger = { warn: vi.fn(), info: vi.fn(), error: vi.fn(), debug: vi.fn() } as any
