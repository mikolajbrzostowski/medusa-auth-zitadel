import crypto from "crypto"
import jwt from "jsonwebtoken"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { ZitadelAuthService } from "../src/services/zitadel-auth"
import {
  CLIENT_ID,
  ISSUER,
  discoveryDoc,
  json,
  keys,
  logger,
  makeAuthIdentityService,
  jwksState,
  mockFetch,
  resetJwks,
  otherKeys,
  signIdToken,
} from "./helpers"

vi.mock("jwks-rsa", async () => {
  const h = await import("./helpers")
  return {
    default: () => ({
      getSigningKey: (kid: string, cb: (e: Error | null, k?: any) => void) => {
        h.jwksState.requests++
        const pub = h.jwksState.keys.get(kid)
        if (!pub) return cb(new Error(`Unable to find a signing key that matches '${kid}'`))
        cb(null, { getPublicKey: () => pub.export({ type: "spki", format: "pem" }).toString() })
      },
    }),
  }
})

const baseOptions = {
  issuer: ISSUER,
  clientId: CLIENT_ID,
  clientSecret: "s3cret/+",
  callbackUrl: "https://shop.test/cb",
}

const make = (opts: Record<string, unknown> = {}) =>
  new ZitadelAuthService({ logger } as any, { ...baseOptions, ...opts } as any)

const tokenUrl = discoveryDoc.token_endpoint

/** Runs authenticate() and returns the state key it stored. */
async function begin(svc: ZitadelAuthService, ids: any, body: any = {}) {
  const res = await svc.authenticate({ query: {}, body } as any, ids)
  const url = new URL((res as any).location)
  return { res, url, state: url.searchParams.get("state")! }
}

beforeEach(() => {
  vi.clearAllMocks()
  resetJwks()
})
afterEach(() => vi.unstubAllGlobals())

describe("static config", () => {
  it("exposes identifier and display name", () => {
    expect(ZitadelAuthService.identifier).toBe("zitadel")
    expect(ZitadelAuthService.DISPLAY_NAME).toBe("Zitadel")
  })

  it.each(["issuer", "clientId", "clientSecret", "callbackUrl"])(
    "validateOptions rejects missing %s",
    (key) => {
      const opts: any = { ...baseOptions }
      delete opts[key]
      expect(() => ZitadelAuthService.validateOptions(opts)).toThrow(key)
    }
  )

  it.each([
    ["non-URL issuer", { issuer: "not a url" }],
    ["http issuer", { issuer: "http://zitadel.example.com" }],
    ["http callbackUrl", { callbackUrl: "http://shop.example.com/cb" }],
    ["blank clientId", { clientId: "   " }],
    ["bad clientAuthMethod", { clientAuthMethod: "private_key_jwt" }],
    ["empty scope", { scope: " " }],
    ["bad allowedCallbackUrls", { allowedCallbackUrls: ["nope"] }],
  ])("validateOptions rejects %s", (_n, override) => {
    expect(() =>
      ZitadelAuthService.validateOptions({ ...baseOptions, ...override } as any)
    ).toThrow(/Zitadel auth provider/)
  })

  it("validateOptions allows http for localhost", () => {
    expect(() =>
      ZitadelAuthService.validateOptions({
        ...baseOptions,
        issuer: "http://localhost:8080",
        callbackUrl: "http://localhost:8000/cb",
      })
    ).not.toThrow()
  })

  it("validateOptions accepts valid options and rejects undefined", () => {
    expect(() => ZitadelAuthService.validateOptions(baseOptions)).not.toThrow()
    expect(() => ZitadelAuthService.validateOptions(undefined as any)).toThrow()
  })
})

describe("register", () => {
  it("is not allowed", async () => {
    await expect(make().register()).rejects.toThrow(/does not support registration/)
  })
})

describe("authenticate", () => {
  it("builds the authorize URL and stores state", async () => {
    mockFetch()
    const ids = makeAuthIdentityService()
    const { res, url, state } = await begin(make(), ids)

    expect(res.success).toBe(true)
    expect(url.origin + url.pathname).toBe(discoveryDoc.authorization_endpoint)
    expect(url.searchParams.get("client_id")).toBe(CLIENT_ID)
    expect(url.searchParams.get("redirect_uri")).toBe(baseOptions.callbackUrl)
    expect(url.searchParams.get("response_type")).toBe("code")
    expect(url.searchParams.get("scope")).toBe("openid profile email")
    expect(state).toMatch(/^[0-9a-f]{64}$/)

    const stored = ids.states.get(state)
    expect(stored.callback_url).toBe(baseOptions.callbackUrl)
    expect(ids.setState).toHaveBeenCalledWith(state, stored, 600)

    // PKCE (S256) and nonce
    expect(url.searchParams.get("code_challenge_method")).toBe("S256")
    const expectedChallenge = crypto
      .createHash("sha256")
      .update(stored.code_verifier)
      .digest("base64url")
    expect(url.searchParams.get("code_challenge")).toBe(expectedChallenge)
    expect(stored.code_verifier.length).toBeGreaterThanOrEqual(43)
    expect(url.searchParams.get("nonce")).toBe(stored.nonce)
  })

  it("always includes the openid scope", async () => {
    mockFetch()
    const { url } = await begin(make({ scope: "email profile" }), makeAuthIdentityService())
    expect(url.searchParams.get("scope")!.split(" ")).toContain("openid")
  })

  it("rejects a callback_url that is not allow-listed", async () => {
    mockFetch()
    const ids = makeAuthIdentityService()
    const res = await make().authenticate(
      { query: {}, body: { callback_url: "https://evil.test/cb" } } as any,
      ids
    )
    expect(res).toEqual({ success: false, error: "callback_url is not allowed" })
    expect(ids.setState).not.toHaveBeenCalled()
  })

  it("accepts the configured callbackUrl when passed explicitly", async () => {
    mockFetch()
    const res = await make().authenticate(
      { query: {}, body: { callback_url: baseOptions.callbackUrl } } as any,
      makeAuthIdentityService()
    )
    expect(res.success).toBe(true)
  })

  it("uses an allow-listed per-request callback_url and custom scope", async () => {
    mockFetch()
    const ids = makeAuthIdentityService()
    const { url, state } = await begin(
      make({ scope: "openid email", allowedCallbackUrls: ["https://other.test/cb"] }),
      ids,
      { callback_url: "https://other.test/cb" }
    )
    expect(url.searchParams.get("redirect_uri")).toBe("https://other.test/cb")
    expect(url.searchParams.get("scope")).toBe("openid email")
    expect(ids.states.get(state).callback_url).toBe("https://other.test/cb")
  })

  it("generates unique state per request", async () => {
    mockFetch()
    const ids = makeAuthIdentityService()
    const svc = make()
    const a = await begin(svc, ids)
    const b = await begin(svc, ids)
    expect(a.state).not.toBe(b.state)
  })

  it("returns provider errors from the query", async () => {
    const res = await make().authenticate(
      {
        query: { error: "access_denied", error_description: "nope", error_uri: "https://e" },
      } as any,
      makeAuthIdentityService()
    )
    expect(res).toEqual({ success: false, error: "access_denied: nope, read more at: https://e" })
  })

  it("formats provider errors without optional fields", async () => {
    const res = await make().authenticate(
      { query: { error: "access_denied" } } as any,
      makeAuthIdentityService()
    )
    expect(res).toEqual({ success: false, error: "access_denied" })
  })

  it("normalises a trailing slash on the issuer", async () => {
    const fetchMock = mockFetch()
    await begin(make({ issuer: `${ISSUER}///` }), makeAuthIdentityService())
    expect(fetchMock.mock.calls[0][0]).toBe(`${ISSUER}/.well-known/openid-configuration`)
  })
})

describe("discovery", () => {
  it("retries after a failed load instead of caching the failure", async () => {
    let calls = 0
    mockFetch({
      [`${ISSUER}/.well-known/openid-configuration`]: () =>
        ++calls === 1
          ? new Response("x", { status: 503, statusText: "Unavailable" })
          : json(discoveryDoc),
    })
    const svc = make()
    const ids = makeAuthIdentityService()
    await expect(svc.authenticate({ query: {}, body: {} } as any, ids)).rejects.toThrow(/503/)
    expect((await svc.authenticate({ query: {}, body: {} } as any, ids)).success).toBe(true)
    expect(calls).toBe(2)
  })

  it("rejects an issuer mismatch", async () => {
    mockFetch({
      [`${ISSUER}/.well-known/openid-configuration`]: () =>
        json({ ...discoveryDoc, issuer: "https://evil.test" }),
    })
    await expect(
      make().authenticate({ query: {}, body: {} } as any, makeAuthIdentityService())
    ).rejects.toThrow(/does not match/)
  })

  it("tolerates a trailing slash in the discovered issuer", async () => {
    mockFetch({
      [`${ISSUER}/.well-known/openid-configuration`]: () =>
        json({ ...discoveryDoc, issuer: `${ISSUER}/` }),
    })
    const res = await make().authenticate({ query: {}, body: {} } as any, makeAuthIdentityService())
    expect(res.success).toBe(true)
  })

  it("caches a successful load and dedupes concurrent calls", async () => {
    const fetchMock = mockFetch()
    const svc = make()
    const ids = makeAuthIdentityService()
    await Promise.all([
      svc.authenticate({ query: {}, body: {} } as any, ids),
      svc.authenticate({ query: {}, body: {} } as any, ids),
    ])
    await svc.authenticate({ query: {}, body: {} } as any, ids)
    const discoveryCalls = fetchMock.mock.calls.filter((c) =>
      String(c[0]).includes("openid-configuration")
    )
    expect(discoveryCalls).toHaveLength(1)
  })

  it("refreshes after the TTL and falls back to the cached document on failure", async () => {
    vi.useFakeTimers()
    try {
      let fail = false
      const fetchMock = mockFetch({
        [`${ISSUER}/.well-known/openid-configuration`]: () =>
          fail ? new Response("x", { status: 500, statusText: "err" }) : json(discoveryDoc),
      })
      const svc = make()
      const ids = makeAuthIdentityService()
      await svc.authenticate({ query: {}, body: {} } as any, ids)
      vi.setSystemTime(Date.now() + 61 * 60 * 1000)
      fail = true
      const res = await svc.authenticate({ query: {}, body: {} } as any, ids)
      expect(res.success).toBe(true)
      expect(logger.warn).toHaveBeenCalled()
      expect(
        fetchMock.mock.calls.filter((c) => String(c[0]).includes("openid-configuration"))
      ).toHaveLength(2)
    } finally {
      vi.useRealTimers()
    }
  })
})

describe("validateCallback", () => {
  const lastNonce = (ids: any) => ids.history.at(-1).nonce as string

  type TokenOpts = Parameters<typeof signIdToken>[1]

  /** Starts a flow and wires the token endpoint to return an id_token carrying that flow's nonce. */
  async function setup(
    opts: {
      options?: Record<string, unknown>
      claims?: Record<string, unknown>
      token?: TokenOpts
      nonce?: string
      rawResponse?: () => Response
    } = {}
  ) {
    const svc = make(opts.options)
    const ids = makeAuthIdentityService()
    const fetchMock = mockFetch({
      [tokenUrl]: () =>
        opts.rawResponse?.() ??
        json({
          id_token: signIdToken(
            { nonce: opts.nonce ?? lastNonce(ids), ...opts.claims },
            opts.token
          ),
        }),
    })
    const { state } = await begin(svc, ids)
    return { svc, ids, state, fetchMock }
  }

  const cb = (svc: ZitadelAuthService, ids: any, query: any, body: any = {}) =>
    svc.validateCallback({ query, body } as any, ids)

  const tokenCall = (fetchMock: any) => fetchMock.mock.calls.find((c: any) => c[0] === tokenUrl)!

  it("creates an identity on first login and maps claims", async () => {
    const { svc, ids, state } = await setup()
    const res: any = await cb(svc, ids, { code: "c", state })

    expect(res.success).toBe(true)
    expect(res.authIdentity.entity_id).toBe("user-1")
    expect(res.authIdentity.user_metadata).toEqual({
      name: "Jane",
      email: "a@b.c",
      email_verified: true,
    })
    expect(ids.create).toHaveBeenCalledTimes(1)
  })

  it("reuses an existing identity on subsequent login", async () => {
    const { svc, ids, state } = await setup()
    ids.identities.set("user-1", { id: "au_existing", entity_id: "user-1" })
    const res: any = await cb(svc, ids, { code: "c", state })
    expect(res.authIdentity.id).toBe("au_existing")
    expect(ids.create).not.toHaveBeenCalled()
  })

  it("accepts code and state from the body", async () => {
    const { svc, ids, state } = await setup()
    expect((await cb(svc, ids, {}, { code: "c", state })).success).toBe(true)
  })

  it("state is single-use (replay is rejected)", async () => {
    const { svc, ids, state } = await setup()
    expect((await cb(svc, ids, { code: "c", state })).success).toBe(true)
    const replay: any = await cb(svc, ids, { code: "c", state })
    expect(replay.success).toBe(false)
    expect(replay.error).toMatch(/session expired/)
  })

  it("sends the PKCE code_verifier and the stored redirect_uri", async () => {
    const { svc, ids, state, fetchMock } = await setup()
    const verifier = ids.states.get(state).code_verifier
    await cb(svc, ids, { code: "the-code", state })
    const body = tokenCall(fetchMock)[1].body as URLSearchParams
    expect(body.get("grant_type")).toBe("authorization_code")
    expect(body.get("code")).toBe("the-code")
    expect(body.get("code_verifier")).toBe(verifier)
    expect(body.get("redirect_uri")).toBe(baseOptions.callbackUrl)
  })

  it("sends client_secret_basic credentials, URL-encoded, by default", async () => {
    const { svc, ids, state, fetchMock } = await setup()
    await cb(svc, ids, { code: "c", state })
    const init = tokenCall(fetchMock)[1]
    const expected = Buffer.from(
      `${encodeURIComponent(CLIENT_ID)}:${encodeURIComponent("s3cret/+")}`
    ).toString("base64")
    expect(init.headers.Authorization).toBe(`Basic ${expected}`)
    expect((init.body as URLSearchParams).has("client_secret")).toBe(false)
  })

  it("sends credentials in the body for client_secret_post", async () => {
    const { svc, ids, state, fetchMock } = await setup({
      options: { clientAuthMethod: "client_secret_post" },
    })
    await cb(svc, ids, { code: "c", state })
    const init = tokenCall(fetchMock)[1]
    expect(init.headers.Authorization).toBeUndefined()
    expect((init.body as URLSearchParams).get("client_id")).toBe(CLIENT_ID)
    expect((init.body as URLSearchParams).get("client_secret")).toBe("s3cret/+")
  })

  it("uses the stored per-request callback_url as redirect_uri", async () => {
    const svc = make({ allowedCallbackUrls: ["https://other.test/cb"] })
    const ids = makeAuthIdentityService()
    const fetchMock = mockFetch({
      [tokenUrl]: () => json({ id_token: signIdToken({ nonce: lastNonce(ids) }) }),
    })
    const { state } = await begin(svc, ids, { callback_url: "https://other.test/cb" })
    await cb(svc, ids, { code: "c", state })
    expect((tokenCall(fetchMock)[1].body as URLSearchParams).get("redirect_uri")).toBe(
      "https://other.test/cb"
    )
  })

  it("returns provider errors", async () => {
    const res = await cb(make(), makeAuthIdentityService(), {
      error: "access_denied",
      error_description: "d",
    })
    expect(res).toEqual({ success: false, error: "access_denied: d" })
  })

  it("fails without a code or with a non-string code", async () => {
    const { svc, ids, state } = await setup()
    expect(await cb(svc, ids, { state })).toEqual({ success: false, error: "No code provided" })
    expect((await cb(svc, ids, { code: { $ne: "" }, state })).success).toBe(false)
  })

  it("fails on unknown, missing or non-string state without calling getState(undefined)", async () => {
    const { svc, ids } = await setup()
    expect((await cb(svc, ids, { code: "c", state: "bogus" })).success).toBe(false)
    ids.getState.mockClear()
    expect((await cb(svc, ids, { code: "c" })).success).toBe(false)
    expect((await cb(svc, ids, { code: "c", state: ["a"] })).success).toBe(false)
    expect(ids.getState).not.toHaveBeenCalled()
  })

  it("rejects state entries that lack PKCE data", async () => {
    const { svc, ids } = await setup()
    ids.states.set("legacy", { callback_url: baseOptions.callbackUrl })
    expect((await cb(svc, ids, { code: "c", state: "legacy" })).success).toBe(false)
  })

  describe("failure handling", () => {
    const expectGeneric = (res: any, logPattern: RegExp) => {
      expect(res).toEqual({ success: false, error: "Authentication with Zitadel failed" })
      expect(logger.warn).toHaveBeenCalledWith(expect.stringMatching(logPattern))
    }

    it("token endpoint failure is generic to the client, detailed in logs", async () => {
      const { svc, ids, state } = await setup({
        rawResponse: () => new Response("", { status: 400, statusText: "Bad Request" }),
      })
      expectGeneric(await cb(svc, ids, { code: "c", state }), /400/)
    })

    it("non-JSON token response", async () => {
      const { svc, ids, state } = await setup({
        rawResponse: () => new Response("<html>", { status: 200 }),
      })
      expectGeneric(await cb(svc, ids, { code: "c", state }), /non-JSON/)
    })

    it("token response without id_token", async () => {
      const { svc, ids, state } = await setup({ rawResponse: () => json({ access_token: "at" }) })
      expectGeneric(await cb(svc, ids, { code: "c", state }), /id_token/)
    })
  })

  describe("id_token verification", () => {
    const run = async (opts: Parameters<typeof setup>[0], pattern: RegExp) => {
      const { svc, ids, state } = await setup(opts)
      const res: any = await cb(svc, ids, { code: "c", state })
      expect(res.success).toBe(false)
      expect(logger.warn).toHaveBeenCalledWith(expect.stringMatching(pattern))
    }

    it("rejects a token signed with an unknown key", () =>
      run({ token: { key: otherKeys.privateKey } }, /invalid signature/))

    it("rejects an unknown kid", () => run({ token: { kid: "nope" } }, /signing key/))

    it("rejects an expired token (beyond clock tolerance)", () =>
      run({ token: { expiresIn: -120 } }, /expired/))

    it("accepts a token expired within clock tolerance", async () => {
      const { svc, ids, state } = await setup({ token: { expiresIn: -10 } })
      expect((await cb(svc, ids, { code: "c", state })).success).toBe(true)
    })

    it("rejects a wrong audience", () => run({ token: { audience: "someone-else" } }, /audience/))

    it("rejects a wrong issuer", () => run({ token: { issuer: "https://evil.test" } }, /issuer/))

    it("rejects a nonce mismatch", () => run({ nonce: "attacker-nonce" }, /nonce/))

    it("rejects a missing nonce", async () => {
      const svc = make()
      const ids = makeAuthIdentityService()
      mockFetch({ [tokenUrl]: () => json({ id_token: signIdToken() }) })
      const { state } = await begin(svc, ids)
      expect((await cb(svc, ids, { code: "c", state })).success).toBe(false)
      expect(logger.warn).toHaveBeenCalledWith(expect.stringMatching(/nonce/))
    })

    const multiAud = async (azp?: string) => {
      const { svc, ids, state } = await setup()
      const t = jwt.sign(
        { sub: "x", nonce: ids.history.at(-1).nonce, ...(azp ? { azp } : {}) },
        keys.privateKey,
        {
          algorithm: "RS256",
          keyid: "kid-1",
          issuer: ISSUER,
          audience: [CLIENT_ID, "other"],
        }
      )
      mockFetch({ [tokenUrl]: () => json({ id_token: t }) })
      return cb(svc, ids, { code: "c", state })
    }

    it("rejects multiple audiences without a matching azp", async () => {
      expect((await multiAud()).success).toBe(false)
      expect(logger.warn).toHaveBeenCalledWith(expect.stringMatching(/azp/))
    })

    it("accepts multiple audiences when azp is this client", async () => {
      expect((await multiAud(CLIENT_ID)).success).toBe(true)
    })

    it("rejects alg=none", async () => {
      const header = Buffer.from(
        JSON.stringify({ alg: "none", typ: "JWT", kid: "kid-1" })
      ).toString("base64url")
      const { svc, ids, state } = await setup({ rawResponse: () => json({ id_token: "x" }) })
      const payload = Buffer.from(
        JSON.stringify({
          sub: "x",
          iss: ISSUER,
          aud: CLIENT_ID,
          nonce: lastNonce(ids),
          exp: Math.floor(Date.now() / 1000) + 60,
        })
      ).toString("base64url")
      mockFetch({ [tokenUrl]: () => json({ id_token: `${header}.${payload}.` }) })
      expect((await cb(svc, ids, { code: "c", state })).success).toBe(false)
    })

    it("rejects HS256 tokens", async () => {
      const { svc, ids, state } = await setup()
      const hs = jwt.sign({ sub: "x", nonce: lastNonce(ids) }, "secret", {
        algorithm: "HS256",
        keyid: "kid-1",
        issuer: ISSUER,
        audience: CLIENT_ID,
      })
      mockFetch({ [tokenUrl]: () => json({ id_token: hs }) })
      expect((await cb(svc, ids, { code: "c", state })).success).toBe(false)
    })

    it("rejects an RS512 token when discovery only advertises RS256", async () => {
      const { svc, ids, state } = await setup({ token: { alg: "RS512" } })
      expect((await cb(svc, ids, { code: "c", state })).success).toBe(false)
    })

    it("accepts an algorithm advertised by discovery", async () => {
      const svc = make()
      const ids = makeAuthIdentityService()
      mockFetch({
        [`${ISSUER}/.well-known/openid-configuration`]: () =>
          json({ ...discoveryDoc, id_token_signing_alg_values_supported: ["RS256", "RS512"] }),
        [tokenUrl]: () =>
          json({ id_token: signIdToken({ nonce: lastNonce(ids) }, { alg: "RS512" }) }),
      })
      const { state } = await begin(svc, ids)
      expect((await cb(svc, ids, { code: "c", state })).success).toBe(true)
    })

    it("ignores unsafe algorithms advertised by discovery", async () => {
      const svc = make()
      const ids = makeAuthIdentityService()
      const hs = jwt.sign({ sub: "x" }, "secret", {
        algorithm: "HS256",
        keyid: "kid-1",
        issuer: ISSUER,
        audience: CLIENT_ID,
      })
      mockFetch({
        [`${ISSUER}/.well-known/openid-configuration`]: () =>
          json({ ...discoveryDoc, id_token_signing_alg_values_supported: ["HS256", "none"] }),
        [tokenUrl]: () => json({ id_token: hs }),
      })
      const { state } = await begin(svc, ids)
      expect((await cb(svc, ids, { code: "c", state })).success).toBe(false)
    })

    it("rejects a token without a kid", async () => {
      const { svc, ids, state } = await setup()
      const t = jwt.sign({ sub: "x", nonce: lastNonce(ids) }, keys.privateKey, {
        algorithm: "RS256",
        issuer: ISSUER,
        audience: CLIENT_ID,
      })
      mockFetch({ [tokenUrl]: () => json({ id_token: t }) })
      await cb(svc, ids, { code: "c", state })
      expect(logger.warn).toHaveBeenCalledWith(expect.stringMatching(/kid/))
    })

    it("rejects a token without sub", async () => {
      const { svc, ids, state } = await setup()
      const t = jwt.sign({ email: "a@b.c", nonce: lastNonce(ids) }, keys.privateKey, {
        algorithm: "RS256",
        keyid: "kid-1",
        issuer: ISSUER,
        audience: CLIENT_ID,
      })
      mockFetch({ [tokenUrl]: () => json({ id_token: t }) })
      const res: any = await cb(svc, ids, { code: "c", state })
      expect(res.error).toMatch(/sub/)
    })

    it("accepts a token signed with a newly published key (rotation)", async () => {
      jwksState.keys.set("kid-2", otherKeys.publicKey)
      const { svc, ids, state } = await setup({
        token: { key: otherKeys.privateKey, kid: "kid-2" },
      })
      expect((await cb(svc, ids, { code: "c", state })).success).toBe(true)
    })
  })

  describe("requireVerifiedEmail", () => {
    it("rejects unverified email when enabled", async () => {
      const { svc, ids, state } = await setup({
        options: { requireVerifiedEmail: true },
        claims: { email_verified: false },
      })
      expect(await cb(svc, ids, { code: "c", state })).toEqual({
        success: false,
        error: "Zitadel account email is not verified",
      })
      expect(ids.create).not.toHaveBeenCalled()
    })

    it("rejects a missing email_verified claim when enabled", async () => {
      const { svc, ids, state } = await setup({
        options: { requireVerifiedEmail: true },
        claims: { email_verified: undefined },
      })
      expect((await cb(svc, ids, { code: "c", state })).success).toBe(false)
    })

    it("accepts verified email when enabled", async () => {
      const { svc, ids, state } = await setup({ options: { requireVerifiedEmail: true } })
      expect((await cb(svc, ids, { code: "c", state })).success).toBe(true)
    })

    it("allows unverified email by default", async () => {
      const { svc, ids, state } = await setup({ claims: { email_verified: false } })
      expect((await cb(svc, ids, { code: "c", state })).success).toBe(true)
    })
  })

  it("returns failure when identity lookup fails with a non-NOT_FOUND error", async () => {
    const { svc, ids, state } = await setup()
    ids.retrieve.mockRejectedValueOnce(new Error("db down"))
    expect(await cb(svc, ids, { code: "c", state })).toEqual({
      success: false,
      error: "Authentication with Zitadel failed",
    })
    expect(logger.warn).toHaveBeenCalledWith(expect.stringMatching(/db down/))
  })
})
