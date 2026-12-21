import { describe, expect, it } from "vitest"
import { existsSync } from "fs"
import { createRequire } from "module"
import path from "path"

const dist = path.resolve(__dirname, "../dist")
const built = existsSync(path.join(dist, "index.js"))

describe.skipIf(!built)("built package", () => {
  it("loads via CJS and exposes a Medusa module provider", () => {
    const mod = createRequire(import.meta.url)(path.join(dist, "index.js"))
    expect(mod.ZitadelAuthService.identifier).toBe("zitadel")
    expect(mod.default).toBeDefined()
  })

  it("loads via ESM", async () => {
    const mod = await import(path.join(dist, "index.mjs"))
    expect(mod.ZitadelAuthService.identifier).toBe("zitadel")
    expect(mod.default).toBeDefined()
  })
})
