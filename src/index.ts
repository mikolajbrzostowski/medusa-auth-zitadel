import { ModuleProvider, Modules } from "@medusajs/framework/utils"
import { ZitadelAuthService } from "./services/zitadel-auth"

export * from "./types"
export { ZitadelAuthService }

export default ModuleProvider(Modules.AUTH, {
  services: [ZitadelAuthService],
})
