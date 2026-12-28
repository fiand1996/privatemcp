import { McpProviderKind } from "@repo/contracts";
import { CONFIG } from "../../../../common/config/index.js";
import { ServersService } from "../../../servers/service/servers.service.js";
import { defineMcpModule } from "../../core/define-module.js";
import { assertServerAllowed } from "./helpers.js";
import { systemTools } from "./tools/system.tools.js";
import { fileTools } from "./tools/files.tools.js";
import { execTools } from "./tools/exec.tools.js";
import { serviceTools } from "./tools/services.tools.js";
import { serverOpsPrompts } from "./prompts.js";

export const serverOpsModule = defineMcpModule({
  id: "server-ops",
  name: "Server Ops",
  description:
    "Manage local and remote SSH hosts: filesystem operations with auto-backup rollback, shell & async jobs, systemd, and Docker/Compose.",
  version: CONFIG.APP_VERSION,
  kind: McpProviderKind.BUILTIN,
  tools: [...systemTools, ...fileTools, ...execTools, ...serviceTools],
  prompts: serverOpsPrompts,
  authorizeTarget: (serverId, ctx) => {
    assertServerAllowed(ctx.token, serverId);
    const server = ServersService.getById(serverId);
    return { id: server.id, name: server.name };
  },
});
