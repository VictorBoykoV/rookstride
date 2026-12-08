import { randomBytes } from "node:crypto";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import { cancelWorkerTurnName, isWorkspaceTool, workerTurnPattern } from "./workspace-tool-contract.mjs";

// Selection is local. The worker takes its target exclusively from the grant.
// Compatibility with hosted candidates released before capability metadata.
const legacy = new Set([
  "vpn_status", "vpn_usage", "vpn_health", "vpn_guest_count", "vpn_dns_filter", "vpn_dns_preset",
  "vpn_protocols", "vpn_users", "vpn_account_traffic", "vpn_active_sessions", "vpn_support_report",
  "vpn_protocol_install_plan", "vpn_protocol_install_status", "apply_browser_approved_protocol_install",
  "apply_browser_approved_dns_preset", "apply_browser_approved_dns_protection", "repair_browser_approved_xhttp_dns",
  "apply_browser_approved_guest_creation", "apply_browser_approved_guest_revocation", "apply_browser_approved_exit_dns",
  "apply_browser_approved_usage_history", "disconnect_browser_approved_session", "prepare_approved_device_profile",
  "prepare_approved_pair_backup", "check_approved_pair_backup", "vpn_pair_restore_status", "start_approved_pair_restore",
  "vpn_pair_replacement_status", "apply_browser_approved_pair_prepare", "apply_browser_approved_pair_accept",
  "apply_browser_approved_pair_rollback", "ubuntu_reinstall_status", "vpn_removal_status",
  "apply_browser_approved_ubuntu_reinstall", "apply_browser_approved_vpn_removal",
  "vpn_administrator_inventory", "vpn_administrator_audit", "vpn_administrator_invitation_status",
  "prepare_approved_administrator_invitation", "apply_approved_administrator_role", "revoke_approved_administrator_access",
]);
export function eligiblePortfolioTool(tool) {
  if ((!isWorkspaceTool(tool) && !legacy.has(tool.name)) || tool.inputSchema?.type !== "object" ||
      tool.inputSchema.additionalProperties !== false || typeof tool.description !== "string" || tool.description.length > 300) return false;
  const properties = tool.inputSchema.properties ?? {};
  if (tool.name === cancelWorkerTurnName) {
    return Object.keys(properties).length === 1 && properties.turn?.type === "string" &&
      properties.turn.pattern === workerTurnPattern.source && tool.inputSchema.required?.length === 1 && tool.inputSchema.required[0] === "turn";
  }
  return Object.keys(properties).length === 0;
}
const config = z.strictObject({
  version: z.literal(1), endpoint: z.string().max(2048),
  setups: z.array(z.strictObject({
    label: z.string().min(1).max(80).refine((value) => value === value.trim() && !/[\p{C}]/u.test(value)),
    grant: z.string().regex(/^rs_mcp_[A-Za-z0-9_-]{43}$/),
  })).min(1).max(8),
});
const text = (value) => ({ content: [{ type: "text", text: JSON.stringify(value) }] });
const failed = () => ({ isError: true, content: [{ type: "text", text: "This operation is unavailable for the selected setup. Check its grant in the owner's workspace." }] });
const listName = "workspace_list_setups";
const listTool = { name: listName, description: "List setup labels, local handles, availability and currently approved operations.",
  inputSchema: { type: "object", properties: {}, additionalProperties: false }, annotations: { readOnlyHint: true } };

export function parsePortfolio(input) {
  const { endpoint, setups } = config.parse(input);
  const url = new URL(endpoint);
  const loopback = ["127.0.0.1", "[::1]"].includes(url.hostname);
  if ((url.protocol !== "https:" && !(loopback && url.protocol === "http:")) || url.pathname !== "/vpn/api" ||
      url.search || url.hash || url.username || url.password || url.href !== endpoint ||
      new Set(setups.map((s) => s.grant)).size !== setups.length ||
      new Set(setups.map((s) => s.label.toLowerCase())).size !== setups.length) throw new Error("Invalid workspace configuration");
  return { url, setups };
}

export function createPortfolioMcp(input) {
  const { url, setups } = parsePortfolio(input);
  const entries = new Map(setups.map(({ label, grant }) =>
    [randomBytes(12).toString("hex"), { label, grant }]));
  const server = new Server({ name: "rookstride-workspace", version: "1.0.0" }, {
    capabilities: { tools: {} },
    instructions: "Use workspace_list_setups to find a setup. Every VPN action names its setup explicitly and uses the owner's approval for that setup.",
  });

  async function connection(entry) {
    if (!entry.connection) {
      const client = new Client({ name: "rookstride-local-workspace", version: "1.0.0" });
      const transport = new StreamableHTTPClientTransport(url, {
        requestInit: { redirect: "error", credentials: "omit", headers: { authorization: "Bearer " + entry.grant } },
        fetch: (target, options) => {
          if (new URL(target instanceof Request ? target.url : target).href !== url.href) throw new Error("Unexpected endpoint");
          const signal = AbortSignal.timeout(25_000);
          return fetch(target, { ...options, credentials: "omit", redirect: "error",
            signal: options?.signal ? AbortSignal.any([signal, options.signal]) : signal });
        },
      });
      entry.connection = client.connect(transport).then(() => client).catch(async (error) => {
        delete entry.connection;
        await client.close().catch(() => {});
        throw error;
      });
    }
    return entry.connection;
  }

  async function discover(entry) {
    try {
      const client = await connection(entry);
      const { tools, nextCursor } = await client.listTools();
      if (nextCursor || tools.length > 64) throw new Error("Unexpected tool list");
      const available = new Map();
      for (const tool of tools) {
        if (!eligiblePortfolioTool(tool)) continue;
        available.set(tool.name, { description: tool.description, readOnlyHint: tool.annotations?.readOnlyHint === true });
      }
      return available;
    } catch { return undefined; }
  }
  async function inventory() {
    return Promise.all([...entries].map(async ([setup, entry]) => ({ setup, label: entry.label, tools: await discover(entry) })));
  }
  server.setRequestHandler(ListToolsRequestSchema, async () => {
    const selected = new Map();
    for (const { setup, tools } of await inventory()) {
      for (const [name, meta] of tools ?? []) {
        const item = selected.get(name) ?? { ...meta, setups: [] };
        item.setups.push(setup);
        selected.set(name, item);
      }
    }
    return { tools: [listTool, ...Array.from(selected, ([name, item]) => ({
      name, description: item.description, annotations: { readOnlyHint: item.readOnlyHint },
      inputSchema: { type: "object", properties: { setup: { type: "string", enum: item.setups },
        ...(name === cancelWorkerTurnName && { turn: { type: "string", pattern: workerTurnPattern.source } }) },
        required: name === cancelWorkerTurnName ? ["setup", "turn"] : ["setup"], additionalProperties: false },
    }))] };
  });
  server.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
    const args = params.arguments ?? {};
    if (params.name === listName && !Object.keys(args).length) return text({ setups: (await inventory()).map(({ setup, label, tools }) =>
      ({ setup, label, available: Boolean(tools?.size), actions: [...(tools?.keys() ?? [])] })) });
    const entry = entries.get(args.setup);
    const cancel = params.name === cancelWorkerTurnName;
    if (!entry || Object.keys(args).length !== (cancel ? 2 : 1) ||
        (cancel && (typeof args.turn !== "string" || !workerTurnPattern.test(args.turn)))) return failed();
    try {
      // Recheck the chosen grant after discovery. The remote worker also
      // checks approval at dispatch and immediately before returning its result.
      if (!(await discover(entry))?.has(params.name)) return failed();
      const client = await connection(entry);
      const answer = await client.callTool({ name: params.name, arguments: cancel ? { turn: args.turn } : {} });
      const data = answer.content?.[0];
      if (answer.isError || answer.content?.length !== 1 || data.type !== "text" || data.text.length > 65536 ||
          data.text.includes("rs_mcp_")) return failed();
      return text({ setup: args.setup, result: JSON.parse(data.text) });
    } catch { return failed(); }
  });
  server.onclose = () => {
    for (const entry of entries.values()) void entry.connection?.then((client) => client.close()).catch(() => {});
    entries.clear();
  };
  return server;
}
