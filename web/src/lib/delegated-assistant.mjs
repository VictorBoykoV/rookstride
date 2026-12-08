import { createHash, randomBytes } from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { z } from "zod";
import { gatewayHeaders } from "./gateway-http.mjs";
import { validLogin } from "./gateway-input.mjs";

const lifetime = 5 * 60_000;
const digest = (value) => createHash("sha256").update(value).digest("base64url");
const random = () => randomBytes(32).toString("base64url");
const empty = (status) => new Response(null, { status, headers: gatewayHeaders });
const count = (value) => Number.isSafeInteger(value) && value >= 0;
const unavailable = () => ({ isError: true, content: [{ type: "text", text: "This administrator action is unavailable." }] });

function totals(report) {
  if (typeof report.monitoring_available !== "boolean" || report.estimated !== true) throw new Error("usage");
  if (!report.monitoring_available) return { available: false };
  if (!Array.isArray(report.connections) || report.connections.length > 1024) throw new Error("usage");
  let upload = 0;
  let download = 0;
  for (const row of report.connections) {
    if (!count(row?.upload) || !count(row.download)) throw new Error("usage");
    upload += row.upload;
    download += row.download;
  }
  if (!count(upload) || !count(download)) throw new Error("usage");
  return { available: true, estimated: true, upload, download };
}

export function createDelegatedAssistant({ origin, now = Date.now }) {
  const grants = new Map();
  const valid = (grant) => grants.get(grant.key) === grant && grant.expires > now();
  function drop(grant) {
    if (grants.get(grant.key) !== grant) return;
    grants.delete(grant.key);
    clearTimeout(grant.timer);
    grant.actor.close();
  }
  function issue(actor, authority, approval) {
    const existing = [...grants.values()].find((item) => item.actor.device === actor.device);
    if (!existing && grants.size >= 8) throw new Error("capacity");
    if (existing) drop(existing);
    const token = "rs_delegate_" + random();
    const closeKey = random();
    const key = digest(token);
    const expires = now() + lifetime;
    const grant = { key, actor, authority, approval, closeKey: digest(closeKey), expires, calls: 0 };
    grants.set(key, grant);
    grant.timer = setTimeout(() => drop(grant), lifetime).unref();
    actor.onClose(() => drop(grant));
    return { token, closeKey, expires };
  }
  async function authorityFor(grant) {
    if (!valid(grant)) throw new Error("expired");
    const current = await grant.actor.authority();
    const expected = grant.authority;
    if (!valid(grant) || current.role !== expected.role || current.method !== expected.method || current.scope !== expected.scope)
      throw new Error("changed");
    return current;
  }
  async function handle(request) {
    const token = /^Bearer (rs_delegate_[A-Za-z0-9_-]{43})$/.exec(request.headers.get("authorization") ?? "")?.[1];
    if (!token) return;
    if (request.headers.get("host") !== origin.host || request.headers.has("origin") && request.headers.get("origin") !== origin.origin)
      return empty(403);
    if (request.method !== "POST") return empty(405);
    const grant = grants.get(digest(token));
    if (!grant || !valid(grant)) return empty(401);
    if (++grant.calls > 40) return empty(429);
    const release = grant.actor.reserve();
    if (!release) return empty(409);
    const deadline = setTimeout(() => drop(grant), 18_000).unref();
    const server = new McpServer({ name: "rookstride-delegated-vpn", version: "1.0.0" });
    const transport = new WebStandardStreamableHTTPServerTransport({ enableJsonResponse: true, maxRequestBodySize: 8192 });
    try {
      let view;
      try { view = await authorityFor(grant); } catch { drop(grant); return empty(401); }
      function tool(name, description, capability, readOnly, run) {
        if (!view.capabilities.includes(capability)) return;
        server.registerTool(name, { description, inputSchema: z.strictObject({}), annotations: { readOnlyHint: readOnly } }, async () => {
          try {
            const current = await authorityFor(grant);
            if (!current.capabilities.includes(capability)) return unavailable();
            const result = await run(current);
            const after = await authorityFor(grant);
            if (!after.capabilities.includes(capability) || readOnly && after.revision !== current.revision) return unavailable();
            return { content: [{ type: "text", text: JSON.stringify(result) }] };
          } catch { return unavailable(); }
        });
      }
      tool("administrator_scope", "Read the current delegated role and VPN protocol.", "users.read", true,
        (current) => ({ role: current.role, protocol: current.method, users: current.scope }));
      tool("vpn_users", "List the VPN accounts the current administrator may see.", "users.read", true, async (current) => {
        const report = await grant.actor.run("users.list");
        if (report.revision !== current.revision || !Array.isArray(report.users) ||
            !report.users.every((user) => validLogin(user?.login))) throw new Error("roster");
        return { users: report.users.slice(0, 100).map((user) => user.login), truncated: report.users.length > 100 };
      });
      tool("vpn_usage", "Read current traffic totals for accounts visible to this administrator.", "usage.read", true,
        async (current) => {
          const report = await grant.actor.run("usage.read");
          if (report.revision !== current.revision) throw new Error("revision");
          return totals(report);
        });
      tool("vpn_lifecycle", "Check whether the delegated VPN server has a recognized pair installation.", "lifecycle.inspect", true,
        async (current) => {
          const report = await grant.actor.run("lifecycle.inspect");
          if (report.revision !== current.revision || typeof report.recognized !== "boolean") throw new Error("lifecycle");
          return { recognized: report.recognized };
        });
      if (grant.approval) tool("apply_approved_guest_revocation", "Revoke the exact VPN account the administrator confirmed once.",
        "users.revoke", false, async (current) => {
          const choice = grant.approval;
          if (!choice || current.scope !== "own" || current.revision !== choice.revision ||
              current.revokePolicy !== choice.policy) throw new Error("review");
          grant.approval = undefined;
          const result = await grant.actor.run("users.revoke", { parameters: { login: choice.login },
            operation_id: choice.operationId, expected_revision: choice.revision,
            ...(choice.policy === "restart-review" && { acknowledge_restart: true }) });
          if (!count(result.revision) || result.revision <= choice.revision) throw new Error("revision");
          const remaining = await grant.actor.run("users.list");
          if (remaining.revision !== result.revision || !Array.isArray(remaining.users) ||
              !remaining.users.every((item) => validLogin(item?.login) && item.login !== choice.login)) throw new Error("roster");
          return { revoked: true, ...(current.method === "ikev2" && { activeSessionsUncertain: true }) };
        });
      await server.connect(transport);
      const response = await transport.handleRequest(request);
      for (const [name, value] of Object.entries(gatewayHeaders)) response.headers.set(name, value);
      return response;
    } finally { clearTimeout(deadline); release(); await server.close(); }
  }
  function close(closeKey) {
    if (!/^[A-Za-z0-9_-]{43}$/.test(closeKey ?? "")) return false;
    const hash = digest(closeKey);
    const grant = [...grants.values()].find((item) => item.closeKey === hash);
    if (grant) drop(grant);
    return true;
  }
  return { handle, issue, close };
}
