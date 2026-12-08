import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { createGatewayService } from "../src/lib/gateway-service.mjs";
import { createPilotAssistant } from "../src/lib/pilot-assistant.mjs";
import { eligiblePortfolioTool, parsePortfolio } from "../src/lib/portfolio-mcp.mjs";
import { workspaceToolMeta } from "../src/lib/workspace-tool-contract.mjs";

test("one stdio MCP client uses two hosted worker sessions with independent approvals and revocation", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "rookstride-workspace-uat-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const upstream = createServer(async (incoming, outgoing) => {
    try {
      assert.equal(incoming.url, "/vpn/api");
      const request = new Request(endpoint, { method: incoming.method, headers: incoming.headers,
        ...(incoming.method === "POST" && { body: Readable.toWeb(incoming), duplex: "half" }) });
      const result = await assistant.handle(request);
      outgoing.writeHead(result.status, Object.fromEntries(result.headers));
      outgoing.end(Buffer.from(await result.arrayBuffer()));
    } catch { outgoing.writeHead(500).end(); }
  });
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => new Promise((done) => { upstream.closeAllConnections(); upstream.close(done); }));
  const endpoint = new URL("http://127.0.0.1:" + upstream.address().port + "/vpn/api");
  const assistant = createPilotAssistant(endpoint);
  const workers = [];
  async function setup(label, address, total, allowChange) {
    const calls = [];
    const service = createGatewayService(() => ({
      async request(input) {
        calls.push(input);
        if (input.action === "inspect") return { state: "installed", os: "Ubuntu 24.04" };
        if (input.action === "usage") return { available: true, sessions: 1, upload: total, download: 900 };
        if (input.action === "filter") return { presets: [input.level], queries: 3, blocked: 1 };
        assert.fail(input.action);
      },
      stop() {},
    }), (value) => value === address, { betaSession: true });
    const { session } = await service.post({ action: "inspect", address, sshPort: 22,
      fingerprint: "SHA256:" + "C".repeat(43), password: "fixture-ssh" });
    const consent = (action) => assistant.authorize(new Request(endpoint, { method: "POST", headers: {
      host: endpoint.host, authorization: "Bearer " + session,
      "x-rookstride-assistant-mode": "single", "x-rookstride-assistant-access": action,
      ...(action === "create" && allowChange && { "x-rookstride-assistant-preset": "strong" }),
    } }), service);
    const { token } = await (await consent("create")).json();
    t.after(() => service.post({ action: "close" }, session));
    workers.push({ token, calls, revoke: () => consent("revoke") });
    return { label, grant: token };
  }
  const setups = [await setup("Studio", "192.0.2.10", 100, true), await setup("Team", "192.0.2.11", 200, false)];
  const path = join(directory, "workspace.json");
  await writeFile(path, JSON.stringify({ version: 1, endpoint: endpoint.href, setups }), { mode: 0o600 });
  const client = new Client({ name: "workspace-uat", version: "1" });
  t.after(() => client.close());
  await client.connect(new StdioClientTransport({ command: process.execPath, stderr: "pipe",
    args: [fileURLToPath(new URL("../scripts/mcp-gateway.mjs", import.meta.url)), "workspace", path] }));
  async function call(name, args) {
    const result = await client.callTool({ name, arguments: args });
    if (result.isError) return { failed: true };
    assert.doesNotMatch(result.content[0].text, /rs_mcp_|fixture-ssh|192\.0\.2/);
    return JSON.parse(result.content[0].text);
  }
  const { setups: initial } = await call("workspace_list_setups", {});
  assert.deepEqual(initial.map(({ label, available }) => [label, available]), [["Studio", true], ["Team", true]]);
  const [first, second] = initial.map((item) => item.setup);
  assert.notEqual(first, second);
  const change = "apply_browser_approved_dns_preset";
  const allowed = (await client.listTools()).tools.find(({ name }) => name === change);
  assert.deepEqual(allowed.inputSchema.properties.setup.enum, [first]);
  assert.deepEqual(await call(change, { setup: second }), { failed: true });
  assert.deepEqual(await call(change, { setup: first, address: "example.test" }), { failed: true });
  assert.deepEqual(await call(change, {}), { failed: true });
  assert.equal((await call("vpn_usage", { setup: first })).result.upload, 100);
  assert.equal((await call("vpn_usage", { setup: second })).result.upload, 200);
  assert.deepEqual((await call(change, { setup: first })).result, { level: "strong" });
  assert.deepEqual(await call(change, { setup: first }), { failed: true });
  assert.equal(workers[0].calls.filter(({ action }) => action === "filter").length, 1);
  assert.equal(workers[1].calls.filter(({ action }) => action === "filter").length, 0);
  assert.equal((await workers[0].revoke()).status, 204);
  const { setups: after } = await call("workspace_list_setups", {});
  assert.equal(after[0].available, false);
  assert.equal(after[1].available, true);
  assert.deepEqual(await call("vpn_usage", { setup: first }), { failed: true });
  assert.equal((await call("vpn_usage", { setup: second })).result.upload, 200);
});

test("portfolio registration accepts distinct owner grants at one explicit protected endpoint", () => {
  const item = { label: "Studio", grant: "rs_mcp_" + randomBytes(32).toString("base64url") };
  const input = { version: 1, endpoint: "https://owner.example.test/vpn/api", setups: [item] };
  assert.equal(parsePortfolio(input).url.protocol, "https:");
  for (const endpoint of ["http://owner.example.test/vpn/api", "https://owner.example.test/mcp",
    "https://user@owner.example.test/vpn/api", "https://owner.example.test/vpn/api?token=a"])
    assert.throws(() => parsePortfolio({ ...input, endpoint }));
  for (const setups of [[], [item, item], [{ ...item, password: "fixture" }], [{ ...item, label: "one\ntwo" }],
    [{ ...item, grant: "not-an-owner-grant" }]]) assert.throws(() => parsePortfolio({ ...input, setups }));
  assert.throws(() => parsePortfolio({ ...input, commands: [] }));
});

test("portfolio discovers new explicitly grant-checked operations and rejects unknown, parameterized or generic tools", () => {
  const future = { name: "vpn_future_inventory", description: "Fixture", inputSchema: {
    type: "object", properties: {}, additionalProperties: false,
  }, _meta: workspaceToolMeta };
  assert.equal(eligiblePortfolioTool(future), true);
  assert.equal(eligiblePortfolioTool({ ...future, _meta: {} }), false);
  assert.equal(eligiblePortfolioTool({ ...future, name: "run_command" }), false);
  assert.equal(eligiblePortfolioTool({ ...future, inputSchema: { ...future.inputSchema, properties: { target: {} } } }), false);
  assert.equal(eligiblePortfolioTool({ ...future, inputSchema: { ...future.inputSchema, additionalProperties: true } }), false);
  const cancel = { ...future, name: "cancel_waiting_worker_turn", inputSchema: { ...future.inputSchema,
    required: ["turn"], properties: { turn: { type: "string", pattern: "^[A-Za-z0-9_-]{32}$" } } } };
  assert.equal(eligiblePortfolioTool(cancel), true);
  assert.equal(eligiblePortfolioTool({ ...cancel, _meta: {} }), false);
  assert.equal(eligiblePortfolioTool({ ...cancel, name: "vpn_future_inventory" }), false);
  assert.equal(eligiblePortfolioTool({ ...cancel, inputSchema: future.inputSchema }), false);
  assert.equal(eligiblePortfolioTool({ ...cancel, inputSchema: { ...cancel.inputSchema, properties: { turn: { type: "string" } } } }), false);
  for (const name of ["vpn_pair_runtime_inventory", "vpn_administrator_change_status", "pair_removal_status",
    "apply_browser_approved_pair_removal", "rotate_approved_vpn_user_password", "prepare_approved_connection_bundle"]) {
    assert.equal(eligiblePortfolioTool({ ...future, name }), true, name);
  }
});
