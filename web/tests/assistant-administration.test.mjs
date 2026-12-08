import assert from "node:assert/strict";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { createGatewayService } from "../src/lib/gateway-service.mjs";
import { createPilotAssistant } from "../src/lib/pilot-assistant.mjs";

const endpoint = new URL("https://owner.example.test/vpn/api");
const target = { address: "192.0.2.7", sshPort: 22, fingerprint: "SHA256:" + "C".repeat(43), password: "fixture" };
const device = { kind: "device", id: "dev-" + "a".repeat(32), name: "Team tablet", role: "user_manager" };
const unused = { kind: "invitation", id: "inv-" + "b".repeat(32), name: "Pending invite", role: "viewer", expires: 1700000001 };
const binding = { state: "enabled", server: "fixture-server", object: "vpn-" + "c".repeat(24), revision: 3 };

async function setup(t, scopedAdministration = true) {
  const writes = [];
  const invitation = { purpose: "rookstride.admin.invitation", schema: 1, invitation_id: "inv-" + "f".repeat(32),
    role: "viewer", scope: { kind: "protocol", id: binding.object, users: "own" }, server_id: binding.server,
    expires: Math.floor(Date.now() / 1000) + 3600,
    endpoint: { host: target.address, port: 22, fingerprint: target.fingerprint, host_key: "ssh-ed25519 AAAA" },
    bootstrap: { account: "rsb" + "b".repeat(20), private_key: "-----BEGIN RSA PRIVATE KEY-----\nZGVtbw==\n-----END RSA PRIVATE KEY-----\n" } };
  const gateway = createGatewayService(() => ({
    async request(input) {
      switch (input.action) {
        case "inspect": return { state: "protocolInstalled", method: "openvpn", port: 1194 };
        case "administrationStatus": return { state: "enabled", roles: ["infrastructure", "user_manager", "viewer"]
          .map(role => ({ role, devices: 1, invitations: 1 })) };
        case "administrationInventory": return { state: "enabled", revision: 3, truncated: false, entries: [device, unused] };
        case "administrationAudit": return { state: "enabled", truncated: false,
          events: [{ at: 1700000000, actor: device.id, operation: "usage.read", outcome: "allowed" }] };
        case "administrationInviteBinding": return binding;
        case "administrationIssue": writes.push(input); return { state: "issued", invitation };
        case "administrationRole": writes.push(input); return { state: "updated" };
        case "administrationRevoke": writes.push(input); return { state: "revoked" };
        default: throw new Error("unexpected action");
      }
    }, stop() {},
  }), address => address === target.address, { betaSession: true, scopedAdministration });
  const { session } = await gateway.post({ action: "inspect", ...target });
  const owner = input => gateway.post(input, session);
  t.after(() => owner({ action: "close" }));
  const assistant = createPilotAssistant(endpoint);
  const grantView = { ...gateway, post(input, session, method, check) { check(); return gateway.post(input, session, method); } };
  const decision = (action, data, headers) => assistant.authorize(new Request(endpoint, {
    method: "POST", headers: { authorization: "Bearer " + session, "x-rookstride-assistant-mode": "single",
      "x-rookstride-assistant-access": action, ...(data && { "content-type": "application/json" }), ...headers },
    ...(data && { body: JSON.stringify(data) }),
  }), grantView);
  async function connect(data) {
    const response = await decision("create", data);
    assert.equal(response.status, 200);
    const { token } = await response.json();
    const client = new Client({ name: "administrator", version: "1" });
    t.after(() => client.close());
    await client.connect(new StreamableHTTPClientTransport(endpoint, { requestInit: { headers: { authorization: "Bearer " + token } },
      fetch: (url, init) => { const request = new Request(url, init); request.headers.set("host", endpoint.host); return assistant.handle(request); } }));
    const call = async (name, args = {}) => {
      const result = await client.callTool({ name, arguments: args });
      if (result.isError) return undefined;
      return JSON.parse(result.content[0].text);
    };
    return { list: async () => (await client.listTools()).tools.map(tool => tool.name), call };
  }
  return { owner, writes, invitation, decision, connect };
}

test("an explicitly scoped administrator report exposes names, roles and redacted audit events", async t => {
  const site = await setup(t);
  const standard = await site.connect();
  assert.ok(!(await standard.list()).includes("vpn_administrator_inventory"));
  const reader = await site.connect({ operation: "administratorReports" });
  assert.deepEqual(await reader.list(), ["vpn_administrator_inventory", "vpn_administrator_audit"]);
  const inventory = await reader.call("vpn_administrator_inventory");
  assert.deepEqual(inventory.entries, [device, unused].map(({ id, ...entry }) => entry));
  assert.deepEqual((await reader.call("vpn_administrator_audit")).events, [
    { at: 1700000000, actor: "administrator", operation: "usage.read", outcome: "allowed" },
  ]);
  assert.equal(JSON.stringify(inventory).includes(device.id), false);
  await assert.rejects(standard.list(), { code: 401 });
  const unsupported = await setup(t, false);
  assert.equal((await unsupported.decision("create", { operation: "administratorReports" })).status, 409);
});

test("the owner reviews one exact administrator role or revocation, stale reviews and repeat writes are unavailable", async t => {
  const site = await setup(t);
  for (const [action, subject, role] of [["administrationRoleReview", device, "viewer"], ["administrationRevokeReview", unused], ["administrationRevokeReview", device]]) {
    const input = { action, kind: subject.kind, id: subject.id, revision: 3, ...(role && { role }) };
    const check = async () => { await site.owner({ action: "administrationInventory" }); return (await site.owner(input)).review; };
    const old = await site.connect({ operation: "administratorChange", review: await check() });
    const review = await check();
    assert.deepEqual(await old.list(), ["vpn_administrator_change_status"]);
    assert.equal((await old.call("vpn_administrator_change_status")).state, "reviewExpired");
    const client = await site.connect({ operation: "administratorChange", review });
    const tool = role ? "apply_approved_administrator_role" : "revoke_approved_administrator_access";
    assert.deepEqual(await client.list(), ["vpn_administrator_change_status", tool]);
    assert.equal(await client.call(tool, { id: device.id }), undefined);
    assert.deepEqual(await client.call(tool), { state: role ? "updated" : "revoked", subject: subject.kind, ...(role && { role }) });
    assert.deepEqual(await client.list(), ["vpn_administrator_change_status"]);
    assert.deepEqual(site.writes.at(-1), { action: role ? "administrationRole" : "administrationRevoke", kind: subject.kind,
      id: subject.id, revision: 3, method: "openvpn", ...(role && { role }) });
  }
  assert.equal(site.writes.length, 3);
});

test("a reviewed invitation is issued once in the owner browser, its bootstrap access never enters the SDK", async t => {
  const site = await setup(t);
  await site.owner({ action: "administrationInventory" });
  const { review } = await site.owner({ action: "administrationInviteReview", name: "Analyst", role: "viewer", revision: 3 });
  const client = await site.connect({ operation: "administratorChange", review });
  const approved = await (await site.decision("administrator-status")).json();
  assert.equal(approved.state, "approved");
  const download = id => site.decision("administrator-download", undefined, { "x-rookstride-assistant-delivery": id });
  assert.equal((await download(approved.delivery)).status, 409);
  assert.deepEqual(await client.call("prepare_approved_administrator_invitation"), { state: "ready", role: "viewer" });
  assert.deepEqual(site.writes, []);
  assert.equal((await download("incorrect")).status, 409);
  const received = await download(approved.delivery);
  assert.equal(received.headers.get("content-type"), "application/octet-stream");
  assert.match(received.headers.get("content-disposition"), /\.rookadmin$/);
  assert.deepEqual(await received.json(), site.invitation);
  assert.deepEqual(await client.call("vpn_administrator_invitation_status"), { state: "retrieved", role: "viewer" });
  assert.equal((await download(approved.delivery)).status, 409);
  assert.deepEqual(site.writes, [{ action: "administrationIssue", method: "openvpn", name: "Analyst", role: "viewer", binding }]);
});
