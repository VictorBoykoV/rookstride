import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { profileDownloadFilename } from "../src/lib/gateway-input.mjs";
import { createPilotAssistant } from "../src/lib/pilot-assistant.mjs";

const origin = new URL("https://pilot.example");
const api = new URL("/vpn/api", origin);
const address = "192.0.2.10";
const fingerprint = "SHA256:" + "b".repeat(43);
const login = "maya";
const label = "Studio";
const secret = "stand-in-device-password";
const nativeFile = "[Interface]\nPrivateKey=example-fixture";

function fixture(mode, method = "ikev2") {
  const owner = randomBytes(32).toString("base64url");
  const state = { identity: Symbol(), revision: "a".repeat(64), tick: 0, reads: 0, labels: {}, changes: [] };
  const assistant = createPilotAssistant(origin, () => state.tick);
  const service = {
    get: () => ({ state: method === "ikev2" ? "installed" : "protocolInstalled", method, address,
      connection: { address, fingerprint, version: 2 } }),
    assistantPairIdentity: () => state.identity,
    assistantPairProtocols: () => ({ entry: method, exit: "awg" }),
    assistantPairProfileSource: () => ({ address, fingerprint }),
    async post(input, session) {
      assert.equal(session, owner);
      switch (input.action) {
        case "pairStatus": return { state: "installed" };
        case "pairManage":
        case "protocolUsers": return { owner: "owner", users: ["owner", login], revision: state.revision, labels: state.labels };
        case "guests": return { owner: "owner", guests: [login], revision: state.revision, labels: state.labels };
        case "editLabel": case "rotate": case "protocolEditLabel": case "pairAccount": {
          const operation = input.operation ?? input.action;
          assert.equal(input.revision, state.revision);
          assert.equal(input.confirmed, true);
          if (operation !== "rotate") state.labels[input.login] = { [input.field]: input.value };
          else assert.equal(input.vpnPassword, secret);
          state.changes.push(input.action);
          return { owner: "owner", users: ["owner", login], revision: state.revision, labels: state.labels };
        }
        case "pairProfile":
        case "protocolProfile":
        case "profile": {
          assert.ok([login, "owner"].includes(input.login));
          state.reads++;
          await state.suspend?.();
          if (method !== "ikev2") return { configuration: nativeFile + (input.login === "owner" ? "-owner" : "") };
          const profile = { type: "ikev2-eap", remote: { addr: address }, local: { eap_id: state.outputLogin ?? input.login,
            ...(input.includeVpnPassword && { shared_secret: secret }) } };
          return mode === "pair" ? { configuration: JSON.stringify(profile) } : { profile };
        }
        default: assert.fail(input.action);
      }
    },
  };
  function browser(action, { data, id, session = owner } = {}) {
    return assistant.authorize(new Request(api, { method: "POST",
      headers: { host: origin.host, authorization: "Bearer " + session,
        "x-rookstride-assistant-mode": mode, "x-rookstride-assistant-access": action,
        ...(id && { "x-rookstride-assistant-delivery": id }), ...(data && { "content-type": "application/json" }) },
      ...(data && { body: JSON.stringify(data) }),
    }), service);
  }
  async function prepare(token, args = {}) {
    const reply = await assistant.handle(new Request(api, { method: "POST",
      headers: { host: origin.host, authorization: "Bearer " + token,
        "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call",
        params: { name: "prepare_approved_device_profile", arguments: args } }),
    }));
    return reply.ok ? reply.json() : { status: reply.status };
  }
  async function approve(extra = {}) {
    const response = await browser("create", { data: { operation: "deliverProfile", login, label, ...extra } });
    assert.equal(response.status, 200);
    return response.json();
  }
  async function ready(extra) {
    const { token, expires } = await approve(extra);
    const result = await prepare(token);
    assert.deepEqual(JSON.parse(result.result.content[0].text), { state: "ready", destination: "owner_workspace" });
    const { delivery } = await (await browser("profile-status")).json();
    return { id: delivery, token, expires };
  }
  async function connect(token) {
    const client = new Client({ name: "owner-uat", version: "1" });
    await client.connect(new StreamableHTTPClientTransport(api, {
      requestInit: { headers: { authorization: "Bearer " + token, host: origin.host } },
      fetch: (url, options) => assistant.handle(new Request(url, options)),
    }));
    return client;
  }
  return { state, browser, prepare, approve, ready, connect };
}

test("assistant requests one profile for the owner across IKEv2, native and Double VPN", async () => {
  for (const [mode, method, include] of [["single", "ikev2", true], ["single", "ikev2", false],
    ["single", "awg", false], ["pair", "ikev2", true], ["pair", "awg", false]]) {
    const { state, browser, prepare, ready } = fixture(mode, method);
    const { id, token } = await ready(include ? { includeVpnPassword: true } : {});
    assert.equal(state.reads, 0);
    const agentResult = await prepare(token);
    assert.deepEqual(JSON.parse(agentResult.result.content[0].text), { state: "ready", destination: "owner_workspace" });
    assert.doesNotMatch(JSON.stringify(agentResult), /maya|PrivateKey|stand-in|delivery|192\.0\.2/);
    const invalid = await prepare(token, { login: "owner" });
    assert.ok(invalid.error || invalid.result.isError);
    const otherSession = randomBytes(32).toString("base64url");
    assert.equal((await browser("profile-download", { id, session: otherSession })).status, 409);
    assert.equal((await browser("profile-download", { id: "x".repeat(32) })).status, 409);
    const file = await browser("profile-download", { id });
    assert.equal(file.status, 200);
    assert.equal(file.headers.get("cache-control"), "no-store");
    const name = profileDownloadFilename({ address, label, login, method, generation: fingerprint,
      ...(mode === "pair" && { exitMethod: "awg" }) });
    assert.equal(file.headers.get("content-disposition"), "attachment; filename*=UTF-8''" + encodeURIComponent(name));
    if (method === "ikev2") {
      const { local } = await file.json();
      assert.deepEqual(local, { eap_id: login, ...(include && { shared_secret: secret }) });
    } else assert.equal(await file.text(), nativeFile + "\n");
    assert.equal((await browser("profile-download", { id })).status, 409);
    assert.equal(state.reads, 1);
  }
});

test("changed target, expired or replaced approval, absent user and incompatible password choice prevent export", async () => {
  const { state, browser, ready } = fixture("pair", "awg");
  for (const fields of [{ login: "absent" }, { includeVpnPassword: true }]) {
    assert.equal((await browser("create", { data: { operation: "deliverProfile", login, ...fields } })).status, 409);
  }
  const initial = await ready();
  const replacement = await ready();
  assert.equal((await browser("profile-download", initial)).status, 409);
  state.identity = Symbol();
  assert.equal((await browser("profile-download", replacement)).status, 409);
  const expired = await ready();
  state.tick = expired.expires;
  assert.equal((await browser("profile-download", expired)).status, 409);
  assert.equal(state.reads, 0);
});

test("overlapping downloads run the profile command once and suppress bytes if permission changes mid-read", async () => {
  for (const race of ["revoke", "roster", "login"]) {
    const { state, browser, ready } = fixture("single");
    const { id } = await ready({ includeVpnPassword: true });
    let started, release;
    const start = new Promise((resolve) => { started = resolve; });
    const wait = new Promise((resolve) => { release = resolve; });
    state.suspend = () => { started(); return wait; };
    const first = browser("profile-download", { id });
    await start;
    assert.equal((await browser("profile-download", { id })).status, 409);
    if (race === "revoke") assert.equal((await browser("revoke")).status, 204);
    if (race === "roster") state.revision = "b".repeat(64);
    if (race === "login") state.outputLogin = "wrong-person";
    release();
    const response = await first;
    assert.equal(response.status, 409);
    assert.equal(await response.text(), "");
    assert.equal((await browser("profile-download", { id })).status, 409);
    assert.equal(state.reads, 1);
  }
});

test("owner-approved one- and two-account exports use the Rookstride connection bundle format", async () => {
  for (const [mode, method, logins] of [["single", "ikev2", [login]], ["pair", "ikev2", [login, "owner"]],
    ["single", "awg", [login, "owner"]], ["pair", "awg", [login]]]) {
    const { browser, connect, state } = fixture(mode, method);
    const approve = (selected, extra = {}) => browser("create", { data: {
      operation: "deliverBundle", logins: selected, label, ...(method === "ikev2" && { includeVpnPassword: true }), ...extra,
    } });
    assert.equal((await approve([login, login])).status, 409);
    assert.equal((await approve(["other"])).status, 409);
    if (method === "ikev2") assert.equal((await approve([login], { includeVpnPassword: undefined })).status, 409);
    const response = await approve(logins);
    assert.equal(response.status, 200);
    const { token } = await response.json();
    const client = await connect(token);
    try {
      const tool = "prepare_approved_connection_bundle";
      assert.ok((await client.listTools()).tools.some(row => row.name === tool));
      assert.ok((await client.callTool({ name: tool, arguments: { login: "unexpected" } })).isError);
      const result = await client.callTool({ name: tool, arguments: {} });
      assert.deepEqual(JSON.parse(result.content[0].text), { state: "ready", destination: "owner_workspace" });
      assert.doesNotMatch(JSON.stringify(result), /stand-in|maya|192\.0\.2|PrivateKey/);
      assert.equal(state.reads, 0);
      const status = await (await browser("profile-status")).json();
      assert.deepEqual(status.logins, logins);
      const file = await browser("profile-download", { id: status.delivery });
      assert.equal(file.status, 200);
      assert.match(file.headers.get("content-disposition"), /\.rookbundle$/);
      const { schema, kind, connections } = await file.json();
      assert.equal(schema, 1);
      assert.equal(kind, "rookstride-connections");
      assert.deepEqual(connections.map(row => row.format), logins.map(() => method));
      assert.deepEqual(connections.map(row => row.display_name), logins.map(user => user + " · " + method + " · " + address));
      if (method === "ikev2") assert.deepEqual(connections.map(row => JSON.parse(row.content).local),
        logins.map(user => ({ eap_id: user, shared_secret: secret })));
      assert.equal((await browser("profile-download", { id: status.delivery })).status, 409);
    } finally { await client.close(); }
  }
});

test("only the exact approved account label or IKE guest password is applied once", async () => {
  for (const [mode, method, rotate] of [["single", "ikev2", true], ["single", "ikev2", false],
    ["single", "awg", false], ["pair", "ikev2", true], ["pair", "awg", false]]) {
    const { browser, connect, state } = fixture(mode, method);
    const data = rotate ? { operation: "rotateUserPassword", login, vpnPassword: secret } :
      { operation: "editUserLabel", login, field: "person", value: "Office tablet" };
    const create = (details) => browser("create", { data: details });
    assert.equal((await create({ ...data, login: "missing" })).status, 409);
    assert.equal((await create({ operation: "rotateUserPassword", login: "owner", vpnPassword: secret })).status, 409);
    if (method !== "ikev2") assert.equal((await create({ operation: "rotateUserPassword", login, vpnPassword: secret })).status, 409);
    const name = rotate ? "rotate_approved_vpn_user_password" : "apply_approved_vpn_user_label";
    for (const stale of [true, false]) {
      const approval = await create(data);
      assert.equal(approval.status, 200);
      const client = await connect((await approval.json()).token);
      try {
        const selected = (await client.listTools()).tools.find(tool => tool.name === name);
        assert.ok(selected);
        assert.deepEqual(selected.inputSchema.properties, {});
        if (stale) state.revision = "b".repeat(64);
        const res = await client.callTool({ name, arguments: {} });
        if (stale) assert.ok(res.isError);
        else assert.deepEqual(JSON.parse(res.content[0].text), { updated: true });
        assert.doesNotMatch(JSON.stringify(res), /stand-in|Office tablet|maya/);
        assert.ok((await client.callTool({ name, arguments: {} })).isError);
      } finally { await client.close(); }
    }
    assert.deepEqual(state.changes, [mode === "pair" ? "pairAccount" : rotate ? "rotate" : method === "ikev2" ? "editLabel" : "protocolEditLabel"]);
  }
});
