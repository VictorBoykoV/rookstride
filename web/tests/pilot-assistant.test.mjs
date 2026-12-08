import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { Readable } from "node:stream";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { createGatewayService } from "../src/lib/gateway-service.mjs";
import { createEnrolledPairService, handleHostedGateway } from "../src/lib/pilot-access.mjs";
import { createWorkbenchPair } from "../src/lib/workbench-pair.mjs";
import { createPilotAssistant } from "../src/lib/pilot-assistant.mjs";

const origin = new URL("https://pilot.example");
const session = randomBytes(32).toString("base64url");
function request(headers, body) {
  return new Request(new URL("/vpn/api", origin), {
    method: "POST",
    headers: { host: origin.host, ...headers },
    ...(body && { body: JSON.stringify(body) }),
  });
}
function authorize(assistant, service, action = "create", preset = "", headers = {}) {
  return assistant.authorize(request({
    authorization: "Bearer " + session,
    "x-rookstride-assistant-access": action,
    "x-rookstride-assistant-mode": "single",
    ...(preset && { "x-rookstride-assistant-preset": preset }),
    ...headers,
  }), service);
}
function exchange(assistant, token, method, params, headers = {}) {
  return assistant.handle(request({
    authorization: "Bearer " + token,
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
    ...headers,
  }, { jsonrpc: "2.0", id: 1, method, params }));
}

test("hosted MCP uses a closed operation list and can execute a browser-approved preset only once", async () => {
  const assistant = createPilotAssistant(origin);
  let open = true;
  const calls = [];
  const service = {
    get(token) {
      assert.equal(token, session);
      if (!open) throw new Error("closed");
      return { state: "protocolInstalled", method: "awg", connection: { secret: "never return" } };
    },
    async post(input, token) {
      assert.equal(token, session);
      calls.push(input);
      return { filtering: {
        presets: ["standard", input.level ?? "strict"], queries: 19, blocked: 2, protectionEnabled: true,
      } };
    },
  };
  const reply = await authorize(assistant, service, "create", "strong");
  assert.equal(reply.status, 200);
  const { token } = await reply.json();
  const response = await exchange(assistant, token, "tools/list", {});
  assert.equal(response.headers.get("cache-control"), "no-store");
  const listed = (await response.json()).result.tools.map(({ name }) => name);
  assert.deepEqual(listed, ["vpn_status", "vpn_usage", "vpn_guest_count", "vpn_dns_preset", "apply_browser_approved_dns_preset"]);
  assert.equal((await exchange(assistant, token, "tools/list", {}, { origin: "https://foreign.example" })).status, 403);
  const call = async (name, args = {}) => {
    const response = await exchange(assistant, token, "tools/call", { name, arguments: args });
    return response.json();
  };
  const status = await call("vpn_status");
  assert.equal(status.result.content[0].text, '{"state":"installed","mode":"single","method":"awg"}');
  const read = await call("vpn_dns_preset");
  assert.equal(read.result.content[0].text, '{"presets":["standard","strict"]}');
  const invalid = await call("apply_browser_approved_dns_preset", { level: "strict" });
  assert.ok(invalid.error || invalid.result.isError);
  const changed = await call("apply_browser_approved_dns_preset");
  assert.equal(changed.result.content[0].text, '{"level":"strong"}');
  const duplicate = await call("apply_browser_approved_dns_preset");
  assert.ok(duplicate.error || duplicate.result.isError);
  assert.deepEqual(calls, [{ action: "protocolFilter" }, { action: "protocolFilter", level: "strong", confirmed: true }]);
  open = false;
  assert.equal((await exchange(assistant, token, "tools/list", {})).status, 401);
});

test("hosted MCP tokens can be revoked or expire and a ready host cannot create one", async () => {
  let tick = 0;
  const assistant = createPilotAssistant(origin, () => tick);
  assert.equal((await authorize(assistant, { get: () => ({ state: "ready" }) })).status, 409);
  const service = { get: () => ({ state: "installed" }) };
  const first = await (await authorize(assistant, service)).json();
  await authorize(assistant, service, "revoke");
  assert.equal((await exchange(assistant, first.token, "tools/list", {})).status, 401);
  const second = await (await authorize(assistant, service)).json();
  tick = second.expires;
  assert.equal((await exchange(assistant, second.token, "tools/list", {})).status, 401);
});

test("account activity requires separate consent and strips session identifiers, network details and worker metadata", async () => {
  const assistant = createPilotAssistant(origin);
  let unavailable = false;
  const account = { login: "maya", upload: 3, download: 8, private: "discard" };
  const service = { accountActivitySupported: true, get: () => ({ state: "installed" }), async post(input) {
    if (input.action === "health") return { services: { vpn: true, filter: true, resolver: true, firewall: true, path: "hidden" } };
    if (input.action === "ikeSessionList") return { recording: true, limited: false, sessions: [
      { login: "maya", age: 9, id: "1", review: "hidden", addresses: ["private"] }] };
    assert.deepEqual(input, { action: "usage", byAccount: true });
    return { usage: unavailable ? { available: false, monthly: null } :
      { available: true, accounts: [account], monthly: { month: "2026-12", accounts: [account] } } };
  } };
  const get = async (token, name) => JSON.parse((await (await exchange(assistant, token, "tools/call",
    { name, arguments: {} })).json()).result.content[0].text);
  const issue = async headers => (await (await authorize(assistant, service, "create", "", headers)).json()).token;
  const reports = await issue({ "x-rookstride-assistant-reports": "1", "x-rookstride-assistant-roster": "1" });
  const list = (await (await exchange(assistant, reports, "tools/list", {})).json()).result.tools;
  assert.ok(!list.some(tool => ["vpn_account_traffic", "vpn_active_sessions"].includes(tool.name)));
  assert.deepEqual((await get(reports, "vpn_support_report")).services, { vpn: true, filter: true, resolver: true, firewall: true });
  const token = await issue({ "x-rookstride-assistant-activity": "1" });
  const expected = [{ login: "maya", upload: 3, download: 8 }];
  assert.deepEqual(await get(token, "vpn_account_traffic"), { available: true, accounts: expected,
    scope: "active-sessions", monthly: { month: "2026-12", accounts: expected } });
  assert.deepEqual(await get(token, "vpn_active_sessions"), { recording: true, limited: false, sessions: [{ login: "maya", ageSeconds: 9 }] });
  unavailable = true;
  assert.deepEqual(await get(token, "vpn_account_traffic"), { available: false, monthly: null });
  assert.equal((await authorize(assistant, { ...service, accountActivitySupported: false }, "create", "", { "x-rookstride-assistant-activity": "1" })).status, 400);
});

test("native DNS protection and legacy XHTTP repair require current state and their own approval", async () => {
  const assistant = createPilotAssistant(origin);
  let method = "xhttp", enabled = true, needsRepair = true, mutations = 0;
  const service = { get: () => ({ state: "protocolInstalled", method }), async post(input) {
    assert.equal(input.action, "protocolFilter");
    if (input.confirmed) {
      mutations++;
      if (input.repairDns) needsRepair = false;
      if ("enabled" in input) enabled = input.enabled;
    }
    return { filtering: { protectionEnabled: enabled, dnsRepairNeeded: needsRepair } };
  } };
  const reply = body => assistant.authorize(request({ authorization: "Bearer " + session, "content-type": "application/json",
    "x-rookstride-assistant-access": "create", "x-rookstride-assistant-mode": "single" }, body), service);
  const call = async (token, name) => (await (await exchange(assistant, token, "tools/call", { name, arguments: {} })).json()).result;
  assert.deepEqual(await (await authorize(assistant, service, "review-single-dns")).json(), { enabled: true, needsRepair: true });
  const change = { operation: "dnsProtection", before: true, after: false };
  const stale = await (await reply(change)).json();
  enabled = false;
  assert.equal((await call(stale.token, "apply_browser_approved_dns_protection")).isError, true);
  assert.equal(mutations, 0);
  enabled = true;
  const grant = await (await reply(change)).json();
  assert.deepEqual(JSON.parse((await call(grant.token, "apply_browser_approved_dns_protection")).content[0].text), { enabled: false });
  const repair = await (await reply({ operation: "repairXhttpDns" })).json();
  assert.deepEqual(JSON.parse((await call(repair.token, "repair_browser_approved_xhttp_dns")).content[0].text), { repaired: true });
  assert.equal((await call(repair.token, "repair_browser_approved_xhttp_dns")).isError, true);
  assert.equal(mutations, 2);
  assert.equal((await reply({ operation: "repairXhttpDns" })).status, 409);
  method = "openvpn"; needsRepair = true;
  assert.equal((await reply({ operation: "repairXhttpDns" })).status, 409);
});

test("only the exact reviewed IKEv2 connection or history setting can change, once", async () => {
  const assistant = createPilotAssistant(origin);
  let gen = "a".repeat(64), recording = false;
  const writes = [];
  const service = { accountActivitySupported: true, get: () => ({ state: "installed" }), async post(input) {
    if (input.action === "ikeSessionList") return { recording, limited: false,
      sessions: [{ login: "maya", id: "2", review: gen, age: 8, addresses: ["hidden"] }] };
    writes.push(input);
    if (input.action === "ikeDisconnect") return { disconnected: true };
    recording = input.enabled; return { enabled: recording };
  } };
  const change = async body => assistant.authorize(request({ authorization: "Bearer " + session, "content-type": "application/json",
    "x-rookstride-assistant-access": "create", "x-rookstride-assistant-mode": "single" }, body), service);
  const view = await (await authorize(assistant, service, "review-sessions")).json();
  assert.ok(!JSON.stringify(view).includes("hidden"));
  const { login, id, review } = view.sessions[0];
  const action = { operation: "disconnectSession", login, id, review };
  const run = async (token, name) => (await (await exchange(assistant, token, "tools/call", { name, arguments: {} })).json()).result;
  assert.equal((await change({ ...action, login: "other" })).status, 409);
  const stale = await (await change(action)).json();
  gen = "b".repeat(64);
  assert.equal((await run(stale.token, "disconnect_browser_approved_session")).isError, true);
  assert.equal(writes.length, 0);
  const current = await (await change({ ...action, review: gen })).json();
  assert.deepEqual(JSON.parse((await run(current.token, "disconnect_browser_approved_session")).content[0].text), { disconnected: true });
  assert.equal((await run(current.token, "disconnect_browser_approved_session")).isError, true);
  assert.equal(writes.length, 1);
  assert.equal((await change({ operation: "sessionHistory", before: true, after: false })).status, 409);
  const history = await (await change({ operation: "sessionHistory", before: false, after: true })).json();
  assert.deepEqual(JSON.parse((await run(history.token, "apply_browser_approved_usage_history")).content[0].text), { recording: true });
  assert.deepEqual(writes[1], { action: "ikeHistory", enabled: true, confirmed: true });
});

const oldRevision = "a".repeat(64);
const newRevision = "b".repeat(64);
const fixturePair = Symbol("test pair");
const sharedFixture = {
  owner: "private-owner",
  revision: oldRevision,
  hidden: "must not be returned",
};

test("read-only hosted MCP returns only browser-supported health, usage and guest counts", async () => {
  for (const kind of ["ikev2", "native", "pair"]) {
    const assistant = createPilotAssistant(origin);
    const supported = {
      health: { services: { vpn: true, filter: false, resolver: true, firewall: true, ...sharedFixture } },
      usage: { usage: { available: true, sessions: 2, upload: 10, download: 12, ...sharedFixture } },
      protocolUsage: { usage: { available: true, kind: "traffic", scope: "daemon", profiles: null,
        upload: 20, download: 30, ...sharedFixture } },
      guests: { ...sharedFixture, guests: ["private-guest"] },
      protocolUsers: { ...sharedFixture, users: ["private-owner", "private-guest"] },
      pairManage: { ...sharedFixture, users: ["private-owner", "private-guest"],
        entryHealthy: true, exitHealthy: false, dnsHealthy: true },
      pairStatus: { state: "installed" },
      pairUsage: { available: true, scope: "interface", accounts: [
        { login: "private-owner", upload: 10, download: 20 },
        { login: "private-guest", upload: 11, download: 22 },
      ] },
      pairFilter: { policy: { level: "strong", enabled: true }, queries: 72, blocked: 8, ...sharedFixture },
    };
    const service = {
      get: () => kind === "native" ? { state: "protocolInstalled", method: "awg" } : { state: "installed" },
      assistantPairIdentity: (key) => key === session ? fixturePair : undefined,
      async post(input, token) {
        assert.equal(token, session);
        assert.deepEqual(Object.keys(input), ["action"]);
        assert.ok(Object.hasOwn(supported, input.action));
        return supported[input.action];
      },
    };
    const response = await authorize(assistant, service, "create", "", {
      "x-rookstride-assistant-mode": kind === "pair" ? "pair" : "single",
    });
    const { token } = await response.json();
    const list = (await (await exchange(assistant, token, "tools/list", {})).json()).result.tools;
    assert.ok(list.every(({ annotations }) => annotations.readOnlyHint));
    assert.equal(list.some(({ name }) => name === "vpn_health"), kind !== "native");
    assert.ok(list.some(({ name }) => name === "vpn_usage"));
    assert.equal(list.some(({ name }) => name === "vpn_dns_filter"), kind === "pair");
    const call = async (name) => JSON.parse((await (await exchange(assistant, token, "tools/call", {
      name, arguments: {},
    })).json()).result.content[0].text);
    assert.deepEqual(await call("vpn_guest_count"), { guests: 1 });
    if (kind === "ikev2") {
      assert.deepEqual(await call("vpn_health"), { vpn: true, filter: false, resolver: true, firewall: true });
      assert.deepEqual(await call("vpn_usage"), { available: true, sessions: 2, upload: 10, download: 12 });
    } else if (kind === "native") {
      assert.deepEqual(await call("vpn_usage"), { available: true, kind: "traffic", scope: "daemon", profiles: null,
        upload: 20, download: 30 });
      supported.protocolUsage = { usage: { available: false, ...sharedFixture } };
      assert.deepEqual(await call("vpn_usage"), { available: false });
    } else {
      assert.deepEqual(await call("vpn_health"), { entryHealthy: true, exitHealthy: false, dnsHealthy: true });
      assert.deepEqual(await call("vpn_usage"), { available: true, scope: "interface", upload: 21, download: 42 });
      assert.deepEqual(await call("vpn_dns_filter"), { policy: { level: "strong", enabled: true }, queries: 72, blocked: 8 });
      supported.pairUsage = { available: false };
      supported.pairFilter = { policy: null };
      assert.deepEqual(await call("vpn_usage"), { available: false });
      assert.deepEqual(await call("vpn_dns_filter"), { policy: null });
    }
  }
});

test("browser guest revocation approval limits MCP to one current login and roster revision", async () => {
  const cases = [
    { kind: "ikev2", action: "revoke", roster: "guests", users: "guests" },
    { kind: "native", action: "protocolRevoke", roster: "protocolUsers", users: "users" },
    { kind: "pair", action: "pairAccount", roster: "pairManage", users: "users" },
  ];
  for (const { kind, action, roster, users } of cases) {
    const assistant = createPilotAssistant(origin);
    const mode = kind === "pair" ? "pair" : "single";
    const selected = "test-guest";
    const items = users === "users" ? ["private-owner", selected, "other-guest"] : [selected, "other-guest"];
    const calls = [];
    let stale = false;
    const service = {
      get: () => kind === "native" ? { state: "protocolInstalled", method: "awg" } : { state: "installed" },
      assistantPairIdentity: (key) => key === session ? fixturePair : undefined,
      async post(input, token) {
        assert.equal(token, session);
        if (input.action === "pairStatus") return { state: "installed" };
        if (input.action === roster) return { ...sharedFixture, [users]: items };
        calls.push(input);
        if (stale) throw new Error("private roster revision mismatch");
        return { ...sharedFixture, [users]: items.filter((item) => item !== selected), revision: newRevision,
          activeSessionsUncertain: kind === "ikev2" };
      },
    };
    const browser = (operation, permission, binding) => authorize(assistant, binding ?? service, operation, "", {
      "x-rookstride-assistant-mode": mode,
      ...(permission && { "x-rookstride-assistant-guest": permission }),
    });
    const review = await (await browser("review-guest")).json();
    assert.deepEqual(review.guests.map(({ login }) => login), ["test-guest", "other-guest"]);
    assert.doesNotMatch(JSON.stringify(review), /private-owner|must not be returned|aaaa/);
    const { option } = review.guests[0];
    const foreign = { ...service };
    assert.equal((await browser("create", option, foreign)).status, 409);
    assert.equal((await authorize(assistant, service, "create", "standard", {
      "x-rookstride-assistant-mode": mode, "x-rookstride-assistant-guest": option,
    })).status, 400);
    const { token } = await (await browser("create", option)).json();
    assert.equal((await browser("create", option)).status, 409);
    const call = async (tokenValue, args = {}) => (await exchange(assistant, tokenValue, "tools/call", {
      name: "apply_browser_approved_guest_revocation", arguments: args,
    })).json();
    const unexpected = await call(token, { login: "other-guest" });
    assert.ok(unexpected.error || unexpected.result.isError);
    assert.equal(calls.length, 0);
    const success = await call(token);
    assert.deepEqual(JSON.parse(success.result.content[0].text), { revoked: true,
      ...(kind === "ikev2" && { activeSessionsUncertain: true }) });
    assert.doesNotMatch(JSON.stringify(success), /test-guest|other-guest|private-owner|aaaa/);
    assert.equal((await call(token)).result.isError, true);
    const dispatch = { action, ...(kind === "pair" && { operation: "revoke" }),
      login: selected, revision: oldRevision, confirmed: true };
    assert.deepEqual(calls, [dispatch]);

    const nextReview = await (await browser("review-guest")).json();
    const { token: staleToken } = await (await browser("create", nextReview.guests[0].option)).json();
    stale = true;
    const changed = await call(staleToken);
    assert.equal(changed.result.isError, true);
    assert.doesNotMatch(JSON.stringify(changed), /revision mismatch|test-guest/);
    assert.equal((await call(staleToken)).result.isError, true);
    assert.deepEqual(calls, [dispatch, dispatch]);
  }
});

test("guest review options expire and replacing an MCP grant invalidates the previous token", async () => {
  let tick = 0;
  const assistant = createPilotAssistant(origin, () => tick);
  const service = {
    get: () => ({ state: "installed" }),
    async post(input) {
      assert.deepEqual(input, { action: "guests" });
      return { ...sharedFixture, guests: ["fixture-guest"] };
    },
  };
  const review = await (await authorize(assistant, service, "review-guest")).json();
  const approve = (option) => authorize(assistant, service, "create", "", {
    "x-rookstride-assistant-guest": option,
  });
  tick = review.expires;
  assert.equal((await approve(review.guests[0].option)).status, 409);
  const current = await (await authorize(assistant, service)).json();
  const fresh = await (await authorize(assistant, service, "review-guest")).json();
  assert.equal((await approve(fresh.guests[0].option)).status, 200);
  assert.equal((await exchange(assistant, current.token, "tools/list", {})).status, 401);
});

async function servePilot(t, sites, now = Date.now) {
  const server = createServer(async (incoming, outgoing) => {
    try {
      const request = new Request(new URL(incoming.url, endpoint), {
        method: incoming.method, headers: incoming.headers,
        ...(incoming.method === "POST" && { body: Readable.toWeb(incoming), duplex: "half" }),
      });
      const response = await assistant.handle(request) ?? await handleHostedGateway(request, endpoint, sites, undefined, assistant);
      outgoing.writeHead(response.status, Object.fromEntries(response.headers));
      outgoing.end(Buffer.from(await response.arrayBuffer()));
    } catch {
      outgoing.writeHead(500).end();
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const endpoint = new URL("http://127.0.0.1:" + server.address().port + "/vpn/api");
  const assistant = createPilotAssistant(endpoint, now);
  t.after(() => new Promise((resolve) => server.close(resolve)));

  function consent(site, action, preset, headers = {}, body) {
    return fetch(endpoint, { method: "POST", headers: {
      origin: endpoint.origin, authorization: "Bearer " + site.browserSession,
      "x-rookstride-invite": site.invitation, "x-rookstride-assistant-mode": site.pair ? "pair" : "single",
      "x-rookstride-assistant-access": action, ...(preset && { "x-rookstride-assistant-preset": preset }),
      ...(body && { "content-type": "application/json" }), ...headers,
    }, ...(body && { body: JSON.stringify(body) }) });
  }
  async function connect(token) {
    const client = new Client({ name: "rookstride-uat", version: "1.0.0" });
    await client.connect(new StreamableHTTPClientTransport(endpoint, {
      requestInit: { headers: { authorization: "Bearer " + token } },
    }));
    t.after(() => client.close());
    return client;
  }

  return { endpoint, consent, connect };
}

test("independent MCP HTTP clients reach only their owner-approved VPN and lose access on revoke or expiry", async (t) => {
  let tick = 0;
  const sites = ["ikev2", "awg"].map((method) => {
    const browserSession = randomBytes(32).toString("base64url");
    const invitation = randomBytes(32).toString("base64url");
    const writes = [];
    const service = {
      get(key) {
        assert.equal(key, browserSession);
        return method === "ikev2" ? { state: "installed" } : { state: "protocolInstalled", method };
      },
      async post(input, key) {
        assert.equal(key, browserSession);
        assert.equal(input.action, method === "ikev2" ? "filter" : "protocolFilter");
        if (input.level) writes.push(input);
        return { filtering: { presets: [input.level ?? "standard"] }, secret: "private fixture value" };
      },
    };
    return { browserSession, invitation, writes, service, invitationDigest: createHash("sha256").update(invitation).digest() };
  });

  const { consent, connect } = await servePilot(t, sites, () => tick);
  const first = await (await consent(sites[0], "create", "strong")).json();
  const second = await (await consent(sites[1], "create")).json();
  const [owner, viewer] = await Promise.all([connect(first.token), connect(second.token)]);
  assert.deepEqual(await Promise.all([owner, viewer].map(async (client) => {
    const status = await client.callTool({ name: "vpn_status", arguments: {} });
    return JSON.parse(status.content[0].text);
  })), [
    { state: "installed", mode: "single", method: "ikev2" },
    { state: "installed", mode: "single", method: "awg" },
  ]);
  const mutation = "apply_browser_approved_dns_preset";
  assert.ok((await owner.listTools()).tools.some(({ name }) => name === mutation));
  assert.ok((await viewer.listTools()).tools.every(({ annotations }) => annotations.readOnlyHint));
  const call = await owner.callTool({ name: mutation, arguments: {} });
  assert.deepEqual(JSON.parse(call.content[0].text), { level: "strong" });
  await owner.callTool({ name: mutation, arguments: {} });
  assert.deepEqual(sites[0].writes, [{ action: "filter", level: "strong", confirmed: true }]);
  assert.deepEqual(sites[1].writes, []);
  assert.equal((await consent(sites[0], "revoke")).status, 204);
  await assert.rejects(owner.listTools(), { code: 401 });
  const view = await viewer.callTool({ name: "vpn_dns_preset", arguments: {} });
  assert.deepEqual(JSON.parse(view.content[0].text), { presets: ["standard"] });
  tick = second.expires;
  await assert.rejects(viewer.listTools(), { code: 401 });
});

test("a browser-adopted Double VPN exposes aggregate entry usage and exit DNS to a revocable HTTP client", async (t) => {
  const enrollment = (address, pin) => ({ version: 1, address, sshPort: 22, fingerprint: "SHA256:" + pin.repeat(43) });
  const pair = { entry: enrollment("192.0.2.30", "A"), exit: enrollment("192.0.2.31", "B") };
  const { owner } = sharedFixture;
  const guest = "private-guest";
  const pairId = "c".repeat(32);
  const password = "test-only-server-password";
  const reads = [];
  const service = createEnrolledPairService(pair, (options) => createWorkbenchPair({
    ...options,
    async adopt({ entry, exit }) {
      assert.equal(entry.address, pair.entry.address);
      assert.equal(exit.address, pair.exit.address);
      return { pairId, login: owner, entry: { ...entry, ubuntu: "24.04" }, exit: { ...exit, ubuntu: "24.04" } };
    },
    async manage({ review }) {
      assert.equal(review.pairId, pairId);
      return { ...sharedFixture, users: [owner, guest], entryHealthy: true, exitHealthy: true, dnsHealthy: true };
    },
    async pairTools({ action, review }) {
      assert.equal(review.pairId, pairId);
      reads.push(action);
      if (action === "pairUsage") return {
        available: true, scope: "interface", accounts: [
          { login: owner, upload: 50, download: 30 }, { login: guest, upload: 2, download: 4 },
        ],
      };
      assert.equal(action, "pairFilter");
      return { policy: { level: "strong", enabled: true }, queries: 72, blocked: 8, ...sharedFixture };
    },
  }));
  const invitation = randomBytes(32).toString("base64url");
  const site = { pair, invitation, service, invitationDigest: createHash("sha256").update(invitation).digest() };
  const { endpoint, consent, connect } = await servePilot(t, [site]);
  const node = ({ version, ...server }) => ({ ...server, password });
  const adoption = await fetch(endpoint, {
    method: "POST",
    headers: { origin: endpoint.origin, "x-rookstride-invite": invitation, "content-type": "application/json" },
    body: JSON.stringify({ action: "pairAdopt", entry: node(pair.entry), exit: node(pair.exit) }),
  });
  assert.equal(adoption.status, 200);
  const adopted = await adoption.json();
  assert.equal(adopted.state, "installed");
  site.browserSession = adopted.session;
  t.after(() => service.post({ action: "pairClose" }, site.browserSession));
  const grant = await consent(site, "create");
  assert.equal(grant.status, 200);
  const { token } = await grant.json();
  const client = await connect(token);
  const listing = await client.listTools();
  const expected = {
    vpn_status: { state: "installed", mode: "pair" },
    vpn_health: { entryHealthy: true, exitHealthy: true, dnsHealthy: true },
    vpn_usage: { available: true, scope: "interface", upload: 52, download: 34 },
    vpn_dns_filter: { policy: { level: "strong", enabled: true }, queries: 72, blocked: 8 },
    vpn_guest_count: { guests: 1 },
  };
  assert.deepEqual(listing.tools.map(({ name }) => name).sort(), Object.keys(expected).sort());
  assert.ok(listing.tools.every(({ annotations }) => annotations.readOnlyHint));
  const results = [];
  for (const [name, value] of Object.entries(expected)) {
    const result = await client.callTool({ name, arguments: {} });
    assert.deepEqual(JSON.parse(result.content[0].text), value);
    results.push(result);
  }
  assert.deepEqual(reads, ["pairUsage", "pairFilter"]);
  const agentOutput = JSON.stringify([listing, results]);
  for (const privateValue of [owner, guest, pairId, password, sharedFixture.hidden, site.browserSession, invitation, token,
    pair.entry.address, pair.exit.address, pair.entry.fingerprint, pair.exit.fingerprint]) {
    assert.ok(!agentOutput.includes(privateValue), "MCP returned a private fixture field");
  }
  assert.equal((await consent(site, "revoke")).status, 204);
  await assert.rejects(client.callTool({ name: "vpn_dns_filter", arguments: {} }), { code: 401 });
  assert.deepEqual(reads, ["pairUsage", "pairFilter"]);
});

function delayedPairFixture() {
  const assistant = createPilotAssistant(origin);
  let delay;
  let pairIdentity = fixturePair;
  const writes = [];
  const roster = { owner: "owner", users: ["owner", "guest"], revision: oldRevision };
  const service = {
    assistantPairIdentity: (key) => key === session ? pairIdentity : undefined,
    async post(input, key) {
      const { action } = input;
      assert.equal(key, session);
      if (delay?.action === action && --delay.occurrence === 0) {
        const pending = delay;
        delay = undefined;
        pending.started.resolve();
        await pending.release.promise;
      }
      if (action === "pairStatus") return { state: "installed" };
      if (action === "pairAccount") {
        writes.push(input);
        return { ...roster, users: ["owner"], revision: newRevision };
      }
      assert.equal(action, "pairManage");
      return roster;
    },
  };
  return {
    pause(action, occurrence = 1) {
      const started = Promise.withResolvers(), release = Promise.withResolvers();
      delay = { action, occurrence, started, release };
      return { started: started.promise, resume: release.resolve };
    },
    grant: (operation, option) => authorize(assistant, service, operation, "", {
      "x-rookstride-assistant-mode": "pair", ...(option && { "x-rookstride-assistant-guest": option }),
    }),
    setIdentity(identity) { pairIdentity = identity; },
    assistant, writes,
  };
}

test("pending pair consent and guest selections end with the revoking or replacing owner session", async () => {
  for (const requested of ["create", "review-guest"]) {
    for (const change of ["revoke", "create"]) {
      const f = delayedPairFixture();
      const blocked = f.pause(requested === "create" ? "pairStatus" : "pairManage");
      const pending = f.grant(requested);
      await blocked.started;
      const current = await f.grant(change);
      assert.equal(current.status, change === "create" ? 200 : 204);
      blocked.resume();
      const stale = await pending;
      assert.ok(stale.status >= 400 && stale.status < 500);
      assert.doesNotMatch(await stale.text(), /rs_mcp_|"guests"|"option"/);
      if (change === "create") {
        const { token } = await current.json();
        assert.equal((await exchange(f.assistant, token, "tools/list", {})).status, 200);
      }
    }
  }
});

test("closing a grant suppresses results from a pending server check or account read", async () => {
  for (const [action, occurrence] of [["pairStatus", 2], ["pairManage", 1]]) {
    const f = delayedPairFixture();
    const { token } = await (await f.grant("create")).json();
    // The HTTP handler authenticates first. The tool checks the server again before reading accounts.
    const blocked = f.pause(action, occurrence);
    const call = exchange(f.assistant, token, "tools/call", { name: "vpn_guest_count", arguments: {} });
    await blocked.started;
    assert.equal((await f.grant("revoke")).status, 204);
    blocked.resume();
    const response = await call;
    if (response.status === 200) {
      const { result } = await response.json();
      assert.equal(result.isError, true);
      assert.doesNotMatch(JSON.stringify(result.content), /"guests"|private-owner/);
    } else {
      assert.equal(response.status, 401);
    }
  }
});

test("additional IKEv2 installation consumes one exact browser choice, reports uncertainty and refuses expired reviews", async () => {
  let clock = 10_000;
  const assistant = createPilotAssistant(origin, () => clock);
  const browserReview = randomBytes(24).toString("base64url");
  const calls = [];
  const service = {
    installReceiptSupported: true,
    get: () => ({ state: "protocolInstalled", method: "awg" }),
    async post(input, owner, method, check, bind) {
      assert.equal(owner, session);
      assert.equal(method, "awg");
      check();
      if (input.action === "protocolReview") return { review: browserReview, port: 500 };
      calls.push(input);
      bind(() => ({ state: "needsAttention", debug: "fixture-only" }));
      throw new Error("lost response");
    },
  };
  const decision = (operation, body) => assistant.authorize(request({ authorization: "Bearer " + session,
    "content-type": "application/json", "x-rookstride-assistant-mode": "single", "x-rookstride-assistant-access": operation }, body), service);
  const review = async () => (await decision("review-install", { method: "ikev2", login: "fixture-owner" })).json();
  const first = await review();
  const second = await review();
  const approval = { operation: "installProtocol", choice: second.choice, vpnPassword: "vpn-fixture-only" };
  assert.equal((await decision("create", { ...approval, choice: first.choice })).status, 409);
  assert.equal((await decision("create", { operation: approval.operation, choice: second.choice })).status, 400);
  const { token } = await (await decision("create", approval)).json();
  const execute = args => exchange(assistant, token, "tools/call", { name: "apply_browser_approved_protocol_install", arguments: args });
  const extra = await (await execute({ login: "different" })).json();
  assert.ok(extra.error || extra.result.isError);
  assert.deepEqual(calls, []);
  const accepted = await (await execute({})).json();
  assert.deepEqual(JSON.parse(accepted.result.content[0].text), { method: "ikev2", state: "needsAttention" });
  assert.deepEqual(calls, [{ action: "install", review: browserReview, login: "fixture-owner", vpnPassword: approval.vpnPassword, confirmed: true }]);
  assert.ok(!JSON.stringify(accepted).includes(approval.vpnPassword));
  const duplicate = await (await execute({})).json();
  assert.ok(duplicate.error || duplicate.result.isError);
  const expiring = await review();
  clock = expiring.expires;
  assert.equal((await decision("create", { ...approval, choice: expiring.choice })).status, 409);
  assert.equal(calls.length, 1);
});

test("the worker receives no pending guest change after its owner closes the assistant grant", async () => {
  const f = delayedPairFixture();
  const { guests } = await (await f.grant("review-guest")).json();
  const { token } = await (await f.grant("create", guests[0].option)).json();
  const blocked = f.pause("pairStatus", 2);
  const call = exchange(f.assistant, token, "tools/call", { name: "apply_browser_approved_guest_revocation", arguments: {} });
  await blocked.started;
  assert.equal((await f.grant("revoke")).status, 204);
  blocked.resume();
  const reply = await call;
  const { result } = await reply.json();
  assert.equal(result.isError, true);
  assert.deepEqual(f.writes, []);
});

test("pair consent and selections refer to one installed pair throughout worker reads", async () => {
  for (const [operation, read] of [["create", "pairStatus"], ["review-guest", "pairManage"]]) {
    const f = delayedPairFixture();
    const blocked = f.pause(read);
    const issuing = f.grant(operation);
    await blocked.started;
    f.setIdentity(Symbol("replacement pair"));
    blocked.resume();
    assert.equal((await issuing).status, 409);
  }

  const f = delayedPairFixture();
  const { guests } = await (await f.grant("review-guest")).json();
  f.setIdentity(Symbol("replacement pair"));
  assert.equal((await f.grant("create", guests[0].option)).status, 409);
  f.setIdentity(undefined);
  assert.equal((await f.grant("create")).status, 409);
  assert.deepEqual(f.writes, []);
});

test("existing pair grant cannot return pending account data after replacement", async () => {
  const f = delayedPairFixture();
  const { token } = await (await f.grant("create")).json();
  const blocked = f.pause("pairManage");
  const call = exchange(f.assistant, token, "tools/call", { name: "vpn_guest_count", arguments: {} });
  await blocked.started;
  f.setIdentity(Symbol("replacement pair"));
  blocked.resume();
  const { result } = await (await call).json();
  assert.equal(result.isError, true);
  assert.equal((await exchange(f.assistant, token, "tools/list", {})).status, 401);
});

test("a completed Single VPN read is withheld if its owner closes the session or switches protocol before delivery", async () => {
  const address = "192.0.2.12";
  for (const change of ["close", "protocolSelect"]) {
    const worker = {
      async request({ action, method }) {
        if (action === "inspect" || action === "protocolStatus") return {
          state: "protocolInstalled", method: method ?? "xhttp", port: method === "awg" ? 51820 : 443,
          installedMethods: ["xhttp", "awg"],
        };
        assert.equal(action, "protocolUsage");
        return { available: true, kind: "traffic", scope: "daemon", profiles: null, upload: 37519, download: 46229 };
      },
      stop() {},
    };
    const gateway = createGatewayService(() => worker, (target) => target === address);
    const { session } = await gateway.post({ action: "inspect", address, sshPort: 22,
      password: "fixture-only", fingerprint: "SHA256:" + "A".repeat(43) });
    const completed = Promise.withResolvers(), delivery = Promise.withResolvers();
    const service = {
      get: (session) => gateway.get(session),
      async post(...args) {
        const result = await gateway.post(...args);
        completed.resolve();
        await delivery.promise;
        return result;
      },
    };
    const assistant = createPilotAssistant(origin);
    const { token } = await (await authorize(assistant, service, "create", "", { authorization: "Bearer " + session })).json();
    const pending = exchange(assistant, token, "tools/call", { name: "vpn_usage", arguments: {} });
    await completed.promise;
    try {
      if (change === "close") await gateway.post({ action: "close" }, session);
      else await gateway.post({ action: "protocolSelect", method: "awg" }, session, "xhttp");
    } finally {
      delivery.resolve();
    }
    const { result } = await (await pending).json();
    assert.equal(result.isError, true);
    assert.doesNotMatch(JSON.stringify(result.content), /37519|46229|upload|download/);
    assert.equal((await exchange(assistant, token, "tools/list", {})).status, 401);
    if (change === "protocolSelect") await gateway.post({ action: "close" }, session);
  }
});

test("a real MCP client receives optional reports and can create only the browser-approved guest", async (t) => {
  const owner = "vpn-owner";
  const login = "vpn-guest";
  const password = "fixture vpn password";
  const cases = [
    { mode: "single", method: "ikev2", write: "grant" },
    { mode: "single", method: "awg", write: "protocolGrant" },
    { mode: "pair", method: "ikev2", write: "pairAccount" },
    { mode: "pair", method: "awg", write: "pairAccount" },
  ];
  for (const { mode, method, write } of cases) {
    const ike = method === "ikev2";
    const nativeRoster = mode === "pair" || !ike;
    let fingerprints = [{ role: "exit", hashes: [] }, { role: "entry", hashes: ["a".repeat(64)], hidden: password }];
    const browserSession = randomBytes(32).toString("base64url");
    let guests = [];
    const mutations = [];
    const report = () => ({
      owner, ...(nativeRoster ? { users: [owner, ...guests] } : { guests }),
      revision: guests.length ? newRevision : oldRevision, hidden: password,
    });
    const service = {
      assistantPairIdentity: () => fixturePair,
      assistantPairProtocols: () => ({ entry: method, exit: "openvpn", private: password }),
      get: () => ({ ...(ike ? { state: "installed" } : { state: "protocolInstalled", method }),
        installedMethods: ["ikev2", "awg"], hidden: password }),
      async post(input, token, expectedMethod, check) {
        assert.equal(token, browserSession);
        check();
        if (input.action === "pairStatus") return { state: "installed" };
        if (["pairManage", "guests", "protocolUsers"].includes(input.action)) return report();
        if (input.action === "pairRuntimeInfo") return { readings: fingerprints };
        if (input.action === (ike ? "filter" : "protocolFilter")) return {
          filtering: { presets: ["strong"], queries: 99, blocked: 9, ...(!ike && { protectionEnabled: true }), hidden: password },
        };
        assert.deepEqual(input, { action: write, login, revision: oldRevision, ...(ike && { vpnPassword: password }),
          ...(mode === "pair" && { operation: "grant", confirmed: true }) });
        mutations.push(input.action);
        guests = [login];
        return report();
      },
    };
    const invitation = randomBytes(32).toString("base64url");
    const site = { ...(mode === "pair" ? { pair: {} } : { server: {} }), browserSession, invitation, service,
      invitationDigest: createHash("sha256").update(invitation).digest() };
    const { consent, connect } = await servePilot(t, [site]);
    const body = { operation: "createGuest", login, ...(ike && { vpnPassword: password }) };
    const create = async (body, headers) => consent(site, "create", "", headers, body);
    assert.equal((await create({ ...body, login: owner })).status, 409);
    assert.equal((await create({ ...body, unexpected: true })).status, 400);
    assert.equal((await create({ operation: "createGuest", login, ...(!ike && { vpnPassword: password }) })).status, 400);
    const consentResponse = await create(body, { "x-rookstride-assistant-reports": "1" });
    assert.equal(consentResponse.status, 200);
    const { token } = await consentResponse.json();
    const client = await connect(token);
    const listed = (await client.listTools()).tools.map((tool) => tool.name);
    assert.ok(!listed.includes("vpn_users"));
    assert.ok(listed.includes("vpn_protocols"));
    const call = async (name, args = {}) => client.callTool({ name, arguments: args });
    const reportResult = await call("vpn_protocols");
    assert.equal(listed.includes("vpn_pair_runtime_inventory"), mode === "pair");
    if (mode === "pair") {
      const identities = await call("vpn_pair_runtime_inventory");
      assert.deepEqual(JSON.parse(identities.content[0].text), { readings: [
        { role: "entry", available: true, hashes: ["a".repeat(64)] }, { role: "exit", available: false, hashes: [] },
      ] });
      fingerprints = [{ role: "entry", hashes: [password] }, { role: "entry", hashes: [] }];
      assert.equal((await call("vpn_pair_runtime_inventory")).isError, true);
    }
    assert.deepEqual(JSON.parse(reportResult.content[0].text), mode === "pair" ? { entry: method, exit: "openvpn" } :
      { selected: method, installed: ["ikev2", "awg"], complete: true });
    if (mode === "single") {
      const dns = await call("vpn_dns_filter");
      assert.deepEqual(JSON.parse(dns.content[0].text), { presets: ["strong"], queries: 99, blocked: 9,
        ...(!ike && { protectionEnabled: true }) });
    }
    assert.equal((await call("apply_browser_approved_guest_creation", { login: "other" })).isError, true);
    const result = await call("apply_browser_approved_guest_creation");
    assert.deepEqual(JSON.parse(result.content[0].text), { created: true });
    assert.ok(!JSON.stringify([listed, result, reportResult]).includes(password));
    const repeated = await call("apply_browser_approved_guest_creation").catch(() => ({ isError: true }));
    assert.equal(repeated.isError, true);
    assert.deepEqual(mutations, [write]);
    const rosterOnly = await (await create(undefined, { "x-rookstride-assistant-roster": "1" })).json();
    const reader = await connect(rosterOnly.token);
    assert.ok(!(await reader.listTools()).tools.some((tool) => tool.name === "vpn_protocols"));
    const resultRoster = await reader.callTool({ name: "vpn_users", arguments: {} });
    assert.deepEqual(JSON.parse(resultRoster.content[0].text), { owner, guests: [login] });
    await assert.rejects(client.listTools(), { code: 401 });
  }
});

test("exit DNS changes bind consent to the reviewed policy and consume an uncertain or stale approval", async () => {
  const assistant = createPilotAssistant(origin);
  const before = { level: "standard", enabled: true };
  const after = { level: "strict", enabled: false };
  let policy = before;
  const writes = [];
  const service = {
    assistantPairIdentity: () => fixturePair,
    async post(input, token, method, check) {
      check();
      if (input.action === "pairStatus") return { state: "installed" };
      if (input.action === "pairFilter") return { policy };
      assert.deepEqual(input, { action: "pairFilterUpdate", before, after, confirmed: true });
      writes.push(input);
      if (policy !== before) throw new Error("filter-changed");
      policy = after;
      return { policy };
    },
  };
  const headers = { authorization: "Bearer " + session, "x-rookstride-assistant-mode": "pair", "content-type": "application/json" };
  const create = (previous = before) => assistant.authorize(request({ ...headers, "x-rookstride-assistant-access": "create" },
    { operation: "setExitDns", before: previous, after }), service);
  assert.deepEqual(await (await assistant.authorize(request({ ...headers, "x-rookstride-assistant-access": "review-filter" }), service)).json(), { policy: before });
  assert.equal((await create(after)).status, 409);
  const apply = async (token) => (await (await exchange(assistant, token, "tools/call", { name: "apply_browser_approved_exit_dns", arguments: {} })).json());
  const first = await (await create()).json();
  policy = { level: "strong", enabled: true };
  assert.ok((await apply(first.token)).result.isError);
  policy = before;
  const retry = await apply(first.token);
  assert.ok(retry.error || retry.result.isError);
  assert.equal(writes.length, 1);
  const second = await (await create()).json();
  assert.equal(assistant.isActiveGrant(first.token), false);
  assistant.revokeGrant(first.token);
  assert.equal(assistant.isActiveGrant(second.token), true);
  assert.deepEqual(JSON.parse((await apply(second.token)).result.content[0].text), { policy: after });
  assert.equal(writes.length, 2);
});

test("cancelling consent while the guest roster waits for a worker prevents it from reading the roster or issuing a grant", async () => {
  const assistant = createPilotAssistant(origin);
  const key = { authorization: "Bearer " + session, "x-rookstride-assistant-mode": "single" };
  let admit;
  const waiting = new Promise((done) => { admit = done; });
  let start;
  const started = new Promise((done) => { start = done; });
  let reads = 0;
  const service = { get: () => ({ state: "protocolInstalled", method: "awg" }), async post(input, token, method, check) {
    assert.equal(input.action, "protocolUsers");
    start();
    await waiting;
    check();
    reads++;
    return { owner: "owner", users: ["owner"], revision: oldRevision };
  } };
  const pending = assistant.authorize(request({ ...key, "x-rookstride-assistant-access": "create", "content-type": "application/json" },
    { operation: "createGuest", login: "fixture" }), service);
  await started;
  assert.equal((await assistant.authorize(request({ ...key, "x-rookstride-assistant-access": "revoke" }), service)).status, 204);
  admit();
  assert.equal((await pending).status, 409);
  assert.equal(reads, 0);
});
