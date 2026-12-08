import test from "node:test";
import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { rootCertificates } from "node:tls";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { solveChallenge } from "altcha-lib";
import { deriveKey } from "altcha-lib/algorithms/web/pbkdf2";
import { openBetaReceipts } from "../scripts/beta-receipts.mjs";
import { createBrowserBeta } from "../scripts/browser-beta.mjs";
import { createBetaQueue } from "../src/lib/beta-queue.mjs";
import { createGatewayService, GatewayError } from "../src/lib/gateway-service.mjs";
import { createPilotAssistant } from "../src/lib/pilot-assistant.mjs";
import { createPortfolioMcp } from "../src/lib/portfolio-mcp.mjs";
import { createWorkbenchPair } from "../src/lib/workbench-pair.mjs";

const origin = new URL("https://web.example.test");
const firstAddress = "198.51.100.8";
const secondAddress = "198.51.100.9";
const firstGrant = "a".repeat(43);
const secondGrant = "b".repeat(43);
const session = "s".repeat(43);
const owner = createHash("sha256").update(firstGrant).digest("base64url");
const queueTools = ["vpn_worker_turn_status", "cancel_waiting_worker_turn"];

test("an authorized MCP client reads and applies one confirmed change through beta admission, queue and receipts", async (t) => {
  const folder = mkdtempSync(join(tmpdir(), "rookstride-mcp-queue-"));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const receipts = openBetaReceipts(join(folder, "receipts.sqlite"));
  t.after(() => receipts.close());
  const usage = { available: true, sessions: 2, upload: 301, download: 700 };
  const calls = [];
  let holdUsage;
  let beta;
  const server = createServer(async (incoming, outgoing) => {
    try {
      const request = new Request(new URL(incoming.url, endpoint), {
        method: incoming.method, headers: incoming.headers,
        ...(incoming.method === "POST" && (incoming.headers["transfer-encoding"] || Number(incoming.headers["content-length"])) &&
          { body: Readable.toWeb(incoming), duplex: "half" }),
      });
      const response = await beta.handle(request);
      outgoing.writeHead(response.status, Object.fromEntries(response.headers));
      outgoing.end(Buffer.from(await response.arrayBuffer()));
    } catch {
      outgoing.writeHead(500).end();
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const endpoint = new URL("http://127.0.0.1:" + server.address().port + "/vpn/api");
  const tickets = new Map();
  beta = createBrowserBeta({
    origin: endpoint, assistant: createPilotAssistant(endpoint), limit: 1,
    receipts: { ...receipts, begin(id, owner, action, ...rest) {
      tickets.set(action, id);
      return receipts.begin(id, owner, action, ...rest);
    } },
    makeService: () => createGatewayService(() => ({
      async request(input) {
        calls.push(input.action);
        if (input.action === "inspect") return { state: "installed", os: "Ubuntu 24.04" };
        if (input.action === "guests") return { owner: "fixture-owner", guests: ["maya"], revision: "a".repeat(64) };
        if (input.action === "profile") {
          assert.deepEqual(input, { action: "profile", login: "maya", includeVpnPassword: true });
          return { profile: { uuid: "33333333-aaaa-1111-aaaa-bbbbbbbbbbbb", type: "ikev2-eap",
            remote: { addr: firstAddress, id: firstAddress, cert: new X509Certificate(rootCertificates[0]).raw.toString("base64") },
            local: { eap_id: "maya", shared_secret: "fixture-device-password" } } };
        }
        if (input.action === "protocolReview") {
          assert.deepEqual(input, { action: "protocolReview", additional: true, method: "awg", login: "fixture-owner" });
          return { port: 51820 };
        }
        if (input.action === "protocolApply") {
          assert.deepEqual(input, { action: "protocolApply", additional: true, method: "awg", port: 51820, login: "fixture-owner" });
          return { state: "protocolInstalled", method: "awg", port: 51820, installedMethods: ["ikev2", "awg"],
            job: "a".repeat(32) };
        }
        if (input.action === "filter") {
          assert.deepEqual(input, { action: "filter", level: "strong" });
          return { presets: ["strong"], queries: 20, blocked: 3 };
        }
        assert.deepEqual(input, { action: "usage" });
        if (holdUsage) { holdUsage.entered.resolve(); await holdUsage.finish.promise; }
        return usage;
      },
      stop() {},
    }), (address) => address === firstAddress, { betaSession: true }),
  });
  const browser = (method, headers = {}, payload) => fetch(endpoint, {
    method, headers: { origin: endpoint.origin, "x-rookstride-beta": "1",
      ...(payload && { "content-type": "application/json" }), ...headers },
    ...(payload && { body: JSON.stringify(payload) }),
  });
  const challengeResponse = await browser("GET");
  assert.equal(challengeResponse.status, 428);
  const { id, challenge } = await challengeResponse.json();
  const solution = await solveChallenge({ challenge, deriveKey, timeout: 15_000 });
  assert.ok(solution);
  const proof = Buffer.from(JSON.stringify({ id, counter: solution.counter, derivedKey: solution.derivedKey })).toString("base64url");
  const admitted = await browser("POST", { "x-rookstride-altcha": proof });
  assert.equal(admitted.status, 204);
  assert.equal(admitted.headers.get("X-Rookstride-Hosted-Assistant"), "1");
  const grant = admitted.headers.get("x-rookstride-browser-grant");
  const verified = { "x-rookstride-browser-grant": grant };
  const command = async (name, extra) => (await browser("POST", { ...verified, "x-rookstride-queue": name, ...extra })).json();
  assert.equal((await command("join")).state, "admitted");
  const inspection = await command("request", { "x-rookstride-queue-action": "inspect" });
  assert.equal(inspection.state, "granted");
  const inspected = await browser("POST", { ...verified, "x-rookstride-queue-start": inspection.ticket }, {
    action: "inspect", address: firstAddress, sshPort: 22, fingerprint: "SHA256:" + "C".repeat(43), password: "fixture-only",
  });
  assert.equal(inspected.status, 200);
  const { session: ownerSession } = await inspected.json();
  const auth = { authorization: "Bearer " + ownerSession };
  assert.equal((await browser("GET", { ...verified, ...auth })).status, 200);

  const authorize = (operation, extra) => browser("POST", { ...verified, ...auth,
    "x-rookstride-assistant-mode": "single", "x-rookstride-assistant-access": operation, ...extra });
  assert.equal((await authorize("create", { "x-rookstride-browser-grant": "z".repeat(43) })).status, 403);
  assert.equal((await authorize("create", { authorization: "Bearer " + "q".repeat(43) })).status, 401);
  const consent = await authorize("create", { "x-rookstride-assistant-preset": "strong" });
  assert.equal(consent.status, 200);
  const { token } = await consent.json();
  const client = new Client({ name: "beta-queue-uat", version: "1" });
  t.after(() => client.close());
  await client.connect(new StreamableHTTPClientTransport(endpoint, { requestInit: { headers: { authorization: "Bearer " + token } } }));
  const browserTicket = await command("request", { ...auth, "x-rookstride-queue-action": "usage" });
  assert.equal(browserTicket.state, "granted");
  const read = () => client.callTool({ name: "vpn_usage", arguments: {} });
  assert.equal((await read()).isError, true);
  assert.deepEqual(calls, ["inspect"]);
  const reserved = { "x-rookstride-queue-ticket": browserTicket.ticket };
  assert.equal((await command("poll", reserved)).state, "granted");
  assert.equal((await command("cancel", reserved)).state, "cancelled");
  const result = await read();
  assert.deepEqual(JSON.parse(result.content[0].text), usage);
  assert.deepEqual(calls, ["inspect", "usage"]);
  const usageReceipt = tickets.get("usage");
  assert.deepEqual(await command("receipt", { "x-rookstride-queue-ticket": usageReceipt }), { action: "usage", state: "completed" });
  assert.equal(receipts.read(usageReceipt, owner), undefined);
  assert.equal(JSON.stringify(result).includes(usageReceipt), false);
  const change = () => client.callTool({ name: "apply_browser_approved_dns_preset", arguments: {} });
  assert.deepEqual(JSON.parse((await change()).content[0].text), { level: "strong" });
  assert.deepEqual(await command("receipt", { "x-rookstride-queue-ticket": tickets.get("filter") }),
    { action: "filter", state: "completed" });
  // Discovery no longer offers the one-use change.
  assert.equal((await client.listTools()).tools.some(({ name }) => name === "apply_browser_approved_dns_preset"), false);
  assert.deepEqual(calls, ["inspect", "usage", "filter"]);
  assert.equal(beta.queue.stats().running, 0);
  const nextConsent = await authorize("create", { "x-rookstride-assistant-preset": "strong" });
  const next = new Client({ name: "next-approval", version: "1" });
  t.after(() => next.close());
  await next.connect(new StreamableHTTPClientTransport(endpoint, {
    requestInit: { headers: { authorization: "Bearer " + (await nextConsent.json()).token } },
  }));
  await assert.rejects(client.listTools(), { code: 401 });
  const otherTicket = beta.queue.request("independent-test-owner", "usage", session, true);
  const releaseOther = beta.queue.claim("independent-test-owner", otherTicket.ticket, "usage", session);
  const pending = next.callTool({ name: "apply_browser_approved_dns_preset", arguments: {} });
  const ownerId = createHash("sha256").update(grant).digest("base64url");
  for (let poll = 0; poll < 200 && !beta.queue.active(ownerId); poll++)
    await new Promise((resolve) => setTimeout(resolve, 5));
  assert.equal(beta.queue.active(ownerId), true);
  assert.equal((await authorize("revoke")).status, 204);
  releaseOther("completed");
  assert.equal((await pending).isError, true);
  assert.deepEqual(calls, ["inspect", "usage", "filter"]);
  assert.equal(beta.queue.active(ownerId), false);
  let previousTurn;
  await t.test("a portfolio cancels its own waiting mutation before dispatch and cannot cancel a running worker, browser ticket, or older turn", async t => {
    const allowed = await authorize("create", { "x-rookstride-assistant-preset": "strong" });
    const { token } = await allowed.json();
    const agent = new Client({ name: "queue-controls", version: "1" });
    t.after(() => agent.close());
    await agent.connect(new StreamableHTTPClientTransport(endpoint, { requestInit: { headers: { authorization: "Bearer " + token } } }));
    const portfolio = createPortfolioMcp({ version: 1, endpoint: endpoint.href, setups: [{ label: "Test VPN", grant: token }] });
    const picker = new Client({ name: "queue-portfolio", version: "1" });
    const [local, remote] = InMemoryTransport.createLinkedPair();
    await Promise.all([portfolio.connect(remote), picker.connect(local)]);
    t.after(async () => { await picker.close(); await portfolio.close(); });
    const call = async (client, name, args = {}) => {
      const result = await client.callTool({ name, arguments: args });
      assert.ok(!result.isError, JSON.stringify(result));
      return JSON.parse(result.content[0].text);
    };
    const [status, cancel] = queueTools;
    assert.deepEqual(await call(agent, status), { state: "none" });
    const { setups: [item] } = await call(picker, "workspace_list_setups");
    assert.ok(item.actions.includes(cancel));
    const cancelTool = (await picker.listTools()).tools.find(tool => tool.name === cancel);
    assert.deepEqual(cancelTool.inputSchema.required, ["setup", "turn"]);
    const browserTurn = await command("request", { ...auth, "x-rookstride-queue-action": "usage" });
    assert.equal(browserTurn.state, "granted");
    assert.deepEqual(await call(agent, cancel, { turn: browserTurn.ticket }), { state: "unknown" });
    assert.equal((await command("cancel", { "x-rookstride-queue-ticket": browserTurn.ticket })).state, "cancelled");
    const blocker = beta.queue.request("independent-test-owner", "usage", session, true);
    const releaseBlocker = beta.queue.claim("independent-test-owner", blocker.ticket, "usage", session);
    assert.ok(releaseBlocker);
    t.after(() => releaseBlocker("completed"));
    const changeName = "apply_browser_approved_dns_preset";
    const change = agent.callTool({ name: changeName, arguments: {} });
    for (let i = 0; i < 200 && !beta.queue.active(ownerId); i++) await new Promise(resolve => setTimeout(resolve, 5));
    assert.ok(beta.queue.active(ownerId));
    const { result: waiting } = await call(picker, status, { setup: item.setup });
    assert.equal(waiting.tool, changeName);
    assert.equal(waiting.state, "waiting");
    previousTurn = waiting.turn;
    assert.equal((await command("cancel", { "x-rookstride-queue-ticket": previousTurn })).state, "expired");
    const { result: cancelled } = await call(picker, cancel, { setup: item.setup, turn: previousTurn });
    assert.deepEqual(cancelled, { ...waiting, state: "cancelled" });
    assert.equal(beta.queue.active(ownerId), false);
    releaseBlocker("completed");
    assert.equal((await change).isError, true);
    assert.equal((await agent.callTool({ name: changeName, arguments: {} })).isError, true);
    assert.equal(calls.filter(action => action === "filter").length, 1);
    holdUsage = { entered: Promise.withResolvers(), finish: Promise.withResolvers() };
    t.after(() => holdUsage?.finish.resolve());
    const read = agent.callTool({ name: "vpn_usage", arguments: {} });
    await holdUsage.entered.promise;
    try {
      const running = await call(agent, status);
      assert.equal(running.state, "dispatched");
      assert.equal(running.tool, "vpn_usage");
      assert.notEqual(running.turn, previousTurn);
      assert.deepEqual(await call(agent, cancel, { turn: previousTurn }), cancelled);
      assert.deepEqual(await call(agent, cancel, { turn: running.turn }), running);
      assert.equal(beta.queue.stats().running, 1);
    } finally { holdUsage.finish.resolve(); holdUsage = undefined; }
    assert.deepEqual(JSON.parse((await read).content[0].text), usage);
  });
  const profileApproval = await browser("POST", { ...verified, ...auth,
    "x-rookstride-assistant-mode": "single", "x-rookstride-assistant-access": "create" },
    { operation: "deliverProfile", label: "Studio", login: "maya", includeVpnPassword: true });
  assert.equal(profileApproval.status, 200);
  const profileClient = new Client({ name: "private-profile-uat", version: "1" });
  t.after(() => profileClient.close());
  const profileToken = (await profileApproval.json()).token;
  await profileClient.connect(new StreamableHTTPClientTransport(endpoint, {
    requestInit: { headers: { authorization: "Bearer " + profileToken } },
  }));
  const foreign = await profileClient.callTool({ name: queueTools[1], arguments: { turn: previousTurn } });
  assert.deepEqual(JSON.parse(foreign.content[0].text), { state: "unknown" });
  const requested = await profileClient.callTool({ name: "prepare_approved_device_profile", arguments: {} });
  assert.deepEqual(JSON.parse(requested.content[0].text), { state: "ready", destination: "owner_workspace" });
  const delivery = await (await authorize("profile-status")).json();
  const deliveryHeaders = { "x-rookstride-assistant-delivery": delivery.delivery };
  assert.equal((await authorize("profile-download", { ...deliveryHeaders, authorization: "Bearer " + profileToken })).status, 400);
  const download = await authorize("profile-download", deliveryHeaders);
  assert.equal(download.status, 200);
  assert.equal(download.headers.get("content-type"), "application/octet-stream");
  assert.match(decodeURIComponent(download.headers.get("content-disposition")), /Studio.*ikev2.*maya.*\.sswan$/i);
  assert.deepEqual((await download.json()).local, { eap_id: "maya", shared_secret: "fixture-device-password" });
  assert.equal((await authorize("profile-download", deliveryHeaders)).status, 409);
  assert.deepEqual(await command("receipt", { "x-rookstride-queue-ticket": tickets.get("profile") }),
    { action: "profile", state: "completed" });
  assert.equal(calls.filter((action) => action === "profile").length, 1);
  const approveInstall = (operation, body) => browser("POST", { ...verified, ...auth,
    "x-rookstride-assistant-mode": "single", "x-rookstride-assistant-access": operation }, body);
  const reviewed = await approveInstall("review-install", { method: "awg", login: "fixture-owner" });
  assert.equal(reviewed.status, 200);
  const selection = await reviewed.json();
  assert.equal(selection.port, 51820);
  assert.equal(Object.hasOwn(selection, "review"), false);
  const installation = await approveInstall("create", { operation: "installProtocol", choice: selection.choice });
  assert.equal(installation.status, 200);
  const installer = new Client({ name: "reviewed-install", version: "1" });
  t.after(() => installer.close());
  await installer.connect(new StreamableHTTPClientTransport(endpoint, {
    requestInit: { headers: { authorization: "Bearer " + (await installation.json()).token } },
  }));
  const plan = JSON.parse((await installer.callTool({ name: "vpn_protocol_install_plan", arguments: {} })).content[0].text);
  assert.deepEqual(plan, { method: "awg", port: 51820, expires: selection.expires });
  const applied = await installer.callTool({ name: "apply_browser_approved_protocol_install", arguments: {} });
  assert.deepEqual(JSON.parse(applied.content[0].text), { method: "awg", state: "completed" });
  assert.deepEqual((await installer.listTools()).tools.map((tool) => tool.name), [...queueTools, "vpn_protocol_install_status"]);
  const finished = await installer.callTool({ name: "vpn_protocol_install_status", arguments: {} });
  assert.deepEqual(JSON.parse(finished.content[0].text), { method: "awg", state: "completed" });
  const installed = await (await browser("GET", { ...verified, ...auth })).json();
  assert.deepEqual(installed.installedMethods, ["ikev2", "awg"]);
  assert.deepEqual({ ...receipts.read(tickets.get("protocolApply"), ownerId) }, { action: "protocolApply", state: "completed" });
  assert.equal(calls.filter((action) => action === "protocolApply").length, 1);
  await browser("POST", { ...verified, ...auth }, { action: "close" });
  await assert.rejects(next.listTools(), { code: 401 });
});

test("fresh VPN assistants can install only the browser-reviewed Single or Double setup and follow its own receipt", async t => {
  for (const kind of ["ikev2", "awg", "pair"]) await t.test(kind, async t => {
    const pair = kind === "pair";
    const needsPassword = kind !== "awg";
    const mode = pair ? "pair" : "single";
    const password = "test-only-client-password";
    const directory = mkdtempSync(join(tmpdir(), "rookstride-fresh-install-"));
    const receipts = openBetaReceipts(join(directory, "status.sqlite"));
    t.after(() => { receipts.close(); rmSync(directory, { recursive: true, force: true }); });
    const entry = { address: firstAddress, sshPort: 22, fingerprint: "SHA256:" + "C".repeat(43), password: "fixture-only" };
    const exit = { ...entry, address: secondAddress, fingerprint: "SHA256:" + "D".repeat(43) };
    const nodes = { entry: { machine: "1".repeat(64), ubuntu: "24.04", address: entry.address, state: "ready" },
      exit: { machine: "2".repeat(64), ubuntu: "24.04", address: exit.address, state: "ready" } };
    const pending = Promise.withResolvers();
    let installs = 0;
    const beta = createBrowserBeta({ origin, receipts, limit: 1, assistant: createPilotAssistant(origin),
      checkBrowser: Object.assign(() => undefined, { assistantIdentity: grant => grant === firstGrant ? "fixture-owner" : undefined }),
      makeService: () => createGatewayService(() => ({
        async request(input) {
          if (input.action === "inspect") return { state: "ready", os: "Ubuntu 24.04" };
          if (input.action === "protocolReview") return { port: 51820 };
          if (input.action === "protocolApply") {
            assert.equal(input.method, "awg"); assert.equal(input.login, "fixture-owner");
            installs++;
            return { state: "protocolInstalled", method: "awg", installedMethods: ["awg"], port: 51820, job: "a".repeat(32) };
          }
          assert.deepEqual(input, { action: "install", login: "fixture-owner", vpnPassword: password });
          installs++;
          return pending.promise;
        }, stop() {},
      }), address => [firstAddress, secondAddress].includes(address), { betaSession: true,
        pairFactory: options => createWorkbenchPair({ ...options, allowAllPairMethods: true, allowMixedExits: true,
          inspectServers: async () => nodes,
          review: async input => ({ ...nodes, pairId: "2".repeat(32), login: input.login, entryProtocol: input.entryProtocol, exitProtocol: input.exitProtocol }),
          deploy: async input => {
            assert.equal(input.password, password); assert.equal(input.entry.address, firstAddress); assert.equal(input.exit.address, secondAddress);
            assert.equal(input.review.entryProtocol, "ikev2"); assert.equal(input.review.exitProtocol, "xhttp");
            installs++;
            return pending.promise;
          },
        }),
      }),
    });
    let session;
    const endpoint = new URL("/vpn/api", origin);
    const request = (headers, body) => beta.handle(new Request(endpoint, { method: "POST",
      headers: { host: origin.host, origin: origin.origin, "x-rookstride-beta": "1", "x-rookstride-browser-grant": firstGrant,
        ...(session && { authorization: "Bearer " + session }), ...(body && { "content-type": "application/json" }), ...headers },
      ...(body && { body: JSON.stringify(body) }),
    }));
    const queued = async body => {
      const turn = await (await request({ "x-rookstride-queue": "request", "x-rookstride-queue-action": body.action })).json();
      assert.equal(turn.state, "granted");
      const response = await request({ "x-rookstride-queue-start": turn.ticket }, body);
      const value = await response.json();
      assert.equal(response.status, 200, JSON.stringify(value));
      return value;
    };
    await request({ "x-rookstride-queue": "join" });
    const inspected = await queued(pair ? { action: "pairInspect", entry, exit } : { action: "inspect", ...entry });
    session = inspected.session;
    assert.match(session, /^[A-Za-z0-9_-]{43}$/);
    const consent = body => request({ "x-rookstride-assistant-access": "create", "x-rookstride-assistant-mode": mode }, body);
    assert.equal((await consent()).status, 409);
    const checked = await queued(pair ? { action: "pairReview", entryProtocol: "ikev2", exitProtocol: "xhttp", login: "fixture-owner" } :
      { action: "protocolReview", method: kind, login: "fixture-owner" });
    const id = pair ? checked.approval : checked.review;
    const decision = { operation: "installFresh", review: id };
    assert.equal((await consent({ ...decision, review: "b".repeat(32) })).status, 409);
    assert.equal((await consent({ ...decision, ...(needsPassword ? {} : { vpnPassword: password }) })).status, 400);
    const allowed = await consent({ ...decision, ...(needsPassword && { vpnPassword: password }) });
    assert.equal(allowed.status, 200);
    const { token } = await allowed.json();
    const client = new Client({ name: "setup-fixture", version: "1" });
    t.after(() => client.close());
    await client.connect(new StreamableHTTPClientTransport(endpoint, { requestInit: { headers: { authorization: "Bearer " + token } },
      fetch: async (url, init) => {
        const input = new Request(url, init);
        input.headers.set("host", origin.host);
        return beta.handle(input);
      },
    }));
    const tools = (await client.listTools()).tools.map(tool => tool.name);
    assert.deepEqual(tools, [...queueTools, "vpn_protocol_install_plan", "apply_browser_approved_protocol_install", "vpn_protocol_install_status"]);
    const call = async name => {
      const output = await client.callTool({ name, arguments: {} });
      assert.ok(!output.isError, JSON.stringify(output));
      return JSON.parse(output.content[0].text);
    };
    const scope = pair ? { entry: "ikev2", exit: "xhttp" } : { method: kind, port: checked.port };
    const { expires, ...plan } = await call("vpn_protocol_install_plan");
    assert.deepEqual(plan, scope); assert.ok(expires > Date.now());
    const applied = await call("apply_browser_approved_protocol_install");
    assert.equal(applied.state, kind === "awg" ? "completed" : "running");
    assert.equal(installs, 1);
    assert.equal((await client.callTool({ name: "apply_browser_approved_protocol_install", arguments: {} })).isError, true);
    pending.resolve(pair ? { state: "installed", pairId: "2".repeat(32) } : { state: "installed" });
    await new Promise(resolve => setImmediate(resolve));
    const status = await call("vpn_protocol_install_status");
    assert.deepEqual(status, { ...(pair ? { entry: "ikev2", exit: "xhttp" } : { method: kind }), state: "completed" });
    assert.deepEqual((await client.listTools()).tools.map(tool => tool.name), [...queueTools, "vpn_protocol_install_status"]);
    assert.equal(installs, 1);
    assert.equal((await request({ "x-rookstride-assistant-access": "revoke", "x-rookstride-assistant-mode": mode })).status, 204);
    await assert.rejects(client.listTools(), { code: 401 });
  });
});

test("assistant consent is unavailable by default and queue tickets are bound to their caller", async () => {
  const closed = createBrowserBeta({ origin, receipts: {}, checkBrowser() {
    throw new Error("A disabled consent endpoint must not require a challenge");
  } });
  const response = await closed.handle(new Request(new URL("/vpn/api", origin), { method: "POST", headers: {
    host: origin.host, origin: origin.origin, "x-rookstride-beta": "1",
    authorization: "Bearer " + session, "x-rookstride-assistant-access": "create",
    "x-rookstride-assistant-mode": "single",
  } }));
  assert.equal(response.status, 404);

  const queue = createBetaQueue();
  const assistant = Symbol();
  const { ticket } = queue.request(owner, "usage", session, true, assistant);
  assert.equal(queue.request(owner, "usage", session, true).state, "busy");
  assert.equal(queue.request(owner, "usage", session, true, Symbol()).ticket, undefined);
  assert.equal(queue.ticketCommand(owner, ticket, "cancel").state, "expired");
  assert.equal(queue.claim(owner, ticket, "usage", session), undefined);
  assert.equal(queue.ticketCommand(owner, ticket, "poll", assistant).state, "granted");
  queue.claim(owner, ticket, "usage", session, assistant)("completed");
  assert.equal(queue.active(owner), false);
});

test("Ubuntu recovery binds both host keys and the approved job across a worker restart", (t) => {
  const folder = mkdtempSync(join(tmpdir(), "rookstride-beta-ubuntu-"));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const file = join(folder, "receipts.sqlite");
  const recovery = {
    job: "1".repeat(32), ubuntu: "24.04", fingerprint: "SHA256:" + "B".repeat(43),
    server: { version: 1, address: firstAddress, sshPort: 22, fingerprint: "SHA256:" + "A".repeat(43) },
  };
  const apply = "a".repeat(32);
  const other = "b".repeat(32);
  let receipts = openBetaReceipts(file);
  assert.throws(() => receipts.begin(apply, owner, "ubuntuApply", [firstAddress]));
  assert.equal(receipts.begin(apply, owner, "ubuntuApply", [firstAddress], recovery), true);
  assert.equal(receipts.finishUbuntuRecovery(recovery, "complete"), false);
  receipts.close();

  receipts = openBetaReceipts(file);
  t.after(() => receipts.close());
  assert.equal(receipts.knowsUbuntuRecovery(recovery), true);
  assert.equal(receipts.knowsUbuntuRecovery({ ...recovery, job: "2".repeat(32) }), false);
  assert.equal(receipts.knowsUbuntuRecovery({ ...recovery, server: { ...recovery.server, sshPort: 2222 } }), false);
  assert.equal(receipts.finishUbuntuRecovery({ ...recovery, fingerprint: "SHA256:" + "C".repeat(43) }, "complete"), false);
  assert.equal(receipts.finishUbuntuRecovery(recovery, "waiting"), false);
  assert.equal(receipts.begin(other, owner, "install", [firstAddress]), false);
  const queue = createBetaQueue({ limit: 1, unresolved: receipts.pending });
  assert.equal(queue.request(owner, "inspect").state, "expired");
  const status = queue.request(owner, "ubuntuResume");
  assert.equal(status.state, "granted");
  assert.equal(queue.claim(owner, status.ticket, "ubuntuApply"), undefined);
  assert.equal(typeof queue.claim(owner, status.ticket, "ubuntuResume"), "function");
  assert.equal(receipts.finishUbuntuRecovery(recovery, "complete"), true);
  assert.equal(receipts.begin(other, owner, "install", [firstAddress]), true);
  for (const value of [firstAddress, recovery.job, recovery.fingerprint, recovery.server.fingerprint])
    assert.equal(readFileSync(file).includes(value), false);
});

test("new arrivals see running operations and free capacity separately", () => {
  let unresolved = [];
  const queue = createBetaQueue({ unresolved: () => unresolved });
  queue.lobbyCommand("active", "join");
  const ticket = queue.request("active", "inspect").ticket;
  const release = queue.claim("active", ticket, "inspect");
  const available = queue.lobbyCommand("visitor", "join");
  assert.equal(available.running, 1);
  assert.equal(available.available, 4);

  queue.request("visitor", "inspect");
  unresolved = [{ action: "install" }];
  const remaining = queue.lobbyCommand("next", "join");
  assert.equal(remaining.running, 1);
  assert.equal(remaining.available, 2);
  release();
});

test("half-weight drafts stay separate from five owned operations, with management priority", () => {
  const queue = createBetaQueue();
  const running = [0, 1, 2].map((index) => {
    const owner = `running-${index}`;
    assert.equal(queue.lobbyCommand(owner, "join").state, "admitted");
    const ticket = queue.request(owner, "pairInspect").ticket;
    return queue.claim(owner, ticket, "pairInspect");
  });
  for (const owner of ["one", "two", "three", "four"])
    assert.equal(queue.lobbyCommand(owner, "join").state, "admitted");
  assert.equal(queue.stats().drafts, 4);
  assert.deepEqual(queue.lobbyCommand("five", "join"), { state: "waiting", running: 3, limit: 5, ahead: 0 });

  const requests = ["one", "two", "three", "four"].map((owner) => queue.request(owner, "inspect"));
  assert.deepEqual(requests.map(({ state }) => state), ["granted", "granted", "waiting", "waiting"]);
  const managed = queue.request("one", "inspect");
  assert.equal(managed.ticket, requests[0].ticket);
  assert.equal(queue.ticketCommand("three", requests[2].ticket, "poll").ahead, 0);
  assert.equal(queue.claim("one", managed.ticket, "pairInspect"), undefined);
  assert.equal(queue.claim("one", managed.ticket, "inspect", session), undefined);
  assert.equal(queue.claim("two", managed.ticket, "inspect"), undefined);
  const first = queue.claim("one", managed.ticket, "inspect");
  const second = queue.claim("two", requests[1].ticket, "inspect");
  assert.equal(queue.stats().running, 5);
  assert.equal(queue.claim("one", managed.ticket, "inspect"), undefined);
  assert.equal(queue.ticketCommand("one", managed.ticket, "cancel").state, "running");

  const [release] = running;
  release("completed");
  const admin = queue.request("running-0", "removeApply", session, true);
  assert.equal(admin.state, "waiting");
  first("completed");
  assert.equal(queue.ticketCommand("running-0", admin.ticket, "poll").state, "granted");
  assert.equal(queue.ticketCommand("running-0", admin.ticket, "cancel").state, "cancelled");
  assert.equal(queue.ticketCommand("four", requests[3].ticket, "poll").state, "granted");
  second("completed");
});

test("lost claims and expired offers release capacity while one previously waited turn gets priority", () => {
  let now = 0;
  const queue = createBetaQueue({ limit: 1, now: () => now });
  queue.lobbyCommand("owner", "join");
  const submitted = queue.request("owner", "pairInspect");
  assert.equal(submitted.state, "granted");
  assert.equal(queue.lobbyCommand("retained", "join").state, "waiting");
  now = 20_000;
  assert.equal(queue.ticketCommand("owner", submitted.ticket, "poll").state, "expired");
  const offered = queue.lobbyCommand("retained", "status");
  assert.equal(offered.state, "offered");
  assert.equal(offered.expiresAt, 50_000);
  assert.equal(queue.lobbyCommand("later", "join").state, "waiting");
  now = 50_000;
  assert.equal(queue.lobbyCommand("retained", "status").state, "offered");
  assert.equal(queue.lobbyCommand("later", "status").ahead, 0);
  assert.equal(queue.lobbyCommand("retained", "accept").expiresAt, 230_000);
  now = 225_000;
  queue.lobbyCommand("later", "join");
  assert.equal(queue.lobbyCommand("next", "join").state, "waiting");
  queue.lobbyCommand("retained", "status");
  now = 230_000;
  assert.equal(queue.lobbyCommand("later", "status").state, "admitted");
  assert.equal(queue.lobbyCommand("retained", "status").state, "expired");
  assert.equal(queue.request("retained", "inspect").state, "granted");
});

test("an authenticated owner can manage a gateway after leaving the setup lobby", () => {
  const queue = createBetaQueue();
  assert.equal(queue.lobbyCommand(owner, "join").state, "admitted");
  assert.equal(queue.lobbyCommand(owner, "leave").state, "cancelled");
  assert.equal(queue.request(owner, "removeApply").state, "expired");
  const removal = queue.request(owner, "removeApply", session, true);
  assert.equal(removal.state, "granted");
  assert.equal(queue.claim(owner, removal.ticket, "removeApply"), undefined);
  assert.equal(typeof queue.claim(owner, removal.ticket, "removeApply", session), "function");
});

test("an expired draft offered after waiting gets one expedited turn while the tab stays open", () => {
  let now = 0;
  const queue = createBetaQueue({ limit: 1, now: () => now });
  queue.lobbyCommand("active", "join");
  const ticket = queue.request("active", "install").ticket;
  const finish = queue.claim("active", ticket, "install");
  assert.equal(queue.lobbyCommand("draft", "join").state, "waiting");
  finish("completed");
  assert.equal(queue.lobbyCommand("draft", "accept").expiresAt, 180_000);
  assert.equal(queue.lobbyCommand("other", "join").state, "admitted");
  assert.equal(queue.lobbyCommand("newest", "join").state, "waiting");
  for (now of [55_000, 110_000, 165_000]) {
    assert.equal(queue.lobbyCommand("draft", "status").state, "admitted");
    queue.lobbyCommand("newest", "status");
  }
  now = 180_000;
  assert.equal(queue.lobbyCommand("draft", "status").expiresAt, 210_000);
  queue.lobbyCommand("last", "join");
  now = 210_000;
  assert.equal(queue.lobbyCommand("draft", "status").state, "expired");
});

test("an interrupted worker preserves the owner receipt and excludes conflicting mutations on restart", (t) => {
  const folder = mkdtempSync(join(tmpdir(), "rookstride-beta-test-"));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const file = join(folder, "receipts.sqlite");
  const id = "a".repeat(32);
  const second = "b".repeat(32);
  let time = 1000;
  let receipts = openBetaReceipts(file, () => time);
  assert.equal(receipts.begin(id, owner, "pairApply", [firstAddress, secondAddress]), true);
  assert.equal(receipts.begin(second, owner, "install", [secondAddress]), false);
  assert.throws(() => openBetaReceipts(file));
  receipts.close();

  receipts = openBetaReceipts(file, () => time);
  assert.deepEqual({ ...receipts.read(id, owner) }, { action: "pairApply", state: "needsAttention" });
  assert.equal(receipts.read(id, secondGrant), undefined);
  assert.equal(receipts.begin(second, owner, "install", [secondAddress]), false);
  const queue = createBetaQueue({ limit: 1, now: () => time, unresolved: receipts.pending });
  assert.equal(queue.stats().reconciling, 1);
  assert.equal(queue.lobbyCommand(owner, "join").state, "waiting");
  assert.equal(readFileSync(file).includes(firstAddress), false);
  assert.equal(readFileSync(file).includes(firstGrant), false);
  time += 24 * 3600_000;
  assert.equal(receipts.read(id, owner), undefined);
  assert.equal(receipts.begin(second, owner, "install", [firstAddress]), false);
  assert.equal(receipts.pending().length, 1);
  assert.equal(receipts.reconcile(second, "failed"), false);
  assert.equal(receipts.reconcile(id, "failed"), true);
  assert.equal(queue.stats().reconciling, undefined);
  assert.equal(queue.lobbyCommand(owner, "join").state, "admitted");
  assert.equal(receipts.begin(second, owner, "install", [firstAddress]), true);
  receipts.close();
});

test("a staged pair move retains all three locks through client verification and only the owner can finish", (t) => {
  const folder = mkdtempSync(join(tmpdir(), "rookstride-beta-test-"));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const receipts = openBetaReceipts(join(folder, "receipts.sqlite"));
  t.after(() => receipts.close());
  const targets = [firstAddress, secondAddress, "198.51.100.10"];
  const prepare = "a".repeat(32), final = "b".repeat(32), probe = "c".repeat(32);
  assert.equal(receipts.begin(prepare, owner, "pairReplacementApply", targets), true);
  receipts.finish(prepare, "awaitingDecision");
  assert.equal(receipts.begin(final, secondGrant, "pairReplacementFinish", targets), false);
  assert.equal(receipts.begin(final, owner, "pairReplacementFinish", targets.slice(1)), false);
  assert.equal(receipts.begin(final, owner, "removeApply", [firstAddress]), false);
  assert.equal(receipts.begin(final, owner, "pairReplacementFinish", targets), true);
  receipts.finish(final, "failed");
  assert.equal(receipts.begin(probe, owner, "removeApply", [firstAddress]), false);
  assert.equal(receipts.begin(probe, owner, "pairReplacementFinish", targets), true);
  receipts.finish(probe, "completed");
  assert.equal(receipts.read(prepare, owner).state, "completed");
  assert.equal(receipts.begin("d".repeat(32), owner, "removeApply", [firstAddress]), true);
});

test("HTTP admission binds permits, durable results and gateway tokens to their verified browser", async (t) => {
  const folder = mkdtempSync(join(tmpdir(), "rookstride-beta-test-"));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const receipts = openBetaReceipts(join(folder, "receipts.sqlite"));
  t.after(() => receipts.close());
  let deployed = 0;
  let finish;
  let verified = true;
  const beta = createBrowserBeta({ origin, receipts,
    checkBrowser: () => verified ? undefined : new Response(null, { status: 403 }),
    makeService() {
      let empty = true;
      return {
        hasSession: (value) => !empty && value === session,
        operationTargets: (value) => !empty && value === session ? [firstAddress, secondAddress] : [],
        operation: (action) => action === "pairApply" ? new Promise((resolve) => { finish = resolve; }) : undefined,
        get(value) {
          if (empty || value !== session) throw new GatewayError(401, "sessionEnded");
          return { state: "ready" };
        },
        post(input) {
          if (input.action === "pairReview") {
            empty = false;
            return { session, state: "reviewed" };
          }
          if (input.action === "pairApply") {
            deployed++;
            return { state: "installing" };
          }
          throw new Error("No remote call expected");
        },
      };
    },
  });
  const request = (headers = {}, payload, grant = firstGrant, method = "POST") => beta.handle(new Request(
    `${origin}/vpn/api`, { method, headers: {
      Host: origin.host, Origin: origin.origin, "X-Rookstride-Beta": "1", "X-Rookstride-Browser-Grant": grant,
      ...(payload && { "Content-Type": "application/json" }), ...headers,
    }, ...(payload && { body: JSON.stringify(payload) }) },
  ));
  const command = (name, headers = {}, grant) => request({ "X-Rookstride-Queue": name, ...headers }, undefined, grant);
  const auth = { Authorization: `Bearer ${session}` };
  assert.equal((await request({ Origin: "https://outside.example.test", "X-Rookstride-Queue": "join" })).status, 403);
  assert.equal((await request({}, { action: "pairReview" })).status, 409);
  assert.equal((await request({ "X-Rookstride-Queue": "join" }, { password: "not-for-the-queue" })).status, 400);
  assert.equal((await command("request", { "X-Rookstride-Queue-Action": "pairReview" }).then((r) => r.json())).state, "expired");
  for (const grant of [firstGrant, secondGrant]) await command("join", {}, grant);
  const ready = await command("request", { "X-Rookstride-Queue-Action": "pairReview" }).then((r) => r.json());
  const review = await request({ "X-Rookstride-Queue-Start": ready.ticket }, { action: "pairReview" });
  assert.equal(review.status, 200);
  assert.equal((await request(auth, undefined, secondGrant, "GET")).status, 401);
  const apply = await command("request", { ...auth, "X-Rookstride-Queue-Action": "pairApply" }).then((r) => r.json());
  const headers = { ...auth, "X-Rookstride-Queue-Start": apply.ticket };
  const results = await Promise.all([request(headers, { action: "pairApply" }), request(headers, { action: "pairApply" })]);
  assert.deepEqual(results.map(({ status }) => status).sort(), [200, 409]);
  assert.equal(deployed, 1);
  assert.equal(beta.queue.stats().running, 1);
  assert.equal((await command("receipt", { "X-Rookstride-Queue-Ticket": apply.ticket }, secondGrant)).status, 404);
  finish({ state: "installed" });
  await Promise.resolve();
  verified = false;
  const result = await command("receipt", { "X-Rookstride-Queue-Ticket": apply.ticket });
  assert.equal(result.headers.get("Cache-Control"), "no-store");
  assert.deepEqual(await result.json(), { action: "pairApply", state: "completed" });
  assert.equal(beta.queue.stats().running, 0);
  assert.equal((await command("join")).status, 403);
});

test("a management update keeps an owner receipt past the proxy response deadline", async (t) => {
  const folder = mkdtempSync(join(tmpdir(), "rookstride-beta-test-"));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  let time = Date.now();
  const receipts = openBetaReceipts(join(folder, "receipts.sqlite"), () => time);
  t.after(() => receipts.close());
  const finished = Promise.withResolvers();
  const started = Promise.withResolvers();
  let writes = 0;
  const beta = createBrowserBeta({
    origin, receipts, now: () => time, checkBrowser: () => undefined,
    makeService: () => ({
      hasSession: (value) => value === session,
      operationTargets: () => [firstAddress],
      async post({ action }) {
        if (action === "inspect") return { session, state: "ready" };
        assert.equal(action, "protocolFilter");
        writes++;
        started.resolve();
        return finished.promise;
      },
    }),
  });
  const auth = { Authorization: `Bearer ${session}` };
  function send(headers, { grant = firstGrant, body, signal } = {}) {
    return beta.handle(new Request(new URL("/vpn/api", origin), {
      method: "POST", signal,
      headers: { Host: origin.host, Origin: origin.origin, "X-Rookstride-Beta": "1",
        "X-Rookstride-Browser-Grant": grant, ...(body && { "Content-Type": "application/json" }), ...headers },
      ...(body && { body: JSON.stringify(body) }),
    }));
  }
  const joined = await send({ "X-Rookstride-Queue": "join" });
  assert.equal(joined.status, 200);
  const inspection = await send({ "X-Rookstride-Queue": "request", "X-Rookstride-Queue-Action": "inspect" });
  const { ticket: inspectTicket } = await inspection.json();
  const admitted = await send({ "X-Rookstride-Queue-Start": inspectTicket }, { body: { action: "inspect" } });
  assert.equal(admitted.status, 200);
  const offered = await send({ ...auth, "X-Rookstride-Queue": "request", "X-Rookstride-Queue-Action": "protocolFilter" });
  const { ticket } = await offered.json();
  const headers = { ...auth, "X-Rookstride-Queue-Start": ticket };
  const body = { action: "protocolFilter", enabled: true, confirmed: true };
  const connection = new AbortController();
  const original = send(headers, { body, signal: connection.signal });
  await started.promise;
  time += 126_000;
  connection.abort();
  const receipt = { "X-Rookstride-Queue": "receipt", "X-Rookstride-Queue-Ticket": ticket };
  assert.equal((await send(receipt, { grant: secondGrant })).status, 404);
  assert.equal((await (await send(receipt)).json()).state, "running");
  assert.equal((await send(headers, { body })).status, 409);
  assert.equal(writes, 1);
  finished.resolve({ filtering: { protectionEnabled: true } });
  await original;
  assert.deepEqual(await (await send(receipt)).json(), { action: "protocolFilter", state: "completed" });
  assert.equal(beta.queue.stats().running, 0);
});

test("five detached Single and Double VPN installs overlap while excess submissions keep their payload", async (t) => {
  const folder = mkdtempSync(join(tmpdir(), "rookstride-beta-test-"));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const receipts = openBetaReceipts(join(folder, "receipts.sqlite"));
  t.after(() => receipts.close());
  const waiters = [];
  const beta = createBrowserBeta({ origin, receipts, checkBrowser: () => undefined,
    makeService() {
      let session;
      let targets;
      let running;
      return {
        hasSession: (token) => token === session,
        operationTargets: (token) => token === session ? targets : [],
        operation: (action) => ["install", "pairApply"].includes(action) ? running.promise : undefined,
        post(body) {
          if (body.action === "inspect" || body.action === "pairReview") {
            session = body.session;
            targets = body.targets;
            return { state: "ready", session };
          }
          running = Promise.withResolvers();
          waiters.push(running.resolve);
          return { state: "running" };
        },
      };
    },
  });
  const clients = [..."abcdefg"].map((letter, i) => {
    const pair = i % 2;
    const inspect = pair ? "pairReview" : "inspect";
    const start = pair ? "pairApply" : "install";
    const session = letter.toUpperCase().repeat(43);
    const send = (headers, payload, afterInspection = false) => beta.handle(new Request(`${origin}/vpn/api`, { method: "POST", headers: {
      Host: origin.host, Origin: origin.origin, "X-Rookstride-Beta": "1",
      "X-Rookstride-Browser-Grant": letter.repeat(43), ...headers,
      ...(afterInspection && { Authorization: `Bearer ${session}` }),
      ...(payload && { "Content-Type": "application/json" }),
    }, ...(payload && { body: JSON.stringify(payload) }) }));
    const request = (action, afterInspection) => send({ "X-Rookstride-Queue": "request", "X-Rookstride-Queue-Action": action }, undefined, afterInspection)
      .then((r) => r.json());
    return {
      join: () => send({ "X-Rookstride-Queue": "join" }),
      async prepare() {
        const { ticket } = await request(inspect, false);
        const targets = Array.from({ length: pair ? 2 : 1 }, (_, offset) => `198.51.100.${20 + i * 2 + offset}`);
        return send({ "X-Rookstride-Queue-Start": ticket }, { action: inspect, session, targets });
      },
      request: () => request(start, true),
      poll: (ticket) => send({ "X-Rookstride-Queue": "poll", "X-Rookstride-Queue-Ticket": ticket }).then((r) => r.json()),
      dispatch: (ticket) => send({ "X-Rookstride-Queue-Start": ticket }, { action: start }, true),
    };
  });
  await Promise.all(clients.map((client) => client.join()));
  for (const client of clients) assert.equal((await client.prepare()).status, 200);
  const requests = await Promise.all(clients.map((client) => client.request()));
  assert.deepEqual(requests.map(({ state }) => state), [...Array(5).fill("granted"), "waiting", "waiting"]);
  const deployments = requests.slice(0, 5).map(({ ticket }, i) => clients[i].dispatch(ticket));
  assert.equal((await Promise.all(deployments)).filter(({ status }) => status === 200).length, 5);
  assert.equal(waiters.length, 5);
  assert.equal(beta.queue.stats().running, 5);
  waiters[0]({ state: "occupied" });
  await Promise.resolve();
  assert.equal((await clients[5].poll(requests[5].ticket)).state, "granted");
  assert.equal((await clients[6].poll(requests[6].ticket)).state, "waiting");
  for (const done of waiters.slice(1)) done({ state: "installed" });
  await Promise.resolve();
  assert.equal(beta.queue.stats().running, 0);
});

test("confirmed login rejections require a fresh browser proof for the same target", async (t) => {
  const folder = mkdtempSync(join(tmpdir(), "rookstride-beta-test-"));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const receipts = openBetaReceipts(join(folder, "receipts.sqlite"));
  t.after(() => receipts.close());
  let now = 100;
  let verifiedAt = now;
  let proofRequests = 0;
  let calls = 0;
  const checkBrowser = Object.assign(() => undefined, {
    verifiedAt: () => verifiedAt,
    requireVerification: () => proofRequests++,
  });
  const beta = createBrowserBeta({ origin, receipts, now: () => now, checkBrowser, makeService: () => ({
    post() { calls++; throw new GatewayError(422, "sshAuthenticationRejected"); },
  }) });
  function send(headers, payload, grant = firstGrant) {
    return beta.handle(new Request(`${origin}/vpn/api`, { method: "POST", headers: {
      Host: origin.host, Origin: origin.origin, "X-Rookstride-Beta": "1", "X-Rookstride-Browser-Grant": grant,
      ...headers, ...(payload && { "Content-Type": "application/json" }),
    }, ...(payload && { body: JSON.stringify(payload) }) }));
  }
  async function attempt(address, grant) {
    const permit = await send({ "X-Rookstride-Queue": "request", "X-Rookstride-Queue-Action": "inspect" }, undefined, grant)
      .then((response) => response.json());
    return send({ "X-Rookstride-Queue-Start": permit.ticket }, { action: "inspect", address }, grant);
  }
  for (const grant of [firstGrant, secondGrant]) await send({ "X-Rookstride-Queue": "join" }, undefined, grant);
  for (let index = 0; index < 3; index++) {
    now++;
    assert.equal((await attempt(firstAddress)).status, 422);
  }
  assert.equal(proofRequests, 1);
  const blocked = await attempt(firstAddress, secondGrant);
  assert.equal(blocked.status, 403);
  assert.equal(blocked.headers.get("x-rookstride-reverify"), "1");
  assert.equal(calls, 3);
  assert.equal((await attempt(secondAddress, secondGrant)).status, 422);
  verifiedAt = ++now;
  assert.equal((await attempt(firstAddress)).status, 422);
  assert.equal(calls, 5);
});

for (const action of ["renewSshPassword", "administrationInviteApply"]) test(
  `an interrupted ${action} releases its synchronous target and retains only the result state`, (t) => {
  const folder = mkdtempSync(join(tmpdir(), "rookstride-renewal-receipt-"));
  t.after(() => rmSync(folder, { recursive: true, force: true }));
  const file = join(folder, "receipts.sqlite");
  const owner = "Z".repeat(43);
  const first = "A".repeat(32), second = "B".repeat(32), third = "C".repeat(32);
  let receipts = openBetaReceipts(file);
  assert(receipts.begin(first, owner, action, [firstAddress]));
  assert.equal(receipts.begin(second, owner, action, [firstAddress]), false);
  receipts.finish(first, "needsAttention");
  assert(receipts.begin(second, owner, action, [firstAddress]));
  receipts.close();
  receipts = openBetaReceipts(file);
  t.after(() => receipts.close());
  assert.deepEqual({ ...receipts.read(second, owner) }, { action: action, state: "needsAttention" });
  assert(receipts.begin(third, owner, "install", [firstAddress]));
});
