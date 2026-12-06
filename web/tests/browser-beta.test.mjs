import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openBetaReceipts } from "../scripts/beta-receipts.mjs";
import { createBrowserBeta } from "../scripts/browser-beta.mjs";
import { createBetaQueue } from "../src/lib/beta-queue.mjs";
import { GatewayError } from "../src/lib/gateway-service.mjs";

const origin = new URL("https://web.example.test");
const firstAddress = "198.51.100.8";
const secondAddress = "198.51.100.9";
const firstGrant = "a".repeat(43);
const secondGrant = "b".repeat(43);
const session = "s".repeat(43);
const owner = createHash("sha256").update(firstGrant).digest("base64url");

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
