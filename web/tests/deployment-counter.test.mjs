import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { setImmediate as flush } from "node:timers/promises";
import {
  configuredDeploymentCounter,
  deploymentEventLifetime,
  openDeploymentCounter,
} from "../scripts/deployment-counter.mjs";
import { createGatewayService, GatewayError } from "../src/lib/gateway-service.mjs";
import { singleProtocolCatalog } from "../src/lib/gateway-input.mjs";
import { handleHostedGateway } from "../src/lib/pilot-access.mjs";
import { createWorkbenchPair } from "../src/lib/workbench-pair.mjs";

const since = "2026-11-21";
const start = Date.parse(since + "T00:00:00Z");
const first = { id: "a".repeat(32), startedAt: start };
const second = { id: "b".repeat(32), startedAt: start + 1000 };

function paths(t) {
  const directory = mkdtempSync(join(tmpdir(), "rookstride-deployment-counter-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return { ledgerPath: join(directory, "ledger.sqlite"), snapshotPath: join(directory, "count.json") };
}

function readAggregate(ledgerPath) {
  const database = new DatabaseSync(ledgerPath, { readOnly: true });
  try {
    return { ...database.prepare("SELECT since, count FROM aggregate WHERE singleton = 1").get() };
  } finally {
    database.close();
  }
}

test("counter starts prospectively and retains its aggregate across restart and expiry", (t) => {
  const { ledgerPath } = paths(t);
  let clock = start + 1000;
  const options = { ledgerPath, since, now: () => clock };
  const counter = openDeploymentCounter(options);
  try {
    assert.deepEqual(readAggregate(ledgerPath), { since, count: 0 });
    counter.record({ ...first, startedAt: start - 1 });
    counter.record({ ...first, startedAt: clock + 1 });
    counter.record({ ...first, id: "job://192.0.2.10" });
    assert.deepEqual(readAggregate(ledgerPath), { since, count: 0 });
    counter.record(first);
    counter.record(second);
    counter.record(first);
    assert.deepEqual(readAggregate(ledgerPath), { since, count: 2 });
  } finally {
    counter.close();
  }
  const reopened = openDeploymentCounter(options);
  try {
    reopened.record(second);
    clock += deploymentEventLifetime;
    reopened.prune();
    reopened.record(first);
    reopened.record(second);
    assert.deepEqual(readAggregate(ledgerPath), { since, count: 2 });
    const database = new DatabaseSync(ledgerPath, { readOnly: true });
    try {
      assert.equal(database.prepare("SELECT COUNT(*) AS remaining FROM events").get().remaining, 0);
      assert.deepEqual(database.prepare("PRAGMA table_info(events)").all().map(({ name }) => name),
        ["id", "expires"]);
    } finally {
      database.close();
    }
  } finally {
    reopened.close();
  }
  assert.throws(() => openDeploymentCounter({ ...options, since: "2026-11-20" }), /counting period changed/);
});

test("the production counter ignores legacy reader projection settings", (t) => {
  const { ledgerPath, snapshotPath } = paths(t);
  const legacy = JSON.stringify({ since, count: 99 });
  writeFileSync(snapshotPath, legacy);
  assert.equal(configuredDeploymentCounter({ ROOKSTRIDE_DEPLOYMENT_COUNTER_SNAPSHOT: snapshotPath }), undefined);
  const record = configuredDeploymentCounter({
    ROOKSTRIDE_DEPLOYMENT_COUNTER_LEDGER: ledgerPath,
    ROOKSTRIDE_DEPLOYMENT_COUNTER_SINCE: "2000-01-01",
    ROOKSTRIDE_DEPLOYMENT_COUNTER_SNAPSHOT: snapshotPath,
  });
  record({ ...first, startedAt: Date.now() });
  assert.equal(readAggregate(ledgerPath).count, 1);
  assert.deepEqual({ ...record.snapshot() }, { since: "2000-01-01", count: 1 });
  assert.equal(readFileSync(snapshotPath, "utf8"), legacy);
  rmSync(snapshotPath);
  record({ ...second, startedAt: Date.now() });
  assert.equal(readAggregate(ledgerPath).count, 2);
  assert.equal(existsSync(snapshotPath), false);
});

test("the operator ledger refuses invalid dates, public files, and symbolic links", (t) => {
  assert.equal(configuredDeploymentCounter({}), undefined);
  const { ledgerPath, snapshotPath } = paths(t);
  const options = { ledgerPath, since, now: () => start + 1000 };
  assert.throws(() => openDeploymentCounter({ ...options, since: "2026-02-30" }), /Invalid deployment counter/);
  writeFileSync(ledgerPath, "");
  chmodSync(ledgerPath, 0o644);
  assert.throws(() => openDeploymentCounter(options), /private file/);
  chmodSync(ledgerPath, 0o600);
  symlinkSync(ledgerPath, snapshotPath);
  assert.throws(() => openDeploymentCounter({ ...options, ledgerPath: snapshotPath }));
  openDeploymentCounter(options).close();
});

const inspect = {
  action: "inspect",
  address: "192.0.2.10",
  sshPort: 22,
  fingerprint: "SHA256:" + Buffer.alloc(32).toString("base64url"),
  password: "administrator-fixture",
};
const install = { action: "install", confirmed: true, login: "test", vpnPassword: "sample-password-only" };
const job = "e".repeat(32);

function gateway(answer, onDeploymentVerified) {
  return createGatewayService(
    () => ({ request: async (input) => answer(input), stop() {} }),
    () => true,
    { onDeploymentVerified },
  );
}

function browser(service) {
  const origin = new URL("https://pilot.example");
  const invitation = "A".repeat(43);
  const invitationDigest = createHash("sha256").update(invitation).digest();
  const enrollments = [{ invitationDigest, service }];
  return async (input, session, expectedStatus = 200) => {
    const result = await handleHostedGateway(new Request(new URL("/vpn/api", origin), {
      method: "POST",
      headers: {
        Host: origin.host, Origin: origin.origin, "Content-Type": "application/json",
        "X-Rookstride-Invite": invitation,
        ...(session && { Authorization: "Bearer " + session }),
      },
      body: JSON.stringify(input),
    }), origin, enrollments);
    assert.equal(result.status, expectedStatus);
    const body = await result.json();
    assert.doesNotMatch(JSON.stringify(body), /deploymentCount|deploymentPeriod|aggregate/);
    return body;
  };
}

function ledger(t) {
  const { ledgerPath } = paths(t);
  const counter = openDeploymentCounter({ ledgerPath, since: "2000-01-01" });
  t.after(() => counter.close());
  return {
    record(event) {
      assertOpaque(event);
      counter.record(event);
    },
    total: () => readAggregate(ledgerPath).count,
  };
}

function assertOpaque(event) {
  assert.deepEqual(Object.keys(event), ["id", "startedAt"]);
  assert.match(event.id, /^[a-f0-9]{32}$/);
  assert.ok(Number.isSafeInteger(event.startedAt));
}

test("hosted IKEv2 records a verified installation once and excludes reopen and failure", async (t) => {
  const { record, total } = ledger(t);
  for (const { initial, terminal, transportError, count } of [
    { initial: "installed", terminal: "installed", count: 0 },
    { initial: "ready", terminal: "failed", count: 0 },
    { initial: "ready", terminal: "indeterminate", transportError: true, count: 0 },
    { initial: "ready", terminal: "installed", count: 1 },
  ]) {
    let applied = 0;
    const request = browser(gateway(({ action }) => {
      if (action === "inspect") return { state: initial, os: "Ubuntu 24.04" };
      assert.equal(action, "install");
      applied++;
      if (transportError) throw new Error("fixture transport");
      return { state: terminal, stage: "verification" };
    }, record));
    const { session } = await request(inspect);
    assert.equal((await request(install, session)).state, initial === "ready" ? "running" : initial);
    await flush();
    assert.equal((await request(install, session)).state, terminal);
    await request({ action: "close" }, session);
    assert.equal(applied, Number(initial === "ready"));
    assert.equal(total(), count);
  }
});

test("each hosted native method records a verified installation once", async (t) => {
  const { record, total } = ledger(t);
  for (const [index, method] of Object.keys(singleProtocolCatalog).entries()) {
    await t.test(method, async () => {
      const port = 4400 + index;
      const installed = { state: "protocolInstalled", method, port, job };
      let finished = false;
      let applied = 0;
      const request = browser(gateway(({ action }) => {
        switch (action) {
          case "inspect":
            return { ...(finished ? installed : { state: "ready" }), os: "Ubuntu 24.04" };
          case "protocolReview":
            return { port };
          case "protocolApply":
            assert.equal(finished, false);
            applied++;
            return { state: "protocolRunning", method, job };
          case "protocolStatus":
            finished = true;
            return installed;
        }
      }, record));
      const { session } = await request(inspect);
      const { review } = await request({ action: "protocolReview", method, login: "test" }, session);
      const apply = { action: "protocolApply", review, confirmed: true };
      assert.equal((await request(apply, session)).state, "protocolRunning");
      assert.equal((await request(apply, session)).state, "protocolRunning");
      assert.equal(applied, 1);
      assert.equal(total(), index);
      const status = { action: "protocolStatus" };
      const results = await Promise.all([request(status, session), request(status, session)]);
      for (const result of results) assert.equal(result.state, "protocolInstalled");
      assert.equal((await request(apply, session)).state, "protocolInstalled");
      await request({ action: "close" }, session);
      const reopened = await request(inspect);
      assert.equal(reopened.state, "protocolInstalled");
      assert.equal((await request(status, reopened.session)).state, "protocolInstalled");
      await request({ action: "close" }, reopened.session);
      assert.equal(applied, 1);
      assert.equal(total(), index + 1);
    });
  }
});

test("native setup observes the original job without browser polling and counts it once", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const events = [];
  let polls = 0;
  const app = gateway(({ action }) => {
    if (action === "inspect") return { state: "ready", os: "Ubuntu 24.04" };
    if (action === "protocolReview") return { port: 443 };
    if (action === "protocolApply") return { state: "protocolRunning", method: "xray", job };
    assert.equal(action, "protocolStatus");
    polls += 1;
    return { state: "protocolInstalled", method: "xray", port: 443, job };
  }, (event) => { events.push(event); });
  const { session } = await app.post(inspect);
  const { review } = await app.post({ action: "protocolReview", method: "xray", login: "test" }, session);
  const apply = { action: "protocolApply", review, confirmed: true };
  assert.equal((await app.post(apply, session)).state, "protocolRunning");
  t.mock.timers.tick(10_000);
  await flush();
  assert.equal(polls, 1);
  assert.equal(app.get(session).state, "protocolInstalled");
  assert.equal((await app.post(apply, session)).state, "protocolInstalled");
  await app.post({ action: "close" }, session);
  assert.equal(events.length, 1);
  assertOpaque(events[0]);
  assert.notEqual(events[0].id, job);
});

test("native setup does not count a replaced or failed remote job", async (t) => {
  const { record, total } = ledger(t);
  for (const result of [
    { state: "protocolInstalled", method: "xray", port: 443, job: "f".repeat(32) },
    { state: "protocolFailed", method: "xray", job },
  ]) {
    const app = gateway(({ action }) => {
      if (action === "inspect") return { state: "ready", os: "Ubuntu 24.04" };
      if (action === "protocolReview") return { port: 443 };
      if (action === "protocolApply") return { state: "protocolRunning", method: "xray", job };
      return result;
    }, record);
    const { session } = await app.post(inspect);
    const { review } = await app.post({ action: "protocolReview", method: "xray", login: "test" }, session);
    await app.post({ action: "protocolApply", review, confirmed: true }, session);
    const status = await app.post({ action: "protocolStatus" }, session);
    assert.equal(status.state, result.job === job ? "protocolFailed" : "indeterminate");
    assert.equal(total(), 0);
    await app.post({ action: "close" }, session);
  }
});

test("hosted Double VPN counts a verified pair once and excludes retries, reopen and failure", async (t) => {
  const { record, total } = ledger(t);
  const entry = { address: "192.0.2.1", sshPort: 22, fingerprint: "fixture-entry", password: "entry-fixture" };
  const exit = { address: "198.51.100.1", sshPort: 22, fingerprint: "fixture-exit", password: "exit-fixture" };
  const plan = {
    pairId: "a".repeat(32), login: "owner",
    entry: { address: entry.address, ubuntu: "24.04" },
    exit: { address: exit.address, ubuntu: "24.04" },
  };
  let applied = 0;
  let pairId = "b".repeat(32);
  const request = browser(createWorkbenchPair({
    canReserve: () => true,
    validateNode: () => true,
    deny: (status, key) => { throw new GatewayError(status, key); },
    review: async () => plan,
    deploy: async () => {
      applied++;
      return { state: "installed", pairId };
    },
    adopt: async () => plan,
    onDeploymentVerified: record,
  }));
  const review = { action: "pairReview", entry, exit, login: "owner" };
  const apply = { action: "pairApply", confirmed: true };
  const status = { action: "pairStatus" };
  const close = { action: "pairClose" };
  const failed = await request(review);
  await request(apply, failed.session);
  await flush();
  assert.equal((await request(status, failed.session)).state, "needsAttention");
  await request(close, failed.session);
  assert.equal(total(), 0);
  pairId = plan.pairId;
  const reviewed = await request(review);
  await request(apply, reviewed.session);
  await request(apply, reviewed.session, 409);
  await flush();
  assert.equal((await request(status, reviewed.session)).state, "installed");
  await request(close, reviewed.session);
  const adopted = await request({ action: "pairAdopt", entry, exit });
  assert.equal(adopted.state, "installed");
  await request(close, adopted.session);
  assert.equal(applied, 2);
  assert.equal(total(), 1);
});
