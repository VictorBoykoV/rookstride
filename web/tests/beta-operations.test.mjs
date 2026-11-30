import assert from "node:assert/strict";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  configuredBetaOperations,
  createBetaOperations,
} from "../scripts/beta-operations.mjs";
import {
  readOperationsStatus,
  readPublicStatus,
  snapshotMaximumAge,
} from "../src/lib/beta-status.mjs";

function fixture(t) {
  const scratch = mkdtempSync(join(realpathSync(tmpdir()), "rookstride-ops-"));
  t.after(() => rmSync(scratch, { recursive: true, force: true }));
  const privateDirectory = join(scratch, "operations");
  const publicDirectory = join(scratch, "status");
  for (const directory of [privateDirectory, publicDirectory])
    mkdirSync(directory, { mode: 0o750 });
  return {
    privatePath: join(privateDirectory, "current.json"),
    publicPath: join(publicDirectory, "current.json"),
  };
}

test("operations write distinct bounded aggregates without addresses, job IDs or credentials", (t) => {
  const paths = fixture(t);
  const time = Date.UTC(2026, 10, 24);
  const operations = createBetaOperations({ ...paths, now: () => time });
  const queue = {
    running: 5,
    limit: 5,
    waitSeconds: [50, 180],
    waiting: 2,
    drafts: 4,
    offered: 1,
    reconciling: 1,
  };
  const verified = { count: 42, since: "2026-11-20" };
  operations.record("request", 5);
  operations.record("authentication", 120, "failed");
  operations.record("inspection", 1500, "completed", "double");
  operations.record("draftEntry", 3000, "expired", "single");
  operations.record("submittedWait", 0, "immediate", "double");
  operations.record("192.0.2.1", 1000);
  operations.record("review", 1000, "completed", "private-user");
  operations.snapshot(
    { ...queue, address: "192.0.2.1", password: "fixture-secret" },
    { ...verified, job: "fixture-id" },
  );
  const publicData = readPublicStatus(paths.publicPath, time);
  assert.deepEqual(publicData, {
    queue: { running: 5, limit: 5, waitSeconds: [50, 180] },
    verified,
    updatedAt: time,
  });
  assert.deepEqual(Object.keys(JSON.parse(readFileSync(paths.publicPath))), [
    "version",
    "updatedAt",
    "verified",
    "queue",
  ]);
  const privateData = readOperationsStatus(paths.privatePath, time);
  assert.equal(privateData.current, true);
  assert.deepEqual(privateData.queue, queue);
  assert.deepEqual(privateData.verified, verified);
  assert.deepEqual(privateData.traffic, {
    requests: 1,
    failedAuthentications: 1,
  });
  assert.ok(privateData.worker.residentBytes > 0);
  assert.equal(privateData.metrics.length, 5);
  const timed = privateData.metrics.find(({ phase }) => phase === "inspection");
  assert.deepEqual(timed, {
    phase: "inspection",
    operation: "double",
    samples: 1,
    totalMs: 1500,
    outcomes: {
      completed: 1,
      failed: 0,
      expired: 0,
      immediate: 0,
      cancelled: 0,
    },
  });
  for (const path of Object.values(paths)) {
    const encoded = readFileSync(path, "utf8");
    assert.doesNotMatch(
      encoded,
      /192\.0\.2\.1|fixture-secret|fixture-id|private-user/,
    );
    assert.equal(statSync(path).mode & 0o777, 0o640);
  }
});

test("stale worker reports hide capacity, preserve cumulative counts and restore only aggregate timings", (t) => {
  const paths = fixture(t);
  let time = Date.UTC(2026, 10, 24);
  const now = () => time;
  const operations = createBetaOperations({ ...paths, now });
  const queue = { running: 1, limit: 5, waiting: 0, drafts: 0, offered: 0 };
  const verified = { count: 0, since: "2026-11-24" };
  operations.record("request", 20);
  operations.record("lobbyWait", 10_000, "completed");
  operations.snapshot(queue, verified);
  assert.equal(
    readPublicStatus(paths.publicPath, now()).queue.waitSeconds,
    undefined,
  );
  time += snapshotMaximumAge + 1;
  assert.deepEqual(readPublicStatus(paths.publicPath, now()), {
    verified,
    queue: undefined,
    updatedAt: undefined,
  });
  assert.equal(readOperationsStatus(paths.privatePath, now()).current, false);
  const resumed = createBetaOperations({ ...paths, now });
  resumed.record("lobbyWait", 14_000, "completed");
  resumed.snapshot(queue, verified);
  const status = readOperationsStatus(paths.privatePath, now());
  assert.equal(
    status.metrics.find(({ phase }) => phase === "lobbyWait").totalMs,
    24_000,
  );
  assert.equal(
    status.metrics.find(({ phase }) => phase === "lobbyWait").samples,
    2,
  );
  assert.equal(status.traffic.requests, 0);
  time += 60_000;
  operations.snapshot(queue, verified);
  assert.equal(
    readOperationsStatus(paths.privatePath, now()).traffic.requests,
    0,
  );
});

test("snapshot configuration and consumers reject unsafe paths or projections", (t) => {
  const paths = fixture(t);
  assert.equal(configuredBetaOperations({}), undefined);
  assert.throws(
    () =>
      configuredBetaOperations({
        ROOKSTRIDE_OPERATIONS_PRIVATE_SNAPSHOT: paths.privatePath,
      }),
    /both/,
  );
  assert.throws(
    () => createBetaOperations({ ...paths, publicPath: paths.privatePath }),
    /separate/,
  );
  assert.throws(
    () => createBetaOperations({ ...paths, publicPath: "public.json" }),
    /absolute/,
  );
  const now = Date.now();
  const invalid = {
    version: 1,
    updatedAt: now,
    queue: { running: 6, limit: 5 },
    verified: { count: 100, since: "2026-02-30" },
    metrics: [{ phase: "request", samples: 2 }],
  };
  writeFileSync(paths.privatePath, JSON.stringify(invalid), { mode: 0o640 });
  assert.deepEqual(readOperationsStatus(paths.privatePath, now).metrics, []);
  assert.equal(readOperationsStatus(paths.privatePath, now).queue, undefined);
  assert.equal(
    readOperationsStatus(paths.privatePath, now).verified,
    undefined,
  );
  symlinkSync(paths.privatePath, paths.publicPath);
  assert.equal(readPublicStatus(paths.publicPath, now).updatedAt, undefined);
  chmodSync(paths.privatePath, 0o644);
  assert.equal(readOperationsStatus(paths.privatePath, now), undefined);
});
