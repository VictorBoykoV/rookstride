import { randomBytes } from "node:crypto";
import {
  closeSync,
  fchmodSync,
  lstatSync,
  openSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join, normalize } from "node:path";
import {
  metricOutcomes,
  operationKinds,
  operationPhases,
  queueStatus,
  readOperationsStatus,
  verifiedInstallations,
} from "../src/lib/beta-status.mjs";

function privateDirectory(path) {
  if (!isAbsolute(path) || normalize(path) !== path || path.endsWith("/"))
    throw new Error("Operations snapshots need absolute paths");
  const directory = dirname(path);
  const info = lstatSync(directory);
  if (
    !info.isDirectory() ||
    realpathSync(directory) !== directory ||
    info.uid !== process.getuid?.() ||
    info.mode & 0o027
  )
    throw new Error(
      "Operations snapshots need worker-owned, restricted directories",
    );
  return directory;
}

function writeSnapshot(path, source) {
  const scratch = join(
    dirname(path),
    `.status-${randomBytes(12).toString("hex")}`,
  );
  const file = openSync(scratch, "wx", 0o600);
  try {
    try {
      writeFileSync(file, `${JSON.stringify(source)}\n`);
      fchmodSync(file, 0o640);
    } finally {
      closeSync(file);
    }
    renameSync(scratch, path);
  } catch (error) {
    unlinkSync(scratch);
    throw error;
  }
}

export function createBetaOperations({
  privatePath,
  publicPath,
  now = Date.now,
}) {
  if (privateDirectory(privatePath) === privateDirectory(publicPath))
    throw new Error(
      "The public and private snapshots need separate directories",
    );
  const previous = readOperationsStatus(privatePath, now())?.metrics ?? [];
  const metrics = new Map(
    previous.map((row) => [`${row.phase}:${row.operation}`, row]),
  );
  const minute = new Map();

  function recent(second) {
    for (const time of minute.keys()) {
      if (time <= second - 60 || time > second) minute.delete(time);
    }
    return minute.values();
  }

  function record(phase, elapsedMs, outcome = "completed", operation = "all") {
    if (
      !operationPhases.includes(phase) ||
      !operationKinds.includes(operation) ||
      !metricOutcomes.includes(outcome) ||
      !Number.isFinite(elapsedMs) ||
      elapsedMs < 0 ||
      elapsedMs > 24 * 60 * 60_000
    )
      return;
    const key = `${phase}:${operation}`;
    let row = metrics.get(key);
    if (!row) {
      row = {
        phase,
        operation,
        samples: 0,
        totalMs: 0,
        outcomes: Object.fromEntries(metricOutcomes.map((name) => [name, 0])),
      };
      metrics.set(key, row);
    }
    row.samples++;
    row.totalMs += Math.round(elapsedMs);
    row.outcomes[outcome]++;
    const failedAuthentication =
      phase === "authentication" && outcome === "failed";
    if (phase === "request" || failedAuthentication) {
      const second = Math.floor(now() / 1000);
      recent(second);
      const counts = minute.get(second) ?? {
        requests: 0,
        failedAuthentications: 0,
      };
      if (failedAuthentication) counts.failedAuthentications++;
      else counts.requests++;
      minute.set(second, counts);
    }
  }

  function snapshot(queue, verified) {
    const updatedAt = now();
    const publicQueue = queueStatus(queue);
    const common = {
      version: 1,
      updatedAt,
      verified: verifiedInstallations(verified),
    };
    const traffic = { requests: 0, failedAuthentications: 0 };
    for (const counts of recent(Math.floor(updatedAt / 1000))) {
      traffic.requests += counts.requests;
      traffic.failedAuthentications += counts.failedAuthentications;
    }
    const privateQueue = publicQueue && { ...publicQueue };
    if (privateQueue)
      for (const key of ["waiting", "drafts", "offered", "reconciling"]) {
        if (
          Number.isInteger(queue[key]) &&
          queue[key] >= 0 &&
          queue[key] <= 10_000
        )
          privateQueue[key] = queue[key];
      }
    writeSnapshot(privatePath, {
      ...common,
      queue: privateQueue,
      traffic,
      worker: {
        uptimeSeconds: Math.floor(process.uptime()),
        residentBytes: process.memoryUsage.rss(),
      },
      metrics: [...metrics.values()],
    });
    writeSnapshot(publicPath, { ...common, queue: publicQueue });
  }

  return { record, snapshot };
}

export function configuredBetaOperations(env = process.env) {
  const privatePath = env.ROOKSTRIDE_OPERATIONS_PRIVATE_SNAPSHOT;
  const publicPath = env.ROOKSTRIDE_STATUS_PUBLIC_SNAPSHOT;
  if (!privatePath && !publicPath) return;
  if (!privatePath || !publicPath)
    throw new Error("Configure both operations snapshots");
  const operations = createBetaOperations({ privatePath, publicPath });
  let failed = false;
  return {
    record: operations.record,
    snapshot(queue, verified) {
      try {
        operations.snapshot(queue, verified);
        failed = false;
      } catch {
        if (!failed)
          console.error("Rookstride operations snapshots unavailable");
        failed = true;
      }
    },
  };
}
