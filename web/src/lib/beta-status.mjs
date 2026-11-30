import {
  closeSync,
  constants,
  fstatSync,
  openSync,
  readFileSync,
} from "node:fs";
import { isAbsolute } from "node:path";

export const operationPhases = [
  "browserCheck",
  "lobbyWait",
  "draftEntry",
  "submittedWait",
  "inspection",
  "review",
  "installation",
  "verification",
  "resultRetrieval",
  "authentication",
  "request",
];
export const operationKinds = ["all", "single", "double", "management"];
export const metricOutcomes = [
  "completed",
  "failed",
  "expired",
  "immediate",
  "cancelled",
];
export const snapshotInterval = 15_000;
export const snapshotMaximumAge = 3 * snapshotInterval;
export const snapshotByteLimit = 48 * 1024;

const unsigned = (value, max = Number.MAX_SAFE_INTEGER) =>
  Number.isSafeInteger(value) && value >= 0 && value <= max;

export function queueStatus(queue) {
  if (
    !queue ||
    !unsigned(queue.limit, 5) ||
    queue.limit === 0 ||
    !unsigned(queue.running, queue.limit)
  )
    return;
  const range = queue.waitSeconds;
  const waitSeconds =
    Array.isArray(range) &&
    range.length === 2 &&
    range.every((value) => unsigned(value, 86400)) &&
    range[0] <= range[1]
      ? [range[0], range[1]]
      : undefined;
  return {
    running: queue.running,
    limit: queue.limit,
    ...(waitSeconds && { waitSeconds }),
  };
}

export function verifiedInstallations(verified) {
  if (
    !verified ||
    !unsigned(verified.count) ||
    typeof verified.since !== "string" ||
    !/^\d{4}-\d{2}-\d{2}$/.test(verified.since)
  )
    return;
  const date = new Date(`${verified.since}T00:00:00Z`);
  if (
    !Number.isFinite(date.valueOf()) ||
    date.toISOString().slice(0, 10) !== verified.since
  )
    return;
  return { count: verified.count, since: verified.since };
}

export function phaseMetrics(value) {
  const metrics = [];
  if (!Array.isArray(value)) return metrics;
  const observed = new Set();
  for (const row of value.slice(
    0,
    operationPhases.length * operationKinds.length,
  )) {
    if (
      !operationPhases.includes(row?.phase) ||
      !operationKinds.includes(row?.operation) ||
      !unsigned(row.samples) ||
      !unsigned(row.totalMs) ||
      row.samples === 0
    )
      continue;
    const key = `${row.phase}:${row.operation}`;
    if (observed.has(key)) continue;
    const outcomes = Object.fromEntries(
      metricOutcomes.map((outcome) => [outcome, row.outcomes?.[outcome]]),
    );
    if (
      !Object.values(outcomes).every((count) => unsigned(count, row.samples)) ||
      Object.values(outcomes).reduce((total, count) => total + count, 0) !==
        row.samples
    )
      continue;
    observed.add(key);
    metrics.push({
      phase: row.phase,
      operation: row.operation,
      samples: row.samples,
      totalMs: row.totalMs,
      outcomes,
    });
  }
  return metrics;
}

function snapshot(path) {
  if (!path || !isAbsolute(path)) return;
  let file;
  try {
    file = openSync(
      path,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
    const info = fstatSync(file);
    if (
      !info.isFile() ||
      info.nlink !== 1 ||
      info.mode & 0o027 ||
      info.size > snapshotByteLimit
    )
      return;
    const data = JSON.parse(readFileSync(file, "utf8"));
    return data?.version === 1 &&
      unsigned(data.updatedAt, 8_640_000_000_000_000)
      ? data
      : undefined;
  } catch {
    return;
  } finally {
    if (file !== undefined) closeSync(file);
  }
}

function fresh(data, now) {
  return (
    data && data.updatedAt <= now && now - data.updatedAt <= snapshotMaximumAge
  );
}

export function readPublicStatus(path, now = Date.now()) {
  const data = snapshot(path);
  // The install total is cumulative. Capacity is only useful when current.
  const verified = verifiedInstallations(data?.verified);
  const queue = fresh(data, now) ? queueStatus(data.queue) : undefined;
  return { verified, queue, updatedAt: queue ? data.updatedAt : undefined };
}

export function readOperationsStatus(path, now = Date.now()) {
  const data = snapshot(path);
  if (!data) return;
  const queue = queueStatus(data.queue);
  const worker = data.worker;
  return {
    updatedAt: data.updatedAt,
    current: Boolean(fresh(data, now)),
    queue: queue && {
      ...queue,
      waiting: unsigned(data.queue.waiting, 10_000)
        ? data.queue.waiting
        : undefined,
      drafts: unsigned(data.queue.drafts, 10_000)
        ? data.queue.drafts
        : undefined,
      offered: unsigned(data.queue.offered, 10_000)
        ? data.queue.offered
        : undefined,
      reconciling: unsigned(data.queue.reconciling, 10_000)
        ? data.queue.reconciling
        : undefined,
    },
    worker:
      worker && unsigned(worker.uptimeSeconds) && unsigned(worker.residentBytes)
        ? {
            uptimeSeconds: worker.uptimeSeconds,
            residentBytes: worker.residentBytes,
          }
        : undefined,
    traffic:
      data.traffic &&
      unsigned(data.traffic.requests) &&
      unsigned(data.traffic.failedAuthentications)
        ? {
            requests: data.traffic.requests,
            failedAuthentications: data.traffic.failedAuthentications,
          }
        : undefined,
    metrics: phaseMetrics(data.metrics),
    verified: verifiedInstallations(data.verified),
  };
}
