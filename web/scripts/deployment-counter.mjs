import { closeSync, constants, fstatSync, openSync } from "node:fs";
import { isAbsolute } from "node:path";
import { DatabaseSync } from "node:sqlite";

const day = 24 * 60 * 60_000;
export const deploymentEventLifetime = 7 * day;

/** @param {unknown} value */
function deploymentPeriod(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return;
  const time = Date.parse(value + "T00:00:00Z");
  if (Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === value)
    return time;
}

/** @param {{ledgerPath: string, since: string, now?: () => number}} options */
export function openDeploymentCounter({ ledgerPath, since, now = Date.now }) {
  const sinceTime = deploymentPeriod(since);
  if (sinceTime === undefined || sinceTime > now() || !isAbsolute(ledgerPath))
    throw new Error("Invalid deployment counter configuration");

  const fd = openSync(ledgerPath, constants.O_RDWR | constants.O_CREAT | constants.O_NOFOLLOW |
    constants.O_NONBLOCK, 0o600);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.mode & 0o077 || stat.uid !== process.getuid?.())
      throw new Error("The deployment counter ledger requires a private file");
  } finally {
    closeSync(fd);
  }
  const database = new DatabaseSync(ledgerPath);
  try {
    database.exec(`
      PRAGMA busy_timeout = 500;
      PRAGMA secure_delete = ON;
      CREATE TABLE IF NOT EXISTS aggregate (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
        since TEXT NOT NULL, count INTEGER NOT NULL CHECK (count >= 0)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY, expires INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS event_expiry ON events (expires);
    `);
    database.prepare("INSERT OR IGNORE INTO aggregate VALUES (1, ?, 0)").run(since);
    if (database.prepare("SELECT since FROM aggregate").get().since !== since)
      throw new Error("The deployment counting period changed");
    const removeExpired = database.prepare("DELETE FROM events WHERE expires <= ?");
    const insert = database.prepare("INSERT OR IGNORE INTO events VALUES (?, ?)");
    const increment = database.prepare("UPDATE aggregate SET count = count + 1");
    const aggregate = database.prepare("SELECT since, count FROM aggregate");
    const prune = () => removeExpired.run(now());
    prune();
    return {
      /** @param {{id: string, startedAt: number}} event */
      record({ id, startedAt }) {
        const time = now();
        if (typeof id !== "string" || !/^[a-f0-9]{32}$/.test(id) ||
            !Number.isSafeInteger(startedAt) || startedAt < sinceTime ||
            startedAt > time || time - startedAt >= deploymentEventLifetime) return;
        database.exec("BEGIN IMMEDIATE");
        try {
          removeExpired.run(time);
          if (insert.run(id, startedAt + deploymentEventLifetime).changes) increment.run();
          database.exec("COMMIT");
        } catch (error) {
          database.exec("ROLLBACK");
          throw error;
        }
      },
      snapshot: () => aggregate.get(),
      prune,
      close: () => database.close(),
    };
  } catch (error) {
    database.close();
    throw error;
  }
}

export function configuredDeploymentCounter(env = process.env) {
  const ledgerPath = env.ROOKSTRIDE_DEPLOYMENT_COUNTER_LEDGER;
  const since = env.ROOKSTRIDE_DEPLOYMENT_COUNTER_SINCE;
  if (ledgerPath === undefined && since === undefined) return;

  const unavailable = () => console.error("Rookstride deployment counter unavailable");
  let counter;
  try {
    if (!ledgerPath || !since) throw new Error("Incomplete counter configuration");
    counter = openDeploymentCounter({ ledgerPath, since });
  } catch {
    unavailable();
    return;
  }
  const pruning = setInterval(() => {
    try {
      counter.prune();
    } catch {
      unavailable();
    }
  }, day);
  pruning.unref();
  const record = (event) => {
    try {
      counter.record(event);
    } catch {
      unavailable();
    }
  };
  record.snapshot = () => {
    try {
      return counter.snapshot();
    } catch {
      unavailable();
    }
  };
  return record;
}
