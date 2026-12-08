import { createHmac, randomBytes, createCipheriv, createDecipheriv } from "node:crypto";
import { closeSync, constants, fstatSync, openSync } from "node:fs";
import { isIPv4 } from "node:net";
import { isAbsolute } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { needsWorker } from "../src/lib/beta-operation.mjs";
import { readUbuntuRecovery } from "../src/lib/gateway-input.mjs";

const day = 24 * 60 * 60_000;
const ticketPattern = /^[A-Za-z0-9_-]{32}$/;

export function openBetaReceipts(ledgerPath, now = Date.now) {
  if (!ledgerPath || !isAbsolute(ledgerPath)) throw new Error("A private beta receipt ledger is required");
  const fd = openSync(ledgerPath, constants.O_RDWR | constants.O_CREAT | constants.O_NOFOLLOW |
    constants.O_NONBLOCK, 0o600);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.mode & 0o077 || stat.uid !== process.getuid?.())
      throw new Error("The beta receipt ledger requires a private file");
  } finally {
    closeSync(fd);
  }
  const database = new DatabaseSync(ledgerPath);
  try {
    // Hold the writer lock for the lifetime of this configured worker.
    // A second process pointed at the same state must not reconcile its live jobs.
    database.exec(`
      PRAGMA locking_mode = EXCLUSIVE;
      PRAGMA foreign_keys = ON;
      PRAGMA secure_delete = ON;
      CREATE TABLE IF NOT EXISTS receipt_key (id INTEGER PRIMARY KEY CHECK (id = 1), key TEXT NOT NULL) STRICT;
      CREATE TABLE IF NOT EXISTS receipts (
        id TEXT PRIMARY KEY, owner TEXT NOT NULL, action TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('running','completed','failed','needsAttention','awaitingDecision')),
        expires INTEGER
      ) STRICT;
      CREATE TABLE IF NOT EXISTS pending_targets (
        target TEXT PRIMARY KEY,
        receipt TEXT NOT NULL REFERENCES receipts(id) ON DELETE CASCADE
      ) STRICT;
      CREATE TABLE IF NOT EXISTS pair_operations (
        receipt TEXT PRIMARY KEY REFERENCES receipts(id) ON DELETE CASCADE, binding TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS pair_decision_receipts (
        receipt TEXT PRIMARY KEY REFERENCES receipts(id) ON DELETE CASCADE
      ) STRICT;
      CREATE TABLE IF NOT EXISTS ubuntu_recovery (
        binding TEXT PRIMARY KEY,
        receipt TEXT NOT NULL UNIQUE REFERENCES receipts(id) ON DELETE CASCADE
      ) STRICT;
    `);
    database.prepare("INSERT OR IGNORE INTO receipt_key VALUES (1, ?)").run(randomBytes(32).toString("hex"));
    const key = database.prepare("SELECT key FROM receipt_key WHERE id = 1").get().key;
    const targetHash = (address) => createHmac("sha256", key).update(address).digest("hex");
    function ubuntuBinding(value) {
      const recovery = readUbuntuRecovery(value);
      if (recovery) return createHmac("sha256", key).update("ubuntu\0")
        .update(JSON.stringify(recovery)).digest("hex");
    }
    const recordUbuntu = database.prepare("INSERT INTO ubuntu_recovery VALUES (?, ?)");
    const findUbuntu = database.prepare("SELECT receipt FROM ubuntu_recovery WHERE binding = ?");
    const readUbuntu = database.prepare(`SELECT state FROM receipts JOIN ubuntu_recovery ON receipt = id
      WHERE binding = ? AND action = 'ubuntuApply' AND (expires IS NULL OR expires > ?)`);
    const insert = database.prepare("INSERT INTO receipts VALUES (?, ?, ?, 'running', NULL)");
    const lock = database.prepare("INSERT INTO pending_targets VALUES (?, ?)");
    const isLocked = database.prepare("SELECT receipt FROM pending_targets WHERE target = ?");
    const canFinish = database.prepare("SELECT 1 FROM receipts WHERE id = ? AND owner = ? AND action = 'pairReplacementApply' AND state = 'awaitingDecision'");
    const sameTargets = database.prepare("SELECT count(*) AS total FROM pending_targets WHERE receipt = ?");
    const unlock = database.prepare("DELETE FROM pending_targets WHERE receipt = ?");
    const complete = database.prepare("UPDATE receipts SET state = ?, expires = ? WHERE id = ? AND state = 'running'");
    const storeOperation = database.prepare("INSERT INTO pair_operations VALUES (?, ?)");
    const retryOperation = database.prepare(`SELECT 1 FROM pair_operations JOIN receipts ON receipts.id = pair_operations.receipt
      WHERE receipt = ? AND owner = ? AND binding = ? AND state = 'needsAttention'`);
    const waitingAgain = database.prepare("UPDATE receipts SET state = 'awaitingDecision', expires = ? WHERE id = ?");
    const finishReplacement = database.prepare("UPDATE receipts SET state = 'completed', expires = ? WHERE id = ?");
    const read = database.prepare(`SELECT action, CASE state WHEN 'awaitingDecision' THEN 'needsAttention' ELSE state END AS state
      FROM receipts WHERE id = ? AND owner = ? AND (expires IS NULL OR expires > ?)`);
    const expired = database.prepare(`DELETE FROM receipts WHERE expires <= ?
      AND NOT EXISTS (SELECT 1 FROM pending_targets WHERE receipt = receipts.id)`);
    const pending = database.prepare(`SELECT receipt AS id, action, count(target) AS targets FROM pending_targets
      JOIN receipts ON receipts.id = pending_targets.receipt WHERE state = 'needsAttention' GROUP BY receipt ORDER BY receipt`);
    const reconciled = database.prepare(`UPDATE receipts SET state = ?, expires = ? WHERE id = ? AND state = 'needsAttention'
      AND EXISTS (SELECT 1 FROM pending_targets WHERE receipt = receipts.id)`);
    database.prepare(`UPDATE receipts SET state = 'needsAttention', expires = ? WHERE state = 'running'
      OR (state = 'awaitingDecision' AND NOT EXISTS (SELECT 1 FROM pair_decision_receipts WHERE receipt = receipts.id))`).run(now() + day);
    // SSH renewal and one-use invitation issuance have no detached job. A fresh inventory can reconcile an invitation.
    database.exec("DELETE FROM pending_targets WHERE receipt IN (SELECT id FROM receipts WHERE action IN ('renewSshPassword', 'administrationInviteApply') AND state = 'needsAttention')");
    const unlockSynchronous = database.prepare("DELETE FROM pending_targets WHERE receipt = ? AND receipt IN (SELECT id FROM receipts WHERE action IN ('renewSshPassword', 'administrationInviteApply'))");
    const decisionKey = createHmac("sha256", key).update("pair-member-client-check-v1").digest();
    const claimable = database.prepare("SELECT 1 FROM receipts WHERE id = ? AND action = 'pairReplacementApply' AND state IN ('awaitingDecision','needsAttention')");
    const rememberDecision = database.prepare("INSERT OR IGNORE INTO pair_decision_receipts VALUES (?)");
    const transferDecision = database.prepare("UPDATE receipts SET owner = ?, state = 'awaitingDecision', expires = ? WHERE id = ?");
    function decisionTargets(receipt, plan) {
      const addresses = ["entry", "exit"].map(role => plan.candidateReview[role].address);
      return sameTargets.get(receipt).total === 2 && addresses.every(address =>
        isIPv4(address) && isLocked.get(targetHash(address))?.receipt === receipt);
    }
    const prune = () => expired.run(now());
    const continuations = new Map();
    prune();

    function transaction(change) {
      database.exec("BEGIN IMMEDIATE");
      try {
        const result = change();
        database.exec("COMMIT");
        return result;
      } catch (error) {
        database.exec("ROLLBACK");
        throw error;
      }
    }

    return {
      begin(ticket, owner, action, addresses = [], recovery, memberOperation) {
        if (!ticketPattern.test(ticket) || !/^[A-Za-z0-9_-]{43}$/.test(owner) || !needsWorker(action) ||
            addresses.length > 3 || !addresses.every(isIPv4)) throw new Error("Invalid job receipt");
        const binding = action === "ubuntuApply" ? ubuntuBinding(recovery) : undefined;
        if (action === "ubuntuApply" && (!binding || addresses.length !== 1 ||
            addresses[0] !== recovery.server.address)) throw new Error("Invalid Ubuntu job receipt");
        const operation = typeof memberOperation === "string" && /^[a-f0-9]{32}$/.test(memberOperation)
          ? createHmac("sha256", key).update("pair-operation:" + memberOperation).digest("hex") : undefined;
        const targets = [...new Set(addresses.map(targetHash))];
        return transaction(() => {
          const owners = targets.map((target) => isLocked.get(target)?.receipt);
          if (owners.some(Boolean)) {
            const previous = owners[0];
            if (!previous || !owners.every(id => id === previous) || sameTargets.get(previous).total !== targets.length) return false;
            const finishing = action === "pairReplacementFinish" && canFinish.get(previous, owner);
            const retrying = action === "pairReplacementApply" && operation && retryOperation.get(previous, owner, operation);
            if (!finishing && !retrying) return false;
            insert.run(ticket, owner, action);
            continuations.set(ticket, previous);
            return true;
          }
          insert.run(ticket, owner, action);
          for (const target of targets) lock.run(target, ticket);
          if (binding) recordUbuntu.run(binding, ticket);
          if (operation && action === "pairReplacementApply") storeOperation.run(ticket, operation);
          return true;
        });
      },
      finish(ticket, state) {
        if (!["completed", "failed", "needsAttention", "awaitingDecision"].includes(state)) throw new Error("Invalid receipt result");
        transaction(() => {
          if (!complete.run(state, now() + day, ticket).changes) return;
          if (["completed", "failed"].includes(state)) unlock.run(ticket);
          if (state === "needsAttention") unlockSynchronous.run(ticket);
          const previous = continuations.get(ticket);
          if (previous && state === "awaitingDecision") {
            waitingAgain.run(now() + day, previous);
            finishReplacement.run(now() + day, ticket);
          }
          if (previous && state === "completed") {
            finishReplacement.run(now() + day, previous);
            unlock.run(previous);
          }
        });
        continuations.delete(ticket);
      },
      read(ticket, owner) { return ticketPattern.test(ticket ?? "") ? read.get(ticket, owner, now()) : undefined; },
      pairDecisionAccess(owner) {
        return {
          seal(checkpoint) {
            const ticket = isLocked.get(targetHash(checkpoint.plan.candidateReview.entry.address))?.receipt;
            if (!ticket || !canFinish.get(ticket, owner) || !decisionTargets(ticket, checkpoint.plan)) return;
            const iv = randomBytes(12);
            const cipher = createCipheriv("aes-256-gcm", decisionKey, iv);
            const encrypted = Buffer.concat([cipher.update(JSON.stringify({ ticket, checkpoint })), cipher.final()]);
            rememberDecision.run(ticket);
            return Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString("base64url");
          },
          open(token) {
            if (typeof token !== "string" || token.length > 6000 || !/^[A-Za-z0-9_-]+$/.test(token)) return;
            try {
              const data = Buffer.from(token, "base64url");
              const decoder = createDecipheriv("aes-256-gcm", decisionKey, data.subarray(0, 12));
              decoder.setAuthTag(data.subarray(12, 28));
              const { ticket, checkpoint } = JSON.parse(Buffer.concat([decoder.update(data.subarray(28)), decoder.final()]));
              if (!claimable.get(ticket) || !decisionTargets(ticket, checkpoint.plan)) return;
              return { checkpoint, claim() {
                return transaction(() => {
                  if (!claimable.get(ticket) || !decisionTargets(ticket, checkpoint.plan)) return false;
                  transferDecision.run(owner, now() + day, ticket);
                  return true;
                });
              } };
            } catch { return; }
          },
        };
      },
      knowsUbuntuRecovery(value) {
        const binding = ubuntuBinding(value);
        return Boolean(binding && findUbuntu.get(binding));
      },
      readUbuntuRecovery(value) {
        const binding = ubuntuBinding(value);
        if (!binding) return;
        return readUbuntu.get(binding, now());
      },
      finishUbuntuRecovery(value, state) {
        const binding = ubuntuBinding(value);
        const ticket = binding && findUbuntu.get(binding)?.receipt;
        const outcome = state === "complete" ? "completed" : "failed";
        if (!ticket || !["complete", "failed", "cancelled", "expired"].includes(state)) return false;
        return transaction(() => {
          if (!reconciled.run(outcome, now() + day, ticket).changes) return false;
          unlock.run(ticket);
          return true;
        });
      },
      pending: () => pending.all(),
      reconcile(ticket, result) {
        if (!ticketPattern.test(ticket ?? "") || !["completed", "failed"].includes(result)) return false;
        return transaction(() => {
          if (!reconciled.run(result, now() + day, ticket).changes) return false;
          unlock.run(ticket);
          return true;
        });
      },
      prune,
      close: () => database.close(),
    };
  } catch (error) {
    database.close();
    throw error;
  }
}
