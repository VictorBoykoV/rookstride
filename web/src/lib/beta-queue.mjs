import { createHash, randomBytes } from "node:crypto";
import { alwaysSetup, operationPhase, sshWeight } from "./beta-operation.mjs";

const second = 1000;
const turnTime = 30 * second;
const draftTime = 180 * second;
const claimTime = 20 * second;
const waitHeartbeat = 90 * second;
const browserTime = 4 * 60 * 60 * second;
const idPattern = /^[A-Za-z0-9_-]{32}$/;
const tokenHash = (token) => token ? createHash("sha256").update(token).digest("base64url") : "";
const ticketId = () => randomBytes(24).toString("base64url");

export function createBetaQueue({ limit = 5, maxSsh = 12, now = Date.now, record = () => {}, unresolved = () => [] } = {}) {
  if (!Number.isInteger(limit) || limit < 1 || limit > 5 ||
      !Number.isInteger(maxSsh) || maxSsh < 3 || maxSsh > 12)
    throw new Error("Invalid beta worker limits");

  const lobby = new Map();
  const operations = new Map();
  const durations = [];
  let position = 0;

  const workOrder = () => [...operations.values()].filter(({ state }) => state === "waiting")
    .sort((a, b) => Number(Boolean(b.management)) - Number(Boolean(a.management)) || a.order - b.order);
  const lobbyOrder = () => [...lobby.values()].filter(({ state }) => state === "waiting")
    .sort((a, b) => Number(Boolean(b.retry)) - Number(Boolean(a.retry)) || a.order - b.order);

  function usage() {
    const committed = [...operations.values()].filter(({ state }) => ["granted", "running"].includes(state));
    const held = unresolved();
    // An interrupted Ubuntu job may still be running on its own server.
    // Its receipt holds the target while a pinned status read can take a worker.
    const reserved = held.filter(({ action }) => action !== "ubuntuApply");
    return {
      active: committed.filter(({ state }) => state === "running").length,
      reconciling: held.length,
      slots: committed.length + reserved.length,
      ssh: committed.reduce((total, item) => total + item.weight, reserved.reduce((total, { action }) => total + sshWeight(action), 0)),
    };
  }

  function report(phase, start, outcome, kind = "all") {
    try { record(phase, Math.max(0, now() - start), outcome, kind); } catch { /* Telemetry is optional. */ }
  }

  function retryTurn(turn, time) {
    if (turn.waited && !turn.retried && time < turn.lastSeen + waitHeartbeat) {
      turn.state = "waiting";
      turn.order = ++position;
      turn.retry = true;
      turn.retried = true;
    } else turn.state = "expired";
  }

  function admit(turn, time) {
    turn.state = "admitted";
    turn.started = time;
    turn.expires = time + draftTime;
    turn.hadTurn = true;
    turn.draftMeasured = false;
  }

  function advance() {
    const time = now();
    for (const [owner, turn] of lobby) {
      if (turn.created + browserTime <= time && !operations.has(owner)) {
        lobby.delete(owner);
        continue;
      }
      // While a submitted operation awaits a worker or runs, its authority is independent of the draft.
      if (operations.has(owner)) continue;
      if (turn.state === "waiting" && turn.lastSeen + waitHeartbeat <= time) {
        turn.state = "expired";
        report("lobbyWait", turn.created, "expired");
      } else if (["offered", "admitted"].includes(turn.state) && turn.expires <= time) {
        if (turn.state === "admitted" && !turn.draftMeasured)
          report("draftEntry", turn.started, "expired");
        if (turn.state === "admitted" && turn.hadTurn && !lobbyOrder().length &&
            !workOrder().length && usage().slots < limit && turn.lastSeen + waitHeartbeat > time)
          admit(turn, time);
        else retryTurn(turn, time);
      }
    }
    for (const [owner, job] of operations) {
      if (job.state === "running") continue;
      if (job.state === "granted" ? job.expires <= time : job.lastSeen + waitHeartbeat <= time) {
        operations.delete(owner);
        report("submittedWait", job.created, "expired", job.kind);
      }
    }

    const used = usage();
    for (const job of workOrder()) {
      if (used.slots >= limit || used.ssh + job.weight > maxSsh) break;
      job.state = "granted";
      job.expires = time + claimTime;
      used.slots++;
      used.ssh += job.weight;
    }
    const waiting = lobbyOrder();
    let softLoad = used.slots + [...lobby.values()]
      .filter((turn) => !operations.has(turn.owner) && ["admitted", "offered"].includes(turn.state)).length / 2;
    for (const turn of waiting) {
      if (softLoad + 0.5 > limit) break;
      softLoad += 0.5;
      if (turn.waited) {
        turn.state = "offered";
        turn.expires = time + turnTime;
      } else {
        admit(turn, time);
        report("lobbyWait", turn.created, "immediate");
      }
    }
    for (const turn of lobbyOrder()) turn.waited = true;
  }

  function estimate(ahead, running) {
    if (durations.length < 5 || !running) return;
    const samples = [...durations].sort((a, b) => a - b);
    const scale = Math.max(1, (ahead + 1) / limit);
    const lower = Math.max(5, Math.ceil(samples[Math.floor(samples.length * 0.25)] * scale / 5000) * 5);
    const upper = Math.max(lower, Math.ceil(samples[Math.floor(samples.length * 0.8)] * scale / 5000) * 5);
    return [lower, upper];
  }

  function view(item, ordered = []) {
    const { active: running, reconciling, slots } = usage();
    const ahead = item && item.state === "waiting" ? Math.max(0, ordered.indexOf(item)) : undefined;
    const waitSeconds = ahead !== undefined && estimate(ahead, running);
    return {
      state: item?.state ?? "expired", running, limit,
      ...(item?.state === "admitted" && { available: Math.max(0, limit - slots) }),
      ...(reconciling > 0 && { reconciling }),
      ...(item?.ticket && { ticket: item.ticket }),
      ...(ahead !== undefined && { ahead }),
      ...(waitSeconds && { waitSeconds }),
      ...(["admitted", "offered", "granted"].includes(item?.state) && { expiresAt: item.expires }),
    };
  }

  function join(owner) {
    const time = now();
    advance();
    let turn = lobby.get(owner);
    if (!turn) {
      if (lobby.size >= 512) return view();
      turn = { owner, order: ++position, state: "waiting", created: time, lastSeen: time };
      lobby.set(owner, turn);
    } else if (["expired", "used"].includes(turn.state)) {
      const retry = turn.state === "expired" && turn.hadTurn && turn.waited && !turn.retried;
      turn.state = "waiting";
      turn.waited = retry;
      turn.order = ++position;
      turn.retry = retry;
      turn.retried ||= retry;
    }
    turn.lastSeen = time;
    advance();
    return view(turn, lobbyOrder());
  }

  function lobbyCommand(owner, command) {
    if (command === "join") return join(owner);
    advance();
    const turn = lobby.get(owner);
    if (!turn) return view();
    const time = now();
    turn.lastSeen = time;
    if (command === "accept" && turn.state === "offered") {
      admit(turn, time);
      report("lobbyWait", turn.created, "completed");
    }
    if (command === "leave" && !operations.has(owner)) {
      lobby.delete(owner);
      if (turn.state === "waiting") report("lobbyWait", turn.created, "cancelled");
      advance();
      return view({ state: "cancelled" });
    }
    return view(turn, lobbyOrder());
  }

  function request(owner, action, token, management, claimant) {
    advance();
    const phase = operationPhase(action);
    const turn = lobby.get(owner);
    const authenticated = Boolean(token && management);
    // A recovery check verifies an existing erase receipt and its pinned SSH
    // identity at dispatch. Its form reservation can outlive a worker restart.
    const recovery = action === "ubuntuResume" || action === "pairRecoverReconnect";
    if (!phase || (!authenticated && !recovery && !turn?.hadTurn)) return view();
    const current = operations.get(owner);
    const session = tokenHash(token);
    if (current) return current.session === session && current.action === action && current.claimant === claimant
      ? view(current, workOrder()) : view({ state: "busy" });
    if (!authenticated && !recovery && turn.state !== "admitted") {
      if (turn.expirySubmissionUsed || !["expired", "waiting", "offered"].includes(turn.state) ||
          now() > turn.expires + draftTime) return view();
      turn.expirySubmissionUsed = true;
    }
    const time = now();
    const managementPriority = authenticated && !alwaysSetup.has(action);
    const job = {
      ticket: ticketId(), order: ++position, state: "waiting", created: time, lastSeen: time,
      session, claimant, action, phase, weight: sshWeight(action),
      management: managementPriority,
      kind: managementPriority ? "management" : action.startsWith("pair") ? "double" : "single",
    };
    operations.set(owner, job);
    advance();
    job.immediate = job.state === "granted";
    return view(job, workOrder());
  }

  function ticketCommand(owner, id, command, claimant) {
    advance();
    const job = operations.get(owner);
    if (!job || !idPattern.test(id ?? "") || job.ticket !== id || job.claimant !== claimant) return view();
    if (command === "cancel" && job.state !== "running") {
      operations.delete(owner);
      report("submittedWait", job.created, "cancelled", job.kind);
      advance();
      return view({ state: "cancelled" });
    }
    job.lastSeen = now();
    return view(job, workOrder());
  }

  function claim(owner, id, action, token, claimant) {
    advance();
    const job = operations.get(owner);
    if (!job || job.state !== "granted" || job.ticket !== id || job.action !== action ||
        job.session !== tokenHash(token) || job.claimant !== claimant) return;
    job.state = "running";
    const started = now();
    report("submittedWait", job.created, job.immediate ? "immediate" : "completed", job.kind);
    const turn = lobby.get(owner);
    if (turn && !turn.draftMeasured) {
      report("draftEntry", turn.started, "completed", job.kind);
      turn.draftMeasured = true;
    }
    return (outcome) => {
      if (operations.get(owner) !== job) return;
      operations.delete(owner);
      const time = now();
      report(job.phase, started, outcome, job.kind);
      if (outcome === "completed" && job.phase === "installation") {
        durations.push(time - started);
        if (durations.length > 50) durations.shift();
      }
      if (turn && !job.management && ["inspection", "review"].includes(job.phase)) {
        turn.state = "admitted";
        turn.expires = time + draftTime;
      } else if (turn && job.phase === "installation") turn.state = "used";
      advance();
    };
  }

  function stats() {
    advance();
    const { active: running, reconciling } = usage();
    const queued = workOrder().length + lobbyOrder().length;
    const waitSeconds = queued > 0 && estimate(0, running);
    const turns = [...lobby.values()].filter((turn) => !operations.has(turn.owner));
    return {
      running, limit, waiting: queued,
      ...(reconciling > 0 && { reconciling }),
      drafts: turns.filter(({ state }) => state === "admitted").length,
      offered: turns.filter(({ state }) => state === "offered").length,
      ...(waitSeconds && { waitSeconds }),
    };
  }

  return { lobbyCommand, request, ticketCommand, claim, stats, active: (owner) => operations.has(owner) };
}
