import assert from "node:assert/strict";
import { setImmediate as flush } from "node:timers/promises";
import test from "node:test";
import { PairDeploymentError } from "../src/lib/pair-deployment.mjs";
import { handleGateway } from "../src/lib/gateway-http.mjs";
import { GatewayError } from "../src/lib/gateway-service.mjs";
import { configuredUserTargetPolicy, createHostedTargetReservations } from "../src/lib/pilot-access.mjs";
import { createWorkbenchPair } from "../src/lib/workbench-pair.mjs";

const entry = { address: "192.0.2.1", sshPort: 22, fingerprint: "fixture-entry", password: "entry-ssh-fixture" };
const exit = { address: "198.51.100.1", sshPort: 22, fingerprint: "fixture-exit", password: "exit-ssh-fixture" };
const candidate = { address: "203.0.113.5", sshPort: 22, fingerprint: "fixture-candidate", password: "candidate-ssh-fixture" };
const request = { action: "pairReview", entry, exit, login: "owner" };
const pairId = "a".repeat(32);
const plan = {
  pairId, login: "owner",
  entry: { address: entry.address, ubuntu: "24.04" },
  exit: { address: exit.address, ubuntu: "22.04" },
};
const inspection = {
  entry: { state: "ready", ubuntu: "24.04", machine: "1".repeat(64) },
  exit: { state: "ready", ubuntu: "22.04", machine: "2".repeat(64) },
};
const checkRequest = { action: "pairInspect", entry, exit };
const deny = (status, messageKey) => { throw Object.assign(new Error(messageKey), { status, messageKey }); };

function fixture(options = {}) {
  let time = 0;
  const events = [];
  const api = createWorkbenchPair({
    canReserve: () => true,
    validateNode: () => true,
    reserveAttempts: (count) => events.push(count),
    deny,
    review: async () => plan,
    deploy: async () => ({ state: "installed", pairId }),
    profile: async () => ({ configuration: "profile fixture", filename: "fixture.conf" }),
    idleMs: 1000,
    now: () => time,
    ...options,
  });
  return { ...api, events, advance: (value = 1000) => { time += value; } };
}

test("review takes the shared reservation before contacting either server", async () => {
  const inspecting = Promise.withResolvers();
  const api = fixture({ review: () => inspecting.promise });
  const inspection = api.post(request);
  assert.equal(api.active(), true);
  await assert.rejects(api.post(request), { status: 409, message: "pairInspectionBusy" });
  await assert.rejects(api.post({ action: "pairStatus" }, "other-token"), { status: 401 });
  inspecting.resolve(plan);
  const result = await inspection;
  assert.match(result.session, /^[A-Za-z0-9_-]{43}$/);
  assert.deepEqual(result.pair, {
    entry: { address: entry.address, os: "Ubuntu 24.04" },
    exit: { address: exit.address, os: "Ubuntu 22.04" },
    login: "owner",
  });
  assert.deepEqual(api.events, [2]);
  await assert.rejects(api.post({ action: "pairStatus" }, "other-token"), { status: 401 });
  assert.deepEqual(await api.post({ action: "pairStatus" }, result.session), { state: "reviewed" });
  assert.deepEqual(await api.post({ action: "pairClose" }, result.session), { state: "closed" });
  assert.equal(api.active(), false);
});

test("replacement exit review requires an enrolled workspace and a separate permitted target reservation", async () => {
  const input = { action: "pairExitReplacementReview", candidate };
  const fixed = fixture({ adopt: async () => plan });
  const opened = await fixed.post({ action: "pairAdopt", entry, exit });
  assert.equal(fixed.handles(input.action), false);
  assert.equal(opened.pair.exitReplacementReview, undefined);
  await assert.rejects(fixed.post(input, opened.session), { status: 400 });
  await fixed.post({ action: "pairClose" }, opened.session);

  const reserveTargets = createHostedTargetReservations();
  const protectedAddress = "203.0.113.25";
  const allowed = configuredUserTargetPolicy([protectedAddress], "22", () => true);
  const ready = Promise.withResolvers();
  let attempts = 0;
  let fault = false;
  const flexible = fixture({
    allowExitReplacementReview: true,
    adopt: async () => plan,
    validateNode: (node) => allowed(node.address, node),
    reserveTargets,
    async replacementReview(context) {
      attempts++;
      assert.deepEqual(context, { entry, exit, candidate, review: plan });
      if (fault) throw new PairDeploymentError("preflight-rejected", "preflight");
      return ready.promise;
    },
  });
  const { session, pair } = await flexible.post({ action: "pairAdopt", entry, exit });
  assert.equal(pair.exitReplacementReview, true);
  await assert.rejects(flexible.post(input, "foreign-session"), { status: 401 });
  await assert.rejects(flexible.post({ ...input, candidate: { ...candidate, address: protectedAddress } }, session), { status: 400 });
  await assert.rejects(flexible.post({ ...input, candidate: { ...candidate, sshPort: 443 } }, session), { status: 400 });
  await assert.rejects(flexible.post({ ...input, candidate: { ...candidate, fingerprint: entry.fingerprint } }, session),
    { status: 409, message: "pairReplacementDistinct" });
  const other = reserveTargets([candidate.address]);
  assert.ok(other);
  await assert.rejects(flexible.post(input, session), { status: 409, message: "targetInUse" });
  assert.equal(attempts, 0);
  other();
  const checking = flexible.post(input, session);
  assert.equal(attempts, 1);
  assert.equal(reserveTargets([candidate.address]), undefined);
  assert.equal(reserveTargets([entry.address]), undefined);
  await assert.rejects(flexible.post({ action: "pairClose" }, session), { status: 409, message: "operationBusy" });
  ready.resolve({ state: "candidateReady", entry: { address: entry.address }, currentExit: { address: exit.address },
    candidate: { address: candidate.address, os: "Ubuntu 26.04", private: "withhold" }, topologyRevision: 2,
    secret: "withhold" });
  assert.deepEqual(await checking, {
    state: "candidateReady", entry: { address: entry.address }, currentExit: { address: exit.address },
    candidate: { address: candidate.address, os: "Ubuntu 26.04" }, topologyRevision: 2,
  });
  assert.deepEqual(await flexible.post({ action: "pairStatus" }, session), { state: "installed" });
  fault = true;
  await assert.rejects(flexible.post(input, session), { status: 409, message: "pairReplacementOccupied" });
  const released = reserveTargets([candidate.address]);
  assert.ok(released);
  released();
  assert.equal(reserveTargets([entry.address]), undefined);
  await flexible.post({ action: "pairClose" }, session);
});

test("replacement retains its candidate reservation through client testing and only advances on owner confirmation", async () => {
  const reserveTargets = createHostedTargetReservations();
  const next = { ...plan, entry: { ...plan.entry, ...candidate } };
  const calls = [];
  const run = fixture({
    adopt: async () => plan,
    allowExitReplacementReview: true,
    allowMemberReplacement: true,
    reserveTargets,
    memberReview: async () => ({
      state: "candidateReady", entry: { address: entry.address }, currentExit: { address: exit.address },
      candidate: { address: candidate.address, os: "Ubuntu 26.04" }, topologyRevision: 1,
      candidateReview: next, roster: "a".repeat(64), bridge: "b".repeat(64),
    }),
    async replaceMember({ action, role, receipt, review }) {
      calls.push(action);
      assert.equal(role, "entry");
      assert.equal(review, plan);
      if (action === "prepare") return { state: "clientCheck", expectedExitIp: exit.address };
      assert.equal(receipt.expectedExitIp, exit.address);
      if (action === "profile") return { configuration: "fixture-only", filename: "fixture.conf" };
      return { state: "accepted", review: next };
    },
    async manage(options) {
      assert.equal(options.review, next);
      assert.deepEqual(options.entry, candidate);
      return { entryHealthy: true };
    },
  });
  const { session } = await run.post({ action: "pairAdopt", entry, exit });
  const initialIdentity = run.assistantPairIdentity(session);
  assert.equal(typeof initialIdentity, "symbol");
  assert.equal(run.assistantPairIdentity("other"), undefined);
  const { review } = await run.post({ action: "pairExitReplacementReview", role: "entry", candidate }, session);
  assert.equal(run.assistantPairIdentity(session), initialIdentity);
  assert.equal(reserveTargets([candidate.address]), undefined);
  await assert.rejects(run.post({ action: "pairReplacementApply", review, confirmed: false }, session), { status: 400 });
  assert.deepEqual(calls, []);
  await run.post({ action: "pairReplacementApply", review, confirmed: true }, session);
  assert.equal((await run.post({ action: "pairReplacementStatus", review }, session)).state, "clientCheck");
  assert.equal(run.assistantPairIdentity(session), undefined);
  await assert.rejects(run.post({ action: "pairClose" }, session), { status: 409 });
  await assert.rejects(run.post({ action: "pairReplacementProfile", review, login: "owner" }, "other"), { status: 401 });
  assert.equal((await run.post({ action: "pairReplacementProfile", review, login: "owner" }, session)).filename, "fixture.conf");
  await run.post({ action: "pairReplacementFinish", review, operation: "accept", confirmed: true }, session);
  assert.equal((await run.post({ action: "pairReplacementStatus", review }, session)).state, "accepted");
  const replacementIdentity = run.assistantPairIdentity(session);
  assert.equal(typeof replacementIdentity, "symbol");
  assert.notEqual(replacementIdentity, initialIdentity);
  assert.deepEqual(await run.post({ action: "pairManage" }, session), { entryHealthy: true });
  await run.post({ action: "pairClose" }, session);
  assert.equal(run.assistantPairIdentity(session), undefined);
  assert.equal(typeof reserveTargets([candidate.address]), "function");
  assert.deepEqual(calls, ["prepare", "profile", "accept"]);
});

test("an unreadable pair rebuild journal withdraws the assistant identity until state is verified again", async () => {
  let unreadable = false;
  const api = fixture({ adopt: async () => plan, rebuild: { journalStatus() {
    if (unreadable) throw new Error("journal unreadable");
    return null;
  } } });
  const { session } = await api.post({ action: "pairAdopt", entry, exit });
  const identity = api.assistantPairIdentity(session);
  unreadable = true;
  assert.equal(api.assistantPairIdentity(session), undefined);
  unreadable = false;
  const renewed = api.assistantPairIdentity(session);
  assert.equal(typeof renewed, "symbol");
  assert.notEqual(renewed, identity);
  await api.post({ action: "pairClose" }, session);
});

test("an abandoned beta replacement expires while client verification is pending", async () => {
  const minute = 60_000;
  const reserveTargets = createHostedTargetReservations();
  const api = fixture({
    betaSession: true, idleMs: 30 * minute, reserveTargets,
    adopt: async () => plan, allowExitReplacementReview: true, allowMemberReplacement: true,
    memberReview: async () => ({
      state: "candidateReady", entry: { address: entry.address }, currentExit: { address: exit.address },
      candidate: { address: candidate.address, os: "Ubuntu 26.04" }, topologyRevision: 1,
      candidateReview: { ...plan, entry: { ...plan.entry, ...candidate } },
      roster: "a".repeat(64), bridge: "b".repeat(64),
    }),
    replaceMember: async () => ({ state: "clientCheck", expectedExitIp: exit.address }),
  });
  const { session } = await api.post({ action: "pairAdopt", entry, exit });
  const { review } = await api.post({ action: "pairExitReplacementReview", role: "entry", candidate }, session);
  await api.post({ action: "pairReplacementApply", review, confirmed: true }, session);
  assert.equal((await api.operation("pairReplacementApply", session)).state, "clientCheck");
  api.advance(29 * minute);
  assert.equal((await api.post({ action: "pairReplacementStatus", review }, session)).state, "clientCheck");
  api.advance(minute);
  assert.equal(api.hasSession(session), false);
  const release = reserveTargets([entry.address, exit.address, candidate.address]);
  assert.equal(typeof release, "function", "the worker drops memory reservations; the independent receipt keeps the durable write lock");
  release();
});

test("rolling back a replacement cannot restore the old assistant grant", async () => {
  const preparing = Promise.withResolvers();
  const api = fixture({
    betaSession: true, adopt: async () => plan,
    allowExitReplacementReview: true, allowMemberReplacement: true,
    memberReview: async () => ({
      state: "candidateReady", entry: plan.entry, currentExit: plan.exit,
      candidate: { address: candidate.address, os: "Ubuntu 24.04" }, topologyRevision: 1,
      candidateReview: { ...plan, exit: candidate }, roster: "a".repeat(64), bridge: "b".repeat(64),
    }),
    replaceMember: async ({ action }) => action === "prepare" ? preparing.promise : { state: "rolledBack" },
  });
  const { session } = await api.post({ action: "pairAdopt", entry, exit });
  const identity = api.assistantPairIdentity(session);
  const { review } = await api.post({ action: "pairExitReplacementReview", candidate, role: "exit" }, session);
  await api.post({ action: "pairReplacementApply", review, confirmed: true }, session);
  assert.equal(api.assistantPairIdentity(session), undefined);
  preparing.resolve({ state: "clientCheck", expectedExitIp: candidate.address });
  await api.operation("pairReplacementApply", session);
  await api.post({ action: "pairReplacementFinish", operation: "rollback", review, confirmed: true }, session);
  assert.equal((await api.operation("pairReplacementFinish", session)).state, "rolledBack");
  const afterRollback = api.assistantPairIdentity(session);
  assert.equal(typeof afterRollback, "symbol");
  assert.notEqual(afterRollback, identity);
  assert.equal(api.assistantPairIdentity(session), afterRollback);
  await api.post({ action: "pairClose" }, session);
});

test("protocol selection uses the verified pair session without sending credentials twice", async () => {
  let reviewed = 0;
  let released = 0;
  const api = fixture({
    allowAllPairMethods: true,
    allowMixedExits: true,
    reserveTargets(addresses) {
      assert.deepEqual(addresses, [entry.address, exit.address]);
      return () => released++;
    },
    async inspectServers(nodes) {
      assert.deepEqual(nodes, { entry, exit });
      return inspection;
    },
    async review(input) {
      reviewed++;
      assert.deepEqual(input, { entry, exit, login: "owner", entryProtocol: "ikev2", exitProtocol: "xhttp" });
      return { ...plan, entry: { ...plan.entry, machine: inspection.entry.machine },
        exit: { ...plan.exit, machine: inspection.exit.machine }, entryProtocol: "ikev2", exitProtocol: "xhttp" };
    },
  });
  const { session, ...display } = await api.post(checkRequest);
  assert.match(session, /^[A-Za-z0-9_-]{43}$/);
  assert.deepEqual(display, {
    entry: { state: "ready", os: "Ubuntu 24.04" },
    exit: { state: "ready", os: "Ubuntu 22.04" },
  });
  assert.equal(reviewed, 0);
  assert.deepEqual(api.events, [2]);
  await assert.rejects(api.post({ action: "pairApply", confirmed: true }, session), { status: 409 });
  const review = { action: "pairReview", login: "owner", entryProtocol: "ikev2", exitProtocol: "xhttp" };
  await assert.rejects(api.post(review, "foreign-session"), { status: 401 });
  await assert.rejects(api.post({ ...review, entry }, session), { status: 400 });
  const result = await api.post(review, session);
  assert.equal(result.state, "reviewed");
  assert.equal(result.session, session);
  assert.equal(reviewed, 1);
  assert.deepEqual(api.events, [2]);
  await assert.rejects(api.post(review, session), { status: 409 });
  await api.post({ action: "pairClose" }, session);
  assert.equal(released, 1);
});

test("editing, expired inspection, and a changed machine release both reserved targets", async () => {
  let released = 0;
  const api = fixture({
    reserveTargets: () => () => released++,
    inspectServers: async () => inspection,
    review: async () => ({
      ...plan,
      entry: { ...plan.entry, machine: "3".repeat(64) },
      exit: { ...plan.exit, machine: inspection.exit.machine },
    }),
  });
  const first = await api.post(checkRequest);
  await api.post({ action: "pairClose" }, first.session);
  assert.equal(released, 1);
  const second = await api.post(checkRequest);
  api.advance();
  await assert.rejects(api.post({ action: "pairReview", login: "owner" }, second.session), { status: 401 });
  assert.equal(released, 2);
  const third = await api.post(checkRequest);
  await assert.rejects(api.post({ action: "pairReview", login: "owner" }, third.session), { status: 409 });
  assert.equal(released, 3);
});

test("an occupied or unsupported server returns a sanitized report without a review session", async () => {
  const api = fixture({
    inspectServers: async () => ({
      entry: { ...inspection.entry, state: "occupied" },
      exit: { ...inspection.exit, state: "unsupported", ubuntu: "20.04" },
    }),
  });
  assert.deepEqual(await api.post(checkRequest), {
    entry: { state: "occupied", os: "Ubuntu 24.04" },
    exit: { state: "unsupported" },
  });
  assert.equal(api.active(), false);
  const duplicate = fixture({ inspectServers: async () => ({ entry: inspection.entry, exit: inspection.entry }) });
  await assert.rejects(duplicate.post(checkRequest), { status: 409, message: "pairRequiresTwoServers" });
  assert.equal(duplicate.active(), false);
});

test("invalid or unsupported requests and unavailable workers never reserve", async () => {
  const api = fixture({ canReserve: () => false });
  await assert.rejects(api.post({ ...request, token: "inject" }), { status: 400 });
  await assert.rejects(api.post({ ...request, exit: { ...exit, address: entry.address } }), { status: 400 });
  await assert.rejects(api.post({ ...request, login: "" }), { status: 400 });
  await assert.rejects(api.post({ action: "pairDelete" }), { status: 400 });
  await assert.rejects(api.post(request, "already-open"), { status: 409, message: "sessionAlreadyOpen" });
  await assert.rejects(api.post(request), { status: 409, message: "pairInspectionBusy" });
  assert.equal(api.active(), false);

  const failed = fixture({ review: async () => { throw new PairDeploymentError("ssh-pin-mismatch", "preflight"); } });
  await assert.rejects(failed.post(request), { status: 409, message: "identityMismatch" });
  assert.equal(failed.active(), false);
});

test("mixed exits require an explicitly enabled browser workspace", async () => {
  for (const exitProtocol of ["openvpn", "ikev2", "xray"]) {
    const mixed = { ...request, exitProtocol };
    await assert.rejects(fixture().post(mixed), { status: 400 });
    const isolated = fixture({
      ...(exitProtocol === "openvpn"
        ? { rebuild: { journalStatus: () => null } }
        : { allowMixedExits: true }),
      review: async (input) => {
        assert.equal(input.exitProtocol, exitProtocol);
        return { ...plan, exitProtocol };
      },
    });
    await assert.rejects(isolated.post({ ...mixed, exitProtocol: "wireguard" }), { status: 400 });
    const verified = await isolated.post(mixed);
    assert.equal(verified.pair.exitProtocol, exitProtocol);
    await isolated.post({ action: "pairClose" }, verified.session);
  }
});

test("the workspace binds chosen passwords to mutations and current-password downloads to one owner-selected user", async () => {
  const route = { entryProtocol: "ikev2", exitProtocol: "xhttp" };
  const password = "owner-password-fixture";
  const guestPassword = "guest-password-fixture";
  const revision = "e".repeat(64);
  const api = fixture({
    allowAllPairMethods: true,
    allowMixedExits: true,
    review: async (input) => {
      assert.equal(input.entryProtocol, route.entryProtocol);
      assert.equal(input.exitProtocol, route.exitProtocol);
      return { ...plan, ...route };
    },
    deploy: async ({ password: supplied }) => {
      assert.equal(supplied, password);
      return { state: "installed", pairId };
    },
    account: async ({ operation, login, password: supplied }) => {
      assert.equal(operation, "grant");
      assert.equal(login, "guest");
      assert.equal(supplied, guestPassword);
      return { users: ["owner", "guest"] };
    },
    profile: async ({ login, includeVpnPassword }) => {
      assert.equal(login, "guest");
      assert.equal(includeVpnPassword, true);
      return { configuration: "fixture-only" };
    },
  });
  await assert.rejects(fixture({ allowMixedExits: true }).post({ ...request, ...route }), { status: 400 });
  const reviewed = await api.post({ ...request, ...route });
  const { session } = reviewed;
  assert.equal(reviewed.pair.entryProtocol, route.entryProtocol);
  assert.equal(reviewed.pair.exitProtocol, route.exitProtocol);
  const install = { action: "pairApply", confirmed: true };
  await assert.rejects(api.post(install, session), { status: 400, message: "invalidInstallDetails" });
  await assert.rejects(api.post({ ...install, vpnPassword: password }, "foreign"), { status: 401 });
  await api.post({ ...install, vpnPassword: password }, session);
  await flush();
  assert.deepEqual(await api.post({ action: "pairStatus" }, session), { state: "installed", stage: "health" });
  const guest = { action: "pairAccount", operation: "grant", login: "guest", revision, confirmed: true };
  await assert.rejects(api.post(guest, session), { status: 400, message: "invalidInstallDetails" });
  await assert.rejects(api.post({ ...guest, operation: "revoke", vpnPassword: guestPassword }, session), { status: 400 });
  assert.deepEqual(await api.post({ ...guest, vpnPassword: guestPassword }, session), { users: ["owner", "guest"] });
  const share = { action: "pairProfile", login: "guest", includeVpnPassword: true };
  await assert.rejects(api.post(share, "unrelated"), { status: 401 });
  await assert.rejects(api.post({ action: "pairProfile", includeVpnPassword: true }, session), { status: 400 });
  await assert.rejects(api.post({ ...share, login: ["guest"] }, session), { status: 400 });
  assert.equal((await api.post(share, session)).configuration, "fixture-only");
  await api.post({ action: "pairClose" }, session);
});

test("approval is one-time and a job stays reserved past idle expiration", async () => {
  const running = Promise.withResolvers();
  let update;
  let count = 0;
  const api = fixture({ deploy: (input) => {
    assert.equal(input.review, plan);
    update = input.onProgress;
    count++;
    return running.promise;
  } });
  const { session } = await api.post(request);
  await assert.rejects(api.post({ action: "pairProfile" }, session), { status: 409 });
  await assert.rejects(api.post({ action: "pairApply", confirmed: false }, session), { status: 400 });
  await assert.rejects(api.post({ action: "pairApply", confirmed: true }, "other-token"), { status: 401 });
  assert.deepEqual(await api.post({ action: "pairApply", confirmed: true }, session), { state: "installing", stage: "preflight" });
  update({ stage: "exit-bootstrap" });
  update({ stage: "private-fixture-secret" });
  api.advance();
  assert.equal(api.active(), true);
  assert.deepEqual(await api.post({ action: "pairStatus" }, session), { state: "installing", stage: "exit-bootstrap" });
  await assert.rejects(api.post({ action: "pairClose" }, session), { status: 409, message: "operationBusy" });
  await assert.rejects(api.post({ action: "pairApply", confirmed: true }, session), { status: 409 });
  assert.equal(count, 1);
  running.resolve({ state: "installed", pairId });
  await flush();
  assert.deepEqual(await api.post({ action: "pairStatus" }, session), { state: "installed", stage: "health" });
  assert.deepEqual(await api.post({ action: "pairProfile" }, session), { configuration: "profile fixture", filename: "fixture.conf" });
  api.advance();
  assert.equal(api.active(), false);
  await assert.rejects(api.post({ action: "pairProfile" }, session), { status: 401 });
});

test("beta pair lease finishes without polling and owner-only status preserves topology", async () => {
  const minute = 60_000;
  const running = Promise.withResolvers();
  let released = 0;
  let showStage;
  const phases = [];
  const api = fixture({
    betaSession: true, idleMs: 30 * minute,
    deploy: ({ onProgress }) => {
      showStage = (stage) => onProgress({ stage });
      return running.promise;
    },
    reserveTargets: () => () => released++,
    recordOperationPhase: (...sample) => phases.push(sample),
  });
  const opened = await api.post(request);
  const token = opened.session;
  const apply = { action: "pairApply", confirmed: true, review: opened.approval };
  assert.deepEqual(api.operationTargets(token, apply.action), [entry.address, exit.address]);
  assert.deepEqual(api.operationTargets("other", apply.action), []);
  assert.equal((await api.post(apply, token)).state, "installing");
  const completion = api.operation(apply.action, token);
  assert.ok(completion);
  assert.equal(api.operation(apply.action, "other"), undefined);
  api.advance(31 * minute);
  assert.equal(api.active(), true);
  assert.equal(released, 0);
  showStage("verify");
  api.advance(4000);
  showStage("activate");
  running.resolve({ state: "installed", pairId });
  assert.deepEqual(await completion, { state: "installed", stage: "health" });
  assert.deepEqual(phases, [["verification", 4000, "completed", "double"]]);
  api.advance(20 * minute);
  await assert.rejects(api.post({ action: "pairStatus" }, "other"), { status: 401 });
  assert.deepEqual(await api.post({ action: "pairStatus" }, token), {
    state: "installed", stage: "health", pair: opened.pair,
  });
  assert.deepEqual(await api.post({ action: "pairProfile" }, token), {
    configuration: "profile fixture", filename: "fixture.conf",
  });
  api.advance(29 * minute);
  assert.equal((await api.post({ action: "pairStatus" }, token)).state, "installed");
  api.advance(minute);
  assert.equal(api.hasSession(token), false);
  assert.equal(released, 1);
});

test("beta pair changes expire separately from the owner session and bind to a current reviewed plan", async () => {
  const api = fixture({ betaSession: true, idleMs: 30 * 60_000 });
  const verified = [entry, exit].map((node, index) => ({
    ...node, fingerprint: `SHA256:${Buffer.alloc(32, index + 1).toString("base64").replace(/=+$/, "")}`,
  }));
  const opened = await api.post({ ...request, entry: verified[0], exit: verified[1] });
  const token = opened.session;
  const apply = { action: "pairApply", confirmed: true, review: opened.approval };
  const view = await api.post({ action: "pairStatus" }, token);
  assert.equal(view.approval, opened.approval);
  assert.deepEqual(Object.keys(view.servers.entry), ["version", "address", "sshPort", "fingerprint"]);
  assert.ok(!JSON.stringify(view).includes(verified[0].password));
  api.advance(5 * 60_000);
  assert.equal(api.hasSession(token), true);
  await assert.rejects(api.post(apply, token), { messageKey: "pairSetupReviewExpired" });
  const reviewed = await api.post({ action: "pairReview", login: "owner" }, token);
  assert.notEqual(reviewed.approval, opened.approval);
  await assert.rejects(api.post(apply, token), { messageKey: "pairSetupReviewExpired" });
  await api.post({ ...apply, review: reviewed.approval }, token);
  assert.equal((await api.operation("pairApply", token)).state, "installed");
  assert.equal((await api.post({ action: "pairStatus" }, token)).approval, undefined);
  await api.post({ action: "pairClose" }, token);
});

test("an uncertain deployment drops credentials and keeps the reservation until explicit close", async () => {
  const failed = fixture({
    deploy: async () => { throw new PairDeploymentError("interrupted", "exit-bootstrap", true); },
  });
  const { session } = await failed.post(request);
  await failed.post({ action: "pairApply", confirmed: true }, session);
  await flush();
  failed.advance();
  assert.deepEqual(await failed.post({ action: "pairStatus" }, session), { state: "needsAttention", stage: "preflight", uncertain: true });
  assert.equal(failed.active(), true);
  await assert.rejects(failed.post(request), { status: 409 });
  await assert.rejects(failed.post({ action: "pairProfile" }, session), { status: 409 });
  await failed.post({ action: "pairClose" }, session);
  assert.equal(failed.active(), false);

  const certain = fixture({
    deploy: async () => { throw new PairDeploymentError("review-mismatch", "preflight"); },
  });
  const { session: other } = await certain.post(request);
  await certain.post({ action: "pairApply", confirmed: true }, other);
  await flush();
  assert.deepEqual(await certain.post({ action: "pairStatus" }, other), { state: "needsAttention", stage: "preflight" });
  certain.advance();
  assert.equal(certain.active(), false);
});

test("adoption reconnects ownership and binds management, exports and removal to its session", async () => {
  const revision = "b".repeat(64);
  const events = [];
  const view = { owner: "owner", users: ["owner", "guest"], revision, entryHealthy: true, exitHealthy: true, dnsHealthy: true };
  const removal = { entry: "private entry receipt", exit: "private exit receipt" };
  const running = Promise.withResolvers();
  const api = fixture({
    async adopt() { return plan; },
    async manage() { return view; },
    async account({ operation, login, revision: current }) {
      if (current !== revision) throw new PairDeploymentError("roster-changed", "health");
      events.push([operation, login]);
      return view;
    },
    async removalReview() { return removal; },
    async remove({ removal: approved }) {
      assert.equal(approved, removal);
      events.push("remove");
      return running.promise;
    },
  });
  const opened = await api.post({ action: "pairAdopt", entry, exit });
  assert.equal(opened.state, "installed");
  assert.doesNotMatch(JSON.stringify(opened), /ssh-fixture/);
  const { session } = opened;
  await assert.rejects(api.post({ action: "pairManage" }, "foreign"), { status: 401 });
  assert.deepEqual(await api.post({ action: "pairManage" }, session), view);
  const account = { action: "pairAccount", operation: "revoke", login: "guest", revision, confirmed: true };
  await assert.rejects(api.post({ ...account, revision: "d".repeat(64) }, session), { status: 409, message: "rosterChanged" });
  const oldReview = await api.post({ action: "pairRemoveReview" }, session);
  await api.post(account, session);
  await assert.rejects(api.post({ action: "pairRemoveApply", ...oldReview, confirmation: "DELETE PAIR" }, session), { status: 409 });
  const review = await api.post({ action: "pairRemoveReview" }, session);
  assert.match(review.review, /^[A-Za-z0-9_-]{32}$/);
  const apply = { action: "pairRemoveApply", ...review, confirmation: "DELETE PAIR" };
  await assert.rejects(api.post(apply, "foreign"), { status: 401 });
  assert.deepEqual(await api.post(apply, session), { state: "removing" });
  await assert.rejects(api.post({ action: "pairClose" }, session), { status: 409 });
  running.resolve({ state: "removed" });
  await flush();
  assert.deepEqual(await api.post(apply, session), { state: "removed" });
  assert.deepEqual(events, [["revoke", "guest"], "remove"]);
  await api.post({ action: "pairClose" }, session);
});

test("only verified protocol-change removal offers the two original pins for a fresh setup", async () => {
  const nodes = { entry: { ...entry, fingerprint: "SHA256:" + "A".repeat(43), sshUser: "ubuntu" },
    exit: { ...exit, fingerprint: "SHA256:" + "B".repeat(43), sshUser: "operator" } };
  for (const [reconfigure, succeeds] of [[true, true], [true, false], [false, true]]) {
    let writes = 0;
    const pending = Promise.withResolvers();
    const api = fixture({ betaSession: true, adopt: async () => plan, removalReview: async () => ({}),
      remove: async () => { writes++; return pending.promise; } });
    const { session } = await api.post({ action: "pairAdopt", ...nodes });
    const { review } = await api.post({ action: "pairRemoveReview", ...(reconfigure && { reconfigure: true }) }, session);
    assert.equal((await api.post({ action: "pairStatus" }, session)).reconfigure, undefined);
    const erase = { action: "pairRemoveApply", review, confirmation: "DELETE PAIR" };
    await assert.rejects(api.post({ ...erase, confirmation: "wrong" }, session), { status: 409 });
    assert.equal(writes, 0);
    assert.deepEqual(await api.post(erase, session), { state: "removing" });
    assert.equal((await api.post({ action: "pairStatus" }, session)).reconfigure, undefined);
    pending.resolve({ state: succeeds ? "removed" : "unconfirmed" });
    await flush();
    const result = await api.post({ action: "pairStatus" }, session);
    assert.equal(result.state, succeeds ? "removed" : "needsAttention");
    if (reconfigure && succeeds) {
      assert.equal(result.reconfigure, true);
      for (const role of ["entry", "exit"]) {
        const { password: _secret, ...publicFields } = nodes[role];
        assert.deepEqual(result.servers[role], { version: 1, ...publicFields });
      }
      assert.doesNotMatch(JSON.stringify(result), /ssh-fixture/);
      assert.equal((await api.post(erase, session)).state, "removed");
    } else {
      assert.equal(result.reconfigure, undefined);
      assert.equal(result.servers, undefined);
    }
    assert.equal(writes, 1);
    await api.post({ action: "pairClose" }, session);
  }
});

test("only an authenticated pair rehearsal may use the larger HTTP request limit", async () => {
  const api = fixture({
    adopt: async () => plan,
    deny(status, key) { throw new GatewayError(status, key); },
  });
  const { session } = await api.post({ action: "pairAdopt", entry, exit });
  const rehearse = { action: "pairRehearse", archive: "a".repeat(3000), password: "fixture-passphrase", confirmed: true };
  const post = (token, body, recovery = true) => handleGateway(new Request("https://test.example/vpn/api", {
    method: "POST",
    headers: {
      "Content-Type": "application/json", Authorization: `Bearer ${token}`,
      ...(recovery && { "X-Rookstride-Recovery": "1" }),
    },
    body: JSON.stringify(body),
  }), api);
  assert.equal((await post("x".repeat(43), rehearse)).status, 413);
  assert.equal((await post(session, rehearse, false)).status, 413);
  assert.equal((await post(session, { ...rehearse, action: "pairManage" })).status, 413);
  const malformed = await post(session, rehearse);
  assert.equal(malformed.status, 409);
  assert.equal(malformed.headers.get("Cache-Control"), "no-store");
  assert.equal((await malformed.json()).messageKey, "pairRecoveryUnavailable");
  await api.post({ action: "pairClose" }, session);
});

test("SSH renewal challenges identify the affected pair login on initial check, adoption and candidate review", async () => {
  let role = "entry";
  const expire = () => { throw Object.assign(new PairDeploymentError("ssh-expired", "preflight"), { role }); };
  const challenge = (node, role, token) => ({ role, address: node.address, token });
  const api = fixture({ inspectServers: expire, adopt: expire, offerPasswordRenewal: challenge });
  assert.deepEqual(await api.post(checkRequest), { role: "entry", address: entry.address, token: undefined });
  role = "exit";
  assert.deepEqual(await api.post({ action: "pairAdopt", entry, exit }), { role: "exit", address: exit.address, token: undefined });
  const pair = fixture({ adopt: async () => plan, allowExitReplacementReview: true,
    replacementReview: expire, offerPasswordRenewal: challenge });
  const { session } = await pair.post({ action: "pairAdopt", entry, exit });
  const check = { action: "pairExitReplacementReview", candidate };
  await assert.rejects(pair.post(check, session), { messageKey: "sshRenewalReopenPair" });
  role = "candidate";
  assert.deepEqual(await pair.post(check, session), { role, address: candidate.address, token: session });
  await pair.post({ action: "pairClose" }, session);
});

test("pair observations require the installed owner's session and an explicitly confirmed DNS change", async () => {
  const calls = [];
  const api = fixture({ adopt: async () => plan, pairTools: async (options) => {
    calls.push(options);
    return options.action === "pairUsage" ? { available: false } : { policy: options.after ?? null };
  } });
  const { session } = await api.post({ action: "pairAdopt", entry, exit });
  for (const action of ["pairUsage", "pairFilter"]) {
    await assert.rejects(api.post({ action }, "foreign"), { status: 401 });
    await api.post({ action }, session);
  }
  const before = { enabled: true, level: "standard" };
  const after = { enabled: true, level: "strong" };
  const change = { action: "pairFilterUpdate", before, after };
  await assert.rejects(api.post(change, session), { status: 400 });
  await assert.rejects(api.post({ ...change, confirmed: true, after: { ...after, rules: [] } }, session), { status: 400 });
  assert.deepEqual(await api.post({ ...change, confirmed: true }, session), { policy: after });
  assert.deepEqual(calls.map((call) => call.action), ["pairUsage", "pairFilter", "pairFilterUpdate"]);
  assert.ok(calls.every((call) => call.review === plan));
});
