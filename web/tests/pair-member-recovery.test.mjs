import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openBetaReceipts } from "../scripts/beta-receipts.mjs";
import { createPairRuntime } from "../src/lib/pair-deployment.mjs";
import { createWorkbenchPair } from "../src/lib/workbench-pair.mjs";
import { createPilotAssistant } from "../src/lib/pilot-assistant.mjs";

const node = (octet, key) => ({ address: "192.0.2." + octet, sshPort: 22, fingerprint: "SHA256:" + key.repeat(43), password: "fixture-only" });
const old = node(1, "A"), surviving = node(2, "B"), incoming = node(3, "C");
const { password, ...retiredFields } = old;
const retired = { ...retiredFields, version: 1 };
const pairId = "a".repeat(32), bundle = "b".repeat(64), bridge = "c".repeat(64), roster = "d".repeat(64);
const operation = "e".repeat(32);

function fixture(role, opts = {}) {
  const retained = role === "entry" ? "exit" : "entry";
  const targets = { [retained]: surviving, [role]: incoming };
  const request = { ...targets, role, retired, ...(role === "entry" && { login: "new-owner" }) };
  const events = [];
  const owner = { pairId, bundle, entryProtocol: "openvpn", exitProtocol: "xray" };
  let occupied = false;
  let bootReads = 0;
  const runtime = createPairRuntime({
    eligibleTarget: address => [old, surviving, incoming].some(node => node.address === address),
    loadRecipe: async () => ({ digest: bundle, archive: Buffer.from("fixture") }),
    async connect(target) {
      assert.notEqual(target.address, old.address);
      assert.equal(target.fingerprint, (target.address === surviving.address ? surviving : incoming).fingerprint);
      return { retained: target.address === surviving.address, destroy() {} };
    },
    async request(client, { mode = "recipe", request: req }) {
      events.push({ retained: client.retained, mode, req });
      const logical = client.retained ? retained : role;
      if (mode === "probe") return { machine: ((client.retained || opts.cloned) ? "1" : "2").repeat(64),
        owner: client.retained ? { ...owner, role: opts.wrongRole ? role : retained } : occupied ? { ...owner, role } : null,
        os: "ubuntu", version: "24.04", runtimeArchitecture: "x86_64", standaloneDnsPresent: false };
      if (mode === "boot") return { fingerprint: (client.retained ? opts.unstable && bootReads++ > 0 ? "3" : "1" : "2").repeat(64) };
      if (mode === "management") {
        assert.equal(client.retained, true);
        assert.equal(req[role === "entry" ? "server" : "exit_host"], old.address);
        return { pairId, role: logical, bridge, topologyRevision: 2,
          ...(logical === "exit" ? { healthy: true, dnsHealthy: true } :
            { healthy: false, owner: "kept-owner", users: ["kept-owner"], revision: roster }) };
      }
      if (mode === "resolver") return { local: false };
      if (mode === "recipe") {
        assert.equal(client.retained, false);
        if (req.command === "preflight") return { role, ready: true };
        if (req.command === "start") { occupied = true; return { job: operation, state: "complete" }; }
      }
      if (mode === "member-recovery") {
        const exit = role === "entry" ? surviving.address : incoming.address;
        if (req.action === "endpoint") return { configured: true, exit_ip: exit };
        if (req.action === "policy") { assert.equal(role, "entry"); return { enabled: false, level: "standard" }; }
        if (req.action === "apply-policy") { assert.deepEqual(req.policy, { enabled: true, level: "standard" }); return { applied: true }; }
        if (req.action === "bridge") return { protocol: "xray", endpoint: exit, dns: { address: "10.253.0.1" } };
        if (req.action === "check-entry-bridge") return { ready: true };
        if (req.action === "status" && occupied && opts.reconnecting)
          return { state: "active", deployment: pairId, operation: req.operation, expected_exit_ip: exit, new_exit: incoming.address };
        if (req.action === "verify-candidate") return { verified: true, deployment: pairId };
        if (req.action === "record-revision") return { revision: req.revision };
        const state = { "prepare-exit": "prepared", status: "prepared", stage: "verified", cutover: "active", accept: "accepted" }[req.action];
        if (state) return { state, deployment: pairId, operation: req.operation };
      }
      throw new Error("Unexpected fixture action");
    },
  });
  return { role, retained, events, runtime, request, targets };
}

for (const role of ["entry", "exit"]) test("recover a lost " + role + " using only the two reviewed SSH identities", async () => {
  const f = fixture(role);
  const plan = await f.runtime.reviewPairMemberRecovery(f.request);
  assert.equal(plan.previous.login, role === "entry" ? "new-owner" : "kept-owner");
  assert.equal(plan.candidateReview[role].address, incoming.address);
  assert.equal(f.events.some(({ req }) => req?.command === "start"), false);
  const options = { ...f.targets, plan, role, review: plan.previous, operation, candidate: incoming, freshPassword: "fixture-account" };
  const receipt = await f.runtime.replacePairMember({ ...options, action: "prepare" });
  assert.equal(receipt.state, "clientCheck");
  assert.equal(receipt.expectedExitIp, role === "entry" ? surviving.address : incoming.address);
  const actions = f.events.map(({ req }) => req?.action);
  assert.equal(actions.includes("commit"), false);
  assert.equal(actions.includes("accept"), false);
  assert.equal(actions.includes("snapshot"), false);
  assert.equal(actions.includes(role === "entry" ? "verify" : "stage"), true);
  assert.equal(actions.includes(role === "entry" ? "activate" : "cutover"), true);
  assert.equal((await f.runtime.replacePairMember({ ...options, action: "accept", receipt })).review, plan.candidateReview);
});

test("a retained role mismatch and an inconclusive shared machine identity stop before staging", async () => {
  const identical = fixture("entry");
  await assert.rejects(identical.runtime.reviewPairMemberRecovery({ ...identical.request, entry: old }), { code: "same-node" });
  assert.equal(identical.events.length, 0);
  for (const [role, opts, code] of [["exit", { wrongRole: true }, "ownership-mismatch"],
    ["entry", { cloned: true }, "same-node"], ["exit", { cloned: true, unstable: true }, "same-node"]]) {
    const f = fixture(role, opts);
    await assert.rejects(f.runtime.reviewPairMemberRecovery(f.request), { code });
    assert.equal(f.events.some(({ req }) => req?.command === "start"), false);
  }
  const f = fixture("exit", { cloned: true });
  await f.runtime.reviewPairMemberRecovery(f.request);
  assert.deepEqual(f.events.filter(({ mode }) => mode === "boot").map(e => e.retained), [true, false, true]);
});

test("hosted status resumes the original decision and restricts the session to the two recovery servers", async () => {
  const f = fixture("exit");
  const api = createWorkbenchPair({ canReserve: () => true, validateNode: () => true,
    deny(status, key) { throw Object.assign(new Error(key), { status }); }, betaSession: true,
    recoveryReview: f.runtime.reviewPairMemberRecovery, replaceMember: f.runtime.replacePairMember, allowMemberReplacement: true });
  const { session, recovery } = await api.post({ action: "pairRecoverReview", ...f.request });
  assert.equal(api.assistantPairIdentity(session), undefined);
  assert.equal(recovery.pair.login, "kept-owner");
  assert.equal(JSON.stringify(recovery).includes("fixture-only"), false);
  assert.deepEqual(api.operationTargets(session, "pairReplacementApply").sort(), [incoming.address, surviving.address].sort());
  await assert.rejects(api.post({ action: "pairManage" }, session), { status: 409 });
  await assert.rejects(api.post({ action: "pairReplacementFinish", review: recovery.review, operation: "accept", confirmed: true }, session), { status: 409 });
  const review = recovery.review;
  await api.post({ action: "pairReplacementApply", review, confirmed: true }, session);
  await api.operation("pairReplacementApply", session);
  assert.equal((await api.post({ action: "pairStatus" }, session)).recovery.state, "clientCheck");
  assert.equal(api.assistantPairIdentity(session), undefined);
  await assert.rejects(api.post({ action: "pairClose" }, session), { status: 409 });
  await api.post({ action: "pairReplacementFinish", review, operation: "accept", confirmed: true }, session);
  await api.operation("pairReplacementFinish", session);
  const completed = await api.post({ action: "pairStatus" }, session);
  assert.equal(completed.state, "installed");
  assert.equal(typeof api.assistantPairIdentity(session), "symbol");
  assert.equal(completed.servers.exit.address, incoming.address);
  assert.equal(completed.servers.entry.fingerprint, surviving.fingerprint);
  await api.post({ action: "pairClose" }, session);
});

for (const role of ["entry", "exit"]) test("assistant follows one lost-" + role + " recovery after the owner verifies the surviving and new servers", async () => {
  const f = fixture(role);
  const api = createWorkbenchPair({ canReserve: () => true, validateNode: () => true,
    deny(status, key) { throw Object.assign(new Error(key), { status }); }, betaSession: true,
    allowMemberReplacement: true, recoveryReview: f.runtime.reviewPairMemberRecovery, replaceMember: f.runtime.replacePairMember });
  const { session, recovery } = await api.post({ action: "pairRecoverReview", ...f.request });
  const origin = new URL("https://owner.example.test");
  const assistant = createPilotAssistant(origin);
  const consent = step => assistant.authorize(new Request(origin, { method: "POST",
    headers: { host: origin.host, authorization: "Bearer " + session, "content-type": "application/json",
      "x-rookstride-assistant-access": "create", "x-rookstride-assistant-mode": "pair" },
    body: JSON.stringify({ operation: "pairReplacement", review: recovery.review, role, step,
      ...(step === "accept" && { trafficChecked: true }) }),
  }), api);
  async function run(token, name) {
    const res = await assistant.handle(new Request(origin, { method: "POST",
      headers: { host: origin.host, authorization: "Bearer " + token, "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: {} } }),
    }));
    assert.equal(res.status, 200);
    const result = (await res.json()).result;
    assert.ok(!result.isError, JSON.stringify(result));
    assert.doesNotMatch(result.content[0].text, /192\.0\.2|fixture|fingerprint|SHA256/);
    return JSON.parse(result.content[0].text);
  }
  const { token } = await (await consent("prepare")).json();
  await run(token, "apply_browser_approved_pair_prepare");
  await api.operation("pairReplacementApply", session);
  assert.equal((await run(token, "vpn_pair_replacement_status")).state, "clientCheck");
  assert.equal((await consent("rollback")).status, 409);
  const { token: finish } = await (await consent("accept")).json();
  await run(finish, "apply_browser_approved_pair_accept");
  await api.operation("pairReplacementFinish", session);
  assert.equal((await run(finish, "vpn_pair_replacement_status")).state, "accepted");
  await api.post({ action: "pairClose" }, session);
  assert.equal(assistant.isActiveGrant(finish), false);
});


test("a saved device-check receipt survives worker restart and reopens only on the recorded pinned pair", async (t) => {
  const folder = mkdtempSync(join(tmpdir(), "rookstride-member-decision-"));
  t.after(() => rmSync(folder, { force: true, recursive: true }));
  const path = join(folder, "receipts.sqlite");
  const opts = {};
  const f = fixture("exit", opts);
  let receipts = openBetaReceipts(path);
  const oldOwner = "A".repeat(43), newOwner = "B".repeat(43), ticket = "C".repeat(32);
  const addresses = [surviving.address, incoming.address];
  function server(owner) {
    return createWorkbenchPair({ canReserve: () => true, validateNode: () => true,
      deny(status, key) { throw Object.assign(new Error(key), { status }); },
      betaSession: true, allowMemberReplacement: true, pairDecisionAccess: receipts.pairDecisionAccess(owner),
      recoveryReview: f.runtime.reviewPairMemberRecovery, replaceMember: f.runtime.replacePairMember });
  }
  const first = server(oldOwner);
  const opened = await first.post({ action: "pairRecoverReview", ...f.request });
  const review = opened.recovery.review;
  assert.equal(receipts.begin(ticket, oldOwner, "pairReplacementApply", addresses, undefined, review), true);
  await first.post({ action: "pairReplacementApply", review, confirmed: true }, opened.session);
  await first.operation("pairReplacementApply", opened.session);
  receipts.finish(ticket, "awaitingDecision");
  const { recovery: { bookmark } } = await first.post({ action: "pairStatus" }, opened.session);
  assert.ok(bookmark.decision);
  assert.equal(JSON.stringify(bookmark).includes(password), false);
  receipts.close();
  receipts = openBetaReceipts(path);
  t.after(() => receipts.close());
  assert.equal(readFileSync(path).includes(surviving.address), false);
  assert.equal(receipts.pending().length, 0);
  const second = server(newOwner);
  opts.reconnecting = true;
  const request = { action: "pairRecoverReconnect", ...f.targets, decision: bookmark.decision };
  await assert.rejects(second.post({ ...request, decision: "A" + bookmark.decision.slice(2) }), { status: 409 });
  await assert.rejects(second.post({ ...request, entry: { ...surviving, fingerprint: old.fingerprint } }), { status: 409 });
  assert.equal(receipts.begin("D".repeat(32), newOwner, "pairReplacementFinish", addresses), false);
  const restored = await second.post(request);
  assert.equal(restored.recovery.review, review);
  assert.equal(restored.recovery.expectedExitIp, incoming.address);
  const accept = "E".repeat(32);
  assert.equal(receipts.begin(accept, newOwner, "pairReplacementFinish", addresses), true);
  await second.post({ action: "pairReplacementFinish", review, operation: "accept", confirmed: true }, restored.session);
  assert.equal((await second.operation("pairReplacementFinish", restored.session)).state, "accepted");
  receipts.finish(accept, "completed");
  assert.equal(receipts.pairDecisionAccess(newOwner).open(bookmark.decision), undefined);
  await second.post({ action: "pairClose" }, restored.session);
});

test("an interrupted preparation retries only its original operation, owner and exact target set", t => {
  const folder = mkdtempSync(join(tmpdir(), "rookstride-member-retry-"));
  t.after(() => rmSync(folder, { force: true, recursive: true }));
  const receipts = openBetaReceipts(join(folder, "receipts.sqlite"));
  t.after(() => receipts.close());
  const owner = "A".repeat(43), ticket = "B".repeat(32), next = "C".repeat(32);
  const targets = [incoming.address, surviving.address];
  receipts.begin(ticket, owner, "pairReplacementApply", targets, undefined, operation);
  receipts.finish(ticket, "needsAttention");
  assert.equal(receipts.begin(next, owner, "pairReplacementApply", targets, undefined, "f".repeat(32)), false);
  assert.equal(receipts.begin(next, "D".repeat(43), "pairReplacementApply", targets, undefined, operation), false);
  assert.equal(receipts.begin(next, owner, "pairReplacementApply", [incoming.address], undefined, operation), false);
  assert.equal(receipts.begin(next, owner, "pairReplacementApply", targets, undefined, operation), true);
  receipts.finish(next, "awaitingDecision");
  assert.equal(receipts.begin("D".repeat(32), owner, "pairReplacementFinish", targets), true);
});
