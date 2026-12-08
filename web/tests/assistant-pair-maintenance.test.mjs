import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { createBrowserBeta } from "../scripts/browser-beta.mjs";
import { openBetaReceipts } from "../scripts/beta-receipts.mjs";
import { createGatewayService } from "../src/lib/gateway-service.mjs";
import { createWorkbenchPair } from "../src/lib/workbench-pair.mjs";
import { createPilotAssistant } from "../src/lib/pilot-assistant.mjs";
import { approveReplacement, registerReplacement } from "../src/lib/assistant-pair-maintenance.mjs";

const queueControls = ["vpn_worker_turn_status", "cancel_waiting_worker_turn"];
const origin = new URL("https://web.example.test");
const api = new URL("/vpn/api", origin);
const browserGrant = "g".repeat(43);
const node = (address, character) => ({ address, sshPort: 22, fingerprint: "SHA256:" + character.repeat(43), password: "fixture-private" });
const entry = node("192.0.2.10", "a"), exit = node("192.0.2.12", "b"), candidate = node("192.0.2.50", "c");

for (const role of ["entry", "exit"]) {
  test("beta MCP acts on the reviewed " + role + " only and uses an independent decision after the device check", async t => {
    const dir = mkdtempSync(join(tmpdir(), "mcp-pair-"));
    const receipts = openBetaReceipts(join(dir, "test.sqlite"));
    t.after(() => { receipts.close(); rmSync(dir, { recursive: true, force: true }); });
    const plan = { pairId: "f".repeat(32), login: "owner", entry: { ...entry, ubuntu: "24.04" }, exit: { ...exit, ubuntu: "24.04" } };
    const next = { ...plan, [role]: { ...candidate, ubuntu: "24.04" } };
    const checked = [], writes = [];
    const removalPlan = { fixture: true };
    const assistant = createPilotAssistant(origin);
    const beta = createBrowserBeta({ origin, assistant, receipts, limit: 1,
      checkBrowser: Object.assign(() => undefined, { assistantIdentity: g => g === browserGrant ? browserGrant : undefined }),
      makeService: () => createGatewayService(() => { throw new Error("unexpected worker"); },
        address => [entry, exit, candidate].some(n => n.address === address), {
          betaSession: true,
          pairFactory: options => createWorkbenchPair({ ...options, allowExitReplacementReview: true, allowMemberReplacement: true,
            adopt: async () => plan,
            removalReview: async () => removalPlan,
            async remove(input) {
              assert.equal(input.removal, removalPlan);
              writes.push("remove");
              return { state: "removed" };
            },
            async memberReview(input) {
              checked.push(input.role); assert.deepEqual(input.candidate, candidate);
              return { state: "candidateReady", entry, currentExit: exit, candidate: { address: candidate.address, os: "Ubuntu 24.04" },
                topologyRevision: 1, candidateReview: next, roster: "a".repeat(64), bridge: "b".repeat(64) };
            },
            async replaceMember(input) {
              assert.equal(input.role, role); assert.deepEqual(input.candidate, candidate); writes.push(input.action);
              if (input.action === "prepare") return { state: "clientCheck", expectedExitIp: next.exit.address };
              return input.action === "accept" ? { state: "accepted", review: next } : { state: "rolledBack" };
            },
          }),
        }),
    });
    let session, review;
    const browser = (headers, body) => beta.handle(new Request(api, { method: "POST", headers: {
      host: origin.host, origin: origin.origin, "x-rookstride-beta": "1", "x-rookstride-browser-grant": browserGrant,
      ...(session && { authorization: "Bearer " + session }), ...(body && { "content-type": "application/json" }), ...headers,
    }, ...(body && { body: JSON.stringify(body) }) }));
    const queue = async body => {
      const { ticket } = await (await browser({ "x-rookstride-queue": "request", "x-rookstride-queue-action": body.action })).json();
      const response = await browser({ "x-rookstride-queue-start": ticket }, body);
      const value = await response.json(); assert.equal(response.status, 200, JSON.stringify(value)); return value;
    };
    const consent = (step, extra = {}) => browser({ "x-rookstride-assistant-mode": "pair", "x-rookstride-assistant-access": "create" },
      { operation: "pairReplacement", step, review, role, ...extra });
    const connect = async res => {
      assert.equal(res.status, 200);
      const { token } = await res.json(), client = new Client({ name: "pair-fixture", version: "1" });
      t.after(() => client.close());
      await client.connect(new StreamableHTTPClientTransport(api, {
        requestInit: { headers: { authorization: "Bearer " + token } },
        fetch: (url, init) => { const r = new Request(url, init); r.headers.set("host", origin.host); return beta.handle(r); },
      }));
      return client;
    };
    const call = async (client, name) => {
      const reply = await client.callTool({ name, arguments: {} });
      assert.ok(!reply.isError, JSON.stringify(reply));
      const result = JSON.parse(reply.content[0].text);
      assert.doesNotMatch(JSON.stringify(result), /192\.0\.2|SHA256|fixture-private|review":/);
      assert.equal(result.replacing, role); return result;
    };
    await browser({ "x-rookstride-queue": "join" });
    ({ session } = await queue({ action: "pairAdopt", entry, exit }));
    ({ review } = await queue({ action: "pairExitReplacementReview", candidate, role }));
    assert.deepEqual(checked, [role]);
    assert.equal((await consent("prepare", { role: role === "entry" ? "exit" : "entry" })).status, 409);
    assert.equal((await consent("prepare", { review: "0".repeat(32) })).status, 409);
    assert.equal((await consent("prepare", { candidate })).status, 400);
    assert.equal((await consent("accept", { trafficChecked: true })).status, 409);
    const client = await connect(await consent("prepare"));
    const status = "vpn_pair_replacement_status", prepare = "apply_browser_approved_pair_prepare";
    assert.deepEqual((await client.listTools()).tools.map(t => t.name), [...queueControls, status, prepare]);
    assert.equal((await call(client, status)).state, "reviewed");
    await call(client, prepare);
    assert.equal((await call(client, status)).state, "clientCheck");
    assert.deepEqual((await client.listTools()).tools.map(t => t.name), [...queueControls, status]);
    assert.equal((await consent("accept")).status, 409);
    const step = role === "entry" ? "accept" : "rollback";
    const finished = await connect(await consent(step, step === "accept" ? { trafficChecked: true } : {}));
    await assert.rejects(client.listTools(), { code: 401 });
    const outcome = await call(finished, "apply_browser_approved_pair_" + step);
    assert.equal(outcome.state, step === "accept" ? "accepted" : "rolledBack");
    assert.deepEqual(writes, ["prepare", step]);
    assert.equal((await consent("prepare")).status, 409);
    await browser({ "x-rookstride-assistant-mode": "pair", "x-rookstride-assistant-access": "revoke" });
    await assert.rejects(finished.listTools(), { code: 401 });
    const { review: removal } = await queue({ action: "pairRemoveReview", reconfigure: true });
    const allowRemoval = (body) => browser({ "x-rookstride-assistant-mode": "pair", "x-rookstride-assistant-access": "create" },
      { operation: "pairRemoval", review: removal, confirmation: "DELETE PAIR", reconfigure: true, ...body });
    assert.equal((await allowRemoval({ confirmation: "DELETE VPN" })).status, 400);
    assert.equal((await allowRemoval({ reconfigure: false })).status, 409);
    const removalClient = await connect(await allowRemoval({}));
    assert.deepEqual((await removalClient.listTools()).tools.map(t => t.name), [...queueControls, "pair_removal_status", "apply_browser_approved_pair_removal"]);
    const removed = await removalClient.callTool({ name: "apply_browser_approved_pair_removal", arguments: {} });
    assert.ok(!removed.isError);
    assert.equal(writes.filter(item => item === "remove").length, 1);
    const removalStatus = await removalClient.callTool({ name: "pair_removal_status", arguments: {} });
    assert.deepEqual(JSON.parse(removalStatus.content[0].text), { reconfigure: true, entry: "awg", exit: "awg", state: "completed" });
    assert.deepEqual((await removalClient.listTools()).tools.map(t => t.name), [...queueControls, "pair_removal_status"]);
  });
}

test("queued replacement becomes stale if another attempt changes the worker revision; lost members cannot roll back", async () => {
  const info = { role: "exit", state: "attention", identity: Symbol(), revision: Symbol(), attempted: "prepare", canRollback: true, lost: true };
  const service = { assistantPairReplacement: () => info, post: async (_body, _session, _method, _check, _bind, dispatch) => {
    info.revision = Symbol();
    dispatch();
    assert.fail("dispatched after approval changed");
  } };
  const change = { review: "a".repeat(32), role: "exit" };
  assert.throws(() => approveReplacement(service, "fixture", { ...change, step: "rollback" }));
  const grant = { service, session: "fixture", replacement: approveReplacement(service, "fixture", { ...change, step: "prepare" }) };
  const tools = {};
  registerReplacement((name, _, __, call) => { tools[name] = call; }, grant, () => {});
  await assert.rejects(tools.apply_browser_approved_pair_prepare, /replacement changed/);
  await assert.rejects(tools.apply_browser_approved_pair_prepare, /approval spent/);
});
