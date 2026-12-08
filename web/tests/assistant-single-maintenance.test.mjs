import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setImmediate as settle } from "node:timers/promises";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { createBrowserBeta } from "../scripts/browser-beta.mjs";
import { openBetaReceipts } from "../scripts/beta-receipts.mjs";
import { createGatewayService } from "../src/lib/gateway-service.mjs";
import { ubuntuEraseConfirmation } from "../src/lib/gateway-input.mjs";
import { createPilotAssistant } from "../src/lib/pilot-assistant.mjs";

const queueControls = ["vpn_worker_turn_status", "cancel_waiting_worker_turn"];
const api = new URL("https://maintenance.example.test/vpn/api");
const browserGrant = "g".repeat(43);
const address = "192.0.2.41", password = "fixture-only", fingerprint = "SHA256:" + "A".repeat(43);
const future = "SHA256:" + "B".repeat(43);

for (const scenario of ["ubuntuComplete", "ubuntuKeyMismatch", "remove", "removeAndReinstall"]) {
  test("single maintenance SDK scope, worker dispatch and recovery receipt for " + scenario, async t => {
    const ubuntu = scenario.startsWith("ubuntu");
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const dir = mkdtempSync(join(tmpdir(), "mcp-maintenance-"));
    const receipts = openBetaReceipts(join(dir, "test.sqlite"));
    t.after(() => { receipts.close(); rmSync(dir, { recursive: true, force: true }); });
    let workerReview, session, recovery, removeCalls = 0, eraseCalls = 0, installCalls = 0, service;
    const setup = { action: "inspect", address, sshPort: 22, fingerprint, password };
    const beta = createBrowserBeta({ origin: new URL(api.origin), assistant: createPilotAssistant(new URL(api.origin)),
      ubuntuReinstall: true, receipts, limit: 1,
      checkBrowser: Object.assign(() => undefined, { assistantIdentity: key => key === browserGrant ? browserGrant : undefined }),
      makeService() {
        service = createGatewayService(() => ({ stop() {}, async request(input) {
          switch (input.action) {
            case "inspect": return { state: ubuntu ? "ready" : "installed", os: "Ubuntu 24.04" };
            case "ubuntuCheck": return { eligible: true, boot: "BIOS", diskBytes: 8 * 1024 ** 3 };
            case "ubuntuReview": return { ubuntu: input.ubuntu, job: "a".repeat(32), fingerprint: future,
              boot: "BIOS", diskBytes: 8 * 1024 ** 3, token: "b".repeat(64) };
            case "ubuntuApply":
              assert.deepEqual(input, { action: "ubuntuApply", job: recovery.job, fingerprint: future,
                confirmation: ubuntuEraseConfirmation, token: "b".repeat(64) });
              eraseCalls++;
              throw new Error("simulated lost SSH response");
            case "ubuntuResume":
              assert.deepEqual(input, { action: "ubuntuResume", ...recovery, password });
              return { state: scenario === "ubuntuComplete" ? "complete" : "keyMismatch" };
            case "removeReview": return { token: "c".repeat(64) };
            case "removeApply":
              assert.deepEqual(input, { action: "removeApply", confirmation: "DELETE VPN", token: "c".repeat(64) });
              removeCalls++; return { state: "removed" };
            case "protocolReview": return { port: 51820 };
            case "protocolApply":
              installCalls++;
              assert.equal(input.method, "awg"); assert.equal(input.login, "owner");
              return { state: "protocolInstalled", method: "awg", installedMethods: ["awg"], port: 51820, job: "d".repeat(32) };
            default: assert.fail("Unexpected worker call " + input.action);
          }
        } }), candidate => candidate === address, { betaSession: true, ubuntuReinstall: true, ubuntuBootMode: "BIOS" });
        return service;
      },
    });
    const browser = (headers, body) => beta.handle(new Request(api, { method: "POST", headers: {
      host: api.host, origin: api.origin, "x-rookstride-beta": "1", "x-rookstride-browser-grant": browserGrant,
      ...(session && { authorization: "Bearer " + session }), ...(body && { "content-type": "application/json" }), ...headers,
    }, ...(body && { body: JSON.stringify(body) }) }));
    const queued = async body => {
      const turn = await (await browser({ "x-rookstride-queue": "request", "x-rookstride-queue-action": body.action })).json();
      assert.equal(turn.state, "granted");
      const res = await browser({ "x-rookstride-queue-start": turn.ticket }, body);
      const output = await res.json(); assert.equal(res.status, 200, JSON.stringify(output)); return output;
    };
    const consent = body => browser({ "x-rookstride-assistant-mode": "single", "x-rookstride-assistant-access": "create" }, body);
    const connect = async res => {
      assert.equal(res.status, 200);
      const { token } = await res.json(), client = new Client({ name: "maintenance-test", version: "1" });
      t.after(() => client.close());
      await client.connect(new StreamableHTTPClientTransport(api, { requestInit: { headers: { authorization: "Bearer " + token } },
        fetch: (url, init) => { const r = new Request(url, init); r.headers.set("host", api.host); return beta.handle(r); } }));
      return client;
    };
    const call = async (client, name) => {
      const res = await client.callTool({ name, arguments: {} });
      assert.ok(!res.isError, JSON.stringify(res));
      assert.doesNotMatch(res.content[0].text, /192\.0\.2|fixture-only|SHA256|confirmation|review":/);
      return JSON.parse(res.content[0].text);
    };
    await browser({ "x-rookstride-queue": "join" });
    ({ session } = await queued(setup));
    if (ubuntu) {
      const observer = await connect(await consent({ operation: "ubuntuEligibility" }));
      assert.deepEqual((await observer.listTools()).tools.map(tool => tool.name), [...queueControls, "ubuntu_reinstall_eligibility"]);
      assert.deepEqual(await call(observer, "ubuntu_reinstall_eligibility"), { eligible: true, boot: "BIOS", diskBytes: 8 * 1024 ** 3 });
      assert.equal(eraseCalls, 0);
    }
    const reviewBody = ubuntu ? { action: "ubuntuReview", ubuntu: "24.04" } : { action: "removeReview",
      ...(scenario === "removeAndReinstall" && { replacementMethod: "awg" }) };
    const first = await queued(reviewBody);
    workerReview = await queued(reviewBody);
    recovery = workerReview.recovery;
    const decision = { operation: "singleMaintenance", kind: ubuntu ? "ubuntu" : "remove", review: workerReview.review,
      confirmation: ubuntu ? ubuntuEraseConfirmation : "DELETE VPN" };
    assert.equal((await consent({ ...decision, review: first.review })).status, 409);
    assert.equal((await consent({ ...decision, confirmation: "" })).status, 400);
    assert.equal((await consent({ ...decision, confirmation: ubuntu ? "DELETE VPN" : ubuntuEraseConfirmation })).status, 409);
    assert.equal((await consent({ ...decision, address })).status, 400);
    const client = await connect(await consent(decision));
    const name = ubuntu ? "ubuntu_reinstall" : "vpn_removal", apply = "apply_browser_approved_" + name;
    assert.deepEqual((await client.listTools()).tools.map(tool => tool.name), [...queueControls, name + "_status", apply]);
    assert.equal((await call(client, name + "_status")).state, "reviewed");
    assert.equal((await client.callTool({ name: apply, arguments: { review: workerReview.review } })).isError, true);
    await call(client, apply);
    assert.equal(ubuntu ? eraseCalls : removeCalls, 1);
    assert.equal((await client.callTool({ name: apply, arguments: {} })).isError, true);
    if (ubuntu) {
      assert.equal((await call(client, name + "_status")).state, "running");
      await settle(); t.mock.timers.tick(15_000);
      await service.operation("ubuntuApply", session); await settle();
    } else { await service.operation("removeApply", session); await settle(); }
    assert.equal((await call(client, name + "_status")).state, scenario === "ubuntuKeyMismatch" ? "needsAttention" : "completed");
    assert.equal(ubuntu ? eraseCalls : removeCalls, 1);
    assert.equal(installCalls, 0);
    if (ubuntu) {
      if (scenario === "ubuntuComplete") {
        assert.equal((await browser({}, { action: "close" })).status, 200);
        session = undefined;
        ({ session } = await queued({ ...setup, fingerprint: future }));
      }
      const scope = { operation: "ubuntuRecoveryStatus", recovery };
      assert.equal((await consent({ ...scope, recovery: { ...recovery, job: "f".repeat(32) } })).status, 409);
      assert.equal((await consent({ ...scope, recovery: { ...recovery, server: { ...recovery.server, address: "192.0.2.8" } } })).status, 409);
      const observer = await connect(await consent(scope));
      assert.deepEqual((await observer.listTools()).tools.map(tool => tool.name), [...queueControls, "ubuntu_reinstall_status"]);
      assert.deepEqual(await call(observer, "ubuntu_reinstall_status"), {
        ubuntu: "24.04", state: scenario === "ubuntuComplete" ? "completed" : "needsAttention",
      });
      assert.equal(eraseCalls, 1);
    }
    if (scenario === "removeAndReinstall") {
      const reviewed = await queued({ action: "protocolReview", method: "awg", login: "owner" });
      const second = await connect(await consent({ operation: "installFresh", review: reviewed.review }));
      await call(second, "apply_browser_approved_protocol_install"); assert.equal(installCalls, 1);
      await assert.rejects(client.listTools(), { code: 401 });
    }
  });
}
