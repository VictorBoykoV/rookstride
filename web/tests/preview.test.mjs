import test from "node:test";
import assert from "node:assert/strict";
import { inspectExample, previewAddress } from "../src/lib/preview.mjs";
import { readAdminInvitation } from "../src/lib/admin-sign-in-record.mjs";
import { cleanAdministrationAudit, cleanAdministrationInventory, cleanScopedAdministration } from "../src/lib/scoped-administration.mjs";
import {
  createPracticeGateway,
  createPracticePair,
  practicePairServers,
  practiceProfile,
} from "../src/lib/practice-gateway.ts";
import {
  singleProtocolCatalog,
  ubuntuEraseConfirmation,
  readUbuntuRecovery,
} from "../src/lib/gateway-input.mjs";

test("the shared workspace can reopen an example and the pair demo stays on its fixtures", async () => {
  const { request: sample } = createPracticeGateway(Date.now, true);
  const opened = await sample({ action: "inspect", scenario: "fresh" }).json();
  assert.equal(opened.state, "protocolInstalled");
  assert.equal(opened.method, "awg");

  let now = 0;
  const { request, advanceInstall } = createPracticePair(() => now);
  assert.equal(request({ action: "pairInspect", entry: { address: "127.0.0.1" }, exit: practicePairServers.exit }).ok, false);
  const { session } = await request({ action: "pairInspect", ...practicePairServers }).json();
  const reviewed = await request({ action: "pairReview", login: "demo-owner" }, session).json();
  assert.equal(reviewed.state, "reviewed");
  assert.equal(request({ action: "pairApply", confirmed: false, review: reviewed.approval }, session).ok, false);
  const installing = await request({ action: "pairApply", confirmed: true, review: reviewed.approval }, session).json();
  assert.equal(installing.state, "installing");
  now = 10_000;
  assert.equal((await request({ action: "pairStatus" }, session).json()).stage, "exit-bootstrap");
  assert.equal((await advanceInstall({ from: 1, finish: false }).json()).stage, "exit-dns");
  assert.equal((await advanceInstall({ from: 1, finish: false }).json()).stage, "exit-dns");
  assert.equal((await advanceInstall({ from: 2, finish: true }).json()).state, "installed");
  assert.equal((await request({ action: "pairStatus" }, session).json()).state, "installed");
  const roster = await request({ action: "pairManage" }, session).json();
  assert.equal(roster.dnsHealthy, true);
  const added = await request({ action: "pairAccount", operation: "grant", login: "family", revision: roster.revision, confirmed: true }, session).json();
  assert.deepEqual(added.users, ["demo-owner", "family"]);
  assert.match(await request({ action: "pairProfile", login: "family" }, session).text(), /no connection credentials/);
  assert.equal(request({ action: "discoverHostKey", address: "203.0.113.1" }, session).ok, false);
});

for (const role of ["entry", "exit"]) {
  test(`practice replaces a reachable ${role} only after a pinned review and route decision`, async () => {
    const adapter = createPracticePair();
    const { request, servers, currentCandidate } = adapter;
    const retained = role === "entry" ? "exit" : "entry";
    const original = structuredClone(servers);
    assert.equal(request({ action: "pairAdopt", ...servers, [role]: { ...servers[role], fingerprint: "changed" } }).ok, false);
    const opened = await request({ action: "pairAdopt", ...servers }).json();
    assert.equal(opened.pair.memberReplacement, true);
    assert.equal(opened.pair.exitProtocol, "xray");
    const post = body => request(body, opened.session);
    const candidate = currentCandidate(role);
    assert.equal(post({ action: "pairExitReplacementReview", role, candidate: servers[retained] }).ok, false);
    for (const decision of ["rollback", "accept"]) {
      const { review } = await post({ action: "pairExitReplacementReview", role, candidate }).json();
      const operate = (action, fields = {}) => post({ action, review, confirmed: true, ...fields });
      assert.equal(operate("pairReplacementFinish", { operation: "accept" }).ok, false);
      assert.equal(operate("pairReplacementApply", { review: "stale" }).ok, false);
      assert.equal((await operate("pairReplacementApply").json()).state, "working");
      const gate = await operate("pairReplacementStatus").json();
      assert.equal(gate.state, "clientCheck");
      assert.equal(gate.expectedExitIp, role === "exit" ? candidate.address : original.exit.address);
      assert.deepEqual(servers, original);
      assert.equal(post({ action: "pairClose" }).ok, false);
      assert.equal(post({ action: "pairRemoveReview" }).ok, false);
      if (role === "entry") assert.match(await operate("pairReplacementProfile", { login: opened.pair.login }).text(), new RegExp(candidate.address, "u"));
      assert.equal(operate("pairReplacementFinish", { operation: decision, confirmed: false }).ok, false);
      assert.equal((await operate("pairReplacementFinish", { operation: decision }).json()).state, "working");
      assert.equal((await operate("pairReplacementStatus").json()).state, decision === "accept" ? "accepted" : "rolledBack");
      assert.deepEqual(servers[retained], original[retained]);
      assert.deepEqual(servers[role], decision === "accept" ? candidate : original[role]);
    }
    assert.deepEqual((await post({ action: "pairManage" }).json()).users, ["demo-owner", "demo-guest"]);
    assert.equal(post({ action: "pairClose" }).status, 204);
    assert.equal(post({ action: "pairManage" }).status, 401);
    assert.equal(request({ action: "pairAdopt", ...original }).ok, false);
    const reopened = await request({ action: "pairAdopt", ...servers }).json();
    assert.notEqual(reopened.session, opened.session);
    assert.equal(reopened.pair[role].address, candidate.address);
  });

  test(`practice recovers an unreachable ${role} through the surviving member`, async () => {
    const { request, servers, currentCandidate } = createPracticePair();
    const { session } = await request({ action: "pairAdopt", ...servers }).json();
    const before = { level: "standard", enabled: true };
    const after = { level: "strict", enabled: true };
    assert.equal(request({ action: "pairFilterUpdate", before, after, confirmed: true }, session).ok, true);
    const retired = servers[role];
    const candidate = currentCandidate(role);
    const plan = { action: "pairRecoverReview", role, retired, ...servers, [role]: candidate, ...(role === "entry" && { login: "new-owner" }) };
    assert.equal(request(plan).ok, false);
    assert.equal(request({ action: "pairClose" }, session).ok, true);
    assert.equal(request({ ...plan, retired: candidate }).ok, false);
    const started = await request(plan).json();
    const { review } = started.recovery;
    const post = (action, fields = {}) => request({ action, review, ...fields }, started.session);
    assert.equal((await post("pairReplacementApply", { confirmed: true }).json()).state, "working");
    assert.equal((await post("pairStatus").json()).recovery.state, "clientCheck");
    assert.equal(post("pairReplacementFinish", { confirmed: true, operation: "rollback" }).ok, false);
    assert.equal(post("pairReplacementFinish", { confirmed: true, operation: "accept" }).ok, true);
    assert.equal((await post("pairStatus").json()).state, "installed");
    assert.deepEqual(servers[role], candidate);
    assert.deepEqual((await post("pairManage").json()).users, role === "entry" ? ["new-owner"] : ["demo-owner", "demo-guest"]);
    assert.deepEqual((await post("pairFilter").json()).policy, role === "entry" ? after : before);
  });
}

test("practice recovery archives authenticate the passphrase, contents and current pair identities", async () => {
  const { request, servers, currentCandidate } = createPracticePair();
  const { session } = await request({ action: "pairAdopt", ...servers }).json();
  const password = "private example phrase";
  const backup = async () => {
    const response = await request({ action: "pairBackup", password, confirmed: true }, session);
    assert.equal(response.headers.get("content-type"), "application/octet-stream");
    return Buffer.from(await response.arrayBuffer());
  };
  const check = (bytes, phrase = password) => request({ action: "pairRehearse", confirmed: true, password: phrase, archive: bytes.toString("base64") }, session);
  const saved = await backup();
  assert.equal(saved.subarray(0, 17).toString(), "ROOKREC1-DEMO-v1:");
  assert(!saved.includes("demo-owner"));
  assert(!saved.equals(await backup()));
  assert.deepEqual(await (await check(saved)).json(), { ready: true });
  assert.equal((await check(saved, "different secret phrase")).ok, false);
  const corrupted = Buffer.from(saved);
  corrupted[corrupted.length - 1] ^= 1;
  assert.equal((await check(corrupted)).ok, false);
  const candidate = currentCandidate("entry");
  const { review } = await request({ action: "pairExitReplacementReview", role: "entry", candidate }, session).json();
  const change = (action, fields = {}) => request({ action, review, confirmed: true, ...fields }, session);
  change("pairReplacementApply");
  change("pairReplacementStatus");
  change("pairReplacementFinish", { operation: "accept" });
  change("pairReplacementStatus");
  assert.equal((await check(saved)).ok, false);
  assert.deepEqual(await (await check(await backup())).json(), { ready: true });
});

test("the complete sample is explicitly non-executing", () => {
  const result = inspectExample({ address: previewAddress, scenario: "fresh" });
  assert.equal(result.mode, "fixture");
  assert.equal(result.serverContacted, false);
  assert.equal(result.executionAvailable, false);
  assert.equal(result.steps.length, 5);
  assert.notEqual(result.state, "verified");
});

for (const scenario of ["existing", "unreachable", "changed-key"]) {
  test(`${scenario} never offers an installation plan`, () => {
    const result = inspectExample({ address: previewAddress, scenario });
    assert.deepEqual(result.steps, []);
    assert.equal(result.executionAvailable, false);
  });
}

test("real targets, credentials and unexpected shapes are refused", () => {
  for (const input of [
    null,
    [],
    {},
    { address: "127.0.0.1", scenario: "fresh" },
    { address: "203.0.113.1", scenario: "fresh" },
    {
      address: previewAddress,
      scenario: "fresh",
      password: "example-only-marker",
    },
    { address: previewAddress, scenario: "unknown" },
  ]) {
    assert.throws(() => inspectExample(input), /preview accepts only/);
  }
});

function fixture() {
  let clock = 0;
  const { request, advanceInstall } = createPracticeGateway(() => clock);
  return {
    request,
    finishInstall() { advanceInstall({ from: 1, finish: true }); },
    advance(ms) {
      clock += ms;
    },
    async send(action, payload = {}) {
      const response = request({ action, ...payload });
      assert.ok(response.ok, action);
      return response.json();
    },
  };
}

test("practice blocks install on occupied or unverifiable fixtures", async () => {
  for (const scenario of ["existing", "unreachable", "changed-key"]) {
    const { request } = fixture();
    const response = request({ action: "inspect", scenario });
    if (scenario === "existing")
      assert.equal((await response.json()).state, "occupied");
    else assert.equal(response.status, 409);
    assert.equal(
      request({ action: "install", login: "owner", confirmed: true }).status,
      409,
    );
  }
});

test("all ten sample methods can complete after a staged and cancellable review", async () => {
  const { request, advance, send } = fixture();
  const { availableMethods } = await send("inspect", { scenario: "fresh" });
  assert.deepEqual(availableMethods, Object.keys(singleProtocolCatalog));
  for (const method of ["ikev2", ...availableMethods]) {
    const first =
      method === "ikev2"
        ? await send("install", { login: "owner", confirmed: true })
        : await (async () => {
            const { review } = await send("protocolReview", {
              method,
              login: "owner",
            });
            assert.equal(
              request({ action: "protocolApply", review, confirmed: false })
                .status,
              409,
            );
            return send("protocolApply", { review, confirmed: true });
          })();
    assert.equal(first.progress, 0);
    if (method === "ikev2") {
      advance(1800);
      assert.equal((await send("status")).installStage, 2);
      assert.equal((await send("cancel")).state, "ready");
      assert.equal(request({ action: "profile" }).status, 409);
      await send("install", { login: "owner", confirmed: true });
    }
    for (let step = 2; step < (method === "ikev2" ? 3 : 8); step++) {
      advance(60_000);
      assert.equal((await send("status")).installStage, step);
    }
    advance(1800);
    const done = await send("status");
    assert.equal(
      done.state,
      method === "ikev2" ? "installed" : "protocolInstalled",
    );
    assert.equal(done.method, method);
    assert.equal(Boolean(done.scopedAdministration), method !== "ikev2");
    if (method === "ikev2") assert.equal(request({ action: "administrationStatus" }).status, 409);
    else assert.equal(cleanScopedAdministration(await send("administrationStatus")).state, "enabled");
    if (method !== "ikev2") {
      assert.equal((await send("protocolFilter")).filtering.protectionEnabled, true);
      assert.equal(request({ action: "protocolFilter", enabled: false }).status, 409);
      assert.equal((await send("protocolFilter", {
        enabled: false, confirmed: true,
      })).filtering.protectionEnabled, false);
      assert.equal((await send("protocolUsage")).usage.available, true);
    }
    const { review } = await send("removeReview");
    assert.equal(
      (await send("removeApply", { review, confirmation: "DELETE VPN" })).state,
      "removing",
    );
    advance(1800);
    assert.equal((await send("status")).state, "removed");
  }
});

test("practice accounts, exports and filters stay in the originating tab", async () => {
  const { request, send, finishInstall } = fixture();
  const other = fixture();
  await send("inspect", { scenario: "fresh" });
  await send("install", { login: "owner", confirmed: true });
  finishInstall();
  await send("status");
  const initial = await send("guests");
  let roster = await send("grant", {
    login: "friend",
    revision: initial.revision,
  });
  assert.deepEqual(roster.guests, ["friend"]);
  assert.deepEqual(await send("profile", { login: "friend" }), {
    method: "ikev2",
    login: "friend",
  });
  assert.equal(other.request({ action: "profile" }).status, 409);
  assert.equal(
    request({
      action: "revoke",
      login: "friend",
      confirmed: true,
      revision: initial.revision,
    }).status,
    409,
  );
  roster = await send("rotate", {
    login: "friend",
    confirmed: true,
    revision: roster.revision,
  });
  assert.deepEqual(
    (
      await send("revoke", {
        login: "friend",
        confirmed: true,
        revision: roster.revision,
      })
    ).guests,
    [],
  );
  assert.equal(request({ action: "profile", login: "friend" }).status, 409);
  assert.equal((await send("health")).services.filter, true);
  assert.equal((await send("usage")).usage.available, true);
  assert.deepEqual(
    (await send("filter", { level: "strict", confirmed: true })).filtering
      .presets,
    ["strict"],
  );
  assert.equal((await send("ubuntuCheck")).eligible, true);
  assert.equal(request({ action: "close" }).status, 204);
  assert.equal((await send("status")).state, null);
});

test("a reopened example can confirm OpenVPN for admin and keep each protocol's accounts and DNS", async () => {
  const { send, request, advance, finishInstall } = fixture();
  const inspect = () => send("inspect", { scenario: "fresh", reopen: true });
  assert.deepEqual((await inspect()).installedMethods, ["awg"]);
  const openvpn = { method: "openvpn", login: "admin", additional: true };
  assert.equal(request({ action: "protocolReview", ...openvpn, additional: false }).status, 409);
  const plan = await send("protocolReview", openvpn);
  assert.equal(plan.port, 1194);
  assert.equal((await send("protocolApply", { review: plan.review, confirmed: true })).state, "protocolRunning");
  finishInstall();
  assert.deepEqual((await send("status")).installedMethods, ["awg", "openvpn"]);
  const roster = await send("protocolUsers");
  assert.equal(roster.owner, "admin");
  await send("protocolGrant", { revision: roster.revision, login: "openvpn-guest" });
  await send("protocolFilter", { level: "strict", confirmed: true });
  const ike = { method: "ikev2", login: "ike-owner", additional: true };
  const approval = await send("protocolReview", ike);
  assert.equal(request({ action: "install", login: "other", review: approval.review, confirmed: true }).status, 409);
  await send("install", { login: ike.login, review: approval.review, confirmed: true });
  finishInstall();
  assert.deepEqual((await send("status")).installedMethods, ["awg", "openvpn", "ikev2"]);
  assert.deepEqual((await send("filter")).filtering.presets, ["standard"]);
  await send("filter", { level: "strong", confirmed: true });
  assert.equal(request({ action: "removeReview", replacementMethod: "awg" }).status, 409);
  const removal = await send("removeReview");
  await send("protocolSelect", { method: "openvpn" });
  assert.equal(request({ action: "removeApply", review: removal.review, confirmation: "DELETE VPN" }).status, 409);
  assert.equal(request({ action: "close" }).status, 204);
  assert.equal((await send("status")).state, null);
  assert.deepEqual((await inspect()).installedMethods, ["awg", "openvpn", "ikev2"]);
  assert.deepEqual((await send("protocolUsers")).users, ["admin", "openvpn-guest"]);
  const selected = await send("removeReview");
  await send("removeApply", { review: selected.review, confirmation: "DELETE VPN" });
  advance(1800);
  assert.deepEqual((await send("status")).installedMethods, ["awg", "ikev2"]);
  assert.deepEqual((await send("protocolUsers")).users, ["demo-owner", "family"]);
  assert.deepEqual((await send("protocolFilter")).filtering.presets, ["strict"]);
  await send("protocolSelect", { method: "ikev2" });
  assert.deepEqual((await send("guests")).users, ["ike-owner"]);
  assert.deepEqual((await send("filter")).filtering.presets, ["strong"]);
});

test("a new IKEv2 example accepts OpenVPN alongside it and removal preserves IKEv2", async () => {
  const { send, request, advance, finishInstall } = fixture();
  await send("inspect", { scenario: "fresh" });
  await send("install", { login: "ike-owner", confirmed: true });
  finishInstall();
  await send("status");
  await send("filter", { level: "strict", confirmed: true });
  const { review } = await send("protocolReview", { method: "openvpn", login: "admin", additional: true });
  await send("protocolApply", { review, confirmed: true });
  finishInstall();
  assert.deepEqual((await send("status")).installedMethods, ["ikev2", "openvpn"]);
  assert.deepEqual((await send("protocolFilter")).filtering.presets, ["standard"]);
  assert.equal(request({ action: "protocolApply", review, confirmed: true }).status, 409);
  assert.deepEqual(await send("protocolProfile", { login: "admin" }), { method: "openvpn", login: "admin" });
  const removal = await send("removeReview");
  await send("removeApply", { review: removal.review, confirmation: "DELETE VPN" });
  advance(1800);
  assert.deepEqual((await send("status")).installedMethods, ["ikev2"]);
  assert.deepEqual((await send("guests")).users, ["ike-owner"]);
  assert.deepEqual((await send("filter")).filtering.presets, ["strict"]);
});

test("sample replacement preserves the chosen method across reopen and requires a new install review", async () => {
  const { send, request, advance, finishInstall } = fixture();
  const inspect = () => send("inspect", { scenario: "fresh", reopen: true });
  await inspect();
  const { review } = await send("removeReview", { replacementMethod: "ikev2" });
  assert.equal(request({ action: "removeApply", review, confirmation: "" }).status, 409);
  await send("removeApply", { review, confirmation: "DELETE VPN" });
  advance(1800);
  assert.equal((await send("status")).replacementMethod, "ikev2");
  request({ action: "close" });
  assert.equal((await inspect()).state, "removed");
  assert.equal(request({ action: "install", confirmed: true, login: "new-owner" }).status, 409);
  const reinstall = await send("protocolReview", { method: "ikev2", login: "new-owner" });
  await send("install", { login: "new-owner", confirmed: true, review: reinstall.review });
  finishInstall();
  assert.deepEqual((await send("status")).installedMethods, ["ikev2"]);
  assert.deepEqual((await send("guests")).users, ["new-owner"]);
  const fresh = await send("inspect", { scenario: "fresh", reopen: false });
  assert.deepEqual(fresh.installedMethods, []);
  assert.equal(fresh.state, "ready");
});

test("practice downloads follow the native configuration shapes without keys", () => {
  assert.equal(JSON.parse(practiceProfile("ikev2", "owner")).type, "ikev2-eap");
  assert.match(
    practiceProfile("awg", "owner"),
    /\[Peer\]\nEndpoint = 192\.0\.2\.10:51820/,
  );
  assert.match(
    practiceProfile("openvpn", "owner"),
    /client\ndev tun\nproto tcp-client/,
  );
  assert.match(practiceProfile("xhttp", "owner"), /# vless:\/\/<client-id>/);
  for (const method of [
    "hysteria2",
    "outline",
    "shadowsocks",
    "trusttunnel",
    "naive",
  ]) {
    const profile = JSON.parse(practiceProfile(method, "owner"));
    assert.equal(profile.protocol, method);
    assert.equal(profile.password, undefined);
    assert.equal(profile.certificate, undefined);
  }
});

test("sample administrator reviews stay with the enrolled method, and sample invitations cannot sign in", async () => {
  const { request, send, advance, finishInstall } = fixture();
  const inspect = () => send("inspect", { scenario: "fresh", reopen: true });
  const inventory = async () => cleanAdministrationInventory(await send("administrationInventory"));
  const issue = revision => send("administrationInviteReview", { revision, name: "Example viewer", role: "viewer" });
  await inspect();
  let roster = await inventory();
  const [device] = roster.entries;
  assert.equal(cleanScopedAdministration(await send("administrationStatus")).roles[2].devices, 1);
  const role = { kind: "device", id: device.id, role: "user_manager", revision: roster.revision };
  assert.equal(request({ action: "administrationRoleReview", ...role, role: "owner" }).status, 409);
  const change = await send("administrationRoleReview", role);
  assert.equal(request({ action: "administrationRevokeApply", review: change.review, confirmed: true }).status, 409);
  assert.equal((await send("administrationRoleApply", { review: change.review, confirmed: true })).state, "updated");
  roster = await inventory();
  assert.equal(roster.entries[0].role, "user_manager");
  const expired = await issue(roster.revision);
  advance(120001);
  assert.equal(request({ action: "administrationInviteApply", review: expired.review, confirmed: true }).status, 409);
  const fresh = await issue(roster.revision);
  const approval = { review: fresh.review, confirmed: true };
  const { invitation } = await send("administrationInviteApply", approval);
  assert.deepEqual(invitation, { purpose: "rookstride.demo.administrator", redeemable: false, method: "awg", name: "Example viewer", role: "viewer" });
  assert.equal(readAdminInvitation(invitation), null);
  assert.equal(request({ action: "administrationInviteApply", ...approval }).status, 409);
  roster = await inventory();
  const unused = roster.entries.find(entry => entry.kind === "invitation");
  const cancel = await send("administrationRevokeReview", { kind: unused.kind, id: unused.id, revision: roster.revision });
  await send("administrationRevokeApply", { review: cancel.review, confirmed: true });

  roster = await inventory();
  const revoke = { kind: "device", id: device.id, revision: roster.revision };
  const stale = await send("administrationRevokeReview", revoke);
  const add = await send("protocolReview", { method: "openvpn", login: "owner", additional: true });
  await send("protocolApply", { review: add.review, confirmed: true });
  finishInstall();
  await send("status");
  assert.equal((await inventory()).state, "unavailable");
  assert.equal(request({ action: "administrationRevokeApply", review: stale.review, confirmed: true }).status, 409);
  await send("protocolSelect", { method: "awg" });
  assert.equal(request({ action: "administrationRevokeApply", review: stale.review, confirmed: true }).status, 409);
  await inventory();
  const confirmed = await send("administrationRevokeReview", revoke);
  await send("administrationRevokeApply", { review: confirmed.review, confirmed: true });
  assert.equal(request({ action: "close" }).status, 204);
  await inspect();
  assert.deepEqual((await inventory()).entries, []);
  const audit = cleanAdministrationAudit(await send("administrationAudit"));
  assert.deepEqual(audit.events.map(event => event.operation), ["devices.revoke", "invitations.revoke", "invitations.create", "grants.update"]);
  assert.deepEqual((await send("protocolUsers")).users, ["demo-owner", "family"]);
});

test("practice reinstall confirms the simulated key before clearing the VPN", async () => {
  const { send, advance, request, finishInstall } = fixture();
  await send("inspect", { scenario: "fresh" });
  await send("install", { login: "owner", confirmed: true });
  finishInstall();
  assert.equal((await send("status")).state, "installed");
  const plan = await send("ubuntuReview", { ubuntu: "26.04" });
  assert.ok(readUbuntuRecovery(plan.recovery));
  assert.equal(
    request({ action: "ubuntuApply", review: plan.review, confirmation: "" })
      .status,
    409,
  );
  assert.equal(
    (
      await send("ubuntuApply", {
        review: plan.review,
        confirmation: ubuntuEraseConfirmation,
      })
    ).state,
    "ubuntuReinstalling",
  );
  assert.equal(
    (await send("ubuntuResume", { recovery: plan.recovery })).state,
    "rebooting",
  );
  advance(2500);
  const completed = await send("ubuntuResume", { recovery: plan.recovery });
  assert.equal(completed.state, "complete");
  assert.equal(completed.server.fingerprint, plan.recovery.fingerprint);
  assert.equal(request({ action: "profile" }).status, 409);
  assert.equal(
    (await send("inspect", { scenario: "fresh" })).os,
    "Ubuntu 26.04 LTS",
  );
});
