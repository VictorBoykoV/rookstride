import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { rootCertificates } from "node:tls";
import { X509Certificate } from "node:crypto";
import test from "node:test";
import { gatewayMessage } from "../src/lib/gateway-messages.ts";
import { encryptOwnerWorkspace, encryptPairRecord, encryptServerRecord, isEncryptedPairRecord, isEncryptedServerRecord, mergeOwnerWorkspace,
  unlockOwnerWorkspace, unlockPairRecord, unlockServerRecord, updateSavedSshPassword } from "../src/lib/browser-record-file.ts";
import { bundleProfileKey, deviceExport, ikev2ProfileWithPassword, packConnectionBundle } from "../src/lib/connection-bundle.ts";
import {
  profileDownloadFilename,
  readServerRecord,
  readUbuntuRecovery,
  serverDownloadFilename,
  singleProtocolCatalog,
  ubuntuEraseConfirmation,
} from "../src/lib/gateway-input.mjs";
import { handleGateway } from "../src/lib/gateway-http.mjs";
import {
  createGatewayService,
  publicDestination,
} from "../src/lib/gateway-service.mjs";
import { createHostedUbuntu, hostedServerMatches } from "../src/lib/hosted-ubuntu.mjs";

const target = "192.0.2.10"; // Transport replaced; this address is refused by the real API.

test("portable owner workspace carries independent Single and Double VPNs", async () => {
  const server = (address) => ({ version: 1, address, sshPort: 22, fingerprint: "SHA256:" + "A".repeat(43) });
  const passphrase = "fixture workspace 🔐";
  const single = { label: "Home", entry: { server: server("192.0.2.2") } };
  const pair = { label: "Office", entry: { server: server("192.0.2.3"), password: "fixture ssh login" },
    exit: { server: { ...server("198.51.100.2"), sshPort: 2222, sshUser: "operator" } } };
  const sealed = JSON.parse(await encryptOwnerWorkspace([single, pair], passphrase));
  assert.equal(sealed.format, "rookstride.owner-access.v1");
  assert.deepEqual(await unlockOwnerWorkspace(sealed, passphrase), [single, pair]);
  assert.deepEqual(mergeOwnerWorkspace([single], [pair]), [single, pair]);
  assert.deepEqual(mergeOwnerWorkspace([pair], [{ ...pair, entry: { server: { ...pair.entry.server, sshUser: "root" } } }]), [pair]);
  assert.equal(mergeOwnerWorkspace([single], [{ ...single, entry: { server: { ...single.entry.server, fingerprint: "SHA256:" + "B".repeat(43) } } }]), undefined);
  assert.equal(mergeOwnerWorkspace([pair], [{ ...single, entry: pair.exit }]), undefined);
  await assert.rejects(unlockOwnerWorkspace(sealed, "fixture wrong passphrase"));
  await assert.rejects(encryptOwnerWorkspace([single, { ...pair, exit: single.entry }], passphrase), /duplicate/);
  await assert.rejects(encryptOwnerWorkspace([pair], pair.entry.password), /separate/);
});

test("a browser bundle combines ordinary users from independent servers", () => {
  const address = "192.0.2.20";
  const ike = { address, login: "alex", format: "ikev2", name: "rookstride-alex.sswan",
    content: JSON.stringify({ type: "ikev2-eap", remote: { addr: address }, local: { eap_id: "alex" } }) };
  const other = { ...ike, address: "198.51.100.18", format: "awg", name: "rookstride-alex.conf", content: "fixture profile" };
  assert.throws(() => packConnectionBundle([ike, other], new Map()), /existing VPN password/);
  const password = "fixture vpn password";
  const file = JSON.parse(packConnectionBundle([ike, other], new Map([[bundleProfileKey(ike), password]])));
  assert.equal(file.kind, "rookstride-connections");
  assert.equal(file.connections.length, 2);
  assert.equal(JSON.parse(file.connections[0].content).local.shared_secret, password);
  assert.equal(file.connections[1].content, other.content);
  assert.equal(Object.hasOwn(file.connections[0], "login"), false);
  assert.deepEqual(JSON.parse(ikev2ProfileWithPassword(ike.content, ike.login, ike.address, password)), {
    type: "ikev2-eap", remote: { addr: address }, local: { eap_id: "alex", shared_secret: password },
  });
  assert.throws(() => ikev2ProfileWithPassword(ike.content, "different-user", ike.address, password), /does not match/);
});

test("browser download names distinguish servers, profiles and protected records", () => {
  const address = "192.0.2.10";
  const login = "team_member";
  assert.equal(profileDownloadFilename({ address, login, method: "xray" }),
    "rookstride-192.0.2.10-vless-reality-team_member.txt");
  assert.notEqual(profileDownloadFilename({ address, login, method: "awg", generation: "SHA256:" + "A".repeat(43) }),
    profileDownloadFilename({ address, login, method: "awg", generation: "SHA256:" + "B".repeat(43) }));
  assert.equal(profileDownloadFilename({ address, login, method: "xhttp" }),
    "rookstride-192.0.2.10-vless-xhttp-team_member.txt");
  const awg = profileDownloadFilename({ address, login, method: "awg", exitMethod: "openvpn", label: "../ Team\u0000 West!" });
  assert.match(awg, /^team_m-[a-f0-9]{8}\.conf$/);
  assert.notEqual(awg, profileDownloadFilename({ address, login, method: "awg" }));
  assert.notEqual(awg, profileDownloadFilename({ address, login: login + "2", method: "awg", exitMethod: "openvpn" }));
  assert.equal(serverDownloadFilename({ address, sshPort: 2222, role: "entry", label: "Команда" }),
    "rookstride-команда-entry-192.0.2.10-ssh-2222-server.json");
  assert.equal(serverDownloadFilename({ address, sshPort: 2222, role: "entry", encrypted: true }),
    "rookstride-entry-server-encrypted.json");
});

const pin = "SHA256:" + Buffer.alloc(32).toString("base64").replace(/=+$/, "");
const inspect = {
  action: "inspect",
  address: target,
  sshPort: 22,
  password: "test-only",
  fingerprint: pin,
};
const install = {
  action: "install",
  login: "owner",
  vpnPassword: "sample.only.for.tests",
  confirmed: true,
};
const wait = () => new Promise((resolve) => setImmediate(resolve));

test("encrypted browser records preserve the SSH password and pin without exposing either in the file", async () => {
  const server = { version: 2, address: target, sshPort: 2222, fingerprint: pin, keyType: "ecdsa-sha2-nistp256" };
  const password = "fixture-only+root 🔒";
  const passphrase = "sample record passphrase for fixture";
  const encrypted = await encryptServerRecord(server, password, passphrase);
  assert(!encrypted.includes(password));
  assert(!encrypted.includes(server.address));
  assert(!encrypted.includes(server.fingerprint));
  assert(!encrypted.includes(passphrase));
  const file = JSON.parse(encrypted);
  assert(isEncryptedServerRecord(file));
  assert.equal(readServerRecord(file), null);
  assert.deepEqual(await unlockServerRecord(file, passphrase), { server, password });
  await assert.rejects(unlockServerRecord(file, "invalid record passphrase"));
  await assert.rejects(unlockServerRecord({ ...file, data: `${file.data[0] === "A" ? "B" : "A"}${file.data.slice(1)}` }, passphrase));
  await assert.rejects(encryptServerRecord(server, password, password));
  await assert.rejects(encryptServerRecord(server, "a".repeat(513), passphrase));
  assert.deepEqual(readServerRecord({ version: 1, address: target, sshPort: 22, fingerprint: pin }),
    { version: 1, address: target, sshPort: 22, fingerprint: pin });
});

test("one encrypted Double VPN owner file retains both exact SSH records", async () => {
  const entry = { server: { version: 1, address: target, sshPort: 22, fingerprint: pin }, password: "sample entry" };
  const exit = { server: { version: 2, address: "198.51.100.10", sshPort: 2222, fingerprint: pin,
    keyType: "ecdsa-sha2-nistp256", sshUser: "example-admin" }, password: "sample exit 🔒" };
  const passphrase = "sample private record 🔐";
  const encrypted = await encryptPairRecord({ entry, exit }, passphrase);
  for (const member of [entry, exit]) {
    assert(!encrypted.includes(member.password));
    assert(!encrypted.includes(member.server.address));
  }
  const file = JSON.parse(encrypted);
  assert(isEncryptedPairRecord(file));
  assert(!isEncryptedServerRecord(file));
  assert.deepEqual(await unlockPairRecord(file, passphrase), { entry, exit });
  await assert.rejects(unlockPairRecord(file, "wrong sample passphrase"));
  await assert.rejects(unlockServerRecord(file, passphrase));
  await assert.rejects(encryptPairRecord({ entry, exit: entry }, passphrase));
  await assert.rejects(encryptPairRecord({ entry, exit: { ...exit, password: passphrase } }, passphrase));
});

test("existing VPN discovery releases its first SSH reservation and sends only an eligible peer and pinned record", async () => {
  const peerAddress = "198.51.100.10";
  let active = 0;
  let reply;
  const app = createGatewayService(() => ({
    async request(input) {
      assert.equal(input.detectPair, true);
      return reply;
    },
    stop() {},
  }), (ip) => [target, peerAddress].includes(ip), {
    betaSession: true,
    reserveTargets() {
      active++;
      return () => active--;
    },
    pairFactory: () => ({ handles: (action) => action === "pairAdopt", active: () => false }),
  });
  const request = { ...inspect, detectPair: true };
  for (const role of ["entry", "exit"]) {
    reply = { state: "pairDetected", role, peerAddress };
    assert.deepEqual(await app.post(request), { ...reply, connection: { version: 1, address: target, sshPort: 22, fingerprint: pin } });
    assert.equal(active, 0);
  }
  for (const invalid of [{ peerAddress: "127.0.0.1" }, { peerAddress: target }, { role: "unknown" }, { password: "fixture" }]) {
    reply = { state: "pairDetected", role: "entry", peerAddress, ...invalid };
    await assert.rejects(app.post(request), { messageKey: "inspectionUnavailable" });
    assert.equal(active, 0);
  }
  reply = { state: "protocolInstalled", method: "awg", port: 51820, installedMethods: ["awg", "xhttp"], os: "Ubuntu 24.04" };
  const standalone = await app.post(request);
  assert.deepEqual(standalone.installedMethods, ["awg", "xhttp"]);
  assert.equal(typeof standalone.session, "string");
  await app.post({ action: "close" }, standalone.session);
  assert.equal(active, 0);
});

test("route preserves a safe gateway error from a long-lived service after code reload", async () => {
  const { GatewayError } =
    await import("../src/lib/gateway-service.mjs?new-module");
  const response = await handleGateway(
    new Request("http://localhost:3100/api/gateway"),
    {
      get() {
        throw new GatewayError(409, "rosterChanged");
      },
    },
  );
  assert.equal(response.status, 409);
  assert.equal((await response.json()).messageKey, "rosterChanged");
});
function harness(answer, options) {
  const calls = [];
  let stopped = 0;
  const app = createGatewayService(
    () => ({
      async request(input) {
        calls.push(input.action);
        return await answer(input);
      },
      stop() {
        stopped++;
      },
    }),
    (ip) => ip === target,
    options,
  );
  return { app, calls, stopped: () => stopped };
}

test("only an explicit named owner export returns the selected VPN password", async () => {
  const cert = new X509Certificate(rootCertificates[0]).raw.toString("base64");
  const password = "selected current password";
  const profile = { type: "ikev2-eap", uuid: "20000000-0000-0000-0000-000000000001",
    remote: { addr: target, id: target, cert }, local: { eap_id: "guest", shared_secret: password } };
  const { app } = harness(({ action }) => action === "inspect" ? { state: "installed" } : { profile });
  const { session } = await app.post(inspect);
  const selected = { action: "profile", login: "guest", includeVpnPassword: true };
  for (const req of [{ action: "profile", includeVpnPassword: true }, { ...selected, login: ["guest"] },
    { ...selected, action: "guests" }, { ...selected, includeVpnPassword: false }])
    await assert.rejects(app.post(req, session), { status: 400 });
  await assert.rejects(app.post(selected, "unrelated"), { status: 401 });
  await assert.rejects(app.post({ ...selected, login: "another" }, session), { messageKey: "invalidProfile" });
  assert.deepEqual((await app.post({ action: "profile", login: "guest" }, session)).profile.local, { eap_id: "guest" });
  const account = { content: JSON.stringify((await app.post(selected, session)).profile),
    address: target, login: "guest", format: "ikev2", name: "rookstride-guest.sswan" };
  const file = deviceExport(account, account.name, "managed");
  assert.deepEqual(JSON.parse(file.content).local, profile.local);
  assert.equal(file.filename, "rookstride-guest-with-password.sswan");
  assert.equal(deviceExport(account, account.name, "text").filename, "rookstride-guest.txt");
  assert.equal(deviceExport(account, account.name, "copy").content, account.content);
  delete profile.local.shared_secret;
  const bare = { ...account, content: JSON.stringify((await app.post(selected, session)).profile) };
  assert.equal(deviceExport(bare, bare.name, "managed"), undefined);
  assert.equal(JSON.parse(deviceExport(bare, bare.name, "native", "entered manually").content).local.shared_secret, "entered manually");
  profile.remote.addr = "203.0.113.12";
  await assert.rejects(app.post(selected, session), { messageKey: "invalidProfile" });
  await app.post({ action: "close" }, session);
});

test("beta install runs past idle time and starts a fresh access window at completion", async (t) => {
  const minute = 60_000;
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const running = Promise.withResolvers();
  const { app, calls, stopped } = harness(({ action }) => {
    if (action === "inspect") return { state: "ready", os: "Ubuntu 24.04" };
    if (action === "install") return running.promise;
    if (action === "guests") return { owner: "owner", guests: [], revision: "a".repeat(64) };
    assert.fail(`Unexpected fixture action: ${action}`);
  }, { betaSession: true });
  const { session } = await app.post(inspect);
  assert.equal(app.hasSession("foreign"), false);
  assert.deepEqual(app.operationTargets("foreign", "install"), []);
  assert.deepEqual(app.operationTargets(session, "install"), [target]);
  assert.equal((await app.post(install, session)).state, "running");
  const completion = app.operation("install", session);
  assert.ok(completion);
  assert.equal(app.operation("install", "foreign"), undefined);
  t.mock.timers.tick(31 * minute);
  assert.equal(app.get(session).state, "running");
  assert.equal(stopped(), 0);
  await app.post(install, session);
  assert.equal(calls.filter((action) => action === "install").length, 1);
  running.resolve({ state: "installed" });
  assert.equal((await completion).state, "installed");
  t.mock.timers.tick(20 * minute);
  assert.deepEqual((await app.post({ action: "guests" }, session)).guests, []);
  t.mock.timers.tick(29 * minute);
  assert.equal(app.get(session).state, "installed");
  t.mock.timers.tick(minute);
  assert.equal(app.hasSession(session), false);
  assert.equal(app.active(), false);
  assert.throws(() => app.get(session), { messageKey: "sessionEnded" });
});

test("a queued beta IKEv2 approval expires independently of the gateway session", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const { app, calls } = harness(() => ({ state: "ready", os: "Ubuntu 24.04" }), { betaSession: true });
  const { session } = await app.post(inspect);
  t.mock.timers.tick(5 * 60_000);
  assert.equal(app.hasSession(session), true);
  await assert.rejects(app.post(install, session), { messageKey: "setupReviewExpired" });
  assert.deepEqual(calls, ["inspect"]);
  await app.post({ action: "close" }, session);
});

test("beta native install verifies the detached job without browser polling", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const job = "a".repeat(32);
  const events = [];
  const phases = [];
  let polls = 0;
  const { app, calls } = harness(({ action }) => {
    if (action === "inspect") return { state: "ready", os: "Ubuntu 24.04" };
    if (action === "protocolReview") return { port: 443 };
    if (action === "protocolApply") return { state: "protocolRunning", method: "xray", job };
    if (action === "protocolStatus") {
      if (++polls === 1) return { state: "protocolRunning", method: "xray", job, installStage: 4 };
      return { state: "protocolInstalled", method: "xray", port: 443, job };
    }
    assert.fail(`Unexpected fixture action: ${action}`);
  }, {
    betaSession: true, onDeploymentVerified: (event) => events.push(event),
    recordOperationPhase: (...sample) => phases.push(sample),
  });
  const { session } = await app.post(inspect);
  const { review } = await app.post({ action: "protocolReview", login: "owner" }, session);
  const apply = { action: "protocolApply", review, confirmed: true };
  assert.equal((await app.post(apply, session)).state, "protocolRunning");
  const completion = app.operation("protocolApply", session);
  assert.equal((await app.post({ action: "protocolStatus" }, session)).state, "protocolRunning");
  assert.ok(!calls.includes("protocolStatus"));
  t.mock.timers.tick(10_000);
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal((await app.post({ action: "protocolStatus" }, session)).installStage, 4);
  t.mock.timers.tick(10_000);
  assert.equal((await completion).state, "protocolInstalled");
  assert.equal((await app.post(apply, session)).installStage, undefined);
  assert.deepEqual(calls, ["inspect", "protocolReview", "protocolApply", "protocolStatus", "protocolStatus"]);
  assert.equal(events.length, 1);
  assert.deepEqual(phases, [["verification", 0, "completed", "single"]]);
  await app.post({ action: "close" }, session);
});

test("beta restart inspection reattaches to an owned native job without repeating or recounting it", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const job = "c".repeat(32);
  const events = [];
  const { app, calls } = harness(({ action }) => {
    if (action === "inspect") return { state: "protocolRunning", os: "Ubuntu 24.04", method: "xray", job };
    if (action === "protocolStatus") return { state: "protocolInstalled", method: "xray", port: 443, job };
    assert.fail(`Unexpected fixture action: ${action}`);
  }, { betaSession: true, onDeploymentVerified: (event) => events.push(event) });
  const { session, state } = await app.post(inspect);
  assert.equal(state, "protocolRunning");
  const completion = app.operation("inspect", session);
  assert.ok(completion);
  t.mock.timers.tick(10_000);
  assert.equal((await completion).state, "protocolInstalled");
  assert.deepEqual(calls, ["inspect", "protocolStatus"]);
  assert.equal(events.length, 0);
  await app.post({ action: "close" }, session);
});

test("a BIOS-only Ubuntu rollout checks EFI before creating an erase review", async () => {
  const { app, calls } = harness(({ action }) => {
    if (action === "inspect") return { state: "ready", os: "Ubuntu 24.04" };
    if (action === "ubuntuCheck") return { eligible: true, boot: "EFI", diskBytes: 8 * 1024 ** 3 };
    assert.fail(`Unexpected fixture action: ${action}`);
  }, { betaSession: true, ubuntuReinstall: true, ubuntuBootMode: "BIOS" });
  const { session } = await app.post(inspect);
  await assert.rejects(app.post({ action: "ubuntuReview", ubuntu: "24.04" }, session),
    { messageKey: "ubuntuBootNotEnabled" });
  assert.deepEqual(calls, ["inspect", "ubuntuCheck"]);
  await app.post({ action: "close" }, session);
});

test("beta Ubuntu apply reconciles against the planned pin after a lost reply", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const future = "SHA256:" + Buffer.alloc(32, 2).toString("base64").replace(/=+$/, "");
  const job = "f".repeat(32);
  let recovery;
  const { app, calls } = harness((input) => {
    if (input.action === "inspect") return { state: "ready", os: "Ubuntu 24.04" };
    if (input.action === "ubuntuReview")
      return { ubuntu: "26.04", job, fingerprint: future, token: "c".repeat(64), boot: "EFI", diskBytes: 8 * 1024 ** 3 };
    if (input.action === "ubuntuApply") throw new Error("lost before SSH reply");
    assert.deepEqual(input, { ...recovery, action: "ubuntuResume", password: inspect.password });
    return { state: "complete" };
  }, { betaSession: true, ubuntuReinstall: true });
  const { session } = await app.post(inspect);
  const reviewed = await app.post({ action: "ubuntuReview", ubuntu: "26.04" }, session);
  recovery = reviewed.recovery;
  const apply = { action: "ubuntuApply", review: reviewed.review, confirmation: ubuntuEraseConfirmation };
  assert.equal((await app.post(apply, session)).state, "ubuntuReinstalling");
  const completion = app.operation("ubuntuApply", session);
  assert.ok(completion);
  await wait();
  t.mock.timers.tick(15_000);
  const result = await completion;
  assert.equal(result.state, "complete");
  assert.equal(result.server.fingerprint, future);
  t.mock.timers.tick(20 * 60_000);
  const owned = await app.post({ action: "ubuntuRecovery" }, session);
  assert.deepEqual(owned, { recovery: null, server: result.server, result });
  assert.deepEqual(await app.post({ action: "ubuntuRecovery" }), { recovery: null, server: null });
  assert.deepEqual(calls, ["inspect", "ubuntuReview", "ubuntuApply", "ubuntuResume"]);
  await app.post({ action: "close" }, session);
});

test("only a rejected pinned sign-in is classified as a beta authentication failure", async () => {
  for (const [error, messageKey] of [
    ["authentication", "sshAuthenticationRejected"],
    ["pin", "identityMismatch"],
    ["connection", "inspectionUnavailable"],
  ]) {
    const { app, stopped } = harness(() => { throw new Error(error); }, { betaSession: true });
    await assert.rejects(app.post(inspect), { messageKey });
    assert.equal(app.active(), false);
    assert.equal(stopped(), 1);
  }
});

test("VPN removal binds the current review to its session and applies it at most once", async () => {
  const remoteToken = "a".repeat(64);
  let finish;
  const { app, calls } = harness((input) => {
    if (input.action === "inspect")
      return { state: "installed", os: "Ubuntu 24.04" };
    if (input.action === "removeReview") return { token: remoteToken };
    assert.deepEqual(input, {
      action: "removeApply",
      token: remoteToken,
      confirmation: "DELETE VPN",
    });
    return new Promise((resolve) => {
      finish = resolve;
    });
  });
  const { session } = await app.post(inspect);
  const first = await app.post({ action: "removeReview" }, session);
  const plan = await app.post({ action: "removeReview" }, session);
  assert.deepEqual(Object.keys(plan), ["review"]);
  assert.notEqual(plan.review, remoteToken);
  const apply = {
    action: "removeApply",
    review: plan.review,
    confirmation: "DELETE VPN",
  };
  await assert.rejects(app.post({ ...apply, review: first.review }, session), {
    messageKey: "removalReviewRequired",
  });
  await assert.rejects(
    app.post({ ...apply, confirmation: "DELETE" }, session),
    { messageKey: "invalidMaintenanceDetails" },
  );
  await assert.rejects(app.post(apply, "another-session"), {
    messageKey: "sessionEnded",
  });
  assert.equal((await app.post(apply, session)).state, "removing");
  assert.equal((await app.post(apply, session)).state, "removing");
  await assert.rejects(app.post({ action: "close" }, session), {
    messageKey: "operationBusy",
  });
  finish({ state: "removed" });
  await wait();
  assert.equal(app.get(session).state, "removed");
  assert.equal((await app.post(apply, session)).state, "removed");
  assert.equal(calls.filter((action) => action === "removeApply").length, 1);
  await app.post({ action: "close" }, session);
});

test("an explicit IKE ownership refusal returns 409 and invalidates the previous removal review", async () => {
  const ownership = { state: "conflict", reason: "separate-removal-ownership" };
  const remoteToken = "a".repeat(64);
  let result = { token: remoteToken };
  const { app, calls } = harness(({ action }) => {
    if (action === "inspect") return { state: "installed", os: "Ubuntu 24.04" };
    if (result instanceof Error) throw result;
    return result;
  });
  const { session } = await app.post(inspect);
  const { review } = await app.post({ action: "removeReview" }, session);
  async function request(action) {
    return handleGateway(new Request("http://localhost/gateway", {
      method: "POST", headers: { authorization: `Bearer ${session}`, "Content-Type": "application/json" },
      body: JSON.stringify({ action }),
    }), app);
  }
  result = ownership;
  const blocked = await request("removeReview");
  assert.equal(blocked.status, 409);
  assert.deepEqual(await blocked.json(), { messageKey: "ikeRemovalOwnershipConflict",
    message: "This server has separately managed VPN components. Check its Double VPN, Android management or certificate setup before removing IKEv2." });
  await assert.rejects(app.post({ action: "removeApply", review, confirmation: "DELETE VPN" }, session),
    { status: 409, messageKey: "removalReviewRequired" });
  assert.ok(!calls.includes("removeApply"));
  const wrongAction = await request("ubuntuCheck");
  assert.equal(wrongAction.status, 502);
  for (result of [null, { state: "conflict", reason: "other" }, { ...ownership, token: remoteToken },
      { state: "failed", token: remoteToken }, new Error("private transport diagnostic")]) {
    const unknown = await request("removeReview");
    assert.equal(unknown.status, 502);
    const body = await unknown.json();
    assert.deepEqual(Object.keys(body).sort(), ["message", "messageKey"]);
    assert.equal(body.messageKey, "maintenanceResultUnknown");
    assert.doesNotMatch(body.message, /private transport diagnostic/);
  }
  assert.equal(app.get(session).state, "installed");
  await app.post({ action: "close" }, session);
});

test("Ubuntu compatibility returns only a bounded safety result", async () => {
  const { app, calls } = harness(({ action }) =>
    action === "inspect"
      ? { state: "removed", os: "Ubuntu 26.04" }
      : {
          eligible: true,
          diskBytes: 16 * 1024 ** 3,
          boot: "EFI",
          diskId: "private",
        },
  );
  const { session } = await app.post(inspect);
  const check = await app.post({ action: "ubuntuCheck" }, session);
  assert.deepEqual(check, {
    eligible: true,
    diskBytes: 16 * 1024 ** 3,
    boot: "EFI",
  });
  assert.deepEqual(calls, ["inspect", "ubuntuCheck"]);
  await app.post({ action: "close" }, session);
});

test("Ubuntu erase preserves the reviewed replacement key and never repeats a lost apply", async () => {
  const future = "SHA256:" + Buffer.alloc(32, 2).toString("base64").replace(/=+$/, "");
  const job = "f".repeat(32);
  const planToken = "c".repeat(64);
  const { app, calls } = harness(async (input) => {
    if (input.action === "inspect") return { state: "occupied", os: "Ubuntu 24.04" };
    if (input.action === "ubuntuReview") {
      assert.equal(input.ubuntu, "26.04");
      return { ubuntu: input.ubuntu, token: planToken, job, fingerprint: future, boot: "EFI", diskBytes: 8 * 1024 ** 3, privateDiskId: "fixture" };
    }
    if (input.action === "ubuntuApply") {
      assert.deepEqual(input, {
        action: "ubuntuApply",
        job,
        fingerprint: future,
        token: planToken,
        confirmation: ubuntuEraseConfirmation,
      });
      throw new Error("SSH disconnected before the apply reply");
    }
    throw new Error("unexpected");
  }, { ubuntuReinstall: true });
  const { session } = await app.post(inspect);
  const review = await app.post({ action: "ubuntuReview", ubuntu: "26.04" }, session);
  assert.deepEqual(Object.keys(review), ["review", "recovery", "diskBytes", "boot"]);
  assert.deepEqual(readUbuntuRecovery(review.recovery), review.recovery);
  assert.equal(review.recovery.server.fingerprint, pin);
  assert.equal(review.recovery.fingerprint, future);
  assert.ok(!JSON.stringify(review).includes(planToken));
  const apply = { action: "ubuntuApply", review: review.review, confirmation: ubuntuEraseConfirmation };
  await assert.rejects(app.post({ ...apply, confirmation: "DELETE VPN" }, session), { messageKey: "invalidUbuntuReinstall" });
  await assert.rejects(app.post({ ...apply, review: "stale" }, session), { messageKey: "ubuntuReviewExpired" });
  await assert.rejects(app.post(apply, "another-session"), { messageKey: "sessionEnded" });
  assert.equal((await app.post(apply, session)).state, "ubuntuReinstalling");
  await wait();
  assert.equal((await app.post(apply, session)).state, "ubuntuReinstalling");
  await assert.rejects(app.post({ action: "close" }, session), { messageKey: "ubuntuReinstalling" });
  assert.equal(calls.filter((action) => action === "ubuntuApply").length, 1);

  let state = "keyMismatch";
  const recoveredApp = harness(async (input) => {
    if (input.action === "ubuntuResume") {
      const { action, password, ...recovery } = input;
      assert.equal(password, inspect.password);
      assert.deepEqual(recovery, review.recovery);
      return { state };
    }
    assert.equal(input.keyType, "ecdsa-sha2-nistp256");
    return { state: "ready", os: "Ubuntu 26.04" };
  }, { ubuntuReinstall: true });
  const resume = { action: "ubuntuResume", recovery: review.recovery, password: inspect.password };
  assert.deepEqual(await recoveredApp.app.post(resume), { state });
  state = "unverified";
  assert.deepEqual(await recoveredApp.app.post(resume), { state });
  state = "complete";
  const verified = await recoveredApp.app.post(resume);
  assert.deepEqual(verified, {
    state: "complete",
    ubuntu: "26.04",
    server: { version: 2, address: target, sshPort: 22, fingerprint: future, keyType: "ecdsa-sha2-nistp256" },
  });
  assert.deepEqual(readServerRecord(verified.server), verified.server);
  const { session: replacement, connection } = await recoveredApp.app.post({
    ...inspect,
    fingerprint: verified.server.fingerprint,
    keyType: verified.server.keyType,
  });
  assert.deepEqual(connection, verified.server);
  await recoveredApp.app.post({ action: "close" }, replacement);
});

test("hosted configuration cannot review an erase or select the recovery key algorithm", async () => {
  const { app, calls } = harness(() => ({ state: "installed", os: "Ubuntu 24.04" }));
  const { session } = await app.post(inspect);
  await assert.rejects(app.post({ action: "ubuntuReview", ubuntu: "26.04" }, session), { messageKey: "unknownAction" });
  await assert.rejects(app.post({ ...inspect, keyType: "ecdsa-sha2-nistp256" }), { messageKey: "invalidServerDetails" });
  assert.deepEqual(calls, ["inspect"]);
  await app.post({ action: "close" }, session);
});

test("a configured ECDSA pin works without enabling Ubuntu replacement", async () => {
  const keyType = "ecdsa-sha2-nistp256";
  const { app } = harness((request) => {
    assert.equal(request.keyType, keyType);
    assert.equal(request.fingerprint, pin);
    return { state: "installed", os: "Ubuntu 24.04" };
  }, { allowEcdsa: true });
  const { session } = await app.post({ ...inspect, keyType });
  await assert.rejects(app.post({ action: "ubuntuReview", ubuntu: "26.04" }, session), { messageKey: "unknownAction" });
  await app.post({ action: "close" }, session);
});

test("hosted recovery survives restart, refuses forged jobs, and promotes only the verified replacement", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "rookstride-hosted-recovery-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const initial = { version: 1, address: target, sshPort: 22, fingerprint: pin };
  const fingerprint = "SHA256:" + "B".repeat(43);
  const token = "f".repeat(64);
  const job = "e".repeat(32);
  const reviewRequest = { action: "ubuntuReview", ubuntu: "24.04" };
  let applies = 0;
  let resumes = 0;
  let report = { state: "keyMismatch" };
  function launch() {
    const hostedUbuntu = createHostedUbuntu(directory, initial);
    return createGatewayService(() => ({
      async request(input) {
        if (input.action === "inspect") return { state: "ready", os: "Ubuntu 24.04" };
        if (input.action === "ubuntuReview")
          return { job, fingerprint, ubuntu: input.ubuntu, token, boot: "EFI", diskBytes: 8 * 1024 ** 3 };
        if (input.action === "ubuntuApply") {
          applies++;
          assert.equal(hostedUbuntu.load().pending.job, job);
          throw new Error("Lost SSH acknowledgement");
        }
        assert.equal(input.action, "ubuntuResume");
        resumes++;
        return report;
      },
      stop() {},
    }), (_ip, input) => hostedServerMatches(hostedUbuntu.load().current, input), { hostedUbuntu });
  }
  let app = launch();
  const enter = { action: "ubuntuRecovery" };
  assert.deepEqual(await app.post(enter), { recovery: null, server: null });
  const { session } = await app.post(inspect);
  const { review, recovery } = await app.post(reviewRequest, session);
  const apply = { action: "ubuntuApply", review, confirmation: ubuntuEraseConfirmation };
  await assert.rejects(app.post({ ...apply, confirmation: "DELETE VPN" }, session), { messageKey: "invalidUbuntuReinstall" });
  assert.deepEqual(await app.post(enter), { recovery: null, server: null });
  await app.post(apply, session);
  await app.post(apply, session);
  assert.equal(applies, 1);
  const path = join(directory, "ubuntu-recovery.json");
  assert.equal(statSync(path).mode & 0o777, 0o600);
  const saved = readFileSync(path, "utf8");
  assert.ok(!saved.includes(token) && !saved.includes(inspect.password));

  app = launch();
  assert.deepEqual(await app.post(enter), { recovery, server: null });
  await assert.rejects(app.post(inspect), { messageKey: "ubuntuReinstalling" });
  const resume = { action: "ubuntuResume", recovery, password: inspect.password };
  for (const forged of [
    { ...recovery, fingerprint: "SHA256:" + "C".repeat(43) },
    { ...recovery, job: "0".repeat(32) },
    { ...recovery, server: { ...initial, address: "192.0.2.20" } },
  ]) {
    await assert.rejects(app.post({ ...resume, recovery: forged }), { messageKey: "ubuntuRecoveryChanged" });
  }
  assert.equal(resumes, 0);
  assert.deepEqual(await app.post(resume), { state: "keyMismatch" });
  report = { state: "failed" };
  assert.deepEqual(await app.post(resume), { state: "providerRecovery" });
  assert.deepEqual(await app.post(enter), { recovery, server: null });
  report = { state: "unverified" };
  assert.deepEqual(await app.post(resume), report);
  report = { state: "complete" };
  const verified = await app.post(resume);
  assert.equal(verified.server.fingerprint, fingerprint);
  assert.equal(verified.server.keyType, "ecdsa-sha2-nistp256");
  app = launch();
  assert.deepEqual(await app.post(enter), { recovery: null, server: verified.server });
  assert.deepEqual(await app.post(resume), verified);
  assert.equal(resumes, 4);
  assert.equal(applies, 1);
  await assert.rejects(app.post(inspect), { messageKey: "invalidServerDetails" });
  const fresh = await app.post({ ...inspect, fingerprint, keyType: verified.server.keyType });
  assert.deepEqual(fresh.connection, verified.server);
  await app.post({ action: "close" }, fresh.session);
});

test("hosted recovery releases the original pin after an original-system terminal receipt", (t) => {
  const directory = mkdtempSync(join(tmpdir(), "rookstride-hosted-expired-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const initial = { version: 1, address: target, sshPort: 22, fingerprint: pin };
  const store = createHostedUbuntu(directory, initial);
  const recovery = { job: "d".repeat(32), server: initial, fingerprint: "SHA256:" + "B".repeat(43), ubuntu: "24.04" };
  store.begin(recovery);
  assert.equal(store.finish(recovery, { state: "expired", original: true }), true);
  assert.deepEqual(createHostedUbuntu(directory, initial).load(), {
    current: initial,
    pending: null,
    last: { job: recovery, state: "expired" },
  });
});

test("native gateway DNS, usage and administration use the verified protocol session", async () => {
  const dns = { presets: ["standard"], queries: 12, blocked: 3, protectionEnabled: true };
  const usage = { available: true, kind: "sessions", scope: "daemon", profiles: 2, upload: 100, download: 200 };
  let privateUsage = false;
  const { app, calls } = harness(({ action, enabled, method }) => {
    if (action === "inspect")
      return { state: "protocolInstalled", method: "hysteria2", port: 443, os: "Ubuntu 24.04" };
    if (action === "protocolFilter") return { ...dns, protectionEnabled: enabled ?? true };
    if (action === "protocolUsage")
      return privateUsage ? { ...usage, ip: "fixture" } : usage;
    assert.equal(action, "administrationStatus");
    assert.equal(method, "hysteria2");
    return { state: "notRegistered" };
  }, { scopedAdministration: true });
  const { session } = await app.post(inspect);
  await assert.rejects(app.post({ action: "protocolFilter", enabled: false }, session), { messageKey: "invalidMaintenanceDetails" });
  await assert.rejects(app.post({ action: "administrationStatus", method: "xray" }, session), { messageKey: "invalidMaintenanceDetails" });
  assert.deepEqual(calls, ["inspect"]);
  assert.deepEqual(await app.post({ action: "protocolFilter" }, session), { filtering: dns });
  assert.deepEqual(await app.post({ action: "protocolFilter", enabled: false, confirmed: true }, session), {
    filtering: { ...dns, protectionEnabled: false },
  });
  assert.deepEqual(await app.post({ action: "protocolUsage" }, session), { usage });
  privateUsage = true;
  await assert.rejects(app.post({ action: "protocolUsage" }, session), { messageKey: "maintenanceResultUnknown" });
  assert.deepEqual(await app.post({ action: "administrationStatus" }, session), { state: "notRegistered" });
  await app.post({ action: "close" }, session);

  const hosted = harness(() => ({ state: "protocolInstalled", method: "xray", port: 443, os: "Ubuntu 24.04" }));
  const opened = await hosted.app.post(inspect);
  await assert.rejects(hosted.app.post({ action: "administrationStatus" }, opened.session), { messageKey: "unknownAction" });
  assert.deepEqual(hosted.calls, ["inspect"]);
  await hosted.app.post({ action: "close" }, opened.session);
});

test("XHTTP DNS repair requires explicit confirmation on the selected XHTTP gateway", async () => {
  const dns = { presets: ["standard"], queries: 12, blocked: 3, protectionEnabled: true };
  const { app } = harness((request) => {
    if (request.action === "inspect")
      return { state: "protocolInstalled", method: "xhttp", installedMethods: ["xhttp", "awg"], port: 443, os: "Ubuntu 24.04" };
    if (request.action === "protocolStatus")
      return { state: "protocolInstalled", method: "awg", installedMethods: ["xhttp", "awg"], port: 51820 };
    assert.equal(request.action, "protocolFilter");
    assert.equal(request.method, "xhttp");
    return { ...dns, dnsRepairNeeded: request.repairDns !== true };
  });
  const { session } = await app.post(inspect);
  const repair = { action: "protocolFilter", repairDns: true, confirmed: true };
  assert.deepEqual(await app.post({ action: "protocolFilter" }, session), { filtering: { ...dns, dnsRepairNeeded: true } });
  await assert.rejects(app.post({ ...repair, confirmed: false }, session), { messageKey: "invalidMaintenanceDetails" });
  await assert.rejects(app.post({ ...repair, enabled: false }, session), { messageKey: "invalidMaintenanceDetails" });
  assert.deepEqual(await app.post(repair, session, "xhttp"), { filtering: { ...dns, dnsRepairNeeded: false } });
  await app.post({ action: "protocolSelect", method: "awg" }, session, "xhttp");
  await assert.rejects(app.post(repair, session, "awg"), { messageKey: "invalidMaintenanceDetails" });
  await app.post({ action: "close" }, session);
});

test("native additions retain the existing method and scope management to the selected method", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"] });
  const job = "f".repeat(32);
  let installedMethods = ["awg"];
  let result = "protocolFailed";
  const report = (method) => ({
    state: "protocolInstalled", method, port: method === "awg" ? 51820 : 444,
    installedMethods,
  });
  const { app } = harness((input) => {
    if (input.action === "inspect") return report("awg");
    if (input.action === "protocolReview") {
      assert.deepEqual(input, { action: "protocolReview", method: "xray", login: "admin", additional: true });
      return { port: 444 };
    }
    if (input.action === "protocolApply") {
      assert.deepEqual(input, { action: "protocolApply", method: "xray", login: "admin", additional: true, port: 444 });
      return { state: "protocolRunning", method: "xray", job };
    }
    if (input.action === "protocolStatus") {
      if (input.method === "xray" && !installedMethods.includes("xray")) {
        if (result === "protocolFailed") return { state: result, method: "xray", job, installedMethods };
        installedMethods = ["awg", "xray"];
        return { ...report("xray"), job };
      }
      return report(input.method);
    }
    if (input.action === "protocolUsers") {
      assert.equal(input.method, "awg");
      return { owner: "admin", users: ["admin", "legacy"], revision: "a".repeat(64),
        createdAt: { admin: 1795737600, legacy: 0, unrelated: 1795737600 } };
    }
    if (input.action === "protocolRemoveReview") {
      assert.equal(input.method, "awg");
      return { token: "b".repeat(64) };
    }
    assert.equal(input.action, "protocolRemoveApply");
    assert.equal(input.method, "awg");
    installedMethods = ["xray"];
    return report("xray");
  }, { betaSession: true, availableMethods: ["awg", "xray"] });
  const { session } = await app.post(inspect);
  async function addition() {
    const { review } = await app.post({ action: "protocolReview", method: "xray", login: "admin", additional: true }, session);
    assert.equal((await app.post({ action: "protocolApply", review, confirmed: true }, session)).state, "protocolRunning");
    const completed = app.operation("protocolApply", session);
    t.mock.timers.tick(10000);
    return completed;
  }
  const failed = await addition();
  assert.equal(failed.method, "awg");
  assert.equal(failed.messageKey, "additionalProtocolFailed");
  result = "protocolInstalled";
  assert.equal((await addition()).method, "xray");
  assert.deepEqual(app.get(session).installedMethods, ["awg", "xray"]);
  const select = await app.post({ action: "protocolSelect", method: "awg" }, session, "xray");
  assert.equal(select.method, "awg");
  await assert.rejects(app.post({ action: "protocolUsers" }, session, "xray"), { messageKey: "verifiedSessionRequired" });
  assert.deepEqual(await app.post({ action: "protocolUsers" }, session, "awg"), {
    owner: "admin", users: ["admin", "legacy"], revision: "a".repeat(64), createdAt: { admin: 1795737600 },
  });
  const { review } = await app.post({ action: "removeReview" }, session);
  await app.post({ action: "removeApply", review, confirmation: "DELETE VPN" }, session);
  await app.operation("removeApply", session);
  assert.deepEqual(app.get(session).installedMethods, ["xray"]);
  assert.equal(app.get(session).method, "xray");
  await app.post({ action: "close" }, session);
});

test("browser IKEv2 addition rechecks ownership, selects separate management, and removes only the selected method", async () => {
  let eligible = false;
  let installState = "occupied";
  const native = { state: "protocolInstalled", method: "awg", port: 51820, installedMethods: ["awg"] };
  const ike = { state: "installed", method: "ikev2", installedMethods: ["awg", "ikev2"] };
  const mixedNative = { ...native, installedMethods: ike.installedMethods };
  const { app, calls } = harness((input) => {
    if (input.action === "inspect") return native;
    if (input.action === "ikeCoexistReview") return { eligible };
    if (input.action === "install") {
      assert.deepEqual(input, { action: "install", login: install.login, vpnPassword: install.vpnPassword, additional: true });
      return installState === "installed" ? ike : { state: installState };
    }
    if (input.action === "protocolStatus") return input.method === "ikev2" ? ike : mixedNative;
    if (input.action === "health") return { vpn: true, filter: true, resolver: true, firewall: true };
    if (input.action === "removeReview") return { token: "b".repeat(64) };
    assert.deepEqual(input, { action: "removeApply", token: "b".repeat(64), confirmation: "DELETE VPN" });
    return native;
  }, { betaSession: true });
  const { session, sideBySideIke } = await app.post(inspect);
  assert.equal(sideBySideIke, true);
  const request = { action: "protocolReview", method: "ikev2", login: install.login, additional: true };
  await assert.rejects(app.post(request, session, "awg"), { messageKey: "ikeCoexistUnavailable" });
  eligible = true;
  const first = await app.post(request, session, "awg");
  await assert.rejects(app.post({ ...install, review: first.review, login: "different" }, session, "awg"),
    { messageKey: "protocolReviewRequired" });
  assert.equal((await app.post({ ...install, review: first.review }, session, "awg")).state, "running");
  await app.operation("install", session);
  assert.equal(app.get(session).messageKey, "additionalProtocolFailed");
  assert.equal(app.get(session).method, "awg");
  installState = "installed";
  const retry = await app.post(request, session, "awg");
  await app.post({ ...install, review: retry.review }, session, "awg");
  await app.operation("install", session);
  assert.deepEqual(app.get(session).installedMethods, ["awg", "ikev2"]);
  assert.equal(app.get(session).method, "ikev2");
  assert.equal((await app.post({ action: "health" }, session, "ikev2")).services.filter, true);
  assert.equal((await app.post({ action: "protocolSelect", method: "awg" }, session, "ikev2")).state, "protocolInstalled");
  await assert.rejects(app.post({ action: "health" }, session, "ikev2"), { messageKey: "verifiedSessionRequired" });
  assert.equal((await app.post({ action: "protocolSelect", method: "ikev2" }, session, "awg")).state, "installed");
  const { review } = await app.post({ action: "removeReview" }, session, "ikev2");
  await app.post({ action: "removeApply", review, confirmation: "DELETE VPN" }, session, "ikev2");
  await app.operation("removeApply", session);
  assert.equal(app.get(session).method, "awg");
  assert.deepEqual(app.get(session).installedMethods, ["awg"]);
  assert.equal(calls.filter((action) => action === "install").length, 2);
  await app.post({ action: "close" }, session);
});

test("native install and removal beside IKEv2 keep the original protocol as an available selection", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const ike = { state: "installed", method: "ikev2", installedMethods: ["ikev2"] };
  const job = "d".repeat(32);
  const { app } = harness((input) => {
    if (input.action === "inspect") return { state: "installed" };
    if (input.action === "protocolReview") {
      assert.equal(input.additional, true);
      return { port: 443 };
    }
    if (input.action === "protocolApply") {
      assert.equal(input.additional, true);
      return { state: "protocolRunning", method: "xray", job };
    }
    if (input.action === "protocolStatus") {
      assert.equal(input.method, "xray");
      return { state: "protocolInstalled", method: "xray", job, port: 443, installedMethods: ["xray", "ikev2"] };
    }
    if (input.action === "protocolRemoveReview") return { token: "e".repeat(64) };
    assert.equal(input.action, "protocolRemoveApply");
    assert.equal(input.method, "xray");
    return ike;
  }, { betaSession: true });
  const { session } = await app.post(inspect);
  const { review } = await app.post({ action: "protocolReview", method: "xray", login: "owner", additional: true }, session, "ikev2");
  assert.equal((await app.post({ action: "protocolApply", review, confirmed: true }, session, "ikev2")).state, "protocolRunning");
  const installed = app.operation("protocolApply", session);
  t.mock.timers.tick(10000);
  await installed;
  assert.deepEqual(app.get(session).installedMethods, ["xray", "ikev2"]);
  const removal = await app.post({ action: "removeReview" }, session, "xray");
  await app.post({ action: "removeApply", review: removal.review, confirmation: "DELETE VPN" }, session, "xray");
  await app.operation("removeApply", session);
  assert.equal(app.get(session).method, "ikev2");
  assert.equal(app.get(session).state, "installed");
  await app.post({ action: "close" }, session);
});

test("account usage requires the browser VPS session and leaves aggregate responses unchanged", async () => {
  const totals = { available: true, kind: "traffic", scope: "daemon", profiles: null, upload: 10, download: 20 };
  const accounts = [{ login: "admin", upload: 10, download: 20 }];
  let bad = false;
  const { app } = harness(({ action, byAccount }) => {
    if (action === "inspect") return { state: "protocolInstalled", method: "xray", port: 443 };
    if (!byAccount) return totals;
    return { ...totals, accounts: bad ? [{ ...accounts[0], endpoint: "secret" }] : accounts };
  }, { betaSession: true });
  await assert.rejects(app.post({ action: "protocolUsage", byAccount: true }), { messageKey: "sessionEnded" });
  const { session } = await app.post(inspect);
  assert.deepEqual(await app.post({ action: "protocolUsage" }, session), { usage: totals });
  assert.deepEqual(await app.post({ action: "protocolUsage", byAccount: true }, session), { usage: { ...totals, accounts } });
  bad = true;
  await assert.rejects(app.post({ action: "protocolUsage", byAccount: true }, session), { messageKey: "maintenanceResultUnknown" });
  await app.post({ action: "close" }, session);
});

test("administrator revocation binds the visible credential, exact protocol, revision and session", async () => {
  const id = "inv-" + "a".repeat(32);
  const inventory = {
    state: "enabled", revision: 3, truncated: false,
    entries: [{ kind: "invitation", id, name: "Demo administrator", role: "viewer", expires: 2000000000 }],
  };
  let result = { state: "conflict" };
  const { app, calls } = harness((input) => {
    if (input.action === "inspect")
      return { state: "protocolInstalled", method: "openvpn", port: 1194, os: "Ubuntu 24.04" };
    if (input.action === "administrationInventory") {
      assert.deepEqual(input, { action: "administrationInventory", method: "openvpn" });
      return inventory;
    }
    assert.deepEqual(input, { action: "administrationRevoke", method: "openvpn",
      kind: "invitation", id, revision: 3 });
    return result;
  }, { scopedAdministration: true });
  const { session } = await app.post(inspect);
  const fetchInventory = { action: "administrationInventory" };
  assert.deepEqual(await app.post(fetchInventory, session), inventory);
  const reviewInput = { action: "administrationRevokeReview", kind: "invitation", id, revision: 3 };
  for (const change of [{ id: "inv-" + "b".repeat(32) }, { revision: 4 }])
    await assert.rejects(app.post({ ...reviewInput, ...change }, session),
      { messageKey: "administratorReviewRequired" });
  const { review } = await app.post(reviewInput, session);
  const apply = { action: "administrationRevokeApply", review, confirmed: true };
  await assert.rejects(app.post({ ...apply, method: "xray" }, session),
    { messageKey: "invalidMaintenanceDetails" });
  await assert.rejects(app.post(apply, "b".repeat(43)), { status: 401 });
  assert.deepEqual(calls, ["inspect", "administrationInventory"]);
  await assert.rejects(app.post(apply, session), { messageKey: "administratorReviewRequired" });
  await assert.rejects(app.post(apply, session), { messageKey: "administratorReviewRequired" });
  assert.deepEqual(calls, ["inspect", "administrationInventory", "administrationRevoke"]);
  await app.post(fetchInventory, session);
  const retry = await app.post(reviewInput, session);
  result = { state: "revoked" };
  assert.deepEqual(await app.post({ ...apply, review: retry.review }, session), result);
  await app.post({ action: "close" }, session);
});

test("administrator role changes are reviewed once for a visible device and exact new role", async () => {
  const id = "dev-" + "a".repeat(32);
  const inventory = {
    state: "enabled", revision: 3, truncated: false,
    entries: [{ kind: "device", id, name: "Demo administrator", role: "user_manager" }],
  };
  const { app, calls } = harness((input) => {
    if (input.action === "inspect")
      return { state: "protocolInstalled", method: "openvpn", port: 1194, os: "Ubuntu 24.04" };
    if (input.action === "administrationInventory") return inventory;
    assert.deepEqual(input, {
      action: "administrationRole", method: "openvpn", kind: "device", id, revision: 3, role: "viewer",
    });
    return { state: "updated" };
  }, { scopedAdministration: true });
  const { session } = await app.post(inspect);
  const reviewInput = { action: "administrationRoleReview", kind: "device", id, revision: 3, role: "viewer" };
  await assert.rejects(app.post(reviewInput, session), { messageKey: "administratorReviewRequired" });
  await app.post({ action: "administrationInventory" }, session);
  for (const change of [
    { role: "owner" }, { scope: { kind: "server" } }, { kind: "invitation", id: "inv-" + "a".repeat(32) },
  ]) {
    await assert.rejects(app.post({ ...reviewInput, ...change }, session), { messageKey: "invalidMaintenanceDetails" });
  }
  await assert.rejects(app.post({ ...reviewInput, role: "user_manager" }, session),
    { messageKey: "administratorReviewRequired" });
  const { review } = await app.post(reviewInput, session);
  const apply = { action: "administrationRoleApply", review, confirmed: true };
  await assert.rejects(app.post({ ...apply, role: "infrastructure" }, session),
    { messageKey: "invalidMaintenanceDetails" });
  await assert.rejects(app.post({ ...apply, action: "administrationRevokeApply" }, session),
    { messageKey: "administratorReviewRequired" });
  await assert.rejects(app.post(apply, "b".repeat(43)), { status: 401 });
  assert.deepEqual(calls, ["inspect", "administrationInventory"]);
  assert.deepEqual(await app.post(apply, session), { state: "updated" });
  await assert.rejects(app.post(apply, session), { messageKey: "administratorReviewRequired" });
  assert.deepEqual(calls, ["inspect", "administrationInventory", "administrationRole"]);
  await app.post({ action: "close" }, session);
});

test("guided replacement carries only the admitted destination after verified removal", async () => {
  const { app, calls } = harness((input) => {
    if (input.action === "inspect")
      return { state: "protocolInstalled", method: "xray", port: 443, os: "Ubuntu 24.04" };
    if (input.action === "protocolRemoveReview") {
      assert.deepEqual(input, { action: "protocolRemoveReview" });
      return { token: "a".repeat(64) };
    }
    if (input.action === "protocolRemoveApply") {
      assert.deepEqual(input, {
        action: "protocolRemoveApply", token: "a".repeat(64), confirmation: "DELETE VPN",
      });
      return { state: "removed" };
    }
    assert.deepEqual(input, { action: "protocolReview", method: "awg", login: "owner" });
    return { port: 51820 };
  }, { availableMethods: ["xray", "awg"] });
  const { session } = await app.post(inspect);
  for (const replacementMethod of ["openvpn", "unrecognized"]) {
    await assert.rejects(app.post({ action: "removeReview", replacementMethod }, session),
      { messageKey: "invalidMaintenanceDetails" });
  }
  assert.equal(typeof (await app.post({ action: "removeReview", replacementMethod: "xray" }, session)).review, "string");
  const { review: stale } = await app.post({ action: "removeReview" }, session);
  const { review } = await app.post({ action: "removeReview", replacementMethod: "awg" }, session);
  const remove = { action: "removeApply", confirmation: "DELETE VPN", review };
  assert.equal(app.get(session).replacementMethod, undefined);
  await assert.rejects(app.post({ ...remove, review: stale }, session),
    { messageKey: "removalReviewRequired" });
  assert.equal((await app.post(remove, session)).state, "removing");
  await wait();
  assert.equal(app.get(session).replacementMethod, "awg");
  assert.equal(app.get(session).state, "removed");
  assert.deepEqual(calls, ["inspect", "protocolRemoveReview", "protocolRemoveReview", "protocolRemoveReview", "protocolRemoveApply"]);
  const installReview = await app.post({ action: "protocolReview", method: "awg", login: "owner" }, session);
  assert.equal(installReview.port, 51820);
  await app.post({ action: "close" }, session);
});

test("a removed native VPN can switch to IKEv2 with a new owner-bound review", async () => {
  const { app, calls } = harness((input) => {
    if (input.action === "inspect")
      return { state: "protocolInstalled", method: "awg", port: 51820 };
    if (input.action === "protocolRemoveReview") return { token: "a".repeat(64) };
    if (input.action === "protocolRemoveApply") return { state: "removed" };
    assert.deepEqual(input, { action: "install", login: install.login, vpnPassword: install.vpnPassword });
    return { state: "installed" };
  }, { betaSession: true });
  const { session } = await app.post(inspect);
  const reviewIke = { action: "protocolReview", login: install.login, method: "ikev2" };
  await assert.rejects(app.post(reviewIke, session), { messageKey: "verifiedSessionRequired" });
  const removal = await app.post({ action: "removeReview", replacementMethod: "ikev2" }, session);
  await app.post({ action: "removeApply", review: removal.review, confirmation: "DELETE VPN" }, session);
  await wait();
  assert.equal(app.get(session).replacementMethod, "ikev2");
  await assert.rejects(app.post(install, session), { messageKey: "protocolReviewRequired" });
  const stale = await app.post(reviewIke, session);
  const { review } = await app.post(reviewIke, session);
  await assert.rejects(app.post({ ...install, review: stale.review }, session), { messageKey: "protocolReviewRequired" });
  await assert.rejects(app.post({ ...install, login: "different", review }, session), { messageKey: "protocolReviewRequired" });
  assert.equal((await app.post({ ...install, review }, session)).state, "running");
  await wait();
  assert.equal((await app.post({ ...install, review }, session)).state, "installed");
  assert.deepEqual(calls, ["inspect", "protocolRemoveReview", "protocolRemoveApply", "install"]);
  await app.post({ action: "close" }, session);
});

test("VLESS setup keeps its reviewed port and owner and protects profile exports", async () => {
  let pending;
  const login = "vless-owner";
  const configuration =
    "vless://c8ecf4bc-2b0d-48b8-9c56-952cc1630fe0@" +
    target +
    ":443?security=reality&type=tcp#" +
    login;
  const { app, calls } = harness((input) => {
    if (input.action === "inspect")
      return { state: "removed", os: "Ubuntu 24.04" };
    if (input.action === "protocolReview") return { port: 443 };
    if (input.action === "protocolApply") {
      assert.deepEqual(input, {
        action: "protocolApply",
        port: 443,
        login,
        method: "xray",
      });
      return new Promise((resolve) => {
        pending = resolve;
      });
    }
    if (input.action === "protocolStatus")
      return { state: "protocolInstalled", method: "xray", port: 443 };
    return { configuration, method: "xray", port: 443 };
  });
  const { session } = await app.post(inspect);
  const { review } = await app.post(
    { action: "protocolReview", login },
    session,
  );
  const apply = { action: "protocolApply", review, confirmed: true };
  await assert.rejects(app.post({ ...apply, port: 80 }, session), {
    messageKey: "invalidMaintenanceDetails",
  });
  const installJob = app.post(apply, session);
  await assert.rejects(
    app.post({ action: "protocolProfile", login }, session),
    { messageKey: "verifiedSessionRequired" },
  );
  pending({ state: "protocolRunning", method: "xray" });
  assert.equal((await installJob).state, "protocolRunning");
  assert.equal((await app.post(apply, session)).state, "protocolRunning");
  assert.equal(
    (await app.post({ action: "protocolStatus" }, session)).state,
    "protocolInstalled",
  );
  assert.deepEqual(
    await app.post({ action: "protocolProfile", login }, session),
    { configuration, filename: "rookstride-vless-owner.txt" },
  );
  await assert.rejects(
    app.post({ action: "protocolProfile", login: "another" }, session),
    { messageKey: "maintenanceResultUnknown" },
  );
  assert.equal(calls.filter((action) => action === "protocolApply").length, 1);
  await app.post({ action: "close" }, session);
});

test("every native single-server method binds review to the right method and enforces hosted availability", async () => {
  for (const method of Object.keys(singleProtocolCatalog)) {
    const { app } = harness((input) => {
      if (input.action === "inspect")
        return { state: "ready", os: "Ubuntu 24.04" };
      assert.equal(input.method, method);
      if (input.action === "protocolReview") return { port: 8443 };
      assert.deepEqual(input, {
        action: "protocolApply",
        port: 8443,
        login: "owner",
        method,
      });
      return { state: "protocolRunning", method };
    });
    const { session, availableMethods } = await app.post(inspect);
    assert.deepEqual(availableMethods, Object.keys(singleProtocolCatalog));
    const { review } = await app.post(
      { action: "protocolReview", method, login: "owner" },
      session,
    );
    const result = await app.post(
      { action: "protocolApply", review, confirmed: true },
      session,
    );
    assert.equal(result.method, method);
    await app.post({ action: "close" }, session);
  }
  const { app } = harness(() => ({ state: "ready" }), {
    availableMethods: ["xray"],
  });
  const { session, availableMethods } = await app.post(inspect);
  assert.deepEqual(availableMethods, ["xray"]);
  await assert.rejects(
    app.post(
      { action: "protocolReview", method: "xhttp", login: "owner" },
      session,
    ),
    { messageKey: "invalidMaintenanceDetails" },
  );
  await app.post({ action: "close" }, session);
});

test("a missing runtime before apply permits a fresh installation review", async () => {
  const { app } = harness((input) => {
    if (input.action === "inspect") return { state: "ready", os: "Ubuntu 24.04" };
    if (input.action === "protocolReview") return { port: 8443 };
    return { state: "runtimeUnavailable" };
  });
  const { session } = await app.post(inspect);
  const request = { action: "protocolReview", method: "hysteria2", login: "owner" };
  const { review } = await app.post(request, session);
  await assert.rejects(app.post({ action: "protocolApply", review, confirmed: true }, session), {
    messageKey: "protocolRuntimeUnavailable",
  });
  const second = await app.post(request, session);
  assert.notEqual(second.review, review);
  await app.post({ action: "close" }, session);
});

test("personal gateway refuses internal, metadata, documentation, encoded and nonliteral destinations", () => {
  for (const ip of [
    "127.0.0.1",
    "localhost",
    "::ffff:127.0.0.1",
    "0x7f000001",
    "100.64.0.1",
    "169.254.169.254",
    "168.63.129.16",
    "10.0.0.1",
    "172.31.1.2",
    "192.168.1.1",
    target,
    "198.18.1.2",
    "203.0.113.20",
    "224.0.0.1",
  ])
    assert.equal(publicDestination(ip), false, ip);
});
test("sessions bind one inspected target and start a confirmed install exactly once", async () => {
  let finish;
  const { app, calls, stopped } = harness((req) =>
    req.action === "install"
      ? new Promise((res) => {
          finish = res;
        })
      : { state: "ready", os: "Ubuntu 26.04" },
  );
  const checked = await app.post(inspect);
  const token = checked.session;
  assert.equal(checked.os, "Ubuntu 26.04");
  assert.equal(token.length, 43);
  assert.throws(
    () => app.get("different"),
    (e) => e.status === 401,
  );
  await assert.rejects(app.post(inspect), (e) => e.status === 409);
  await assert.rejects(
    app.post({ ...install, confirmed: false }, token),
    (e) => e.status === 400,
  );
  await assert.rejects(
    app.post({ ...install, address: target }, token),
    (e) => e.status === 400,
  );
  await assert.rejects(
    app.post({ action: "profile" }, token),
    (e) => e.status === 409,
  );
  assert.equal((await app.post(install, token)).state, "running");
  assert.equal((await app.post(install, token)).state, "running");
  await assert.rejects(
    app.post({ action: "close" }, token),
    (e) => e.status === 409,
  );
  finish({ state: "installed", password: "never-echo-this" });
  await wait();
  assert.equal(app.get(token).state, "installed");
  assert.equal(JSON.stringify(app.get(token)).includes("never-echo"), false);
  await assert.rejects(
    app.post({ action: "profile" }, token),
    (e) => e.status === 502,
  );
  await app.post({ action: "close" }, token);
  assert.equal(stopped(), 1);
  assert.throws(
    () => app.get(token),
    (e) => e.status === 401,
  );
  assert.deepEqual(calls, ["inspect", "install", "profile"]);
});
test("two personal installs overlap with isolated workers and address reservations", async () => {
  const other = "198.51.100.20";
  const third = "203.0.113.30";
  const workers = [];
  const app = createGatewayService(
    () => {
      const worker = {
        install: Promise.withResolvers(),
        calls: [],
        stopped: false,
        request(input) {
          this.calls.push(input);
          if (input.action === "inspect") return { state: "ready" };
          return this.install.promise;
        },
        stop() {
          this.stopped = true;
        },
      };
      workers.push(worker);
      return worker;
    },
    (address) => [target, other, third].includes(address),
  );

  const firstCheck = app.post(inspect);
  await assert.rejects(app.post({ ...inspect, sshPort: 2222 }), {
    messageKey: "targetInUse",
  });
  const secondCheck = app.post({ ...inspect, address: other });
  const [first, second] = await Promise.all([firstCheck, secondCheck]);
  assert.notEqual(first.session, second.session);
  await assert.rejects(app.post({ ...inspect, address: third }), {
    messageKey: "sessionLimitReached",
  });
  assert.equal(workers.length, 2);
  assert.throws(() => app.get(undefined), { messageKey: "sessionEnded" });
  assert.equal(app.get(first.session).address, target);
  assert.equal(app.get(second.session).address, other);

  await Promise.all([
    app.post({ ...install, login: "first" }, first.session),
    app.post({ ...install, login: "second" }, second.session),
  ]);
  assert.equal(app.get(first.session).state, "running");
  assert.equal(app.get(second.session).state, "running");
  assert.deepEqual(
    workers.map(({ calls }) => calls[1].login),
    ["first", "second"],
  );

  workers[0].install.reject(new Error("test-only interrupted transport"));
  await wait();
  assert.equal(app.get(first.session).state, "indeterminate");
  assert.equal(app.get(second.session).state, "running");
  await app.post({ action: "close" }, first.session);
  assert.throws(() => app.get(first.session), { messageKey: "sessionEnded" });
  assert.equal(workers[0].stopped, true);
  assert.equal(workers[1].stopped, false);

  const thirdCheck = await app.post({ ...inspect, address: third });
  assert.equal(thirdCheck.state, "ready");
  workers[1].install.resolve({ state: "installed" });
  await wait();
  assert.equal(app.get(second.session).state, "installed");
  await app.post({ action: "close" }, second.session);
  await app.post({ action: "close" }, thirdCheck.session);
});
test("occupied and unsupported inspections release the worker without granting a session", async () => {
  for (const state of ["occupied", "unsupported"]) {
    const { app, stopped } = harness(() => ({ state }));
    assert.equal((await app.post(inspect)).session, undefined);
    assert.equal(stopped(), 1);
    await assert.rejects(
      app.post(install, "someone-else"),
      (e) => e.status === 401,
    );
  }
});
test("unknown install outcome never silently applies a second time", async () => {
  const { app, calls } = harness((req) => {
    if (req.action === "inspect") return { state: "ready" };
    throw new Error("remote-diagnostic");
  });
  const { session } = await app.post(inspect);
  await app.post(install, session);
  await wait();
  const result = await app.post(install, session);
  assert.equal(result.state, "indeterminate");
  assert.ok(!JSON.stringify(result).includes("remote-diagnostic"));
  assert.deepEqual(calls, ["inspect", "install"]);
  await app.post({ action: "close" }, session);
});
test("failed setups return stable presentation keys and discard all remote diagnostics", async () => {
  for (const [stage, messageKey, expected] of [
    ["installation", "installationFailed", /Ubuntu package sources/],
    [
      "verification",
      "verificationFailed",
      /did not pass the VPN, DNS and ad-filter checks/,
    ],
    ["untrusted message", "failed", /did not finish successfully/],
  ]) {
    const { app } = harness((req) =>
      req.action === "inspect"
        ? { state: "ready" }
        : { state: "failed", stage, message: "untrusted message" },
    );
    const { session } = await app.post(inspect);
    await app.post(install, session);
    await wait();
    const outcome = app.get(session);
    assert.equal(outcome.messageKey, messageKey);
    assert.match(outcome.message, expected);
    assert.equal(
      gatewayMessage({ [messageKey]: "alternate wording" }, outcome.messageKey),
      "alternate wording",
    );
    assert.ok(!JSON.stringify(outcome).includes("untrusted message"));
    await app.post({ action: "close" }, session);
  }
  assert.equal(gatewayMessage({}, "constructor", "fallback"), "fallback");
});
test("failed sign-ins are bounded and errors do not echo input or remote output", async () => {
  const { app, calls } = harness(() => {
    throw new Error("untrusted");
  });
  for (let i = 0; i < 5; i++)
    await assert.rejects(
      app.post(inspect),
      (e) =>
        e.status === 422 &&
        e.messageKey === "inspectionUnavailable" &&
        !e.message.includes(inspect.password),
    );
  await assert.rejects(app.post(inspect), (e) => e.status === 429);
  assert.equal(calls.length, 5);
});
test("account edits bind to a verified gateway and reviewed revision", async () => {
  const revision = "c".repeat(64);
  const inventory = { owner: "owner", guests: ["friend"], revision };
  const { app, calls } = harness((req) => {
    if (req.action === "inspect") return { state: "installed" };
    if (req.action === "revoke")
      return { state: "conflict", private: "server-output" };
    return { ...inventory, private: "never-return" };
  });
  const { session } = await app.post(inspect);
  assert.deepEqual(await app.post({ action: "guests" }, session), inventory);
  await assert.rejects(
    app.post(
      { action: "revoke", login: "friend", confirmed: false, revision },
      session,
    ),
    (e) => e.status === 400,
  );
  await assert.rejects(
    app.post(
      { action: "grant", login: "friend", vpnPassword: "one\ntwo", revision },
      session,
    ),
    (e) => e.status === 400,
  );
  const result = await app.post(
    {
      action: "grant",
      login: "friend",
      vpnPassword: "A long passphrase with spaces 🔑",
      revision,
    },
    session,
  );
  assert.deepEqual(result, inventory);
  await assert.rejects(
    app.post(
      { action: "revoke", login: "friend", confirmed: true, revision },
      session,
    ),
    (e) => e.status === 409 && !e.message.includes("server-output"),
  );
  assert.deepEqual(calls, ["inspect", "guests", "grant", "revoke"]);
  await app.post({ action: "close" }, session);
});

test("only a verified server can produce a portable connection record, without credentials", async () => {
  const { app } = harness(() => ({ state: "installed" }));
  const { session, connection } = await app.post(inspect);
  assert.deepEqual(readServerRecord(connection), {
    version: 1,
    address: target,
    sshPort: 22,
    fingerprint: pin,
  });
  assert.deepEqual(app.get(session).connection, connection);
  for (const invalid of [
    { ...connection, password: "unexpected" },
    { ...connection, address: "127.001.0.1" },
    { ...connection, address: "256.0.0.1" },
    { ...connection, sshPort: "22" },
    { ...connection, version: 2 },
  ])
    assert.equal(readServerRecord(invalid), null);
  await app.post({ action: "close" }, session);
});

test("live IKEv2 usage accepts only aggregate counters from the pinned session", async () => {
  let usage = { available: true, sessions: 2, upload: 1024, download: 4096 };
  const { app } = harness((request) =>
    request.action === "inspect" ? { state: "installed" } : usage,
  );
  const { session } = await app.post(inspect);
  await assert.rejects(app.post({ action: "usage" }, "other"), {
    messageKey: "sessionEnded",
  });
  assert.deepEqual(await app.post({ action: "usage" }, session), { usage });
  usage = { available: false };
  assert.deepEqual(await app.post({ action: "usage" }, session), { usage });
  usage = { available: true, sessions: 1, upload: 2, download: 3, endpoint: target };
  await assert.rejects(app.post({ action: "usage" }, session), {
    messageKey: "maintenanceResultUnknown",
  });
});

test("only an authenticated browser owner can receive bounded IKEv2 monthly accounts", async () => {
  const aggregate = { available: true, sessions: 0, upload: 0, download: 0 };
  const monthly = { month: "2026-11", accounts: [{ login: "offline", upload: 2, download: 3 }] };
  let usage = { available: false, monthly };
  const { app } = harness(request => request.action === "inspect" ? { state: "installed" }
    : request.byAccount ? usage : aggregate, { betaSession: true });
  const { session } = await app.post(inspect);
  await assert.rejects(app.post({ action: "usage", byAccount: true }, "other"), { messageKey: "sessionEnded" });
  assert.deepEqual(await app.post({ action: "usage" }, session), { usage: aggregate });
  assert.deepEqual(await app.post({ action: "usage", byAccount: true }, session), { usage });
  usage = { ...aggregate, accounts: [], monthly: { ...monthly, month: "2026-13" } };
  await assert.rejects(app.post({ action: "usage", byAccount: true }, session), { messageKey: "maintenanceResultUnknown" });
  usage = { ...aggregate, accounts: [], monthly: { ...monthly, accounts: [{ ...monthly.accounts[0], endpoint: target }] } };
  await assert.rejects(app.post({ action: "usage", byAccount: true }, session), { messageKey: "maintenanceResultUnknown" });
  await app.post({ action: "close" }, session);
});

test("health snapshots, DNS presets and password changes are scoped to verified sessions", async () => {
  const health = { vpn: true, filter: true, resolver: false, firewall: true };
  const filtering = { presets: ["strict"], queries: 25, blocked: 8 };
  const revision = "d".repeat(64);
  const roster = {
    owner: "owner",
    guests: ["guest"],
    revision: "e".repeat(64),
  };
  const { app, calls } = harness((req) => {
    if (req.action === "inspect") return { state: "installed" };
    if (req.action === "health") return health;
    if (req.action === "filter") return filtering;
    if (req.action === "rotate")
      return req.revision === revision ? roster : { state: "conflict" };
    assert.fail(req.action);
  });
  const { session } = await app.post(inspect);
  await assert.rejects(app.post({ action: "health" }, "other"), {
    messageKey: "sessionEnded",
  });
  assert.deepEqual(await app.post({ action: "health" }, session), {
    services: health,
  });
  assert.deepEqual(await app.post({ action: "filter" }, session), {
    filtering,
  });
  for (const fields of [
    { level: "strict" },
    { level: "custom", confirmed: true },
  ]) {
    await assert.rejects(app.post({ action: "filter", ...fields }, session), {
      messageKey: "invalidMaintenanceDetails",
    });
  }
  assert.deepEqual(
    await app.post(
      { action: "filter", level: "strict", confirmed: true },
      session,
    ),
    { filtering },
  );
  await assert.rejects(
    app.post({ action: "filter", level: "strong", confirmed: true }, session),
    { messageKey: "maintenanceResultUnknown" },
  );
  const rotate = {
    action: "rotate",
    login: "guest",
    vpnPassword: "a new sample password",
    revision,
  };
  await assert.rejects(app.post(rotate, session), {
    messageKey: "invalidGuestDetails",
  });
  await assert.rejects(
    app.post(
      { ...rotate, confirmed: true, revision: roster.revision },
      session,
    ),
    { messageKey: "rosterChanged" },
  );
  assert.deepEqual(
    await app.post({ ...rotate, confirmed: true }, session),
    roster,
  );
  assert.deepEqual(calls, [
    "inspect",
    "health",
    "filter",
    "filter",
    "filter",
    "rotate",
    "rotate",
  ]);
  await app.post({ action: "close" }, session);
});

test("pair inspection uses two pinned workers, rejects aliases, and returns no identifiers or passwords", async () => {
  const exit = "198.51.100.15";
  const calls = [];
  const pending = Promise.withResolvers();
  let stopped = 0;
  let alias = false;
  const app = createGatewayService(
    () => ({
      async request(input) {
        calls.push(input.action);
        assert.equal(input.keyType, input.address === exit ? "ecdsa-sha2-nistp256" : undefined);
        await pending.promise;
        return {
          state: "ready",
          os: "Ubuntu 24.04",
          machine: (alias || input.address === target ? "a" : "b").repeat(64),
          private: input.password,
        };
      },
      stop() {
        stopped++;
      },
    }),
    (address) => [target, exit].includes(address),
    { pairPreflight: true },
  );
  const { action: _unused, ...entry } = inspect;
  const check = {
    action: "inspectPair",
    entry,
    exit: { ...entry, address: exit, keyType: "ecdsa-sha2-nistp256" },
  };
  await assert.rejects(app.post({ ...check, exit: entry }), {
    messageKey: "pairRequiresTwoServers",
  });
  assert.equal(calls.length, 0);
  const inProgress = app.post(check);
  await assert.rejects(app.post(check), { messageKey: "pairInspectionBusy" });
  await assert.rejects(app.post(inspect), {
    messageKey: "sessionLimitReached",
  });
  pending.resolve();
  const ready = { state: "ready", os: "Ubuntu 24.04" };
  assert.deepEqual(await inProgress, { entry: ready, exit: ready });
  assert.equal(stopped, 2);
  alias = true;
  await assert.rejects(app.post(check), {
    messageKey: "pairRequiresTwoServers",
  });
  assert.equal(stopped, 4);
  assert.deepEqual(calls, Array(4).fill("inspectPairNode"));
});

test("renewal challenges bind the pinned SSH login, require consent, and burn on dispatch", async () => {
  const target = { ...inspect, sshUser: "fixture-admin" }, replacement = "synthetic-new-credential";
  let writes = 0, outcome = "success";
  const open = () => ({ stop() {}, async request(body) {
    if (body.action === "inspect") throw new Error("ssh-expired");
    assert.equal(body.action, "renewSshPassword");
    assert.equal(body.sshUser, target.sshUser);
    assert.equal(body.fingerprint, target.fingerprint);
    assert.equal(body.sshPort, target.sshPort);
    writes++;
    if (outcome !== "success") throw new Error("ssh-renewal-uncertain");
    return { state: "passwordVerified" };
  } });
  const app = createGatewayService(open, () => true, { betaSession: true });
  const other = createGatewayService(open, () => true, { betaSession: true });
  const challenge = await app.post(target);
  assert.deepEqual(Object.keys(challenge).sort(), ["challenge", "role", "state"]);
  assert.equal(challenge.role, "single");
  const submit = { action: "renewSshPassword", address: target.address, challenge: challenge.challenge,
    confirmed: true, password: target.password, replacement };
  assert.deepEqual(app.operationTargets(undefined, submit.action, submit), [target.address]);
  for (const invalid of [{ address: "192.0.2.1" }, { confirmed: false }, { sshUser: "root" }, { replacement: target.password }])
    await assert.rejects(app.post({ ...submit, ...invalid }));
  await assert.rejects(other.post(submit), { messageKey: "sshRenewalStale" });
  await assert.rejects(app.post(submit, "other-session"), { messageKey: "sshRenewalStale" });
  assert.equal(writes, 0);
  assert.deepEqual(await app.post(submit), { state: "passwordVerified" });
  await assert.rejects(app.post(submit), { messageKey: "sshRenewalStale" });
  outcome = "network";
  const fresh = await app.post(target);
  submit.challenge = fresh.challenge;
  await assert.rejects(app.post(submit), { messageKey: "sshRenewalUncertain" });
  await assert.rejects(app.post(submit), { messageKey: "sshRenewalStale" });
  assert.equal(writes, 2);
});

test("renewal updates only an opted-in tab credential for the exact SSH account", () => {
  const identity = { address: target, sshPort: 22, fingerprint: pin, sshUser: "operator" };
  const entry = { server: { version: 1, ...identity }, password: "fixture-old" };
  const exit = { server: { version: 1, ...identity, sshUser: "root" } };
  const saved = { label: "Pair", entry, exit };
  for (const other of [{ sshUser: "peer" }, { sshPort: 2222 }, { address: "192.0.2.8" },
    { fingerprint: "SHA256:" + "B".repeat(43) }, { keyType: "ecdsa-sha2-nistp256" }]) {
    assert.equal(updateSavedSshPassword(saved, { ...identity, ...other }, "fixture-new"), saved);
  }
  const updated = updateSavedSshPassword(saved, identity, "fixture-new");
  assert.deepEqual(updated.entry, { ...entry, password: "fixture-new" });
  assert.equal(updated.exit, exit);
  assert.equal(updateSavedSshPassword(saved, exit.server, "fixture-new"), saved);
});


test("browser support report projects closed SSH categories and service flags from both workspace modes", async () => {
  const { webSupportReport } = await import("../src/lib/gateway-input.mjs");
  const privateData = { address: "192.0.2.42", password: "fixture-ssh-secret", users: ["private-account"],
    raw_error: "fixture raw diagnostics", urls: ["https://example.org/private"], vpn: true, resolver: false,
    filter: "unknown-fixture", entryHealthy: true, dnsHealthy: false };
  assert.deepEqual(webSupportReport("single", "installed", "ikev2", undefined, privateData), {
    schema: 1, client: "web", mode: "single", category: "installation_recognized", entryProtocol: "ikev2",
    services: { vpn: true, resolver: false },
  });
  assert.deepEqual(webSupportReport("pair", "installed", "awg", "xray", privateData), {
    schema: 1, client: "web", mode: "pair", category: "installation_recognized", entryProtocol: "awg", exitProtocol: "xray",
    services: { entryHealthy: true, dnsHealthy: false },
  });
  assert.deepEqual(webSupportReport("pair", "sshAuthenticationRejected", privateData.raw_error, privateData.address, privateData), {
    schema: 1, client: "web", mode: "pair", category: "ssh_sign_in_rejected",
  });
  assert.equal(webSupportReport("single", privateData.raw_error), undefined);
  assert.equal(webSupportReport("invalid", "installed"), undefined);
});

test("Single IKEv2 session and history changes require the matching reviewed owner snapshot", async () => {
  const row = { id: "9", review: "f".repeat(64), login: "owner", age: 124, addresses: ["10.0.2.3"] };
  let report = { sessions: [row], recording: false, limited: false };
  const { app, calls } = harness((req) => {
    if (req.action === "inspect") return { state: "installed" };
    if (req.action === "ikeSessionList") return report;
    if (req.action === "ikeDisconnect") return { disconnected: true };
    if (req.action === "ikeHistory") return { enabled: req.enabled };
    assert.fail(req.action);
  }, { betaSession: true });
  const { session } = await app.post(inspect);
  const read = () => app.post({ action: "ikeSessionList" }, session);
  const change = { action: "ikeDisconnect", id: row.id, review: row.review, confirmed: true };
  await assert.rejects(app.post(change, session), { messageKey: "ikeUsageReviewRequired" });
  assert.deepEqual(await read(), report);
  await assert.rejects(app.post({ ...change, confirmed: false }, session), { messageKey: "invalidMaintenanceDetails" });
  await assert.rejects(app.post({ ...change, id: "10" }, session), { messageKey: "ikeUsageReviewRequired" });
  await read();
  assert.deepEqual(await app.post(change, session), { disconnected: true });
  await assert.rejects(app.post(change, session), { messageKey: "ikeUsageReviewRequired" });
  await read();
  assert.deepEqual(await app.post({ action: "ikeHistory", enabled: true, confirmed: true }, session), { enabled: true });
  report = { sessions: [{ ...row, endpoint: target }], recording: true, limited: false };
  await assert.rejects(read(), { messageKey: "maintenanceResultUnknown" });
  assert.equal(calls.filter((action) => action === "ikeDisconnect").length, 1);
  await app.post({ action: "close" }, session);
});

test("an owner issues one selected-protocol invitation and retrieves only that protocol’s audit", async () => {
  const binding = { state: "enabled", server: "server-1", object: "vpn-" + "a".repeat(24), revision: 2 };
  const invite = {
    purpose: "rookstride.admin.invitation", schema: 1, invitation_id: "inv-" + "b".repeat(32),
    role: "viewer", scope: { kind: "protocol", id: binding.object, users: "own" }, server_id: binding.server,
    expires: Math.floor(Date.now()/1000) + 3600,
    endpoint: { host: target, port: 22, fingerprint: pin, host_key: "ssh-ed25519 AAAA" },
    bootstrap: { account: "rsb" + "b".repeat(20), private_key: "-----BEGIN RSA PRIVATE KEY-----\nZGVtbw==\n-----END RSA PRIVATE KEY-----\n" },
  };
  const audit = { state: "enabled", events: [{ at: 1700000000, actor: "@owner", operation: "usage.read", outcome: "allowed" }], truncated: false };
  let result = { state: "issued", invitation: invite };
  let activity = audit;
  const { app, calls } = harness((input) => {
    if (input.action === "inspect") return { state: "protocolInstalled", method: "openvpn", port: 1194 };
    if (input.action === "administrationInventory") return { state: "enabled", entries: [], truncated: false, revision: 2 };
    if (input.action === "administrationAudit") return activity;
    if (input.action === "administrationInviteBinding") return binding;
    assert.deepEqual(input, { action: "administrationIssue", role: "viewer", name: "Reviewer", method: "openvpn", binding });
    return result;
  }, { scopedAdministration: true });
  const { session } = await app.post(inspect);
  const review = { action: "administrationInviteReview", name: "Reviewer", role: "viewer", revision: 2 };
  const inventory = { action: "administrationInventory" };
  await assert.rejects(app.post(review, session), { messageKey: "administratorReviewRequired" });
  await app.post(inventory, session);
  for (const change of [{ role: "owner" }, { name: "x\ny" }, { scope: { kind: "server" } }])
    await assert.rejects(app.post({ ...review, ...change }, session), { messageKey:"invalidMaintenanceDetails" });
  await assert.rejects(app.post({ ...review, revision: 1 }, session), { messageKey:"administratorReviewRequired" });
  const approved = await app.post(review, session);
  const apply = { action: "administrationInviteApply", review: approved.review, confirmed: true };
  await assert.rejects(app.post({ ...apply, confirmed: false }, session), { messageKey: "invalidMaintenanceDetails" });
  await assert.rejects(app.post({ ...apply, action: "administrationRoleApply" }, session), { messageKey: "administratorReviewRequired" });
  await assert.rejects(app.post(apply, "x".repeat(43)), { status: 401 });
  assert.deepEqual(await app.post(apply, session), result);
  assert(!JSON.stringify(await app.get(session)).includes("PRIVATE KEY"));
  await assert.rejects(app.post(apply, session), { messageKey:"administratorReviewRequired" });
  assert.equal(calls.filter((action) => action === "administrationIssue").length, 1);
  await app.post(inventory, session);
  const next = await app.post(review, session);
  result = { state: "issued", invitation: { ...invite, endpoint: { ...invite.endpoint, port: 2222 } } };
  await assert.rejects(app.post({ ...apply, review: next.review }, session), { messageKey: "administratorInvitationUnknown" });
  await assert.rejects(app.post({ ...apply, review: next.review }, session), { messageKey: "administratorReviewRequired" });
  assert.deepEqual(await app.post({ action: "administrationAudit" }, session), audit);
  activity = { ...audit, events: [{...audit.events[0], parameters: "private"}] };
  assert.deepEqual(await app.post({ action: "administrationAudit" }, session), { state: "unavailable" });
  await app.post({ action: "close" }, session);
});
