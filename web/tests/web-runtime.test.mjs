import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { setImmediate as flush } from "node:timers/promises";
import test from "node:test";
import { androidRelease } from "../src/lib/android-release.mjs";
import { docs } from "../src/i18n/en/docs.ts";
import {
  configuredPilotMethods,
  configuredUserTargetPolicy,
  createEnrolledPairService,
  createHostedTargetReservations,
  handleHostedGateway,
  isolatedPairRebuild,
  matchesUserTargetEgress,
  parsePilotEnrollments,
  pilotRequestStatus,
} from "../src/lib/pilot-access.mjs";
import { createGatewayService, publicDestination } from "../src/lib/gateway-service.mjs";
import { createWorkbenchPair } from "../src/lib/workbench-pair.mjs";
import { pairRebuildConfirmation } from "../src/lib/pair-rebuild.mjs";
import {
  indexableSitePaths,
  isLoopbackRequest,
  mcpBrowserRequest,
  personalGatewayEnabled,
  publicReaderRoute,
  webRuntimeRole,
} from "../src/lib/web-runtime.mjs";

test("only an HTML navigation gets the browser representation of MCP", () => {
  const request = (accept, method = "GET", headers = {}) =>
    new Request("https://example.org/mcp", {
      method,
      headers: { Accept: accept, ...headers },
    });
  for (const accept of [
    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Text/HTML;q=0.8,text/event-stream;q=0",
  ])
    assert.equal(mcpBrowserRequest(request(accept)), true, accept);
  for (const accept of [
    "",
    "*/*",
    "application/json",
    "text/event-stream",
    "text/html,text/event-stream",
    "text/html;q=0,*/*",
  ])
    assert.equal(mcpBrowserRequest(request(accept)), false, accept);
  for (const method of ["POST", "DELETE"])
    assert.equal(mcpBrowserRequest(request("text/html", method)), false);
  for (const header of [
    "MCP-Protocol-Version",
    "MCP-Session-Id",
    "Last-Event-ID",
  ])
    assert.equal(
      mcpBrowserRequest(request("text/html", "GET", { [header]: "fixture" })),
      false,
      header,
    );
});

test("hosting roles cannot enable personal execution through the workstation flag", (context) => {
  const original = process.env.ROOKSTRIDE_HOSTED_SITE;
  const originalPersonal = process.env.ROOKSTRIDE_PERSONAL_WEB;
  context.after(() => {
    if (original === undefined) delete process.env.ROOKSTRIDE_HOSTED_SITE;
    else process.env.ROOKSTRIDE_HOSTED_SITE = original;
    if (originalPersonal === undefined)
      delete process.env.ROOKSTRIDE_PERSONAL_WEB;
    else process.env.ROOKSTRIDE_PERSONAL_WEB = originalPersonal;
  });
  process.env.ROOKSTRIDE_PERSONAL_WEB = "1";
  for (const [setting, role] of [
    ["1", "private"],
    ["public", "reader"],
    ["invalid", "disabled"],
  ]) {
    process.env.ROOKSTRIDE_HOSTED_SITE = setting;
    assert.equal(webRuntimeRole(), role);
    assert.equal(personalGatewayEnabled(), false);
  }
  delete process.env.ROOKSTRIDE_HOSTED_SITE;
  assert.equal(webRuntimeRole(), "workstation");
  assert.equal(personalGatewayEnabled(), process.getuid?.() !== 0);
});

test("public reading only permits named pages and single-file asset routes", () => {
  for (const path of [
    "/",
    "/agents",
    "/comics/story-1",
    "/connect",
    "/rent-a-server",
    "/brand/rook-celebrate.svg",
    "/brand/rook-builder.svg",
    "/docs",
    "/how-it-works",
    "/journal/caf%C3%A9",
    "/manage",
    "/self-hosted-vpn",
    "/status",
    androidRelease.arm64.sitePath,
    "/brand/rook-bridge-team.webp",
    "/brand/assistants/cursor-cube.svg",
    "/_next/static/chunks/app/(site)/journal/%5Bslug%5D/page-123.js",
    "/_next/static/media/font.woff2",
    "/_next/static/media/rook-bridge-team-672.a0123456.avif",
    "/_next/static/media/rook-persia-atlas-384.a0123456.avif",
    "/_next/static/media/rook-persia-atlas-672.a0123456.avif",
    "/_next/static/media/rook-persia-atlas-1008.a0123456.avif",
    "/_next/static/media/rook-persia-atlas.a0123456.webp",
    "/api/media/file/chapter%20one.webp",
  ]) {
    assert.equal(publicReaderRoute(path, "GET"), true, path);
    assert.equal(publicReaderRoute(path, "HEAD"), true, path);
    assert.equal(publicReaderRoute(path, "POST"), false, path);
  }
  for (const path of [
    "/admin",
    "/admin/create-first-user",
    "/_next/static/media/arbitrary.a0123456.avif",
    "/_next/static/media/rook-persia-atlas.webp",
    "/_next/static/media/rook-persia-atlas-1008.a0123456.png",
    "/_next/static/media/rook-persia-atlas-9999.a0123456.avif",
    "/_next/static/media/rook-bridge-team-672.unversioned.avif",
    "/admin/operations",
    "/api/users/first-register",
    "/api/articles",
    "/api/chapters",
    "/api/media",
    "/api/gateway",
    "/api/local-status",
    "/api/preview/inspect",
    "/manage/server",
    "/docs/internal",
    "/docs/assistant/private",
    "/docs/android/unpublished",
    androidRelease.arm64.sitePath.replace("-arm64.apk", "-universal.apk"),
    "/downloads/other.apk",
    "/.private/cms.sqlite",
    "/_next/static/chunks/page.js.map",
    "/_next/image",
    "/api/media/file/a%2Fb.png",
    "/api/media/file/a%252Fb.png",
    "/api/media/file/a%5Cb.png",
    "/journal/%2E%2E",
    "/journal/%ZZ",
    "/api/media/file/another/path.png",
  ])
    assert.equal(publicReaderRoute(path, "GET"), false, path);
});

test("the reader and sitemap admit exactly the published documentation pages", () => {
  const paths = docs.pages.map(({ path }) => path ? `/docs/${path}` : "/docs");
  const indexed = indexableSitePaths.filter(path => path === "/docs" || path.startsWith("/docs/"));
  assert.deepEqual(indexed.toSorted(), paths.toSorted());
  for (const path of paths) {
    assert.equal(publicReaderRoute(path, "GET"), true, path);
    assert.equal(publicReaderRoute(path, "HEAD"), true, path);
    assert.equal(publicReaderRoute(path, "POST"), false, path);
  }
});

test("architecture guides link to source and label every connection in their diagrams", () => {
  for (const path of ["web-architecture", "mcp-architecture", "ssh-worker", "android-architecture"]) {
    const page = docs.pages.find(page => page.path === path);
    assert.ok(page, path);
    const diagrams = page.sections.flatMap(section => section.diagrams ?? []);
    assert.ok(diagrams.length > 0, path);
    assert.ok(page.sections.some(section => section.links?.some(link => link.href.startsWith("https://github.com/VictorBoykoV/rookstride/blob/"))), path);
    for (const diagram of diagrams) {
      assert.ok(diagram.nodes.length >= 2, diagram.title);
      assert.equal(diagram.connections.length, diagram.nodes.length - 1, diagram.title);
      assert.ok(diagram.connections.every(label => label.trim()), diagram.title);
    }
  }
});

test("discovery files require the canonical reader role and its configured HTTPS origin", (context) => {
  for (const key of ["ROOKSTRIDE_HOSTED_SITE", "ROOKSTRIDE_PUBLIC_ORIGIN"]) {
    const previous = process.env[key];
    context.after(() => {
      if (previous === undefined) delete process.env[key];
      else process.env[key] = previous;
    });
  }
  for (const path of ["/robots.txt", "/sitemap.xml", "/llms.txt"]) {
    process.env.ROOKSTRIDE_HOSTED_SITE = "1";
    process.env.ROOKSTRIDE_PUBLIC_ORIGIN = "https://example.org";
    assert.equal(publicReaderRoute(path, "GET"), false);
    process.env.ROOKSTRIDE_HOSTED_SITE = "public";
    process.env.ROOKSTRIDE_PUBLIC_ORIGIN = "http://example.org";
    assert.equal(publicReaderRoute(path, "GET"), false);
    process.env.ROOKSTRIDE_PUBLIC_ORIGIN = "https://example.org";
    assert.equal(publicReaderRoute(path, "GET"), true);
    assert.equal(publicReaderRoute(path, "HEAD"), true);
    assert.equal(publicReaderRoute(path, "POST"), false);
  }
  for (const path of ["/admin", "/vpn", "/vpn/api", "/manage", "/mcp"])
    assert.equal(indexableSitePaths.includes(path), false);
});

test("loopback checks use the actual Host and require its matching origin for changes", () => {
  assert.equal(
    isLoopbackRequest(new Headers({ host: "localhost:3100" }), "GET"),
    true,
  );
  assert.equal(
    isLoopbackRequest(
      new Headers({
        host: "127.0.0.1:3100",
        origin: "http://127.0.0.1:3100",
      }),
      "POST",
    ),
    true,
  );
  for (const headers of [
    {
      host: "other.example",
      "x-forwarded-host": "127.0.0.1:3100",
      origin: "http://127.0.0.1:3100",
    },
    { host: "127.0.0.1:3100", origin: "http://localhost:3100" },
    { host: "127.0.0.1:3100", origin: "https://other.example" },
    { host: "127.0.0.1:3100" },
  ])
    assert.equal(isLoopbackRequest(new Headers(headers), "POST"), false);
});

test("hosted protocol admission is additive, explicit, and requires a runtime directory", () => {
  assert.deepEqual(configuredPilotMethods(), ["xray", "xhttp"]);
  assert.deepEqual(configuredPilotMethods("awg,openvpn"), [
    "xray",
    "xhttp",
    "awg",
    "openvpn",
  ]);
  for (const [methods, directory] of [
    ["xray"],
    ["unknown"],
    ["awg,awg"],
    ["awg,"],
    ["hysteria2"],
    ["hysteria2", "relative"],
  ])
    assert.equal(configuredPilotMethods(methods, directory), undefined);
  assert.deepEqual(
    configuredPilotMethods("hysteria2,outline", "/private/route-assets"),
    ["xray", "xhttp", "hysteria2", "outline"],
  );
});

test("operator-selected destinations require explicit flexible invitation admission", async () => {
  const origin = new URL("https://pilot.example");
  const invitation = randomBytes(32).toString("base64url");
  const record = {
    inviteHash: createHash("sha256").update(invitation).digest("hex"),
    allowNewTargets: true,
  };
  assert.throws(() => parsePilotEnrollments([record], () => true));
  const enrollments = parsePilotEnrollments([record], () => true, true);
  const reply = handleHostedGateway(new Request(origin, {
    headers: { host: origin.host, "x-rookstride-invite": invitation },
  }), origin, enrollments);
  assert.equal(reply.status, 204);
  assert.equal(reply.headers.get("x-rookstride-flexible-targets"), "1");
  assert.equal(reply.headers.get("x-rookstride-host-key-discovery"), "1");
  assert.equal(reply.headers.get("x-rookstride-pair"), null);
});

test("flexible sessions can use either setup and reserve overlapping addresses across invitations", async () => {
  const reserveTargets = createHostedTargetReservations();
  const first = createGatewayService(() => ({
    async request() { return { state: "ready", os: "Ubuntu 24.04" }; },
    stop() {},
  }), undefined, { reserveTargets });
  let reviews = 0;
  const second = createGatewayService(undefined, undefined, {
    reserveTargets,
    pairFactory: (options) => createWorkbenchPair({
      ...options,
      allowMixedExits: true,
      allowAllPairMethods: true,
      async review(input) {
        reviews++;
        return { ...input, pairId: "a".repeat(32) };
      },
    }),
  });
  const node = (address, pin) => ({
    address, sshPort: 22, fingerprint: "SHA256:" + pin.repeat(43), password: "fixture",
  });
  const entry = node("8.8.8.8", "A");
  const exit = node("8.8.4.4", "B");
  const plan = { action: "pairReview", login: "owner", entry, exit, entryProtocol: "ikev2", exitProtocol: "naive" };
  const single = await first.post({ action: "inspect", ...exit });
  await assert.rejects(second.post(plan), { status: 409 });
  assert.equal(reviews, 0);
  await first.post({ action: "close" }, single.session);
  const pair = await second.post(plan);
  assert.equal(pair.pair.entryProtocol, "ikev2");
  assert.equal(pair.pair.exitProtocol, "naive");
  assert.equal(reviews, 1);
  await assert.rejects(first.post({ action: "inspect", ...entry }), { status: 409 });
  await assert.rejects(first.post({ action: "close" }, pair.session), { status: 401 });
  await second.post({ action: "pairClose" }, pair.session);
  const reopened = await first.post({ action: "inspect", ...entry });
  await first.post({ action: "close" }, reopened.session);
});

test("delegated sign-in stays behind exact origin, fixed admission and the browser grant", async () => {
  const origin = new URL("https://site.example");
  const invite = randomBytes(32).toString("base64url");
  const digest = createHash("sha256").update(invite).digest();
  const server = { version: 1, address: "203.0.113.8", sshPort: 22, fingerprint: "SHA256:" + "a".repeat(43) };
  let delegatedCalls = 0;
  const delegated = { async request(request, target) {
    assert.deepEqual(target, server);
    assert.deepEqual(await request.json(), { action: "open" });
    delegatedCalls++;
    return Response.json({ role: "viewer" });
  } };
  const checkBrowser = async (request) => request.headers.get("x-rookstride-browser-grant") === "approved"
    ? undefined : new Response(null, { status: 428 });
  const send = ({ method = "POST", fixed = true, browser = checkBrowser, headers = {} } = {}) => handleHostedGateway(
    new Request(new URL("/vpn/api", origin), {
      method, headers: {
        host: origin.host, origin: origin.origin, "x-rookstride-invite": invite,
        "x-rookstride-browser-grant": "approved", "x-rookstride-delegated-access": "1", ...headers,
      }, ...(method === "POST" && { body: '{"action":"open"}' }),
    }), origin, [{ invitationDigest: digest, ...(fixed && { server }) }], browser, undefined, delegated,
  );
  assert.equal((await send({ headers: { origin: "https://foreign.example" } })).status, 403);
  assert.equal((await send({ headers: { "x-rookstride-invite": randomBytes(32).toString("base64url") } })).status, 401);
  assert.equal((await send({ headers: { "x-rookstride-browser-grant": "missing" } })).status, 428);
  assert.equal((await send({ fixed: false })).status, 404);
  assert.equal((await send({ browser: null })).status, 404);
  const admitted = await send({ method: "GET" });
  assert.equal(admitted.headers.get("x-rookstride-delegated-access"), "1");
  assert.equal(delegatedCalls, 0);
  assert.equal((await send()).status, 200);
  assert.equal(delegatedCalls, 1);
});

test("hosted discovery validates the destination, accepts no credentials and releases its reservation", async () => {
  const fingerprint = "SHA256:" + randomBytes(32).toString("base64url").replace(/[-_]/g, "A");
  const reserveTargets = createHostedTargetReservations(2);
  const address = "8.8.8.8";
  const requests = [];
  const service = createGatewayService(undefined, undefined, {
    reserveTargets,
    async discoverHostKey(target) {
      requests.push(target);
      assert.equal(reserveTargets([address]), undefined);
      return { fingerprint, keyType: "ssh-ed25519" };
    },
  });
  const input = { action: "discoverHostKey", address, sshPort: 22 };
  await assert.rejects(service.post({ ...input, password: "fixture" }), { status: 400 });
  await assert.rejects(service.post({ ...input, address: "169.254.169.254" }), { status: 400 });
  const conflict = reserveTargets([address, "8.8.4.4"]);
  await assert.rejects(service.post(input), { status: 409 });
  conflict();
  assert.deepEqual(await service.post(input), { fingerprint, keyType: "ssh-ed25519" });
  assert.deepEqual(requests, [{ address, sshPort: 22 }]);
  const release = reserveTargets([address]);
  assert.equal(typeof release, "function");
  conflict();
  assert.equal(reserveTargets([address]), undefined);
  release();
});

test("flexible discovery and both deployment modes enforce the same SSH endpoint policy", async () => {
  const excluded = ["8.8.8.8"];
  for (const ports of ["", "2222", "22,22", "22,0", "22,022", "22,65536", "22, 2222"])
    assert.equal(configuredUserTargetPolicy(excluded, ports, publicDestination), undefined);
  assert.equal(configuredUserTargetPolicy([], undefined, publicDestination), undefined);
  assert.equal(configuredUserTargetPolicy(["host.example"], undefined, publicDestination), undefined);
  const eligible = configuredUserTargetPolicy(excluded, undefined, publicDestination);
  const custom = configuredUserTargetPolicy(excluded, "22,2222", publicDestination);
  assert.equal(custom("8.8.4.4", { sshPort: 2222 }), true);
  const node = {
    address: "8.8.4.4", sshPort: 22, fingerprint: "SHA256:" + "A".repeat(43), password: "fixture",
  };
  const other = { ...node, address: "1.1.1.1", fingerprint: "SHA256:" + "B".repeat(43) };
  const calls = [];
  const service = createGatewayService(() => ({
    async request(input) { calls.push(input.action); return { state: "ready", os: "Ubuntu 24.04" }; },
    stop() {},
  }), eligible, {
    async discoverHostKey() {
      calls.push("discover");
      return { fingerprint: node.fingerprint, keyType: "ssh-ed25519" };
    },
    pairFactory: (options) => createWorkbenchPair({
      ...options,
      async review(input) { calls.push("pair"); return { ...input, pairId: "a".repeat(32) }; },
    }),
  });
  const discover = ({ address, sshPort }) => service.post({ action: "discoverHostKey", address, sshPort });
  const single = (server) => service.post({ action: "inspect", ...server });
  const pair = (entry, exit) => service.post({ action: "pairReview", login: "owner", entry, exit });
  for (const denied of [{ ...node, sshPort: 443 }, { ...node, address: excluded[0] },
    { ...node, address: "169.254.169.254" }]) {
    await assert.rejects(discover(denied), { status: 400 });
    await assert.rejects(single(denied), { status: 400 });
    await assert.rejects(pair(denied, other), { status: 400 });
    await assert.rejects(pair(other, denied), { status: 400 });
  }
  assert.deepEqual(calls, []);
  await discover(node);
  const inspected = await single(node);
  await service.post({ action: "close" }, inspected.session);
  const reviewed = await pair(node, other);
  await service.post({ action: "pairClose" }, reviewed.session);
  assert.deepEqual(calls, ["discover", "inspect", "pair"]);
});

test("a flexible listener requires the exact kernel startup receipt", () => {
  const invocation = "a".repeat(32);
  const excluded = ["203.0.113.10", "192.0.2.1", "203.0.113.10"];
  const receipt = { version: 1, invocation, uid: 3900, apiPort: 3184,
    excluded: ["192.0.2.1", "203.0.113.10"], sshPorts: [22, 2222] };
  const accepts = (candidate, start = invocation) =>
    matchesUserTargetEgress(candidate, start, 3900, 3184, excluded, "2222,22");
  assert.equal(accepts(receipt), true);
  assert.equal(accepts(receipt, "b".repeat(32)), false);
  for (const update of [{ version: 2 }, { uid: 3901 }, { apiPort: 3185 },
    { excluded: ["192.0.2.1"] }, { sshPorts: [22] }, { sshPorts: [22, 443] }, { extra: true }]) {
    assert.equal(accepts({ ...receipt, ...update }), false);
  }
  assert.equal(accepts(undefined), false);
});

test("hosted administrator counts are limited to the flexible invitation's verified session", async () => {
  const origin = new URL("https://pilot.example");
  const invitations = Array.from({ length: 2 }, () => randomBytes(32).toString("base64url"));
  const [first, other] = invitations;
  const enrollments = invitations.map((invite, index) => ({
    flexible: true,
    invitationDigest: createHash("sha256").update(invite).digest(),
    service: createGatewayService(() => ({
      async request(input) {
        if (input.action === "inspect") {
          return { state: "protocolInstalled", method: "openvpn", port: 1194 };
        }
        assert.equal(index, 0);
        assert.deepEqual(input, { action: "administrationStatus", method: "openvpn" });
        return { state: "notRegistered" };
      },
      stop() {},
    }), () => true, { scopedAdministration: true }),
  }));
  const post = (invite, input, session) => handleHostedGateway(new Request(origin, {
    method: "POST",
    headers: {
      Host: origin.host, Origin: origin.origin, "Content-Type": "application/json",
      "X-Rookstride-Invite": invite, ...(session && { Authorization: "Bearer " + session }),
    },
    body: JSON.stringify(input),
  }), origin, enrollments);
  const { session, scopedAdministration } = await (await post(first, {
    action: "inspect", address: "192.0.2.10", sshPort: 22,
    fingerprint: "SHA256:" + "A".repeat(43), password: "fixture",
  })).json();
  assert.equal(scopedAdministration, true);
  const request = { action: "administrationStatus" };
  assert.equal((await post(other, request, session)).status, 401);
  assert.equal((await post(first, { ...request, method: "xray" }, session)).status, 400);
  assert.deepEqual(await (await post(first, request, session)).json(), { state: "notRegistered" });
  await post(first, { action: "close" }, session);
});

test("hosted VPN requests require an invitation and the real HTTPS origin", () => {
  const origin = new URL("https://pilot.example");
  const invite = randomBytes(32).toString("base64url");
  const digest = createHash("sha256").update(invite).digest();
  const authorized = { host: origin.host, "x-rookstride-invite": invite };
  const status = (method, headers) =>
    pilotRequestStatus(new Headers(headers), method, origin, digest);
  assert.equal(status("GET", { host: origin.host }), 401);
  assert.equal(
    status("GET", { ...authorized, "x-rookstride-invite": "A".repeat(43) }),
    401,
  );
  assert.equal(
    status("GET", {
      ...authorized,
      host: "other.example",
      "x-forwarded-host": origin.host,
    }),
    403,
  );
  assert.equal(status("GET", authorized), 204);
  assert.equal(status("POST", authorized), 403);
  assert.equal(
    status("POST", { ...authorized, origin: "https://other.example" }),
    403,
  );
  assert.equal(status("POST", { ...authorized, origin: origin.origin }), 0);
});

test("hosted invitations isolate real gateway session capabilities and target selection", async () => {
  const origin = new URL("https://pilot.example");
  const invitations = Array.from({ length: 4 }, () => randomBytes(32).toString("base64url"));
  const records = invitations.map((invite, index) => ({
    inviteHash: createHash("sha256").update(invite).digest("hex"),
    server: {
      version: index === 0 ? 2 : 1,
      address: `192.0.2.${index + 10}`,
      sshPort: 22,
      fingerprint: "SHA256:" + "ABCD"[index].repeat(43),
      ...(index === 0 && { keyType: "ecdsa-sha2-nistp256" }),
    },
  }));
  const accepted = parsePilotEnrollments(records, () => true);
  assert.equal(accepted.length, 4);
  assert.throws(() => parsePilotEnrollments([...records, records[0]], () => true));
  assert.throws(() => parsePilotEnrollments([records[0], records[0]], () => true));
  assert.throws(() => parsePilotEnrollments([{ ...records[0], invite: invitations[0] }], () => true));
  const requests = [];
  const installStates = ["protocolFailed", "protocolInstalled", "protocolRunning"];
  const services = accepted.map((entry, index) => ({
    ...entry,
    service: createGatewayService(() => ({
      async request(input) {
        requests.push([index, input.action]);
        if (input.action === "protocolReview") return { port: 443 };
        if (input.action === "protocolApply") return { state: "protocolRunning", method: "xray" };
        if (input.action === "protocolStatus") return { state: installStates[index], method: "xray", port: 443 };
        return { state: "ready", os: "Ubuntu 24.04" };
      },
      stop() {},
    }), (target) => target === entry.server.address, {
      allowEcdsa: Boolean(entry.server.keyType), availableMethods: ["xray"],
    }),
  }));
  async function call(invitation, payload, token, requestOrigin = origin.origin) {
    return handleHostedGateway(new Request(new URL("/vpn/api", origin), {
      method: payload ? "POST" : "GET",
      headers: {
        host: origin.host, origin: requestOrigin,
        "x-rookstride-invite": invitation,
        ...(payload && { "Content-Type": "application/json" }),
        ...(token && { Authorization: `Bearer ${token}` }),
      },
      ...(payload && { body: JSON.stringify(payload) }),
    }), origin, services);
  }
  const inspect = (index) => {
    const { version, ...ssh } = records[index].server;
    return { ...ssh, action: "inspect", password: "test-fixture-only" };
  };
  assert.equal((await call(invitations[0])).headers.get("X-Rookstride-ECDSA"), "1");
  assert.equal((await call(invitations[1])).headers.get("X-Rookstride-ECDSA"), null);
  assert.equal((await call(invitations[0], inspect(1))).status, 400);
  assert.equal((await call(invitations[0], inspect(0), undefined, "https://foreign.example")).status, 403);
  assert.deepEqual(requests, []);
  const opened = await Promise.all(invitations.map(async (invite, i) => (await call(invite, inspect(i))).json()));
  assert.equal(new Set(opened.map(({ session }) => session)).size, 4);
  for (let i = 0; i < opened.length; i++) {
    const other = (i + 1) % opened.length;
    assert.equal((await call(invitations[i], undefined, opened[i].session)).status, 200);
    for (const payload of [undefined, { action: "profile" }, { action: "close" }]) {
      const forbidden = await call(invitations[i], payload, opened[other].session);
      assert.equal(forbidden.status, 401);
      assert.equal(forbidden.headers.get("Cache-Control"), "no-store");
    }
  }
  assert.equal((await call(invitations[0], inspect(0))).status, 409);
  assert.equal(requests.length, 4);
  const active = opened.slice(0, 3);
  const install = (index, input) => call(invitations[index], input, active[index].session).then((reply) => {
    assert.equal(reply.status, 200);
    return reply.json();
  });
  const reviewed = await Promise.all(active.map((_, index) => install(index, {
    action: "protocolReview", method: "xray", login: "fixture-owner",
  })));
  const started = await Promise.all(reviewed.map(({ review }, index) => install(index, {
    action: "protocolApply", review, confirmed: true,
  })));
  assert(started.every(({ state }) => state === "protocolRunning"));
  const observed = await Promise.all(active.map((_, index) => install(index, { action: "protocolStatus" })));
  assert.deepEqual(observed.map(({ state }) => state), installStates);
  installStates[2] = "protocolInstalled";
  assert.equal((await install(2, { action: "protocolStatus" })).state, "protocolInstalled");
  await Promise.all(opened.map(({ session }, i) => call(invitations[i], { action: "close" }, session)));
});

test("hosted pair invitations reserve both roles exclusively and refuse standalone actions", async () => {
  const origin = new URL("https://pilot.example");
  const invite = randomBytes(32).toString("base64url");
  const inviteHash = createHash("sha256").update(invite).digest("hex");
  const entry = { version: 2, address: "192.0.2.20", sshPort: 22,
    fingerprint: "SHA256:" + "A".repeat(43), keyType: "ecdsa-sha2-nistp256" };
  const exit = { version: 1, address: "192.0.2.21", sshPort: 22,
    fingerprint: "SHA256:" + "B".repeat(43) };
  const row = { entry, exit, inviteHash };
  const [enrollment] = parsePilotEnrollments([row], () => true);
  assert.throws(() => parsePilotEnrollments([{ ...row, exit: entry }], () => true));
  assert.throws(() => parsePilotEnrollments([row, { server: exit, inviteHash: "c".repeat(64) }], () => true));
  assert.throws(() => parsePilotEnrollments([{ ...row, server: entry }], () => true));
  let reviews = 0;
  const service = createEnrolledPairService(enrollment.pair, (options) => createWorkbenchPair({
    ...options,
    async review(input) {
      reviews++;
      return { login: input.login, exitProtocol: input.exitProtocol, entry: { address: entry.address, ubuntu: "24.04" },
        exit: { address: exit.address, ubuntu: "26.04" } };
    },
  }), { allowMixedExits: true });
  const nodes = [entry, exit].map(({ version, ...node }) => ({ ...node, password: "test-fixture-only" }));
  const request = (body, token, invitation = invite) => handleHostedGateway(new Request(new URL("/vpn/api", origin), {
    method: body ? "POST" : "GET",
    headers: { host: origin.host, origin: origin.origin, "X-Rookstride-Invite": invitation,
      ...(body && { "Content-Type": "application/json" }),
      ...(token && { Authorization: `Bearer ${token}` }) },
    ...(body && { body: JSON.stringify(body) }),
  }), origin, [{ ...enrollment, service, pairExitChoices: true }]);
  const admission = await request();
  assert.equal(admission.status, 204);
  assert.equal(admission.headers.get("X-Rookstride-Pair"), "1");
  assert.equal(admission.headers.get("X-Rookstride-Pair-Exit-Choices"), "1");
  assert.equal(admission.headers.get("X-Rookstride-Pair-Rebuild"), null);
  const refused = await request(undefined, undefined, "x".repeat(43));
  assert.equal(refused.status, 401);
  assert.equal(refused.headers.get("X-Rookstride-Pair-Exit-Choices"), null);
  const review = { action: "pairReview", login: "fixture-entry", entry: nodes[0], exit: nodes[1], exitProtocol: "xray" };
  assert.equal((await request({ action: "inspect", ...nodes[0] })).status, 400);
  assert.equal((await request({ ...review, entry: nodes[1], exit: nodes[0] })).status, 400);
  assert.equal((await request({ ...review, exit: { ...nodes[1], fingerprint: entry.fingerprint } })).status, 400);
  assert.equal((await request({ action: "pairRebuildStatus" })).status, 400);
  assert.equal(reviews, 0);
  const opened = await request(review);
  assert.equal(opened.status, 200);
  const { session, pair } = await opened.json();
  assert.equal(pair.exitProtocol, "xray");
  assert.equal((await request({ action: "pairStatus" }, session)).status, 200);
  assert.equal((await request({ action: "pairStatus" }, session, "x".repeat(43))).status, 401);
  assert.equal((await request({ action: "pairProfile" }, "x".repeat(43))).status, 401);
  assert.equal((await request({ action: "pairClose" }, session)).status, 200);
});

test("a mixed fixed enrollment can choose either setup without crossing its three target roles", async () => {
  const origin = new URL("https://pilot.example");
  const invitation = randomBytes(32).toString("base64url");
  const inviteHash = createHash("sha256").update(invitation).digest("hex");
  const server = (address, pin) => ({
    version: 1, address, sshPort: 22, fingerprint: "SHA256:" + pin.repeat(43),
  });
  const entry = server("192.0.2.11", "A");
  const exit = server("192.0.2.12", "B");
  const single = server("192.0.2.13", "C");
  const [enrollment] = parsePilotEnrollments([{ entry, exit, server: single, inviteHash }], () => true);
  assert.throws(() => parsePilotEnrollments([{ entry, exit, server: entry, inviteHash }], () => true));
  const before = [];
  const service = createEnrolledPairService(enrollment.pair, (options) => createWorkbenchPair({
    ...options,
    async review(input) {
      before.push("pair");
      return { entry, exit, login: input.login, entryProtocol: input.entryProtocol, exitProtocol: input.exitProtocol };
    },
  }), {
    allowMixedExits: true, allowAllPairMethods: true,
    standalone: { server: single, open: () => ({
      async request() { before.push("single"); return { state: "ready", os: "Ubuntu 26.04" }; },
      stop() {},
    }) },
  });
  const admission = handleHostedGateway(new Request(origin, {
    headers: { host: origin.host, "X-Rookstride-Invite": invitation },
  }), origin, [{ ...enrollment, allPairMethods: true, service }]);
  assert.equal(admission.headers.get("X-Rookstride-Setup-Choices"), "1");
  assert.equal(admission.headers.get("X-Rookstride-All-Pair-Methods"), "1");
  const node = ({ version, ...record }) => ({ ...record, password: "fixture" });
  await assert.rejects(service.post({ action: "inspect", ...node(entry) }), { status: 400 });
  const plan = { action: "pairReview", login: "owner", entry: node(entry), exit: node(exit),
    entryProtocol: "hysteria2", exitProtocol: "naive" };
  await assert.rejects(service.post({ ...plan, exit: node(single) }), { status: 400 });
  assert.deepEqual(before, []);
  const own = await service.post({ action: "inspect", ...node(single) });
  await service.post({ action: "close" }, own.session);
  const pair = await service.post(plan);
  assert.equal(pair.pair.exitProtocol, "naive");
  await service.post({ action: "pairClose" }, pair.session);
  assert.deepEqual(before, ["single", "pair"]);
});

test("an opted-in fixed invitation reviews and reopens replacements only on its pinned hosts", async () => {
  const server = (last, pin) => ({
    version: 1, address: `192.0.2.${last}`, sshPort: 22, fingerprint: "SHA256:" + pin.repeat(43),
  });
  const [entry, exit, spare, foreign] = [server(30, "A"), server(31, "B"), server(32, "C"), server(33, "D")];
  const node = ({ version, ...target }) => ({ ...target, password: "fixture" });
  const seen = [];
  const service = createEnrolledPairService({ entry, exit }, (options) => createWorkbenchPair({
    ...options,
    async adopt(input) {
      seen.push(input.exit.address);
      return { entry: { ...input.entry, ubuntu: "24.04" }, exit: { ...input.exit, ubuntu: "24.04" }, login: "owner", exitProtocol: "xray" };
    },
    async memberReview({ candidate, review, role }) {
      assert.equal(role, "exit");
      seen.push(candidate.address);
      return { state: "candidateReady", entry: review.entry, currentExit: review.exit,
        candidate: { address: candidate.address, os: "Ubuntu 24.04" }, topologyRevision: 1,
        candidateReview: { ...review, exit: candidate }, roster: "1".repeat(64), bridge: "2".repeat(64) };
    },
  }), { allowMemberReplacement: true, standalone: { server: spare } });

  const adopt = { action: "pairAdopt", entry: node(entry), exit: node(exit) };
  await assert.rejects(service.post({ ...adopt, exit: node(foreign) }), { status: 400 });
  await assert.rejects(service.post({ action: "pairInspect", entry: node(entry), exit: node(spare) }), { status: 400 });
  await assert.rejects(service.post({ action: "inspect", ...node(entry) }), { status: 400 });
  assert.deepEqual(seen, []);
  const { session, pair } = await service.post(adopt);
  assert.equal(pair.memberReplacement, true);
  const enrolledIdentity = service.assistantPairIdentity(session);
  assert.equal(typeof enrolledIdentity, "symbol");
  assert.equal(service.assistantPairIdentity("foreign-session"), undefined);
  const review = { action: "pairExitReplacementReview", role: "exit", candidate: node(spare) };
  await assert.rejects(service.post({ ...review, candidate: node(foreign) }, session), { status: 400 });
  await assert.rejects(service.post({ ...review, candidate: { ...node(spare), fingerprint: foreign.fingerprint } }, session), { status: 400 });
  assert.equal((await service.post(review, session)).state, "candidateReady");
  await service.post({ action: "pairClose" }, session);
  const reopened = await service.post({ ...adopt, exit: node(spare) });
  assert.equal(reopened.pair.exit.address, spare.address);
  assert.notEqual(service.assistantPairIdentity(reopened.session), enrolledIdentity);
  assert.equal(service.assistantPairIdentity(session), undefined);
  await service.post({ action: "pairClose" }, reopened.session);
  assert.deepEqual(seen, [exit.address, spare.address, spare.address]);
  assert.throws(() => createEnrolledPairService({ entry, exit }, undefined, { allowMemberReplacement: true }));
});

test("hosted rebuild reattaches the same operation after restart and admits only verified replacement pins", async () => {
  const origin = new URL("https://pilot.example");
  const invite = randomBytes(32).toString("base64url");
  const inviteHash = createHash("sha256").update(invite).digest("hex");
  const entry = { version: 1, address: "192.0.2.24", sshPort: 22, fingerprint: "SHA256:" + "A".repeat(43) };
  const exit = { version: 2, address: "192.0.2.26", sshPort: 22, fingerprint: "SHA256:" + "B".repeat(43),
    keyType: "ecdsa-sha2-nistp256" };
  const [admission] = parsePilotEnrollments([{ entry, exit, inviteHash }], () => true);
  const original = {
    entry: { ...entry, keyType: "ssh-ed25519", ubuntu: "24.04" }, exit: { ...exit, ubuntu: "26.04" }, login: "owner",
  };
  const directory = "/owner-only-journal";
  assert.equal(isolatedPairRebuild([admission], directory), true);
  assert.equal(isolatedPairRebuild([admission, { server: entry }], directory), false);
  assert.equal(isolatedPairRebuild([{ server: entry }], directory), false);
  assert.equal(isolatedPairRebuild([admission], "./relative"), false);
  const operation = "a".repeat(32);
  const prepared = {
    operation, review: original,
    members: {
      entry: { ubuntu: "24.04", boot: "BIOS", diskBytes: 32 * 1024 ** 3, fingerprint: "SHA256:" + "C".repeat(43), job: "1".repeat(32) },
      exit: { ubuntu: "26.04", boot: "EFI", diskBytes: 32 * 1024 ** 3, fingerprint: "SHA256:" + "D".repeat(43), job: "2".repeat(32) },
    },
  };
  const returned = {
    entry: { ...entry, version: 2, keyType: "ecdsa-sha2-nistp256", fingerprint: prepared.members.entry.fingerprint, ubuntu: "24.04" },
    exit: { ...exit, fingerprint: prepared.members.exit.fingerprint, ubuntu: "26.04" }, login: "owner",
  };
  const credentials = (pair) => Object.fromEntries(["entry", "exit"].map((role) => {
    const { version, ubuntu, ...node } = pair[role];
    return [role, { ...node, password: "ssh-fixture" }];
  }));
  const originalNodes = credentials(admission.pair);
  const returnedNodes = credentials(returned);
  const archive = Buffer.alloc(2400, 17).toString("base64");
  const password = "archive-passphrase-fixture";
  let saved = null;
  let runs = 0;
  let running = Promise.withResolvers();
  let validatedWorkers = 0;
  const configuration = {
    rebuildDirectory: directory,
    openPairWorker(scope) { validatedWorkers++; return { scope }; },
    createRebuild({ directory: actual, openWorker }) {
      assert.equal(actual, directory);
      assert.throws(() => openWorker({ role: "entry", server: exit }), /enrollment mismatch/);
      openWorker({ role: "entry", server: entry });
      return {
        journalStatus: () => saved,
        async review({ targets, ubuntu, encrypted, passphrase }) {
          assert.deepEqual(targets, originalNodes);
          assert.deepEqual(ubuntu, { entry: "24.04", exit: "26.04" });
          assert.equal(encrypted.toString("base64"), archive);
          assert.equal(passphrase, password);
          saved = { record: prepared, started: false };
          return prepared;
        },
        async run({ targets, encrypted, passphrase, resumeRestore, onProgress }) {
          assert.deepEqual(targets, originalNodes);
          assert.equal(encrypted.toString("base64"), archive);
          assert.equal(passphrase, password);
          assert.equal(resumeRestore, runs > 0);
          runs++;
          saved.started = true;
          onProgress({ role: "exit", state: "rebooting", privateMaterial: password });
          return running.promise;
        },
      };
    },
  };
  const service = () => createEnrolledPairService(admission.pair, (options) => createWorkbenchPair({
    ...options,
    adopt: async (nodes) => nodes.entry.fingerprint === entry.fingerprint ? original : returned,
  }), configuration);
  let current = service();
  const send = (body, session, { invitation = invite, recovery = true } = {}) => handleHostedGateway(
    new Request(new URL("/vpn/api", origin), {
      method: body ? "POST" : "GET",
      headers: {
        host: origin.host, origin: origin.origin, "X-Rookstride-Invite": invitation,
        ...(body && { "Content-Type": "application/json" }),
        ...(session && { Authorization: "Bearer " + session }),
        ...(recovery && { "X-Rookstride-Recovery": "1" }),
      },
      ...(body && { body: JSON.stringify(body) }),
    }), origin, [{ ...admission, pairRebuild: true, service: current }],
  );
  assert.equal((await send()).headers.get("X-Rookstride-Pair-Rebuild"), "1");
  const { session } = await (await send({ action: "pairAdopt", ...originalNodes })).json();
  assert.equal(typeof current.assistantPairIdentity(session), "symbol");
  const review = { action: "pairRebuildReview", entryUbuntu: "24.04", exitUbuntu: "26.04", archive, password, confirmed: true };
  assert.equal((await send(review, session, { recovery: false })).status, 413);
  assert.equal((await send(review, "x".repeat(43))).status, 413);
  assert.equal((await send({ ...review, action: "pairRebuildStatus" }, session)).status, 413);
  const approved = await (await send(review, session)).json();
  assert.equal(approved.operation, operation);
  assert.equal(current.assistantPairIdentity(session), undefined);
  assert.deepEqual(Object.keys(approved.exit), ["ubuntu", "boot", "diskBytes", "fingerprint"]);
  assert.doesNotMatch(JSON.stringify(approved), /ssh-fixture|archive-passphrase|job/);
  const start = { action: "pairRebuildStart", operation, confirmation: pairRebuildConfirmation };
  assert.equal((await send({ ...start, confirmation: "yes" }, session)).status, 409);
  assert.equal((await send({ ...start, operation: "b".repeat(32) }, session)).status, 409);
  const begun = await (await send(start, session)).json();
  assert.equal(begun.state, "rebuilding");
  assert.equal(current.assistantPairIdentity(session), undefined);
  assert.deepEqual(begun.progress, { role: "exit", state: "rebooting" });
  assert.equal((await send(start, session)).status, 409);
  assert.equal((await send({ action: "pairClose" }, session)).status, 409);
  assert.equal((await send({ action: "pairManage" }, session)).status, 409);
  assert.equal(runs, 1);

  running.reject(Object.assign(new Error(password), { code: "ubuntu-return-pending" }));
  await flush();
  current = service();
  assert.equal(validatedWorkers, 2);
  const status = { action: "pairRebuildStatus" };
  assert.equal((await send(status, session)).status, 401);
  assert.equal((await send(status, undefined, { invitation: "x".repeat(43) })).status, 401);
  assert.deepEqual(await (await send(status)).json(), { operation, state: "needsAttention" });
  const reconnect = { action: "pairRebuildReconnect", operation, ...originalNodes };
  assert.equal((await send({ ...reconnect, entry: originalNodes.exit, exit: originalNodes.entry })).status, 400);
  assert.equal((await send({ ...reconnect, ...returnedNodes })).status, 400);
  assert.equal((await send({ action: "pairAdopt", ...originalNodes })).status, 409);
  const recovered = await (await send(reconnect)).json();
  assert.equal(recovered.state, "needsAttention");
  assert.equal(recovered.entry.fingerprint, approved.entry.fingerprint);
  const fresh = recovered.session;
  assert.notEqual(fresh, session);
  assert.equal((await send(start, fresh)).status, 409);
  running = Promise.withResolvers();
  const resume = { ...start, action: "pairRebuildResume", archive, password };
  assert.equal((await send(resume, session)).status, 413);
  assert.equal((await send(resume, fresh, { recovery: false })).status, 413);
  assert.equal((await (await send(resume, fresh)).json()).state, "rebuilding");
  saved.restored = { operation, state: "restored", review: returned };
  running.resolve(saved.restored);
  await flush();
  assert.equal((await (await send(status, fresh)).json()).state, "restored");
  assert.equal((await send({ action: "pairClose" }, fresh)).status, 200);
  assert.equal((await send({ action: "pairAdopt", ...originalNodes })).status, 400);
  assert.equal((await send({ action: "pairAdopt", ...returnedNodes })).status, 200);
  assert.equal(runs, 2);
});

test("reader discovery keeps rental, partnerships and public guidance separate from services", () => {
  for (const path of ["/rent-a-server", "/providers", "/journal", "/docs/assistant", "/agents", "/connect", "/how-it-works"])
    assert.ok(indexableSitePaths.includes(path), path);
  for (const path of ["/mcp", "/manage", "/admin", "/api", "/status", "/vpn"])
    assert.ok(!indexableSitePaths.includes(path), path);
});
