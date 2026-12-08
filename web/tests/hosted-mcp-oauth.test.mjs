import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { discoverOAuthServerInfo, exchangeAuthorization, extractWWWAuthenticateParams,
  startAuthorization } from "@modelcontextprotocol/sdk/client/auth.js";
import { probeManaged } from "../src/lib/public-status.ts";
import { createHostedMcpOAuth } from "../src/lib/hosted-mcp-oauth.mjs";
import { createPilotAssistant } from "../src/lib/pilot-assistant.mjs";

const redirect = "http://127.0.0.1:45678/callback";
const codexRedirect = "http://127.0.0.1:44165/callback";
const clients = [{ id: "studio", name: "Studio client", redirectUris: [redirect] },
  { id: "desktop", name: "Desktop client", redirectUris: [redirect] },
  { id: "rookstride-codex", name: "Codex CLI", redirectUris: [codexRedirect] }];
const clientInfo = { client_id: "studio", redirect_uris: [redirect], token_endpoint_auth_method: "none" };

async function fixture(t, { dedicated = false } = {}) {
  let oauth;
  async function listen() {
    const server = createServer(async (incoming, outgoing) => {
      try {
        const url = new URL(incoming.url, base);
        const request = new Request(url, { method: incoming.method, headers: incoming.headers,
          ...(incoming.method === "POST" && { body: Readable.toWeb(incoming), duplex: "half" }) });
        const response = await oauth.handle(request) ?? new Response(null, { status: 404 });
        outgoing.writeHead(response.status, Object.fromEntries(response.headers));
        outgoing.end(Buffer.from(await response.arrayBuffer()));
      } catch {
        outgoing.writeHead(500).end();
      }
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const base = new URL("http://127.0.0.1:" + server.address().port);
    t.after(() => new Promise((done) => { server.close(done); server.closeAllConnections(); }));
    return base;
  }
  const origin = await listen();
  const resourceOrigin = dedicated ? await listen() : undefined;
  const resource = resourceOrigin ? new URL("/mcp", resourceOrigin) : new URL("/vpn/mcp", origin);
  const issuer = new URL("/vpn/oauth", origin);
  let time = Date.now();
  const assistant = createPilotAssistant(origin, () => time);
  const session = randomBytes(32).toString("base64url");
  const service = { get(token) { if (token !== session) throw new Error("closed"); return { state: "installed" }; } };
  const authorize = (request) => assistant.authorize(request, service);
  oauth = createHostedMcpOAuth({ origin, resourceOrigin, clients, authorize, assistant, now: () => time });
  const unauthenticated = await fetch(resource, { method: "POST" });
  assert.equal(unauthenticated.status, 401);
  const challenge = extractWWWAuthenticateParams(unauthenticated);
  assert.equal(challenge.scope, "vpn.workspace");
  const { authorizationServerUrl, resourceMetadata, authorizationServerMetadata: metadata } =
    await discoverOAuthServerInfo(resource, { resourceMetadataUrl: challenge.resourceMetadataUrl });
  assert.equal(resourceMetadata.resource, resource.href);
  assert.equal(authorizationServerUrl, issuer.href);
  assert.deepEqual(metadata.code_challenge_methods_supported, ["S256"]);

  async function begin(audience = resource) {
    const { authorizationUrl, codeVerifier } = await startAuthorization(issuer, {
      metadata, clientInformation: clientInfo, redirectUrl: redirect, resource: audience, scope: "vpn.workspace", state: "client-state",
    });
    const open = await fetch(authorizationUrl, { redirect: "manual" });
    assert.equal(open.status, 302);
    assert.equal(new URL(open.headers.get("location")).origin, origin.origin);
    assert.doesNotMatch(open.headers.get("set-cookie"), /; Domain=/i);
    const handle = new URL(open.headers.get("location")).hash.slice("#assistant-request=".length);
    const cookie = open.headers.get("set-cookie").split(";")[0];
    assert.match(handle, /^[A-Za-z0-9_-]{43}$/);
    return { authorizationUrl, handle, cookie, codeVerifier };
  }
  const decide = (flow, decision, changes) => fetch(new URL("/vpn/oauth/consent", origin), { method: "POST", headers: {
    origin: origin.origin, cookie: flow.cookie, "x-rookstride-oauth-request": flow.handle,
    "x-rookstride-oauth-decision": decision, authorization: "Bearer " + session,
    "x-rookstride-assistant-mode": "single", "x-rookstride-assistant-access": "create", ...changes,
  } });
  async function approve(flow) {
    const response = await decide(flow, "approve");
    assert.equal(response.status, 200);
    const url = new URL((await response.json()).redirect);
    assert.equal(url.origin + url.pathname, redirect);
    assert.equal(url.searchParams.get("iss"), issuer.href);
    assert.equal(url.searchParams.get("state"), "client-state");
    return url.searchParams.get("code");
  }
  const exchange = (flow, code, changes) => exchangeAuthorization(issuer, {
    metadata, clientInformation: clientInfo, authorizationCode: code, codeVerifier: flow.codeVerifier,
    redirectUri: redirect, resource, ...changes,
  });
  const status = (token) => fetch(resource, { method: "POST", headers: { authorization: "Bearer " + token } });
  const revokeOwner = () => authorize(new Request(new URL("/vpn/api", origin), { method: "POST", headers: {
    authorization: "Bearer " + session, "x-rookstride-assistant-mode": "single", "x-rookstride-assistant-access": "revoke",
  } }));
  return { origin, resource, status, begin, decide, approve, exchange, revokeOwner, assistant, oauth,
    advance: (duration) => { time += duration; } };
}

test("a registered SDK client discovers, authorizes and uses a workspace grant through the OAuth resource", async (t) => {
  const f = await fixture(t);
  const flow = await f.begin();
  assert.deepEqual(await (await f.decide(flow, "inspect")).json(), { clientName: "Studio client", redirectOrigin: new URL(redirect).origin });
  const code = await f.approve(flow);
  const result = await f.exchange(flow, code);
  assert.match(result.access_token, /^rs_oauth_[A-Za-z0-9_-]{43}$/);
  assert.equal(result.refresh_token, undefined);
  assert.equal(f.assistant.isActiveGrant(result.access_token), false);
  const client = new Client({ name: "registered-workspace-client", version: "1" });
  t.after(() => client.close());
  await client.connect(new StreamableHTTPClientTransport(f.resource, {
    requestInit: { headers: { authorization: "Bearer " + result.access_token } },
  }));
  const tools = await client.listTools();
  assert.ok(tools.tools.some(({ name }) => name === "vpn_status"));
  const report = await client.callTool({ name: "vpn_status", arguments: {} });
  assert.deepEqual(JSON.parse(report.content[0].text), { state: "installed", mode: "single", method: "ikev2" });
  await f.revokeOwner();
  assert.equal((await f.status(result.access_token)).status, 401);
});

test("dedicated resource discovery, owner consent and SDK calls bind each token to one exact audience", async (t) => {
  const f = await fixture(t, { dedicated: true });
  const alternate = new URL("/vpn/mcp", f.origin);
  const metadata = await (await fetch(new URL("/.well-known/oauth-protected-resource/vpn/mcp", f.origin))).json();
  assert.equal(metadata.resource, alternate.href);
  assert.equal(metadata.rookstride_preferred_resource, f.resource.href);
  for (const path of ["/vpn/mcp", "/vpn/api", "/vpn/oauth/authorize", "/vpn/oauth/consent", "/.well-known/oauth-authorization-server/vpn/oauth"])
    assert.equal((await fetch(new URL(path, f.resource))).status, 404);
  assert.equal((await fetch(new URL("/mcp", f.origin))).status, 404);
  for (const audience of [f.resource, alternate]) {
    const other = audience === f.resource ? alternate : f.resource;
    const flow = await f.begin(audience);
    const code = await f.approve(flow);
    await assert.rejects(f.exchange(flow, code, { resource: other }));
    const token = (await f.exchange(flow, code, { resource: audience })).access_token;
    const headers = { authorization: "Bearer " + token };
    const wrong = await fetch(other, { method: "POST", headers });
    assert.equal(wrong.status, 401);
    assert.equal((await fetch(audience, { method: "POST", headers: { ...headers, origin: other.origin } })).status, 403);
    // fetch normalizes Host to the destination. Exercise the handler with the actual mismatched header.
    const mismatchedHost = new Request(audience, { method: "POST", headers: { ...headers, host: other.host } });
    assert.equal((await f.oauth.handle(mismatchedHost)).status, 403);
    const client = new Client({ name: "dedicated-resource-check", version: "1" });
    try {
      await client.connect(new StreamableHTTPClientTransport(audience, { requestInit: { headers } }));
      const result = await client.callTool({ name: "vpn_status", arguments: {} });
      assert.equal(JSON.parse(result.content[0].text).state, "installed");
    } finally { await client.close(); }
    await f.revokeOwner();
    assert.equal((await fetch(audience, { method: "POST", headers })).status, 401);
  }
});

test("native Codex CLI signs in with the registered public client and fixed callback", {
  skip: !process.env.ROOKSTRIDE_CODEX_CLI, timeout: 30_000,
}, async t => {
  const f = await fixture(t, { dedicated: true });
  const settingsDir = await mkdtemp(join(tmpdir(), "rookstride-codex-login-"));
  t.after(() => rm(settingsDir, { recursive: true, force: true }));
  await writeFile(join(settingsDir, "config.toml"), [
    'mcp_oauth_credentials_store = "file"',
    '[mcp_servers.rookstride]',
    'url = "' + f.resource.href + '"',
    '[mcp_servers.rookstride.oauth]',
    'client_id = "rookstride-codex"',
    'callback_url = "' + codexRedirect + '"',
    'callback_port = 44165',
  ].join("\n"), { mode: 0o600 });
  const child = spawn(process.env.ROOKSTRIDE_CODEX_CLI, ["mcp", "login", "--no-browser", "rookstride"], {
    cwd: settingsDir, env: { PATH: process.env.PATH, CODEX_HOME: settingsDir, NO_COLOR: "1" },
    stdio: ["pipe", "pipe", "pipe"],
  });
  t.after(() => { if (child.exitCode === null) child.kill(); });
  const exited = once(child, "exit");
  const authUrl = await new Promise((resolve, reject) => {
    let text = "";
    const collect = chunk => {
      text += chunk.toString();
      const match = text.match(/https?:\/\/[^\s]+\/vpn\/oauth\/authorize\?[^\s]+(?=\s)/);
      if (match) resolve(new URL(match[0]));
    };
    child.stdout.on("data", collect);
    child.stderr.on("data", collect);
    child.once("error", reject);
    child.once("exit", () => reject(new Error("Codex exited before requesting authorization")));
  });
  assert.equal(authUrl.origin, f.origin.origin);
  assert.equal(authUrl.searchParams.get("client_id"), "rookstride-codex");
  assert.equal(authUrl.searchParams.get("redirect_uri"), codexRedirect);
  assert.deepEqual(authUrl.searchParams.getAll("resource"), [f.resource.href]);
  const open = await fetch(authUrl, { redirect: "manual" });
  assert.equal(open.status, 302);
  const handle = new URL(open.headers.get("location")).hash.slice("#assistant-request=".length);
  const cookie = open.headers.get("set-cookie").split(";")[0];
  const flow = { handle, cookie };
  const inspection = await (await f.decide(flow, "inspect")).json();
  assert.equal(inspection.clientName, "Codex CLI");
  const approval = await f.decide(flow, "approve");
  assert.equal(approval.status, 200);
  const callback = new URL((await approval.json()).redirect);
  assert.equal(callback.origin + callback.pathname, codexRedirect);
  child.stdin.end(callback.href + "\n");
  assert.equal((await exited)[0], 0);
  const store = await readFile(join(settingsDir, ".credentials.json"), "utf8");
  const token = store.match(/rs_oauth_[A-Za-z0-9_-]{43}/)?.[0];
  assert.ok(token, "Codex stored the issued token in its isolated credential file");
  const client = new Client({ name: "codex-issued-token-check", version: "1" });
  try {
    await client.connect(new StreamableHTTPClientTransport(f.resource, {
      requestInit: { headers: { authorization: "Bearer " + token } },
    }));
    const result = await client.callTool({ name: "vpn_status", arguments: {} });
    assert.equal(JSON.parse(result.content[0].text).state, "installed");
  } finally { await client.close(); }
  await f.revokeOwner();
  assert.equal((await f.status(token)).status, 401);
});

test("consent and token exchange bind the browser, client, redirect, resource and S256 verifier", async (t) => {
  const f = await fixture(t);
  const flow = await f.begin();
  for (const [key, value] of [["client_id", "other"], ["redirect_uri", redirect + "/other"], ["resource", "https://wrong.example/"],
    ["code_challenge_method", "plain"], ["scope", "arbitrary"]]) {
    const url = new URL(flow.authorizationUrl);
    url.searchParams.set(key, value);
    const response = await fetch(url, { redirect: "manual" });
    assert.equal(response.status, 400);
    assert.equal(response.headers.get("location"), null);
  }
  assert.equal((await f.decide(flow, "approve", { cookie: "" })).status, 403);
  assert.equal((await f.decide(flow, "approve", { origin: "https://foreign.example" })).status, 403);
  assert.equal((await f.decide(flow, "approve", { authorization: "Bearer denied" })).ok, false);
  const code = await f.approve(flow);
  assert.equal((await f.decide(flow, "approve")).status, 403);
  for (const changes of [{ clientInformation: { ...clientInfo, client_id: "desktop" } }, { codeVerifier: "b".repeat(64) },
    { redirectUri: redirect + "/other" }, { resource: new URL("/another-mcp", f.origin) }]) {
    await assert.rejects(f.exchange(flow, code, changes));
  }
  const token = (await f.exchange(flow, code)).access_token;
  await assert.rejects(f.exchange(flow, code));
  assert.equal((await f.status(token)).status, 401);
});

test("denial, code expiry, client revocation, owner revocation before exchange and token expiry", async (t) => {
  const f = await fixture(t);
  const denied = await f.begin();
  const deny = await f.decide(denied, "deny");
  assert.equal(new URL((await deny.json()).redirect).searchParams.get("error"), "access_denied");
  assert.equal((await f.decide(denied, "approve")).status, 403);
  const stale = await f.begin();
  const staleCode = await f.approve(stale);
  f.advance(61_000);
  await assert.rejects(f.exchange(stale, staleCode));

  const revoked = await f.begin();
  const code = await f.approve(revoked);
  await f.revokeOwner();
  await assert.rejects(f.exchange(revoked, code));

  const fresh = await f.begin();
  const token = (await f.exchange(fresh, await f.approve(fresh))).access_token;
  const release = (id) => fetch(new URL("/vpn/oauth/revoke", f.origin), { method: "POST",
    body: new URLSearchParams({ client_id: id, token }) });
  assert.equal((await release("desktop")).status, 200);
  assert.notEqual((await f.status(token)).status, 401);
  assert.equal((await release("studio")).status, 200);
  assert.equal((await f.status(token)).status, 401);

  const end = await f.begin();
  const expiring = (await f.exchange(end, await f.approve(end))).access_token;
  f.advance(10 * 60_000);
  assert.equal((await f.status(expiring)).status, 401);
});

test("managed status verifies the dedicated sign-in challenge and metadata without authorization or worker dispatch", async () => {
  const origin = new URL("https://workspace.example");
  const resourceOrigin = new URL("https://mcp.example");
  const noDispatch = () => assert.fail("Status discovery dispatched a privileged operation");
  const oauth = createHostedMcpOAuth({ origin, resourceOrigin, clients, authorize: noDispatch,
    assistant: { isActiveGrant: noDispatch, handle: noDispatch } });
  let sparseChallenge = false;
  const requests = [];
  async function probe(port, host, path, body) {
    assert.equal(port, 3105);
    assert.equal(body, undefined);
    requests.push([host, path]);
    const response = await oauth.handle(new Request("https://" + host + path, { headers: { host } }));
    return { status: response.status, headers: sparseChallenge ? {} : Object.fromEntries(response.headers), body: await response.text() };
  }
  assert.equal(await probeManaged(origin, probe), true);
  assert.deepEqual(requests, [
    [origin.host, "/.well-known/oauth-protected-resource/vpn/mcp"],
    [resourceOrigin.host, "/mcp"],
    [resourceOrigin.host, "/.well-known/oauth-protected-resource/mcp"],
  ]);
  sparseChallenge = true;
  assert.equal(await probeManaged(origin, probe), false);
  assert.equal(await probeManaged(origin, async () => { throw new Error("offline"); }), undefined);
});
