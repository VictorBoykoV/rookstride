import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { getOAuthProtectedResourceMetadataUrl } from "@modelcontextprotocol/sdk/server/auth/router.js";

const scope = "vpn.workspace";
const issuerPath = "/vpn/oauth";
const resourcePath = "/vpn/mcp";
const asMetadataPath = "/.well-known/oauth-authorization-server" + issuerPath;
const opaque = /^[A-Za-z0-9_-]{43}$/;
const verifierPattern = /^[A-Za-z0-9._~-]{43,128}$/;
const safeToken = () => randomBytes(32).toString("base64url");
const hash = (value) => createHash("sha256").update(value).digest("base64url");
const noStore = { "Cache-Control": "no-store", Pragma: "no-cache", "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY" };
const json = (body, status = 200, headers) => Response.json(body, { status, headers: { ...noStore, ...headers } });
const fail = (error, status = 400) => json({ error }, status);
const loopback = (url) => ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
const transportAllowed = (url) => url.protocol === "https:" || url.protocol === "http:" && loopback(url);

function registeredClients(entries) {
  if (!Array.isArray(entries) || !entries.length || entries.length > 16) throw new Error("Invalid OAuth client registry");
  const clients = new Map();
  for (const { id, name, redirectUris } of entries) {
    if (typeof id !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(id) || clients.has(id) ||
        typeof name !== "string" || !name.trim() || name.length > 96 || /[\p{C}]/u.test(name) ||
        !Array.isArray(redirectUris) || !redirectUris.length || redirectUris.length > 8)
      throw new Error("Invalid OAuth client registration");
    for (const uri of redirectUris) {
      const url = new URL(uri);
      if (!transportAllowed(url) || uri !== url.href || uri.length > 1024 || url.username || url.password ||
          uri.includes("#") || ["state", "iss", "code", "error"].some((key) => url.searchParams.has(key)))
        throw new Error("Invalid OAuth redirect URI");
    }
    clients.set(id, { name, redirectUris: new Set(redirectUris) });
  }
  return clients;
}

async function form(request) {
  if (request.headers.get("content-type")?.split(";")[0].trim() !== "application/x-www-form-urlencoded") return;
  const reader = request.body?.getReader();
  if (!reader) return;
  const chunks = [];
  let length = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    length += value.byteLength;
    if (length > 4096) { await reader.cancel(); return; }
    chunks.push(value);
  }
  return new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
}

function unique(params) {
  return params && new Set(params.keys()).size === params.size;
}

function redirectResult(transaction, key, value, issuer) {
  const redirect = new URL(transaction.redirect);
  redirect.searchParams.set(key, value);
  if (transaction.state !== null) redirect.searchParams.set("state", transaction.state);
  redirect.searchParams.set("iss", issuer);
  return json({ redirect: redirect.href });
}

// All capabilities are local to one worker process. A restart requires fresh owner consent.
export function createHostedMcpOAuth({ origin, resourceOrigin, clients, authorize, assistant, now = Date.now }) {
  origin = new URL(origin);
  if (!transportAllowed(origin) || origin.href !== origin.origin + "/") throw new Error("Invalid OAuth origin");
  const registry = registeredClients(clients);
  const issuer = new URL(issuerPath, origin).href;
  const workspaceResource = new URL(resourcePath, origin);
  const resources = [workspaceResource];
  if (resourceOrigin !== undefined) {
    const dedicated = new URL(resourceOrigin);
    if (!transportAllowed(dedicated) || dedicated.href !== dedicated.origin + "/" || dedicated.origin === origin.origin)
      throw new Error("Invalid dedicated MCP origin");
    resources.push(new URL("/mcp", dedicated));
  }
  const preferredResource = resources.at(-1).href;
  const resourceMetadata = new Map(resources.map(resource => [resource.href, getOAuthProtectedResourceMetadataUrl(resource)]));
  const registeredResources = new Set(resourceMetadata.keys());
  const issuerPaths = [asMetadataPath, ...["authorize", "consent", "token", "revoke"].map(path => issuerPath + "/" + path)];
  const endpoints = new Set([...registeredResources, ...resourceMetadata.values(), ...issuerPaths.map(path => new URL(path, origin).href)]);
  const cookieName = origin.protocol === "https:" ? "__Host-rookstride-oauth" : "rookstride-loopback-oauth";
  const requests = new Map();
  const codes = new Map();
  const tokens = new Map();

  function forget(map, key) {
    clearTimeout(map.get(key)?.timer);
    map.delete(key);
  }

  function remember(map, key, entry, expires) {
    const timer = setTimeout(() => forget(map, key), Math.max(0, expires - now())).unref();
    map.set(key, { ...entry, expires, timer });
  }

  function lookup(map, key) {
    const entry = map.get(key);
    if (entry && entry.expires > now()) return entry;
    forget(map, key);
  }

  function browserCookie(request) {
    const values = (request.headers.get("cookie") ?? "").split(";").map((item) => item.trim())
      .filter((item) => item.startsWith(cookieName + "="));
    const value = values.length === 1 && values[0].slice(cookieName.length + 1);
    return opaque.test(value) ? value : undefined;
  }

  function begin(request, params) {
    const clientId = params.get("client_id");
    const redirect = params.get("redirect_uri");
    if (!unique(params) || !registry.get(clientId)?.redirectUris.has(redirect) || !opaque.test(params.get("code_challenge")) ||
        params.get("code_challenge_method") !== "S256" || params.get("response_type") !== "code" ||
        !registeredResources.has(params.get("resource")) || params.has("request") || params.has("request_uri") ||
        (params.has("response_mode") && params.get("response_mode") !== "query")) return fail("invalid_request");
    if (params.has("scope") && params.get("scope") !== scope) return fail("invalid_scope");
    const state = params.get("state");
    if (state !== null && (state.length > 512 || !/^[\x20-\x7e]*$/.test(state))) return fail("invalid_request");
    if (requests.size >= 128 || [...requests.values()].filter((item) => item.clientId === clientId).length >= 24)
      return fail("temporarily_unavailable", 429);
    const browser = browserCookie(request) ?? safeToken();
    const handle = safeToken();
    remember(requests, hash(handle), { clientId, redirect, state, resource: params.get("resource"), browser: hash(browser),
      challenge: params.get("code_challenge") }, now() + 10 * 60_000);
    return new Response(null, { status: 302, headers: { ...noStore, Location: new URL("/vpn#assistant-request=" + handle, origin).href,
      "Set-Cookie": cookieName + "=" + browser + "; Path=/; HttpOnly; SameSite=Lax; Max-Age=900" +
        (origin.protocol === "https:" ? "; Secure" : "") } });
  }

  async function consent(request) {
    const browser = browserCookie(request);
    const handle = request.headers.get("x-rookstride-oauth-request");
    if (request.headers.get("origin") !== origin.origin || !browser || !opaque.test(handle)) return fail("access_denied", 403);
    const key = hash(handle);
    const transaction = lookup(requests, key);
    if (!transaction || transaction.browser !== hash(browser)) return fail("access_denied", 403);
    const decision = request.headers.get("x-rookstride-oauth-decision");
    if (decision === "inspect") return json({ clientName: registry.get(transaction.clientId).name,
      redirectOrigin: new URL(transaction.redirect).origin });
    if (decision === "deny") {
      forget(requests, key);
      return redirectResult(transaction, "error", "access_denied", issuer);
    }
    if (decision !== "approve" || request.headers.get("x-rookstride-assistant-access") !== "create")
      return fail("invalid_request");
    if (transaction.approving) return fail("temporarily_unavailable", 409);
    if (codes.size >= 128) return fail("temporarily_unavailable", 429);
    transaction.approving = true;
    try {
      const headers = new Headers({ host: origin.host, origin: origin.origin });
      for (const [name, value] of request.headers) {
        if (name.startsWith("x-rookstride-assistant-") || ["authorization", "content-type", "x-rookstride-beta",
          "x-rookstride-browser-grant", "x-rookstride-source-ip"].includes(name)) headers.set(name, value);
      }
      const response = await authorize(new Request(new URL("/vpn/api", origin), { method: "POST", headers,
        ...(request.body && { body: request.body, duplex: "half" }) }));
      if (!response.ok) return fail("access_denied", response.status);
      const grant = await response.json();
      if (lookup(requests, key) !== transaction || !Number.isSafeInteger(grant.expires) ||
          grant.expires <= now() || !assistant.isActiveGrant(grant.token)) {
        assistant.revokeGrant(grant.token);
        return fail("access_denied", 403);
      }
      forget(requests, key);
      const code = safeToken();
      remember(codes, hash(code), { clientId: transaction.clientId, redirect: transaction.redirect, challenge: transaction.challenge,
        resource: transaction.resource,
        grant: grant.token, grantExpires: grant.expires }, Math.min(grant.expires, now() + 60_000));
      return redirectResult(transaction, "code", code, issuer);
    } finally { transaction.approving = false; }
  }

  async function exchange(request, revoking) {
    if (request.headers.has("authorization")) return fail("invalid_client", 401);
    const params = await form(request);
    if (!unique(params)) return fail("invalid_request");
    const clientId = params.get("client_id");
    if (!registry.has(clientId)) return fail("invalid_client", 401);
    if (revoking) {
      const token = params.get("token") ?? "";
      if (!token) return fail("invalid_request");
      const key = hash(token);
      const issued = lookup(tokens, key);
      if (issued?.clientId === clientId) {
        forget(tokens, key);
        assistant.revokeGrant(issued.grant);
      }
      return new Response(null, { headers: noStore });
    }
    if (params.get("grant_type") !== "authorization_code") return fail("unsupported_grant_type");
    if (!registeredResources.has(params.get("resource"))) return fail("invalid_target");
    const code = params.get("code");
    const verifier = params.get("code_verifier");
    if (!opaque.test(code) || !verifierPattern.test(verifier)) return fail("invalid_grant");
    const key = hash(code);
    const entry = lookup(codes, key);
    if (!entry || entry.clientId !== clientId || entry.resource !== params.get("resource") || entry.redirect !== params.get("redirect_uri") ||
        !timingSafeEqual(Buffer.from(hash(verifier)), Buffer.from(entry.challenge))) return fail("invalid_grant");
    if (entry.issued) {
      forget(tokens, entry.issued);
      assistant.revokeGrant(entry.grant);
      forget(codes, key);
      return fail("invalid_grant");
    }
    if (!assistant.isActiveGrant(entry.grant)) { forget(codes, key); return fail("invalid_grant"); }
    if (tokens.size >= 128) return fail("temporarily_unavailable", 429);
    const token = "rs_oauth_" + safeToken();
    const tokenKey = hash(token);
    remember(tokens, tokenKey, { clientId, resource: entry.resource, grant: entry.grant }, entry.grantExpires);
    entry.issued = tokenKey;
    return json({ access_token: token, token_type: "Bearer", scope, expires_in: Math.floor((entry.grantExpires - now()) / 1000) });
  }

  const challenge = (resource, supplied) => new Response(null, { status: 401, headers: { ...noStore,
    "WWW-Authenticate": 'Bearer resource_metadata="' + resourceMetadata.get(resource) + '", scope="' + scope + '"' +
      (supplied ? ', error="invalid_token"' : "") } });

  async function dispatch(request, resource) {
    const callerOrigin = request.headers.get("origin");
    if (callerOrigin && callerOrigin !== new URL(resource).origin) return fail("access_denied", 403);
    const supplied = request.headers.get("authorization");
    const token = /^Bearer (rs_oauth_[A-Za-z0-9_-]{43})$/.exec(supplied ?? "")?.[1];
    const issued = token && lookup(tokens, hash(token));
    if (!issued || issued.resource !== resource || !assistant.isActiveGrant(issued.grant)) return challenge(resource, Boolean(supplied));
    // Only forward MCP transport fields to the internal, workspace-scoped grant handler.
    const headers = new Headers({ host: origin.host });
    for (const name of ["accept", "content-type", "content-length", "mcp-protocol-version", "mcp-session-id", "last-event-id"]) {
      const value = request.headers.get(name);
      if (value !== null) headers.set(name, value);
    }
    headers.set("authorization", "Bearer " + issued.grant);
    const response = await assistant.handle(new Request(new URL("/vpn/api", origin), { method: request.method, headers,
      ...(request.body && { body: request.body, duplex: "half" }) }));
    return response?.status === 401 || !response ? challenge(resource, true) : response;
  }

  return {
    owns: (url) => endpoints.has(url.origin + url.pathname),
    async handle(request) {
      const url = new URL(request.url);
      if (!endpoints.has(url.origin + url.pathname)) return;
      if (request.headers.get("host") !== url.host) return fail("invalid_request", 403);
      if (url.href.length > 4096 || (url.pathname !== issuerPath + "/authorize" && url.search)) return fail("invalid_request");
      if (registeredResources.has(url.href)) return dispatch(request, url.href);
      for (const [resource, metadata] of resourceMetadata) {
        if (url.href === metadata && request.method === "GET")
          return json({ resource, resource_name: "Rookstride VPN workspace", authorization_servers: [issuer],
            scopes_supported: [scope], bearer_methods_supported: ["header"],
            ...(resource === workspaceResource.href && resource !== preferredResource && { rookstride_preferred_resource: preferredResource }) });
      }
      if (url.pathname === asMetadataPath && request.method === "GET")
        return json({ issuer, authorization_endpoint: issuer + "/authorize", token_endpoint: issuer + "/token",
          revocation_endpoint: issuer + "/revoke", response_types_supported: ["code"], grant_types_supported: ["authorization_code"],
          scopes_supported: [scope], token_endpoint_auth_methods_supported: ["none"], revocation_endpoint_auth_methods_supported: ["none"],
          code_challenge_methods_supported: ["S256"], authorization_response_iss_parameter_supported: true });
      if (url.pathname === issuerPath + "/authorize" && request.method === "GET") return begin(request, url.searchParams);
      if (url.pathname === issuerPath + "/consent" && request.method === "POST") return consent(request);
      if (request.method === "POST" && [issuer + "/token", issuer + "/revoke"].includes(url.href))
        return exchange(request, url.href === issuer + "/revoke");
      return fail("invalid_request", 405);
    },
  };
}
