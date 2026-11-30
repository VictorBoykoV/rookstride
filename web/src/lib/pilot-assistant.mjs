import { createHash, randomBytes } from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { z } from "zod";
import { filterPresets, singleProtocolCatalog, validLogin } from "./gateway-input.mjs";
import { gatewayHeaders } from "./gateway-http.mjs";

const accessLifetime = 10 * 60_000;
const reviewLifetime = 5 * 60_000;
const maximumGrants = 16;
const assistantAuthorization = /^Bearer (rs_mcp_[A-Za-z0-9_-]{43})$/;
const browserAuthorization = /^Bearer ([A-Za-z0-9_-]{43})$/;
const guestChoice = /^[A-Za-z0-9_-]{32}$/;
const emptyInput = z.strictObject({});
const guestOperations = {
  ikev2: { roster: "guests", list: "guests", action: { action: "revoke" } },
  native: { roster: "protocolUsers", list: "users", action: { action: "protocolRevoke" } },
  pair: { roster: "pairManage", list: "users", action: { action: "pairAccount", operation: "revoke" } },
};
const ikeHealthFields = ["vpn", "filter", "resolver", "firewall"];
const pairHealthFields = ["entryHealthy", "exitHealthy", "dnsHealthy"];
const denied = (status) => new Response(null, { status, headers: gatewayHeaders });
const digest = (token) => createHash("sha256").update(token).digest("hex");
const result = (data) => ({ content: [{ type: "text", text: JSON.stringify(data) }] });
const unavailable = () => ({
  isError: true,
  content: [{ type: "text", text: "The VPN session or approved action is no longer available." }],
});

function guestList(report, operations) {
  const users = report?.[operations.list];
  if (!validLogin(report?.owner) || !Array.isArray(users) || users.length > 256 ||
      !users.every(validLogin) || new Set(users).size !== users.length ||
      (operations.list === "users" ? !users.includes(report.owner) : users.includes(report.owner)) ||
      typeof report.revision !== "string" || !/^[a-f0-9]{64}$/.test(report.revision))
    throw new Error("roster");
  return users.filter((login) => login !== report.owner);
}

function healthView(report, keys) {
  if (!keys.every((key) => typeof report?.[key] === "boolean")) throw new Error("health");
  return Object.fromEntries(keys.map((key) => [key, report[key]]));
}

function count(value) { return Number.isSafeInteger(value) && value >= 0; }

function usageView(usage, native) {
  if (usage?.available === false) return { available: false };
  if (usage?.available !== true || !count(usage.upload) || !count(usage.download)) throw new Error("usage");
  const { upload, download } = usage;
  if (!native) {
    if (!count(usage.sessions)) throw new Error("usage");
    return { available: true, sessions: usage.sessions, upload, download };
  }
  const { kind, scope, profiles } = usage;
  if (!(kind === "sessions" && ["active-sessions", "daemon"].includes(scope) && count(profiles) ||
        kind === "handshake" && scope === "interface" && count(profiles) ||
        kind === "traffic" && scope === "daemon" && profiles === null)) throw new Error("usage");
  return { available: true, kind, scope, profiles, upload, download };
}

function guestOperationsFor(mode, method) {
  return guestOperations[mode === "pair" ? "pair" : method === "ikev2" ? "ikev2" : "native"];
}

export function createPilotAssistant(origin, now = Date.now) {
  const grants = new Map();
  const guestReviews = new Map();

  function discardGrant(key) {
    clearTimeout(grants.get(key)?.timer);
    grants.delete(key);
  }

  function discardGuestReview(session, review) {
    if (review && guestReviews.get(session) === review) {
      clearTimeout(review.timer);
      guestReviews.delete(session);
    }
  }

  function prune() {
    for (const [key, grant] of grants) {
      if (grant.expires <= now()) discardGrant(key);
    }
    for (const [key, review] of guestReviews) {
      if (review.expires <= now()) discardGuestReview(key, review);
    }
  }

  async function installed(service, session, mode) {
    if (mode === "pair") {
      const status = await service.post({ action: "pairStatus" }, session);
      if (status.state === "installed") return { state: "installed", mode: "pair" };
    } else {
      const status = service.get(session);
      if (status.state === "installed") return { state: "installed", mode: "single", method: "ikev2" };
      if (status.state === "protocolInstalled" && Object.hasOwn(singleProtocolCatalog, status.method))
        return { state: "installed", mode: "single", method: status.method };
    }
    throw new Error("session");
  }

  async function authorize(request, service) {
    prune();
    const requested = request.headers.get("x-rookstride-assistant-access");
    const session = browserAuthorization.exec(request.headers.get("authorization") ?? "")?.[1];
    const mode = request.headers.get("x-rookstride-assistant-mode");
    const preset = request.headers.get("x-rookstride-assistant-preset");
    const selectedGuest = request.headers.get("x-rookstride-assistant-guest");
    if (request.method !== "POST" || !session || !["single", "pair"].includes(mode) ||
        !["create", "revoke", "review-guest"].includes(requested) ||
        (preset !== null && (requested !== "create" || mode !== "single" || !filterPresets.includes(preset))) ||
        (selectedGuest !== null && (requested !== "create" || preset !== null || !guestChoice.test(selectedGuest))))
      return denied(400);
    if (request.body) {
      const reader = request.body.getReader();
      const { done } = await reader.read();
      if (!done) {
        await reader.cancel();
        return denied(400);
      }
    }
    const previousReview = guestReviews.get(session);
    const matchingReview = previousReview?.service === service ? previousReview : undefined;
    if (requested === "revoke") {
      for (const [key, grant] of grants) if (grant.service === service && grant.session === session) discardGrant(key);
      discardGuestReview(session, matchingReview);
      return denied(204);
    }
    let status;
    try {
      status = await installed(service, session, mode);
    } catch {
      return denied(409);
    }
    if (requested === "review-guest") {
      if (guestReviews.size >= maximumGrants && !matchingReview) return denied(429);
      try {
        const operations = guestOperationsFor(mode, status.method);
        const report = await service.post({ action: operations.roster }, session);
        prune();
        if (guestReviews.size >= maximumGrants && guestReviews.get(session)?.service !== service) return denied(429);
        const guests = guestList(report, operations).map((login) => ({
          login, option: randomBytes(24).toString("base64url"),
        }));
        const expires = now() + reviewLifetime;
        discardGuestReview(session, guestReviews.get(session));
        const review = { service, mode, method: status.method, expires, guests, revision: report.revision };
        review.timer = setTimeout(() => discardGuestReview(session, review), reviewLifetime).unref();
        guestReviews.set(session, review);
        return Response.json({ guests, expires }, { headers: gatewayHeaders });
      } catch {
        return denied(409);
      }
    }
    prune();
    const matching = [...grants].filter(([, grant]) => grant.service === service && grant.session === session);
    if (grants.size >= maximumGrants && !matching.length) return denied(429);
    let guest;
    if (selectedGuest) {
      if (!matchingReview || matchingReview.mode !== mode || matchingReview.method !== status.method ||
          matchingReview.expires <= now() || guestReviews.get(session) !== matchingReview)
        return denied(409);
      const selection = matchingReview.guests.find((candidate) => candidate.option === selectedGuest);
      if (!selection) return denied(409);
      guest = { login: selection.login, revision: matchingReview.revision };
    }
    discardGuestReview(session, matchingReview);
    for (const [key] of matching) discardGrant(key);
    const token = "rs_mcp_" + randomBytes(32).toString("base64url");
    const expires = now() + accessLifetime;
    const key = digest(token);
    const timer = setTimeout(() => discardGrant(key), accessLifetime).unref();
    grants.set(key, { service, session, mode, method: status.method, expires, preset, guest, calls: 0, timer });
    return Response.json({ token, expires }, { headers: gatewayHeaders });
  }

  async function handle(request) {
    const token = assistantAuthorization.exec(request.headers.get("authorization") ?? "")?.[1];
    if (!token) return;
    const callerOrigin = request.headers.get("origin");
    if (request.headers.get("host") !== origin.host || callerOrigin && callerOrigin !== origin.origin)
      return denied(403);
    prune();
    const key = digest(token);
    const grant = grants.get(key);
    if (!grant) return denied(401);
    if (request.method !== "POST") return denied(405);
    if (++grant.calls > 40) return denied(429);
    const active = async () => {
      if (grants.get(key) !== grant || grant.expires <= now()) throw new Error("session");
      const state = await installed(grant.service, grant.session, grant.mode);
      if (state.method !== grant.method) throw new Error("session");
      return state;
    };
    try {
      await active();
    } catch {
      discardGrant(key);
      return denied(401);
    }
    const server = new McpServer({ name: "rookstride-hosted-vpn", version: "0.1.0" });
    function tool(name, description, readOnly, run) {
      server.registerTool(name, { description, inputSchema: emptyInput, annotations: { readOnlyHint: readOnly } },
        async () => {
          try {
            return result(await run(await active()));
          } catch {
            return unavailable();
          }
        });
    }
    tool("vpn_status", "Read the status of the VPN already verified in the browser.", true, (state) => state);
    const operations = guestOperationsFor(grant.mode, grant.method);
    const post = (input) => grant.service.post(input, grant.session, grant.method);
    if (grant.mode === "pair") {
      tool("vpn_health", "Check Double VPN entry, exit and DNS health.", true,
        async () => healthView(await post({ action: "pairManage" }), pairHealthFields));
    } else {
      const native = grant.method !== "ikev2";
      if (!native) {
        tool("vpn_health", "Check IKEv2 VPN, DNS filter, resolver and firewall services.", true,
          async () => healthView((await post({ action: "health" })).services, ikeHealthFields));
      }
      tool("vpn_usage", "Read the Single VPN’s estimated live usage and measurement scope.", true,
        async () => usageView((await post({ action: native ? "protocolUsage" : "usage" })).usage, native));
    }
    tool("vpn_guest_count", "Count guest VPN accounts on the verified VPN.", true, async () => ({
      guests: guestList(await post({ action: operations.roster }), operations).length,
    }));
    if (grant.guest) {
      tool("apply_browser_approved_guest_revocation", "Revoke exactly the guest chosen in the browser, once.", false,
        async () => {
          const approval = grant.guest;
          if (!approval) throw new Error("approval");
          grant.guest = undefined;
          const report = await post({ ...operations.action, ...approval, confirmed: true });
          const guests = guestList(report, operations);
          if (guests.includes(approval.login) || report.revision === approval.revision) throw new Error("roster");
          return { revoked: true, ...(report.activeSessionsUncertain === true && { activeSessionsUncertain: true }) };
        });
    }
    if (grant.mode === "single") {
      const action = grant.method === "ikev2" ? "filter" : "protocolFilter";
      const readPreset = async (options) => {
        const report = await post({ action, ...options });
        const presets = report.filtering?.presets;
        if (!Array.isArray(presets) || !presets.every((preset) => filterPresets.includes(preset)))
          throw new Error("preset");
        if (!options.level) return { presets };
        if (!presets.includes(options.level)) throw new Error("preset");
        return { level: options.level };
      };
      tool("vpn_dns_preset", "Read the verified single VPN’s enabled DNS filtering presets.", true, () => readPreset({}));
      if (grant.preset) {
        tool("apply_browser_approved_dns_preset", "Apply the exact DNS preset approved in the browser once.", false,
          () => {
            if (!grant.preset) throw new Error("approval");
            const level = grant.preset;
            grant.preset = null;
            return readPreset({ level, confirmed: true });
          });
      }
    }
    const transport = new WebStandardStreamableHTTPServerTransport({ enableJsonResponse: true, maxRequestBodySize: 8192 });
    try {
      await server.connect(transport);
      const response = await transport.handleRequest(request);
      for (const [name, value] of Object.entries(gatewayHeaders)) response.headers.set(name, value);
      return response;
    } finally {
      await server.close();
    }
  }

  return { authorize, handle };
}
