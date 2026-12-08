import { createHash, randomBytes } from "node:crypto";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { z } from "zod";
import { filterPresets, singleProtocolCatalog, singleVpnCatalog, validLogin, validVpnPassword, webSupportReport } from "./gateway-input.mjs";
import { gatewayHeaders } from "./gateway-http.mjs";
import { administratorDecisions, approveAdministratorChange, registerAdministratorTools, takeAdministratorInvitation } from "./assistant-administration.mjs";
import { registerWorkspaceGuides } from "./workspace-mcp-guides.mjs";
import { cancelWorkerTurnName, workerTurnPattern, workspaceToolMeta } from "./workspace-tool-contract.mjs";
import { registerRuntimeInventory } from "./assistant-runtime-inventory.mjs";
import { maintenanceCurrent, maintenancePlan, maintenanceRead, maintenanceReads, pairRemovalDecision,
  registerMaintenanceRead, registerSingleMaintenance, singleMaintenanceDecision } from "./assistant-single-maintenance.mjs";
import { approveReplacement, pairReplacementDecision, registerReplacement, replacementSnapshot } from "./assistant-pair-maintenance.mjs";
import { prepareIkeChange, reviewIkeSessions, registerAccountActivity } from "./assistant-account-activity.mjs";
import { approveProfileDelivery, downloadApprovedProfile, registerProfileDelivery } from "./assistant-profile-delivery.mjs";
import { approveUserChange, registerUserChange, userChangeDecisions } from "./assistant-user-changes.mjs";
import { approveBackup, backupDecisions, disposeBackup, readBackupReview, rebuildSnapshot, registerApprovedRestore, registerBackupDelivery, takeBackup } from "./assistant-backup-delivery.mjs";

const accessLifetime = 10 * 60_000;
const reviewLifetime = 5 * 60_000;
const maximumGrants = 16;
const assistantAuthorization = /^Bearer (rs_mcp_[A-Za-z0-9_-]{43})$/;
const browserAuthorization = /^Bearer ([A-Za-z0-9_-]{43})$/;
const guestChoice = /^[A-Za-z0-9_-]{32}$/;
const emptyInput = z.strictObject({});
const policyInput = z.strictObject({ level: z.enum(filterPresets), enabled: z.boolean() });
const installInput = z.strictObject({ method: z.enum(Object.keys(singleVpnCatalog)), login: z.string().refine(validLogin) });
const ownerDecision = z.discriminatedUnion("operation", [
  ...maintenanceReads,
  singleMaintenanceDecision,
  pairRemovalDecision,
  ...administratorDecisions,
  ...backupDecisions,
  ...userChangeDecisions,
  pairReplacementDecision,
  z.strictObject({ operation: z.literal("dnsProtection"), before: z.boolean(), after: z.boolean() }),
  z.strictObject({ operation: z.literal("repairXhttpDns") }),
  z.strictObject({ operation: z.literal("sessionHistory"), before: z.boolean(), after: z.boolean() }),
  z.strictObject({ operation: z.literal("disconnectSession"), id: z.string().regex(/^\d{1,12}$/), review: z.string().regex(/^[a-f0-9]{64}$/), login: z.string().refine(validLogin) }),
  z.strictObject({ operation: z.literal("installFresh"), review: z.string().regex(guestChoice), vpnPassword: z.string().refine(validVpnPassword).optional() }),
  z.strictObject({ operation: z.literal("deliverProfile"), login: z.string().refine(validLogin),
    label: z.string().max(256).optional(), includeVpnPassword: z.literal(true).optional() }),
  z.strictObject({ operation: z.literal("deliverBundle"), logins: z.array(z.string().refine(validLogin)).min(1).max(16),
    label: z.string().max(256).optional(), includeVpnPassword: z.literal(true).optional() }),
  z.strictObject({ operation: z.literal("installProtocol"), choice: z.string().regex(guestChoice), vpnPassword: z.string().refine(validVpnPassword).optional() }),
  z.strictObject({ operation: z.literal("createGuest"), login: z.string().refine(validLogin), vpnPassword: z.string().refine(validVpnPassword).optional() }),
  z.strictObject({ operation: z.literal("setExitDns"), before: policyInput, after: policyInput }),
]);

async function readOwnerDecision(request, schema) {
  if (!request.body) return;
  const reader = request.body.getReader();
  const chunks = [];
  let length = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.length;
    if (!schema || length > 2048) {
      await reader.cancel();
      throw new Error("body");
    }
    chunks.push(value);
  }
  if (!length) return;
  if (request.headers.get("content-type")?.split(";")[0].trim() !== "application/json") throw new Error("format");
  return schema.parse(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks))));
}

function samePolicy(left, right) {
  return left && right && left.level === right.level && left.enabled === right.enabled;
}

function protocolsView(service, session, mode, method) {
  if (mode === "pair") {
    const pair = service.assistantPairProtocols?.(session);
    if (!pair || ![pair.entry, pair.exit].every((p) => Object.hasOwn(singleVpnCatalog, p))) throw new Error("protocol");
    return { entry: pair.entry, exit: pair.exit };
  }
  const { installedMethods } = service.get(session);
  if (installedMethods === undefined) return { selected: method, installed: [method], complete: false };
  if (!Array.isArray(installedMethods) || installedMethods.length > Object.keys(singleVpnCatalog).length ||
      new Set(installedMethods).size !== installedMethods.length || !installedMethods.includes(method) ||
      !installedMethods.every((p) => Object.hasOwn(singleVpnCatalog, p))) throw new Error("inventory");
  return { selected: method, installed: installedMethods, complete: true };
}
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

async function deliveryRoster(mode, method, post) {
  const operations = guestOperationsFor(mode, method);
  const report = await post({ action: operations.roster });
  const guests = guestList(report, operations);
  return { owner: report.owner, users: [report.owner, ...guests], revision: report.revision, labels: report.labels };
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

function pairUsageView(report) {
  if (report.available === false) return { available: false };
  if (report.available !== true || !["interface", "active-sessions", "daemon"].includes(report.scope) ||
      !Array.isArray(report.accounts) || report.accounts.length > 256) throw new Error("usage");
  let upload = 0;
  let download = 0;
  for (const account of report.accounts) {
    if (!count(account.upload) || !count(account.download)) throw new Error("usage");
    upload += account.upload;
    download += account.download;
  }
  if (!count(upload) || !count(download)) throw new Error("usage");
  return { available: true, scope: report.scope, upload, download };
}

function pairFilterView({ policy, queries, blocked }) {
  if (policy !== null && (!filterPresets.includes(policy?.level) || typeof policy.enabled !== "boolean"))
    throw new Error("filter");
  const result = { policy: policy && { level: policy.level, enabled: policy.enabled } };
  if (queries === undefined && blocked === undefined) return result;
  if (!count(queries) || !count(blocked)) throw new Error("filter");
  return { ...result, queries, blocked };
}

function guestOperationsFor(mode, method) {
  return guestOperations[mode === "pair" ? "pair" : method === "ikev2" ? "ikev2" : "native"];
}

export function createPilotAssistant(origin, now = Date.now) {
  const grants = new Map();
  const ownerReviews = new Map();
  let pendingBackupUploads = 0;
  const pendingByService = new WeakMap();

  function discardGrant(key) {
    const grant = grants.get(key);
    if (grant) {
      clearTimeout(grant.timer);
      disposeBackup(grant.approvedChange);
      grant.approvedChange = undefined;
      grant.install = undefined;
    }
    grants.delete(key);
  }

  function discardOwnerReview(session, review) {
    if (review && ownerReviews.get(session) === review) {
      clearTimeout(review.timer);
      review.archive?.fill(0);
      ownerReviews.delete(session);
    }
  }

  function prune() {
    for (const [key, grant] of grants) {
      if (grant.expires <= now()) discardGrant(key);
    }
    for (const [key, review] of ownerReviews) {
      if (review.expires <= now()) discardOwnerReview(key, review);
    }
  }

  function currentTarget(service, session, mode) {
    if (mode === "pair") {
      const identity = service.assistantPairIdentity?.(session);
      return typeof identity === "symbol" ? identity : undefined;
    }
    try {
      const status = service.get(session);
      if (status.state === "installed") return "ikev2";
      if (status.state === "protocolInstalled" && Object.hasOwn(singleProtocolCatalog, status.method))
        return status.method;
    } catch {
      // The closed or expired browser session no longer owns a target.
    }
  }

  async function installed(service, session, mode, identity, check) {
    if (!identity) throw new Error("session");
    if (mode === "single") return { state: "installed", mode, method: identity };
    const status = await service.post({ action: "pairStatus" }, session, undefined, check);
    if (status.state !== "installed") throw new Error("session");
    return { state: "installed", mode };
  }

  function installOutcome(install) {
    const { state } = install.receipt();
    if (!["running", "completed", "failed", "needsAttention"].includes(state)) throw new Error("receipt");
    return { ...(install.exit ? { entry: install.method, exit: install.exit } : { method: install.method }), state };
  }

  function hasGrantTarget(grant) {
    if (grant.maintenanceRead)
      return maintenanceRead(grant.service, grant.session, grant.maintenanceRead.decision)?.identity === grant.maintenanceRead.identity;
    if (grant.maintenance) return maintenanceCurrent(grant);
    if (grant.pairRestore) {
      try { return Boolean(rebuildSnapshot(grant.service, grant.session, grant.pairRestore.review)); }
      catch { return false; }
    }
    if (grant.replacement) {
      try {
        return replacementSnapshot(grant.service, grant.session, grant.replacement.decision)?.identity === grant.replacement.identity;
      } catch { return false; }
    }
    if (grant.install?.receipt) {
      try { installOutcome(grant.install); return true; } catch { return false; }
    }
    if (grant.install?.freshReview) {
      try { return grant.service.assistantSetupPlan?.(grant.session, grant.install.freshReview)?.mode === grant.mode; }
      catch { return false; }
    }
    return currentTarget(grant.service, grant.session, grant.mode) === grant.identity;
  }

  async function authorize(request, service) {
    prune();
    const requested = request.headers.get("x-rookstride-assistant-access");
    const session = browserAuthorization.exec(request.headers.get("authorization") ?? "")?.[1];
    const mode = request.headers.get("x-rookstride-assistant-mode");
    const preset = request.headers.get("x-rookstride-assistant-preset");
    const selectedGuest = request.headers.get("x-rookstride-assistant-guest");
    const reports = request.headers.get("x-rookstride-assistant-reports");
    const roster = request.headers.get("x-rookstride-assistant-roster");
    const activity = request.headers.get("x-rookstride-assistant-activity");
    if (activity !== null && (requested !== "create" || activity !== "1" || !service.accountActivitySupported)) return denied(400);
    if (request.method !== "POST" || !session || !["single", "pair"].includes(mode) ||
        !["create", "revoke", "review-guest", "review-filter", "review-install", "review-sessions", "review-single-dns", "profile-status", "profile-download",
          "review-backup", "backup-status", "backup-download", "administrator-status", "administrator-download"].includes(requested) ||
        (requested.startsWith("administrator-") && mode !== "single") ||
        (requested.includes("backup") && mode !== "pair") ||
        (requested === "review-install" && mode !== "single") ||
        (requested === "review-filter" && mode !== "pair") ||
        [reports, roster].some((flag) => flag !== null && (requested !== "create" || flag !== "1")) ||
        (preset !== null && (requested !== "create" || mode !== "single" || !filterPresets.includes(preset))) ||
        (selectedGuest !== null && (requested !== "create" || preset !== null || !guestChoice.test(selectedGuest))))
      return denied(400);
    if (["profile-status", "profile-download", "backup-status", "backup-download", "administrator-status", "administrator-download"].includes(requested)) {
      try { await readOwnerDecision(request); } catch { return denied(400); }
      const backup = requested.startsWith("backup-");
      const administrator = requested.startsWith("administrator-");
      const operations = administrator ? ["administratorInvitation"] : backup ? ["deliverBackup"] : ["deliverProfile", "deliverBundle"];
      const selected = [...grants].find(([, stored]) => stored.service === service &&
        stored.session === session && stored.mode === mode && operations.includes(stored.approvedChange?.operation));
      if (!selected) return requested.endsWith("-status") ? Response.json({ state: "none" }, { headers: gatewayHeaders }) : denied(409);
      const [key, grant] = selected;
      const delivery = grant.approvedChange;
      const check = () => {
        if (grants.get(key) !== grant || grant.expires <= now() || !hasGrantTarget(grant)) throw new Error("grant");
      };
      try {
        check();
        if (administrator && ["approved", "ready"].includes(delivery.state) &&
            !service.assistantAdministrationPlan?.(session, delivery.review)) delivery.state = "failed";
        if (requested.endsWith("-status")) return Response.json({
          state: delivery.state, ...(delivery.operation === "deliverProfile" && { login: delivery.logins[0] }),
          ...(delivery.operation === "deliverBundle" && { logins: delivery.logins }), delivery: delivery.id,
        }, { headers: gatewayHeaders });
        if (request.headers.get("x-rookstride-assistant-delivery") !== delivery.id) return denied(409);
        if (backup) return takeBackup(delivery);
        const post = (input) => { check(); return service.post(input, session, grant.method, check); };
        if (administrator) return await takeAdministratorInvitation(delivery, post, check);
        return await downloadApprovedProfile(delivery, {
          mode, post, check, readRoster: () => deliveryRoster(mode, grant.method, post),
        });
      } catch { return denied(409); }
    }
    // A newer browser decision supersedes an older decision still reading from the worker.
    const pending = pendingByService.get(service) ?? new Map();
    pendingByService.set(service, pending);
    if (!pending.has(session) && pending.size >= maximumGrants) {
      const known = ownerReviews.get(session)?.service === service ||
        [...grants.values()].some((grant) => grant.service === service && grant.session === session);
      if (requested !== "revoke" || !known) return denied(429);
    }
    const decision = Symbol();
    pending.set(session, decision);
    try {
      const identity = requested === "revoke" ? undefined : currentTarget(service, session, mode);
      if (requested === "review-backup") {
        if (!identity) return denied(409);
        if (pendingBackupUploads >= maximumGrants || ownerReviews.size >= maximumGrants && !ownerReviews.has(session)) return denied(429);
        pendingBackupUploads++;
        try {
          const archive = await readBackupReview(request);
          if (pending.get(session) !== decision || currentTarget(service, session, mode) !== identity ||
              ownerReviews.size >= maximumGrants && !ownerReviews.has(session)) {
            archive.fill(0);
            return denied(409);
          }
          const choice = randomBytes(24).toString("base64url");
          const expires = now() + reviewLifetime;
          const entry = { service, mode, identity, archive, choice, expires };
          discardOwnerReview(session, ownerReviews.get(session));
          entry.timer = setTimeout(() => discardOwnerReview(session, entry), reviewLifetime).unref();
          ownerReviews.set(session, entry);
          return Response.json({ choice, expires }, { headers: gatewayHeaders });
        } catch { return denied(400); }
        finally { pendingBackupUploads--; }
      }
      let change;
      try {
        const schema = requested === "review-install" ? installInput :
          requested === "create" && !preset && !selectedGuest ? ownerDecision : undefined;
        change = await readOwnerDecision(request, schema);
        if (requested === "review-install" && !change) return denied(400);
      } catch { return denied(400); }
      const current = () => {
        if (pending.get(session) !== decision) return false;
        if (change?.operation === "restorePair") {
          try { return mode === "pair" && !reports && !activity && !roster && rebuildSnapshot(service, session, change.review)?.startable === true; }
          catch { return false; }
        }
        if (["ubuntuEligibility", "ubuntuRecoveryStatus"].includes(change?.operation))
          return mode === "single" && !reports && !activity && !roster && Boolean(maintenanceRead(service, session, change));
        if (["singleMaintenance", "pairRemoval"].includes(change?.operation)) {
          try { return mode === (change.operation === "pairRemoval" ? "pair" : "single") && !reports && !activity && !roster && Boolean(maintenancePlan(service, session, change)); }
          catch { return false; }
        }
        if (change?.operation === "pairReplacement") {
          try { return mode === "pair" && !reports && !roster && !activity && Boolean(replacementSnapshot(service, session, change)); }
          catch { return false; }
        }
        if (change?.operation === "installFresh") {
          try { return service.assistantSetupPlan?.(session, change.review)?.mode === mode; }
          catch { return false; }
        }
        return requested === "revoke" || identity && currentTarget(service, session, mode) === identity;
      };
      if (!current()) return denied(409);
      return await decideAccess(service, session, {
        requested, mode, preset, selectedGuest, identity, reports: reports === "1", roster: roster === "1", activity: activity === "1", change,
      }, current);
    } finally {
      if (pending.get(session) === decision) pending.delete(session);
    }
  }

  async function decideAccess(service, session, options, current) {
    const { requested, mode, preset, selectedGuest, identity, reports, roster, change } = options;
    const previousReview = ownerReviews.get(session);
    const matchingReview = previousReview?.service === service ? previousReview : undefined;
    if (requested === "revoke") {
      for (const [key, grant] of grants) if (grant.service === service && grant.session === session) discardGrant(key);
      discardOwnerReview(session, matchingReview);
      return denied(204);
    }
    const check = () => {
      if (!current()) throw new Error("expired");
    };
    let status, approvedChange, install, replacement, pairRestore, maintenance, observation;
    try {
      const fresh = change?.operation === "installFresh";
      if (change?.operation === "pairReplacement") replacement = approveReplacement(service, session, change);
      if (change?.operation === "restorePair") pairRestore = { review: change.review, used: false };
      if (["singleMaintenance", "pairRemoval"].includes(change?.operation)) {
        const plan = maintenancePlan(service, session, change);
        if (!plan) return denied(409);
        maintenance = { identity: plan.identity, summary: plan.summary, decision: change, used: false };
      }
      if (["ubuntuEligibility", "ubuntuRecoveryStatus"].includes(change?.operation)) {
        const scoped = maintenanceRead(service, session, change);
        if (!scoped) return denied(409);
        observation = { decision: change, identity: scoped.identity };
      }
      status = fresh || replacement || pairRestore || maintenance || observation ? { mode } : await installed(service, session, mode, identity, check);
      check();
      if (change?.operation === "administratorReports" || change?.operation === "administratorChange") {
        if (mode !== "single" || reports || roster || options.activity) return denied(400);
        approvedChange = await approveAdministratorChange(change, service, session, status.method, check);
      }
      if (fresh) {
        const plan = service.assistantSetupPlan?.(session, change.review);
        if (!service.installReceiptSupported || !plan || plan.mode !== mode || now() >= plan.expires) return denied(409);
        const method = mode === "pair" ? plan.entry : plan.method;
        if (!Object.hasOwn(singleVpnCatalog, method) || mode === "pair" && !Object.hasOwn(singleVpnCatalog, plan.exit) ||
            !validLogin(plan.login)) return denied(409);
        if ((method === "ikev2") !== Object.hasOwn(change, "vpnPassword")) return denied(400);
        const input = { action: mode === "pair" ? "pairApply" : method === "ikev2" ? "install" : "protocolApply",
          review: change.review, confirmed: true, ...(mode === "single" && method === "ikev2" && { login: plan.login }),
          ...(method === "ikev2" && { vpnPassword: change.vpnPassword }) };
        install = { method, port: plan.port, exit: plan.exit, expires: plan.expires, freshReview: change.review, input };
      }
      if (requested === "review-single-dns" || ["dnsProtection", "repairXhttpDns"].includes(change?.operation)) {
        if (mode !== "single" || status.method === "ikev2") return denied(409);
        const { filtering } = await service.post({ action: "protocolFilter" }, session, status.method, check);
        check();
        if (typeof filtering?.protectionEnabled !== "boolean") return denied(409);
        const needsRepair = status.method === "xhttp" && filtering.dnsRepairNeeded === true;
        if (requested === "review-single-dns") return Response.json({ enabled: filtering.protectionEnabled, needsRepair }, { headers: gatewayHeaders });
        if (change.operation === "dnsProtection" ? change.before !== filtering.protectionEnabled || change.after === change.before : !needsRepair)
          return denied(409);
        approvedChange = change;
      }
      if (requested === "review-sessions" || ["sessionHistory", "disconnectSession"].includes(change?.operation)) {
        if (!service.accountActivitySupported || mode !== "single" || status.method !== "ikev2") return denied(409);
        const view = await reviewIkeSessions(() => service.post({ action: "ikeSessionList" }, session, status.method, check));
        check();
        if (requested === "review-sessions") return Response.json(view, { headers: gatewayHeaders });
        approvedChange = prepareIkeChange(view, change);
      }
      if (requested === "review-install") {
        if (!service.installReceiptSupported || change.method === status.method) return denied(409);
        if (change.method !== "ikev2" && !/^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(change.login)) return denied(400);
        if (ownerReviews.size >= maximumGrants && !matchingReview) return denied(429);
        const { review, port } = await service.post({ action: "protocolReview", additional: true,
          method: change.method, login: change.login }, session, status.method, check);
        check();
        if (!guestChoice.test(review ?? "") || !Number.isInteger(port) || port < 1 || port > 65535) return denied(409);
        prune();
        if (ownerReviews.size >= maximumGrants && ownerReviews.get(session)?.service !== service) return denied(429);
        const choice = randomBytes(24).toString("base64url");
        const expires = now() + reviewLifetime;
        discardOwnerReview(session, ownerReviews.get(session));
        const selection = { choice, expires, port, ...change };
        const entry = { service, mode, identity, expires, selection, workerReview: review };
        entry.timer = setTimeout(() => discardOwnerReview(session, entry), reviewLifetime).unref();
        ownerReviews.set(session, entry);
        return Response.json(selection, { headers: gatewayHeaders });
      }
      if (change?.operation === "installProtocol") {
        const selection = matchingReview?.selection;
        if (mode !== "single" || !service.installReceiptSupported || !selection ||
            matchingReview.identity !== identity || ownerReviews.get(session) !== matchingReview ||
            selection.choice !== change.choice || selection.expires <= now()) return denied(409);
        if ((selection.method === "ikev2") !== Object.hasOwn(change, "vpnPassword")) return denied(400);
        install = { method: selection.method, port: selection.port, expires: selection.expires,
          input: selection.method === "ikev2" ? { action: "install", review: matchingReview.workerReview,
            confirmed: true, login: selection.login, vpnPassword: change.vpnPassword } :
            { action: "protocolApply", review: matchingReview.workerReview, confirmed: true } };
      }
      if (requested === "review-filter" || change?.operation === "setExitDns") {
        if (mode !== "pair") return denied(400);
        const { policy } = pairFilterView(await service.post({ action: "pairFilter" }, session, undefined, check));
        check();
        if (requested === "review-filter") return Response.json({ policy }, { headers: gatewayHeaders });
        if (!samePolicy(policy, change.before) || samePolicy(change.before, change.after)) return denied(409);
        approvedChange = change;
      }
      if (change?.operation === "createGuest") {
        const method = mode === "single" ? status.method : protocolsView(service, session, mode).entry;
        if ((method === "ikev2") !== Object.hasOwn(change, "vpnPassword") ||
            ((mode === "pair" || method !== "ikev2") && !/^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(change.login)))
          return denied(400);
        const operations = guestOperationsFor(mode, method);
        const report = await service.post({ action: operations.roster }, session, status.method, check);
        check();
        if (guestList(report, operations).includes(change.login) || report.owner === change.login) return denied(409);
        approvedChange = { ...change, revision: report.revision };
      }
      if (["deliverBackup", "checkBackup"].includes(change?.operation)) {
        if (mode !== "pair") return denied(400);
        if (change.operation === "checkBackup" && (!matchingReview?.archive || matchingReview.identity !== identity ||
            matchingReview.choice !== change.choice || matchingReview.expires <= now() ||
            ownerReviews.get(session) !== matchingReview)) return denied(409);
        approvedChange = approveBackup(change, change.operation === "checkBackup" ? Buffer.from(matchingReview.archive) : undefined);
      }
      if (["editUserLabel", "rotateUserPassword"].includes(change?.operation)) {
        const method = mode === "pair" ? protocolsView(service, session, mode).entry : status.method;
        const roster = await deliveryRoster(mode, method, input => service.post(input, session, status.method, check));
        approvedChange = approveUserChange(change, { method, roster });
      }
      if (["deliverProfile", "deliverBundle"].includes(change?.operation)) {
        const pair = mode === "pair" ? protocolsView(service, session, mode) : undefined;
        const info = mode === "single" ? service.get(session) : undefined;
        const source = pair ? service.assistantPairProfileSource?.(session) :
          { address: info.address, fingerprint: info.connection?.version === 2 ? info.connection.fingerprint : undefined };
        approvedChange = await approveProfileDelivery(change, {
          method: pair?.entry ?? status.method, exitMethod: pair?.exit, source,
          readRoster: () => deliveryRoster(mode, status.method, (input) => service.post(input, session, status.method, check)),
        });
      }
    } catch {
      return denied(409);
    }
    if (!current()) return denied(409);
    if (requested === "review-guest") {
      if (ownerReviews.size >= maximumGrants && !matchingReview) return denied(429);
      try {
        const operations = guestOperationsFor(mode, status.method);
        const report = await service.post({ action: operations.roster }, session, status.method, check);
        if (!current()) return denied(409);
        prune();
        if (ownerReviews.size >= maximumGrants && ownerReviews.get(session)?.service !== service) return denied(429);
        const guests = guestList(report, operations).map((login) => ({
          login, option: randomBytes(24).toString("base64url"),
        }));
        const expires = now() + reviewLifetime;
        discardOwnerReview(session, ownerReviews.get(session));
        const review = { service, mode, identity, method: status.method, expires, guests, revision: report.revision };
        review.timer = setTimeout(() => discardOwnerReview(session, review), reviewLifetime).unref();
        ownerReviews.set(session, review);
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
      if (!matchingReview?.guests || matchingReview.mode !== mode || matchingReview.identity !== identity || matchingReview.method !== status.method ||
          matchingReview.expires <= now() || ownerReviews.get(session) !== matchingReview)
        return denied(409);
      const selection = matchingReview.guests.find((candidate) => candidate.option === selectedGuest);
      if (!selection) return denied(409);
      guest = { login: selection.login, revision: matchingReview.revision };
    }
    discardOwnerReview(session, matchingReview);
    for (const [key] of matching) discardGrant(key);
    const token = "rs_mcp_" + randomBytes(32).toString("base64url");
    const expires = now() + accessLifetime;
    const key = digest(token);
    const timer = setTimeout(() => discardGrant(key), accessLifetime).unref();
    grants.set(key, { service, session, mode, identity, method: status.method, expires, preset, guest,
      reports, roster, activity: options.activity, approvedChange, install, replacement, pairRestore, maintenance, maintenanceRead: observation, calls: 0, timer });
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
    const requireGrant = () => {
      if (grants.get(key) !== grant || grant.expires <= now() || !hasGrantTarget(grant)) throw new Error("session");
    };
    const active = async () => {
      requireGrant();
      if (grant.install || grant.replacement || grant.pairRestore || grant.maintenance || grant.maintenanceRead) return;
      const state = await installed(grant.service, grant.session, grant.mode, grant.identity, requireGrant);
      requireGrant();
      return state;
    };
    try {
      await active();
    } catch {
      discardGrant(key);
      return denied(401);
    }
    const server = new McpServer({ name: "rookstride-hosted-vpn", version: "0.1.0" });
    registerWorkspaceGuides(server);
    grant.turns ??= grant.service.createAssistantTurnControl?.();
    function tool(name, description, readOnly, run, inputSchema = emptyInput) {
      if (grant.turns && !grant.turns.allows(name)) return;
      server.registerTool(name, { description, inputSchema, annotations: { readOnlyHint: readOnly }, _meta: workspaceToolMeta },
        async args => {
          try {
            const execute = async () => run(await active(), args);
            const data = await (grant.turns ? grant.turns.run(name, readOnly, execute) : execute());
            requireGrant();
            return result(data);
          } catch {
            return unavailable();
          }
        });
    }
    if (grant.turns) {
      tool("vpn_worker_turn_status", "Read the latest worker turn submitted by this grant, including its tool name and cancellation handle.",
        true, () => grant.turns.status());
      tool(cancelWorkerTurnName, "Cancel this grant's exact waiting turn. A dispatched turn continues. A cancelled one-use change needs fresh owner approval.",
        false, (_state, args) => grant.turns.cancel(args.turn),
        z.strictObject({ turn: z.string().regex(workerTurnPattern) }));
    }
    if (grant.replacement) {
      registerReplacement(tool, grant, requireGrant);
      return serveMcp(server, request);
    }
    if (grant.maintenance || grant.maintenanceRead) {
      if (grant.maintenanceRead) registerMaintenanceRead(tool, grant, requireGrant);
      else registerSingleMaintenance(tool, grant, requireGrant);
      return serveMcp(server, request);
    }
    if (grant.pairRestore) {
      registerApprovedRestore(tool, grant, requireGrant);
      return serveMcp(server, request);
    }
    if (grant.install) {
      const install = grant.install;
      if (install.input && now() < install.expires) {
        tool("vpn_protocol_install_plan", "Read the protocol, port or pair roles of the owner's approved installation.", true,
          () => ({ ...(install.exit ? { entry: install.method, exit: install.exit } : { method: install.method, port: install.port }),
            expires: install.expires }));
        tool("apply_browser_approved_protocol_install", "Start the exact VPN installation approved by the owner, once.", false, async () => {
          const input = install.input;
          if (!input || now() >= install.expires) throw new Error("approval");
          delete install.input;
          const bindReceipt = (read) => {
            requireGrant();
            if (typeof read !== "function" || install.receipt) throw new Error("receipt");
            install.receipt = read;
          };
          const checkInstall = () => {
            requireGrant();
            if (!install.receipt && now() >= install.expires) throw new Error("approval");
          };
          try {
            await grant.service.post(input, grant.session, grant.method, checkInstall, bindReceipt);
          } catch (error) {
            if (!install.receipt) throw error;
          }
          return installOutcome(install);
        });
      }
      tool("vpn_protocol_install_status", "Check whether this exact installation can start, or read its worker receipt.", true, () => {
        if (install.receipt) return installOutcome(install);
        const state = !install.input ? "submissionUnconfirmed" : now() >= install.expires ? "expired" : "ready";
        return { ...(install.exit ? { entry: install.method, exit: install.exit } : { method: install.method }), state };
      });
      return serveMcp(server, request);
    }
    const post = (input) => {
      requireGrant();
      return grant.service.post(input, grant.session, grant.method, requireGrant);
    };
    if (grant.approvedChange?.operation.startsWith("administrator")) {
      const approved = grant.approvedChange;
      const isReviewed = () => Boolean(grant.service.assistantAdministrationPlan?.(grant.session, approved.review));
      registerAdministratorTools(tool, approved, post, requireGrant, isReviewed);
      return serveMcp(server, request);
    }
    tool("vpn_status", "Read the status of the VPN already verified in the browser.", true, (state) => state);
    registerProfileDelivery(tool, grant.approvedChange);
    registerUserChange(tool, grant, post, () => deliveryRoster(grant.mode, grant.method, post));
    const operations = guestOperationsFor(grant.mode, grant.method);
    registerAccountActivity(tool, grant, post);
    if (["dnsProtection", "repairXhttpDns"].includes(grant.approvedChange?.operation)) {
      const approved = grant.approvedChange;
      const repair = approved.operation === "repairXhttpDns";
      tool(repair ? "repair_browser_approved_xhttp_dns" : "apply_browser_approved_dns_protection",
        repair ? "Repair the owned XHTTP DNS configuration approved in the browser." :
          "Apply the shared DNS protection setting approved in the browser.", false, async () => {
          if (grant.approvedChange !== approved) throw new Error("approval");
          grant.approvedChange = undefined;
          const current = (await post({ action: "protocolFilter" })).filtering;
          if (repair ? current?.dnsRepairNeeded !== true : current?.protectionEnabled !== approved.before) throw new Error("changed");
          const { filtering } = await post({ action: "protocolFilter", confirmed: true,
            ...(repair ? { repairDns: true } : { enabled: approved.after }) });
          if (repair ? filtering?.dnsRepairNeeded !== false : filtering?.protectionEnabled !== approved.after) throw new Error("result");
          return repair ? { repaired: true } : { enabled: approved.after };
        });
    }
    registerBackupDelivery(tool, grant.approvedChange, post, requireGrant);
    if (grant.reports) {
      if (grant.mode === "pair") registerRuntimeInventory(tool, post);
      tool("vpn_support_report", "Prepare the workspace support report with protocol names and available service checks.", true, async () => {
        const pair = grant.mode === "pair";
        const methods = protocolsView(grant.service, grant.session, grant.mode, grant.method);
        const services = pair ? await post({ action: "pairManage" }) :
          grant.method === "ikev2" ? (await post({ action: "health" })).services : undefined;
        return webSupportReport(grant.mode, "installed", pair ? methods.entry : grant.method, methods.exit, services);
      });
      tool("vpn_protocols", "Read installed VPN protocols and the selected method or entry and exit roles.", true,
        () => protocolsView(grant.service, grant.session, grant.mode, grant.method));
    }
    if (grant.roster) {
      tool("vpn_users", "List the VPN account names and owner approved for disclosure in this workspace.", true, async () => {
        const report = await post({ action: operations.roster });
        return { owner: report.owner, guests: guestList(report, operations) };
      });
    }
    if (grant.approvedChange?.operation === "createGuest") {
      tool("apply_browser_approved_guest_creation", "Create the exact VPN guest approved in the browser, once.", false, async () => {
        const approved = grant.approvedChange;
        if (!approved) throw new Error("approval");
        grant.approvedChange = undefined;
        const { login, revision, vpnPassword } = approved;
        const action = grant.mode === "pair" ? { action: "pairAccount", operation: "grant", confirmed: true } :
          { action: grant.method === "ikev2" ? "grant" : "protocolGrant" };
        const report = await post({ ...action, login, revision, ...(vpnPassword && { vpnPassword }) });
        if (!guestList(report, operations).includes(login) || report.revision === revision) throw new Error("roster");
        return { created: true };
      });
    }
    if (grant.approvedChange?.operation === "setExitDns") {
      tool("apply_browser_approved_exit_dns", "Set the exit’s DNS policy to the exact change approved in the browser, once.", false, async () => {
        const approved = grant.approvedChange;
        if (!approved) throw new Error("approval");
        grant.approvedChange = undefined;
        const { before, after } = approved;
        const report = pairFilterView(await post({ action: "pairFilterUpdate", confirmed: true, before, after }));
        if (!samePolicy(report.policy, after)) throw new Error("policy");
        return { policy: report.policy };
      });
    }
    if (grant.mode === "pair") {
      tool("vpn_health", "Check Double VPN entry, exit and DNS health.", true,
        async () => healthView(await post({ action: "pairManage" }), pairHealthFields));
      tool("vpn_usage", "Read estimated upload and download totals for the Double VPN entry.", true,
        async () => pairUsageView(await post({ action: "pairUsage" })));
      tool("vpn_dns_filter", "Read the Double VPN exit’s DNS policy and available query counts.", true,
        async () => pairFilterView(await post({ action: "pairFilter" })));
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
      if (grant.reports) {
        tool("vpn_dns_filter", "Read DNS filtering presets, measured query counts and available protection status.", true, async () => {
          const { filtering } = await post({ action });
          const { presets, queries, blocked, protectionEnabled, dnsRepairNeeded } = filtering;
          if (!Array.isArray(presets) || presets.length > filterPresets.length ||
              new Set(presets).size !== presets.length || !presets.every((p) => filterPresets.includes(p)) ||
              !count(queries) || !count(blocked) ||
              (grant.method !== "ikev2" && typeof protectionEnabled !== "boolean") ||
              (dnsRepairNeeded !== undefined && typeof dnsRepairNeeded !== "boolean")) throw new Error("filter");
          return { presets, queries, blocked, ...(typeof protectionEnabled === "boolean" && { protectionEnabled }),
            ...(grant.method === "xhttp" && dnsRepairNeeded !== undefined && { dnsRepairNeeded }) };
        });
      }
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
    return serveMcp(server, request);
  }

  async function serveMcp(server, request) {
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

  function isActiveGrant(token) {
    if (typeof token !== "string" || !assistantAuthorization.test("Bearer " + token)) return false;
    prune();
    const grant = grants.get(digest(token));
    return Boolean(grant && hasGrantTarget(grant));
  }

  function revokeGrant(token) {
    if (typeof token === "string" && assistantAuthorization.test("Bearer " + token)) discardGrant(digest(token));
  }

  return { authorize, handle, isActiveGrant, revokeGrant };
}
