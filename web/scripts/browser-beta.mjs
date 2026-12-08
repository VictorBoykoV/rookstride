import { createHash, randomBytes } from "node:crypto";
import { isIP } from "node:net";
import { setTimeout as delay } from "node:timers/promises";
import { createPilotBrowserAdmission } from "../src/lib/pilot-browser-admission.mjs";
import { gatewayHeaders, handleGateway } from "../src/lib/gateway-http.mjs";
import { GatewayError } from "../src/lib/gateway-service.mjs";
import { localBetaActions, mutationActions, needsWorker } from "../src/lib/beta-operation.mjs";
import { createBetaQueue } from "../src/lib/beta-queue.mjs";
import { createAssistantQueueBridge } from "../src/lib/assistant-queue-turns.mjs";

const grantPattern = /^[A-Za-z0-9_-]{43}$/;
const ownerKey = (grant) => createHash("sha256").update(grant).digest("base64url");
const lobbyCommands = new Set(["join", "status", "accept", "leave"]);
const authAction = new Set(["renewSshPassword", "inspect", "inspectPair", "pairInspect", "pairReview", "pairAdopt", "pairRecoverReview", "pairRecoverReconnect"]);
const assistantActions = new Set([
  "pairRuntimeInfo", "editLabel", "protocolEditLabel", "rotate",
  "removeApply", "pairRemoveApply", "ubuntuApply", "ubuntuCheck",
  "administrationStatus", "administrationInventory", "administrationAudit", "administrationRoleApply",
  "administrationRevokeApply", "administrationInviteApply",
  "pairBackup", "pairRehearse",
  "pairReplacementApply", "pairReplacementFinish",
  "ikeSessionList", "ikeHistory", "ikeDisconnect",
  "usage", "protocolUsage", "health", "filter", "protocolFilter", "guests", "protocolUsers",
  "grant", "revoke", "protocolGrant", "protocolRevoke", "pairManage", "pairAccount", "pairUsage", "pairFilter", "pairFilterUpdate",
  "profile", "protocolProfile", "pairProfile", "protocolReview", "protocolApply", "install", "pairApply",
]);
const uncertainResults = new Set(["indeterminate", "needsAttention", "needs-attention", "attention", "uncertain", "unverified", "keyMismatch", "providerRecovery"]);
const failedResults = new Set(["failed", "protocolFailed", "cancelled", "expired", "occupied", "unsupported", "ubuntuFailed"]);
const uncertainErrors = new Set(["maintenanceResultUnknown", "guestResultUnknown", "administratorRevocationUnknown", "administratorInvitationUnknown",
  "sshRenewalUncertain", "pairOperationUnknown", "pairRecoveryUnavailable"]);

const empty = (status, headers = {}) => new Response(null, { status, headers: { ...gatewayHeaders, ...headers } });
const json = (message, status = 200, headers = gatewayHeaders) => Response.json(message, { status, headers });
const reverify = () => json({ messageKey: "browserVerificationRequired", message: "Verify this browser before you try again." },
  403, { ...gatewayHeaders, "X-Rookstride-Reverify": "1" });

function inputTargets(input) {
  const candidates = [input?.address, input?.entry?.address, input?.exit?.address];
  return [...new Set(candidates.filter((value) => typeof value === "string" && isIP(value) === 4))];
}

export function createBrowserBeta({ origin, makeService, receipts, limit, maxSsh, operations, now = Date.now,
  ubuntuReinstall = false, assistant,
  checkBrowser = createPilotBrowserAdmission({ now, publicBeta: true, onProof: (elapsed, passed) =>
    operations?.record("browserCheck", elapsed, passed ? "completed" : "failed") }),
}) {
  const digest = randomBytes(32);
  const queue = createBetaQueue({ now, limit, maxSsh, record: operations?.record, unresolved: () => receipts.pending() });
  const services = new Map();
  const assistantViews = new WeakMap();
  const failures = new Map();
  const failureWindow = 10 * 60_000;

  function measure(phase, start, outcome) {
    try { operations?.record(phase, Math.max(0, now() - start), outcome); } catch { /* Metrics are optional. */ }
  }

  function reap() {
    queue.stats();
    for (const [owner, service] of services)
      if (!queue.active(owner) && !service.active?.()) services.delete(owner);
    for (const [target, history] of failures)
      if (history.at(-1) + failureWindow <= now()) failures.delete(target);
    receipts.prune();
  }

  function failureKey(address) { return createHash("sha256").update(address).digest("hex"); }
  function rememberFailure(grant, input, started) {
    measure("authentication", started, "failed");
    const time = now();
    for (const address of inputTargets(input)) {
      const key = failureKey(address);
      if (!failures.has(key) && failures.size >= 2048) failures.delete(failures.keys().next().value);
      const history = (failures.get(key) ?? []).filter((at) => at + failureWindow > time);
      history.push(time);
      failures.set(key, history.slice(-3));
      if (history.length >= 3) checkBrowser.requireVerification?.(grant);
    }
  }

  function requiresProof(grant, input) {
    const verifiedAt = checkBrowser.verifiedAt?.(grant) ?? 0;
    return inputTargets(input).some((address) => {
      const history = failures.get(failureKey(address));
      return history?.length >= 3 && history[0] + failureWindow > now() && verifiedAt <= history.at(-1);
    });
  }

  async function dispatch(operation, input, session, expectedMethod) {
    const { owner, grant } = operation;
    let service = services.get(owner);
    const action = input?.action;
    if (localBetaActions.has(action)) {
      if (!service) throw new GatewayError(401, "sessionEnded");
      return service.post(input, session);
    }
    if (!needsWorker(action)) throw new GatewayError(400, "unknownAction");
    const id = operation.ticket;
    const release = queue.claim(owner, id, action, session, operation.claimant);
    if (!release) throw new GatewayError(409, "operationBusy");
    let journaled = false;
    function finish(state) {
      try { if (journaled) receipts.finish(id, state); } finally {
        release(["completed", "awaitingDecision"].includes(state) ? "completed" : "failed");
      }
    }
    const activeStarted = now();
    try {
      if (authAction.has(action) && requiresProof(grant, input)) {
        checkBrowser.requireVerification?.(grant);
        operation.proofNeeded = true;
        throw new GatewayError(403, "browserVerificationRequired");
      }
      if (!service) {
        if (services.size >= 48) throw new GatewayError(503, "serviceUnavailable");
        service = makeService(receipts.pairDecisionAccess?.(owner));
        services.set(owner, service);
      }
      const mutating = mutationActions.has(action);
      const targets = mutating ? service.operationTargets?.(session, action, input) ?? [] : [];
      if (mutating && !targets.length) throw new GatewayError(action === "renewSshPassword" ? 409 : 401,
        action === "renewSshPassword" ? "sshRenewalStale" : "sessionEnded");
      const recovery = action === "ubuntuApply" ? service.ubuntuApproval?.(session, input) : undefined;
      if (action === "ubuntuApply" && (!ubuntuReinstall || !recovery))
        throw new GatewayError(409, "verifiedSessionRequired");
      if (action === "ubuntuResume" && (!ubuntuReinstall || !receipts.knowsUbuntuRecovery(input.recovery)))
        throw new GatewayError(409, "ubuntuRecoveryChanged");
      if (!receipts.begin(id, owner, action, targets, recovery, input.review)) throw new GatewayError(409, "targetInUse");
      journaled = true;
      operation.receipt = id;
      operation.bindReceipt?.(() => {
        operation.verifySession();
        const receipt = receipts.read(id, owner);
        if (!receipt || receipt.action !== action) throw new GatewayError(401, "sessionEnded");
        return { state: receipt.state };
      });
      operation.assistantTurn?.dispatched();
      const value = await service.post(input, session, expectedMethod);
      if (action === "ubuntuResume") receipts.finishUbuntuRecovery(input.recovery, value.state);
      if (authAction.has(action)) measure("authentication", activeStarted, "completed");
      const finalState = (status) => {
        if (status?.messageKey === "additionalProtocolFailed") return "failed";
        if (status?.messageKey === "additionalProtocolUnknown") return "needsAttention";
        if (action === "pairReplacementApply" && (status?.state === "clientCheck" || status?.canRollback))
          return "awaitingDecision";
        if (["pairApply", "pairRemoveApply"].includes(action) && status?.state === "needsAttention" && !status.uncertain)
          return "failed";
        if (status?.uncertain || uncertainResults.has(status?.state)) return "needsAttention";
        return failedResults.has(status?.state) ? "failed" : "completed";
      };
      const pending = service.operation?.(action, session ?? value?.session);
      if (pending) {
        void Promise.resolve(pending).then(
          (status) => finish(finalState(status)),
          () => finish("needsAttention"),
        ).catch(() => console.error("Rookstride could not reconcile a beta job receipt"));
      } else finish(finalState(value));
      return value;
    } catch (error) {
      if (error?.messageKey === "sshAuthenticationRejected") rememberFailure(grant, input, activeStarted);
      finish(uncertainErrors.has(error?.messageKey) || !error?.messageKey ? "needsAttention" : "failed");
      throw error;
    }
  }

  // The approved session determines targets. Only the named assistant tools
  // construct these operations; this object never accepts an HTTP action body.
  function assistantView(owner, grant, service, identity) {
    const previous = assistantViews.get(service);
    if (previous?.identity === identity) return previous.view;
    const turnBridge = createAssistantQueueBridge();
    function verify(session) {
      if (services.get(owner) !== service || !service.hasSession?.(session) ||
          checkBrowser.assistantIdentity?.(grant) !== identity)
        throw new GatewayError(401, "sessionEnded");
    }
    const view = {
      createAssistantTurnControl: turnBridge.createControl,
      installReceiptSupported: true,
      maintenanceReceiptSupported: true,
      assistantMaintenanceObservation(session, decision) {
        verify(session);
        const host = ubuntuReinstall && service.assistantMaintenanceHost?.(session);
        if (!host) return;
        if (decision.operation === "ubuntuEligibility")
          return ["ready", "installed", "removed", "protocolInstalled"].includes(host.state) ? { identity: host.identity } : undefined;
        const { recovery } = decision;
        if (decision.operation !== "ubuntuRecoveryStatus" || host.server.address !== recovery.server.address ||
            host.server.sshPort !== recovery.server.sshPort ||
            ![recovery.server.fingerprint, recovery.fingerprint].includes(host.server.fingerprint)) return;
        if (!receipts.readUbuntuRecovery(recovery)) return;
        return { identity: host.identity, receipt: () => receipts.readUbuntuRecovery(recovery) };
      },
      assistantMaintenancePlan(session, kind, review) {
        try { verify(session); } catch { return; }
        if (kind === "ubuntu" && !ubuntuReinstall) return;
        return service.assistantMaintenancePlan?.(session, kind, review);
      },
      accountActivitySupported: true,
      get(session) {
        verify(session);
        return service.get(session);
      },
      assistantPairIdentity(session) {
        try { verify(session); } catch { return; }
        return service.assistantPairIdentity?.(session);
      },
      assistantPairReplacement(session, review) {
        try { verify(session); } catch { return; }
        return service.assistantPairReplacement?.(session, review);
      },
      assistantPairProtocols(session) {
        verify(session);
        return service.assistantPairProtocols?.(session);
      },
      assistantPairProfileSource(session) {
        verify(session);
        return service.assistantPairProfileSource?.(session);
      },
      assistantAdministrationPlan(session, review) {
        verify(session);
        return service.assistantAdministrationPlan?.(session, review);
      },
      assistantSetupPlan(session, review) {
        try { verify(session); } catch { return; }
        return service.assistantSetupPlan?.(session, review);
      },
      async post(input, session, method, checkAuthorized, bindReceipt, beforeDispatch) {
        verify(session);
        if (input.action === "pairStatus") return service.post(input, session);
        if (typeof checkAuthorized !== "function" || !assistantActions.has(input.action))
          throw new GatewayError(403, "verifiedSessionRequired");
        const needsReceipt = ["protocolApply", "install", "pairApply", "ubuntuApply", "removeApply", "pairRemoveApply"].includes(input.action);
        const replacing = ["pairReplacementApply", "pairReplacementFinish"].includes(input.action);
        if (replacing !== (typeof beforeDispatch === "function"))
          throw new GatewayError(403, "verifiedSessionRequired");
        if (needsReceipt !== (typeof bindReceipt === "function"))
          throw new GatewayError(403, "verifiedSessionRequired");
        function check() {
          verify(session);
          turnBridge.check();
          if (checkAuthorized() === false) throw new GatewayError(403, "verifiedSessionRequired");
        }
        check();
        // A symbol belongs to this specific call, including its approval. It
        // cannot be serialized into browser headers or reused from another call.
        const claimant = Symbol();
        let turn = queue.request(owner, input.action, session, true, claimant);
        const ticket = turn.ticket;
        const assistantTurn = ticket && turnBridge.begin(() => queue.ticketCommand(owner, ticket, "cancel", claimant).state);
        try {
          for (let poll = 0; poll < 60 && turn.state === "waiting"; poll++) {
            await delay(250);
            check();
            turn = queue.ticketCommand(owner, ticket, "poll", claimant);
          }
          if (turn.state !== "granted") throw new GatewayError(409, "operationBusy");
          check();
          // Dispatch claims the ticket and invokes the verified worker before yielding.
          beforeDispatch?.();
          const result = await dispatch({ owner, grant, ticket, claimant, bindReceipt, assistantTurn,
            verifySession: () => verify(session) }, input, session, method);
          check();
          return result;
        } finally {
          assistantTurn?.release();
          if (ticket) queue.ticketCommand(owner, ticket, "cancel", claimant);
        }
      },
    };
    assistantViews.set(service, { identity, view });
    return view;
  }

  async function handle(request) {
    const { headers, method } = request;
    if (assistant && headers.get("authorization")?.startsWith("Bearer rs_mcp_")) {
      if (headers.has("x-rookstride-browser-grant") || headers.has("x-rookstride-assistant-access") ||
          headers.has("x-rookstride-queue") || headers.has("x-rookstride-beta")) return empty(400);
      return (await assistant.handle(request)) ?? empty(401);
    }
    if (headers.get("host") !== origin.host ||
        ((method === "POST" || headers.has("origin")) && headers.get("origin") !== origin.origin)) return empty(403);
    if (headers.get("x-rookstride-beta") !== "1" || headers.has("x-rookstride-invite") ||
        headers.has("x-rookstride-delegated-access") || (!assistant && headers.has("x-rookstride-assistant-access"))) return empty(404);
    const grant = headers.get("x-rookstride-browser-grant") ?? "";
    const owner = grantPattern.test(grant) ? ownerKey(grant) : "";
    const token = headers.get("authorization")?.match(/^Bearer ([A-Za-z0-9_-]{43})$/)?.[1];
    const command = headers.get("x-rookstride-queue");
    const ticket = headers.get("x-rookstride-queue-ticket");
    const opening = method === "GET" && !headers.has("authorization") && !command;
    const consent = headers.has("x-rookstride-assistant-access");
    if (consent && (command || method !== "POST" || !token || headers.has("x-rookstride-altcha") ||
        headers.has("x-rookstride-queue-start"))) return empty(400);
    if (command && (method !== "POST" || request.body !== null ||
        (headers.get("content-length") ?? "0") !== "0" || headers.has("transfer-encoding") || headers.has("x-rookstride-altcha")))
      return empty(400);
    if (command === "receipt") {
      const result = owner && receipts.read(ticket, owner);
      return result ? json(result) : empty(404);
    }

    const source = headers.get("x-rookstride-source-ip") ?? "";
    const verified = await checkBrowser(request, digest, opening, isIP(source) ? ownerKey(source) : undefined);
    if (verified instanceof Response) return verified;
    if (verified || opening) {
      return empty(204, {
        "X-Rookstride-Queue": "1",
        "X-Rookstride-Flexible-Targets": "1",
        "X-Rookstride-Setup-Choices": "1",
        "X-Rookstride-All-Pair-Methods": "1",
        "X-Rookstride-Pair-Exit-Choices": "1",
        "X-Rookstride-Host-Key-Discovery": "1",
        "X-Rookstride-ECDSA": "1",
        ...(assistant && { "X-Rookstride-Hosted-Assistant": "1" }),
        ...(ubuntuReinstall && { "X-Rookstride-Ubuntu-Reinstall": "1" }),
        ...(verified && { "X-Rookstride-Browser-Grant": verified }),
      });
    }
    if (!owner) return reverify();
    const service = services.get(owner);
    if (consent) {
      const identity = checkBrowser.assistantIdentity?.(grant);
      if (!identity || !service?.hasSession?.(token)) return empty(401);
      return assistant.authorize(request, assistantView(owner, grant, service, identity));
    }

    if (command) {
      if (lobbyCommands.has(command)) return json(queue.lobbyCommand(owner, command));
      if (command === "poll" || command === "cancel") return json(queue.ticketCommand(owner, ticket, command));
      if (command !== "request") return empty(400);
      const action = headers.get("x-rookstride-queue-action");
      if (headers.has("authorization") && !token) return empty(401);
      if (!needsWorker(action) || (token && !service?.hasSession?.(token))) return empty(token ? 401 : 400);
      return json(queue.request(owner, action, token, Boolean(token)));
    }

    const operation = { owner, grant, ticket: headers.get("x-rookstride-queue-start") };
    const result = await handleGateway(request, {
      get(session) {
        if (!service) throw new GatewayError(401, "sessionEnded");
        return service.get(session);
      },
      requestLimit: (session, action) => !session && (!action || action === "pairRecoverReconnect") ? 8192 :
        service?.requestLimit?.(session, action) ?? 2048,
      post: (input, session, expectedMethod) => dispatch(operation, input, session, expectedMethod),
    });
    if (operation.proofNeeded) return reverify();
    if (operation.receipt) result.headers.set("X-Rookstride-Operation-Receipt", operation.receipt);
    return result;
  }

  return { queue, reap, async handle(request) {
    const start = now();
    let outcome = "failed";
    try {
      const response = await handle(request);
      if (response.status < 400 || response.status === 428) outcome = "completed";
      return response;
    } finally { measure("request", start, outcome); }
  } };
}
