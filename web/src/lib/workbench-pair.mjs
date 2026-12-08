import { randomBytes } from "node:crypto";
import * as runtime from "./pair-deployment.mjs";
import { pairRebuildConfirmation } from "./pair-rebuild.mjs";
import { hostedPairExits, isMixedPairEntry, isMixedPairExit, readServerRecord, ubuntuVersions, validAccountLabel, validVpnPassword } from "./gateway-input.mjs";
import {
  decryptPairRecovery,
  encryptPairRecovery,
  maxPairRecoveryBytes,
} from "./pair-recovery.mjs";

const actions = new Set([
  "pairInspect", "pairReview", "pairAdopt", "pairApply", "pairStatus", "pairProfile", "pairClose",
  "pairManage", "pairAccount", "pairRemoveReview", "pairRemoveApply", "pairUsage", "pairFilter", "pairFilterUpdate", "pairRuntimeInfo",
  "pairBackup", "pairRehearse",
]);
const rebuildPayloads = {
  pairRebuildReview: ["archive", "password", "confirmed", "entryUbuntu", "exitUbuntu"],
  pairRebuildStart: ["operation", "confirmation"],
  pairRebuildStatus: [],
  pairRebuildReconnect: ["entry", "exit", "operation"],
  pairRebuildResume: ["operation", "archive", "password", "confirmation"],
};
const roles = ["entry", "exit"];
const replacementAction = "pairExitReplacementReview";
const memberActions = new Set([
  "pairReplacementApply", "pairReplacementStatus", "pairReplacementFinish", "pairReplacementProfile",
]);
const nodeFields = ["address", "sshPort", "fingerprint", "password"];
const loginPattern = /^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/;
const revisionPattern = /^[a-f0-9]{64}$/;
const reviewLifetime = 5 * 60_000;
const operationPattern = /^[a-f0-9]{32}$/;
const maxEncodedArchive = 4 * Math.ceil(maxPairRecoveryBytes / 3);
const recoveryRequestLimit = maxEncodedArchive + 2048;
const rebuildFailures = new Set([
  "pair-snapshot-changed", "current-recovery-archive-required", "reviewed-archive-required",
  "reviewed-recipe-unavailable", "ubuntu-review-changed", "ubuntu-apply-rejected",
  "ubuntu-return-pending", "ubuntu-keyMismatch", "ubuntu-unverified", "ubuntu-failed",
  "ubuntu-cancelled", "ubuntu-expired", "returned-ubuntu-unverified", "restore-review-in-progress",
  "restore-ownership-mismatch", "restore-resume-required", "restore-incomplete", "awaiting-reboot",
]);

export function recoveryPassword(value) {
  return typeof value === "string" && value.length >= 12 && value.length <= 256;
}

function exact(value, fields) {
  return value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field));
}

function recoveryBytes(value) {
  if (typeof value !== "string" || value.length > maxEncodedArchive) return null;
  const bytes = Buffer.from(value, "base64");
  return bytes.length && bytes.length <= maxPairRecoveryBytes && bytes.toString("base64") === value
    ? bytes
    : null;
}

function pairDisplay(review, replacementReview = false, replaceMember = false) {
  return {
    entry: { address: review.entry.address, os: "Ubuntu " + review.entry.ubuntu },
    exit: { address: review.exit.address, os: "Ubuntu " + review.exit.ubuntu },
    login: review.login,
    ...(review.entryProtocol && { entryProtocol: review.entryProtocol }),
    ...(review.exitProtocol && { exitProtocol: review.exitProtocol }),
    ...(replacementReview && !review.entryProtocol &&
      (!review.exitProtocol || replaceMember && review.exitProtocol === "xray") && { exitReplacementReview: true }),
    ...(replaceMember && !review.entryProtocol && [undefined, "xray"].includes(review.exitProtocol) &&
      { memberReplacement: true }),
  };
}

function serverRecords(current) {
  if (!["checked", "reviewed", "installed"].includes(current.state) || !current.nodes)
    return;
  const records = roles.map((role) => {
    const { address, sshPort, fingerprint, keyType, sshUser } = current.nodes[role];
    const ecdsa = keyType === "ecdsa-sha2-nistp256";
    return readServerRecord({ version: ecdsa ? 2 : 1, address, sshPort, fingerprint,
      ...(ecdsa && { keyType }), ...(sshUser && { sshUser }) });
  });
  if (records.every(Boolean)) return { entry: records[0], exit: records[1] };
}

function rebuildDisplay(record) {
  const members = Object.fromEntries(roles.map((role) => {
    const { ubuntu, boot, diskBytes, fingerprint } = record.members[role];
    return [role, { ubuntu, boot, diskBytes, fingerprint }];
  }));
  const { entryProtocol, exitProtocol } = record.review;
  return { ...members, ...(entryProtocol && { entryProtocol }), ...(exitProtocol && { exitProtocol }) };
}

export function createWorkbenchPair({
  canReserve,
  validateNode,
  validateOriginalNode = validateNode,
  validateAdoptionNode = validateNode,
  validateReplacementNode = validateNode,
  deny,
  reserveAttempts = () => {},
  reserveTargets,
  offerPasswordRenewal,
  inspectServers = runtime.inspectPairServers,
  review = runtime.reviewPair,
  adopt = runtime.adoptPair,
  deploy = runtime.deployPair,
  profile = runtime.exportPairProfile,
  manage = runtime.readPairManagement,
  pairTools = runtime.pairTools,
  account = runtime.changePairAccount,
  removalReview = runtime.reviewPairRemoval,
  replacementReview = runtime.reviewPairExitReplacement,
  memberReview = runtime.reviewPairMemberReplacement,
  recoveryReview = runtime.reviewPairMemberRecovery,
  pairDecisionAccess,
  replaceMember = runtime.replacePairMember,
  remove = runtime.removePair,
  capture = runtime.capturePairRecovery,
  rehearse = runtime.rehearsePairRecovery,
  rebuild,
  allowMixedExits = Boolean(rebuild),
  allowAllPairMethods = false,
  allowAdoptionRelay = false,
  allowExitReplacementReview = false,
  allowMemberReplacement = false,
  betaSession = false,
  idleMs = (betaSession ? 30 : 10) * 60_000,
  now = Date.now,
  onDeploymentVerified,
  recordOperationPhase,
}) {
  let record;

  function discardRebuildInput(current, keepEncrypted = false) {
    clearTimeout(current.rebuildTimer);
    if (!keepEncrypted) current.rebuildInput?.encrypted.fill(0);
    current.rebuildInput = undefined;
  }

  function release(current) {
    if (record !== current) return;
    clearTimeout(current.timer);
    discardRebuildInput(current);
    current.nodes = undefined;
    current.replacement?.releaseCandidate?.();
    current.replacement = undefined;
    for (const releaseCandidate of current.retainedCandidates ?? []) releaseCandidate();
    current.releaseTargets?.();
    record = undefined;
  }

  function expire(current) {
    if (record !== current || current.expiresAt > now() || current.reading || current.rebuildRunning) return;
    if (
      ["checked", "reviewed", "installed", "removed", "reconnected", "restored", "recovering"].includes(current.state) ||
      current.state === "needsAttention" && (betaSession || !current.uncertain)
    ) release(current);
  }

  function refresh(current) {
    clearTimeout(current.timer);
    current.expiresAt = now() + idleMs;
    current.timer = setTimeout(() => expire(current), idleMs);
    current.timer.unref();
  }

  function active() {
    if (record) expire(record);
    return Boolean(record);
  }

  function result(current) {
    return {
      state: current.state,
      ...(current.state === "removed" && current.reconfigureRecords && { reconfigure: true }),
      ...(current.stage && { stage: current.stage }),
      ...(current.uncertain && { uncertain: true }),
    };
  }

  function trackOperation(current, action, pending, summarize = () => result(current)) {
    if (!betaSession) return;
    const done = pending.then(summarize);
    void done.catch(() => {});
    current.operation = { action, done };
  }

  function hasSession(token) {
    return active() && record.token === token && record.state !== "inspecting";
  }

  // A browser session survives member replacement. An assistant grant belongs
  // to one installed topology within that session.
  function assistantPairIdentity(token) {
    if (!hasSession(token) || record.state !== "installed" || record.rebuildRunning) return;
    if (record.replacement && !["reviewed", "accepted", "rolledBack"].includes(record.replacement.state)) return;
    try {
      const recovery = rebuild?.journalStatus();
      if (!recovery || recovery.restored) return record.assistantIdentity ??= Symbol();
    } catch {
      // An unreadable rebuild journal cannot establish which members are still in use.
    }
    delete record.assistantIdentity;
  }

  function validPairNode(node, role, validate) {
    const fields = node?.keyType === "ecdsa-sha2-nistp256" ? [...nodeFields, "keyType"] : nodeFields;
    return exact(node, node?.sshUser === undefined ? fields : [...fields, "sshUser"]) && validate(node, role);
  }

  function validPairNodes(input, validate) {
    return roles.every((role) => validPairNode(input[role], role, validate));
  }

  function selectedProtocols(input) {
    const entryProtocol = allowAllPairMethods && isMixedPairEntry(input.entryProtocol)
      ? input.entryProtocol
      : undefined;
    const exitProtocol = allowMixedExits && isMixedPairExit(input.exitProtocol) &&
      (allowAllPairMethods || hostedPairExits.includes(input.exitProtocol))
      ? input.exitProtocol
      : undefined;
    return { ...(entryProtocol && { entryProtocol }), ...(exitProtocol && { exitProtocol }) };
  }

  function pairFailure(error) {
    if (error?.code === "same-node") deny(409, "pairRequiresTwoServers");
    if (error?.code === "ssh-pin-mismatch") deny(409, "identityMismatch");
    if (error?.code === "ssh-sudo-required") deny(422, "sshSudoRequired");
    if (betaSession && error?.authenticationRejected === true) deny(422, "sshAuthenticationRejected");
    if (error?.code === "entry-dns-conflict") deny(409, "pairEntryDnsConflict");
    deny(409, "inspectionUnavailable");
  }

  function reservePair(input, token, adopting = false) {
    if (!validPairNodes(input, adopting ? validateAdoptionNode : validateNode)) deny(400, "invalidServerDetails");
    if (input.entry.address === input.exit.address || input.entry.fingerprint === input.exit.fingerprint)
      deny(400, "pairRequiresTwoServers");
    if (token) deny(409, "sessionAlreadyOpen");
    if (active() || !canReserve()) deny(409, "pairInspectionBusy");
    const recovery = rebuild?.journalStatus();
    if (recovery && !recovery.restored) deny(409, "operationBusy");
    reserveAttempts(2);
    const releaseTargets = reserveTargets?.([input.entry.address, input.exit.address]);
    if (reserveTargets && !releaseTargets) deny(409, "targetInUse");
    const current = {
      token: randomBytes(32).toString("base64url"),
      state: "inspecting",
      nodes: { entry: { ...input.entry }, exit: { ...input.exit } },
      allowSshRelay: adopting && allowAdoptionRelay,
      releaseTargets,
    };
    record = current;
    return current;
  }

  async function checkServers(input, token) {
    if (!exact(input, ["action", "entry", "exit"])) deny(400, "invalidServerDetails");
    const current = reservePair(input, token);
    try {
      const report = await inspectServers(current.nodes);
      const display = {};
      for (const role of roles) {
        const { state, machine, ubuntu } = report[role];
        if (
          !["ready", "occupied", "unsupported"].includes(state) ||
          !revisionPattern.test(machine ?? "") ||
          (state !== "unsupported" && !ubuntuVersions.includes(ubuntu))
        ) throw new Error("inspection");
        display[role] = { state, ...(ubuntuVersions.includes(ubuntu) && { os: "Ubuntu " + ubuntu }) };
      }
      if (report.entry.machine === report.exit.machine)
        throw new runtime.PairDeploymentError("same-node", "preflight");
      if (roles.some((role) => display[role].state !== "ready")) {
        release(current);
        return display;
      }
      current.checked = report;
      current.state = "checked";
      refresh(current);
      return { ...display, session: current.token };
    } catch (error) {
      const node = current.nodes[error?.role];
      release(current);
      if (offerPasswordRenewal && error?.code === "ssh-expired" && node && roles.includes(error.role))
        return offerPasswordRenewal(node, error.role);
      pairFailure(error);
    }
  }

  async function makeReview(current, { login, protocols, adopting }) {
    clearTimeout(current.timer);
    current.state = "inspecting";
    try {
      const plan = adopting ? await adopt({
        ...current.nodes, ...(current.allowSshRelay && { allowSshRelay: true }),
      }) : await review({ ...current.nodes, login, ...protocols });
      if (
        (!adopting && (plan.entryProtocol !== protocols.entryProtocol || plan.exitProtocol !== protocols.exitProtocol)) ||
        (!allowAllPairMethods && (plan.entryProtocol || plan.exitProtocol && !hostedPairExits.includes(plan.exitProtocol))) ||
        (current.checked && roles.some((role) => plan[role].machine !== current.checked[role].machine ||
          plan[role].ubuntu !== current.checked[role].ubuntu))
      )
        throw new Error("review-mismatch");
      delete current.checked;
      current.review = plan;
      current.state = adopting ? "installed" : "reviewed";
      if (betaSession && !adopting)
        current.approval = { id: randomBytes(24).toString("base64url"), expires: now() + reviewLifetime };
      refresh(current);
      return {
        session: current.token,
        pair: pairDisplay(plan, allowExitReplacementReview, allowMemberReplacement),
        state: current.state,
        ...(current.approval && { approval: current.approval.id }),
      };
    } catch (error) {
      const node = current.nodes[error?.role];
      release(current);
      if (adopting && offerPasswordRenewal && error?.code === "ssh-expired" && node && roles.includes(error.role))
        return offerPasswordRenewal(node, error.role);
      pairFailure(error);
    }
  }

  async function inspect(input, token) {
    const adopting = input.action === "pairAdopt";
    const protocols = adopting ? {} : selectedProtocols(input);
    const sessionReview = !adopting && token && !roles.some((role) => Object.hasOwn(input, role));
    const fields = ["action", ...(sessionReview ? [] : roles),
      ...(!adopting ? ["login", ...Object.keys(protocols)] : [])];
    if (!exact(input, fields)) deny(400, "invalidServerDetails");
    if (!adopting && (typeof input.login !== "string" || !loginPattern.test(input.login)))
      deny(400, "invalidInstallDetails");
    if (sessionReview) {
      if (!active() || record.token !== token) deny(401, "sessionEnded");
      const staleReview = betaSession && record.state === "reviewed" && now() >= record.approval?.expires;
      if (record.state !== "checked" && !staleReview)
        deny(409, "operationBusy");
      // This session proves the same credentials for both addresses. Consume it
      // once for final protocol preflight without a second login allowance.
      return makeReview(record, { login: input.login, protocols, adopting });
    }
    return makeReview(reservePair(input, token, adopting), { login: input.login, protocols, adopting });
  }

  async function install(current, password) {
    const event = onDeploymentVerified && { id: randomBytes(16).toString("hex"), startedAt: now() };
    let verificationStart;
    function measureVerification(outcome) {
      if (verificationStart === undefined) return;
      try {
        recordOperationPhase?.("verification", Math.max(0, now() - verificationStart), outcome, "double");
      } catch {
        // Verification remains authoritative when diagnostics are unavailable.
      }
      verificationStart = undefined;
    }
    try {
      const receipt = await deploy({
        ...current.nodes,
        review: current.review,
        ...(password && { password }),
        onProgress: ({ stage }) => {
          if (runtime.pairStages.includes(stage)) current.stage = stage;
          if (stage === "verify") verificationStart = now();
          if (stage === "activate") measureVerification("completed");
        },
      });
      if (receipt?.state !== "installed" || receipt.pairId !== current.review.pairId)
        throw new Error("Invalid Double VPN result");
      current.state = "installed";
      current.stage = "health";
      refresh(current);
    } catch (error) {
      measureVerification("failed");
      current.state = "needsAttention";
      current.uncertain = !(error instanceof runtime.PairDeploymentError) || error.uncertain;
      current.nodes = undefined;
      if (betaSession || !current.uncertain) refresh(current);
    }
    if (current.state === "installed" && event) {
      try {
        onDeploymentVerified(event);
      } catch {
        // A metrics outage does not change the verified VPN result.
      }
    }
  }

  async function removeOwned(current, plan) {
    try {
      const result = await remove({ ...current.nodes, review: current.review, removal: plan });
      if (result?.state !== "removed") throw new Error("Invalid removal receipt");
      current.state = "removed";
      current.nodes = undefined;
      refresh(current);
    } catch {
      current.state = "needsAttention";
      current.uncertain = true;
      current.nodes = undefined;
      if (betaSession) refresh(current);
    }
  }

  function rebuildStatus(current, status, details) {
    if (!status) return { state: "idle" };
    const { operation } = status.record;
    const state = status.restored ? "restored" : current?.rebuildRunning ? "rebuilding"
      : current?.rebuildInput && now() < current.rebuildInput.expires ? "reviewed" : "needsAttention";
    return {
      operation, state,
      ...(details && rebuildDisplay(status.record)),
      ...(details && current?.rebuildProgress && { progress: current.rebuildProgress }),
      ...(details && current?.rebuildFailure && { reason: current.rebuildFailure }),
    };
  }

  function onRebuildProgress(current, update) {
    const { role, state, stage } = update;
    const nodeStates = ["issuing", "waiting", "preparing", "rebooting", "complete", "failed",
      "cancelled", "expired", "keyMismatch", "unverified"];
    if (roles.includes(role) && nodeStates.includes(state))
      current.rebuildProgress = { role, state };
    else if (runtime.pairRestoreStages.includes(stage))
      current.rebuildProgress = { stage };
  }

  async function runRebuild(current, input, resumeRestore) {
    try {
      const result = await rebuild.run({
        ...input,
        targets: current.nodes,
        resumeRestore,
        confirmation: pairRebuildConfirmation,
        onProgress: (update) => onRebuildProgress(current, update),
      });
      const status = rebuild.journalStatus();
      if (result?.state !== "restored" || result.operation !== status?.restored?.operation)
        throw new Error("Invalid paired rebuild result");
      current.state = "restored";
      current.nodes = undefined;
    } catch (error) {
      current.state = "reconnected";
      if (rebuildFailures.has(error?.code)) current.rebuildFailure = error.code;
    } finally {
      input.encrypted.fill(0);
      current.rebuildRunning = false;
      refresh(current);
    }
  }

  async function rebuildPost(input, token) {
    const { action, operation } = input;
    if (!exact(input, ["action", ...rebuildPayloads[action]])) deny(400, "invalidRequest");
    const current = active() ? record : undefined;
    if (token && (!current || token !== current.token)) deny(401, "sessionEnded");
    const status = rebuild.journalStatus();
    if (action === "pairRebuildStatus")
      return rebuildStatus(current, status, Boolean(token));

    if (action === "pairRebuildReconnect") {
      if (roles.some((role) => (input[role]?.sshUser ?? "root") !== "root")) deny(409, "ubuntuRootLoginRequired");
      if (!validPairNodes(input, validateOriginalNode)) deny(400, "invalidServerDetails");
      if (!status || status.restored || operation !== status.record.operation)
        deny(409, "pairRecoveryUnavailable");
      if (token || current || !canReserve()) deny(409, "pairInspectionBusy");
      reserveAttempts(2);
      record = {
        token: randomBytes(32).toString("base64url"),
        state: "reconnected",
        nodes: { entry: { ...input.entry }, exit: { ...input.exit } },
      };
      refresh(record);
      return {
        session: record.token,
        pair: pairDisplay(status.record.review),
        ...rebuildStatus(record, status, true),
      };
    }

    if (!token || !current) deny(401, "sessionEnded");
    if (current.reading || current.rebuildRunning) deny(409, "operationBusy");
    if (action === "pairRebuildReview") {
      if (roles.some((role) => (current.nodes?.[role]?.sshUser ?? "root") !== "root")) deny(409, "ubuntuRootLoginRequired");
      if (current.state !== "installed" || status) deny(409, "verifiedSessionRequired");
      const { password, confirmed, entryUbuntu, exitUbuntu } = input;
      const encrypted = recoveryBytes(input.archive);
      if (!encrypted || !recoveryPassword(password) || confirmed !== true ||
          ![entryUbuntu, exitUbuntu].every((version) => ubuntuVersions.includes(version)))
        deny(400, "invalidRequest");
      current.reading = true;
      delete current.removal;
      refresh(current);
      try {
        const plan = await rebuild.review({
          targets: current.nodes, ubuntu: { entry: entryUbuntu, exit: exitUbuntu },
          encrypted, passphrase: password,
        });
        current.rebuildInput = { encrypted, passphrase: password, expires: now() + idleMs };
        current.rebuildTimer = setTimeout(() => discardRebuildInput(current), idleMs);
        current.rebuildTimer.unref();
        return { operation: plan.operation, ...rebuildDisplay(plan) };
      } catch {
        encrypted.fill(0);
        deny(409, "pairRecoveryUnavailable");
      } finally {
        current.reading = false;
        if (betaSession) refresh(current);
        else expire(current);
      }
    }

    if (
      !status || status.restored || !operationPattern.test(operation ?? "") ||
      operation !== status.record.operation || input.confirmation !== pairRebuildConfirmation ||
      !["installed", "reconnected"].includes(current.state)
    ) deny(409, "pairRecoveryUnavailable");
    let approved;
    if (action === "pairRebuildStart") {
      approved = current.rebuildInput;
      if (!approved || now() >= approved.expires || status.started) deny(409, "pairRecoveryUnavailable");
    } else {
      const encrypted = recoveryBytes(input.archive);
      if (!encrypted || !recoveryPassword(input.password)) deny(400, "invalidRequest");
      approved = { encrypted, passphrase: input.password };
    }
    discardRebuildInput(current, action === "pairRebuildStart");
    clearTimeout(current.timer);
    current.rebuildRunning = true;
    delete current.rebuildFailure;
    current.rebuildProgress = { stage: "preflight" };
    const pending = runRebuild(current, approved, action === "pairRebuildResume");
    trackOperation(current, action, pending, () => rebuildStatus(current, rebuild.journalStatus(), true));
    return rebuildStatus(current, status, true);
  }

  const payloads = {
    pairFilterUpdate: ["confirmed", "before", "after"],
    pairApply: ["confirmed"],
    pairAccount: ["operation", "login", "revision", "confirmed"],
    pairRemoveApply: ["review", "confirmation"],
    pairBackup: ["password", "confirmed"],
    pairRehearse: ["password", "archive", "confirmed"],
    [replacementAction]: ["candidate"],
    pairReplacementApply: ["review", "confirmed"],
    pairReplacementStatus: ["review"],
    pairReplacementFinish: ["review", "operation", "confirmed"],
    pairReplacementProfile: ["review", "login"],
  };

  async function checkExitReplacement(current, input, options) {
    const role = input.role ?? "exit";
    if (current.review.entryProtocol || !roles.includes(role) ||
        (current.review.exitProtocol && (!allowMemberReplacement || current.review.exitProtocol !== "xray")))
      deny(409, "pairReplacementUnsupported");
    if (current.replacement?.state === "reviewed") {
      current.replacement.releaseCandidate?.();
      delete current.replacement;
    }
    const { candidate } = input;
    if (!validPairNode(candidate, "candidate", validateReplacementNode)) deny(400, "invalidServerDetails");
    if (roles.some((role) => candidate.address === current.nodes[role].address ||
        candidate.fingerprint === current.nodes[role].fingerprint)) deny(409, "pairReplacementDistinct");
    reserveAttempts(1);
    const releaseCandidate = reserveTargets?.([candidate.address]);
    if (reserveTargets && !releaseCandidate) deny(409, "targetInUse");
    let reserved = false;
    try {
      const result = await (allowMemberReplacement ? memberReview : replacementReview)({
        ...options, candidate, ...(allowMemberReplacement && { role }),
      });
      if (result?.state !== "candidateReady" || result.entry?.address !== current.nodes.entry.address ||
          result.currentExit?.address !== current.nodes.exit.address || result.candidate?.address !== candidate.address ||
          !ubuntuVersions.some((version) => result.candidate.os === "Ubuntu " + version) ||
          !Number.isSafeInteger(result.topologyRevision) || result.topologyRevision < 1)
        throw new Error("replacement review");
      const view = {
        state: "candidateReady",
        entry: { address: result.entry.address },
        currentExit: { address: result.currentExit.address },
        candidate: { address: candidate.address, os: result.candidate.os },
        topologyRevision: result.topologyRevision,
      };
      if (!allowMemberReplacement) return view;
      if (!result.candidateReview || !revisionPattern.test(result.roster) || !revisionPattern.test(result.bridge))
        throw new Error("replacement review");
      const id = randomBytes(16).toString("hex");
      current.replacement = {
        id, expires: now() + reviewLifetime, releaseCandidate, role, candidate, plan: result, state: "reviewed",
      };
      delete current.removal;
      reserved = true;
      return { ...view, role, review: id };
    } catch (error) {
      if (error?.code === "ssh-expired" && offerPasswordRenewal) {
        if (error.role === "candidate") return offerPasswordRenewal(candidate, "candidate", current.token);
        deny(409, "sshRenewalReopenPair");
      }
      if (error?.code === "replacement-unsupported") deny(409, "pairReplacementUnsupported");
      if (error?.code === "ssh-pin-mismatch") deny(409, "identityMismatch");
      if (error?.code === "same-node") deny(409, "pairReplacementDistinct");
      if (error?.code === "occupied" || error?.code === "preflight-rejected") deny(409, "pairReplacementOccupied");
      if (error?.code === "revision-changed") deny(409, "pairReplacementChanged");
      deny(409, "pairReplacementUnavailable");
    } finally {
      if (!reserved) releaseCandidate?.();
    }
  }

  async function checkMissingMember(input, token) {
    const { role, retired, entry, exit, login } = input;
    if (!roles.includes(role) || !exact(input, ["action", "role", "retired", "entry", "exit", ...(role === "entry" ? ["login"] : [])]) ||
        !readServerRecord(retired) || role === "entry" && (typeof login !== "string" || !loginPattern.test(login)))
      deny(400, "invalidServerDetails");
    const current = reservePair({ entry, exit }, token, true);
    try {
      const plan = await recoveryReview({ entry, exit, role, retired, login });
      const id = randomBytes(16).toString("hex");
      current.review = plan.previous;
      current.state = "recovering";
      current.replacement = { id, role, candidate: current.nodes[role], expires: now() + reviewLifetime,
        plan, state: "reviewed", ...(role === "entry" && { freshPassword: randomBytes(24).toString("base64url") }) };
      refresh(current);
      return { session: current.token, recovery: recoveryView(current.replacement) };
    } catch (error) {
      release(current);
      if (offerPasswordRenewal && error?.code === "ssh-expired" && roles.includes(error.role))
        return offerPasswordRenewal(input[error.role], error.role);
      if (error?.code === "same-node") deny(409, "pairReplacementDistinct");
      if (error?.code === "occupied" || error?.code === "preflight-rejected") deny(409, "pairReplacementOccupied");
      if (error?.code === "ownership-mismatch") deny(409, "pairRecoveryOwnership");
      pairFailure(error);
    }
  }

  async function reconnectDecision(input, token) {
    if (!exact(input, ["action", "entry", "exit", "decision"])) deny(400, "invalidRequest");
    const authorized = pairDecisionAccess.open(input.decision);
    if (!authorized) deny(409, "pairReplacementChanged");
    const { plan, receipt, role, id } = authorized.checkpoint;
    const current = reservePair(input, token, true);
    try {
      const pending = { plan, receipt, id, role, candidate: current.nodes[role], state: "clientCheck" };
      await replaceMember({ ...current.nodes, candidate: pending.candidate, review: plan.previous,
        plan, receipt, role, operation: id, action: "reconnect" });
      if (!authorized.claim()) deny(409, "pairReplacementChanged");
      current.review = plan.previous;
      current.replacement = pending;
      current.state = "recovering";
      refresh(current);
      return { session: current.token, recovery: recoveryView(pending) };
    } catch (error) {
      release(current);
      if (error?.messageKey) throw error;
      if (offerPasswordRenewal && error?.code === "ssh-expired" && roles.includes(error.role))
        return offerPasswordRenewal(input[error.role], error.role);
      pairFailure(error);
    }
  }

  function recoveryView(pending) {
    const { previous, candidateReview } = pending.plan;
    if (pending.state === "clientCheck" && !pending.decision && pairDecisionAccess) {
      const { id, role, plan, receipt } = pending;
      pending.decision = pairDecisionAccess.seal({ id, role, plan, receipt });
    }
    const servers = Object.fromEntries(roles.map(role => {
      const { address, sshPort, fingerprint, keyType, sshUser } = candidateReview[role];
      const ecdsa = keyType === "ecdsa-sha2-nistp256";
      return [role, { version: ecdsa ? 2 : 1, address, sshPort, fingerprint, ...(ecdsa && { keyType }), ...(sshUser && { sshUser }) }];
    }));
    return { ...replacementView(pending), ...(pending.decision && { bookmark: {
      format: "rookstride-pair-decision-v1", decision: pending.decision, ...servers,
    } }), retired: previous[pending.role].address,
      pair: pairDisplay(candidateReview), ...(pending.state === "clientCheck" && { expectedExitIp: pending.receipt.expectedExitIp }) };
  }

  function replacementView(replacement) {
    const { id: review, role, state, stage, attempted, receipt } = replacement;
    return { review, role, state, ...(state === "clientCheck" && receipt?.expectedExitIp && { expectedExitIp: receipt.expectedExitIp }), ...(stage && { stage }), ...(attempted && { attempted }),
      ...(state === "attention" && attempted === "prepare" && receipt && !replacement.plan.lost && { canRollback: true }) };
  }

  async function runReplacement(current, pending, options, action, resume) {
    try {
      const response = await replaceMember({
        ...options, action, resume, role: pending.role, operation: pending.id, freshPassword: pending.freshPassword,
        candidate: pending.candidate, plan: pending.plan, receipt: pending.receipt,
        onProgress({ stage }) { pending.stage = stage; },
        onCheckpoint(receipt) { pending.receipt = receipt; },
      });
      if (action === "prepare" && response.state === "clientCheck") {
        pending.receipt = response;
      } else if (action === "accept" && response.state === "accepted" && response.review === pending.plan.candidateReview) {
        current.review = response.review;
        current.state = "installed";
        delete pending.freshPassword;
        current.nodes[pending.role] = pending.candidate;
        if (pending.releaseCandidate) (current.retainedCandidates ??= []).push(pending.releaseCandidate);
        pending.releaseCandidate = undefined;
        delete pending.candidate;
      } else if (action === "rollback" && response.state === "rolledBack") {
        pending.releaseCandidate?.();
        pending.releaseCandidate = undefined;
        delete pending.candidate;
      } else {
        throw new Error("replacement outcome");
      }
      pending.state = response.state;
      delete pending.stage;
    } catch {
      pending.state = "attention";
    } finally {
      current.reading = false;
      refresh(current);
    }
  }

  async function replacementPost(current, input, options) {
    const pending = current.replacement;
    if (!pending || pending.id !== input.review) deny(409, "pairReplacementChanged");
    if (input.action === "pairReplacementStatus") {
      if (!betaSession && !current.reading) refresh(current);
      return replacementView(pending);
    }
    if (current.reading) deny(409, "operationBusy");
    if (input.action === "pairReplacementProfile") {
      if (pending.state !== "clientCheck" || pending.role !== "entry" ||
          typeof input.login !== "string" || !loginPattern.test(input.login))
        deny(409, "pairReplacementUnavailable");
      current.reading = true;
      try {
        return await replaceMember({ ...options, action: "profile", role: pending.role,
          operation: pending.id, candidate: pending.candidate, plan: pending.plan,
          receipt: pending.receipt, login: input.login, freshPassword: pending.freshPassword });
      } catch {
        deny(409, "invalidProfile");
      } finally {
        current.reading = false;
        refresh(current);
      }
    }
    if (input.confirmed !== true) deny(400, "invalidMaintenanceDetails");
    const prepare = input.action === "pairReplacementApply";
    const action = prepare ? "prepare" : input.operation;
    const resume = pending.state === "attention";
    if (pending.plan.lost && action === "rollback") deny(409, "pairReplacementUnavailable");
    if (prepare) {
      if (pending.state !== "reviewed" && !(resume && pending.attempted === "prepare") ||
          pending.state === "reviewed" && now() >= pending.expires)
        deny(409, "pairReplacementChanged");
    } else if (!["accept", "rollback"].includes(action) ||
        pending.state !== "clientCheck" && !(resume && (pending.attempted === action ||
          action === "rollback" && pending.attempted === "prepare" && pending.receipt)))
      deny(409, "pairReplacementChanged");
    current.reading = true;
    clearTimeout(current.timer);
    delete current.assistantIdentity;
    pending.state = "working";
    delete current.removal;
    pending.assistantRevision = Symbol();
    pending.attempted = action;
    pending.stage = "preflight";
    const result = runReplacement(current, pending, options, action, resume);
    trackOperation(current, input.action, result, () => replacementView(pending));
    return replacementView(pending);
  }

  async function post(input, token) {
    const action = input?.action;
    if (pairDecisionAccess && action === "pairRecoverReconnect") return reconnectDecision(input, token);
    if (betaSession && allowMemberReplacement && action === "pairRecoverReview") return checkMissingMember(input, token);
    if (rebuild && Object.hasOwn(rebuildPayloads, action)) return rebuildPost(input, token);
    if (!actions.has(action) && !(allowExitReplacementReview && action === replacementAction) &&
        !(allowMemberReplacement && memberActions.has(action))) deny(400, "unknownAction");
    if (action === "pairInspect") return checkServers(input, token);
    if (action === "pairReview" || action === "pairAdopt") return inspect(input, token);
    const fields = action === "pairApply" && betaSession ? ["confirmed", "review"] :
      action === "pairRemoveReview" && betaSession && input.reconfigure === true ? ["reconfigure"] :
      action === "pairAccount" && input.operation === "editLabel" ? [...payloads.pairAccount, "field", "value"] :
      action === "pairProfile" && Object.hasOwn(input, "login")
        ? ["login", ...(input.includeVpnPassword === true ? ["includeVpnPassword"] : [])] :
      action === replacementAction && allowMemberReplacement ? ["candidate", "role"] : payloads[action] ?? [];
    const suppliedPassword = ["pairApply", "pairAccount"].includes(action) && Object.hasOwn(input, "vpnPassword");
    if (!exact(input, ["action", ...fields, ...(suppliedPassword ? ["vpnPassword"] : [])]))
      deny(400, "invalidRequest");
    if (!active() || record.state === "inspecting" || record.token !== token)
      deny(401, "sessionEnded");

    const current = record;
    const needsPassword = current.review?.entryProtocol === "ikev2" &&
      (action === "pairApply" || action === "pairAccount" && ["grant", "rotate"].includes(input.operation));
    if (suppliedPassword !== needsPassword || (needsPassword && !validVpnPassword(input.vpnPassword)))
      deny(400, "invalidInstallDetails");
    if (action === "pairStatus") {
      if (!betaSession && ["reviewed", "installed", "removed"].includes(current.state)) refresh(current);
      const servers = betaSession && (current.state === "removed" ? current.reconfigureRecords : serverRecords(current));
      return {
        ...result(current),
        ...(current.state === "recovering" && { recovery: recoveryView(current.replacement) }),
        ...(betaSession && current.review && current.state !== "recovering" && { pair: pairDisplay(current.review, allowExitReplacementReview, allowMemberReplacement) }),
        ...(current.approval && { approval: current.approval.id }),
        ...(servers && { servers }),
      };
    }

    if (action === "pairApply") {
      if (input.confirmed !== true) deny(400, "invalidInstallDetails");
      if (current.state !== "reviewed") deny(409, "operationBusy");
      if (betaSession && (!current.approval || input.review !== current.approval.id || now() >= current.approval.expires))
        deny(409, "pairSetupReviewExpired");
      delete current.approval;
      clearTimeout(current.timer);
      current.state = "installing";
      current.stage = "preflight";
      trackOperation(current, action, install(current, input.vpnPassword));
      return result(current);
    }

    if (action === "pairClose") {
      if (["installing", "removing"].includes(current.state) || current.reading || current.rebuildRunning)
        deny(409, "operationBusy");
      if (["clientCheck", "attention"].includes(current.replacement?.state)) deny(409, "operationBusy");
      release(current);
      return { state: "closed" };
    }

    if (rebuild) {
      const recovery = rebuild.journalStatus();
      if (current.rebuildRunning || (recovery && !recovery.restored)) deny(409, "operationBusy");
    }

    if (action === "pairRemoveApply" && typeof input.review === "string" &&
        input.confirmation === "DELETE PAIR" && current.removalReceipt === input.review) return result(current);
    if (current.state !== "installed" && !(current.state === "recovering" && memberActions.has(action))) deny(409, "verifiedSessionRequired");
    const options = {
      ...current.nodes, review: current.review, ...(current.allowSshRelay && { allowSshRelay: true }),
    };
    if (memberActions.has(action)) return replacementPost(current, input, options);
    if (current.reading || ["clientCheck", "attention"].includes(current.replacement?.state))
      deny(409, "operationBusy");
    if (action === "pairRemoveApply") {
      const plan = current.removal;
      if (input.confirmation !== "DELETE PAIR" || !plan || plan.id !== input.review || now() >= plan.expires)
        deny(409, "removalReviewRequired");
      delete current.removal;
      current.removalReceipt = plan.id;
      if (plan.reconfigure) current.reconfigureRecords = serverRecords(current);
      current.state = "removing";
      delete current.stage;
      clearTimeout(current.timer);
      trackOperation(current, action, removeOwned(current, plan.review));
      return result(current);
    }
    current.reading = true;
    refresh(current);
    try {
      switch (action) {
        case replacementAction:
          return await checkExitReplacement(current, input, options);
        case "pairManage":
          return await manage(options);
        case "pairRuntimeInfo":
        case "pairUsage":
        case "pairFilter":
          return await pairTools({ ...options, action });
        case "pairFilterUpdate":
          if (input.confirmed !== true || !runtime.validPairFilterPolicy(input.before) ||
              !runtime.validPairFilterPolicy(input.after)) deny(400, "invalidMaintenanceDetails");
          return await pairTools({ ...options, action, before: input.before, after: input.after });
        case "pairAccount":
          if (!["grant", "revoke", "editLabel", "rotate"].includes(input.operation) ||
              (input.operation === "editLabel" && !validAccountLabel(input.field, input.value)) ||
              (input.operation === "rotate" && current.review.entryProtocol !== "ikev2") ||
              typeof input.login !== "string" || !loginPattern.test(input.login) ||
              typeof input.revision !== "string" || !revisionPattern.test(input.revision) || input.confirmed !== true)
            deny(400, "invalidMaintenanceDetails");
          delete current.removal;
          return await account({ ...options, operation: input.operation, login: input.login, revision: input.revision,
            ...(input.operation === "editLabel" && { field: input.field, value: input.value }),
            ...(needsPassword && { password: input.vpnPassword }) });
        case "pairProfile":
          if ((input.includeVpnPassword === true && current.review.entryProtocol !== "ikev2") ||
              (fields.length && (typeof input.login !== "string" || !loginPattern.test(input.login))))
            deny(400, "invalidMaintenanceDetails");
          return await profile({ ...options, ...(fields.length && { login: input.login }),
            ...(input.includeVpnPassword === true && { includeVpnPassword: true }) });
        case "pairRemoveReview": {
          delete current.removal;
          const expires = now() + reviewLifetime;
          const removal = await removalReview(options);
          const id = randomBytes(24).toString("base64url");
          current.removal = { id, expires, review: removal, reconfigure: input.reconfigure === true };
          return { review: id };
        }
        case "pairBackup":
        case "pairRehearse": {
          if (!recoveryPassword(input.password) || input.confirmed !== true) deny(400, "invalidRequest");
          if (action === "pairBackup") {
            const archive = await capture(options);
            return { recovery: await encryptPairRecovery(archive, input.password, current.review) };
          }
          const bytes = recoveryBytes(input.archive);
          if (!bytes) deny(400, "invalidRequest");
          const archive = await decryptPairRecovery(bytes, input.password, current.review);
          await rehearse({ ...options, archive });
          return { ready: true };
        }
      }
    } catch (error) {
      if (typeof error?.messageKey === "string") throw error;
      if (error?.code === "ssh-pin-mismatch") deny(409, "identityMismatch");
      if (error?.code === "roster-changed") deny(409, "rosterChanged");
      if (error?.code === "filter-changed") deny(409, "pairFilterChanged");
      if (action === "pairProfile") deny(409, "invalidProfile");
      if (action === "pairBackup" || action === "pairRehearse") deny(409, "pairRecoveryUnavailable");
      deny(409, "maintenanceResultUnknown");
    } finally {
      current.reading = false;
      if (betaSession) refresh(current);
      else expire(current);
    }
  }

  return {
    active, post, assistantPairIdentity,
    assistantRemovalPlan(token, review) {
      if (!betaSession || !assistantPairIdentity(token) || record.reading) return;
      const plan = record.removal;
      if (!plan || plan.id !== review || now() >= plan.expires) return;
      return { identity: plan.assistantIdentity ??= Symbol(), summary: { reconfigure: plan.reconfigure,
        entry: record.review.entryProtocol ?? "awg", exit: record.review.exitProtocol ?? "awg" } };
    },
    assistantPairReplacement(token, review) {
      if (!betaSession || !allowMemberReplacement || !hasSession(token) || record.rebuildRunning ||
          !["installed", "recovering"].includes(record.state)) return;
      const pending = record.replacement;
      if (!pending || pending.id !== review) return;
      const { state, role, attempted, canRollback } = replacementView(pending);
      return { identity: pending.assistantIdentity ??= Symbol(), revision: pending.assistantRevision ??= Symbol(),
        state, role, attempted, canRollback, expired: now() >= pending.expires, lost: Boolean(pending.plan.lost) };
    },
    assistantSetupPlan(token, review) {
      if (!betaSession || !hasSession(token) || record.state !== "reviewed" ||
          !record.approval || record.approval.id !== review || now() >= record.approval.expires) return;
      return { mode: "pair", entry: record.review.entryProtocol ?? "awg", exit: record.review.exitProtocol ?? "awg",
        login: record.review.login, expires: record.approval.expires };
    },
    assistantPairRebuild(token, operation) {
      if (!rebuild || !hasSession(token) || !operationPattern.test(operation ?? "")) return;
      const journal = rebuild.journalStatus();
      if (journal?.record.operation !== operation) return;
      const { state } = rebuildStatus(record, journal, false);
      return { state, startable: state === "reviewed" && !journal.started };
    },
    assistantPairProfileSource(token) {
      if (!assistantPairIdentity(token)) return;
      const { address, fingerprint } = record.nodes.entry;
      return { address, fingerprint };
    },
    assistantPairProtocols(token) {
      if (!assistantPairIdentity(token)) return;
      return { entry: record.review.entryProtocol ?? "awg", exit: record.review.exitProtocol ?? "awg" };
    },
    ...(betaSession && {
      hasSession,
      operation(action, token) {
        if (hasSession(token) && record.operation?.action === action) return record.operation.done;
      },
      operationTargets(token, action) {
        if (!hasSession(token)) return [];
        const targets = roles.map((role) => record.nodes?.[role]?.address ?? record.review?.[role]?.address);
        if (["pairReplacementApply", "pairReplacementFinish"].includes(action))
          targets.push(record.replacement?.candidate?.address);
        return [...new Set(targets.filter(Boolean))];
      },
    }),
    handles: (action) => actions.has(action) || Boolean(pairDecisionAccess && action === "pairRecoverReconnect") || betaSession && allowMemberReplacement && action === "pairRecoverReview" || allowExitReplacementReview && action === replacementAction ||
      allowMemberReplacement && memberActions.has(action) ||
      Boolean(rebuild && Object.hasOwn(rebuildPayloads, action)),
    requestLimit(token, action) {
      if (!active() || record.token !== token) return 2048;
      const installed = record.state === "installed";
      const recovery = rebuild && (installed || record.state === "reconnected");
      const allowed = action === undefined ? installed || recovery
        : action === "pairRehearse" ? installed
        : action === "pairRebuildReview" ? rebuild && installed
        : action === "pairRebuildResume" && recovery;
      return allowed ? recoveryRequestLimit : 2048;
    },
  };
}
