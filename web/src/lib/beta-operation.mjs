const inspection = new Set(["discoverHostKey", "inspect", "inspectPair", "pairInspect", "pairAdopt"]);
const review = new Set([
  "protocolReview", "pairReview", "removeReview", "pairRemoveReview",
  "pairExitReplacementReview", "ubuntuCheck", "ubuntuReview", "pairRebuildReview",
]);
const installation = new Set(["install", "protocolApply", "pairApply"]);
const retrieval = new Set(["profile", "protocolProfile", "pairProfile", "pairReplacementProfile", "pairBackup"]);
const management = new Set([
  "administrationInventory", "administrationRevokeReview", "administrationRoleReview",
  "administrationRevokeApply", "administrationRoleApply", "administrationStatus",
  "removeApply", "pairRemoveApply", "ubuntuApply", "ubuntuResume", "pairRebuildStart",
  "pairRebuildReconnect", "pairRebuildResume", "pairReplacementApply", "pairReplacementFinish",
  "pairManage", "pairAccount", "pairRehearse", "health", "filter", "usage",
  "protocolSelect", "protocolFilter", "protocolUsage", "protocolUsers", "protocolGrant", "protocolRevoke",
  "guests", "grant", "revoke", "rotate",
]);

/** @param {unknown} action */
export function operationPhase(action) {
  if (inspection.has(action)) return "inspection";
  if (review.has(action)) return "review";
  if (installation.has(action)) return "installation";
  if (retrieval.has(action)) return "resultRetrieval";
  if (management.has(action)) return "request";
}

/** @param {unknown} action */
export function needsWorker(action) {
  return operationPhase(action) !== undefined;
}

export const localBetaActions = new Set([
  "close", "protocolStatus", "ubuntuRecovery", "pairClose", "pairStatus",
  "pairRebuildStatus", "pairReplacementStatus",
]);

export const alwaysSetup = new Set(["install", "protocolReview", "protocolApply", "pairReview", "pairApply"]);

export const mutationActions = new Set([
  ...installation, "removeApply", "pairRemoveApply", "ubuntuApply", "pairRebuildStart", "pairRebuildResume",
  "pairReplacementApply", "pairReplacementFinish", "administrationRevokeApply", "administrationRoleApply",
  "pairAccount", "filter", "protocolFilter", "protocolGrant", "protocolRevoke", "grant", "revoke", "rotate",
]);

/** @param {string} action */
export function sshWeight(action) {
  if (action === "pairReplacementApply" || action === "pairReplacementFinish") return 3;
  return action.startsWith("pair") || action === "inspectPair" ? 2 : 1;
}
