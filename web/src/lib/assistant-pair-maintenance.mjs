import { z } from "zod";

const steps = ["prepare", "accept", "rollback"];
const states = ["reviewed", "working", "clientCheck", "accepted", "rolledBack", "attention"];
export const pairReplacementDecision = z.strictObject({
  operation: z.literal("pairReplacement"),
  review: z.string().regex(/^[a-f0-9]{32}$/),
  role: z.enum(["entry", "exit"]),
  step: z.enum(["observe", ...steps]),
  trafficChecked: z.literal(true).optional(),
});

// The browser can only delegate an existing candidate review. Its worker holds
// the target addresses, host keys, credentials and replacement decision record.
export function replacementSnapshot(service, session, decision) {
  const info = service.assistantPairReplacement?.(session, decision.review);
  if (info?.role !== decision.role || !states.includes(info.state) ||
      typeof info.identity !== "symbol" || typeof info.revision !== "symbol") return;
  return info;
}

function permitted(info, step) {
  if (step === "observe") return true;
  if (step === "prepare") return (info.state === "reviewed" && !info.expired) ||
    (info.state === "attention" && info.attempted === "prepare");
  if (step === "rollback" && info.lost) return false;
  return info.state === "clientCheck" || info.state === "attention" &&
    (info.attempted === step || step === "rollback" && info.canRollback === true);
}

export function approveReplacement(service, session, decision) {
  const info = replacementSnapshot(service, session, decision);
  if (!info || !permitted(info, decision.step) || (decision.step === "accept") !== (decision.trafficChecked === true))
    throw new Error("replacement approval");
  return { decision, identity: info.identity, revision: info.revision, used: false };
}

export function registerReplacement(tool, grant, requireGrant) {
  const access = grant.replacement;
  const { decision } = access;
  function read() {
    const info = replacementSnapshot(grant.service, grant.session, decision);
    if (info?.identity !== access.identity) throw new Error("replacement changed");
    return info;
  }
  function output() {
    const info = read();
    return { replacing: info.role, retained: info.role === "entry" ? "exit" : "entry", state: info.state,
      ...(steps.includes(info.attempted) && { attempted: info.attempted }),
      ...(info.state === "clientCheck" && { requiresDeviceCheck: true }) };
  }
  function ready() {
    const info = read();
    if (info.revision !== access.revision || !permitted(info, decision.step)) throw new Error("replacement changed");
  }
  tool("vpn_pair_replacement_status", "Read progress of the single Double VPN server replacement selected by the owner.", true, output);
  if (decision.step === "observe" || access.used) return;
  tool("apply_browser_approved_pair_" + decision.step,
    "Perform the owner's one approved " + decision.step + " step for the reviewed " + decision.role + " server.", false, async () => {
      if (access.used) throw new Error("approval spent");
      ready();
      access.used = true;
      const input = decision.step === "prepare" ? { action: "pairReplacementApply", review: decision.review, confirmed: true } :
        { action: "pairReplacementFinish", review: decision.review, operation: decision.step, confirmed: true };
      await grant.service.post(input, grant.session, undefined, requireGrant, undefined, ready);
      return output();
    });
}
