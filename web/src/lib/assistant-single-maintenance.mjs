import { z } from "zod";
import { readUbuntuRecovery, ubuntuEraseConfirmation } from "./gateway-input.mjs";

export const singleMaintenanceDecision = z.strictObject({
  operation: z.literal("singleMaintenance"), kind: z.enum(["ubuntu", "remove"]),
  review: z.string().regex(/^[A-Za-z0-9_-]{32}$/), confirmation: z.enum(["DELETE VPN", ubuntuEraseConfirmation]),
});
export const pairRemovalDecision = z.strictObject({ operation: z.literal("pairRemoval"),
  review: z.string().regex(/^[A-Za-z0-9_-]{32}$/), confirmation: z.literal("DELETE PAIR"), reconfigure: z.boolean() });
export const maintenanceReads = [
  z.strictObject({ operation: z.literal("ubuntuEligibility") }),
  z.strictObject({ operation: z.literal("ubuntuRecoveryStatus"), recovery: z.unknown().refine(value => Boolean(readUbuntuRecovery(value))) }),
];

export function maintenanceRead(service, session, decision) {
  try { return service.assistantMaintenanceObservation?.(session, decision); } catch { return; }
}

export function registerMaintenanceRead(tool, grant, check) {
  const { decision } = grant.maintenanceRead;
  if (decision.operation === "ubuntuRecoveryStatus") {
    tool("ubuntu_reinstall_status", "Read the job receipt matching the recovery file and verified server.", true, () => {
      check();
      const read = maintenanceRead(grant.service, grant.session, decision);
      return { ubuntu: decision.recovery.ubuntu, state: receiptState(read.receipt) };
    });
    return;
  }
  tool("ubuntu_reinstall_eligibility", "Check the verified server's boot mode and system disk eligibility for Ubuntu reinstall.", true, async () => {
    const result = await grant.service.post({ action: "ubuntuCheck" }, grant.session, undefined, check);
    if (result?.eligible === false) return { eligible: false };
    if (result?.eligible !== true || !["BIOS", "EFI"].includes(result.boot) ||
        !Number.isSafeInteger(result.diskBytes) || result.diskBytes < 6 * 1024 ** 3) throw new Error("eligibility");
    return { eligible: true, boot: result.boot, diskBytes: result.diskBytes };
  });
}

export function maintenancePlan(service, session, decision) {
  const pair = decision.operation === "pairRemoval";
  if (!service.maintenanceReceiptSupported || decision.confirmation !==
      (pair ? "DELETE PAIR" : decision.kind === "ubuntu" ? ubuntuEraseConfirmation : "DELETE VPN")) return;
  const plan = service.assistantMaintenancePlan?.(session, pair ? "pair" : decision.kind, decision.review);
  if (pair && plan?.summary?.reconfigure !== decision.reconfigure) return;
  if (typeof plan?.identity === "symbol") return plan;
}

function receiptState(receipt) {
  const state = receipt().state;
  if (!["running", "completed", "failed", "needsAttention"].includes(state)) throw new Error("receipt");
  return state;
}

export function maintenanceCurrent(grant) {
  try {
    const job = grant.maintenance;
    if (job.receipt) return Boolean(receiptState(job.receipt));
    return maintenancePlan(grant.service, grant.session, job.decision)?.identity === job.identity;
  } catch { return false; }
}

export function registerSingleMaintenance(tool, grant, check) {
  const job = grant.maintenance;
  const { decision } = job;
  const ubuntu = decision.kind === "ubuntu";
  const pair = decision.operation === "pairRemoval";
  const name = ubuntu ? "ubuntu_reinstall" : pair ? "pair_removal" : "vpn_removal";
  const output = () => ({ ...job.summary, state: job.receipt ? receiptState(job.receipt) : job.used ? "submissionUnconfirmed" : "reviewed" });
  tool(name + "_status", "Read the scope and receipt of this single owner-approved maintenance job.", true, output);
  if (job.used) return;
  tool("apply_browser_approved_" + name, ubuntu ? "Start the single Ubuntu reinstall explicitly confirmed by the server owner." :
    "Remove the exact VPN configuration confirmed by the server owner.", false, async () => {
    if (job.used) throw new Error("approval spent");
    check();
    job.used = true;
    const input = { action: ubuntu ? "ubuntuApply" : pair ? "pairRemoveApply" : "removeApply",
      review: decision.review, confirmation: decision.confirmation };
    const bind = read => {
      check();
      if (job.receipt || typeof read !== "function") throw new Error("receipt");
      job.receipt = read;
    };
    try { await grant.service.post(input, grant.session, undefined, check, bind); }
    catch (error) { if (!job.receipt) throw error; }
    return output();
  });
}
