import { randomBytes } from "node:crypto";
import { z } from "zod";
import { gatewayHeaders } from "./gateway-http.mjs";
import { readAdminInvitation } from "./admin-sign-in-record.mjs";
import { cleanAdministrationAudit, cleanAdministrationInventory, cleanScopedAdministration } from "./scoped-administration.mjs";

export const administratorDecisions = [
  z.strictObject({ operation: z.literal("administratorReports") }),
  z.strictObject({ operation: z.literal("administratorChange"), review: z.string().regex(/^[A-Za-z0-9_-]{32}$/) }),
];

export async function approveAdministratorChange(choice, service, session, method, check) {
  const status = service.get(session);
  if (status.state !== "protocolInstalled" || status.method !== method || !status.scopedAdministration)
    throw new Error("scope");
  if (choice.operation === "administratorReports") {
    const scopes = cleanScopedAdministration(await service.post({ action: "administrationStatus" }, session, method, check));
    check();
    if (scopes.state !== "enabled") throw new Error("unavailable");
    return { operation: choice.operation };
  }
  const plan = service.assistantAdministrationPlan?.(session, choice.review);
  if (!plan || !["issue", "revoke", "changeRole"].includes(plan.kind) ||
      !Number.isSafeInteger(plan.expires) || plan.expires <= Date.now()) throw new Error("review");
  if (plan.kind === "issue") return { operation: "administratorInvitation", id: randomBytes(24).toString("base64url"),
    state: "approved", role: plan.role, review: choice.review, expires: plan.expires };
  return { operation: choice.operation, kind: plan.kind, subject: plan.subject, role: plan.role, review: choice.review, expires: plan.expires };
}

export function registerAdministratorTools(tool, approved, post, check, isReviewed) {
  if (approved.operation === "administratorReports") {
    tool("vpn_administrator_inventory", "List administrator device and invitation names, roles and invitation expiry for this VPN.", true, async () => {
      const view = cleanAdministrationInventory(await post({ action: "administrationInventory" }));
      if (view.state !== "enabled") throw new Error("inventory");
      return { entries: view.entries.map(({ kind, name, role, expires }) => ({ kind, name, role, ...(expires && { expires }) })),
        truncated: view.truncated };
    });
    tool("vpn_administrator_audit", "Read recent administrator action times, actor types and outcomes for this VPN.", true, async () => {
      const view = cleanAdministrationAudit(await post({ action: "administrationAudit" }));
      if (view.state !== "enabled") throw new Error("audit");
      return { events: view.events.map(({ at, actor, operation, outcome }) =>
        ({ at, actor: actor === "@owner" ? "owner" : "administrator", operation, outcome })), truncated: view.truncated };
    });
    return;
  }
  if (approved.operation === "administratorInvitation") {
    if (["approved", "ready"].includes(approved.state) && !isReviewed()) approved.state = "failed";
    tool("vpn_administrator_invitation_status", "Check the private delivery of the owner's reviewed administrator invitation.", true, () =>
      ({ state: approved.state, role: approved.role }));
    if (approved.state === "approved" && Date.now() < approved.expires)
      tool("prepare_approved_administrator_invitation", "Make the reviewed invitation available for issuance in the owner's browser.", false, () => {
        if (approved.state !== "approved" || Date.now() >= approved.expires || !isReviewed()) throw new Error("expired");
        approved.state = "ready";
        return { state: "ready", role: approved.role };
      });
    return;
  }
  tool("vpn_administrator_change_status", "Check the owner's exact role change or access revocation.", true, () => ({
    state: approved.outcome ?? (Date.now() < approved.expires && isReviewed() ? "ready" : "reviewExpired"),
    subject: approved.subject, ...(approved.role && { role: approved.role }),
  }));
  if (!approved.outcome && Date.now() < approved.expires && isReviewed()) {
    const role = approved.kind === "changeRole";
    const name = role ? "apply_approved_administrator_role" : "revoke_approved_administrator_access";
    tool(name, role ? "Change the role of the exact administrator device reviewed by its owner." :
      "Revoke the exact administrator device or unused invitation reviewed by the owner.", false, async () => {
      if (approved.outcome || Date.now() >= approved.expires || !isReviewed()) throw new Error("expired");
      approved.outcome = "submitting";
      try {
        const result = await post({ action: role ? "administrationRoleApply" : "administrationRevokeApply", review: approved.review, confirmed: true });
        check();
        if (result?.state !== (role ? "updated" : "revoked")) throw new Error("unconfirmed");
        approved.outcome = result.state;
        return { state: result.state, subject: approved.subject, ...(role && { role: approved.role }) };
      } catch (error) { approved.outcome = "unconfirmed"; throw error; }
    });
  }
}

export async function takeAdministratorInvitation(delivery, post, check) {
  if (delivery.state !== "ready" || Date.now() >= delivery.expires) throw new Error("unavailable");
  delivery.state = "retrieving";
  try {
    const result = await post({ action: "administrationInviteApply", confirmed: true, review: delivery.review });
    check();
    if (result?.state !== "issued" || result.invitation?.role !== delivery.role || !readAdminInvitation(result.invitation))
      throw new Error("unavailable");
    delivery.state = "retrieved";
    return new Response(JSON.stringify(result.invitation), { headers: { ...gatewayHeaders, "Content-Type": "application/octet-stream",
      "Content-Disposition": "attachment; filename*=UTF-8''rookstride-administrator.rookadmin" } });
  } catch (error) { delivery.state = "failed"; throw error; }
}
