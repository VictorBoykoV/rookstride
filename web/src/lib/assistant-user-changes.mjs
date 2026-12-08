import { z } from "zod";
import { accountLabelFields, validAccountLabel, validLogin, validVpnPassword } from "./gateway-input.mjs";

const login = z.string().refine(validLogin);
export const userChangeDecisions = [
  z.strictObject({ operation: z.literal("editUserLabel"), login, field: z.enum(["person", "device"]), value: z.string().max(160) }),
  z.strictObject({ operation: z.literal("rotateUserPassword"), login, vpnPassword: z.string().refine(validVpnPassword) }),
];

export function approveUserChange(change, { method, roster }) {
  const edit = change.operation === "editUserLabel";
  if (!roster.users.includes(change.login) ||
      (edit ? !validAccountLabel(change.field, change.value) : method !== "ikev2" || change.login === roster.owner))
    throw new Error("account");
  const previous = edit ? accountLabelFields([change.login], roster.labels).labels?.[change.login]?.[change.field] : undefined;
  if (edit && previous === change.value.trim()) throw new Error("unchanged");
  return { ...change, ...(edit && { value: change.value.trim(), previous }), revision: roster.revision, method };
}

export function registerUserChange(tool, grant, post, readRoster) {
  const change = grant.approvedChange;
  if (!["editUserLabel", "rotateUserPassword"].includes(change?.operation)) return;
  const edit = change.operation === "editUserLabel";
  const name = edit ? "apply_approved_vpn_user_label" : "rotate_approved_vpn_user_password";
  tool(name, edit ? "Change the selected account label to the value approved by the owner." :
    "Set the guest VPN password provided by the owner in the workspace.", false, async () => {
    if (grant.approvedChange !== change) throw new Error("approval");
    grant.approvedChange = undefined;
    const roster = await readRoster();
    if (roster.revision !== change.revision || !roster.users.includes(change.login) ||
        (!edit && roster.owner === change.login) ||
        (edit && roster.labels?.[change.login]?.[change.field] !== change.previous)) throw new Error("stale account");
    const operation = edit ? "editLabel" : "rotate";
    const action = grant.mode === "pair" ? "pairAccount" : edit && change.method !== "ikev2" ? "protocolEditLabel" : operation;
    const result = await post({ action, ...(grant.mode === "pair" && { operation }), confirmed: true, revision: change.revision,
      login: change.login, ...(edit ? { field: change.field, value: change.value } : { vpnPassword: change.vpnPassword }) });
    if (result.owner !== roster.owner || !Array.isArray(result.users ?? result.guests) ||
        (result.owner !== change.login && !(result.users ?? result.guests).includes(change.login)) ||
        !/^[a-f0-9]{64}$/.test(result.revision) ||
        (edit && result.labels?.[change.login]?.[change.field] !== change.value)) throw new Error("unconfirmed account change");
    return { updated: true, ...(result.activeSessionsUncertain === true && { activeSessionsUncertain: true }) };
  });
}
