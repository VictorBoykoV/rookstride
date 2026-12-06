import { readServerRecord } from "./gateway-input.mjs";
import { validAdministrationRole } from "./scoped-administration.mjs";

export const adminSignInBodyLimit = 12288;
export const adminInviteFileLimit = 8192;
export const adminRecoveryFileLimit = 20000;

export function adminPrivateKey(value) {
  return typeof value === "string" && value.length <= 4096 &&
    /^-----BEGIN (RSA )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END \1PRIVATE KEY-----\s*$/.test(value);
}

export function readAdminInvitation(value) {
  if (!value || value.purpose !== "rookstride.admin.invitation" || value.schema !== 1 ||
      Object.keys(value).length !== 9 || typeof value.invitation_id !== "string" ||
      typeof value.server_id !== "string" || typeof value.scope?.id !== "string" ||
      typeof value.bootstrap?.account !== "string" ||
      !/^inv-[a-f0-9]{32}$/.test(value.invitation_id || "") ||
      !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(value.server_id || "") ||
      !Number.isSafeInteger(value.expires) || value.expires < 1 ||
      !validAdministrationRole(value.role) || value.scope?.kind !== "protocol" ||
      !/^vpn-[a-f0-9]{24}$/.test(value.scope.id || "") ||
      !["own", "all"].includes(value.scope.users) ||
      !/^rsb[a-f0-9]{20}$/.test(value.bootstrap?.account || "") ||
      !adminPrivateKey(value.bootstrap.private_key)) return null;
  const { endpoint } = value;
  const keyType = typeof endpoint?.host_key === "string" && endpoint.host_key.length <= 1024
    ? endpoint.host_key.split(" ", 1)[0] : "";
  if (!["ssh-ed25519", "ecdsa-sha2-nistp256"].includes(keyType)) return null;
  return readServerRecord({
    version: keyType === "ssh-ed25519" ? 1 : 2,
    address: endpoint.host,
    sshPort: endpoint.port,
    fingerprint: endpoint.fingerprint,
    ...(keyType !== "ssh-ed25519" && { keyType }),
  });
}

// An issued native file is returned to the requesting owner once. Drop responses
// containing additional fields before any bytes reach the browser download.
export function validIssuedInvitation(value, target, role, binding) {
  const invite = value?.invitation;
  if (value?.state !== "issued" || Object.keys(value).length !== 2 || !readAdminInvitation(invite)) return false;
  return invite.role === role && invite.server_id === binding.server && invite.scope.id === binding.object &&
    invite.scope.users === "own" && Object.keys(invite.scope).length === 3 && Object.keys(invite.bootstrap).length === 2 &&
    invite.bootstrap.private_key.startsWith("-----BEGIN RSA PRIVATE KEY-----\n") &&
    Object.keys(invite.endpoint).length === 4 && invite.endpoint.host === target.address && invite.endpoint.port === target.sshPort &&
    invite.endpoint.fingerprint === target.fingerprint && invite.endpoint.host_key.split(" ")[0] === (target.keyType ?? "ssh-ed25519") &&
    invite.expires > Date.now() / 1000 && invite.expires <= Date.now() / 1000 + 3610;
}
