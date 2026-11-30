import {
  adminPrivateKey,
  adminRecoveryFileLimit,
  readAdminInvitation,
} from "./admin-sign-in-record.mjs";
import { decryptBrowserFile, encryptBrowserFile, isEncryptedFile } from "./browser-record-file";

export type AdminDraft = { invite: unknown; deviceKey: string };

const format = "rookstride.admin.browser-recovery.v1";

function encode(bytes: Uint8Array) {
  return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""));
}

export async function prepareAdminRecovery(invite: unknown, passphrase: string) {
  const target = readAdminInvitation(invite);
  if (!target) throw new Error("invitation");
  const { privateKey } = await crypto.subtle.generateKey({
    name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]),
  }, true, ["sign", "verify"]);
  const material = new Uint8Array(await crypto.subtle.exportKey("pkcs8", privateKey));
  const deviceKey = `-----BEGIN PRIVATE KEY-----\n${encode(material).match(/.{1,64}/g)?.join("\n")}\n-----END PRIVATE KEY-----\n`;
  material.fill(0);
  const draft = { invite, deviceKey };
  return { draft, recovery: await encryptBrowserFile(format, draft, passphrase) };
}

export function isAdminRecovery(value: unknown) {
  return isEncryptedFile(value, format, adminRecoveryFileLimit);
}

export async function unlockAdminRecovery(value: unknown, passphrase: string): Promise<AdminDraft> {
  if (!isAdminRecovery(value)) throw new Error("recovery");
  const draft = await decryptBrowserFile(value, format, passphrase);
  if (!draft || typeof draft !== "object" || !("invite" in draft) || !("deviceKey" in draft) ||
      !readAdminInvitation(draft.invite) || typeof draft.deviceKey !== "string" || !adminPrivateKey(draft.deviceKey))
    throw new Error("recovery");
  return { invite: draft.invite, deviceKey: draft.deviceKey };
}
