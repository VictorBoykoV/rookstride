import { randomBytes } from "node:crypto";
import { z } from "zod";
import { gatewayHeaders } from "./gateway-http.mjs";
import { maxPairRecoveryBytes } from "./pair-recovery.mjs";
import { pairRebuildConfirmation } from "./pair-rebuild.mjs";

const passphrase = z.string().min(12).max(256).refine((value) => value.isWellFormed());
export const backupDecisions = [
  z.strictObject({ operation: z.literal("restorePair"), review: z.string().regex(/^[a-f0-9]{32}$/),
    confirmation: z.literal(pairRebuildConfirmation) }),
  z.strictObject({ operation: z.literal("deliverBackup"), passphrase }),
  z.strictObject({ operation: z.literal("checkBackup"), choice: z.string().regex(/^[A-Za-z0-9_-]{32}$/), passphrase }),
];

export function rebuildSnapshot(service, session, review) {
  const state = service.assistantPairRebuild?.(session, review);
  if (state && ["reviewed", "rebuilding", "restored", "needsAttention"].includes(state.state)) return state;
}

export function registerApprovedRestore(tool, grant, check) {
  const restore = grant.pairRestore;
  const status = () => {
    const view = rebuildSnapshot(grant.service, grant.session, restore.review);
    if (!view) throw new Error("restore");
    return { state: view.state };
  };
  tool("vpn_pair_restore_status", "Read the state of the owner's exact Double VPN rebuild and restore.", true, status);
  const available = () => rebuildSnapshot(grant.service, grant.session, restore.review)?.startable;
  if (!restore.used && available())
    tool("start_approved_pair_restore", "Start the owner's confirmed rebuild of both enrolled servers and restore the reviewed Double VPN archive.", false,
      async () => {
        check();
        if (restore.used || !available()) throw new Error("review");
        restore.used = true;
        const input = { action: "pairRebuildStart", operation: restore.review, confirmation: pairRebuildConfirmation };
        await grant.service.post(input, grant.session, undefined, check);
        check();
        return status();
      });
}

function envelope(bytes) {
  return bytes instanceof Uint8Array && bytes.length > 56 && bytes.length <= maxPairRecoveryBytes &&
    Buffer.from(bytes.buffer, bytes.byteOffset, 8).equals(Buffer.from("ROOKREC1"));
}

export async function readBackupReview(request) {
  if (request.headers.get("x-rookstride-recovery") !== "1" || request.headers.get("content-type") !== "application/octet-stream" || !request.body ||
      Number(request.headers.get("content-length")) > maxPairRecoveryBytes) throw new Error("size");
  const reader = request.body.getReader();
  const chunks = [];
  let length = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.length;
    if (length > maxPairRecoveryBytes) {
      await reader.cancel();
      throw new Error("size");
    }
    chunks.push(value);
  }
  const archive = Buffer.concat(chunks);
  if (!envelope(archive)) throw new Error("archive");
  return archive;
}

export function approveBackup(change, archive) {
  if (change.operation === "checkBackup" && !envelope(archive)) throw new Error("archive");
  return { operation: change.operation, passphrase: change.passphrase, archive,
    id: randomBytes(24).toString("base64url"), state: "approved" };
}

export function disposeBackup(delivery) {
  if (!["deliverBackup", "checkBackup"].includes(delivery?.operation)) return;
  delivery.archive?.fill(0);
  delete delivery.archive;
  delete delivery.passphrase;
}

export function takeBackup(delivery) {
  if (delivery.state !== "ready" || !envelope(delivery.archive)) throw new Error("delivery");
  const response = new Response(delivery.archive, { headers: {
    ...gatewayHeaders, "Content-Type": "application/octet-stream",
    "Content-Disposition": "attachment; filename*=UTF-8''rookstride-owner-recovery.rookrec",
  } });
  disposeBackup(delivery);
  delivery.state = "retrieved";
  return response;
}

export function registerBackupDelivery(tool, delivery, post, check) {
  if (!["deliverBackup", "checkBackup"].includes(delivery?.operation)) return;
  const capturing = delivery.operation === "deliverBackup";
  tool(capturing ? "prepare_approved_pair_backup" : "check_approved_pair_backup",
    capturing ? "Create the owner's encrypted Double VPN backup for private download in the workspace." :
      "Check the owner's selected encrypted backup against the installed Double VPN.",
    false, async () => {
      if (delivery.state === "approved") {
        delivery.state = "retrieving";
        try {
          const input = { action: capturing ? "pairBackup" : "pairRehearse", password: delivery.passphrase, confirmed: true,
            ...(!capturing && { archive: delivery.archive.toString("base64") }) };
          disposeBackup(delivery);
          const result = await post(input);
          check();
          if (capturing) {
            if (!envelope(result.recovery)) throw new Error("archive");
            delivery.archive = Buffer.from(result.recovery);
            delivery.state = "ready";
          } else {
            if (result.ready !== true) throw new Error("check");
            delivery.state = "checked";
          }
        } catch {
          disposeBackup(delivery);
          delivery.state = "failed";
        }
      }
      return { state: delivery.state, ...(capturing && { destination: "owner_workspace" }) };
    });
}
