import { readFile } from "node:fs/promises";
import { cleanAdministrationInventory, cleanScopedAdministration } from "../src/lib/scoped-administration.mjs";
import { executeJson } from "./gateway-ssh.mjs";

// Only the checked-in inspector supplies executable source to the pinned SSH session.
const command =
  "/usr/bin/python3 -I -B -c \"import sys,base64;exec(compile(base64.b64decode(sys.stdin.buffer.readline(131072),validate=False),'<rookstride-access-status>','exec'))\"";

async function executeAccess(client, input) {
  const code = (
    await readFile(new URL("./gateway_access.py", import.meta.url))
  ).toString("base64");
  return executeJson(client, command, `${code}\n${JSON.stringify(input)}\n`);
}

export async function readScopedAdministration(client, address, method) {
  return cleanScopedAdministration(await executeAccess(client, { address, method }));
}

export async function readAdministrationInventory(client, address, method) {
  return cleanAdministrationInventory(await executeAccess(client, { action: "inventory", address, method }));
}

export async function changeAdministrationCredential(client, address, method, kind, id, revision, role) {
  const result = await executeAccess(client, {
    action: role ? "role" : "revoke", address, method, kind, id, revision, ...(role && { role }),
  });
  return { state: result && Object.keys(result).length === 1 &&
    [role ? "updated" : "revoked", "conflict"].includes(result.state) ? result.state : "unavailable" };
}
