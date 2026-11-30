import { createHash, createPrivateKey, sign } from "node:crypto";
import ssh2 from "ssh2";
import { executeJson, openAdminSsh } from "./gateway-ssh.mjs";
import { adminPrivateKey, adminSignInBodyLimit, readAdminInvitation } from "../src/lib/admin-sign-in-record.mjs";
import { gatewayHeaders } from "../src/lib/gateway-http.mjs";
import { singleProtocolCatalog, validLogin } from "../src/lib/gateway-input.mjs";
import { validAdministrationRole } from "../src/lib/scoped-administration.mjs";

const command = "/usr/bin/sudo -n /usr/local/sbin/rookstride-access";
const digest = (bytes) => createHash("sha256").update(bytes).digest();
const reply = (status, body) => Response.json(body, { status, headers: gatewayHeaders });

function normalizeKey(pem) {
  if (!adminPrivateKey(pem)) throw new Error("key");
  const key = createPrivateKey(pem);
  const { modulusLength, publicExponent } = key.asymmetricKeyDetails ?? {};
  if (key.asymmetricKeyType !== "rsa" || modulusLength !== 3072 || publicExponent !== 65537n)
    throw new Error("key");
  return { key, pem: key.export({ type: "pkcs1", format: "pem" }) };
}

async function request(client, operation, fields) {
  const result = await executeJson(client, command, JSON.stringify({ schema: 1, operation, ...fields }));
  if (result.ok !== true || result.result?.schema !== 1) throw new Error("response");
  return result.result;
}

async function readView(client, invite) {
  const current = await request(client, "capabilities");
  const object = current.objects?.[0];
  if (!validAdministrationRole(current.role) || !Array.isArray(current.capabilities) ||
      !current.capabilities.includes("users.read") || !Number.isSafeInteger(current.revision) ||
      current.scope?.kind !== "protocol" || current.scope.id !== invite.scope.id ||
      !Array.isArray(current.objects) || current.objects.length !== 1 ||
      object?.id !== invite.scope.id || object.kind !== "protocol" || object.server_id !== invite.server_id ||
      (object.protocol !== "ikev2" && !Object.hasOwn(singleProtocolCatalog, object.protocol)))
    throw new Error("scope");
  const listing = await request(client, "users.list", { object_id: object.id });
  if (listing.revision !== current.revision || !Array.isArray(listing.users) ||
      !listing.users.every((user) => validLogin(user?.login)))
    throw new Error("roster");
  return {
    role: current.role, method: object.protocol,
    users: listing.users.slice(0, 100).map(({ login }) => login),
    truncated: listing.users.length > 100,
  };
}

export function createPilotAdminSignIn({ reserveTargets, open = openAdminSsh, now = Date.now }) {
  // Each request uses at most one address and retains no key after SSH closes.
  let attempts = 0;
  let windowEnds = 0;

  async function withClient(target, username, pem, signal, task) {
    const client = await open(target, username, pem, signal);
    try {
      return await task(client);
    } finally {
      client.destroy();
    }
  }

  async function handle(input, enrolled) {
    if (!input || typeof input !== "object" || Object.keys(input).length !== 3 ||
        !["open", "refresh"].includes(input.action) || !Object.hasOwn(input, "invite") ||
        !Object.hasOwn(input, "deviceKey")) return reply(400, { state: "invalid" });
    const target = readAdminInvitation(input.invite);
    // The invitation is accepted only for the independent operator pin. No
    // discovery or outgoing connection happens for a supplied replacement key.
    if (!target || !enrolled || target.address !== enrolled.address || target.sshPort !== enrolled.sshPort ||
        target.fingerprint !== enrolled.fingerprint || target.keyType !== enrolled.keyType)
      return reply(403, { state: "target" });
    if (!adminPrivateKey(input.deviceKey)) return reply(400, { state: "invalid" });
    if (now() >= windowEnds) {
      windowEnds = now() + 60_000;
      attempts = 0;
    }
    if (attempts >= 12) return reply(429, { state: "busy" });
    const release = reserveTargets([target.address]);
    if (!release) return reply(409, { state: "busy" });
    attempts++;
    const signal = AbortSignal.timeout(18_000);
    const { invite } = input;
    try {
      const device = normalizeKey(input.deviceKey);
      const publicKey = ssh2.utils.parseKey(device.pem);
      if (publicKey instanceof Error) throw new Error("key");
      const wireKey = publicKey.getPublicSSH();
      const publicLine = "ssh-rsa " + wireKey.toString("base64");
      const fingerprint = digest(wireKey).toString("base64").replace(/=+$/, "");
      const account = "rsd" + digest(publicLine).toString("hex").slice(0, 20);
      const inspect = () => withClient(target, account, device.pem, signal, (client) => readView(client, invite));
      try {
        return reply(200, await inspect());
      } catch (error) {
        if (input.action !== "open" || !error.authenticationRejected || invite.expires <= Math.floor(now() / 1000))
          return reply(403, { state: "unavailable" });
      }
      const bootstrap = normalizeKey(invite.bootstrap.private_key);
      await withClient(target, invite.bootstrap.account, bootstrap.pem, signal, async (client) => {
        const challenge = await request(client, "enrollment.challenge");
        if (challenge.invitation_id !== invite.invitation_id || challenge.server_id !== invite.server_id ||
            challenge.scope?.kind !== "protocol" || challenge.scope.id !== invite.scope.id ||
            challenge.scope.users !== invite.scope.users || challenge.expires !== invite.expires ||
            typeof challenge.nonce !== "string" || !/^[a-f0-9]{32}$/.test(challenge.nonce)) throw new Error("challenge");
        const message = `rookstride-admin-enroll-v1\n${invite.invitation_id}\n${invite.server_id}\n${challenge.nonce}\nSHA256:${fingerprint}\n`;
        const result = await request(client, "enrollment.accept", {
          public_key: publicLine, signature: sign("sha256", Buffer.from(message), device.key).toString("base64"),
        });
        if (result.account !== account || result.enrolled !== true) throw new Error("enrollment");
      });
      return reply(200, await inspect());
    } catch {
      return reply(403, { state: "unavailable" });
    } finally {
      release();
    }
  }

  return {
    async request(request, enrolled) {
      if (!enrolled || request.method !== "POST" || request.headers.has("authorization") ||
          request.headers.get("X-Rookstride-Delegated-Access") !== "1" || request.headers.has("X-Rookstride-Recovery") ||
          request.headers.get("content-type")?.split(";", 1)[0].trim() !== "application/json")
        return reply(400, { state: "invalid" });
      const reader = request.body?.getReader();
      if (!reader) return reply(400, { state: "invalid" });
      const chunks = [];
      let size = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          size += value.byteLength;
          if (size > adminSignInBodyLimit) {
            await reader.cancel();
            return reply(413, { state: "invalid" });
          }
          chunks.push(value);
        }
        return await handle(JSON.parse(Buffer.concat(chunks).toString("utf8")), enrolled);
      } catch {
        return reply(400, { state: "invalid" });
      }
    },
  };
}
