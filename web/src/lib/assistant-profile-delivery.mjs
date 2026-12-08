import { randomBytes } from "node:crypto";
import { profileDownloadFilename, singleVpnCatalog, validLogin, validVpnPassword } from "./gateway-input.mjs";
import { bundleLimit, bundleProfileKey, packConnectionBundle } from "./connection-bundle.ts";
import { gatewayHeaders } from "./gateway-http.mjs";

// Only the approved account identities are retained. The verified owner
// triggers the first read of profile bytes by opening the private download.
export async function approveProfileDelivery(change, { method, exitMethod, source, readRoster }) {
  const bundle = change.operation === "deliverBundle";
  const logins = bundle ? change.logins : [change.login];
  if (!source?.address || !Array.isArray(logins) || !logins.length || logins.length > bundleLimit ||
      !logins.every(validLogin) || new Set(logins).size !== logins.length ||
      (change.includeVpnPassword && method !== "ikev2") ||
      (bundle && method === "ikev2" && !change.includeVpnPassword)) throw new Error("profile");
  const roster = await readRoster();
  if (!logins.every(login => roster.users.includes(login))) throw new Error("roster");
  const nativeName = profileDownloadFilename({ address: source.address, generation: source.fingerprint,
    label: change.label, login: logins[0], method, exitMethod });
  return {
    operation: change.operation, id: randomBytes(24).toString("base64url"), state: "approved",
    logins, address: source.address, revision: roster.revision, method, includeVpnPassword: change.includeVpnPassword === true,
    filename: !bundle ? nativeName : logins.length === 1 ? nativeName.replace(/\.[^.]+$/, ".rookbundle") : "rookstride-connections.rookbundle",
  };
}

export function registerProfileDelivery(tool, delivery) {
  if (!["deliverProfile", "deliverBundle"].includes(delivery?.operation)) return;
  const bundle = delivery.operation === "deliverBundle";
  tool(bundle ? "prepare_approved_connection_bundle" : "prepare_approved_device_profile",
    bundle ? "Request one Rookstride connection bundle for the selected accounts, delivered privately to the owner." :
      "Request the selected account’s device profile for the owner to download privately in the workspace.", false, () => {
      if (delivery.state === "approved") delivery.state = "ready";
      return { state: delivery.state, destination: "owner_workspace" };
    });
}

export async function downloadApprovedProfile(delivery, { mode, readRoster, post, check }) {
  if (delivery.state !== "ready") throw new Error("delivery");
  delivery.state = "retrieving";
  try {
    const checkRoster = async () => {
      const report = await readRoster();
      check();
      if (report.revision !== delivery.revision || !delivery.logins.every(login => report.users.includes(login))) throw new Error("roster");
    };
    await checkRoster();
    const action = mode === "pair" ? "pairProfile" : delivery.method === "ikev2" ? "profile" : "protocolProfile";
    const profiles = [], passwords = new Map();
    let totalBytes = 0;
    for (const login of delivery.logins) {
      check();
      const result = await post({ action, login, ...(delivery.includeVpnPassword && { includeVpnPassword: true }) });
      check();
      const content = result.profile ? JSON.stringify(result.profile) : result.configuration;
      if (typeof content !== "string" || !content.length || Buffer.byteLength(content) > 1024 * 1024) throw new Error("profile");
      totalBytes += Buffer.byteLength(content);
      if (totalBytes > 4 * 1024 * 1024) throw new Error("bundle size");
      const format = delivery.method;
      const name = "rookstride-" + login.replace(/[^A-Za-z0-9_-]/g, "_") + "." + singleVpnCatalog[format].extension;
      const item = { content, login, address: delivery.address, format, name };
      if (format === "ikev2") {
        const profile = result.profile ?? JSON.parse(content);
        if (profile.local?.eap_id !== login ||
            (delivery.includeVpnPassword ? !validVpnPassword(profile.local.shared_secret) : Object.hasOwn(profile.local, "shared_secret")))
          throw new Error("profile");
        if (delivery.includeVpnPassword) passwords.set(bundleProfileKey(item), profile.local.shared_secret);
      }
      profiles.push(item);
    }
    await checkRoster();
    check();
    const file = delivery.operation === "deliverBundle" ? packConnectionBundle(profiles, passwords) : profiles[0].content + "\n";
    const response = new Response(file, { headers: { ...gatewayHeaders, "Content-Type": "application/octet-stream",
      "Content-Disposition": "attachment; filename*=UTF-8''" + encodeURIComponent(delivery.filename).replace(/'/g, "%27") } });
    delivery.state = "retrieved";
    return response;
  } catch (err) {
    delivery.state = "failed";
    throw err;
  }
}
