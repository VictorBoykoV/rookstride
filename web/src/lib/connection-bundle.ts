import { singleVpnCatalog, validLogin, validVpnPassword } from "./gateway-input.mjs";

export type BundleProfile = {
  content: string;
  format: keyof typeof singleVpnCatalog;
  name: string;
  address: string;
  login: string;
};
export type DeviceExportTarget = "native" | "managed" | "rookstride" | "text" | "copy" | "share" | "shareManaged" | "signIn";

/** Mirrors Android PasswordSignIn. A password-shaped native key is not a reusable account password. */
export function selectedVpnSignIn(profile: BundleProfile, enteredPassword?: string) {
  const { format, login, address, content } = profile;
  if (!["ikev2", "openvpn", "hysteria2", "trusttunnel", "naive"].includes(format) ||
      !validLogin(login) || !/^[a-z\d](?:[a-z\d.-]{0,251}[a-z\d])?$/i.test(address)) return;
  let record;
  try { record = JSON.parse(content); } catch { return; }
  if (!record || typeof record !== "object" || Array.isArray(record)) return;
  let port: number, password: unknown;
  let trust: "import" | "automatic" | "password";
  if (format === "ikev2") {
    if (record.type !== "ikev2-eap" || record.local?.eap_id !== login || record.remote?.addr !== address) return;
    const { cert } = record.remote;
    if (cert !== undefined && (typeof cert !== "string" || !cert)) return;
    trust = cert === undefined ? "automatic" : "import";
    port = record.remote.port === undefined ? 500 : record.remote.port;
    password = record.local.shared_secret ?? enteredPassword;
  } else {
    if (record.schema !== 1 || record.protocol !== format || record.access_mode !== "password" || record.login !== login) return;
    if (format === "openvpn") {
      if (typeof record.config !== "string" || !/^auth-user-pass[ \t]*$/m.test(record.config) ||
          /<(?:key|cert|pkcs12|tls-crypt|tls-auth)>/i.test(record.config)) return;
      const remotes = [...record.config.matchAll(/^remote[ \t]+([^\s]+)[ \t]+(\d{1,5})[ \t]*$/gm)];
      if (remotes.length !== 1 || remotes[0][1] !== address) return;
      port = Number(remotes[0][2]);
    } else {
      if (record.server !== address) return;
      port = record.port;
    }
    password = record.password;
    trust = "password";
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535 || typeof password !== "string" || !validVpnPassword(password)) return;
  return { protocol: singleVpnCatalog[format].name, address, port, login, password, trust };
}

export function deviceExport(profile: BundleProfile, filename: string, target: Exclude<DeviceExportTarget, "signIn">, password?: string) {
  const { content, address, login } = profile;
  if (target === "rookstride") {
    const passwords = new Map(password === undefined ? [] : [[bundleProfileKey(profile), password]]);
    return { content: packConnectionBundle([profile], passwords), filename: filename.replace(/\.[^.]+$/, ".rookbundle") };
  }
  if (target === "managed" || target === "shareManaged" || password !== undefined) {
    const selected = target === "managed" || target === "shareManaged" ? JSON.parse(content).local?.shared_secret : password;
    if (!validVpnPassword(selected)) return undefined;
    return { content: ikev2ProfileWithPassword(content, login, address, selected),
      filename: filename.replace(/\.sswan$/, "-with-password.sswan") };
  }
  return { content, filename: target === "text" ? filename.replace(/\.[^.]+$/, ".txt") : filename };
}

export const bundleLimit = 16;
const bytes = new TextEncoder();

export function bundleProfileKey(profile: BundleProfile) {
  return `${profile.address}/${profile.format}/${profile.login}`;
}

export function bundleNeedsPassword(profile: BundleProfile) {
  return profile.format === "ikev2" || (profile.format === "openvpn" &&
    !profile.content.trim().startsWith("{") && /^\s*auth-user-pass\s*$/m.test(profile.content));
}

export function ikev2ProfileWithPassword(content: string, login: string, address: string, password: string) {
  if (!validVpnPassword(password)) throw new Error("Enter the existing VPN password.");
  const record = JSON.parse(content);
  if (record?.type !== "ikev2-eap" || record.local?.eap_id !== login || record.remote?.addr !== address)
    throw new Error("The IKEv2 profile does not match the selected VPN user and server.");
  return JSON.stringify({ ...record, local: { ...record.local, shared_secret: password } });
}

export function packConnectionBundle(profiles: BundleProfile[], passwords: Map<string, string>) {
  if (profiles.length < 1 || profiles.length > bundleLimit) throw new Error("Choose 1–16 VPN profiles.");
  const seen = new Set<string>();
  const connections = profiles.map((profile) => {
    const { format, name, login, address } = profile;
    const extension = singleVpnCatalog[format]?.extension;
    if (!extension || !validLogin(login) || !/^rookstride-[A-Za-z0-9_-]+\.[a-z]+$/.test(name) || !name.endsWith(`.${extension}`))
      throw new Error("A VPN profile is invalid.");
    let content = profile.content;
    if (bundleNeedsPassword(profile)) {
      const password = passwords.get(bundleProfileKey(profile));
      if (typeof password !== "string" || !validVpnPassword(password)) throw new Error(`Enter the existing VPN password for ${login} on ${address}.`);
      if (format === "ikev2") {
        content = ikev2ProfileWithPassword(content, login, address, password);
      } else {
        content = JSON.stringify({ schema: 1, protocol: "openvpn", access_mode: "password", config: content, login, password });
      }
    }
    const identity = `${format}\0${content}`;
    if (seen.has(identity) || !content || bytes.encode(content).length > 512_000) throw new Error("A connection is duplicated or too large.");
    seen.add(identity);
    return { format, name, content, display_name: `${login} · ${format} · ${address}`.slice(0, 100) };
  });
  const file = JSON.stringify({ schema: 1, kind: "rookstride-connections", connections });
  if (bytes.encode(file).length > 4 * 1024 * 1024) throw new Error("The connection bundle is too large.");
  return file;
}
