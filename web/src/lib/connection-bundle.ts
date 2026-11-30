import { singleVpnCatalog, validLogin, validVpnPassword } from "./gateway-input.mjs";

export type BundleProfile = {
  content: string;
  format: keyof typeof singleVpnCatalog;
  name: string;
  address: string;
  login: string;
};

export const bundleLimit = 16;
const bytes = new TextEncoder();

export function bundleProfileKey(profile: BundleProfile) {
  return `${profile.address}/${profile.format}/${profile.login}`;
}

export function bundleNeedsPassword(profile: BundleProfile) {
  return profile.format === "ikev2" || (profile.format === "openvpn" &&
    !profile.content.trim().startsWith("{") && /^\s*auth-user-pass\s*$/m.test(profile.content));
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
      if (!validVpnPassword(password)) throw new Error(`Enter the existing VPN password for ${login} on ${address}.`);
      if (format === "ikev2") {
        const record = JSON.parse(content);
        if (record?.type !== "ikev2-eap" || record.local?.eap_id !== login || record.remote?.addr !== address)
          throw new Error("The IKEv2 profile does not match the selected VPN user and server.");
        content = JSON.stringify({ ...record, local: { eap_id: login, shared_secret: password } });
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
