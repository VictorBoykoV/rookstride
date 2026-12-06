// Match server/rookstride/admin.py and passwords.py for new IKEv2 accounts.
export function validLogin(value) {
  return (
    typeof value === "string" &&
    value.length >= 1 &&
    value.length <= 64 &&
    !/[^A-Za-z0-9_.@-]/.test(value)
  );
}
export function validAccountLabel(field, value) {
  return (field === "person" || field === "device") && typeof value === "string" &&
    value.trim().length > 0 && [...value].length <= 80 && !/[\u0000-\u001f\u007f-\u009f\ud800-\udfff]/u.test(value);
}

export function accountLabelFields(logins, labels) {
  if (!labels || typeof labels !== "object" || Array.isArray(labels)) return {};
  const safe = logins.flatMap((login) => {
    if (!Object.hasOwn(labels, login) || !labels[login] || typeof labels[login] !== "object") return [];
    const entry = Object.fromEntries(Object.entries(labels[login]).filter(([field, value]) => validAccountLabel(field, value)));
    return Object.keys(entry).length ? [[login, entry]] : [];
  });
  return safe.length ? { labels: Object.fromEntries(safe) } : {};
}

export function validVpnPassword(value) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 127 &&
    new TextEncoder().encode(value).length <= 127 &&
    !/[\u0000-\u001f\u007f-\u009f\u2028\u2029\ud800-\udfff]/u.test(value)
  );
}

export const filterPresets = ["standard", "strong", "strict"];

/** @param {string[]} logins @param {unknown} value */
export function accountCreationFields(logins, value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return {};
  const createdAt = Object.fromEntries(logins.flatMap((login) => {
    if (!Object.hasOwn(value, login)) return [];
    const timestamp = value[login];
    return Number.isSafeInteger(timestamp) && timestamp > 0 && timestamp <= 253402300799
      ? [[login, timestamp]] : [];
  }));
  return Object.keys(createdAt).length ? { createdAt } : {};
}

// Method IDs and client formats match the Android single-server recipes.
export const singleProtocolCatalog = {
  awg: { name: "AmneziaWG 3.1", transport: "udp", extension: "conf" },
  xray: { name: "VLESS · REALITY (TCP)", transport: "tcp", extension: "txt" },
  openvpn: { name: "OpenVPN", transport: "tcp", extension: "ovpn" },
  xhttp: {
    name: "VLESS · XHTTP / REALITY",
    transport: "tcp",
    extension: "txt",
  },
  hysteria2: { name: "Hysteria 2", transport: "udp", extension: "rookvpn" },
  outline: {
    name: "Outline · Shadowsocks / WSS",
    transport: "tcp",
    extension: "rookvpn",
  },
  shadowsocks: {
    name: "Shadowsocks · v2ray-plugin / WSS",
    transport: "tcp",
    extension: "rookvpn",
  },
  trusttunnel: {
    name: "TrustTunnel · HTTP/2",
    transport: "tcp",
    extension: "rookvpn",
  },
  naive: {
    name: "NaïveProxy · HTTP/2",
    transport: "tcp",
    extension: "rookvpn",
  },
};

export const singleVpnCatalog = {
  ikev2: { name: "IKEv2", transport: "udp", extension: "sswan" },
  ...singleProtocolCatalog,
};

export const pairExitPorts = Object.freeze({
  awg: 443, openvpn: 1194, ikev2: 500, xray: 443, xhttp: 443,
  hysteria2: 443, outline: 443, shadowsocks: 443, trusttunnel: 443, naive: 443,
});
export const pairEntryPorts = Object.freeze({ ...pairExitPorts, awg: 51820 });
export const hostedPairExits = Object.freeze(["openvpn", "ikev2", "xray"]);
export const mixedPairExits = Object.freeze(Object.keys(pairExitPorts).filter((method) => method !== "awg"));
export const mixedPairEntries = mixedPairExits;

/** @param {unknown} method @returns {method is Exclude<keyof typeof pairExitPorts, "awg">} */
export function isMixedPairExit(method) {
  return typeof method === "string" && mixedPairExits.includes(method);
}

export const isMixedPairEntry = isMixedPairExit;

/** @param {keyof typeof pairEntryPorts} [method] */
export function pairProfileExtension(method = "awg") {
  return method === "ikev2" ? "sswan" : singleProtocolCatalog[method]?.extension;
}

const downloadMethods = {
  awg: "amneziawg", ikev2: "ikev2", xray: "vless-reality", xhttp: "vless-xhttp",
  openvpn: "openvpn", hysteria2: "hysteria2", outline: "outline",
  shadowsocks: "shadowsocks", trusttunnel: "trusttunnel", naive: "naiveproxy",
};

/** @param {string} [label] */
function downloadLabel(label = "") {
  const slug = label.normalize("NFKD").replace(/\p{Mark}/gu, "").toLowerCase()
    .replace(/[^\p{Letter}\p{Number}]+/gu, "-").replace(/^-|-$/g, "");
  return [...slug].slice(0, 28).join("").replace(/-$/, "");
}

/** @param {{ address: string; sshPort?: number; label?: string; role?: "entry" | "exit" }} server */
function downloadServerParts({ address, sshPort, label, role }) {
  const endpoint = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(address) ? address : "server";
  return [downloadLabel(label), role, endpoint, sshPort && sshPort !== 22 ? `ssh-${sshPort}` : ""].filter(Boolean);
}

/** @param {{ address: string; sshPort?: number; label?: string; role?: "entry" | "exit"; encrypted?: boolean }} server */
export function serverDownloadFilename(server) {
  const identity = server.encrypted ? [downloadLabel(server.label), server.role].filter(Boolean) : downloadServerParts(server);
  return ["rookstride", ...identity, "server", ...(server.encrypted ? ["encrypted"] : [])].join("-") + ".json";
}

/** @param {{ address: string; label?: string; method: keyof typeof singleVpnCatalog; exitMethod?: keyof typeof singleVpnCatalog; login?: string; generation?: string }} profile */
export function profileDownloadFilename(profile) {
  const { address, label, method, exitMethod, login, generation = "" } = profile;
  if (method === "awg") {
    // AmneziaWG clients derive the interface name from the filename (15 ASCII characters).
    const identity = JSON.stringify([address, generation, exitMethod, login]);
    let hash = 2166136261;
    for (const char of identity) hash = Math.imul(hash ^ char.charCodeAt(0), 16777619);
    const account = (validLogin(login) ? login : "profile").replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 6);
    return `${account}-${(hash >>> 0).toString(16).padStart(8, "0")}.conf`;
  }
  const key = /^SHA256:([A-Za-z0-9+/]{8})[A-Za-z0-9+/]{35}$/.exec(generation)?.[1];
  return ["rookstride", ...downloadServerParts({ address, label }), ...(exitMethod ? ["double"] : []),
    downloadMethods[method], ...(exitMethod ? ["via", downloadMethods[exitMethod]] : []), validLogin(login) ? login : "profile",
    ...(key ? [`ssh-${key.replace(/[^A-Za-z0-9]/g, "_")}`] : []),
  ].join("-") + "." + singleVpnCatalog[method].extension;
}

export function validTerminalPassword(value) {
  return typeof value === "string" && value.length >= 1 && value.length <= 127 && !/[^ -~]/.test(value);
}

export function validSshRenewal(current, replacement) {
  return validTerminalPassword(current) && validTerminalPassword(replacement) &&
    replacement.length >= 12 && current !== replacement;
}

export function validSshUser(value) {
  return typeof value === "string" && /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/.test(value);
}

export function readServerRecord(value) {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    !(
      (value.version === 1 && Object.keys(value).length === 4 + Number(Object.hasOwn(value, "sshUser"))) ||
      (value.version === 2 &&
        value.keyType === "ecdsa-sha2-nistp256" &&
        Object.keys(value).length === 5 + Number(Object.hasOwn(value, "sshUser")))
    ) ||
    (Object.hasOwn(value, "sshUser") && !validSshUser(value.sshUser)) ||
    typeof value.address !== "string" ||
    !/^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/.test(
      value.address,
    ) ||
    value.address.split(".").some((octet) => Number(octet) > 255) ||
    !Number.isInteger(value.sshPort) ||
    value.sshPort < 1 ||
    value.sshPort > 65535 ||
    typeof value.fingerprint !== "string" ||
    !/^SHA256:[A-Za-z0-9+/]{43}$/.test(value.fingerprint)
  )
    return null;
  const { version, address, sshPort, fingerprint, keyType, sshUser } = value;
  return { version, address, sshPort, fingerprint, ...(version === 2 && { keyType }), ...(sshUser && { sshUser }) };
}

export const ubuntuVersions = ["22.04", "24.04", "26.04"];
export const ubuntuEraseConfirmation = "WIPE SERVER AND REINSTALL UBUNTU";

export function readUbuntuRecovery(value) {
  if (
    !value ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    Object.keys(value).length !== 4 ||
    typeof value.job !== "string" ||
    !/^[a-f0-9]{32}$/.test(value.job) ||
    !ubuntuVersions.includes(value.ubuntu) ||
    typeof value.fingerprint !== "string" ||
    !/^SHA256:[A-Za-z0-9+/]{43}$/.test(value.fingerprint)
  )
    return null;
  const server = readServerRecord(value.server);
  if (!server || (server.sshUser ?? "root") !== "root" || server.fingerprint === value.fingerprint) return null;
  return { job: value.job, ubuntu: value.ubuntu, fingerprint: value.fingerprint, server };
}


const supportOutcomes = new Map([
  ["identityMismatch", "ssh_identity_changed"], ["hostKeyUnavailable", "ssh_identity_unavailable"],
  ["sshAuthenticationRejected", "ssh_sign_in_rejected"], ["sshSudoRequired", "ssh_sudo_required"],
  ["sshRenewalUncertain", "ssh_password_change_unverified"], ["sshRenewalUnsupported", "ssh_password_change_unsupported"],
  ["inspectionUnavailable", "server_check_unavailable"], ["unavailable", "server_check_unavailable"],
  ["unsupported", "server_unsupported"], ["occupied", "server_occupied"],
  ["installed", "installation_recognized"], ["protocolInstalled", "installation_recognized"],
]);

/** Project only known web observations. Server replies may also contain SSH and VPN account data. */
export function webSupportReport(mode, outcome, entryProtocol, exitProtocol, services) {
  if (mode !== "single" && mode !== "pair") return;
  const category = supportOutcomes.get(outcome);
  if (!category) return;
  const report = { schema: 1, client: "web", mode, category };
  if (typeof entryProtocol === "string" && Object.hasOwn(singleVpnCatalog, entryProtocol)) report.entryProtocol = entryProtocol;
  if (mode === "pair" && typeof exitProtocol === "string" && Object.hasOwn(singleVpnCatalog, exitProtocol)) report.exitProtocol = exitProtocol;
  if (category === "installation_recognized" && services) {
    const keys = mode === "pair" ? ["entryHealthy", "exitHealthy", "dnsHealthy"] : ["vpn", "filter", "resolver", "firewall"];
    const checks = Object.fromEntries(keys.filter(key => typeof services[key] === "boolean").map(key => [key, services[key]]));
    if (Object.keys(checks).length) report.services = checks;
  }
  return report;
}
