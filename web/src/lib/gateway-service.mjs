import { gatewayMessages } from "../i18n/en/management-status.mjs";
import {
  recipePaths,
  accountPaths,
  lifecyclePaths,
  reinstallPaths,
  routeArchitectures,
  singlePaths,
} from "./gateway-files.mjs";
import {
  accountCreationFields,
  accountLabelFields,
  validAccountLabel,
  filterPresets,
  singleProtocolCatalog,
  readUbuntuRecovery,
  ubuntuEraseConfirmation,
  ubuntuVersions,
  validLogin,
  validSshUser,
  validSshRenewal,
  validTerminalPassword,
  validVpnPassword,
} from "./gateway-input.mjs";
import { personalGatewayEnabled } from "./web-runtime.mjs";
import {
  matchesUbuntuJob,
  replacementServer,
} from "./hosted-ubuntu.mjs";
import {
  cleanAdministrationAudit, validInvitationBinding, validInvitationName,
  cleanAdministrationInventory,
  cleanScopedAdministration,
  validAdministrationRevision,
  validAdministrationRole,
  validAdministrationSubject,
} from "./scoped-administration.mjs";
import { validIssuedInvitation } from "./admin-sign-in-record.mjs";
import { fork } from "node:child_process";
import { randomBytes, X509Certificate } from "node:crypto";
import { isIP, isIPv4 } from "node:net";
import { networkInterfaces } from "node:os";
import { isAbsolute, resolve } from "node:path";

const gatewayFailure = Symbol.for("rookstride.gateway.failure");
export class GatewayError extends Error {
  constructor(status, messageKey) {
    super(gatewayMessages[messageKey]);
    this.messageKey = messageKey;
    this.status = status;
    this[gatewayFailure] = true;
  }
}
export function isGatewayError(error) {
  return error?.[gatewayFailure] === true;
}
function deny(status, messageKey) {
  throw new GatewayError(status, messageKey);
}

// Allow the target's 50-minute installation and 10-minute verification budgets plus preflight.
const maxInstallTime = 65 * 60_000;
const maxRemoveTime = 10 * 60_000;
const maxReinstallTime = 2 * 60 * 60_000;
const idleTime = 10 * 60_000;
const setupReviewTime = 5 * 60_000;
const serviceHealthKeys = ["vpn", "filter", "resolver", "firewall"];
const supportedReleases = ["Ubuntu 22.04", "Ubuntu 24.04", "Ubuntu 26.04"];
const protocolStates = [
  "protocolRunning",
  "protocolInstalled",
  "protocolFailed",
];
const validProtocolLogin = (value) =>
  typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(value);
const singleMethods = Object.keys(singleProtocolCatalog);
const installedMethods = ["ikev2", ...singleMethods];
const failedStages = new Map([
  ["installation", "installationFailed"],
  ["verification", "verificationFailed"],
]);
const validSshPort = (port) => Number.isInteger(port) && port >= 1 && port <= 65535;
const validFingerprint = (fingerprint) =>
  typeof fingerprint === "string" && /^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint);

export function publicDestination(address) {
  if (typeof address !== "string" || !isIPv4(address)) return false;
  const [a, b, c] = address.split(".").map(Number);
  if (
    [0, 10, 127].includes(a) ||
    a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 &&
      (b === 168 ||
        (b === 0 && [0, 2].includes(c)) ||
        (b === 88 && c === 99))) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113) ||
    address === "168.63.129.16"
  )
    return false;
  return !Object.values(networkInterfaces())
    .flat()
    .some((iface) => iface?.address === address);
}

function exact(input, fields) {
  return (
    input &&
    typeof input === "object" &&
    !Array.isArray(input) &&
    Object.keys(input).length === fields.length &&
    fields.every((field) => Object.hasOwn(input, field))
  );
}

function singleProfile(report, record, login) {
  const { configuration, method, port } = report;
  if (
    method !== record.method ||
    port !== record.protocolPort ||
    typeof configuration !== "string" ||
    configuration.length > 24_000 ||
    /[\u0000\r]/.test(configuration)
  )
    throw new Error("profile");
  const { extension } = singleProtocolCatalog[method];
  const endpoint = `${record.address}:${port}`;
  if (extension === "txt") {
    const uri = new URL(configuration);
    if (
      !/^vless:\/\/[^\s]+$/.test(configuration) ||
      uri.host !== endpoint ||
      uri.password ||
      !/^[\da-f-]{36}$/i.test(uri.username) ||
      uri.searchParams.get("security") !== "reality" ||
      uri.searchParams.get("type") !== (method === "xray" ? "tcp" : "xhttp") ||
      decodeURIComponent(uri.hash.slice(1)) !== login
    )
      throw new Error("profile");
  } else if (extension === "conf") {
    const lines = configuration.trim().split("\n").filter(Boolean);
    if (
      lines.filter((line) => line.startsWith("Endpoint = ")).join() !==
        `Endpoint = ${endpoint}` ||
      !lines.includes("[Interface]") ||
      !lines.includes("[Peer]") ||
      lines.some(
        (line) =>
          !/^\[(?:Interface|Peer)\]$|^(?:PrivateKey|Address|MTU|DNS|Jc|Jmin|Jmax|S[1-4]|H[1-4]|HeaderProtectionKey|ContentPaddingAddition|RekeyAfterTime|RekeyTimeout|RejectAfterTime|KeepaliveTimeout|MaxHandshakeAttempts|RandomTrailers|DisableCookies|PublicKey|PresharedKey|Endpoint|AllowedIPs|PersistentKeepalive) = [ -~]+$/.test(
            line,
          ),
      )
    )
      throw new Error("profile");
  } else if (extension === "ovpn") {
    const blocks = /<(ca|cert|key|tls-crypt)>\n[\s\S]*?\n<\/\1>/g;
    const tags = [...configuration.matchAll(blocks)].map((match) => match[1]);
    const lines = configuration.replace(blocks, "").split("\n").filter(Boolean);
    if (
      new Set(tags).size !== 4 ||
      tags.length !== 4 ||
      lines.filter((line) => line.startsWith("remote ")).join() !==
        `remote ${record.address} ${port}` ||
      !lines.includes("verify-x509-name server name") ||
      lines.some(
        (line) =>
          !/^(?:client|dev tun|tun-mtu 1280|proto tcp-client|remote [\d.]+ \d+|nobind|persist-key|persist-tun|remote-cert-tls server|verify-x509-name server name|tls-version-min 1\.2|data-ciphers [A-Z0-9:-]+|redirect-gateway def1 ipv6|block-ipv6|verb 3)$/.test(
            line,
          ),
      )
    )
      throw new Error("profile");
  } else {
    const profile = JSON.parse(configuration);
    const extra = ["outline", "shadowsocks"].includes(method)
      ? ["method", "path"]
      : method === "hysteria2"
        ? ["obfs"]
        : [];
    if (
      !exact(profile, [
        "schema",
        "protocol",
        "server",
        "port",
        "login",
        "password",
        "certificate",
        "server_name",
        ...extra,
      ]) ||
      profile.schema !== 1 ||
      profile.protocol !== method ||
      profile.server !== record.address ||
      profile.port !== port ||
      profile.login !== login ||
      !validVpnPassword(profile.password) ||
      (profile.server_name !== record.address &&
        !(
          method === "trusttunnel" &&
          /^vpn-[a-f0-9]{32}\.internal$/.test(profile.server_name)
        )) ||
      !new X509Certificate(profile.certificate).ca ||
      extra.some(
        (key) => typeof profile[key] !== "string" || profile[key].length > 180,
      )
    )
      throw new Error("profile");
  }
  return { configuration, filename: `rookstride-${login}.${extension}` };
}

function validSshInput(input, eligibleTarget) {
  return (
    eligibleTarget(input.address, input) &&
    validSshPort(input.sshPort) &&
    validFingerprint(input.fingerprint) &&
    typeof input.password === "string" &&
    input.password.length > 0 &&
    Buffer.byteLength(input.password) <= 512 &&
    (!Object.hasOwn(input, "sshUser") ||
      validSshUser(input.sshUser) && (input.sshUser === "root" || !/[\x00\r\n]/.test(input.password)))
  );
}

function validIkeSessionReport(report) {
  if (!exact(report, ["recording", "sessions", "limited"]) || typeof report.limited !== "boolean" ||
      (report.recording !== null && typeof report.recording !== "boolean")) return false;
  if (report.sessions === null) return !report.limited;
  if (!Array.isArray(report.sessions) || report.sessions.length > 32) return false;
  return report.sessions.every((row) => exact(row, ["id", "review", "login", "age", "addresses"]) &&
    typeof row.id === "string" && /^[0-9]{1,12}$/.test(row.id) &&
    typeof row.review === "string" && /^[a-f0-9]{64}$/.test(row.review) && validLogin(row.login) &&
    Number.isSafeInteger(row.age) && row.age >= 0 && Array.isArray(row.addresses) &&
    row.addresses.length <= 4 && row.addresses.every((ip) => typeof ip === "string" && isIP(ip)));
}

export function startWorker({
  dir = process.env.ROOKSTRIDE_WEB_ROOT,
  pilot,
  reinstall = false,
  pairRebuild,
  scopedAdministration = !pilot && !pairRebuild,
} = {}) {
  if (!dir || (!pilot && !pairRebuild && !personalGatewayEnabled()) || (pairRebuild && (pilot || !reinstall)))
    deny(503, "localUserRequired");
  const runtime = process.env.ROOKSTRIDE_ROUTE_ASSETS;
  const routeAssets = runtime && isAbsolute(runtime) ? runtime : undefined;
  const readable = [
    "package.json",
    "node_modules",
    "scripts/gateway-worker.mjs",
    "scripts/gateway-ssh.mjs",
    "scripts/gateway_remote.py",
    "scripts/standalone_model.py",
    "scripts/gateway-access.mjs",
    "scripts/gateway_access.py",
    "src/lib/gateway-files.mjs",
    "src/lib/gateway-input.mjs",
    "src/lib/hosted-ubuntu.mjs",
    "src/lib/scoped-administration.mjs",
    "src/lib/admin-sign-in-record.mjs",
    ...new Set(
      [...recipePaths, ...accountPaths, ...lifecyclePaths, ...singlePaths].map(
        (name) => "../" + name,
      ),
    ),
    ...(reinstall
      ? [...reinstallPaths, "reinstall/vendor"].map((name) => "../" + name)
      : []),
  ];
  const child = fork(resolve(dir, "scripts", "gateway-worker.mjs"), [], {
    cwd: dir,
    stdio: ["ignore", "ignore", "ignore", "ipc"],
    execArgv: [
      "--max-old-space-size=80",
      "--permission",
      ...readable.map((file) => "--allow-fs-read=" + resolve(dir, file)),
      ...(routeAssets
        ? routeArchitectures.map(
            (arch) => "--allow-fs-read=" + resolve(routeAssets, arch + ".tar.gz"),
          )
        : []),
    ],
    env: {
      NODE_ENV: "production",
      ...(reinstall && { ROOKSTRIDE_GATEWAY_OS_REINSTALL: "1" }),
      ...(routeAssets && { ROOKSTRIDE_ROUTE_ASSETS: routeAssets }),
      ...(pilot && { ROOKSTRIDE_WORKER_ENROLLMENT: JSON.stringify(pilot) }),
      ...(pairRebuild && { ROOKSTRIDE_WORKER_PAIR_REBUILD: JSON.stringify(pairRebuild) }),
      ...(scopedAdministration && { ROOKSTRIDE_GATEWAY_SCOPED_ADMINISTRATION: "1" }),
    },
  });
  let pending;
  function abort() {
    if (!pending) return;
    const { reject, timer } = pending;
    pending = null;
    clearTimeout(timer);
    reject(new Error("connection"));
  }
  child.on("error", abort);
  child.on("exit", abort);
  child.on("disconnect", abort);
  child.on("message", (msg) => {
    if (!pending) return;
    const { resolve: finish, reject, timer } = pending;
    pending = null;
    clearTimeout(timer);
    if (msg?.ok) finish(msg.result);
    else reject(new Error(["pin", "authentication", "sudo", "ssh-expired", "ssh-renewal-unsupported", "ssh-renewal-uncertain"].includes(msg?.error) ? msg.error : "connection"));
  });
  return {
    request(input) {
      if (!child.connected || pending)
        return Promise.reject(new Error("connection"));
      return new Promise((finish, reject) => {
        const timer = setTimeout(
          () => {
            abort();
            child.kill();
          },
          input.action === "renewSshPassword" ? 90_000 : input.action === "install"
            ? maxInstallTime
            : ["removeApply", "protocolRemoveApply"].includes(input.action)
              ? maxRemoveTime
              : input.action === "protocolFilter" && input.repairDns === true
                ? 90000
              : input.action === "protocolApply" ||
                  (["filter", "protocolFilter"].includes(input.action) &&
                    (input.level !== undefined || input.enabled !== undefined))
                ? 5 * 60_000
                : 45000,
        );
        timer.unref();
        pending = { resolve: finish, reject, timer };
        child.send(input, (err) => {
          if (err) abort();
        });
      });
    },
    stop() {
      abort();
      child.kill();
    },
  };
}

function cleanProfile(profile, address, expectedLogin, includeVpnPassword = false) {
  const cert = profile?.remote?.cert;
  if (
    profile?.type !== "ikev2-eap" ||
    profile.remote.addr !== address ||
    profile.remote.id !== address ||
    typeof cert !== "string" ||
    cert.length > 16000 ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(cert) ||
    !validLogin(profile.local?.eap_id) ||
    (expectedLogin && profile.local.eap_id !== expectedLogin) ||
    typeof profile.uuid !== "string" ||
    !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(profile.uuid)
  )
    deny(502, "invalidProfile");
  try {
    if (!new X509Certificate(Buffer.from(cert, "base64")).ca) throw new Error();
  } catch {
    deny(502, "invalidCertificate");
  }
  return {
    uuid: profile.uuid,
    name: "Rookstride VPN · " + profile.local.eap_id,
    type: "ikev2-eap",
    remote: { addr: address, id: address, cert },
    local: { eap_id: profile.local.eap_id, ...(includeVpnPassword && validVpnPassword(profile.local.shared_secret) &&
      { shared_secret: profile.local.shared_secret }) },
    mtu: 1280,
    "split-tunneling": { "block-ipv4": true, "block-ipv6": true },
  };
}

/**
 * Each single-server session owns one worker and one target.
 * @param {Function} [open]
 * @param {typeof publicDestination} [eligibleTarget]
 * @param {{
 *   pairPreflight?: boolean,
 *   pairFactory?: typeof import("./workbench-pair.mjs").createWorkbenchPair,
 *   pairOnly?: boolean,
 *   hostedUbuntu?: ReturnType<typeof import("./hosted-ubuntu.mjs").createHostedUbuntu>,
 *   ubuntuReinstall?: boolean,
 *   ubuntuBootMode?: "BIOS",
 *   openUbuntuRecovery?: (recovery: object) => ReturnType<typeof startWorker>,
 *   allowEcdsa?: boolean,
 *   scopedAdministration?: boolean,
 *   availableMethods?: readonly string[],
 *   onDeploymentVerified?: (event: {id: string, startedAt: number}) => void,
 *   discoverHostKey?: (target: { address: string, sshPort: number }) => Promise<{fingerprint: string, keyType: string}>,
 *   discoveryTarget?: (address: string, target: { address: string, sshPort: number }) => boolean,
 *   pairTarget?: (address: string, target: object) => boolean,
 *   reserveTargets?: (addresses: string[]) => (() => void) | undefined,
 *   betaSession?: boolean,
 *   recordOperationPhase?: (phase: string, elapsedMs: number, outcome: string, kind: string) => void,
 * }} [options]
 */
export function createGatewayService(
  open,
  eligibleTarget = publicDestination,
  {
    pairPreflight = false,
    pairFactory,
    pairOnly = false,
    hostedUbuntu,
    ubuntuReinstall = Boolean(hostedUbuntu),
    ubuntuBootMode,
    openUbuntuRecovery,
    allowEcdsa = pairPreflight || ubuntuReinstall,
    scopedAdministration = false,
    availableMethods = singleMethods,
    onDeploymentVerified,
    discoverHostKey,
    discoveryTarget = eligibleTarget,
    pairTarget = eligibleTarget,
    reserveTargets,
    betaSession = false,
    recordOperationPhase,
  } = {},
) {
  open ??= () => startWorker({ reinstall: ubuntuReinstall });
  const idleMs = betaSession ? 30 * 60_000 : idleTime;
  const attemptLimit = betaSession ? 8 : 5;
  const sessions = new Map();
  let checkingPair = false;
  let checkingHostedUbuntu = false;
  let attempts = [];
  function reserveAttempts(count) {
    const now = Date.now();
    attempts = attempts.filter((time) => now - time < 60000);
    if (attempts.length + count > attemptLimit) deny(429, "tooManyAttempts");
    for (let i = 0; i < count; i++) attempts.push(now);
  }
  // Only metadata survives the initial rejection. One challenge per verified browser.
  let renewal;
  function offerPasswordRenewal(node, role, token) {
    if (!validTerminalPassword(node.password))
      deny(422, "sshRenewalUnsupported");
    const { address, sshPort, fingerprint, keyType, sshUser } = node;
    const challenge = randomBytes(24).toString("base64url");
    renewal = { challenge, token, expires: Date.now() + 5 * 60_000,
      target: { address, sshPort, fingerprint, ...(keyType && { keyType }), ...(sshUser && { sshUser }) } };
    return { state: "passwordExpired", role, challenge };
  }
  const validChallenge = (token, input) => renewal && renewal.expires > Date.now() &&
    renewal.token === token && (!token || pair?.hasSession?.(token)) && renewal.challenge === input?.challenge &&
    renewal.target.address === input?.address;
  const pair = pairFactory?.({
    canReserve: () => !checkingPair && sessions.size === 0,
    validateNode: (node) => (!node.keyType || allowEcdsa) && validSshInput(node, pairTarget),
    deny,
    reserveAttempts,
    onDeploymentVerified,
    reserveTargets,
    ...(betaSession && { betaSession, idleMs, recordOperationPhase, offerPasswordRenewal }),
  });
  function release(record) {
    if (!sessions.delete(record.token)) return;
    clearTimeout(record.timer);
    clearTimeout(record.deployment?.timer);
    clearTimeout(record.ubuntuTimer);
    record.stopUbuntuMonitor?.();
    delete record.ubuntuPassword;
    if (betaSession && record.state === "protocolRunning") record.state = "indeterminate";
    record.deployment?.finish?.();
    record.worker.stop();
    record.releaseTargets?.();
  }
  function expire(record, duration) {
    clearTimeout(record.timer);
    if (betaSession && duration === idleMs && record.busy) {
      record.idlePaused = true;
      record.expiresAt = Infinity;
      return;
    }
    delete record.idlePaused;
    if (betaSession) record.expiresAt = Date.now() + duration;
    record.timer = setTimeout(() => release(record), duration);
    record.timer.unref();
  }
  function status(record) {
    const messageKey = record.failureKey ?? record.state;
    return {
      state: record.state,
      address: record.address,
      os: record.os,
      ...(record.connection && { connection: record.connection }),
      ...(record.method && { method: record.method }),
      ...(record.installedMethods && { installedMethods: record.installedMethods }),
      ...(record.connection && { availableMethods, reviewedIkeReuse: true }),
      ...(betaSession && record.connection && { sideBySideIke: true }),
      ...(record.state === "protocolRunning" && record.installStage && { installStage: record.installStage }),
      ...(record.state === "removed" && record.replacementMethod && {
        replacementMethod: record.replacementMethod,
      }),
      ...(scopedAdministration && record.state === "protocolInstalled" && { scopedAdministration: true }),
      messageKey,
      message: gatewayMessages[messageKey],
    };
  }
  function acceptedUbuntuPlan(record, input) {
    if (!exact(input, ["action", "review", "confirmation"]) ||
        typeof input.review !== "string" || input.confirmation !== ubuntuEraseConfirmation)
      deny(400, "invalidUbuntuReinstall");
    const plan = record.ubuntuPlan;
    if (!plan || plan.review !== input.review || plan.state !== record.state || plan.expires < Date.now())
      deny(409, "ubuntuReviewExpired");
    if (record.busy) deny(409, "operationBusy");
    return plan;
  }
  function noteProtocol(record, report, expected) {
    const ike = report.state === "installed";
    if (
      (ike ? report.method !== "ikev2" : !singleMethods.includes(report.method)) ||
      (expected && report.method !== expected)
    )
      throw new Error("protocol");
    if (
      report.state === "protocolInstalled" &&
      (!Number.isInteger(report.port) ||
        report.port < 1 ||
        report.port > 65535 ||
        report.port === 22 ||
        report.port === record.connection?.sshPort ||
        (record.method === report.method && record.protocolPort && record.protocolPort !== report.port))
    )
      throw new Error("port");
    if (report.installedMethods !== undefined) {
      const methods = report.installedMethods;
      if (!Array.isArray(methods) || methods.length > installedMethods.length ||
          new Set(methods).size !== methods.length || !methods.every((method) => installedMethods.includes(method)) ||
          ((ike || report.state === "protocolInstalled") && !methods.includes(report.method)))
        throw new Error("inventory");
      record.installedMethods = methods;
    }
    record.method = report.method;
    if (report.state === "protocolRunning" && Number.isInteger(report.installStage) &&
        report.installStage >= 1 && report.installStage <= 6)
      record.installStage = Math.max(record.installStage ?? 1, report.installStage);
    else if (report.state !== "protocolRunning") delete record.installStage;
    if (report.state === "protocolInstalled") record.protocolPort = report.port;
    if (ike) delete record.protocolPort;
  }

  function deploymentEvent() {
    if (onDeploymentVerified || betaSession)
      return { id: randomBytes(16).toString("hex"), startedAt: Date.now() };
  }

  function noteVerifiedDeployment(event) {
    if (!event) return;
    try {
      onDeploymentVerified?.(event);
    } catch {
      // A metrics outage does not change the verified VPN result.
    }
  }

  function trackOperation(record, action, pending, summarize = () => status(record)) {
    if (!betaSession) return;
    const operation = { action, active: true };
    operation.done = pending.finally(() => { operation.active = false; }).then(summarize);
    // The work is independent of any particular HTTP response.
    void operation.done.catch(() => {});
    record.operation = operation;
  }

  function finishVerifiedProtocol(record) {
    const deployment = record.deployment;
    if (record.state !== "protocolInstalled" && deployment?.previousProtocol) {
      const knownFailure = record.state === "protocolFailed";
      Object.assign(record, deployment.previousProtocol);
      record.failureKey = knownFailure ? "additionalProtocolFailed" : "additionalProtocolUnknown";
      delete record.installStage;
    }
    delete record.deployment;
    deployment?.finish?.();
  }

  function noteVerification(started, outcome, kind) {
    try {
      recordOperationPhase?.("verification", Math.max(0, Date.now() - started), outcome, kind);
    } catch {
      // Verification remains authoritative when diagnostics are unavailable.
    }
  }

  function observeVerifiedProtocol(record) {
    const deployment = record.deployment;
    if (deployment.currentCheck) return deployment.currentCheck;
    clearTimeout(deployment.timer);
    if (Date.now() >= deployment.startedAt + maxInstallTime) {
      record.state = "indeterminate";
      finishVerifiedProtocol(record);
      expire(record, idleMs);
      return status(record);
    }
    deployment.currentCheck = (async () => {
      const started = Date.now();
      record.busy = true;
      try {
        const report = await Promise.resolve().then(() => record.worker.request({
          action: "protocolStatus",
          ...((record.installedMethods || deployment.previousProtocol) && { method: record.method }),
        }));
        if (!sessions.has(record.token)) return status(record);
        if (protocolStates.includes(report.state) && report.job !== deployment.job) {
          record.state = "indeterminate";
          finishVerifiedProtocol(record);
          noteVerification(started, "failed", "single");
          return status(record);
        }
        if (protocolStates.includes(report.state)) {
          noteProtocol(record, report, record.method);
          record.state = report.state;
          if (report.state !== "protocolRunning") {
            finishVerifiedProtocol(record);
            noteVerification(started, report.state === "protocolInstalled" ? "completed" : "failed", "single");
          }
          if (report.state === "protocolInstalled") noteVerifiedDeployment(deployment.event);
        }
      } catch {
        // Transient status errors leave the original job pending until its deadline.
      } finally {
        record.busy = false;
        deployment.currentCheck = undefined;
        if (sessions.has(record.token)) {
          if (record.deployment) scheduleVerifiedProtocolCheck(record);
          else expire(record, idleMs);
        }
      }
      return status(record);
    })();
    return deployment.currentCheck;
  }

  function scheduleVerifiedProtocolCheck(record) {
    record.deployment.timer = setTimeout(() => observeVerifiedProtocol(record), 10000);
    record.deployment.timer.unref();
  }

  function watchProtocol(record, action, job, event, previousProtocol) {
    const completion = betaSession ? Promise.withResolvers() : undefined;
    record.deployment = { startedAt: event?.startedAt ?? Date.now(), event, job, previousProtocol, finish: completion?.resolve };
    if (completion) trackOperation(record, action, completion.promise);
    expire(record, maxInstallTime + 60000);
    scheduleVerifiedProtocolCheck(record);
  }

  function session(token) {
    const record = lookup(token);
    if (!record || record.state === "connecting") deny(401, "sessionEnded");
    return record;
  }

  function lookup(token) {
    const record = sessions.get(token);
    if (betaSession && record?.expiresAt <= Date.now()) {
      release(record);
      return;
    }
    return record;
  }

  async function checkUbuntuRecovery(input, automatic = false) {
    const recovery = readUbuntuRecovery(input.recovery);
    if (
      !exact(input, ["action", "recovery", "password"]) ||
      !recovery ||
      !validSshInput(
        { ...recovery.server, password: input.password },
        // Hosted requests must match the stored admission below.
        hostedUbuntu ? () => true : eligibleTarget,
      )
    )
      deny(400, "invalidUbuntuReinstall");
    if (hostedUbuntu) {
      const { pending, last } = hostedUbuntu.load();
      if (!matchesUbuntuJob(pending, recovery)) {
        if (!pending && matchesUbuntuJob(last?.job, recovery))
          return ubuntuResult(recovery, last.state);
        deny(409, "ubuntuRecoveryChanged");
      }
    }
    if ((hostedUbuntu || betaSession) && checkingHostedUbuntu)
      deny(409, "operationBusy");
    if (!automatic) reserveAttempts(1);
    if (hostedUbuntu || betaSession) checkingHostedUbuntu = true;
    let worker;
    try {
      worker = openUbuntuRecovery ? openUbuntuRecovery(recovery) : open();
      const report = await worker.request({
        ...recovery,
        action: "ubuntuResume",
        password: input.password,
      });
      if (!["complete", "preparing", "rebooting", "waiting", "failed", "cancelled", "expired", "unverified", "keyMismatch"].includes(report?.state))
        throw new Error("reinstall");
      const closed = hostedUbuntu
        ? hostedUbuntu.finish(recovery, report)
        : ["complete", "failed", "cancelled", "expired"].includes(report.state);
      if (closed) {
        for (const active of sessions.values()) {
          if (active.address !== recovery.server.address || active.ubuntuJob !== recovery.job)
            continue;
          if (!betaSession) release(active);
          else {
            active.ubuntuResult = ubuntuResult(recovery, report.state);
            active.worker.stop();
            expire(active, idleMs);
          }
        }
      }
      const state = hostedUbuntu && !closed && report.state === "failed"
        ? "providerRecovery"
        : report.state;
      return ubuntuResult(recovery, state);
    } catch {
      deny(502, "ubuntuStatusUnavailable");
    } finally {
      worker?.stop();
      checkingHostedUbuntu = false;
    }
  }

  function ubuntuResult(recovery, state) {
    return {
      state,
      ...(state === "complete" && {
        server: replacementServer(recovery),
        ubuntu: recovery.ubuntu,
      }),
    };
  }

  function monitorUbuntuRecovery(record, recovery, password) {
    const deadline = Date.now() + maxReinstallTime;
    return new Promise((resolve) => {
      const finish = (result) => {
        clearTimeout(record.ubuntuTimer);
        delete record.stopUbuntuMonitor;
        resolve(result);
      };
      record.stopUbuntuMonitor = () => finish(ubuntuResult(recovery, "unverified"));
      const check = async () => {
        if (record.ubuntuResult) {
          finish(record.ubuntuResult);
          return;
        }
        if (!sessions.has(record.token) || Date.now() >= deadline) {
          finish(ubuntuResult(recovery, "unverified"));
          return;
        }
        try {
          const started = Date.now();
          const result = await checkUbuntuRecovery({ action: "ubuntuResume", recovery, password }, true);
          if (record.ubuntuResult || result.state === "keyMismatch") {
            noteVerification(started, result.state === "complete" ? "completed" : "failed", "management");
            finish(result);
            return;
          }
        } catch {
          // Only check the pinned original and planned replacement identities.
        }
        if (record.stopUbuntuMonitor) schedule();
      };
      const schedule = () => {
        record.ubuntuTimer = setTimeout(check, 15_000);
        record.ubuntuTimer.unref();
      };
      schedule();
    });
  }

  async function inspectPairNode(node) {
    let worker;
    try {
      worker = open();
      const details = await worker.request({
        action: "inspectPairNode",
        ...node,
      });
      if (details?.state === "unsupported") return { state: "unsupported" };
      if (
        !["ready", "occupied"].includes(details?.state) ||
        !supportedReleases.includes(details.os) ||
        !/^[0-9a-f]{64}$/.test(details.machine)
      )
        return { state: "unavailable" };
      return { state: details.state, os: details.os, machine: details.machine };
    } catch (err) {
      return {
        state: err.message === "pin" ? "identityMismatch" : "unavailable",
      };
    } finally {
      worker?.stop();
    }
  }
  const api = {
    assistantMaintenanceHost(token) {
      const record = lookup(token);
      if (!betaSession || !ubuntuReinstall || !record?.connection || record.connection.sshUser) return;
      return { identity: record.assistantHost ??= Symbol(), server: record.connection, state: record.state };
    },
    assistantMaintenancePlan(token, kind, review) {
      if (!betaSession || typeof review !== "string") return;
      if (kind === "pair") return pair?.assistantRemovalPlan?.(token, review);
      const record = lookup(token);
      const plan = kind === "ubuntu" ? record?.ubuntuPlan : kind === "remove" ? record?.removalPlan : undefined;
      if (!plan || record.busy || !record.connection || record.state !== plan.state || plan.review !== review ||
          Date.now() >= plan.expires) return;
      if (kind === "ubuntu" && (!ubuntuReinstall || record.connection.sshUser || !record.ubuntuPassword)) return;
      const summary = kind === "ubuntu" ? { ubuntu: plan.recovery.ubuntu, diskBytes: plan.diskBytes, boot: plan.boot } :
        { method: record.method ?? "ikev2", ...(record.installedMethods && { remainingProtocols: record.installedMethods.length - 1 }),
          ...(plan.replacementMethod && { nextMethod: plan.replacementMethod }) };
      return { identity: plan.assistantIdentity ??= Symbol(), summary };
    },
    assistantAdministrationPlan(token, review) {
      const record = lookup(token);
      const plan = record?.administrationReview;
      if (!scopedAdministration || !record || record.state !== "protocolInstalled" || !plan ||
          plan.method !== record.method || plan.review !== review || Date.now() >= plan.expires) return;
      return { kind: plan.kind === "issue" ? "issue" : plan.role ? "changeRole" : "revoke",
        subject: plan.kind === "issue" ? "invitation" : plan.kind, ...(plan.role && { role: plan.role }), expires: plan.expires };
    },
    assistantSetupPlan(token, review) {
      if (!betaSession || typeof review !== "string") return;
      const record = lookup(token);
      if (!record) return pair?.assistantSetupPlan?.(token, review);
      if (!["ready", "removed"].includes(record.state) || record.busy || !record.connection || Date.now() >= record.setupReviewUntil) return;
      const plan = record.protocolPlan?.review === review ? record.protocolPlan : record.ikeReview;
      if (plan?.review !== review || plan.additional || plan.expires <= Date.now()) return;
      return { mode: "single", method: plan.method ?? "ikev2", login: plan.login,
        port: plan.port ?? 500, expires: Math.min(plan.expires, record.setupReviewUntil) };
    },
    assistantPairIdentity(token) {
      return pair?.assistantPairIdentity?.(token);
    },
    assistantPairReplacement(token, review) {
      return pair?.assistantPairReplacement?.(token, review);
    },
    assistantPairProtocols(token) {
      return pair?.assistantPairProtocols?.(token);
    },
    assistantPairProfileSource(token) {
      return pair?.assistantPairProfileSource?.(token);
    },
    assistantPairRebuild(token, operation) {
      return pair?.assistantPairRebuild?.(token, operation);
    },
    requestLimit(token, action) {
      return pair?.requestLimit(token, action) ?? 2048;
    },
    get(token) {
      return status(session(token));
    },
    async post(input, token, expectedMethod) {
      if (input?.action === "discoverHostKey" && discoverHostKey) {
        if (token || !exact(input, ["action", "address", "sshPort"]) ||
            !validSshPort(input.sshPort) || !discoveryTarget(input.address, input))
          deny(400, "invalidServerDetails");
        reserveAttempts(1);
        const releaseTargets = reserveTargets?.([input.address]);
        if (reserveTargets && !releaseTargets) deny(409, "targetInUse");
        try {
          const result = await discoverHostKey({ address: input.address, sshPort: input.sshPort });
          if (!validFingerprint(result?.fingerprint) ||
              !["ssh-ed25519", "ecdsa-sha2-nistp256"].includes(result.keyType))
            throw new Error("identity");
          return { fingerprint: result.fingerprint, keyType: result.keyType };
        } catch {
          deny(422, "hostKeyUnavailable");
        } finally {
          releaseTargets?.();
        }
      }
      if (betaSession && input?.action === "renewSshPassword") {
        if (!exact(input, ["action", "address", "challenge", "password", "replacement", "confirmed"]) ||
            input.confirmed !== true || !validSshRenewal(input.password, input.replacement)) deny(400, "sshRenewalInvalid");
        if (!validChallenge(token, input)) deny(409, "sshRenewalStale");
        const target = renewal.target;
        renewal = undefined;
        const release = reserveTargets?.([target.address]);
        if (reserveTargets && !release) deny(409, "targetInUse");
        let worker;
        try {
          worker = open(target);
          const result = await worker.request({ action: input.action, ...target, password: input.password,
            replacement: input.replacement, confirmed: true });
          if (result?.state !== "passwordVerified") deny(502, "sshRenewalUncertain");
          return { state: "passwordVerified" };
        } catch (error) {
          if (isGatewayError(error)) throw error;
          if (error.message === "pin") deny(409, "identityMismatch");
          if (error.message === "authentication") deny(422, "sshAuthenticationRejected");
          if (["ssh-expired", "ssh-renewal-unsupported"].includes(error.message)) deny(422, "sshRenewalUnsupported");
          deny(502, "sshRenewalUncertain");
        } finally {
          worker?.stop();
          release?.();
        }
      }
      if (pair?.handles(input?.action))
        return pair.post(input, token);
      if (pairOnly) deny(400, "unknownAction");
      if (input?.action === "ubuntuRecovery" && (hostedUbuntu || betaSession && ubuntuReinstall)) {
        if (!exact(input, ["action"])) deny(400, "invalidUbuntuReinstall");
        if (betaSession && token) {
          const record = session(token);
          if (record.ubuntuResult)
            return { recovery: null, server: record.ubuntuResult.server ?? null, result: record.ubuntuResult };
          if (record.ubuntuJob) return { recovery: record.ubuntuRecovery, server: null };
        }
        if (!hostedUbuntu) return { recovery: null, server: null };
        const { current, pending } = hostedUbuntu.load();
        return { recovery: pending, server: current.version === 2 ? current : null };
      }
      if (input?.action === "ubuntuResume" && ubuntuReinstall) {
        if (betaSession && !hostedUbuntu && (token || !openUbuntuRecovery)) {
          if (!exact(input, ["action", "recovery", "password"])) deny(400, "invalidUbuntuReinstall");
          const record = session(token);
          if (!matchesUbuntuJob(record.ubuntuRecovery, input.recovery))
            deny(409, "ubuntuRecoveryChanged");
          if (record.ubuntuResult) return record.ubuntuResult;
          if (record.operation?.active) return { state: "waiting" };
        }
        return checkUbuntuRecovery(input);
      }
      if (input?.action === "inspectPair" && pairPreflight) {
        const fields = ["address", "sshPort", "fingerprint", "password"];
        if (
          !exact(input, ["action", "entry", "exit"]) ||
          ![input.entry, input.exit].every(
            (node) => {
              const ecdsa = allowEcdsa && node?.keyType === "ecdsa-sha2-nistp256";
              return (
                exact(node, [...fields, ...(ecdsa ? ["keyType"] : []), ...(node?.sshUser !== undefined ? ["sshUser"] : [])]) &&
                validSshInput(node, eligibleTarget)
              );
            },
          )
        )
          deny(400, "invalidServerDetails");
        if (input.entry.address === input.exit.address)
          deny(400, "pairRequiresTwoServers");
        if (checkingPair || pair?.active() || sessions.size !== 0)
          deny(409, "pairInspectionBusy");
        reserveAttempts(2);
        checkingPair = true;
        try {
          const [entry, exit] = await Promise.all([
            inspectPairNode(input.entry),
            inspectPairNode(input.exit),
          ]);
          if (entry.machine && entry.machine === exit.machine)
            deny(409, "pairRequiresTwoServers");
          return {
            entry: { state: entry.state, os: entry.os },
            exit: { state: exit.state, os: exit.os },
          };
        } finally {
          checkingPair = false;
        }
      }
      if (input?.action === "inspect") {
        if (hostedUbuntu?.load().pending) deny(409, "ubuntuReinstalling");
        const fields = ["action", "address", "sshPort", "fingerprint", "password"];
        const ecdsa = allowEcdsa && input.keyType === "ecdsa-sha2-nistp256";
        const detectPair = betaSession && pair?.handles("pairAdopt") && input.detectPair === true;
        if (
          !exact(input, [...fields, ...(ecdsa ? ["keyType"] : []), ...(detectPair ? ["detectPair"] : []),
            ...(input.sshUser !== undefined ? ["sshUser"] : [])]) ||
          !validSshInput(input, eligibleTarget)
        )
          deny(400, "invalidServerDetails");
        if (sessions.has(token)) deny(409, "sessionAlreadyOpen");
        if (
          [...sessions.values()].some(
            (record) => record.address === input.address,
          )
        )
          deny(409, "targetInUse");
        if (checkingPair || pair?.active() || sessions.size >= 2)
          deny(409, "sessionLimitReached");
        reserveAttempts(1);
        const releaseTargets = reserveTargets?.([input.address]);
        if (reserveTargets && !releaseTargets) deny(409, "targetInUse");
        let worker;
        try {
          worker = open(input);
        } catch (error) {
          releaseTargets?.();
          throw error;
        }
        const record = {
          token: randomBytes(32).toString("base64url"),
          address: input.address,
          state: "connecting",
          os: undefined,
          worker,
          releaseTargets,
          busy: false,
        };
        sessions.set(record.token, record);
        expire(record, 50000);
        try {
          const result = await record.worker.request(input);
          const connection = {
            version: ecdsa ? 2 : 1,
            address: input.address,
            sshPort: input.sshPort,
            fingerprint: input.fingerprint,
            ...(ecdsa && { keyType: input.keyType }),
            ...(input.sshUser && input.sshUser !== "root" && { sshUser: input.sshUser }),
          };
          if (result.state === "pairDetected" && detectPair) {
            if (!exact(result, ["state", "role", "peerAddress"]) || !["entry", "exit"].includes(result.role) ||
                input.address === result.peerAddress || !eligibleTarget(result.peerAddress, { address: result.peerAddress, sshPort: input.sshPort }))
              throw new Error("pair identity");
            release(record);
            return { ...result, connection };
          }
          if (
            ![
              "ready",
              "installed",
              "removed",
              "occupied",
              "unsupported",
              ...protocolStates,
            ].includes(result.state)
          )
            throw new Error("inspect");
          record.state = result.state;
          if (protocolStates.includes(result.state) || result.state === "installed" && result.method !== undefined)
            noteProtocol(record, result);
          if (supportedReleases.includes(result.os)) record.os = result.os;
          if (
            ["ready", "installed", "removed", ...protocolStates].includes(
              result.state,
            ) || (ubuntuReinstall && result.state === "occupied")
          ) {
            record.connection = connection;
            if (betaSession && ["ready", "removed"].includes(record.state))
              record.setupReviewUntil = Date.now() + setupReviewTime;
            if (betaSession && ubuntuReinstall && (input.sshUser ?? "root") === "root" &&
                !/[\x00\r\n]/.test(input.password))
              record.ubuntuPassword = input.password;
            if (betaSession && result.state === "protocolRunning") {
              if (/^[a-f0-9]{32}$/.test(result.job ?? "")) watchProtocol(record, "inspect", result.job);
              else {
                record.state = "indeterminate";
                expire(record, idleMs);
              }
            } else expire(record, idleMs);
            return { ...status(record), session: record.token };
          }
          release(record);
          return status(record);
        } catch (error) {
          release(record);
          if (betaSession && error.message === "ssh-expired") return offerPasswordRenewal(input, "single");
          deny(
            422,
            error.message === "pin"
              ? "identityMismatch"
              : betaSession && error.message === "authentication"
                ? "sshAuthenticationRejected"
                : error.message === "sudo" ? "sshSudoRequired" : "inspectionUnavailable",
          );
        }
      }
      const record = session(token);
      if (expectedMethod !== undefined &&
          (!["installed", "protocolInstalled"].includes(record.state) ||
            (record.method ?? "ikev2") !== expectedMethod))
        deny(409, "verifiedSessionRequired");
      if (ubuntuReinstall && input?.action === "ubuntuReview") {
        if (record.connection?.sshUser || betaSession && !record.ubuntuPassword) deny(409, "ubuntuRootLoginRequired");
        if (!exact(input, ["action", "ubuntu"]) || !ubuntuVersions.includes(input.ubuntu))
          deny(400, "invalidUbuntuReinstall");
        if (record.busy || !["ready", "installed", "removed", "protocolInstalled", "occupied"].includes(record.state))
          deny(409, "verifiedSessionRequired");
        delete record.ubuntuPlan;
        record.busy = true;
        expire(record, idleMs);
        try {
          if (ubuntuBootMode) {
            const target = await record.worker.request({ action: "ubuntuCheck" });
            if (target?.eligible !== true) deny(422, "ubuntuReviewUnavailable");
            if (target.boot !== ubuntuBootMode) deny(422, "ubuntuBootNotEnabled");
          }
          const result = await record.worker.request(input);
          const recovery = readUbuntuRecovery({
            job: result.job,
            ubuntu: result.ubuntu,
            fingerprint: result.fingerprint,
            server: record.connection,
          });
          if (
            !recovery || recovery.ubuntu !== input.ubuntu ||
            !/^[a-f0-9]{64}$/.test(result.token ?? "") ||
            !Number.isSafeInteger(result.diskBytes) || result.diskBytes < 6 * 1024 ** 3 ||
            (ubuntuBootMode ? result.boot !== ubuntuBootMode : !["EFI", "BIOS"].includes(result.boot))
          )
            throw new Error("reinstall");
          const review = randomBytes(24).toString("base64url");
          record.ubuntuPlan = {
            review,
            diskBytes: result.diskBytes, boot: result.boot,
            token: result.token,
            recovery,
            state: record.state,
            expires: Date.now() + 5 * 60_000,
          };
          return { review, recovery, diskBytes: result.diskBytes, boot: result.boot };
        } catch (error) {
          if (isGatewayError(error)) throw error;
          deny(422, "ubuntuReviewUnavailable");
        } finally {
          record.busy = false;
        }
      }
      if (ubuntuReinstall && input?.action === "ubuntuApply") {
        if (
          !exact(input, ["action", "review", "confirmation"]) ||
          typeof input.review !== "string" || input.confirmation !== ubuntuEraseConfirmation
        )
          deny(400, "invalidUbuntuReinstall");
        if (record.ubuntuJob) return status(record);
        const plan = acceptedUbuntuPlan(record, input);
        hostedUbuntu?.begin(plan.recovery);
        delete record.ubuntuPlan;
        record.ubuntuJob = plan.recovery.job;
        if (betaSession) record.ubuntuRecovery = plan.recovery;
        record.state = "ubuntuReinstalling";
        expire(record, maxReinstallTime);
        // Lost replies only trigger read-only recovery from the recorded job.
        const apply = record.worker.request({
          action: "ubuntuApply",
          job: plan.recovery.job,
          fingerprint: plan.recovery.fingerprint,
          token: plan.token,
          confirmation: input.confirmation,
        }).catch(() => {});
        if (betaSession && record.ubuntuPassword) {
          const password = record.ubuntuPassword;
          delete record.ubuntuPassword;
          const pending = apply.then(() => monitorUbuntuRecovery(record, plan.recovery, password));
          trackOperation(record, "ubuntuApply", pending, (result) => result);
        }
        return status(record);
      }
      if (record.state === "ubuntuReinstalling" && !(record.ubuntuResult && exact(input, ["action"]) && input.action === "close"))
        deny(409, "ubuntuReinstalling");
      if (scopedAdministration && ["administrationAudit", "administrationInviteReview", "administrationInviteApply"].includes(input?.action)) {
        if (record.busy || record.state !== "protocolInstalled") deny(409, "verifiedSessionRequired");
        record.busy = true;
        expire(record, idleMs);
        try {
          if (input.action === "administrationAudit") {
            if (!exact(input, ["action"])) deny(400, "invalidMaintenanceDetails");
            return cleanAdministrationAudit(await record.worker.request({ action: input.action, method: record.method }));
          }
          if (input.action === "administrationInviteReview") {
            delete record.administrationReview;
            if (!exact(input, ["action", "name", "role", "revision"]) || !validInvitationName(input.name) ||
                !validAdministrationRole(input.role) || !validAdministrationRevision(input.revision)) deny(400, "invalidMaintenanceDetails");
            if (record.administrationInventory?.revision !== input.revision) deny(409, "administratorReviewRequired");
            const binding = await record.worker.request({ action: "administrationInviteBinding", method: record.method });
            if (!validInvitationBinding(binding) || binding.revision !== input.revision) deny(409, "administratorReviewRequired");
            const review = randomBytes(24).toString("base64url");
            record.administrationReview = { kind: "issue", method: record.method, review, name: input.name,
              role: input.role, binding, expires: Date.now() + 120_000 };
            return { review };
          }
          if (!exact(input, ["action", "review", "confirmed"]) || typeof input.review !== "string" || input.confirmed !== true)
            deny(400, "invalidMaintenanceDetails");
          const plan = record.administrationReview;
          if (plan?.kind !== "issue" || plan.method !== record.method || plan.review !== input.review || Date.now() >= plan.expires)
            deny(409, "administratorReviewRequired");
          delete record.administrationReview;
          delete record.administrationInventory;
          const result = await record.worker.request({ action: "administrationIssue", method: plan.method,
            name: plan.name, role: plan.role, binding: plan.binding });
          if (validIssuedInvitation(result, record.connection, plan.role, plan.binding)) return result;
          if (exact(result, ["state"]) && result.state === "conflict") deny(409, "administratorReviewRequired");
          deny(502, "administratorInvitationUnknown");
        } catch (error) {
          if (isGatewayError(error)) throw error;
          if (input.action === "administrationInviteApply") deny(502, "administratorInvitationUnknown");
          return { state: "unavailable" };
        } finally {
          record.busy = false;
        }
      }
      if (scopedAdministration && input?.action === "administrationInventory") {
        if (!exact(input, ["action"])) deny(400, "invalidMaintenanceDetails");
        if (record.busy || record.state !== "protocolInstalled")
          deny(409, "verifiedSessionRequired");
        delete record.administrationInventory;
        delete record.administrationReview;
        record.busy = true;
        expire(record, idleMs);
        try {
          const inventory = cleanAdministrationInventory(await record.worker.request({
            action: input.action, method: record.method,
          }));
          if (inventory.state === "enabled") record.administrationInventory = inventory;
          return inventory;
        } catch {
          return { state: "unavailable" };
        } finally {
          record.busy = false;
        }
      }
      if (scopedAdministration && ["administrationRevokeReview", "administrationRoleReview"].includes(input?.action)) {
        const roleChange = input.action === "administrationRoleReview";
        const fields = ["action", "kind", "id", "revision", ...(roleChange ? ["role"] : [])];
        if (!exact(input, fields) ||
            !validAdministrationSubject(input.kind, input.id) ||
            !validAdministrationRevision(input.revision) ||
            (roleChange && (input.kind !== "device" || !validAdministrationRole(input.role))))
          deny(400, "invalidMaintenanceDetails");
        if (record.busy || record.state !== "protocolInstalled")
          deny(409, "verifiedSessionRequired");
        delete record.administrationReview;
        const inventory = record.administrationInventory;
        const subject = inventory?.entries.find((entry) => entry.kind === input.kind && entry.id === input.id);
        if (!subject || inventory.revision !== input.revision || (roleChange && input.role === subject.role))
          deny(409, "administratorReviewRequired");
        const review = randomBytes(24).toString("base64url");
        record.administrationReview = {
          review, kind: subject.kind, id: subject.id, revision: inventory.revision,
          method: record.method, expires: Date.now() + 120_000,
          ...(roleChange && { role: input.role }),
        };
        expire(record, idleMs);
        return { review };
      }
      if (scopedAdministration && ["administrationRevokeApply", "administrationRoleApply"].includes(input?.action)) {
        const roleChange = input.action === "administrationRoleApply";
        if (!exact(input, ["action", "review", "confirmed"]) ||
            typeof input.review !== "string" || !/^[A-Za-z0-9_-]{32}$/.test(input.review) ||
            input.confirmed !== true) deny(400, "invalidMaintenanceDetails");
        if (record.busy || record.state !== "protocolInstalled")
          deny(409, "verifiedSessionRequired");
        const plan = record.administrationReview;
        if (!plan || plan.kind === "issue" || plan.review !== input.review || plan.method !== record.method || Boolean(plan.role) !== roleChange ||
            Date.now() >= plan.expires) deny(409, "administratorReviewRequired");
        delete record.administrationReview;
        delete record.administrationInventory;
        record.busy = true;
        expire(record, idleMs);
        try {
          const result = await record.worker.request({
            action: roleChange ? "administrationRole" : "administrationRevoke",
            method: plan.method, kind: plan.kind, id: plan.id, revision: plan.revision,
            ...(roleChange && { role: plan.role }),
          });
          if (exact(result, ["state"]) && result.state === (roleChange ? "updated" : "revoked")) return result;
          if (exact(result, ["state"]) && result.state === "conflict")
            deny(409, "administratorReviewRequired");
        } catch (error) {
          if (isGatewayError(error)) throw error;
        } finally {
          record.busy = false;
        }
        deny(502, "administratorRevocationUnknown");
      }
      if (input?.action === "administrationStatus" && scopedAdministration) {
        if (!exact(input, ["action"])) deny(400, "invalidMaintenanceDetails");
        if (record.busy || record.state !== "protocolInstalled")
          deny(409, "verifiedSessionRequired");
        record.busy = true;
        expire(record, idleMs);
        try {
          return cleanScopedAdministration(await record.worker.request({
            action: input.action,
            method: record.method,
          }));
        } catch {
          return { state: "unavailable" };
        } finally {
          record.busy = false;
        }
      }
      if (input?.action === "protocolReview" && input.method === "ikev2") {
        const additional = input.additional === true;
        if (!exact(input, additional ? ["action", "method", "login", "additional"] : ["action", "method", "login"]) || !validLogin(input.login))
          deny(400, "invalidInstallDetails");
        if (record.busy || (additional ? record.state !== "protocolInstalled" :
            record.state !== "removed" && !(betaSession && record.state === "ready")) ||
            (additional && (!betaSession || record.installedMethods?.includes("ikev2"))))
          deny(409, "verifiedSessionRequired");
        if (betaSession && !additional && Date.now() >= record.setupReviewUntil)
          deny(409, "setupReviewExpired");
        delete record.protocolPlan;
        delete record.ikeReview;
        if (additional) {
          record.busy = true;
          expire(record, idleMs);
          try {
            const result = await record.worker.request({ action: "ikeCoexistReview" });
            if (result?.eligible !== true) deny(409, "ikeCoexistUnavailable");
          } finally {
            record.busy = false;
          }
        }
        const review = randomBytes(24).toString("base64url");
        record.ikeReview = { review, login: input.login, additional, expires: Date.now() + setupReviewTime };
        return { review, port: 500 };
      }
      if (input?.action === "install") {
        const fields = ["action", "confirmed", "login", "vpnPassword"];
        if (
          (!exact(input, fields) && !exact(input, [...fields, "review"])) ||
          input.confirmed !== true ||
          !validLogin(input.login) ||
          !validVpnPassword(input.vpnPassword)
        )
          deny(400, "invalidInstallDetails");
        // A retried approval can only observe this session's original attempt.
        const plan = record.ikeReview;
        const additional = betaSession && record.state === "protocolInstalled" && plan?.additional === true;
        // A queued agent request presents one exact review. An invalidated
        // review must fail its receipt even when another protocol is installed.
        if (expectedMethod !== undefined && Object.hasOwn(input, "review") &&
            (!plan || plan.review !== input.review)) deny(409, "protocolReviewRequired");
        if (!additional && !["ready", "removed"].includes(record.state)) return status(record);
        if (betaSession && !additional && Date.now() >= record.setupReviewUntil) deny(409, "setupReviewExpired");
        if (record.busy) deny(409, "operationBusy");
        if (record.state === "removed" || additional || betaSession && record.state === "ready" && Object.hasOwn(input, "review")) {
          if (!plan || plan.review !== input.review || plan.login !== input.login || Date.now() >= plan.expires)
            deny(409, "protocolReviewRequired");
        } else if (Object.hasOwn(input, "review")) deny(409, "protocolReviewRequired");
        delete record.ikeReview;
        delete record.protocolPlan;
        delete record.removalPlan;
        const previous = additional ? {
          state: record.state, method: record.method, protocolPort: record.protocolPort,
          installedMethods: record.installedMethods,
        } : undefined;
        function reportIkeFailure(known) {
          if (!previous) {
            record.state = "indeterminate";
            return;
          }
          Object.assign(record, previous);
          record.failureKey = known ? "additionalProtocolFailed" : "additionalProtocolUnknown";
        }
        delete record.failureKey;
        record.state = "running";
        const event = deploymentEvent();
        expire(record, maxInstallTime + 60000);
        const pending = record.worker
          .request({
            action: "install",
            login: input.login,
            vpnPassword: input.vpnPassword,
            ...(additional && { additional: true }),
          })
          .then(
            (result) => {
              if (previous) {
                if (result?.state !== "installed") {
                  reportIkeFailure(["occupied", "failed", "unsupported"].includes(result?.state));
                  return;
                }
                try {
                  const existing = previous.installedMethods ?? [previous.method];
                  if (!Array.isArray(result.installedMethods) || result.installedMethods.length !== existing.length + 1 ||
                      !existing.every((method) => result.installedMethods.includes(method))) throw new Error("inventory");
                  noteProtocol(record, result, "ikev2");
                } catch {
                  reportIkeFailure(false);
                  return;
                }
                record.state = "installed";
                noteVerifiedDeployment(event);
                return;
              }
              record.state = [
                "installed",
                "occupied",
                "unsupported",
                "failed",
              ].includes(result?.state)
                ? result.state
                : "indeterminate";
              if (record.state === "failed")
                record.failureKey = failedStages.get(result.stage);
              if (record.state === "installed") noteVerifiedDeployment(event);
            },
            () => reportIkeFailure(false),
          )
          .finally(() => {
            if (sessions.has(record.token)) expire(record, idleMs);
          });
        trackOperation(record, "install", pending);
        return status(record);
      }
      if (exact(input, ["action"]) && input.action === "close") {
        if (record.busy || record.deployment || ["running", "removing"].includes(record.state))
          deny(409, "operationBusy");
        release(record);
        return { state: "closed" };
      }
      if (
        typeof input?.action === "string" &&
        input.action.startsWith("protocol") &&
        !["protocolFilter", "protocolUsage"].includes(input.action)
      ) {
        const action = input.action;
        const review = action === "protocolReview";
        const apply = action === "protocolApply";
        const poll = action === "protocolStatus";
        const select = action === "protocolSelect";
        const additional = review ? input.additional === true : apply && record.protocolPlan?.additional;
        const inputFields = {
          protocolReview: ["action", "login", "method"],
          protocolApply: ["action", "review", "confirmed"],
          protocolStatus: ["action"],
          protocolSelect: ["action", "method"],
          protocolUsers: ["action"],
          protocolProfile: ["action", "login"],
          protocolGrant: ["action", "login", "revision"],
          protocolEditLabel: ["action", "login", "revision", "field", "value", "confirmed"],
          protocolRevoke: ["action", "login", "revision", "confirmed"],
        };
        if (
          !Object.hasOwn(inputFields, action) ||
          (!exact(input, review && additional ? [...inputFields[action], "additional"] : inputFields[action]) &&
            !(review && exact(input, ["action", "login"]))) ||
          (review && !availableMethods.includes(input.method ?? "xray")) ||
          (Object.hasOwn(input, "login") && !validProtocolLogin(input.login)) ||
          (Object.hasOwn(input, "confirmed") && input.confirmed !== true) ||
          (action === "protocolEditLabel" && !validAccountLabel(input.field, input.value)) ||
          (Object.hasOwn(input, "revision") &&
            (typeof input.revision !== "string" ||
              !/^[a-f0-9]{64}$/.test(input.revision))) ||
          (apply && typeof input.review !== "string")
        )
          deny(400, "invalidMaintenanceDetails");
        if (apply && record.appliedProtocol === input.review)
          return status(record);
        if (poll && betaSession) return status(record);
        if (poll && record.deployment) return observeVerifiedProtocol(record);
        const states =
          review || apply
            ? additional ? betaSession ? ["installed", "protocolInstalled"] : ["protocolInstalled"] : ["ready", "removed"]
            : poll
              ? protocolStates
              : select ? ["protocolInstalled", "installed"] : ["protocolInstalled"];
        if (record.busy || !states.includes(record.state) ||
            (select && !record.installedMethods?.includes(input.method)) ||
            (review && additional && (record.state === "protocolInstalled" && !record.installedMethods?.length ||
              record.installedMethods?.includes(input.method))))
          deny(409, "verifiedSessionRequired");
        const planned = record.protocolPlan;
        if (
          apply &&
          (planned?.review !== input.review || Date.now() >= planned.expires)
        )
          deny(409, "protocolReviewRequired");
        if (review || apply || select) {
          delete record.protocolPlan;
          delete record.ikeReview;
        }
        if (select || apply) delete record.removalPlan;
        if (select || apply) delete record.failureKey;
        if (select || apply) {
          delete record.administrationReview;
          delete record.administrationInventory;
        }
        const previousProtocol = apply && additional ? {
          state: record.state, method: record.method, protocolPort: record.protocolPort,
          installedMethods: record.installedMethods,
        } : undefined;
        if (apply) record.appliedProtocol = input.review;
        const event = apply ? deploymentEvent() : undefined;
        record.busy = true;
        expire(record, idleMs);
        try {
          const report = await record.worker.request(
            apply
              ? {
                  action,
                  port: planned.port,
                  login: planned.login,
                  method: planned.method,
                  ...(additional && { additional: true }),
                }
              : {
                  action: select ? "protocolStatus" : action,
                  ...(input.login && { login: input.login }),
                  ...(input.revision && { revision: input.revision }),
                  ...(action === "protocolEditLabel" && { field: input.field, value: input.value }),
                  ...(review && { method: input.method ?? "xray" }),
                  ...(review && additional && { additional: true }),
                  ...(select ? { method: input.method } :
                    !review && record.installedMethods ? { method: record.method } : {}),
                },
          );
          if (report.state === "conflict") deny(409, "rosterChanged");
          if ((review || apply) && report.state === "runtimeUnavailable") {
            if (apply) delete record.appliedProtocol;
            deny(409, "protocolRuntimeUnavailable");
          }
          if (
            review &&
            Number.isInteger(report.port) &&
            report.port >= 1 &&
            report.port <= 65535 &&
            report.port !== record.connection.sshPort
          ) {
            const code = randomBytes(24).toString("base64url");
            record.protocolPlan = {
              review: code,
              port: report.port,
              login: input.login,
              method: input.method ?? "xray",
              additional: Boolean(additional),
              expires: Date.now() + 5 * 60_000,
            };
            return { review: code, port: report.port };
          }
          if (select && ["installed", "protocolInstalled"].includes(report.state)) {
            noteProtocol(record, report, input.method);
            record.state = report.state;
            return status(record);
          }
          if ((apply || poll) && protocolStates.includes(report.state)) {
            noteProtocol(
              record,
              report,
              apply ? planned.method : record.method,
            );
            if (apply) record.protocolPort = planned.port;
            record.state = report.state;
            if (event && /^[a-f0-9]{32}$/.test(report.job ?? "")) {
              if (report.state === "protocolRunning") {
                watchProtocol(record, "protocolApply", report.job, event, previousProtocol);
              } else if (report.state === "protocolInstalled") {
                noteVerifiedDeployment(event);
              }
            }
            if (betaSession && apply && record.state === "protocolRunning" && !record.deployment)
              record.state = "indeterminate";
            if (previousProtocol && record.state !== "protocolRunning" && record.state !== "protocolInstalled") {
              Object.assign(record, previousProtocol);
              record.failureKey = report.state === "protocolFailed" ? "additionalProtocolFailed" : "additionalProtocolUnknown";
            }
            return status(record);
          }
          if (action === "protocolProfile")
            return singleProfile(report, record, input.login);
          if (
            ["protocolUsers", "protocolGrant", "protocolRevoke", "protocolEditLabel"].includes(
              action,
            ) &&
            validProtocolLogin(report.owner) &&
            Array.isArray(report.users) &&
            report.users.length <= 256 &&
            report.users.every(validProtocolLogin) &&
            new Set(report.users).size === report.users.length &&
            report.users.includes(report.owner) &&
            typeof report.revision === "string" &&
            /^[a-f0-9]{64}$/.test(report.revision)
          )
            return {
              owner: report.owner,
              users: report.users,
              revision: report.revision,
              ...accountCreationFields(report.users, report.createdAt),
              ...accountLabelFields(report.users, report.labels),
            };
        } catch (error) {
          if (
            isGatewayError(error) &&
            (!apply || error.messageKey === "protocolRuntimeUnavailable")
          )
            throw error;
          // Private login and configuration data must never appear in failures.
        } finally {
          record.busy = false;
        }
        if (apply) {
          if (previousProtocol) {
            Object.assign(record, previousProtocol);
            record.failureKey = "additionalProtocolUnknown";
          } else record.state = "indeterminate";
          return status(record);
        }
        deny(502, "maintenanceResultUnknown");
      }
      if (input?.action === "removeApply") {
        if (
          !exact(input, ["action", "review", "confirmation"]) ||
          typeof input.review !== "string" ||
          input.confirmation !== "DELETE VPN"
        )
          deny(400, "invalidMaintenanceDetails");
        if (record.appliedRemoval === input.review) return status(record);
        const plan = record.removalPlan;
        if (
          record.state !== plan?.state ||
          record.busy ||
          plan?.review !== input.review ||
          Date.now() >= plan.expires
        )
          deny(409, "removalReviewRequired");
        delete record.removalPlan;
        delete record.ikeReview;
        delete record.protocolPlan;
        delete record.administrationReview;
        delete record.administrationInventory;
        record.appliedRemoval = input.review;
        record.state = "removing";
        expire(record, maxRemoveTime + 60_000);
        const pending = record.worker
          .request({
            action:
              plan.state === "protocolInstalled"
                ? "protocolRemoveApply"
                : "removeApply",
            token: plan.token,
            confirmation: input.confirmation,
            ...(plan.state === "protocolInstalled" && record.installedMethods && { method: record.method }),
          })
          .then(
            (result) => {
              if (["protocolInstalled", "installed"].includes(result?.state) && result.method !== (record.method ?? "ikev2") &&
                  record.installedMethods?.includes(result.method)) {
                noteProtocol(record, result);
                record.state = result.state;
                return;
              }
              record.state =
                result?.state === "removed" ? "removed" : "indeterminate";
              if (record.state === "removed") {
                delete record.method;
                delete record.protocolPort;
                delete record.installedMethods;
                record.replacementMethod = plan.replacementMethod;
                if (betaSession) record.setupReviewUntil = Date.now() + setupReviewTime;
              }
            },
          )
          .catch(() => { record.state = "indeterminate"; })
          .finally(() => {
            if (sessions.has(record.token)) expire(record, idleMs);
          });
        trackOperation(record, "removeApply", pending);
        return status(record);
      }
      if (input?.action === "removeReview" || input?.action === "ubuntuCheck") {
        const { action } = input;
        if (action === "ubuntuCheck" && record.connection?.sshUser) deny(409, "ubuntuRootLoginRequired");
        const replacement = Object.hasOwn(input, "replacementMethod");
        if (!exact(input, replacement ? ["action", "replacementMethod"] : ["action"]) ||
            (replacement && (action !== "removeReview" ||
              (input.replacementMethod !== "ikev2" && !availableMethods.includes(input.replacementMethod)))))
          deny(400, "invalidMaintenanceDetails");
        const states =
          action === "removeReview"
            ? ["installed", "protocolInstalled"]
            : ["ready", "installed", "removed", "protocolInstalled"];
        if (record.busy || !states.includes(record.state) ||
            (replacement && record.installedMethods?.length > 1))
          deny(409, "verifiedSessionRequired");
        record.busy = true;
        expire(record, idleMs);
        if (action === "removeReview") delete record.removalPlan;
        const expires = Date.now() + 5 * 60_000;
        let result;
        try {
          result = await record.worker.request(
            { action: action === "removeReview" && record.state === "protocolInstalled"
              ? "protocolRemoveReview" : action,
              ...(action === "removeReview" && record.state === "protocolInstalled" && record.installedMethods &&
                { method: record.method }) },
          );
        } catch {
          deny(502, "maintenanceResultUnknown");
        } finally {
          record.busy = false;
        }
        if (action === "removeReview" && record.state === "installed" && exact(result, ["state", "reason"]) &&
            result.state === "conflict" && result.reason === "separate-removal-ownership")
          deny(409, "ikeRemovalOwnershipConflict");
        if (action === "removeReview" && exact(result, ["token"]) &&
            typeof result.token === "string" && /^[a-f0-9]{64}$/.test(result.token)) {
          const review = randomBytes(24).toString("base64url");
          record.removalPlan = {
            review,
            token: result.token,
            expires,
            state: record.state,
            replacementMethod: input.replacementMethod,
          };
          return { review };
        }
        if (action === "ubuntuCheck" && result?.eligible === false)
          return { eligible: false };
        if (action === "ubuntuCheck" && result?.eligible === true && Number.isSafeInteger(result.diskBytes) &&
            result.diskBytes >= 6 * 1024 ** 3 && ["EFI", "BIOS"].includes(result.boot))
          return { eligible: true, diskBytes: result.diskBytes, boot: result.boot };
        deny(502, "maintenanceResultUnknown");
      }
      if (betaSession && ["ikeSessionList", "ikeHistory", "ikeDisconnect"].includes(input?.action)) {
        if (record.busy || record.state !== "installed") deny(409, "verifiedSessionRequired");
        const { action } = input;
        const fields = action === "ikeSessionList" ? [] : action === "ikeHistory" ? ["enabled", "confirmed"] : ["id", "review", "confirmed"];
        if (!exact(input, ["action", ...fields]) || (fields.length && input.confirmed !== true))
          deny(400, "invalidMaintenanceDetails");
        const reviewed = record.ikeUsageReview;
        delete record.ikeUsageReview;
        if (action === "ikeHistory" && (typeof input.enabled !== "boolean" || reviewed?.recording !== !input.enabled) ||
            action === "ikeDisconnect" && !reviewed?.sessions?.some((row) => row.id === input.id && row.review === input.review))
          deny(409, "ikeUsageReviewRequired");
        record.busy = true;
        try {
          const report = await record.worker.request({ action, ...(action === "ikeHistory" && { enabled: input.enabled }),
            ...(action === "ikeDisconnect" && { id: input.id, review: input.review }) });
          if (report?.state === "stale") deny(409, "ikeUsageReviewRequired");
          if (action === "ikeHistory" && report?.enabled === input.enabled) return { enabled: input.enabled };
          if (action === "ikeDisconnect" && report?.disconnected === true) return { disconnected: true };
          if (action !== "ikeSessionList" || !validIkeSessionReport(report))
            deny(502, "maintenanceResultUnknown");
          record.ikeUsageReview = { recording: report.recording,
            sessions: report.sessions?.map(({ id, review }) => ({ id, review })) };
          return report;
        } catch (error) {
          if (isGatewayError(error)) throw error;
          deny(502, "maintenanceResultUnknown");
        } finally {
          record.busy = false;
        }
      }
      if (["health", "filter", "usage", "protocolFilter", "protocolUsage"].includes(input?.action)) {
        const { action, level, enabled } = input;
        const native = action.startsWith("protocol");
        const filtering = action === "filter" || action === "protocolFilter";
        const usageAction = action === "usage" || action === "protocolUsage";
        const byAccount = betaSession && usageAction && input.byAccount === true && exact(input, ["action", "byAccount"]);
        if (record.state !== (native ? "protocolInstalled" : "installed") || record.busy)
          deny(409, "verifiedSessionRequired");
        const setLevel = filtering && exact(input, ["action", "level", "confirmed"]) &&
          filterPresets.includes(level) && input.confirmed === true;
        const setProtection = action === "protocolFilter" &&
          exact(input, ["action", "enabled", "confirmed"]) &&
          typeof enabled === "boolean" && input.confirmed === true;
        const repairDns = action === "protocolFilter" && record.method === "xhttp" &&
          exact(input, ["action", "repairDns", "confirmed"]) &&
          input.repairDns === true && input.confirmed === true;
        if (!exact(input, ["action"]) && !setLevel && !setProtection && !repairDns && !byAccount)
          deny(400, "invalidMaintenanceDetails");
        record.busy = true;
        expire(record, idleMs);
        try {
          const report = await record.worker.request({
            action,
            ...(setLevel && { level }),
            ...(setProtection && { enabled }),
            ...(repairDns && { repairDns: true }),
            ...(native && record.installedMethods && { method: record.method }),
            ...(byAccount && { byAccount: true }),
          });
          if (
            action === "health" &&
            exact(report, serviceHealthKeys) &&
            serviceHealthKeys.every((key) => typeof report[key] === "boolean")
          )
            return { services: report };
          if (usageAction) {
            const counter = (count) => Number.isSafeInteger(count) && count >= 0;
            const validAccounts = (rows) => Array.isArray(rows) && rows.length <= 257 &&
              new Set(rows.map((row) => row?.login)).size === rows.length &&
              rows.every((row) => exact(row, ["login", "upload", "download"]) &&
                (native ? validProtocolLogin(row.login) : validLogin(row.login)) &&
                counter(row.upload) && counter(row.download));
            const monthly = byAccount && !native && report && Object.hasOwn(report, "monthly");
            const monthlyFields = monthly ? ["monthly"] : [];
            if (monthly && report.monthly !== null &&
                (!exact(report.monthly, ["month", "accounts"]) ||
                  typeof report.monthly.month !== "string" ||
                  !/^\d{4}-(0[1-9]|1[0-2])$/.test(report.monthly.month) ||
                  !validAccounts(report.monthly.accounts)))
              deny(502, "maintenanceResultUnknown");
            if (exact(report, ["available", ...monthlyFields]) && report.available === false)
              return { usage: report };
            const usageFields = byAccount ? ["accounts", ...monthlyFields] : [];
            if (byAccount && !validAccounts(report?.accounts)) deny(502, "maintenanceResultUnknown");
            if (
              !native && exact(report, ["available", "sessions", "upload", "download", ...usageFields]) &&
              report.available === true && [report.sessions, report.upload, report.download].every(counter)
            )
              return { usage: report };
            if (
              native && exact(report, ["available", "kind", "scope", "profiles", "upload", "download", ...usageFields]) &&
              report.available === true &&
              ((report.kind === "sessions" && ["active-sessions", "daemon"].includes(report.scope)) ||
                (report.kind === "handshake" && report.scope === "interface") ||
                (report.kind === "traffic" && report.scope === "daemon")) &&
              (report.kind === "traffic"
                ? report.profiles === null
                : Number.isSafeInteger(report.profiles) && report.profiles >= 0) &&
              [report.upload, report.download].every((count) => Number.isSafeInteger(count) && count >= 0)
            )
              return { usage: report };
          }
          const dnsRepairField = native && record.method === "xhttp" && typeof report?.dnsRepairNeeded === "boolean"
            ? ["dnsRepairNeeded"] : [];
          if (
            filtering &&
            exact(report, native ? ["presets", "queries", "blocked", "protectionEnabled", ...dnsRepairField] : ["presets", "queries", "blocked"]) &&
            (!native || typeof report.protectionEnabled === "boolean") &&
            Array.isArray(report.presets) &&
            report.presets.length <= filterPresets.length &&
            new Set(report.presets).size === report.presets.length &&
            report.presets.every((preset) => filterPresets.includes(preset)) &&
            (!setLevel || report.presets.includes(level)) &&
            (!setProtection || report.protectionEnabled === enabled) &&
            (!repairDns || report.dnsRepairNeeded === false) &&
            [report.queries, report.blocked].every(
              (count) => Number.isSafeInteger(count) && count >= 0,
            )
          )
            return { filtering: report };
        } catch {
          // Never disclose remote configuration, names or diagnostics in errors.
        } finally {
          record.busy = false;
        }
        deny(502, "maintenanceResultUnknown");
      }
      if (
        ["profile", "guests", "grant", "rotate", "revoke", "editLabel"].includes(
          input?.action,
        )
      ) {
        if (record.state !== "installed" || record.busy)
          deny(409, "verifiedSessionRequired");
        const { action } = input;
        const hasLogin = Object.hasOwn(input, "login");
        const fields = {
          guests: ["action"],
          profile: hasLogin ? ["action", "login", ...(input.includeVpnPassword === true ? ["includeVpnPassword"] : [])] : ["action"],
          grant: ["action", "login", "vpnPassword", "revision"],
          rotate: ["action", "login", "vpnPassword", "confirmed", "revision"],
          editLabel: ["action", "login", "field", "value", "confirmed", "revision"],
          revoke: ["action", "login", "confirmed", "revision"],
        };
        if (
          !exact(input, fields[action]) ||
          (hasLogin && !validLogin(input.login)) ||
          (["grant", "rotate"].includes(action) &&
            !validVpnPassword(input.vpnPassword)) ||
          (["rotate", "revoke", "editLabel"].includes(action) && input.confirmed !== true) ||
          (action === "editLabel" && !validAccountLabel(input.field, input.value)) ||
          (["grant", "rotate", "revoke", "editLabel"].includes(action) &&
            (typeof input.revision !== "string" ||
              !/^[0-9a-f]{64}$/.test(input.revision)))
        )
          deny(400, "invalidGuestDetails");
        record.busy = true;
        expire(record, idleMs);
        try {
          const result = await record.worker.request(input);
          if (result.state === "conflict") deny(409, "rosterChanged");
          if (action === "profile")
            return {
              profile: cleanProfile(
                result.profile,
                record.address,
                input.login,
                input.includeVpnPassword === true,
              ),
            };
          if (
            !validLogin(result.owner) ||
            !Array.isArray(result.guests) ||
            result.guests.length > 256 ||
            !result.guests.every(validLogin) ||
            result.guests.includes(result.owner) ||
            new Set(result.guests).size !== result.guests.length ||
            typeof result.revision !== "string" ||
            !/^[0-9a-f]{64}$/.test(result.revision)
          )
            deny(502, "invalidRoster");
          return {
            owner: result.owner,
            guests: result.guests,
            ...accountLabelFields([result.owner, ...result.guests], result.labels),
            revision: result.revision,
            ...(result.activeSessionsUncertain === true
              ? { activeSessionsUncertain: true }
              : {}),
          };
        } catch (error) {
          if (isGatewayError(error)) throw error;
          deny(502, "guestResultUnknown");
        } finally {
          record.busy = false;
        }
      }
      deny(400, "unknownAction");
    },
  };
  if (!betaSession) return api;
  return {
    ...api,
    async post(input, token, expectedMethod) {
      const record = lookup(token);
      let completed = false;
      try {
        const result = await api.post(input, token, expectedMethod);
        completed = true;
        return result;
      } finally {
        if (record && sessions.has(token) && !record.busy && !record.operation?.active &&
          !["running", "removing", "protocolRunning", "ubuntuReinstalling"].includes(record.state) &&
          (record.idlePaused || completed && input?.action !== "protocolStatus"))
          expire(record, idleMs);
      }
    },
    hasSession(token) {
      const record = lookup(token);
      return Boolean(record && record.state !== "connecting" || pair?.hasSession?.(token));
    },
    active() {
      return Boolean(renewal && renewal.expires > Date.now()) || checkingPair || checkingHostedUbuntu || sessions.size > 0 || Boolean(pair?.active());
    },
    operation(action, token) {
      const operation = sessions.get(token)?.operation;
      if (operation?.action === action) return operation.done;
      return pair?.operation?.(action, token);
    },
    operationTargets(token, action, input) {
      if (action === "renewSshPassword") return validChallenge(token, input) ? [renewal.target.address] : [];
      const record = lookup(token);
      return record?.connection ? [record.address] : pair?.operationTargets?.(token, action) ?? [];
    },
    ubuntuApproval(token, input) {
      const record = lookup(token);
      if (!betaSession || !ubuntuReinstall || !record?.connection || !record.ubuntuPassword)
        deny(409, "verifiedSessionRequired");
      return acceptedUbuntuPlan(record, input).recovery;
    },
  };
}
