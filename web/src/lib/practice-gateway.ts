import {
  filterPresets,
  isMixedPairEntry,
  isMixedPairExit,
  readUbuntuRecovery,
  singleProtocolCatalog,
  singleVpnCatalog,
  ubuntuEraseConfirmation,
  ubuntuVersions,
  validLogin,
  validAccountLabel,
} from "./gateway-input.mjs";
import { inspectExample, previewAddress } from "./preview.mjs";
import {
  validAdministrationRole, validInvitationName,
  type AdministrationEntry, type AdministrationRole, type AuditEvent,
} from "./scoped-administration.mjs";

export const practiceProgressStages = 5;
const stageMs = 1800;
type DemoAdvance = { from: number; finish: boolean };

// Give each checkpoint time on screen even after a browser tab was throttled.
function demoTimeline(first: number, length: number, now: () => number) {
  let current = first;
  let due = now() + 1200;
  return {
    length,
    read(move?: DemoAdvance) {
      if (current < length && (move ? move.from === current || move.finish : now() >= due)) {
        current = move?.finish ? length : current + 1;
        due = now() + 1200;
      }
      return current;
    },
  };
}
const connection = {
  version: 1,
  address: previewAddress,
  sshPort: 22,
  fingerprint: "SHA256:" + "A".repeat(43),
};
type Method = "ikev2" | keyof typeof singleProtocolCatalog;
type Recovery = NonNullable<ReturnType<typeof readUbuntuRecovery>>;
type InstallSettings = { method: Method; port: number; owner: string };
type InstallReview = InstallSettings & { code: string; additional: boolean };
type RemovalReview = { code: string; method: Method; replacement?: Method };
type Job = { timeline: ReturnType<typeof demoTimeline>; install: InstallSettings; remove?: never } | { start: number; remove: RemovalReview; install?: never };
type Gateway = InstallSettings & {
  guests: string[]; revision: string; administrators?: ReturnType<typeof sampleAdministrators>;
};
const isMethod = (value: unknown): value is Method => typeof value === "string" && Object.hasOwn(singleVpnCatalog, value);
const validProtocolLogin = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/.test(value);

function samplePort(method: Method) {
  if (method === "ikev2") return 500;
  if (method === "awg") return 51820;
  if (method === "openvpn") return 1194;
  return 443;
}

export function practiceProfile(method: Method, login: string, port = samplePort(method)) {
  const note = "Rookstride demo – no connection credentials";
  if (method === "ikev2")
    return JSON.stringify(
      {
        name: note,
        type: "ikev2-eap",
        remote: { addr: previewAddress },
        local: { eap_id: login },
      },
      null,
      2,
    );
  const extension = singleProtocolCatalog[method].extension;
  if (extension === "conf")
    return `# ${note}\n[Interface]\n# PrivateKey is issued by your own VPN.\n\n[Peer]\nEndpoint = ${previewAddress}:${port}\n# PublicKey is issued by your own VPN.\n`;
  if (extension === "ovpn")
    return `# ${note}\nclient\ndev tun\nproto tcp-client\nremote ${previewAddress} ${port}\n# Certificates and keys are issued by your own VPN.\n`;
  if (extension === "txt")
    return `# ${note}\n# vless://<client-id>@${previewAddress}:${port}?security=reality&type=${method === "xray" ? "tcp" : "xhttp"}#${login}\n`;
  return JSON.stringify(
    {
      sample: note,
      schema: 1,
      protocol: method,
      server: previewAddress,
      server_name: previewAddress,
      port,
      login,
    },
    null,
    2,
  );
}

// A tab owns its sample state. This adapter has no access to a network
// transport, gateway credentials, real destinations, or browser storage.
export function createPracticeGateway(now = Date.now, reopen = false) {
  const installed = new Map<Method, Gateway>();
  let sampleSeeded = false;
  let inspection: "ready" | "removed" = "ready";
  let connected = false;
  let gateway: Gateway | null = null;
  let job: Job | null = null;
  let review: InstallReview | null = null;
  let removalReview: RemovalReview | null = null;
  let replacementMethod: Method | undefined;
  let nativePreset = "standard";
  let ikePreset = "standard";
  let protectionEnabled = true;
  let ubuntu = "24.04";
  let server: Recovery["server"] = connection;
  let reinstall:
    | { code: string; recovery: Recovery; started?: number; finished?: boolean }
    | undefined;

  function reset() {
    connected = false;
    sampleSeeded = false;
    inspection = "ready";
    installed.clear();
    gateway = null;
    job = null;
    review = null;
    removalReview = null;
    replacementMethod = undefined;
    nativePreset = "standard";
    ikePreset = "standard";
    protectionEnabled = true;
    ubuntu = "24.04";
    server = connection;
    reinstall = undefined;
  }

  function nextPort(method: Method) {
    const transport = singleVpnCatalog[method].transport;
    const occupied = new Set([...installed.values()]
      .filter(other => singleVpnCatalog[other.method].transport === transport)
      .map(other => other.port));
    const preferred = method === "awg" ? [51820, 443, 51821]
      : method === "openvpn" ? [1194, 443, 1195] : [samplePort(method), 8443, 9443];
    for (const port of preferred) if (!occupied.has(port)) return port;
    let port = 20000;
    while (occupied.has(port)) port++;
    return port;
  }

  function addGateway(method: Method, port: number, owner: string, guests: string[] = []) {
    gateway?.administrators?.clearReview();
    gateway = {
      method, port, owner, guests, revision: crypto.randomUUID(),
      // The hosted administrator inspector binds the primary standalone installation receipt.
      ...(method !== "ikev2" && installed.size === 0 && { administrators: sampleAdministrators(method, now) }),
    };
    installed.set(method, gateway);
  }

  function status(move?: DemoAdvance) {
    if (!connected) return Response.json({ state: null });
    let progress: number | undefined;
    let installStage: number | undefined;
    if (job) {
      if (job.install) {
        installStage = job.timeline.read(move);
        progress = Math.floor((installStage - 1) * practiceProgressStages / (job.timeline.length - 1));
      }
      if (job.install ? installStage === job.timeline.length : now() - job.start >= stageMs) {
        if (job.install) {
          const { method, port, owner } = job.install;
          addGateway(method, port, owner);
          replacementMethod = undefined;
        } else {
          installed.delete(job.remove.method);
          gateway = installed.values().next().value ?? null;
          replacementMethod = job.remove.replacement;
          if (!installed.has("ikev2")) ikePreset = "standard";
          if (![...installed.keys()].some(method => method !== "ikev2")) {
            nativePreset = "standard";
            protectionEnabled = true;
          }
        }
        inspection = gateway ? "ready" : "removed";
        job = null;
        installStage = undefined;
        progress = undefined;
      }
    }
    const method = job?.install?.method ?? gateway?.method;
    const state = job
      ? job.install
        ? method === "ikev2"
          ? "running"
          : "protocolRunning"
        : "removing"
      : gateway
        ? method === "ikev2"
          ? "installed"
          : "protocolInstalled"
        : inspection;
    return Response.json({
      state,
      session: "practice",
      address: previewAddress,
      os: `Ubuntu ${ubuntu} LTS`,
      connection: server,
      method,
      availableMethods: Object.keys(singleProtocolCatalog),
      installedMethods: [...installed.keys()],
      sideBySideIke: true,
      ...(state === "protocolInstalled" && { scopedAdministration: true }),
      reviewedIkeReuse: state === "removed",
      replacementMethod,
      installStage,
      progress,
    });
  }

  function accounts() {
    if (!gateway) return fail("verifiedSessionRequired");
    const { owner, guests } = gateway;
    return Response.json({
      owner,
      guests,
      users: [owner, ...guests],
      revision: gateway.revision,
    });
  }

  function request(payload: Record<string, unknown>) {
    const { action, login, method, confirmed } = payload;
    if (action === "close") {
      gateway?.administrators?.clearReview();
      connected = false;
      review = null;
      removalReview = null;
      return new Response(null, { status: 204 });
    }
    if (action === "inspect") {
      gateway?.administrators?.clearReview();
      const example = inspectExample({
        address: previewAddress,
        scenario: payload.scenario,
      });
      const openExisting = typeof payload.reopen === "boolean" ? payload.reopen : reopen;
      connected = false;
      review = null;
      removalReview = null;
      if (example.state === "unreachable") return fail("inspectionUnavailable");
      if (example.state === "blocked") return fail("identityMismatch");
      if (example.state !== "example-ready")
        return Response.json({ state: "occupied", address: previewAddress, os: `Ubuntu ${ubuntu} LTS` });
      if (!openExisting) {
        const returned = reinstall?.finished ? { server, ubuntu } : undefined;
        reset();
        if (returned) ({ server, ubuntu } = returned);
        sampleSeeded = true;
      }
      if (openExisting && !sampleSeeded) {
        addGateway("awg", 51820, "demo-owner", ["family"]);
        sampleSeeded = true;
      }
      connected = true;
      return status();
    }
    if (action === "status" || action === "protocolStatus") return status();
    if (!connected) return fail("verifiedSessionRequired");
    if (action === "cancel" && job?.install) {
      job = null;
      return status();
    }
    if (job) return fail("operationBusy");
    if (action === "ubuntuCheck")
      return Response.json({ eligible: true });
    if (
      action === "ubuntuReview" &&
      typeof payload.ubuntu === "string" &&
      ubuntuVersions.includes(payload.ubuntu)
    ) {
      if (reinstall?.started !== undefined && !reinstall.finished)
        return fail("operationBusy");
      const recovery = {
        job: crypto.randomUUID().replaceAll("-", ""),
        ubuntu: payload.ubuntu,
        fingerprint:
          "SHA256:" +
          (server.fingerprint === connection.fingerprint ? "B" : "A").repeat(
            43,
          ),
        server,
      };
      reinstall = { code: crypto.randomUUID(), recovery };
      return Response.json({
        review: reinstall.code,
        recovery,
        diskBytes: 24 * 1024 ** 3,
        boot: "EFI",
      });
    }
    if (action === "ubuntuApply") {
      if (
        !reinstall ||
        reinstall.started !== undefined ||
        payload.review !== reinstall.code ||
        payload.confirmation !== ubuntuEraseConfirmation
      )
        return fail("invalidUbuntuReinstall");
      reinstall.started = now();
      return Response.json({ state: "ubuntuReinstalling" });
    }
    if (action === "ubuntuResume") {
      const recovery = readUbuntuRecovery(payload.recovery);
      if (
        reinstall?.started === undefined ||
        !recovery ||
        recovery.job !== reinstall.recovery.job ||
        recovery.fingerprint !== reinstall.recovery.fingerprint ||
        recovery.ubuntu !== reinstall.recovery.ubuntu
      )
        return fail("invalidUbuntuReinstall");
      if (now() - reinstall.started < 2500)
        return Response.json({ state: "rebooting" });
      installed.clear();
      gateway = null;
      review = null;
      removalReview = null;
      replacementMethod = undefined;
      nativePreset = "standard";
      ikePreset = "standard";
      protectionEnabled = true;
      inspection = "ready";
      ubuntu = recovery.ubuntu;
      server = {
        ...server,
        version: 2,
        fingerprint: recovery.fingerprint,
        keyType: "ecdsa-sha2-nistp256",
      };
      reinstall.finished = true;
      return Response.json({ state: "complete", ubuntu, server });
    }

    const ready = !gateway && (inspection === "ready" || inspection === "removed");
    const additional = payload.additional === true;
    if (action === "protocolReview") {
      if (!isMethod(method) || installed.has(method) || (additional ? !gateway : !ready)) {
        return fail("protocolReviewRequired");
      }
      if (method === "ikev2" ? !validLogin(login) || (!additional && inspection !== "removed") : !validProtocolLogin(login))
        return fail("protocolReviewRequired");
      review = { code: crypto.randomUUID(), method, port: nextPort(method), owner: login as string, additional };
      removalReview = null;
      return Response.json({ review: review.code, port: review.port });
    }
    if (action === "install") {
      if (confirmed !== true || !validLogin(login) || installed.has("ikev2")) return fail("protocolReviewRequired");
      if (gateway || inspection === "removed") {
        if (!review || review.method !== "ikev2" || review.owner !== login || review.code !== payload.review ||
            review.additional !== Boolean(gateway)) return fail("protocolReviewRequired");
      } else if (!ready || payload.review !== undefined) return fail("protocolReviewRequired");
      job = { timeline: demoTimeline(1, 3, now), install: { method: "ikev2", owner: login as string, port: 500 } };
      review = null;
      removalReview = null;
      return status();
    }
    if (action === "protocolApply") {
      if (!review || review.method === "ikev2" || review.code !== payload.review || confirmed !== true ||
          installed.has(review.method) || (gateway ? !review.additional : !ready || review.additional))
        return fail("protocolReviewRequired");
      job = { timeline: demoTimeline(1, 8, now), install: review };
      review = null;
      removalReview = null;
      return status();
    }
    if (!gateway) return fail("verifiedSessionRequired");
    if (typeof action === "string" && action.startsWith("administration")) {
      if (gateway.administrators) return gateway.administrators.request(action, payload);
      if (gateway.method !== "ikev2" && ["administrationStatus", "administrationInventory", "administrationAudit"].includes(action))
        return Response.json({ state: "unavailable" });
      return fail("verifiedSessionRequired");
    }
    if (action === "protocolSelect") {
      const selected = isMethod(method) && installed.get(method);
      if (!selected) return fail("verifiedSessionRequired");
      gateway.administrators?.clearReview();
      gateway = selected;
      review = null;
      removalReview = null;
      return status();
    }
    if (action === "removeReview") {
      const replacement = payload.replacementMethod;
      if (replacement !== undefined && (!isMethod(replacement) || installed.size !== 1)) return fail("invalidMaintenanceDetails");
      removalReview = { code: crypto.randomUUID(), method: gateway.method, replacement };
      review = null;
      return Response.json({ review: removalReview.code });
    }
    if (action === "removeApply") {
      if (!removalReview || removalReview.method !== gateway.method ||
          payload.review !== removalReview.code || payload.confirmation !== "DELETE VPN") return fail("removalReviewRequired");
      job = { start: now(), remove: removalReview };
      removalReview = null;
      return status();
    }
    if (action === "guests" || action === "protocolUsers") return accounts();

    const { guests, owner } = gateway;
    const isGuest = typeof login === "string" && guests.includes(login);
    if (action === "profile" || action === "protocolProfile") {
      if (login !== undefined && login !== owner && !isGuest)
        return fail("invalidProfile");
      return new Response(
        JSON.stringify({ method: gateway.method, login: login ?? owner, ...(gateway.port !== samplePort(gateway.method) && { port: gateway.port }) }),
        {
          headers: { "Content-Type": "application/octet-stream" },
        },
      );
    }
    if (
      action === "grant" ||
      action === "protocolGrant" ||
      action === "revoke" ||
      action === "protocolRevoke" ||
      action === "rotate"
    ) {
      if (payload.revision !== gateway.revision) return fail("rosterChanged");
      if (typeof login !== "string" || !validLogin(login) || login === owner)
        return fail("invalidGuestDetails");
      if (action === "grant" || action === "protocolGrant") {
        if (isGuest) return fail("invalidGuestDetails");
        guests.push(login);
      } else {
        if (!isGuest || confirmed !== true) return fail("invalidGuestDetails");
        if (action !== "rotate") guests.splice(guests.indexOf(login), 1);
      }
      gateway.revision = crypto.randomUUID();
      return accounts();
    }
    if (action === "health")
      return Response.json({
        services: { vpn: true, filter: true, resolver: true, firewall: true },
      });
    if (action === "usage" || action === "protocolUsage") {
      const method = gateway.method;
      const traffic = method === "xray" || method === "xhttp";
      return Response.json({
        usage: {
          available: true,
          upload: 125390,
          download: 2063110,
          ...(payload.byAccount === true && { accounts: [{ login: gateway.owner, upload: 125390, download: 2063110 }] }),
          ...(action === "usage" ? {
            sessions: 2,
            ...(payload.byAccount === true && {
              monthly: { month: new Date().toISOString().slice(0, 7),
                accounts: [{ login: gateway.owner, upload: 4389210, download: 72208915 }] },
            }),
          } : {
            kind: traffic ? "traffic" : method === "awg" ? "handshake" : "sessions",
            scope: method === "awg" ? "interface" : method === "openvpn" ? "active-sessions" : "daemon",
            profiles: traffic ? null : 2,
          }),
        },
      });
    }
    if (action === "filter" || action === "protocolFilter") {
      const native = action === "protocolFilter";
      if (native !== (gateway.method !== "ikev2")) return fail("verifiedSessionRequired");
      if (payload.enabled !== undefined) {
        if (!native || typeof payload.enabled !== "boolean" ||
            payload.level !== undefined || confirmed !== true)
          return fail("invalidMaintenanceDetails");
        protectionEnabled = payload.enabled;
      }
      if (payload.level !== undefined) {
        if (
          typeof payload.level !== "string" ||
          !filterPresets.includes(payload.level) ||
          confirmed !== true
        )
          return fail("invalidMaintenanceDetails");
        if (native) nativePreset = payload.level;
        else ikePreset = payload.level;
      }
      return Response.json({
        filtering: {
          presets: [native ? nativePreset : ikePreset], queries: 146, blocked: 32,
          ...(native && { protectionEnabled }),
        },
      });
    }
    return fail("unknownAction");
  }

  return { request, reset, advanceInstall: (move: DemoAdvance) => status(move) };
}

function fail(messageKey: string) {
  return Response.json({ messageKey }, { status: 409 });
}

function sampleAdministrators(method: Method, now: () => number) {
  const id = () => crypto.randomUUID().replaceAll("-", "");
  const roles: AdministrationRole[] = ["infrastructure", "user_manager", "viewer"];
  let entries: AdministrationEntry[] = [{ kind: "device", id: "dev-" + id(), name: "Example tablet", role: "viewer" }];
  const events: AuditEvent[] = [];
  let revision = 1;
  let viewedRevision: number | undefined;
  let plan: { action: string; token: string; expires: number; apply: () => Record<string, unknown> } | undefined;
  const seconds = () => Math.max(1, Math.floor(now() / 1000));

  function clearReview() {
    viewedRevision = undefined;
    plan = undefined;
  }

  function record(operation: string) {
    events.unshift({ at: seconds(), actor: "@owner", operation, outcome: "allowed" });
  }

  function request(action: string, input: Record<string, unknown>) {
    if (Object.hasOwn(input, "method")) return fail("verifiedSessionRequired");
    const current = entries.filter(entry => entry.expires === undefined || seconds() < entry.expires);
    if (current.length !== entries.length) {
      entries = current;
      revision++;
      clearReview();
    }
    if (action === "administrationStatus") {
      return Response.json({ state: "enabled", roles: roles.map(role => ({
        role, devices: entries.filter(entry => entry.kind === "device" && entry.role === role).length,
        invitations: entries.filter(entry => entry.kind === "invitation" && entry.role === role).length,
      })) });
    }
    if (action === "administrationInventory") {
      plan = undefined;
      viewedRevision = revision;
      return Response.json({ state: "enabled", revision, entries: entries.slice(0, 40), truncated: entries.length > 40 });
    }
    if (action === "administrationAudit")
      return Response.json({ state: "enabled", events: events.slice(0, 40), truncated: events.length > 40 });
    if (action.endsWith("Review")) {
      plan = undefined;
      if (viewedRevision !== revision || input.revision !== revision) return fail("administratorReviewRequired");
      const { name, role } = input;
      let apply: () => Record<string, unknown>;
      if (action === "administrationInviteReview" && typeof name === "string" && validInvitationName(name) && validAdministrationRole(role)) {
        apply = () => {
          entries.push({ kind: "invitation", id: "inv-" + id(), name, role, expires: seconds() + 3600 });
          record("invitations.create");
          return { state: "issued", invitation: { purpose: "rookstride.demo.administrator", redeemable: false, method, name, role } };
        };
      } else {
        const entry = entries.slice(0, 40).find(item => item.id === input.id && item.kind === input.kind);
        if (!entry) return fail("administratorReviewRequired");
        if (action === "administrationRoleReview" && entry.kind === "device" && validAdministrationRole(role) && role !== entry.role) {
          apply = () => { entry.role = role; record("grants.update"); return { state: "updated" }; };
        } else if (action === "administrationRevokeReview") {
          apply = () => {
            entries = entries.filter(item => item !== entry);
            record(entry.kind === "device" ? "devices.revoke" : "invitations.revoke");
            return { state: "revoked" };
          };
        } else return fail("administratorReviewRequired");
      }
      plan = { action: action.replace(/Review$/, "Apply"), token: id(), expires: now() + 120000, apply };
      return Response.json({ review: plan.token });
    }
    if (!plan || action !== plan.action || plan.token !== input.review || input.confirmed !== true || now() >= plan.expires)
      return fail("administratorReviewRequired");
    const result = plan.apply();
    revision++;
    clearReview();
    return Response.json(result);
  }

  return { request, clearReview };
}

export const practicePairServers = {
  entry: connection,
  exit: { ...connection, address: "198.51.100.20", fingerprint: "SHA256:" + "B".repeat(43) },
};

const sampleRoles = ["entry", "exit"] as const;
type PairRole = typeof sampleRoles[number];
type SampleServer = typeof connection;
const replacementServers = {
  entry: { ...connection, address: "192.0.2.71", fingerprint: "SHA256:" + "C".repeat(43) },
  exit: { ...connection, address: "198.51.100.72", fingerprint: "SHA256:" + "D".repeat(43) },
};
type SampleMove = {
  review: string;
  role: PairRole;
  candidate: SampleServer;
  lost: boolean;
  login: string;
  state: "reviewed" | "working" | "clientCheck" | "accepted" | "rolledBack";
  next?: "clientCheck" | "accepted" | "rolledBack";
};

// The marker distinguishes an encrypted practice snapshot from a VPS recovery archive.
const sampleArchiveMarker = new TextEncoder().encode("ROOKREC1-DEMO-v1:");
async function sampleArchive(payload: Record<string, unknown>, snapshot: Record<string, unknown>) {
  if (payload.confirmed !== true || typeof payload.password !== "string" ||
      payload.password.length < 12 || payload.password.length > 256) return fail("invalidMaintenanceDetails");
  const reading = payload.action === "pairRehearse";
  const saltOffset = sampleArchiveMarker.length;
  const ivOffset = saltOffset + 16;
  const contentOffset = ivOffset + 12;
  try {
    let content = new Uint8Array();
    if (reading) {
      if (typeof payload.archive !== "string" || payload.archive.length > 256 * 1024) return fail("pairRecoveryUnavailable");
      content = Uint8Array.from(atob(payload.archive), c => c.charCodeAt(0));
      if (content.length <= contentOffset || !sampleArchiveMarker.every((byte, index) => content[index] === byte))
        return fail("pairRecoveryUnavailable");
    }
    const salt = reading ? content.slice(saltOffset, ivOffset) : crypto.getRandomValues(new Uint8Array(16));
    const iv = reading ? content.slice(ivOffset, contentOffset) : crypto.getRandomValues(new Uint8Array(12));
    const phrase = new TextEncoder().encode(payload.password);
    const material = await crypto.subtle.importKey("raw", phrase, "PBKDF2", false, ["deriveKey"]);
    phrase.fill(0);
    const key = await crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: 250_000, hash: "SHA-256" },
      material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const cipher = { name: "AES-GCM", iv, additionalData: sampleArchiveMarker };
    if (reading) {
      const opened = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt(cipher, key, content.slice(contentOffset))));
      if (opened.format !== "rookstride-practice-recovery-v1" || opened.deployment !== snapshot.deployment ||
          JSON.stringify(opened.route) !== JSON.stringify(snapshot.route) || !Array.isArray(opened.users) ||
          !opened.users.length || !opened.users.every(validProtocolLogin) || !filterPresets.includes(opened.filter?.level) ||
          typeof opened.filter?.enabled !== "boolean") return fail("pairRecoveryOwnership");
      return Response.json({ ready: true });
    }
    const encrypted = await crypto.subtle.encrypt(cipher, key, new TextEncoder().encode(JSON.stringify(snapshot)));
    return new Response(new Blob([sampleArchiveMarker, salt, iv, encrypted]), {
      headers: { "Content-Type": "application/octet-stream" },
    });
  } catch { return fail("pairRecoveryUnavailable"); }
}

export function createPracticePair(now = Date.now) {
  const approval = "r".repeat(32);
  const removal = "x".repeat(32);
  const stages = ["preflight", "exit-bootstrap", "exit-dns", "entry-bootstrap", "exit-configure",
    "entry-configure", "verify", "activate", "health"];
  let state: "checked" | "reviewed" | "installing" | "installed" | "removed" | "recovering" | undefined;
  let token = "";
  let deployment: string | null | undefined;
  let timeline: ReturnType<typeof demoTimeline> | undefined;
  let owner = "demo-owner";
  let entry: Method = "awg";
  let exit: Method = "awg";
  const users = new Set<string>();
  const labels: Record<string, Record<string, string>> = {};
  let revision = 0;
  let removalReviewed = false;
  let reconfigure = false;
  let filter = { level: "standard", enabled: true };
  let move: SampleMove | undefined;
  const servers = { ...practicePairServers };
  const id = () => crypto.randomUUID().replaceAll("-", "");
  const currentCandidate = (role: PairRole) => servers[role].address === practicePairServers[role].address
    ? replacementServers[role] : practicePairServers[role];
  const member = (server: SampleServer) => ({ address: server.address, os: "Ubuntu 24.04" });
  const nodes = () => ({ entry: member(servers.entry), exit: member(servers.exit) });
  const eligible = () => entry === "awg" && ["awg", "xray"].includes(exit);
  const pair = () => ({ ...nodes(), login: owner, ...(entry !== "awg" && { entryProtocol: entry }),
    ...(exit !== "awg" && { exitProtocol: exit }), ...(eligible() && { exitReplacementReview: true, memberReplacement: true }) });
  const validPolicy = (value: unknown): value is typeof filter => {
    if (!value || typeof value !== "object" || !("level" in value) || !("enabled" in value)) return false;
    return ["standard", "strong", "strict"].includes(String(value.level)) && typeof value.enabled === "boolean";
  };
  const roster = () => Response.json({
    owner, users: [owner, ...users], labels, revision: revision.toString(16).padStart(64, "0"),
    entryHealthy: true, exitHealthy: true, dnsHealthy: true,
  });
  function matches(input: unknown, server: SampleServer) {
    if (!input || typeof input !== "object" || !("address" in input) || !("fingerprint" in input)) return false;
    return input.address === server.address && input.fingerprint === server.fingerprint &&
      (!("sshPort" in input) || input.sshPort === server.sshPort) &&
      (!("sshUser" in input) || input.sshUser === "root") &&
      (!("keyType" in input) || input.keyType === "ssh-ed25519");
  }
  function progress(pending: SampleMove) {
    const { review, role, state } = pending;
    return { review, role, state, ...(state === "clientCheck" && { expectedExitIp:
      role === "exit" ? pending.candidate.address : servers.exit.address }) };
  }
  function recovery(pending: SampleMove) {
    return { ...progress(pending), retired: servers[pending.role].address,
      pair: { ...pair(), [pending.role]: member(pending.candidate), login: pending.login } };
  }
  function settle(pending: SampleMove) {
    if (!pending.next) return;
    pending.state = pending.next;
    delete pending.next;
    if (pending.state !== "accepted") return;
    servers[pending.role] = pending.candidate;
    if (pending.lost && pending.role === "entry") {
      owner = pending.login; users.clear();
      for (const login of Object.keys(labels)) delete labels[login];
    }
    if (pending.lost && pending.role === "exit") filter = { level: "standard", enabled: true };
    revision++;
    state = "installed";
  }
  function request(payload: Record<string, unknown>, session?: string): Response | Promise<Response> {
    const role = payload.role;
    if (payload.action === "discoverHostKey") {
      const server = [...Object.values(practicePairServers), ...Object.values(replacementServers)]
        .find(item => item.address === payload.address && item.sshPort === payload.sshPort);
      return server ? Response.json({ fingerprint: server.fingerprint, keyType: "ssh-ed25519" }) : fail("invalidServerDetails");
    }
    if (payload.action === "pairAdopt" || payload.action === "pairInspect") {
      if (state) return fail("operationBusy");
      if (!sampleRoles.every(role => matches(payload[role], servers[role]))) return fail("invalidServerDetails");
      if (payload.action === "pairAdopt") {
        if (deployment === null) return fail("pairRecoveryOwnership");
        if (!deployment) { deployment = "practice-example"; exit = "xray"; users.add("demo-guest"); }
        state = "installed";
        token = "p" + id() + "0".repeat(10);
        return Response.json({ state, session: token, pair: pair(), servers });
      }
      if (deployment) return Response.json({ entry: { state: "occupied" }, exit: { state: "occupied" } });
      token = "p" + id() + "0".repeat(10);
      state = "checked";
      return Response.json({ session: token, entry: { state: "ready", os: "Ubuntu 24.04" }, exit: { state: "ready", os: "Ubuntu 24.04" } });
    }
    if (payload.action === "pairRecoverReview") {
      if (state || !deployment || !eligible() || (role !== "entry" && role !== "exit")) return fail("pairRecoveryOwnership");
      const retained = role === "entry" ? "exit" : "entry";
      const candidate = currentCandidate(role);
      if (!matches(payload[role], candidate) || !matches(payload[retained], servers[retained]) ||
          !matches(payload.retired, servers[role]) || role === "entry" && !validProtocolLogin(payload.login)) return fail("invalidServerDetails");
      token = "p" + id() + "0".repeat(10);
      state = "recovering";
      move = { role, candidate, review: id(), lost: true, login: role === "entry" ? String(payload.login) : owner, state: "reviewed" };
      return Response.json({ session: token, recovery: recovery(move) });
    }
    if (!state || session !== token) return Response.json({}, { status: 401 });
    if (payload.action === "pairClose") {
      if (state === "installing" || move && ["working", "clientCheck"].includes(move.state)) return fail("operationBusy");
      state = undefined; move = undefined; token = ""; removalReviewed = false;
      return new Response(null, { status: 204 });
    }
    if (payload.action === "pairStatus") return status();
    if (state === "checked" && payload.action === "pairReview") {
      if (!validProtocolLogin(payload.login) ||
          payload.entryProtocol !== undefined && payload.entryProtocol !== "awg" && !isMixedPairEntry(payload.entryProtocol) ||
          payload.exitProtocol !== undefined && payload.exitProtocol !== "awg" && !isMixedPairExit(payload.exitProtocol))
        return fail("invalidInstallDetails");
      owner = payload.login as string;
      entry = isMixedPairEntry(payload.entryProtocol) ? payload.entryProtocol : "awg";
      exit = isMixedPairExit(payload.exitProtocol) ? payload.exitProtocol : "awg";
      state = "reviewed";
      return Response.json({ session: token, approval, state, pair: pair() });
    }
    if (state === "reviewed" && payload.action === "pairApply" &&
        payload.review === approval && payload.confirmed === true) {
      timeline = demoTimeline(0, stages.length, now); state = "installing";
      return Response.json({ state, stage: stages[0] });
    }
    if (state === "installed" && payload.action === "pairExitReplacementReview") {
      if (!eligible() || role !== "entry" && role !== "exit") return fail("pairReplacementUnsupported");
      if (move && ["working", "clientCheck"].includes(move.state)) return fail("operationBusy");
      const candidate = currentCandidate(role);
      if (!matches(payload.candidate, candidate)) return fail("invalidServerDetails");
      move = { review: id(), role, candidate, lost: false, login: owner, state: "reviewed" };
      return Response.json({ state: "candidateReady", review: move.review, role, entry: member(servers.entry),
        currentExit: member(servers.exit), candidate: member(candidate), topologyRevision: revision + 1 });
    }
    if (["pairReplacementApply", "pairReplacementStatus", "pairReplacementFinish", "pairReplacementProfile"].includes(String(payload.action))) {
      if (!move || move.review !== payload.review) return fail("pairReplacementChanged");
      if (payload.action === "pairReplacementStatus") { settle(move); return Response.json(progress(move)); }
      if (payload.action === "pairReplacementProfile") {
        if (move.role !== "entry" || move.state !== "clientCheck" || payload.login !== move.login) return fail("invalidProfile");
        return new Response(practiceProfile(entry, move.login).replaceAll(previewAddress, move.candidate.address),
          { headers: { "Content-Type": "application/octet-stream" } });
      }
      if (payload.confirmed !== true) return fail("invalidMaintenanceDetails");
      if (payload.action === "pairReplacementApply" && move.state === "reviewed") move.next = "clientCheck";
      else if (payload.action === "pairReplacementFinish" && move.state === "clientCheck" && payload.operation === "accept") move.next = "accepted";
      else if (payload.action === "pairReplacementFinish" && move.state === "clientCheck" && !move.lost && payload.operation === "rollback") move.next = "rolledBack";
      else return fail("pairReplacementChanged");
      move.state = "working";
      return Response.json(progress(move));
    }
    if (state !== "installed") return fail("verifiedSessionRequired");
    if (move && ["working", "clientCheck"].includes(move.state) &&
        ["pairRemoveReview", "pairRemoveApply", "pairAccount", "pairFilterUpdate", "pairBackup", "pairRehearse"].includes(String(payload.action)))
      return fail("operationBusy");
    if (payload.action === "pairBackup" || payload.action === "pairRehearse") {
      const route = { entry: servers.entry, exit: servers.exit, entryProtocol: entry, exitProtocol: exit };
      return sampleArchive(payload, { format: "rookstride-practice-recovery-v1", deployment, route, users: [owner, ...users], labels, filter });
    }
    if (payload.action === "pairFilterUpdate") {
      if (payload.confirmed !== true || !validPolicy(payload.before) || !validPolicy(payload.after))
        return fail("invalidMaintenanceDetails");
      if (payload.before.level !== filter.level || payload.before.enabled !== filter.enabled)
        return fail("pairFilterChanged");
      filter = { level: payload.after.level, enabled: payload.after.enabled };
    }
    if (payload.action === "pairFilter" || payload.action === "pairFilterUpdate")
      return Response.json({ policy: filter, queries: 72, blocked: 8 });
    if (payload.action === "pairRuntimeInfo") return Response.json({ readings: [
      { role: "entry", hashes: ["1".repeat(64)] }, { role: "exit", hashes: ["2".repeat(64)] },
    ] });
    if (payload.action === "pairUsage") return Response.json({ available: true, scope: "interface",
      accounts: [owner, ...users].map((login, i) => ({ login, upload: i ? 0 : 8192, download: i ? 0 : 32768 })) });
    if (payload.action === "pairManage") return roster();
    if (payload.action === "pairAccount" && payload.confirmed === true &&
        payload.revision === revision.toString(16).padStart(64, "0") &&
        typeof payload.login === "string" && validProtocolLogin(payload.login)) {
      const login = payload.login;
      if (payload.operation === "grant" && login !== owner && !users.has(login)) users.add(login);
      else if (payload.operation === "revoke" && users.delete(login)) delete labels[login];
      else if (payload.operation === "editLabel" && (login === owner || users.has(login)) && validAccountLabel(payload.field, payload.value))
        labels[login] = { ...labels[login], [String(payload.field)]: String(payload.value).trim() };
      else if (payload.operation !== "rotate" || !users.has(login)) return fail("invalidMaintenanceDetails");
      revision++;
      removalReviewed = false;
      return roster();
    }
    if (payload.action === "pairProfile") {
      const login = payload.login ?? owner;
      if (typeof login !== "string" || (login !== owner && !users.has(login))) return fail("invalidProfile");
      return new Response(practiceProfile(entry, login).replaceAll(previewAddress, servers.entry.address), { headers: { "Content-Type": "application/octet-stream" } });
    }
    if (payload.action === "pairRemoveReview") {
      removalReviewed = true;
      reconfigure = payload.reconfigure === true;
      return Response.json({ review: removal });
    }
    if (payload.action === "pairRemoveApply" && removalReviewed &&
        payload.confirmation === "DELETE PAIR" && payload.review === removal) {
      state = "removed"; deployment = null; users.clear();
      filter = { level: "standard", enabled: true };
      for (const login of Object.keys(labels)) delete labels[login];
      return Response.json({ state, ...(reconfigure && { reconfigure: true }) });
    }
    return fail("invalidRequest");
  }

  function status(advance?: DemoAdvance) {
    const index = state === "installing" ? timeline?.read(advance) : undefined;
    if (index === stages.length) { state = "installed"; deployment = id(); timeline = undefined; }
    if (move?.lost) settle(move);
    return Response.json({ state, servers, ...(state === "installing" && index !== undefined && { stage: stages[index] }),
      ...(state === "installed" && { pair: pair() }), ...(state === "recovering" && move && { recovery: recovery(move) }),
      ...(state === "removed" && reconfigure && { reconfigure: true }) });
  }
  return { request, servers, currentCandidate, advanceInstall: (move: DemoAdvance) => status(move) };
}
