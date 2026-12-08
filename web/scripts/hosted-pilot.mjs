import { createServer } from "node:http";
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync } from "node:fs";
import { isAbsolute } from "node:path";
import { Readable } from "node:stream";
import { createBrowserBeta } from "./browser-beta.mjs";
import { configuredBetaOperations } from "./beta-operations.mjs";
import { openBetaReceipts } from "./beta-receipts.mjs";
import { fileURLToPath } from "node:url";
import { discoverSshHostKey, verifiedRouteArchive } from "./gateway-ssh.mjs";
import { configuredDeploymentCounter } from "./deployment-counter.mjs";
import { routeArchitectures } from "../src/lib/gateway-files.mjs";
import { singleProtocolCatalog } from "../src/lib/gateway-input.mjs";
import {
  createGatewayService,
  publicDestination,
  startWorker,
} from "../src/lib/gateway-service.mjs";
import { gatewayHeaders } from "../src/lib/gateway-http.mjs";
import { createPilotAssistant } from "../src/lib/pilot-assistant.mjs";
import { createWorkbenchPair } from "../src/lib/workbench-pair.mjs";
import { configuredPublicOrigin } from "../src/lib/web-runtime.mjs";
import {
  configuredPilotMethods,
  configuredUserTargetPolicy,
  createEnrolledPairService,
  createHostedTargetReservations,
  handleHostedGateway,
  isolatedPairEnrollment,
  isolatedPairRebuild,
  matchesUserTargetEgress,
  parsePilotEnrollments,
} from "../src/lib/pilot-access.mjs";
import {
  createHostedUbuntu,
  hostedServerMatches,
} from "../src/lib/hosted-ubuntu.mjs";

const origin = configuredPublicOrigin();
const assistantMode = process.env.ROOKSTRIDE_PILOT_HOSTED_ASSISTANT;
const address = process.env.ROOKSTRIDE_PILOT_TARGET;
const fingerprint = process.env.ROOKSTRIDE_PILOT_PIN;
const inviteHash = process.env.ROOKSTRIDE_PILOT_INVITE_HASH;
const enrollmentsFile = process.env.ROOKSTRIDE_PILOT_ENROLLMENTS_FILE;
const stateDirectory = process.env.ROOKSTRIDE_PILOT_REINSTALL_STATE;
const pairRebuildDirectory = process.env.ROOKSTRIDE_PILOT_PAIR_REBUILD_STATE_DIR;
const pairExitSetting = process.env.ROOKSTRIDE_PILOT_PAIR_EXIT_CHOICES;
const allPairSetting = process.env.ROOKSTRIDE_PILOT_ALL_PAIR_METHODS;
const fixedReplacement = process.env.ROOKSTRIDE_PILOT_PAIR_MEMBER_REPLACEMENT;
const allPairMethods = allPairSetting === "1";
const pairExitChoices = pairExitSetting === "1" || allPairMethods || pairRebuildDirectory !== undefined;
const allowNewTargets = process.env.ROOKSTRIDE_PILOT_ALLOW_NEW_TARGETS;
const browserChallenge = process.env.ROOKSTRIDE_PILOT_BROWSER_CHALLENGE;
const publicBeta = process.env.ROOKSTRIDE_PILOT_PUBLIC_BETA;
const betaAssistant = process.env.ROOKSTRIDE_BETA_HOSTED_ASSISTANT;
const oauthClients = process.env.ROOKSTRIDE_MCP_OAUTH_CLIENTS;
const resourceSetting = process.env.ROOKSTRIDE_MCP_RESOURCE_ORIGIN;
const resourceOrigin = resourceSetting === undefined ? undefined : new URL(resourceSetting);
const publicUbuntuReinstall = process.env.ROOKSTRIDE_BETA_UBUNTU_REINSTALL;
const ubuntuReinstall = publicUbuntuReinstall === "1" || publicUbuntuReinstall === "bios";
const blockedTargets = process.env.ROOKSTRIDE_PILOT_BLOCKED_TARGETS?.split(",") ?? [];
const userTargetSshPorts = process.env.ROOKSTRIDE_PILOT_NEW_TARGET_SSH_PORTS;
const port = Number(process.env.ROOKSTRIDE_PILOT_PORT ?? "3102");
const availableMethods = configuredPilotMethods(
  process.env.ROOKSTRIDE_PILOT_EXTRA_METHODS,
  process.env.ROOKSTRIDE_ROUTE_ASSETS,
);
if (
  process.getuid?.() === 0 ||
  !origin ||
  !availableMethods ||
  (assistantMode !== undefined && assistantMode !== "1") ||
  (betaAssistant !== undefined && (publicBeta !== "1" || betaAssistant !== "1")) ||
  (oauthClients !== undefined && (betaAssistant !== "1" || !isAbsolute(oauthClients))) ||
  (resourceOrigin && (!oauthClients || resourceOrigin.protocol !== "https:" || resourceSetting !== resourceOrigin.origin ||
    resourceOrigin.origin === origin.origin)) ||
  (allowNewTargets !== undefined && allowNewTargets !== "1") ||
  (browserChallenge !== undefined && browserChallenge !== "1") ||
  (publicBeta !== undefined && (publicBeta !== "1" || allowNewTargets !== "1" || browserChallenge !== "1" ||
    [address, fingerprint, inviteHash, enrollmentsFile, stateDirectory, pairRebuildDirectory, assistantMode,
      pairExitSetting, allPairSetting, fixedReplacement].some((value) => value !== undefined))) ||
  (pairExitSetting !== undefined && pairExitSetting !== "1") ||
  (allPairSetting !== undefined && allPairSetting !== "1") ||
  (fixedReplacement !== undefined && fixedReplacement !== "1") ||
  (publicUbuntuReinstall !== undefined && (!ubuntuReinstall || publicBeta !== "1")) ||
  !Number.isInteger(port) || port < 1024 || port > 65535 ||
  (pairRebuildDirectory !== undefined && enrollmentsFile === undefined) ||
  (enrollmentsFile !== undefined &&
    (!isAbsolute(enrollmentsFile) || [address, fingerprint, inviteHash, stateDirectory].some((value) => value !== undefined)))
)
  throw new Error(
    "Configure an unprivileged pilot with an HTTPS origin, approved destination and invitation digest.",
  );

const dir = fileURLToPath(new URL("../", import.meta.url));
const checkBrowser = browserChallenge === "1" && !publicBeta
  ? (await import("../src/lib/pilot-browser-admission.mjs")).createPilotBrowserAdmission()
  : undefined;
function readRootJson(path, description) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.uid !== 0 || stat.nlink !== 1 || stat.mode & 0o037 || stat.size > 4096)
      throw new Error(`${description} needs restricted root ownership.`);
    return JSON.parse(readFileSync(fd, "utf8"));
  } finally {
    closeSync(fd);
  }
}
const admissions = publicBeta ? [] : parsePilotEnrollments(
  enrollmentsFile === undefined
    ? [{ server: { version: 1, address, sshPort: 22, fingerprint }, inviteHash }]
    : readRootJson(enrollmentsFile, "The hosted enrollment file"),
  publicDestination,
  allowNewTargets === "1",
);
if (!isolatedPairRebuild(admissions, pairRebuildDirectory))
  throw new Error("Paired rebuild needs an isolated enrollment and an absolute private state directory.");
if (pairExitChoices && !isolatedPairEnrollment(admissions))
  throw new Error("Paired exit choices need an isolated enrollment.");
if (fixedReplacement && (!checkBrowser || !isolatedPairEnrollment(admissions) || !admissions[0].server || pairRebuildDirectory))
  throw new Error("Fixed pair replacement needs one three-server enrollment with browser verification.");
const flexible = publicBeta || admissions.some((enrollment) => enrollment.flexible);
const eligibleNewTarget = configuredUserTargetPolicy(blockedTargets, userTargetSshPorts, publicDestination);
if (flexible) {
  if (!eligibleNewTarget || (!checkBrowser && !publicBeta) || !admissions.every((enrollment) => enrollment.flexible))
    throw new Error("New targets require a dedicated worker, hosting-IP exclusions, reviewed SSH ports and browser verification.");
  const uid = process.getuid?.();
  const proofDirectory = "/run/rookstride-vpn-guard";
  const directory = lstatSync(proofDirectory);
  if (!directory.isDirectory() || directory.uid !== 0 || directory.mode & 0o022 ||
      !matchesUserTargetEgress(readRootJson(`${proofDirectory}/${uid}.json`, "The egress receipt"),
        process.env.INVOCATION_ID, uid, port, blockedTargets, userTargetSshPorts))
    throw new Error("The flexible worker's Linux packet filter has not been verified for this start.");
}
if (flexible || allPairMethods) {
  if (!Object.keys(singleProtocolCatalog).every((method) => availableMethods.includes(method)))
    throw new Error("The full pilot catalog requires all protocol methods.");
  for (const architecture of routeArchitectures) {
    if (!await verifiedRouteArchive(architecture))
      throw new Error("The full pilot catalog requires verified runtime archives for both supported architectures.");
  }
}
const maxSsh = publicBeta ? Number(process.env.ROOKSTRIDE_BETA_SSH_LIMIT ?? 12) : undefined;
const reserveTargets = createHostedTargetReservations(maxSsh);
const onDeploymentVerified = configuredDeploymentCounter();
const operations = publicBeta ? configuredBetaOperations() : undefined;
const assistant = assistantMode === "1" || betaAssistant === "1" ? createPilotAssistant(origin) : undefined;
const delegatedMode = process.env.ROOKSTRIDE_PILOT_DELEGATED_SIGN_IN;
const delegatedAssistantMode = process.env.ROOKSTRIDE_PILOT_DELEGATED_ASSISTANT;
if (delegatedAssistantMode !== undefined && (delegatedAssistantMode !== "1" || delegatedMode !== "1" || assistantMode !== "1"))
  throw new Error("Delegated assistant access requires the enrolled assistant and delegated browser sign-in.");
if (delegatedMode !== undefined && (delegatedMode !== "1" || !checkBrowser || !admissions.some(({ server }) => server)))
  throw new Error("Delegated sign-in needs browser verification and a fixed standalone enrollment.");
const delegated = delegatedMode === "1"
  ? (await import("./pilot-admin-sign-in.mjs")).createPilotAdminSignIn({ reserveTargets,
    assistantOrigin: delegatedAssistantMode === "1" ? origin : undefined })
  : undefined;
function flexibleService(pairDecisionAccess) {
  return createGatewayService(
      ({ address, sshPort, fingerprint, keyType }) => startWorker({
        dir,
        scopedAdministration: true,
        reinstall: ubuntuReinstall,
        pilot: { current: {
          version: keyType ? 2 : 1, address, sshPort, fingerprint, ...(keyType && { keyType }),
        } },
      }),
      eligibleNewTarget,
      {
        discoverHostKey: discoverSshHostKey,
        reserveTargets,
        allowEcdsa: true,
        scopedAdministration: true,
        availableMethods,
        onDeploymentVerified,
        betaSession: Boolean(publicBeta),
        ubuntuReinstall,
        ubuntuBootMode: publicUbuntuReinstall === "bios" ? "BIOS" : undefined,
        openUbuntuRecovery: (pending) => startWorker({ dir, reinstall: true, pilot: { pending } }),
        recordOperationPhase: operations?.record,
        pairFactory: (options) => createWorkbenchPair({
          ...options, allowMixedExits: true, allowAllPairMethods: true, allowExitReplacementReview: true,
          allowMemberReplacement: true, pairDecisionAccess,
        }),
      },
    );
}

const enrollments = admissions.map((enrollment) => {
  if (enrollment.flexible) return { ...enrollment, service: flexibleService() };
  if (enrollment.pair) {
    const { pair, server } = enrollment;
    const pins = [pair.entry, pair.exit, ...(server ? [server] : [])];
    const discoverEnrolledHostKey = async (target) => {
      const expected = pins.find((pin) => pin.address === target.address && pin.sshPort === target.sshPort);
      if (!expected) throw new Error("Target not enrolled");
      const observed = await discoverSshHostKey(target, expected.keyType ?? "ssh-ed25519");
      if (observed.fingerprint !== expected.fingerprint ||
          observed.keyType !== (expected.keyType ?? "ssh-ed25519"))
        throw new Error("Enrolled host key changed");
      return observed;
    };
    return {
    ...enrollment,
    pairRebuild: pairRebuildDirectory !== undefined,
    pairExitChoices,
    allPairMethods,
    discovery: pairRebuildDirectory === undefined,
    service: createEnrolledPairService(pair, undefined, {
      allowMixedExits: pairExitChoices,
      allowAllPairMethods: allPairMethods,
      allowMemberReplacement: fixedReplacement === "1",
      ...(server && { standalone: {
        server, availableMethods,
        open: () => startWorker({ dir, scopedAdministration: true, pilot: { current: server } }),
      } }),
      ...(pairRebuildDirectory === undefined && { discoverHostKey: discoverEnrolledHostKey }),
      rebuildDirectory: pairRebuildDirectory,
      openPairWorker: (pairRebuild) => startWorker({ dir, reinstall: true, pairRebuild }),
      reserveTargets,
      onDeploymentVerified,
    }),
    };
  }
  const { server } = enrollment;
  const hostedUbuntu = stateDirectory ? createHostedUbuntu(stateDirectory, server) : undefined;
  const current = () => hostedUbuntu?.load() ?? { current: server };
  const service = createGatewayService(
    () => startWorker({ dir, pilot: current(), reinstall: Boolean(hostedUbuntu) }),
    (target, request) => target === server.address && hostedServerMatches(current().current, request),
    {
      availableMethods,
      hostedUbuntu,
      allowEcdsa: Boolean(server.keyType || hostedUbuntu),
      reserveTargets,
      onDeploymentVerified,
    },
  );
  return { ...enrollment, hostedUbuntu, service };
});

let beta;
let oauth;
if (publicBeta) {
  if (!operations || !onDeploymentVerified) throw new Error("The beta worker requires private and public metrics projections and a deployment ledger");
  const receipts = openBetaReceipts(process.env.ROOKSTRIDE_BETA_RECEIPT_LEDGER);
  beta = createBrowserBeta({
    origin, makeService: flexibleService, receipts, operations, maxSsh, assistant,
    ubuntuReinstall,
    limit: Number(process.env.ROOKSTRIDE_BETA_ACTIVE_LIMIT ?? 3),
  });
  if (oauthClients) {
    const { createHostedMcpOAuth } = await import("../src/lib/hosted-mcp-oauth.mjs");
    oauth = createHostedMcpOAuth({
      origin, resourceOrigin, clients: readRootJson(oauthClients, "The MCP client registry"),
      authorize: (request) => beta.handle(request), assistant,
    });
  }
  const heartbeat = () => {
    try {
      beta.reap();
      operations?.snapshot(beta.queue.stats(), onDeploymentVerified?.snapshot());
    } catch { console.error("Rookstride beta status snapshot unavailable"); }
  };
  heartbeat();
  setInterval(heartbeat, 15_000).unref();
}

async function gatewayRequest(incoming) {
  const method = incoming.method;
  if (!["GET", "POST"].includes(method) || !incoming.url?.startsWith("/") || incoming.url.startsWith("//"))
    return new Response(null, { status: 404, headers: gatewayHeaders });
  const requestOrigin = resourceOrigin && incoming.headers.host === resourceOrigin.host ? resourceOrigin : origin;
  const url = new URL(incoming.url, requestOrigin);
  if (incoming.headers.host !== requestOrigin.host || url.origin !== requestOrigin.origin)
    return new Response(null, { status: 403, headers: gatewayHeaders });
  const oauthRoute = oauth?.owns(url);
  if (!oauthRoute && (requestOrigin !== origin || incoming.url !== "/vpn/api"))
    return new Response(null, { status: 404, headers: gatewayHeaders });
  const proofOnly = !oauthRoute && method === "POST" && (checkBrowser || beta) &&
    (typeof incoming.headers["x-rookstride-altcha"] === "string" ||
      beta && typeof incoming.headers["x-rookstride-queue"] === "string") &&
    incoming.headers["transfer-encoding"] === undefined &&
    [undefined, "0"].includes(incoming.headers["content-length"]);
  const body = method === "POST" && !proofOnly
    ? { body: Readable.toWeb(incoming), duplex: "half" }
    : {};
  const request = new Request(url, { method, headers: incoming.headers, ...body });
  if (oauthRoute) return oauth.handle(request);
  if (beta) return beta.handle(request);
  if (delegated?.handleAssistant) {
    const response = await delegated.handleAssistant(request);
    if (response) return response;
  }
  if (assistant) {
    const response = await assistant.handle(request);
    if (response) return response;
  }
  return handleHostedGateway(
    request,
    origin,
    enrollments,
    checkBrowser,
    assistant,
    delegated,
  );
}

const server = createServer(async (incoming, outgoing) => {
  try {
    const response = await gatewayRequest(incoming);
    outgoing.writeHead(response.status, Object.fromEntries(response.headers));
    outgoing.end(Buffer.from(await response.arrayBuffer()));
  } catch {
    if (!outgoing.headersSent) outgoing.writeHead(503, gatewayHeaders);
    outgoing.end();
  }
});
server.headersTimeout = 10_000;
server.requestTimeout = 20_000;
server.maxConnections = beta ? 64 : 24;
server.listen(port, "127.0.0.1");
