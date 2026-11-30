import { createHash, timingSafeEqual } from "node:crypto";
import { isIPv4 } from "node:net";
import { isAbsolute } from "node:path";
import { readServerRecord, singleProtocolCatalog } from "./gateway-input.mjs";
import { gatewayHeaders, handleGateway } from "./gateway-http.mjs";
import { createGatewayService } from "./gateway-service.mjs";
import { hostedServerMatches } from "./hosted-ubuntu.mjs";
import { createWorkbenchPair } from "./workbench-pair.mjs";
import { createPairRebuild } from "./pair-rebuild.mjs";

const initialMethods = ["xray", "xhttp"];
const roles = ["entry", "exit"];

export function parsePilotEnrollments(records, eligibleTarget, allowNewTargets = false) {
  if (!Array.isArray(records) || records.length < 1 || records.length > 4)
    throw new Error("The hosted pilot needs one to four enrollments.");
  const addresses = new Set();
  const pins = new Set();
  const digests = new Set();
  function reserve(candidate) {
    const server = readServerRecord(candidate);
    if (
      !server || !eligibleTarget(server.address) || server.sshPort !== 22 ||
      addresses.has(server.address) || pins.has(server.fingerprint) || addresses.size >= 4
    ) throw new Error("Invalid or duplicate hosted pilot target.");
    addresses.add(server.address);
    pins.add(server.fingerprint);
    return server;
  }
  return records.map((record) => {
    const hash = record?.inviteHash;
    if (typeof hash !== "string" || !/^[a-f0-9]{64}$/.test(hash) || digests.has(hash))
      throw new Error("Invalid or duplicate hosted pilot enrollment.");
    digests.add(hash);
    const invitationDigest = Buffer.from(hash, "hex");
    if (Object.keys(record).length === 2 && Object.hasOwn(record, "server"))
      return { server: reserve(record.server), invitationDigest };
    if (Object.keys(record).length === 3 && Object.hasOwn(record, "entry") && Object.hasOwn(record, "exit"))
      return { pair: { entry: reserve(record.entry), exit: reserve(record.exit) }, invitationDigest };
    if (Object.keys(record).length === 4 && ["server", "entry", "exit"].every((key) => Object.hasOwn(record, key)))
      return { server: reserve(record.server), pair: { entry: reserve(record.entry), exit: reserve(record.exit) }, invitationDigest };
    if (allowNewTargets && Object.keys(record).length === 2 && record.allowNewTargets === true)
      return { flexible: true, invitationDigest };
    throw new Error("Invalid hosted pilot enrollment shape.");
  });
}

export function createHostedTargetReservations(limit = 4) {
  const held = new Set();
  return (addresses) => {
    if (new Set(addresses).size !== addresses.length || held.size + addresses.length > limit ||
        addresses.some((address) => held.has(address)))
      return;
    for (const address of addresses) held.add(address);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      for (const address of addresses) held.delete(address);
    };
  };
}

function configuredSshPorts(sshPorts) {
  const configured = (sshPorts ?? "22").split(",");
  if (configured.length > 8 || !configured.includes("22") ||
      new Set(configured).size !== configured.length ||
      configured.some((port) => !/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65535))
    return;
  return configured.map(Number).sort((a, b) => a - b);
}

export function configuredUserTargetPolicy(excluded, sshPorts, publicDestination) {
  const configured = configuredSshPorts(sshPorts);
  if (!configured || !excluded.length || !excluded.every(isIPv4)) return;
  const ports = new Set(configured);
  const protectedAddresses = new Set(excluded);
  return (address, target) => publicDestination(address) &&
    !protectedAddresses.has(address) && ports.has(target?.sshPort);
}

export function matchesUserTargetEgress(receipt, invocation, uid, apiPort, excluded, sshPorts) {
  const ports = configuredSshPorts(sshPorts);
  if (!ports || typeof invocation !== "string" || !/^[0-9a-f]{32}$/.test(invocation) ||
      !Number.isInteger(uid) || uid <= 0 || !receipt || Object.keys(receipt).length !== 6 ||
      receipt.version !== 1 || receipt.invocation !== invocation || receipt.uid !== uid ||
      receipt.apiPort !== apiPort) return false;
  const protectedAddresses = [...new Set(excluded)].sort();
  return Array.isArray(receipt.sshPorts) && receipt.sshPorts.length === ports.length &&
    ports.every((port, i) => receipt.sshPorts[i] === port) &&
    Array.isArray(receipt.excluded) && receipt.excluded.length === protectedAddresses.length &&
    protectedAddresses.every((address, i) => receipt.excluded[i] === address);
}

export function isolatedPairEnrollment(enrollments) {
  return enrollments.length === 1 && Boolean(enrollments[0].pair);
}

export function isolatedPairRebuild(enrollments, directory) {
  return directory === undefined ||
    (typeof directory === "string" && isAbsolute(directory) && isolatedPairEnrollment(enrollments));
}

function enrolledReviewMatches(server, node) {
  return hostedServerMatches(server, node?.keyType === "ssh-ed25519"
    ? { ...node, keyType: undefined }
    : node);
}

export function createEnrolledPairService(pair, factory = createWorkbenchPair, {
  rebuildDirectory,
  openPairWorker,
  createRebuild = createPairRebuild,
  allowMixedExits = rebuildDirectory !== undefined,
  allowAllPairMethods = false,
  allowMemberReplacement = false,
  standalone,
  discoverHostKey,
  reserveTargets,
  onDeploymentVerified,
} = {}) {
  const eligible = (address) => roles.some((role) => pair[role].address === address);
  if (allowMemberReplacement && (!standalone || rebuildDirectory !== undefined))
    throw new Error("Fixed pair replacement requires three enrolled servers and separate disk recovery.");
  const enrolled = [...Object.values(pair), ...(standalone ? [standalone.server] : [])];
  let rebuild;
  if (rebuildDirectory !== undefined) {
    if (typeof openPairWorker !== "function") throw new Error("A scoped pair rebuild worker is required.");
    const coordinator = createRebuild({
      directory: rebuildDirectory,
      eligible,
      openWorker(scope) {
        if (!roles.includes(scope.role) || !hostedServerMatches(pair[scope.role], scope.server))
          throw new Error("Pair rebuild worker enrollment mismatch.");
        return openPairWorker(scope);
      },
    });
    const journalStatus = () => {
      const status = coordinator.journalStatus();
      if (status && roles.some((role) => !enrolledReviewMatches(pair[role], status.record.review[role])))
        throw new Error("Pair rebuild journal enrollment mismatch.");
      return status;
    };
    journalStatus();
    rebuild = { review: coordinator.review, run: coordinator.run, journalStatus };
  }
  const standaloneMatches = (address, request) =>
    address === standalone.server.address && hostedServerMatches(standalone.server, request);
  return createGatewayService(standalone?.open, standalone ? standaloneMatches : eligible, {
    pairOnly: !standalone,
    pairTarget: allowMemberReplacement ? (address) => enrolled.some((server) => server.address === address) : eligible,
    allowEcdsa: true,
    scopedAdministration: Boolean(standalone),
    availableMethods: standalone?.availableMethods,
    discoverHostKey,
    discoveryTarget: (address, request) =>
      enrolled.some((record) =>
        record.address === address && record.sshPort === request.sshPort),
    reserveTargets,
    onDeploymentVerified,
    pairFactory: (options) => {
      const matchesEnrolledServer = (node) => options.validateNode(node) &&
        enrolled.some((server) => hostedServerMatches(server, node));
      function validateNode(node, role) {
        const restored = rebuild?.journalStatus()?.restored;
        const server = restored?.review[role] ?? pair[role];
        return Boolean(server) && options.validateNode(node) && hostedServerMatches(server, node);
      }
      return factory({
        ...options,
        ...(rebuild && { rebuild }),
        allowMixedExits,
        allowAllPairMethods,
        allowExitReplacementReview: allowMemberReplacement,
        allowMemberReplacement,
        validateOriginalNode: (node, role) =>
          options.validateNode(node) && hostedServerMatches(pair[role], node),
        validateNode,
        ...(allowMemberReplacement && {
          validateAdoptionNode: matchesEnrolledServer,
          validateReplacementNode: matchesEnrolledServer,
        }),
      });
    },
  });
}

export function pilotEnrollment(headers, method, origin, enrollments) {
  let selected;
  let status = 401;
  for (const enrollment of enrollments) {
    const candidate = pilotRequestStatus(headers, method, origin, enrollment.invitationDigest);
    if (candidate === 403) return { status: candidate };
    if (candidate !== 401) {
      selected = enrollment;
      status = candidate;
    }
  }
  return { status, enrollment: selected };
}

export function handleHostedGateway(request, origin, enrollments, checkBrowser, assistant, delegated) {
  const { status, enrollment } = pilotEnrollment(request.headers, request.method, origin, enrollments);
  const respond = (browser) => {
    if (browser instanceof Response) return browser;
    const result = browser ? 204 : status;
    if (!result) {
      if (request.headers.has("x-rookstride-delegated-access")) {
        if (!checkBrowser || !delegated || !enrollment.server)
          return new Response(null, { status: 404, headers: gatewayHeaders });
        const current = enrollment.hostedUbuntu?.load();
        if (current?.pending) return new Response(null, { status: 409, headers: gatewayHeaders });
        return delegated.request(request, current?.current ?? enrollment.server);
      }
      if (assistant && request.headers.has("x-rookstride-assistant-access"))
        return assistant.authorize(request, enrollment.service);
      return handleGateway(request, enrollment.service);
    }
    return new Response(null, {
      status: result,
      headers: {
        ...gatewayHeaders,
        ...(browser && { "X-Rookstride-Browser-Grant": browser }),
        ...(result === 204 && enrollment?.hostedUbuntu && { "X-Rookstride-Ubuntu-Reinstall": "1" }),
        ...(result === 204 && enrollment?.server?.keyType && { "X-Rookstride-ECDSA": "1" }),
        ...(result === 204 && enrollment?.pair && { "X-Rookstride-Pair": "1" }),
        ...(result === 204 && enrollment?.pair && enrollment?.server && { "X-Rookstride-Setup-Choices": "1" }),
        ...(result === 204 && enrollment?.allPairMethods && { "X-Rookstride-All-Pair-Methods": "1" }),
        ...(result === 204 && assistant && { "X-Rookstride-Hosted-Assistant": "1" }),
        ...(result === 204 && checkBrowser && delegated && enrollment?.server && { "X-Rookstride-Delegated-Access": "1" }),
        ...(result === 204 && enrollment?.discovery && { "X-Rookstride-Host-Key-Discovery": "1" }),
        ...(result === 204 && enrollment?.pair && enrollment?.pairExitChoices && { "X-Rookstride-Pair-Exit-Choices": "1" }),
        ...(result === 204 && enrollment?.pairRebuild && { "X-Rookstride-Pair-Rebuild": "1" }),
        ...(result === 204 && enrollment?.flexible && {
          "X-Rookstride-Flexible-Targets": "1",
          "X-Rookstride-Host-Key-Discovery": "1",
          "X-Rookstride-ECDSA": "1",
        }),
      },
    });
  };
  return checkBrowser && (!status || status === 204)
    ? checkBrowser(request, enrollment.invitationDigest, status === 204).then(respond)
    : respond();
}

export function configuredPilotMethods(extra, runtimeDirectory) {
  if (extra === undefined) return [...initialMethods];
  const admitted = extra.split(",");
  if (
    new Set(admitted).size !== admitted.length ||
    admitted.some(
      (id) =>
        initialMethods.includes(id) ||
        !Object.hasOwn(singleProtocolCatalog, id),
    ) ||
    (admitted.some((id) => singleProtocolCatalog[id].extension === "rookvpn") &&
      !(runtimeDirectory && isAbsolute(runtimeDirectory)))
  )
    return;
  return [...initialMethods, ...admitted];
}

export function pilotRequestStatus(headers, method, origin, invitationDigest) {
  if (
    headers.get("host") !== origin.host ||
    ((method === "POST" || headers.has("origin")) &&
      headers.get("origin") !== origin.origin)
  )
    return 403;
  const invite = headers.get("x-rookstride-invite") || "";
  if (
    !/^[A-Za-z0-9_-]{43}$/.test(invite) ||
    !timingSafeEqual(
      createHash("sha256").update(invite).digest(),
      invitationDigest,
    )
  )
    return 401;
  if (method === "GET" && !headers.has("authorization")) return 204;
  return 0;
}
