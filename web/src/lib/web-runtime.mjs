import { androidRelease } from "./android-release.mjs";

export const indexableSitePaths = [
  "/",
  "/agents",
  "/comics",
  "/connect",
  "/docs",
  "/docs/assistant",
  "/docs/web-architecture",
  "/docs/mcp-architecture",
  "/docs/ssh-worker",
  "/docs/android-architecture",
  "/docs/owner-access",
  "/docs/licensing",
  "/docs/versions",
  "/docs/android/0.4.0-alpha14",
  "/docs/android/0.4.0-alpha7",
  "/downloads",
  "/how-it-works",
  "/journal",
  "/providers",
  "/rent-a-server",
  "/start",
];
const discoveryPaths = new Set(["/robots.txt", "/sitemap.xml", "/llms.txt"]);
const publicPages = new Set([...indexableSitePaths, "/manage", "/self-hosted-vpn", "/status"]);
const loopbackHosts = new Set(["127.0.0.1:3100", "localhost:3100"]);
const safeMethods = new Set(["GET", "HEAD"]);

export function webRuntimeRole() {
  switch (process.env.ROOKSTRIDE_HOSTED_SITE) {
    case undefined:
      return "workstation";
    case "1":
      return "private";
    case "public":
      return "reader";
    default:
      return "disabled";
  }
}

export function personalGatewayEnabled() {
  return (
    webRuntimeRole() === "workstation" &&
    process.env.ROOKSTRIDE_PERSONAL_WEB === "1" &&
    process.getuid?.() !== 0
  );
}

/** @param {string | undefined} value */
function configuredHttpsOrigin(value) {
  if (!value) return;
  try {
    const url = new URL(value);
    if (url.protocol === "https:" && url.origin === value) return url;
  } catch {
    return;
  }
}

export function configuredPublicOrigin() {
  return configuredHttpsOrigin(process.env.ROOKSTRIDE_PUBLIC_ORIGIN);
}

export function publicSiteOrigin() {
  if (webRuntimeRole() === "reader") return configuredPublicOrigin();
}

export function hostedPilotVisible() {
  return Boolean(
    publicSiteOrigin() && process.env.ROOKSTRIDE_HOSTED_VPN_PILOT === "1",
  );
}

export function hostedBetaOrigin() {
  const reader = publicSiteOrigin();
  const beta = configuredHttpsOrigin(process.env.ROOKSTRIDE_BETA_WORKSPACE_ORIGIN);
  return reader && beta && reader.hostname !== beta.hostname ? beta : undefined;
}

/** @param {Request} request */
export function mcpBrowserRequest(request) {
  if (
    request.method !== "GET" ||
    ["mcp-protocol-version", "mcp-session-id", "last-event-id"].some((header) =>
      request.headers.has(header),
    )
  )
    return false;

  const accepted = new Set();
  for (const entry of (request.headers.get("accept") ?? "").split(",")) {
    const [type, ...parameters] = entry.toLowerCase().split(";");
    const quality = parameters.find((parameter) => /^\s*q\s*=/.test(parameter));
    const weight = quality ? Number(quality.split("=")[1]) : 1;
    if (weight > 0 && weight <= 1) accepted.add(type.trim());
  }
  return accepted.has("text/html") && !accepted.has("text/event-stream");
}

/** @param {Pick<Headers, "get">} headers @param {string} method */
export function isLoopbackRequest(headers, method) {
  const host = headers.get("host") || "";
  return (
    loopbackHosts.has(host) &&
    (safeMethods.has(method) ||
      method === "OPTIONS" ||
      headers.get("origin") === `http://${host}`)
  );
}

/** @param {string} segment */
export function isSafePathSegment(segment) {
  return (
    segment.length > 0 &&
    segment !== "." &&
    segment !== ".." &&
    !/[/%\\\u0000-\u001f\u007f]/.test(segment)
  );
}

/** @param {string} encodedPath @param {string} method */
export function publicReaderRoute(encodedPath, method) {
  if (encodedPath === "/mcp" && publicSiteOrigin())
    return ["GET", "POST", "DELETE"].includes(method);
  if (!safeMethods.has(method)) return false;
  let path;
  try {
    path = decodeURIComponent(encodedPath);
  } catch {
    return false;
  }
  if (path.split("/").some((part) => part === "." || part === ".."))
    return false;
  if (publicPages.has(path)) return true;
  if (encodedPath === androidRelease.arm64.sitePath) return true;
  if (discoveryPaths.has(path)) return Boolean(publicSiteOrigin());
  if (path === "/vpn") return hostedPilotVisible() || Boolean(hostedBetaOrigin());
  const publication = path.match(/^\/(?:comics|journal)\/([^/]+)$/);
  if (publication) return isSafePathSegment(publication[1]);
  if (
    /^\/(?:brand\/(?:assistants\/)?[a-z0-9-]+\.(?:svg|webp)|licenses\/[A-Za-z0-9-]+\.txt)$/.test(
      path,
    )
  )
    return true;
  if (
    /^\/_next\/static\/media\/(?:rook-bridge-team-(?:384|672|1000)|rook-persia-atlas-(?:384|672|1008))\.[a-f0-9]{8}\.avif$/.test(path) ||
    /^\/_next\/static\/media\/rook-persia-atlas\.[a-f0-9]{8}\.webp$/.test(path)
  )
    return true;
  if (/^\/_next\/static\/[\w.()[\]/-]+\.(?:js|css|woff2?)$/.test(path))
    return true;
  const media = path.match(/^\/api\/media\/file\/([^/]+)$/);
  return Boolean(media && isSafePathSegment(media[1]));
}
