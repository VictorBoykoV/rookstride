import { lstat } from "node:fs/promises";
import { request, type IncomingMessage } from "node:http";
import { join } from "node:path";
import { LATEST_PROTOCOL_VERSION } from "@modelcontextprotocol/sdk/types.js";
import { androidRelease } from "./android-release.mjs";
import { readPublicStatus, snapshotInterval } from "./beta-status.mjs";
import { hostedBetaOrigin, publicSiteOrigin } from "./web-runtime.mjs";

type Availability = boolean | undefined;

// The reader may reach loopback only. Use the canonical Host just as ingress does.
async function localProbe(
  port: 3101 | 3105,
  host: string,
  path: string,
  body?: string,
) {
  const response = await new Promise<IncomingMessage>((resolve, reject) => {
    const probe = request(
      {
        hostname: "127.0.0.1",
        port,
        path,
        method: body === undefined ? "GET" : "POST",
        headers: {
          Host: host,
          Accept: "application/json, text/event-stream",
          ...(body !== undefined && {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(body),
          }),
        },
        signal: AbortSignal.timeout(1500),
      },
      resolve,
    );
    probe.on("error", reject);
    probe.end(body);
  });
  const chunks: Buffer[] = [];
  let length = 0;
  for await (const chunk of response) {
    length += chunk.length;
    if (length > 8192) throw new Error("Status reply exceeded its limit");
    chunks.push(chunk);
  }
  return {
    status: response.statusCode,
    headers: response.headers,
    body: Buffer.concat(chunks).toString("utf8"),
  };
}

async function probeExample(origin: URL): Promise<Availability> {
  try {
    const response = await localProbe(
      3101,
      origin.host,
      "/mcp",
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: LATEST_PROTOCOL_VERSION,
          capabilities: {},
          clientInfo: { name: "rookstride-status", version: "1" },
        },
      }),
    );
    if (response.status !== 200) return false;
    const data = JSON.parse(response.body);
    return (
      data?.id === 1 && data.result?.serverInfo?.name === "rookstride-preview"
    );
  } catch {
    return undefined;
  }
}

export async function probeManaged(
  workspace?: URL,
  probe = localProbe,
): Promise<Availability> {
  if (!workspace) return;
  try {
    // Discover the configured dedicated resource from the workspace alias.
    // These OAuth routes run before the assistant, admission and SSH queue.
    const alias = await probe(
      3105,
      workspace.host,
      "/.well-known/oauth-protected-resource/vpn/mcp",
    );
    if (alias.status !== 200) return false;
    const info = JSON.parse(alias.body);
    if (
      info.resource !== new URL("/vpn/mcp", workspace).href ||
      typeof info.rookstride_preferred_resource !== "string"
    )
      return false;
    const resource = new URL(info.rookstride_preferred_resource);
    if (
      resource.protocol !== "https:" ||
      resource.origin === workspace.origin ||
      resource.href !== resource.origin + "/mcp"
    )
      return false;
    const path = "/.well-known/oauth-protected-resource/mcp";
    const [challenge, metadata] = await Promise.all([
      probe(3105, resource.host, resource.pathname),
      probe(3105, resource.host, path),
    ]);
    const authenticate = challenge.headers["www-authenticate"];
    if (
      challenge.status !== 401 ||
      typeof authenticate !== "string" ||
      !/^Bearer /i.test(authenticate) ||
      !authenticate.includes(
        'resource_metadata="' + resource.origin + path + '"',
      ) ||
      metadata.status !== 200
    )
      return false;
    const details = JSON.parse(metadata.body);
    return (
      details.resource === resource.href &&
      Array.isArray(details.authorization_servers) &&
      details.authorization_servers.includes(
        new URL("/vpn/oauth", workspace).href,
      ) &&
      Array.isArray(details.scopes_supported) &&
      details.scopes_supported.includes("vpn.workspace")
    );
  } catch {
    return undefined;
  }
}

let mcpCheck:
  | { expires: number; result: Promise<[Availability, Availability]> }
  | undefined;
function mcpAvailability(origin: URL) {
  const now = Date.now();
  if (!mcpCheck || mcpCheck.expires <= now) {
    mcpCheck = {
      expires: now + snapshotInterval,
      result: Promise.all([
        probeExample(origin),
        probeManaged(hostedBetaOrigin()),
      ]),
    };
  }
  return mcpCheck.result;
}

async function apkAvailability() {
  try {
    const file = await lstat(
      join(process.cwd(), "public", "downloads", androidRelease.arm64.filename),
    );
    return file.isFile() && file.size === androidRelease.arm64.bytes;
  } catch {
    return false;
  }
}

export async function publicStatus() {
  const origin = publicSiteOrigin();
  const worker = readPublicStatus(
    process.env.ROOKSTRIDE_STATUS_PUBLIC_SNAPSHOT,
  );
  const [[mcp, managedMcp], android] = origin
    ? await Promise.all([mcpAvailability(origin), apkAvailability()])
    : [[undefined, undefined], undefined];
  return { ...worker, mcp, managedMcp, android };
}
