import { lstat } from "node:fs/promises";
import { request, type IncomingMessage } from "node:http";
import { join } from "node:path";
import { LATEST_PROTOCOL_VERSION } from "@modelcontextprotocol/sdk/types.js";
import { androidRelease } from "./android-release.mjs";
import { readPublicStatus, snapshotInterval } from "./beta-status.mjs";
import { publicSiteOrigin } from "./web-runtime.mjs";

let mcpCheck:
  { expires: number; result: Promise<boolean | undefined> } | undefined;

async function probeMcp(origin: URL) {
  try {
    const body = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: LATEST_PROTOCOL_VERSION,
        capabilities: {},
        clientInfo: { name: "rookstride-status", version: "1" },
      },
    });
    const response = await new Promise<IncomingMessage>((resolve, reject) => {
      // The loopback probe must send the same canonical Host as the HTTPS ingress.
      const probe = request(
        "http://127.0.0.1:3101/mcp",
        {
          method: "POST",
          headers: {
            Host: origin.host,
            Accept: "application/json, text/event-stream",
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(body),
          },
          signal: AbortSignal.timeout(1500),
        },
        resolve,
      );
      probe.on("error", reject);
      probe.end(body);
    });
    if (response.statusCode !== 200) {
      response.destroy();
      return false;
    }
    const chunks: Buffer[] = [];
    let length = 0;
    for await (const chunk of response) {
      length += chunk.length;
      if (length > 8192) return false;
      chunks.push(chunk);
    }
    const data = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    return (
      data?.id === 1 && data.result?.serverInfo?.name === "rookstride-preview"
    );
  } catch {
    return undefined;
  }
}

function mcpAvailability(origin: URL) {
  const now = Date.now();
  if (!mcpCheck || mcpCheck.expires <= now)
    mcpCheck = { expires: now + snapshotInterval, result: probeMcp(origin) };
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
  const [mcp, android] = origin
    ? await Promise.all([mcpAvailability(origin), apkAvailability()])
    : [undefined, undefined];
  return { ...worker, mcp, android };
}
