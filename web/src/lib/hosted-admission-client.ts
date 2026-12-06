import type { Challenge, Solution } from "altcha-lib";

let browserAccess: { invite: string; grant: string } | undefined;
const browserGrantKey = "rookstride.beta.browser-grant";
const workspaceKey = "rookstride.beta.workspace";
const receiptKey = "rookstride.beta.receipt";
const browserToken = /^[A-Za-z0-9_-]{43}$/;
const receiptToken = /^[A-Za-z0-9_-]{32}$/;

export type GatewayWorkspace = "single" | "pair";
export type OperationReceipt = {
  mode: GatewayWorkspace; grant: string; ticket: string; action: string;
};
const durableActions = new Set([
  "install", "protocolApply", "pairApply", "removeApply", "pairRemoveApply", "ubuntuApply",
  "pairRebuildStart", "pairRebuildResume", "pairReplacementApply", "pairReplacementFinish",
]);

export function rememberReceipt(mode: GatewayWorkspace, ticket: string, action: string) {
  if (browserAccess?.invite !== "" || !durableActions.has(action)) return;
  try {
    const receipt = { mode, ticket, action, grant: browserAccess.grant };
    sessionStorage.setItem(receiptKey, JSON.stringify(receipt));
  } catch {
    // The active workspace still holds its authenticated gateway session.
  }
}

export function savedReceipt(): OperationReceipt | undefined {
  try {
    const receipt = JSON.parse(sessionStorage.getItem(receiptKey) ?? "null");
    if (receipt && (receipt.mode === "single" || receipt.mode === "pair") &&
        browserToken.test(receipt.grant) && receiptToken.test(receipt.ticket) && durableActions.has(receipt.action))
      return receipt;
  } catch {
    // Session storage may not be available.
  }
}

export function forgetReceipt(action: string) {
  try {
    if (savedReceipt()?.action === action) sessionStorage.removeItem(receiptKey);
  } catch {
    // The browser can recover the operation without storage.
  }
}

export function rememberWorkspace(mode: GatewayWorkspace, token: string) {
  try {
    if (browserToken.test(token)) sessionStorage.setItem(workspaceKey, `${mode}:${token}`);
    else sessionStorage.removeItem(workspaceKey);
  } catch {
    // An open tab still holds its session when storage is disabled.
  }
}

export function savedWorkspace(): { mode: GatewayWorkspace; token: string } | undefined {
  try {
    const [mode, token] = (sessionStorage.getItem(workspaceKey) ?? "").split(":");
    if ((mode === "single" || mode === "pair") && browserToken.test(token))
      return { mode, token };
  } catch {
    // Resume is optional when storage is disabled.
  }
}

export function hostedRequestHeaders(invite?: string): Record<string, string> {
  if (invite === undefined) return {};
  return {
    ...(invite === "" ? { "X-Rookstride-Beta": "1" } : { "X-Rookstride-Invite": invite }),
    ...(browserAccess?.invite === invite && {
      "X-Rookstride-Browser-Grant": browserAccess.grant,
    }),
  };
}

function solve(challenge: Challenge): Promise<Solution> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./pilot-browser-solver.ts", import.meta.url));
    // Give the worker time to report its own timeout when Chrome slows a background tab.
    const timeout = setTimeout(() => finish(null), 61_000);
    function finish(solution: Solution | null) {
      clearTimeout(timeout);
      worker.terminate();
      if (solution) resolve(solution);
      else reject(new Error("Browser verification failed"));
    }
    worker.onmessage = (event: MessageEvent<Solution | null>) => finish(event.data);
    worker.onerror = () => finish(null);
    worker.postMessage(challenge);
  });
}

export async function openHostedBrowser(invite: string, onChallenge: () => void, signal?: AbortSignal) {
  if (invite === "" && browserAccess?.invite !== "") {
    try {
      const grant = sessionStorage.getItem(browserGrantKey);
      if (grant && browserToken.test(grant)) browserAccess = { invite, grant };
    } catch {
      // A new verification works without browser storage.
    }
  }
  const path = "/vpn/api";
  const headers = hostedRequestHeaders(invite);
  const response = await fetch(path, {
    headers,
    cache: "no-store",
    credentials: "omit",
    redirect: "error",
    signal,
  });
  if (response.status !== 428) return response;

  const { id, challenge } = await response.json() as {
    id: string;
    challenge: Challenge;
  };
  const params = challenge?.parameters;
  if (
    !/^[A-Za-z0-9_-]{22}$/.test(id) || params?.algorithm !== "PBKDF2/SHA-256" ||
    params.cost !== 1_000 || params.keyLength !== 32 ||
    ![params.salt, params.nonce, params.keyPrefix].every((value) => /^[0-9a-f]{32}$/.test(value))
  ) throw new Error("Unexpected browser challenge");

  onChallenge();
  const { counter, derivedKey } = await solve(challenge);
  signal?.throwIfAborted();
  const proof = btoa(JSON.stringify({ id, counter, derivedKey }))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const verified = await fetch(path, {
    method: "POST",
    headers: { ...headers, "X-Rookstride-ALTCHA": proof },
    cache: "no-store",
    credentials: "omit",
    redirect: "error",
    signal,
  });
  if (verified.status === 204) {
    const grant = verified.headers.get("X-Rookstride-Browser-Grant");
    if (!grant || !browserToken.test(grant)) throw new Error("Invalid browser grant");
    const unchanged = browserAccess?.invite === invite && browserAccess.grant === grant;
    browserAccess = { invite, grant };
    if (invite === "") {
      try {
        sessionStorage.setItem(browserGrantKey, grant);
        if (!unchanged) sessionStorage.removeItem(workspaceKey);
      } catch {
        // The current tab can use its in-memory grant.
      }
    }
  }
  return verified;
}

export type QueueState = {
  state: "waiting" | "offered" | "admitted" | "granted" | "cancelled" | "expired" | "used" | "busy";
  ticket?: string;
  ahead?: number;
  running: number;
  limit: number;
  available?: number;
  reconciling?: number;
  waitSeconds?: [number, number];
  expiresAt?: number;
};

type QueueCommand = "join" | "status" | "accept" | "leave" | "request" | "poll" | "cancel";

export class WorkerReverificationRequired extends Error {}
export class WorkerQueueRateLimited extends Error {}

function queueRequest(command: QueueCommand | "receipt", options: {
  action?: string; ticket?: string; authorization?: string; signal?: AbortSignal; grant?: string;
}) {
  const { action, ticket, authorization, signal, grant } = options;
  return fetch("/vpn/api", {
    ...sameOriginOptions,
    method: "POST",
    headers: {
      ...hostedRequestHeaders(""),
      "X-Rookstride-Queue": command,
      ...(action && { "X-Rookstride-Queue-Action": action }),
      ...(ticket && { "X-Rookstride-Queue-Ticket": ticket }),
      ...(authorization && { Authorization: authorization }),
      ...(grant && { "X-Rookstride-Browser-Grant": grant }),
    },
    signal,
  });
}

export async function queueCommand(command: QueueCommand, options: Parameters<typeof queueRequest>[1] = {}): Promise<QueueState> {
  const response = await queueRequest(command, options);
  if (response.status === 403 && response.headers.get("X-Rookstride-Reverify") === "1")
    throw new WorkerReverificationRequired();
  if (response.status === 429) throw new WorkerQueueRateLimited();
  if (!response.ok) throw new Error("Queue request failed");
  return response.json();
}

export async function readOperationReceipt(receipt: OperationReceipt, signal: AbortSignal) {
  const response = await queueRequest("receipt", { ticket: receipt.ticket, grant: receipt.grant, signal });
  if (response.status === 408 || response.status === 429 || response.status >= 500)
    throw new Error("Operation receipt temporarily unavailable");
  if (!response.ok) return;
  const result = await response.json();
  if (result?.action === receipt.action && ["running", "completed", "failed", "needsAttention"].includes(result.state))
    return result as { action: string; state: "running" | "completed" | "failed" | "needsAttention" };
}

export const sameOriginOptions = { cache: "no-store", credentials: "omit", redirect: "error" } as const;
