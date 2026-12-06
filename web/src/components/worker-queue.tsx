"use client";

import { createContext, useCallback, useContext, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { useMessages } from "@/i18n/client";
import { formatMessage } from "@/i18n/format";
import { needsWorker } from "@/lib/beta-operation.mjs";
import {
  openHostedBrowser, queueCommand, readOperationReceipt, rememberReceipt, sameOriginOptions,
  WorkerReverificationRequired, type GatewayWorkspace, type OperationReceipt, type QueueState,
} from "@/lib/hosted-admission-client";
import { OperationCapacity } from "./operation-capacity";
import { RookWaiting } from "./rook-character";
import styles from "./server-setup.module.css";

export class WorkerQueueCancelled extends Error {}

type Activity = {
  action: string;
  intent?: string;
  phase: "waiting" | "running" | "cancelled" | "verifying" | "reverified" | "verifyFailed";
  queue?: QueueState;
};

type Pending = {
  action: string;
  intent?: string;
  authorization?: string;
  ticket?: string;
  cancelled: boolean;
  dispatched: boolean;
};

export const WorkerQueueContext = createContext<{
  activity: Activity | null;
  cancel: () => void;
} | null>(null);

type RecentRequest = { id: number; mode: GatewayWorkspace; action: string; time: number; outcome: "answered" | "rejected" | "unknown" };
const emptyHistory: RecentRequest[] = [];
let recentRequests = emptyHistory;
let historySequence = 0;
const historyListeners = new Set<() => void>();
function notifyHistory() { for (const listener of historyListeners) listener(); }
function subscribeHistory(listener: () => void) {
  historyListeners.add(listener);
  return () => { historyListeners.delete(listener); };
}
function recordRequest(mode: GatewayWorkspace, action: string, outcome: RecentRequest["outcome"]) {
  recentRequests = [{ id: ++historySequence, mode, action, time: Date.now(), outcome }, ...recentRequests.slice(0, 29)];
  notifyHistory();
}

export function WorkspaceRequestHistory() {
  const { ownerWorkspace: copy, hosted, queue } = useMessages("manage");
  const rows = useSyncExternalStore(subscribeHistory, () => recentRequests, () => emptyHistory);
  if (!rows.length) return null;
  return <details className={styles.ownerWorkspace}>
    <summary>{copy.recentActivity}</summary>
    <p>{copy.activityHelp}</p>
    <ol>{rows.map((row) => <li key={row.id}>
      <time dateTime={new Date(row.time).toISOString()}>{new Date(row.time).toLocaleTimeString()}</time>
      {" · "}{row.mode === "pair" ? hosted.double : hosted.single}{" · "}
      {queue.running[row.action as keyof typeof queue.running] ?? copy.serverRequest}{" · "}{copy.requestOutcome[row.outcome]}
    </li>)}</ol>
    <button type="button" className="button secondary" onClick={() => { recentRequests = emptyHistory; notifyHistory(); }}>
      {copy.clearActivity}
    </button>
  </details>;
}

function workerIntent(action: string, payload: Record<string, unknown>) {
  if (action === "filter" || action === "protocolFilter") {
    if ("level" in payload) return "preset";
    if ("enabled" in payload) return "protection";
    if (payload.repairDns === true) return "dns-repair";
    return "read";
  }
  if (action === "profile" || action === "pairProfile") return payload.login ? "guest" : "owner";
  if (action === "pairAccount" && typeof payload.operation === "string") return payload.operation;
}

export function useWorkerQueue(enabled: boolean, mode: GatewayWorkspace) {
  const [activity, setActivity] = useState<Activity | null>(null);
  const pending = useRef<Pending | null>(null);

  const cancel = useCallback(() => {
    const current = pending.current;
    if (!current || current.dispatched || current.cancelled) return;
    current.cancelled = true;
    if (current.ticket) {
      void queueCommand("cancel", { ticket: current.ticket, authorization: current.authorization })
        .catch(() => { /* An unclaimed turn expires on the server. */ });
    }
    setActivity({ action: current.action, intent: current.intent, phase: "cancelled" });
  }, []);

  useEffect(() => () => {
    const current = pending.current;
    if (current && !current.dispatched) {
      current.cancelled = true;
      if (current.ticket) {
        void queueCommand("cancel", { ticket: current.ticket, authorization: current.authorization })
          .catch(() => { /* An unclaimed turn expires on the server. */ });
      }
    }
  }, []);

  const request = useCallback(async (
    path: string,
    payload: { action?: unknown; [key: string]: unknown },
    options: RequestInit,
    started?: () => void,
  ) => {
    const { action } = payload;
    if (!enabled || typeof action !== "string" || !needsWorker(action)) {
      started?.();
      return fetch(path, options);
    }
    if (pending.current) throw new Error("A server action is already pending");
    const headers = new Headers(options.headers);
    const authorization = headers.get("Authorization") ?? undefined;
    const signal = options.signal ?? undefined;
    const intent = workerIntent(action, payload);
    const operation: Pending = { action, intent, authorization, cancelled: false, dispatched: false };
    pending.current = operation;
    setActivity(null);
    try {
      let state = await queueCommand("request", { action, authorization, signal });
      operation.ticket = state.ticket;
      while (state.state === "waiting") {
        if (operation.cancelled) throw new WorkerQueueCancelled();
        if (!operation.ticket) throw new Error("Missing worker ticket");
        setActivity({ action, intent, phase: "waiting", queue: state });
        await new Promise((resolve) => setTimeout(resolve, 1_200));
        if (operation.cancelled) throw new WorkerQueueCancelled();
        state = await queueCommand("poll", { ticket: operation.ticket, authorization, signal });
      }
      if (operation.cancelled || state.state === "cancelled") throw new WorkerQueueCancelled();
      if (state.state !== "granted" || !state.ticket) throw new Error("The worker turn expired");
      signal?.throwIfAborted();
      headers.set("X-Rookstride-Queue-Start", state.ticket);
      rememberReceipt(mode, state.ticket, action);
      operation.dispatched = true;
      setActivity({ action, intent, phase: "running" });
      started?.();
      const response = await fetch(path, { ...options, ...sameOriginOptions, headers }).catch((error) => {
        recordRequest(mode, action, "unknown");
        throw error;
      });
      recordRequest(mode, action, response.ok ? "answered" : "rejected");
      if (response.status === 403 && response.headers.get("X-Rookstride-Reverify") === "1")
        throw new WorkerReverificationRequired();
      return response;
    } catch (error) {
      if (!operation.dispatched && operation.ticket) {
        void queueCommand("cancel", { ticket: operation.ticket, authorization }).catch(() => {});
      }
      if (operation.cancelled || error instanceof WorkerQueueCancelled)
        throw new WorkerQueueCancelled();
      if (error instanceof WorkerReverificationRequired) {
        setActivity({ action, intent, phase: "verifying" });
        let verified = false;
        try {
          verified = (await openHostedBrowser("", () => {}, signal)).status === 204;
        } catch {
          // The user can try browser verification again.
        }
        operation.cancelled = true;
        setActivity({ action, intent, phase: verified ? "reverified" : "verifyFailed" });
        throw new WorkerQueueCancelled();
      }
      throw error;
    } finally {
      if (pending.current === operation) pending.current = null;
      if (!operation.cancelled) setActivity(null);
    }
  }, [enabled, mode]);

  return { request, status: { activity, cancel } };
}

export function QueueDetails({ state }: { state: QueueState }) {
  const copy = useMessages("manage").queue;
  const ahead = state.ahead;
  const wait = state.waitSeconds?.map((seconds) => Math.max(1, Math.ceil(seconds / 60)));
  return (
    <>
      <span>
        {formatMessage(copy.capacity, { running: String(state.running), limit: String(state.limit) })}
        <OperationCapacity filled={state.running} limit={state.limit} />
      </span>
      {state.available !== undefined && (
        <span>{formatMessage(copy.freeCapacity, { available: String(state.available), limit: String(state.limit) })}</span>
      )}
      {Boolean(state.reconciling) && <span>{copy.reconciling}</span>}
      {ahead !== undefined && (
        <span>{ahead === 0 ? copy.next : formatMessage(ahead === 1 ? copy.oneAhead : copy.ahead, { count: String(ahead) })}</span>
      )}
      {wait && <span>{wait[0] === wait[1]
        ? formatMessage(copy.wait, { minutes: String(wait[0]) })
        : formatMessage(copy.waitRange, { min: String(wait[0]), max: String(wait[1]) })}</span>}
    </>
  );
}

export function WorkerQueueStatus({ actions, intent }: { actions: string[]; intent?: string }) {
  const copy = useMessages("manage").queue;
  const queue = useContext(WorkerQueueContext);
  const activity = queue?.activity;
  if (!activity || !actions.includes(activity.action) || intent !== undefined && intent !== activity.intent) return null;
  const waiting = activity.phase === "waiting";
  const running = copy.running[activity.action as keyof typeof copy.running] ?? copy.working;
  const label = activity.phase === "running" ? running : copy[activity.phase];
  return (
    <div className={styles.workerStatus}>
      {waiting && <div className={styles.workerRook}><RookWaiting /></div>}
      <div className={styles.workerStatusCopy} role="status" aria-atomic="true">
        <strong>{label}</strong>
        {waiting && activity.queue && <QueueDetails state={activity.queue} />}
      </div>
      {waiting && <button type="button" className="button secondary" onClick={queue.cancel}>{copy.cancel}</button>}
    </div>
  );
}

export function SavedOperationStatus({ receipt }: { receipt: OperationReceipt }) {
  const copy = useMessages("manage").queue.receipt;
  const [state, setState] = useState<"checking" | "running" | "completed" | "failed" | "needsAttention" | "unavailable">("checking");
  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    let retryDelay = 3_000;
    async function check() {
      try {
        const result = await readOperationReceipt(receipt, controller.signal);
        if (controller.signal.aborted) return;
        setState(result?.state ?? "unavailable");
        if (result?.state !== "running") return;
        retryDelay = 3_000;
      } catch {
        if (controller.signal.aborted) return;
        setState("checking");
        timer = setTimeout(check, retryDelay);
        retryDelay = Math.min(retryDelay * 2, 30_000);
        return;
      }
      timer = setTimeout(check, 3_000);
    }
    void check();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [receipt]);
  if (state === "unavailable") return null;
  return <div className={styles.workerStatus} role="status"><div className={styles.workerStatusCopy}>
    <strong>{copy[state]}</strong>
    {(state === "completed" || state === "needsAttention") && <span>{copy.reconnect}</span>}
  </div></div>;
}
