"use client";

import { AssistantPairReplacement } from "./assistant-pair-replacement";
import { AssistantReviewedAccess } from "./assistant-setup-access";

import { useEffect, useEffectEvent, useId, useRef, useState, type DragEvent, type FormEvent, type ReactNode } from "react";
import { useMessages } from "@/i18n/client";
import { webSupportReport } from "@/lib/gateway-input.mjs";
import { SupportReport } from "./owner-workspace";
import { gatewayMessage } from "@/lib/gateway-messages";
import {
  clearServerPassword, PasswordField, pinServerConnection, readServerConnection, ServerConnectionFields, useHostKeyReview, type ServerRecord,
} from "./server-connection-fields";
import { AccountActions, AccountLabelEditor, AccountTable, ConnectionProfileAction, ProfileActions, ProfileDownloadOptions, type AccountLabels, type LabelChange, type DeviceDownload } from "./guided-workspace";
import { useSshPasswordRenewal, type RenewedPassword } from "./ssh-password-renewal";
import styles from "./server-setup.module.css";
import studio from "./workspace-access.module.css";
import { WorkspaceAction } from "./workspace-action";
import { Icon } from "./icons";
import { WorkerQueueCancelled, WorkerQueueStatus } from "./worker-queue";

export const pairLogin = /^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$/;
const archiveLimit = 2 * 1024 * 1024;
export const archiveCodeLimit = 4 * Math.ceil(archiveLimit / 3);
const archiveMagic = "ROOKREC1";
const archiveFilename = "rookstride-owner-recovery.rookrec";
const removalConfirmation = "DELETE PAIR";

type PairView = {
  owner: string;
  users: string[];
  revision: string;
  createdAt?: Record<string, number>;
  labels?: AccountLabels;
  entryHealthy: boolean;
  exitHealthy: boolean;
  dnsHealthy: boolean;
};

type DiscoveryRequest = { action: "discoverHostKey"; address: string; sshPort: number };
type ReplacementRole = "entry" | "exit";
export type SampleCandidate = (role: ReplacementRole) => ServerRecord;
export function SamplePairServer({ server, prefix = "" }: { server: ServerRecord; prefix?: string }) {
  const copy = useMessages("manage");
  return <div>
    <label>{copy.live.address}<input name={prefix + "address"} value={server.address} readOnly /></label>
    <label>{copy.live.sshPassword}<input name={prefix + "password"} value={copy.practice.examplePassword} readOnly /></label>
    <details className={styles.scenario}><summary>{copy.live.advanced}</summary>
      <label>{copy.live.serverUser}<input name={prefix + "sshUser"} value={server.sshUser ?? "root"} readOnly /></label>
      <label>{copy.live.port}<input name={prefix + "sshPort"} value={server.sshPort} readOnly /></label>
      <label>{copy.live.fingerprint}<input name={prefix + "fingerprint"} value={server.fingerprint} readOnly /></label>
    </details>
  </div>;
}
type ReplacementReview = {
  state: "candidateReady";
  entry: { address: string };
  currentExit: { address: string };
  candidate: { address: string; os: string };
  topologyRevision: number;
  review?: string;
};
type ReplacementProgress = {
  state: "reviewed" | "working" | "clientCheck" | "accepted" | "rolledBack" | "attention";
  attempted?: "prepare" | "accept" | "rollback";
  canRollback?: boolean;
  stage?: string;
  expectedExitIp?: string;
};
type PendingReplacement = { role: ReplacementRole; candidateReview: ReplacementReview };
const pendingKey = "rookstride.gateway.replacement-review";
export function clearPairReplacement() {
  try { sessionStorage.removeItem(pendingKey); } catch { /* Tab storage is optional. */ }
}
function savedReplacement(session?: string): PendingReplacement | undefined {
  if (!session) return;
  try {
    const value = JSON.parse(sessionStorage.getItem(pendingKey) ?? "null");
    if (value?.session !== session || !["entry", "exit"].includes(value.role)) return;
    const plan = value.candidateReview;
    if (!/^[a-f0-9]{32}$/.test(plan?.review) || !["entry", "currentExit", "candidate"].every(key =>
      typeof plan[key]?.address === "string" && /^(\d{1,3}\.){3}\d{1,3}$/.test(plan[key].address)) ||
      typeof plan.candidate.os !== "string" || plan.candidate.os.length > 64) return;
    return { role: value.role, candidateReview: plan };
  } catch { return; }
}

export function PairRoleCommands({ selected, choose, busy, entry = true }: {
  selected?: ReplacementRole; choose: (role: ReplacementRole) => void; busy: boolean; entry?: boolean;
}) {
  const { studio: labels } = useMessages("manage");
  return <div className={studio.memberCommands}>
    {(["entry", "exit"] as const).filter(role => entry || role === "exit").map(role => <button
      key={role} type="button" disabled={busy} aria-pressed={selected === role} onClick={() => choose(role)}>
      <WorkspaceAction icon={role === "entry" ? "Server" : "Route"} title={labels.replace[role]} hint={labels.replaceHint[role]} />
    </button>)}
  </div>;
}

type Props = {
  refreshAfterRemoval?: () => void;
  assistantInvite?: string;
  runtimeTools?: ReactNode;
  owner: string;
  reportProtocols?: { entry: string; exit: string };
  onPasswordVerified?: RenewedPassword;
  passwordForGuest?: boolean;
  guided?: boolean;
  showOverview?: boolean;
  showAccounts?: boolean;
  showMaintenance?: boolean;
  connectOnly?: boolean;
  connectGuide?: string;
  busy: boolean;
  post: (
    body: { action: string; [key: string]: unknown },
    signal: AbortSignal,
  ) => Promise<Response>;
  run: (work: (signal: AbortSignal) => Promise<void>, fallback: string) => void;
  discoverReplacement?: (body: DiscoveryRequest, signal: AbortSignal) => Promise<Response>;
  sampleCandidate?: SampleCandidate;
  memberReplacement?: boolean;
  retainedAddresses?: Record<ReplacementRole, string>;
  recoverMissing?: (role: ReplacementRole) => void;
  resumeReplacementSession?: string;
  showProtocols?: boolean;
  updateMember?: (role: ReplacementRole, member: { address: string; os: string }) => void;
  download: (login: string) => void;
  exportDevice?: DeviceDownload;
  addToBundle?: (login: string) => void;
  remove: (review: string, confirmation: string) => void;
  canReconfigure?: boolean;
  notify: (message: string) => void;
};

function ReviewPairReplacement({ busy, post, run, notify, discover, memberReplacement, updateMember, owner,
  onPasswordVerified, retainedAddresses, recoverMissing, resumeReplacementSession, assistantInvite, sampleCandidate, savedDemoReview, rememberDemoReview }: Pick<Props,
  "busy" | "post" | "run" | "notify" | "memberReplacement" | "updateMember" | "owner" | "onPasswordVerified" |
  "retainedAddresses" | "recoverMissing" | "resumeReplacementSession" | "sampleCandidate" | "assistantInvite"> & {
  discover: NonNullable<Props["discoverReplacement"]>;
  savedDemoReview?: PendingReplacement;
  rememberDemoReview: (review?: PendingReplacement) => void;
}) {
  const copy = useMessages("manage");
  const text = copy.pair.replacement;
  const [pendingReplacement] = useState(() => savedDemoReview ?? savedReplacement(resumeReplacementSession));
  const [role, setRole] = useState<ReplacementRole | undefined>(pendingReplacement?.role);
  const [replacement, setReplacement] = useState<ReplacementReview | null>(pendingReplacement?.candidateReview ?? null);
  const [progress, setProgress] = useState<ReplacementProgress | null>(pendingReplacement ? { state: "working" } : null);
  const [trafficChecked, setTrafficChecked] = useState(false);
  const retained = role === "entry" ? "exit" : "entry";
  const [passwordEpoch, resetPasswordVisibility] = useState(0);
  const { review: reviewHostKey, dialog } = useHostKeyReview();
  const passwordRenewal = useSshPasswordRenewal(onPasswordVerified);

  function inspect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!role) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const candidate = readServerConnection(data);
    setReplacement(null);
    resetPasswordVisibility((previous) => previous + 1);
    run(async (signal) => {
      if (!candidate.fingerprint) {
        const accepted = await reviewHostKey([{ label: `Replacement ${role} VPS`, connection: candidate }],
          (body) => discover(body, signal)).catch(() => {
          if (!signal.aborted) notify(copy.live.firstConnectionFailed);
          return false;
        });
        if (!accepted || signal.aborted) return;
        pinServerConnection(form, candidate);
      }
      if (!sampleCandidate) clearServerPassword(form, data);
      const response = await passwordRenewal.check({ candidate }, () =>
        post({ action: "pairExitReplacementReview", candidate, ...(memberReplacement && { role }) }, signal),
        (body) => post(body, signal));
      candidate.password = null;
      if (!response) return;
      const result = await response.json().catch(() => null);
      if (signal.aborted) return;
      if (!response.ok) {
        notify(gatewayMessage(copy.gateway, result?.messageKey, copy.gateway.pairReplacementUnavailable));
        return;
      }
      if (result?.state !== "candidateReady" || result.candidate?.address !== candidate.address ||
          typeof result.candidate.os !== "string" || typeof result.entry?.address !== "string" ||
          typeof result.currentExit?.address !== "string" || !Number.isSafeInteger(result.topologyRevision) ||
          (memberReplacement && (!/^[a-f0-9]{32}$/.test(result.review) || result.role !== role)))
        throw new Error("replacement review");
      setReplacement(result);
      if (sampleCandidate && memberReplacement) rememberDemoReview({ role, candidateReview: result });
      if (memberReplacement && resumeReplacementSession) {
        const { review, entry, currentExit, candidate: checked, topologyRevision } = result;
        const candidateReview = { state: "candidateReady", review, entry: { address: entry.address },
          currentExit: { address: currentExit.address }, candidate: { address: checked.address, os: checked.os }, topologyRevision };
        try { sessionStorage.setItem(pendingKey, JSON.stringify({ session: resumeReplacementSession, role, candidateReview })); }
        catch { /* The active review still works without tab storage. */ }
      }
      setProgress(memberReplacement ? { state: "reviewed" } : null);
    }, copy.gateway.pairReplacementUnavailable);
  }

  function advance(operation: "prepare" | "accept" | "rollback" | "status") {
    if (!role || !replacement?.review || operation === "accept" && !trafficChecked) return;
    const review = replacement.review;
    const member = replacement.candidate;
    run(async (signal) => {
      setProgress({ state: "working" });
      let response = await post(operation === "status" ? { action: "pairReplacementStatus", review } : operation === "prepare"
        ? { action: "pairReplacementApply", review, confirmed: true }
        : { action: "pairReplacementFinish", review, operation, confirmed: true }, signal);
      while (!signal.aborted) {
        const result = await response.json().catch(() => null);
        if (!response.ok) {
          if (operation === "status" && ([401, 410].includes(response.status) || result?.messageKey === "pairReplacementChanged")) {
            if (resumeReplacementSession) clearPairReplacement();
            if (sampleCandidate) rememberDemoReview();
            setReplacement(null); setProgress(null);
          }
          notify(gatewayMessage(copy.gateway, result?.messageKey, copy.gateway.pairReplacementUnavailable));
          return;
        }
        if (result?.review !== review || result.role !== role ||
            !["reviewed", "working", "clientCheck", "accepted", "rolledBack", "attention"].includes(result.state))
          throw new Error("replacement status");
        setProgress(result);
        if (resumeReplacementSession && ["accepted", "rolledBack"].includes(result.state)) clearPairReplacement();
        if (sampleCandidate && ["accepted", "rolledBack"].includes(result.state)) rememberDemoReview();
        if (result.state === "accepted") updateMember?.(role, member);
        if (result.state !== "working") return;
        await new Promise((resolve) => setTimeout(resolve, 1500));
        if (signal.aborted) return;
        response = await post({ action: "pairReplacementStatus", review }, signal);
      }
    }, copy.gateway.pairReplacementUnavailable);
  }

  const resumeProgress = useEffectEvent(() => advance("status"));
  const pendingStarted = useRef(false);
  useEffect(() => {
    if (busy || pendingStarted.current || !pendingReplacement) return;
    pendingStarted.current = true;
    resumeProgress();
  }, [busy, pendingReplacement]);

  function downloadUpdatedProfile() {
    if (!replacement?.review) return;
    run(async (signal) => {
      const response = await post({ action: "pairReplacementProfile", review: replacement.review, login: owner }, signal);
      if (!await savePairFile(response, `rookstride-${owner}-replacement.conf`, signal) && !signal.aborted)
        throw new Error("replacement profile");
    }, copy.gateway.pairReplacementUnavailable);
  }

  const pending = progress && ["working", "clientCheck", "attention"].includes(progress.state);
  return (
    <div>
      <PairRoleCommands selected={role} entry={memberReplacement} busy={busy || Boolean(pending)} choose={(next) => {
        if (sampleCandidate) rememberDemoReview();
        setRole(next); setReplacement(null); setProgress(null); setTrafficChecked(false);
      }} />
      {role && <section className={studio.memberForm}>
      <h4>{copy.studio.replace[role]}</h4>
      {retainedAddresses && <p>{copy.studio.keep[retained]} · <bdi>{retainedAddresses[retained]}</bdi></p>}
      <p>{memberReplacement ? text.memberIntro : text.intro}</p>
      {recoverMissing && !pending && <button type="button" className="button secondary" disabled={busy}
        onClick={() => recoverMissing(role)}>{copy.studio.missing[role]}</button>}
      <form key={role} method="post" onSubmit={inspect} onChange={() => { setReplacement(null); setProgress(null); setTrafficChecked(false); }} autoComplete="off">
        <fieldset disabled={busy || Boolean(pending)}>
          <legend>{copy.studio.candidate[role]}</legend>
          {sampleCandidate ? <SamplePairServer server={sampleCandidate(role)} /> :
            <ServerConnectionFields allowDiscovery allowEcdsa passwordEpoch={passwordEpoch} />}
          <button className="button secondary" type="submit">{memberReplacement ? text.checkMember : text.check}</button>
        </fieldset>
      </form>
      <WorkerQueueStatus actions={["discoverHostKey", "pairExitReplacementReview", "renewSshPassword"]} />
      {dialog}
      {passwordRenewal.dialog}
      {replacement && (
        <div role="status">
          <h4>{text.passed}</h4>
          <ul className={styles.plan}>
            <li>{copy.pair.entry} · <bdi>{replacement.entry.address}</bdi></li>
            <li>{text.currentExit} · <bdi>{replacement.currentExit.address}</bdi></li>
            <li>{copy.studio.candidate[role]} · <bdi>{replacement.candidate.address}</bdi> · {replacement.candidate.os}</li>
          </ul>
          {!progress && <p>{text.scope}</p>}
          {progress?.state === "reviewed" && (
            <>
              <p>{role === "exit" ? text.exitImpact : text.entryImpact}</p>
              <button type="button" className="button primary" disabled={busy} onClick={() => advance("prepare")}>{text.stage}</button>
            </>
          )}
          {progress?.state === "working" && <p role="status">{text.working}
            {!busy && <button type="button" className="button secondary" onClick={() => advance("status")}>{copy.studio.checkReplacement}</button>}
          </p>}
          {progress?.state === "clientCheck" && (
            <>
              <p>{sampleCandidate ? copy.practicePair.deviceCheck : role === "exit" ? text.checkSaved : text.checkUpdated}</p>
              {progress.expectedExitIp && <p>{copy.studio.expected} · <bdi>{progress.expectedExitIp}</bdi></p>}
              <label className={styles.ownerConfirm}><input type="checkbox" checked={trafficChecked}
                onChange={event => setTrafficChecked(event.currentTarget.checked)} />{sampleCandidate ? copy.practicePair.confirm : copy.pair.missingMember.confirm}</label>
              <div className="button-row">
                {role === "entry" && <button type="button" className="button secondary" disabled={busy} onClick={downloadUpdatedProfile}>{text.updatedProfile}</button>}
                <button type="button" className="button primary" disabled={busy || !trafficChecked} onClick={() => advance("accept")}>{sampleCandidate ? copy.practicePair.accept : text.accept}</button>
                <button type="button" className="button secondary" disabled={busy} onClick={() => advance("rollback")}>{text.rollback}</button>
              </div>
            </>
          )}
          {progress?.state === "attention" && (
            <>
              <p>{text.attention}</p>
              {progress.attempted === "accept" && <label className={styles.ownerConfirm}><input type="checkbox" checked={trafficChecked}
                onChange={event => setTrafficChecked(event.currentTarget.checked)} />{copy.pair.missingMember.confirm}</label>}
              <div className="button-row">
                {progress.attempted && <button type="button" className="button secondary" disabled={busy || progress.attempted === "accept" && !trafficChecked} onClick={() => advance(progress.attempted!)}>{text.resume}</button>}
                {progress.canRollback && <button type="button" className="button secondary" disabled={busy} onClick={() => advance("rollback")}>{text.rollback}</button>}
              </div>
            </>
          )}
          {progress?.state === "accepted" && <p>{text.accepted}</p>}
          {progress?.state === "rolledBack" && <p>{text.rolledBack}</p>}
          {assistantInvite !== undefined && resumeReplacementSession && replacement.review && progress &&
            <AssistantPairReplacement invite={assistantInvite} session={resumeReplacementSession} role={role}
              review={replacement.review} label={copy.pair[role] + " · " + replacement.candidate.address}
              progress={progress} verified={trafficChecked} busy={busy} refresh={() => advance("status")} />}
        </div>
      )}
      <WorkerQueueStatus actions={["pairReplacementApply", "pairReplacementFinish", "pairReplacementProfile"]} />
      </section>}
    </div>
  );
}

async function readView(response: Response, owner: string): Promise<PairView> {
  if (!response.ok) throw new Error("pair view");
  const view = (await response.json()) as Partial<PairView> | null;
  if (
    view?.owner !== owner ||
    !Array.isArray(view.users) ||
    !view.users.every(
      (login) => typeof login === "string" && pairLogin.test(login),
    ) ||
    typeof view.revision !== "string" ||
    !/^[a-f0-9]{64}$/.test(view.revision) ||
    typeof view.entryHealthy !== "boolean" ||
    typeof view.exitHealthy !== "boolean" ||
    typeof view.dnsHealthy !== "boolean"
  )
    throw new Error("pair view");
  return {
    owner,
    users: [...new Set(view.users)].filter((login) => login !== owner),
    revision: view.revision,
    createdAt: view.createdAt,
    labels: view.labels,
    entryHealthy: view.entryHealthy,
    exitHealthy: view.exitHealthy,
    dnsHealthy: view.dnsHealthy,
  };
}

export async function savePairFile(
  response: Response,
  filename: string,
  signal: AbortSignal,
  maximum = 128 * 1024,
) {
  const file = await readPairFile(response, signal, maximum);
  if (!file) return false;
  const address = URL.createObjectURL(file);
  const anchor = document.createElement("a");
  anchor.href = address;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(address), 1000);
  return true;
}

export async function readPairFile(
  response: Response,
  signal: AbortSignal,
  maximum = 128 * 1024,
) {
  if (
    !response.ok ||
    response.headers
      .get("content-type")
      ?.split(";", 1)[0]
      .toLowerCase()
      .trim() !== "application/octet-stream"
  )
    throw new Error("pair download");
  const length = response.headers.get("content-length");
  if (length !== null && Number(length) > maximum)
    throw new Error("pair download");
  const file = await response.blob();
  if (signal.aborted) return;
  if (!file.size || file.size > maximum) throw new Error("pair download");
  return file;
}

export async function encodeArchive(file: Blob) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (!bytes.length || bytes.length > archiveLimit)
    throw new Error("pair archive");
  const chunks: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += 16384)
    chunks.push(String.fromCharCode(...bytes.subarray(offset, offset + 16384)));
  const binary = chunks.join("");
  if (!binary.startsWith(archiveMagic)) throw new Error("pair archive format");
  return btoa(binary);
}

export function isRecoveryFile(file: FormDataEntryValue | null): file is File {
  return (
    file instanceof File &&
    file.name.toLowerCase().endsWith(".rookrec") &&
    file.size > 0 &&
    file.size <= archiveLimit
  );
}

export function isCanonicalArchiveCode(code: string) {
  if (!code.length || code.length > archiveCodeLimit) return false;
  try {
    const bytes = atob(code);
    return (
      bytes.startsWith(archiveMagic) &&
      bytes.length <= archiveLimit &&
      btoa(bytes) === code
    );
  } catch {
    return false;
  }
}

export function PairManagement({
  owner,
  reportProtocols,
  passwordForGuest = false,
  guided = false,
  showOverview = true,
  showAccounts = true,
  showMaintenance = true,
  showProtocols = false,
  connectOnly = false,
  connectGuide,
  busy,
  post,
  discoverReplacement,
  sampleCandidate,
  memberReplacement,
  retainedAddresses,
  recoverMissing,
  resumeReplacementSession,
  assistantInvite,
  refreshAfterRemoval,
  updateMember,
  run,
  download,
  exportDevice,
  addToBundle,
  remove,
  canReconfigure = false,
  runtimeTools,
  notify,
  onPasswordVerified,
}: Props) {
  const copy = useMessages("manage");
  const text = copy.pair.management;
  const [view, setView] = useState<PairView | null>(null);
  const [revoke, setRevoke] = useState("");
  const [removal, setRemoval] = useState<{ review: string; reconfigure: boolean }>();
  const [archiveSource, setArchiveSource] = useState<"file" | "code">("file");
  const [droppedArchive, setDroppedArchive] = useState<File | null>(null);
  const [recoveryCode, setRecoveryCode] = useState("");
  const [savedDemoReview, rememberDemoReview] = useState<PendingReplacement>();
  const recoveryPanel = useRef<HTMLDetailsElement>(null);
  const archiveInput = useRef<HTMLInputElement>(null);
  const codeOutput = useRef<HTMLTextAreaElement>(null);
  const archiveHint = useId();

  function refresh() {
    setView(null);
    setRevoke("");
    run(async (signal) => {
      const result = await readView(
        await post({ action: "pairManage" }, signal),
        owner,
      );
      if (!signal.aborted) setView(result);
    }, text.unavailable);
  }

  const requestedRoster = useRef(false);
  const requestInitialRoster = useEffectEvent(refresh);
  useEffect(() => {
    if (guided && showAccounts && !connectOnly && !busy && !view && !requestedRoster.current) {
      requestedRoster.current = true;
      requestInitialRoster();
    }
  }, [guided, showAccounts, connectOnly, busy, view]);

  function account(operation: "grant" | "revoke" | "rotate" | "editLabel", login: string, vpnPassword?: string, onApplied?: () => void, label?: LabelChange) {
    if (busy || !view || (login === owner && operation !== "editLabel") || !pairLogin.test(login)) return;
    const revision = view.revision;
    run(async (signal) => {
      try {
        const response = await post(
          { action: "pairAccount", operation, login, revision, confirmed: true,
            ...label,
            ...(vpnPassword && { vpnPassword }) },
          signal,
        );
        const result = await readView(response, owner);
        if (signal.aborted) return;
        setView(result);
        setRevoke("");
        setRemoval(undefined);
        onApplied?.();
        notify(text.saved);
      } catch (error) {
        if (!(error instanceof WorkerQueueCancelled)) setView(null);
        throw error;
      }
    }, text.refreshAfterChange);
  }

  function grant(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const login = String(data.get("login") ?? "").trim();
    if (!pairLogin.test(login)) {
      notify(copy.pair.invalidLogin);
      return;
    }
    const password = data.get("vpnPassword");
    if (passwordForGuest && (typeof password !== "string" || !password.length)) {
      notify(copy.pair.invalidVpnPassword);
      return;
    }
    account("grant", login, passwordForGuest && typeof password === "string" ? password : undefined, () => form.reset());
  }

  function reviewRemoval(reconfigure: boolean) {
    setRemoval({ review: "", reconfigure });
    run(async (signal) => {
      const response = await post({ action: "pairRemoveReview", ...(reconfigure && { reconfigure: true }) }, signal);
      const result = await response.json().catch(() => null);
      if (
        !response.ok ||
        typeof result?.review !== "string" ||
        !/^[A-Za-z0-9_-]{32}$/.test(result.review)
      )
        throw new Error("pair removal review");
      if (!signal.aborted) setRemoval({ review: result.review, reconfigure });
    }, text.removeReviewFailed);
  }

  function applyRemoval(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const confirmation = new FormData(form).get("confirmation");
    if (busy || !removal?.review || confirmation !== removalConfirmation) return;
    remove(removal.review, confirmation);
  }

  function selectArchiveSource(source: "file" | "code") {
    if (source === archiveSource) return;
    setDroppedArchive(null);
    setArchiveSource(source);
  }

  function dropArchive(event: DragEvent<HTMLLabelElement>) {
    event.preventDefault();
    if (busy) return;
    const files = event.dataTransfer.files;
    const file = files.item(0);
    if (archiveInput.current) archiveInput.current.value = "";
    setDroppedArchive(null);
    if (files.length !== 1 || !isRecoveryFile(file)) {
      notify(text.archiveInvalid);
      return;
    }
    setDroppedArchive(file);
    notify("");
  }

  async function copyRecoveryCode() {
    if (!recoveryCode) return;
    try {
      await navigator.clipboard.writeText(recoveryCode);
      notify(text.archiveCodeCopied);
    } catch {
      codeOutput.current?.focus();
      codeOutput.current?.select();
      notify(text.archiveCodeSelected);
    }
  }

  function recovery(event: FormEvent<HTMLFormElement>, rehearse = false) {
    event.preventDefault();
    if (busy) return;
    const form = event.currentTarget;
    const formData = new FormData(form);
    const submitter = (event.nativeEvent as SubmitEvent).submitter;
    const showCode =
      !rehearse &&
      submitter instanceof HTMLButtonElement &&
      submitter.value === "code";
    const password = formData.get("password");
    const file = droppedArchive ?? formData.get("archive");
    const pastedCode = String(formData.get("archiveCode") ?? "").trim();
    form.reset();
    if (
      formData.get("confirmed") !== "on" ||
      typeof password !== "string" ||
      password.length < 12 ||
      password.length > 256
    )
      return;
    if (rehearse) {
      setDroppedArchive(null);
      if (archiveSource === "file" && !isRecoveryFile(file)) {
        notify(text.archiveInvalid);
        return;
      }
      if (archiveSource === "code" && !isCanonicalArchiveCode(pastedCode)) {
        notify(text.archiveCodeInvalid);
        return;
      }
    }
    if (showCode) setRecoveryCode("");
    run(
      async (signal) => {
        if (rehearse) {
          const archive = isRecoveryFile(file)
            ? await encodeArchive(file)
            : pastedCode;
          if (signal.aborted) return;
          const response = await post(
            { action: "pairRehearse", password, archive, confirmed: true },
            signal,
          );
          const result = await response.json().catch(() => null);
          if (!response.ok || result?.ready !== true)
            throw new Error("pair recovery check");
          if (!signal.aborted) notify(text.rehearseReady);
          return;
        }
        const response = await post(
          { action: "pairBackup", password, confirmed: true },
          signal,
        );
        if (showCode) {
          const encrypted = await readPairFile(response, signal, archiveLimit);
          if (!encrypted) return;
          const code = await encodeArchive(encrypted);
          if (!signal.aborted && recoveryPanel.current?.open) {
            setRecoveryCode(code);
            notify(text.archiveCodeReady);
          }
          return;
        }
        if (await savePairFile(response, archiveFilename, signal, archiveLimit))
          notify(text.backupStarted);
      },
      rehearse ? text.rehearseFailed : text.backupFailed,
    );
  }

  const addAccountForm = (
    <form method="post" onSubmit={grant} autoComplete="off">
      <label>
        {text.username}
        <input
          name="login"
          maxLength={48}
          required
          autoCapitalize="none"
          spellCheck={false}
          disabled={busy}
        />
      </label>
      {passwordForGuest && (
        <PasswordField label={copy.pair.vpnPassword} name="vpnPassword" autoComplete="new-password"
          required maxLength={127} disabled={busy} generate />
      )}
      <button className="button secondary" type="submit" disabled={busy}>
        {text.grant}
      </button>
      <WorkerQueueStatus actions={["pairAccount"]} intent="grant" />
    </form>
  );

  function editLabel(login: string) {
    return exportDevice && view && <AccountLabelEditor login={login} labels={view.labels} busy={busy}
      save={(label) => account("editLabel", login, undefined, undefined, label)} />;
  }

  function guestActions(login: string) {
    return (
      revoke === login ? (
        <>
          <p>
            {text.revokePrompt} <bdi>{login}</bdi>?
          </p>
          <p>{text.revokeImpact}</p>
          <div className="button-row">
            <button
              className="button primary"
              type="button"
              onClick={() => account("revoke", login)}
              disabled={busy}
            >
              {text.confirmRevoke}
            </button>
            <button
              className="button secondary"
              type="button"
              onClick={() => setRevoke("")}
              disabled={busy}
            >
              {text.cancel}
            </button>
          </div>
        </>
      ) : (
        <ProfileActions login={login} disabled={busy} download={() => download(login)} addToBundle={addToBundle && (() => addToBundle(login))}>
          {exportDevice && <ProfileDownloadOptions login={login} busy={busy} download={exportDevice} needsPassword={passwordForGuest} />}
          {editLabel(login)}
          {exportDevice && passwordForGuest && <details className={styles.downloadNames}>
            <summary>{copy.guests.rotate}</summary>
            <form autoComplete="off" onSubmit={(event) => {
              event.preventDefault();
              const form = event.currentTarget;
              const password = String(new FormData(form).get("vpnPassword") ?? "");
              account("rotate", login, password, () => form.reset());
            }}>
              <fieldset disabled={busy}><legend><bdi>{login}</bdi></legend>
                <PasswordField label={copy.guests.newPassword} name="vpnPassword" autoComplete="new-password" required maxLength={127} generate disabled={busy} />
                <button type="submit" className="button secondary">{copy.guests.confirmRotation}</button></fieldset>
            </form>
          </details>}
          <button
            className="button secondary"
            type="button"
            onClick={() => setRevoke(login)}
            disabled={busy}
          >
            {text.revoke}
          </button>
        </ProfileActions>
      )
    );
  }

  if (connectOnly) return (
    <>
      <ConnectionProfileAction owner={owner} busy={busy} download={download} connectGuide={connectGuide}
        exportDevice={exportDevice} needsPassword={passwordForGuest} />
      <WorkerQueueStatus actions={["pairProfile"]} />
    </>
  );

  return (
    <section hidden={guided && !showAccounts && !showMaintenance && !showOverview && !showProtocols}
      className={guided ? styles.managementPanel : styles.guests} aria-label={text.heading}>
      {!showProtocols && <h3>{guided ? showAccounts ? copy.workspace.areas.accounts : showOverview
        ? text.health : copy.workspace.areas.maintenance : text.heading}</h3>}
      {guided && showAccounts && <AccountActions ready={Boolean(view)} busy={busy} load={refresh}
        loadLabel={view ? undefined : text.refresh} connectGuide={connectGuide}>
        {addAccountForm}
      </AccountActions>}
      {(showOverview || showAccounts && !guided) && <button
        className="button secondary"
        type="button"
        onClick={refresh}
        disabled={busy}
      >
        {text.refresh}
      </button>}
      <WorkerQueueStatus actions={["pairManage"]} />
      {view && showOverview && (
        <>
          {!guided && <h4>{text.health}</h4>}
          <ul className={styles.plan}>
            {(
              [
                [copy.pair.entry, view.entryHealthy],
                [copy.pair.exit, view.exitHealthy],
                [text.dns, view.dnsHealthy],
              ] as const
            ).map(([label, healthy]) => (
              <li key={label}>
                <strong>{label}</strong> ·{" "}
                {healthy ? text.healthy : text.unhealthy}
              </li>
            ))}
          </ul>
          {guided && <p>{copy.workspace.pairDns}</p>}
          {reportProtocols && <SupportReport report={webSupportReport("pair", "installed", reportProtocols.entry, reportProtocols.exit, view)} />}
        </>
      )}
      {showAccounts && (
        <>
          {!guided && <h4>{text.users}</h4>}
          {guided ? (
            <AccountTable owner={owner} users={view?.users ?? []} createdAt={view?.createdAt} actions={(login) =>
              login === owner ? <ProfileActions login={login} disabled={busy} download={() => download(login)}
                addToBundle={addToBundle && (() => addToBundle(login))}>
                {exportDevice && <ProfileDownloadOptions login={login} busy={busy} download={exportDevice} needsPassword={passwordForGuest} />}
                {editLabel(login)}
              </ProfileActions>
                : guestActions(login)
            } />
          ) : (
            <ul className={styles.guestList}>
              <li>
                <strong><span className={styles.adminLabel}>{text.owner}</span><bdi>{owner}</bdi></strong>
                <ProfileActions login={owner} disabled={busy} download={() => download(owner)} />
              </li>
              {view?.users.map((login) => (
                <li key={login}>
                  <strong>
                    <bdi>{login}</bdi>
                  </strong>
                  {guestActions(login)}
                </li>
              ))}
            </ul>
          )}
          <WorkerQueueStatus actions={["pairAccount"]} intent="revoke" />
          <WorkerQueueStatus actions={["pairAccount"]} intent="rotate" />
          <WorkerQueueStatus actions={["pairAccount"]} intent="editLabel" />
          <WorkerQueueStatus actions={["pairProfile"]} intent="guest" />
          {!guided && view && addAccountForm}
        </>
      )}
      <div hidden={!showMaintenance}>
      {discoverReplacement && <ReviewPairReplacement busy={busy} post={post} run={run} notify={notify}
        assistantInvite={assistantInvite}
        savedDemoReview={savedDemoReview} rememberDemoReview={rememberDemoReview}
        recoverMissing={recoverMissing} retainedAddresses={retainedAddresses} resumeReplacementSession={resumeReplacementSession} sampleCandidate={sampleCandidate}
        discover={discoverReplacement} onPasswordVerified={onPasswordVerified} memberReplacement={memberReplacement} updateMember={updateMember} owner={owner} />}
      </div>
      {showMaintenance && <h3>{copy.studio.pairTools}</h3>}
      <div className={guided ? studio.toolGrid : undefined}>
      {showMaintenance && runtimeTools}
      {[false, true].map((rehearse) => (
        <details key={String(rehearse)} hidden={!showMaintenance} className={guided ? studio.disclosure : styles.pairManagementPanel}
          ref={rehearse ? undefined : recoveryPanel}
          onToggle={event => { if (!rehearse && !event.currentTarget.open) setRecoveryCode(""); }}>
          <summary><WorkspaceAction icon={rehearse ? "FolderOpen" : "Archive"}
            title={rehearse ? copy.studio.checkBackup : copy.studio.backup}
            hint={rehearse ? copy.studio.checkBackupHint : copy.studio.backupHint} /></summary>
          <form
            key={String(rehearse)}
            method="post"
            onSubmit={(event) => recovery(event, rehearse)}
            autoComplete="off"
          >
            <h4>{rehearse ? text.rehearse : text.backup}</h4>
            <p>{rehearse ? text.rehearseIntro : text.backupIntro}</p>
            {sampleCandidate && <p>{copy.practicePair.archive}</p>}
            {rehearse && (
              <>
                <div
                  className="button-row"
                  role="group"
                  aria-label={text.archiveSource}
                >
                  <button
                    type="button"
                    className="button secondary"
                    aria-pressed={archiveSource === "file"}
                    onClick={() => selectArchiveSource("file")}
                    disabled={busy}
                  >
                    {text.archiveFileOption}
                  </button>
                  <button
                    type="button"
                    className="button secondary"
                    aria-pressed={archiveSource === "code"}
                    onClick={() => selectArchiveSource("code")}
                    disabled={busy}
                  >
                    {text.archiveCodeOption}
                  </button>
                </div>
                {archiveSource === "file" ? (
                  <label
                    className={styles.archiveDrop}
                    onDragOver={(event) => event.preventDefault()}
                    onDrop={dropArchive}
                  >
                    {text.archive}
                    <span id={archiveHint}>{text.archiveDrop}</span>
                    <input
                      ref={archiveInput}
                      type="file"
                      name="archive"
                      accept=".rookrec,application/octet-stream"
                      aria-describedby={archiveHint}
                      onChange={() => setDroppedArchive(null)}
                      disabled={busy}
                    />
                    {droppedArchive && (
                      <span role="status">
                        {text.archiveSelected} <bdi>{droppedArchive.name}</bdi>
                      </span>
                    )}
                  </label>
                ) : (
                  <label className={styles.archiveDrop}>
                    {text.archiveCode}
                    <textarea
                      className={styles.archiveCode}
                      name="archiveCode"
                      maxLength={archiveCodeLimit}
                      rows={3}
                      wrap="off"
                      autoComplete="off"
                      spellCheck={false}
                      required
                      disabled={busy}
                    />
                  </label>
                )}
              </>
            )}
            <label>
              {text.password}
              <input
                type="password"
                name="password"
                minLength={12}
                maxLength={256}
                required
                autoComplete="off"
                disabled={busy}
              />
              <span>{text.passwordHint}</span>
            </label>
            <label className={styles.check}>
              <input
                type="checkbox"
                name="confirmed"
                required
                disabled={busy}
              />
              {rehearse ? text.rehearseConfirm : text.backupConfirm}
            </label>
            <div className="button-row">
              <button
                className="button secondary"
                type="submit"
                disabled={busy}
              >
                {rehearse ? text.rehearse : text.backup}
              </button>
              {!rehearse && (
                <button
                  className="button secondary"
                  type="submit"
                  value="code"
                  disabled={busy}
                >
                  {text.showArchiveCode}
                </button>
              )}
            </div>
            <WorkerQueueStatus actions={[rehearse ? "pairRehearse" : "pairBackup"]} />
            {!rehearse && recoveryCode && (
              <div className={styles.archiveCodeOutput}>
                <p>{text.archiveCodeIntro}</p>
                <label>
                  {text.archiveCode}
                  <textarea
                    className={styles.archiveCode}
                    ref={codeOutput}
                    value={recoveryCode}
                    readOnly
                    rows={3}
                    wrap="off"
                    spellCheck={false}
                  />
                </label>
                <div className="button-row">
                  <button
                    className="button secondary"
                    type="button"
                    onClick={copyRecoveryCode}
                  >
                    {text.copyArchiveCode}
                  </button>
                  <button
                    className="button secondary"
                    type="button"
                    onClick={() => setRecoveryCode("")}
                  >
                    {text.hideArchiveCode}
                  </button>
                </div>
              </div>
            )}
          </form>
        </details>
      ))}
      {(canReconfigure ? [true, false] : [false]).map((reconfigure) => <details key={String(reconfigure)}
        hidden={!showMaintenance && !(showProtocols && reconfigure)} className={guided ? studio.disclosure : styles.pairManagementPanel}>
        <summary><WorkspaceAction icon={reconfigure ? "Repeat2" : "ShieldMinus"}
          title={reconfigure ? copy.pair.reconfigure.title : text.removal}
          hint={reconfigure ? copy.studio.changePairHint : copy.studio.removePairHint} /></summary>
        <p>{reconfigure ? copy.pair.reconfigure.impact : text.removalSummary}</p>
        {removal?.review && removal.reconfigure === reconfigure ? (
          <form method="post" onSubmit={applyRemoval} autoComplete="off">
            <label>
              {text.removeConfirmation}
              <input
                name="confirmation"
                required
                pattern={removalConfirmation}
                maxLength={removalConfirmation.length}
                spellCheck={false}
                disabled={busy}
              />
            </label>
            <div className="button-row">
              <button className="button primary" type="submit" disabled={busy}>
                {reconfigure ? copy.pair.reconfigure.confirm : text.removeNow}
              </button>
              <button
                className="button secondary"
                type="button"
                disabled={busy}
                onClick={() => setRemoval(undefined)}
              >
                {text.cancel}
              </button>
            </div>
            {assistantInvite !== undefined && resumeReplacementSession && retainedAddresses && <>
              <AssistantReviewedAccess key={removal.review} invite={assistantInvite} session={resumeReplacementSession} mode="pair"
                label={retainedAddresses.entry + " → " + retainedAddresses.exit} disabled={busy} needsForm
                summary={copy.hostedAssistant.pairRemoval} scope={copy.hostedAssistant.maintenanceGrantScope}
                approve={copy.hostedAssistant.approveMaintenance} payload={form => {
                  if (!form) throw new Error("confirmation");
                  return { operation: "pairRemoval", review: removal.review, reconfigure,
                    confirmation: new FormData(form).get("confirmation") };
                }} />
              <button type="button" className="button quiet" disabled={busy} onClick={refreshAfterRemoval}>
                {copy.hostedAssistant.refreshServerState}</button>
            </>}
          </form>
        ) : (
          <button
            className="button secondary"
            type="button"
            disabled={busy}
            onClick={() => reviewRemoval(reconfigure)}
          >
            {reconfigure ? copy.pair.reconfigure.review : text.reviewRemoval}
          </button>
        )}
        {removal?.reconfigure === reconfigure && <WorkerQueueStatus actions={["pairRemoveApply", "pairRemoveReview"]} />}
      </details>)}
      </div>
    </section>
  );
}
