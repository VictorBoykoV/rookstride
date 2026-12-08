"use client";

import { AssistantPairReplacement } from "./assistant-pair-replacement";

import { useEffect, useState, type FormEvent } from "react";
import { formatMessage } from "@/i18n/format";
import { useMessages } from "@/i18n/client";
import type { OwnerSetup } from "@/lib/browser-record-file";
import { pairProfileExtension, readServerRecord } from "@/lib/gateway-input.mjs";
import { gatewayMessage } from "@/lib/gateway-messages";
import { PasswordField, ServerConnectionFields, readServerConnection, useHostKeyReview } from "./server-connection-fields";
import { useSshPasswordRenewal, type RenewedPassword } from "./ssh-password-renewal";
import { PairRoleCommands, SamplePairServer, savePairFile, type SampleCandidate } from "./pair-management";
import { WorkerQueueStatus } from "./worker-queue";

type Role = "entry" | "exit";
type Decision = { format: "rookstride-pair-decision-v1"; decision: string;
  entry: OwnerSetup["entry"]["server"]; exit: OwnerSetup["entry"]["server"] };
export type RecoveryView = {
  bookmark?: Decision;
  review: string;
  role: Role;
  state: "reviewed" | "working" | "clientCheck" | "accepted" | "attention";
  attempted?: "prepare" | "accept";
  retired: string;
  expectedExitIp?: string;
  pair: Record<Role, { address: string; os: string }> & {
    login: string; entryProtocol?: Parameters<typeof pairProfileExtension>[0]; exitProtocol?: string;
  };
};

type Request = (body: { action: string; [key: string]: unknown }, session?: string, signal?: AbortSignal) => Promise<Response>;

export function PairMemberRecovery({ setup, view, setView, session, setSession, send, run, busy,
  notify, accepted, cancel, onPasswordVerified, initialRole, releaseManagement, sampleCandidate, assistantInvite }: {
  assistantInvite?: string;
  setup?: OwnerSetup;
  view?: RecoveryView;
  setView: (v: RecoveryView) => void;
  session: string;
  setSession: (v: string) => void;
  send: Request;
  run: (work: (signal: AbortSignal) => Promise<void>) => void;
  busy: boolean;
  notify: (message: string) => void;
  accepted: (signal: AbortSignal) => Promise<void>;
  cancel: () => void;
  onPasswordVerified?: RenewedPassword;
  initialRole?: Role;
  sampleCandidate?: SampleCandidate;
  releaseManagement?: (signal: AbortSignal) => Promise<boolean>;
}) {
  const copy = useMessages("manage");
  const text = copy.pair.replacement;
  const labels = copy.pair.missingMember;
  const [bookmark, setBookmark] = useState<Decision>();
  const [choice, choose] = useState<Role | undefined>(initialRole);
  const [verified, confirmTraffic] = useState(false);
  const pin = useHostKeyReview();
  const renewal = useSshPasswordRenewal(onPasswordVerified);
  const role = view?.role ?? choice ?? "exit";
  const retained = role === "entry" ? "exit" : "entry";
  const surviving = setup?.[retained];
  const retired = setup?.[role];

  async function openFile(file?: File) {
    if (!file) return;
    try {
      if (file.size > 8192) throw new Error("size");
      const record = JSON.parse(await file.text());
      if (record?.format !== "rookstride-pair-decision-v1" || !/^[A-Za-z0-9_-]{60,6000}$/.test(record.decision) ||
          !readServerRecord(record.entry) || !readServerRecord(record.exit)) throw new Error("record");
      setBookmark(record);
    } catch {
      setBookmark(undefined);
      notify(labels.badFile);
    }
  }

  function reconnect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!bookmark) return;
    const form = event.currentTarget;
    const fields = new FormData(form);
    const connection = (member: Role) => {
      const { version: _version, keyType, ...record } = bookmark[member];
      return { ...record, ...(keyType === "ecdsa-sha2-nistp256" && { keyType }), password: String(fields.get(member) ?? "") };
    };
    const nodes = { entry: connection("entry"), exit: connection("exit") };
    run(async (signal) => {
      const response = await renewal.check(nodes, () => send({ action: "pairRecoverReconnect", decision: bookmark.decision, ...nodes },
        undefined, signal), (body) => send(body, undefined, signal));
      form.reset();
      if (!response || signal.aborted) return;
      const result = await response.json();
      if (!response.ok) return notify(gatewayMessage(copy.gateway, result.messageKey, copy.gateway.pairReplacementChanged));
      if (!/^[A-Za-z0-9_-]{43}$/.test(result.session) || result.recovery?.state !== "clientCheck") throw new Error("Decision");
      setSession(result.session);
      setView(result.recovery);
      setBookmark(undefined);
    });
  }

  async function inspect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!surviving || !retired) return;
    const form = event.currentTarget;
    const fields = new FormData(form);
    const candidate = readServerConnection(fields);
    const { version: _version, keyType, ...record } = surviving.server;
    const survivor = { ...record, ...(keyType === "ecdsa-sha2-nistp256" && { keyType }),
      password: String(fields.get("survivorPassword") ?? "") };
    const login = String(fields.get("login") ?? "");
    run(async (signal) => {
      if (!candidate.fingerprint && !await pin.review([{ label: `New ${role} VPS`, connection: candidate }],
        (body) => send(body, undefined, signal), true)) return;
      if (signal.aborted || releaseManagement && !await releaseManagement(signal)) return;
      const nodes = { [role]: candidate, [retained]: survivor };
      const body = { action: "pairRecoverReview", role, ...nodes, retired: retired.server, ...(role === "entry" && { login }) };
      const response = await renewal.check(nodes, () => send(body, undefined, signal), (request) => send(request, undefined, signal));
      form.reset();
      candidate.password = null;
      survivor.password = "";
      if (!response || signal.aborted) return;
      const result = await response.json();
      if (!response.ok) return notify(gatewayMessage(copy.gateway, result.messageKey, copy.gateway.inspectionUnavailable));
      if (!/^[A-Za-z0-9_-]{43}$/.test(result.session) || !/^[a-f0-9]{32}$/.test(result.recovery?.review) ||
          result.recovery.role !== role || result.recovery.pair?.[role]?.address !== candidate.address)
        throw new Error("Invalid recovery review");
      setSession(result.session);
      setView(result.recovery);
    });
  }

  useEffect(() => {
    if (!session || !view || view.state !== "working") return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function check() {
      try {
        const response = await send({ action: "pairStatus" }, session, controller.signal);
        if (!response.ok) throw new Error("Session ended");
        const result = await response.json();
        if (controller.signal.aborted) return;
        if (result.state === "installed") { await accepted(controller.signal); return; }
        if (result.recovery?.review !== view?.review) throw new Error("Review changed");
        setView(result.recovery);
      } catch {
        if (!controller.signal.aborted) notify(copy.gateway.inspectionUnavailable);
      }
      if (!controller.signal.aborted) timer = setTimeout(check, 2500);
    }
    timer = setTimeout(check, 1200);
    return () => { clearTimeout(timer); controller.abort(); };
  }, [view?.state, view?.review, session, send, accepted, setView, notify, copy.gateway.inspectionUnavailable]);

  function advance(action: "prepare" | "accept") {
    if (!view || (action === "accept" && !verified)) return;
    run(async (signal) => {
      const response = await send(action === "prepare"
        ? { action: "pairReplacementApply", review: view.review, confirmed: true }
        : { action: "pairReplacementFinish", review: view.review, operation: "accept", confirmed: true },
      session, signal);
      const result = await response.json();
      if (!response.ok) return notify(gatewayMessage(copy.gateway, result.messageKey, copy.gateway.pairReplacementChanged));
      setView({ ...view, ...result });
    });
  }

  function download() {
    if (!view) return;
    run(async (signal) => {
      const response = await send({ action: "pairReplacementProfile", review: view.review, login: view.pair.login }, session, signal);
      const filename = `rookstride-${view.pair.login}.${pairProfileExtension(view.pair.entryProtocol)}`;
      if (!await savePairFile(response, filename, signal)) throw new Error("Profile unavailable");
    });
  }

  return <section className="workspace-card">
    <h2>{choice || view ? `Replace unreachable ${role} VPS` : labels.title}</h2>
    {setup && <p>{setup.label} · {copy.hosted.double}</p>}
    {pin.dialog}{renewal.dialog}
    {!view && !initialRole && <details open={!setup || Boolean(bookmark)}><summary>{labels.reopen}</summary>
      <label>{labels.receipt}<input type="file" accept=".rookdecision,.json" disabled={busy}
        onChange={(event) => void openFile(event.currentTarget.files?.[0])} /></label>
      {bookmark && <form method="post" autoComplete="off" onSubmit={reconnect}><fieldset disabled={busy}>
        {(["entry", "exit"] as const).map(member => <div key={member}>
          <p>{copy.pair[member]} · <bdi>{bookmark[member].address}</bdi><br/><bdi>{bookmark[member].fingerprint}</bdi></p>
          <PasswordField name={member} label={formatMessage(labels.password, { role: copy.pair[member] })} required maxLength={512} autoComplete="off" />
        </div>)}
        <button className="button primary">{labels.reopenCheck}</button>
      </fieldset></form>}
    </details>}
    {!view && (!setup || !choice) && <button type="button" className="button quiet" disabled={busy} onClick={cancel}>{copy.pair.management.cancel}</button>}
    {!view && setup && !bookmark && !initialRole && <PairRoleCommands selected={choice} busy={busy} choose={choose} />}
    {!view && setup && choice && !bookmark && <form key={choice} method="post" onSubmit={inspect} autoComplete="off">
      <fieldset disabled={busy}>
        <p>{formatMessage(labels.previous, { retained: copy.pair[retained], survivor: surviving?.server.address ?? "", role: copy.pair[role], retired: retired?.server.address ?? "" })}</p>
        <p>{role === "exit" ? labels.exitImpact : copy.studio.entryImpact}</p>
        {releaseManagement && <p>{copy.studio.recoveryHandoff}</p>}
        {sampleCandidate ? <label>{formatMessage(labels.survivorPassword, { role: copy.pair[retained] })}
          <input name="survivorPassword" value={copy.practice.examplePassword} readOnly /></label> :
          <PasswordField key={role} name="survivorPassword" label={formatMessage(labels.survivorPassword, { role: copy.pair[retained] })}
            defaultValue={surviving?.password} autoComplete="off" maxLength={512} required />}
        <h4>{formatMessage(labels.candidate, { role: copy.pair[role] })}</h4>
        {sampleCandidate ? <SamplePairServer server={sampleCandidate(role)} /> : <ServerConnectionFields allowDiscovery allowEcdsa />}
        {role === "entry" && <label>{labels.account}<input name="login" defaultValue="admin" required maxLength={48}
          pattern="[A-Za-z0-9][A-Za-z0-9_\-]{0,47}" autoComplete="off" /></label>}
        <button className="button primary">{labels.check}</button>
        <button className="button quiet" type="button" onClick={cancel}>{copy.pair.management.cancel}</button>
      </fieldset>
    </form>}
    <WorkerQueueStatus actions={["discoverHostKey", "pairRecoverReview", "pairRecoverReconnect", "pairReplacementApply", "pairReplacementFinish", "pairReplacementProfile"]} />
    {view && <div>
      <p>{formatMessage(labels.next, { retained: copy.pair[retained], survivor: view.pair[retained].address, role: copy.pair[role], retired: view.retired, candidate: view.pair[role].address })}</p>
      <p>{role === "exit" ? labels.exitImpact :
        formatMessage(labels.entryImpact, { login: view.pair.login })}</p>
      {view.state === "reviewed" && <div className="button-row">
        <button type="button" className="button primary" disabled={busy} onClick={() => advance("prepare")}>{formatMessage(labels.prepare, { role: copy.pair[role] })}</button>
        <button className="button quiet" type="button" disabled={busy} onClick={cancel}>{copy.pair.management.cancel}</button>
      </div>}
      {view.state === "working" && <p role="status">{text.working}</p>}
      {(view.state === "clientCheck" || view.state === "attention" && view.attempted === "accept") && <>
        {view.bookmark && <div>
          <button type="button" className="button secondary" disabled={busy} onClick={() => {
            const response = new Response(JSON.stringify(view.bookmark), { headers: { "Content-Type": "application/octet-stream" } });
            run(async signal => { if (!await savePairFile(response, "rookstride-pair.rookdecision", signal)) throw new Error("Receipt"); });
          }}>{labels.saveReceipt}</button>
          <p>{labels.receiptHelp}</p>
        </div>}
        {role === "entry" && <button type="button" className="button secondary" disabled={busy} onClick={download}>{text.updatedProfile}</button>}
        {sampleCandidate ? <><p>{copy.practicePair.deviceCheck}</p><p>{copy.studio.expected} · <bdi>{view.expectedExitIp}</bdi></p></> :
          <p>{formatMessage(role === "entry" ? labels.checkEntry : labels.checkExit, { address: view.expectedExitIp ?? "" })}</p>}
        <label><input type="checkbox" checked={verified} onChange={(event) => confirmTraffic(event.target.checked)} /> {sampleCandidate ? copy.practicePair.confirm : labels.confirm}</label>
        <button type="button" className="button primary" disabled={busy || !verified} onClick={() => advance("accept")}>{sampleCandidate ? copy.practicePair.accept : formatMessage(labels.accept, { role: copy.pair[role] })}</button>
      </>}
      {view.state === "attention" && view.attempted === "prepare" && <p role="status">{text.attention}
        <button type="button" className="button secondary" disabled={busy} onClick={() => advance("prepare")}>{text.resume}</button></p>}
      {assistantInvite !== undefined && <AssistantPairReplacement invite={assistantInvite} session={session} role={role}
        review={view.review} label={copy.pair[role] + " · " + view.pair[role].address} lost progress={view}
        busy={busy} verified={verified} refresh={() => run(async signal => {
          const response = await send({ action: "pairStatus" }, session, signal);
          if (!response.ok || signal.aborted) return;
          const status = await response.json();
          if (status.state === "installed") await accepted(signal);
          else if (status.recovery?.review === view.review) setView(status.recovery);
        })} />}
    </div>}
  </section>;
}
