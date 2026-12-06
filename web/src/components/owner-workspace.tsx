"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { encryptOwnerWorkspace, isEncryptedPairRecord, isEncryptedServerRecord, isOwnerWorkspace,
  validOwnerSetupLabel, ownerWorkspaceLimit, unlockOwnerWorkspace, type OwnerSetup } from "@/lib/browser-record-file";
import styles from "./server-setup.module.css";
import { bundleNeedsPassword, bundleProfileKey, packConnectionBundle, selectedVpnSignIn, type BundleProfile } from "@/lib/connection-bundle";
import { singleVpnCatalog, type webSupportReport } from "@/lib/gateway-input.mjs";
import { hostedRequestHeaders, WorkerQueueRateLimited } from "@/lib/hosted-admission-client";
import { useMessages } from "@/i18n/client";
import { formatMessage } from "@/i18n/format";
import { WorkspaceRequestHistory, useWorkerQueue, WorkerQueueCancelled, WorkerQueueContext, WorkerQueueStatus } from "./worker-queue";

export function downloadWorkspaceFile(content: string, filename: string, type = "application/json") {
  downloadFile(new File([content], filename, { type }));
}

export function SupportReport({ report }: { report: ReturnType<typeof webSupportReport> }) {
  const copy = useMessages("manage").supportReport;
  if (!report) return null;
  const content = JSON.stringify(report, null, 2) + "\n";
  return <details className={styles.savedServerRecord}>
    <summary>{copy.title}</summary>
    <p>{copy.help}</p>
    <pre>{content}</pre>
    <button type="button" className="button secondary"
      onClick={() => downloadWorkspaceFile(content, "rookstride-web-support.json")}>{copy.download}</button>
  </details>;
}

function downloadFile(file: File) {
  const link = document.createElement("a");
  const url = URL.createObjectURL(file);
  link.href = url;
  link.download = file.name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function useProfileShare(session: string, notify: (message: string) => void) {
  const { workspace: text, ownerWorkspace } = useMessages("manage");
  type Ready = { file?: File; details?: string; filename: string; showingDetails: boolean; feedback?: string };
  const [ready, setReady] = useState<Ready>();
  const panel = useRef<HTMLDialogElement>(null);
  useEffect(() => { setReady(undefined); }, [session]);
  useEffect(() => { if (ready && !panel.current?.open) panel.current?.showModal(); }, [ready]);
  function readable(profile: BundleProfile, password?: string) {
    const fields = selectedVpnSignIn(profile, password);
    if (fields) return formatMessage(text.signInFields, fields) + "\n" + text.signInTrust[fields.trust];
  }
  function showSignIn(profile: BundleProfile, filename: string, password?: string) {
    const details = readable(profile, password);
    if (!details) return false;
    setReady({ details, filename, showingDetails: true });
    return true;
  }
  function fallback(file: File) {
    downloadFile(file);
    notify(text.shareFallback);
  }
  function prepare(profile: BundleProfile, filename: string) {
    const file = new File([profile.content], filename, { type: "application/octet-stream" });
    const details = readable(profile);
    // File preparation can span an SSH request. The modal's button gives the OS
    // chooser a fresh user gesture on browsers that require transient activation.
    if (typeof navigator.share === "function" && navigator.canShare?.({ files: [file] })) {
      setReady({ file, details, filename, showingDetails: false });
    } else {
      fallback(file);
      if (details && profile.format !== "ikev2") setReady({ details, filename, showingDetails: false });
    }
  }
  const file = ready?.file, details = ready?.details;
  function copyFeedback(message: string) {
    setReady((current) => current && current === ready ? { ...current, feedback: message } : current);
  }
  const title = ready?.showingDetails ? text.viewSignIn : text.shareFile;
  return { prepare, showSignIn, dialog: ready && <dialog ref={panel} aria-label={title} onClose={() => setReady(undefined)}>
    <h3>{title}</h3>
    {ready.showingDetails ? <pre dir="auto" className={styles.signInDetails}>{details}</pre> : <><p><bdi>{ready.filename}</bdi></p><p>{text.shareFileHint}</p></>}
    {ready.feedback && <p role="status">{ready.feedback}</p>}
    <div className="button-row">
      {ready.showingDetails && details ? <>
        <button type="button" className="button secondary" onClick={async () => {
          try { await navigator.clipboard.writeText(details); copyFeedback(text.signInCopied); }
          catch { copyFeedback(text.signInCopyFailed); }
        }}>{text.copySignIn}</button>
        <button type="button" className="button secondary" onClick={() =>
          downloadWorkspaceFile(details, ready.filename.replace(/\.[^.]+$/, "-sign-in.txt"), "text/plain;charset=utf-8")
        }>{text.downloadSignIn}</button>
      </> : ready.details && <button type="button" className="button secondary" onClick={() =>
        setReady({ ...ready, showingDetails: true })}>{text.viewSignIn}</button>}
      {file && !ready.showingDetails && <><button type="button" className="button primary" onClick={async () => {
        try { await navigator.share({ files: [file] }); }
        catch (error) { if (!(error instanceof DOMException && error.name === "AbortError")) fallback(file); }
        finally { panel.current?.close(); }
      }}>{text.chooseRecipient}</button>
      <button type="button" className="button secondary" onClick={() => { downloadFile(file); panel.current?.close(); }}>{text.download}</button></>}
      <button type="button" className="button quiet" onClick={() => panel.current?.close()}>{ownerWorkspace.cancel}</button>
    </div>
  </dialog> };
}

export function ConnectionBundleDraft({ profiles, onRemove, onClear }: {
  profiles: BundleProfile[];
  onRemove: (profile: BundleProfile) => void;
  onClear: () => void;
}) {
  const { ownerWorkspace: copy } = useMessages("manage");
  const [notice, setNotice] = useState("");
  function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const passwords = new Map(profiles.map((profile) => {
      const key = bundleProfileKey(profile);
      return [key, String(data.get(key) ?? "")];
    }));
    try {
      downloadWorkspaceFile(packConnectionBundle(profiles, passwords), "rookstride-connections.rookbundle");
      form.reset();
      onClear();
      setNotice("");
    } catch (error) {
      setNotice(error instanceof Error ? error.message : copy.bundleFailed);
    }
  }
  return <section className={styles.ownerWorkspace} aria-label={copy.bundle}>
    <h3>{copy.share}</h3>
    <form method="post" autoComplete="off" onSubmit={save}>
      <ul className={styles.ownerSetups}>
        {profiles.map((profile) => <li key={bundleProfileKey(profile)}>
          <div><strong>{profile.login}</strong><br /><span>{singleVpnCatalog[profile.format].name} · {profile.address}</span>
            {bundleNeedsPassword(profile) && <label>{copy.vpnPassword}
              <input name={bundleProfileKey(profile)} type="password" autoComplete="off" maxLength={128} required />
            </label>}
          </div>
          <button type="button" className="button quiet" onClick={() => onRemove(profile)}>{copy.removeProfile}</button>
        </li>)}
      </ul>
      <p>{copy.sharePrivately}</p>
      <div className="button-row">
        <button className="button primary">{copy.downloadBundle}</button>
        <button type="button" className="button quiet" onClick={onClear}>{copy.clearBundle}</button>
      </div>
    </form>
    {notice && <p role="alert">{notice}</p>}
  </section>;
}

type OwnerImport =
  | { kind: "locked"; filename: string; file: unknown }
  | { kind: "preview"; filename: string; setups: OwnerSetup[] };

function needsSshPassword({ entry, exit }: OwnerSetup) {
  return !entry.password || Boolean(exit && !exit.password);
}

export function OwnerWorkspace({ setups, checks, onConnect, onLoad, onOpen, onRename, onRemove, onChecking, onCheck }: {
  setups: OwnerSetup[];
  checks: Record<string, string>;
  onConnect: () => void;
  onLoad: (setups: OwnerSetup[]) => boolean;
  onOpen: (setup: OwnerSetup) => void;
  onRename: (setup: OwnerSetup, label: string) => void;
  onRemove: (setup: OwnerSetup) => void;
  onChecking: (value: boolean) => void;
  onCheck: (address: string, status: string) => void;
}) {
  const { ownerWorkspace: copy, hosted, gateway } = useMessages("manage");
  const [pending, setPending] = useState<OwnerImport | null>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [checkingMode, setCheckingMode] = useState<"single" | "pair" | null>(null);
  const checking = checkingMode !== null;
  const blocked = busy || checking || pending !== null;
  const singleQueue = useWorkerQueue(true, "single");
  const pairQueue = useWorkerQueue(true, "pair");
  const fileInput = useRef<HTMLInputElement>(null);
  const fileButton = useRef<HTMLButtonElement>(null);
  const passphraseInput = useRef<HTMLInputElement>(null);
  const previewTitle = useRef<HTMLHeadingElement>(null);
  const listTitle = useRef<HTMLHeadingElement>(null);
  const remainingFrom = useRef<string>(undefined);
  const fileRejected = useRef(false);

  useEffect(() => {
    if (busy) return;
    if (pending?.kind === "locked") passphraseInput.current?.focus();
    if (pending?.kind === "preview") previewTitle.current?.focus();
    if (fileRejected.current) {
      fileRejected.current = false;
      fileButton.current?.focus();
    }
  }, [busy, pending]);

  async function select(file?: File) {
    if (!file) return;
    setPending(null);
    setMessage("");
    setBusy(true);
    try {
      if (file.size > ownerWorkspaceLimit) throw new Error("size");
      const value: unknown = JSON.parse(await file.text());
      if (!isOwnerWorkspace(value) && !isEncryptedServerRecord(value) && !isEncryptedPairRecord(value)) {
        const bundle = value && typeof value === "object" && "kind" in value && value.kind === "rookstride-connections";
        fileRejected.current = true;
        setMessage(bundle ? copy.connectionBundleHere : copy.invalidFile);
        return;
      }
      setPending({ kind: "locked", filename: file.name, file: value });
    } catch {
      fileRejected.current = true;
      setMessage(copy.invalidFile);
    } finally {
      setBusy(false);
      if (fileInput.current) fileInput.current.value = "";
    }
  }

  async function unlock(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending?.kind !== "locked") return;
    const form = event.currentTarget;
    const phrase = String(new FormData(form).get("passphrase") ?? "");
    form.reset();
    setBusy(true);
    setMessage("");
    try {
      const reviewed = await unlockOwnerWorkspace(pending.file, phrase);
      setPending({ kind: "preview", filename: pending.filename, setups: reviewed });
    } catch {
      setMessage(copy.unlockFailed);
    } finally {
      setBusy(false);
    }
  }

  function addSelected(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending?.kind !== "preview") return;
    const data = new FormData(event.currentTarget);
    const selected = pending.setups.filter((_, index) => data.has(`import-${index}`));
    if (!selected.length) {
      setMessage(copy.noImportSelection);
      return;
    }
    if (!onLoad(selected)) {
      setMessage(copy.importConflict);
      return;
    }
    remainingFrom.current = undefined;
    setPending(null);
    setMessage(formatMessage(copy.unlocked, { count: String(selected.length) }));
    listTitle.current?.focus();
  }

  function cancelImport() {
    setPending(null);
    setMessage("");
    fileButton.current?.focus();
  }

  function describeSetup(setup: OwnerSetup) {
    return setup.exit
      ? formatMessage(copy.pairServers, { entry: setup.entry.server.address, exit: setup.exit.server.address })
      : `${hosted.single} · ${setup.entry.server.address}`;
  }

  async function checkAll() {
    if (busy || checking) return;
    onChecking(true);
    setMessage("");
    const start = Math.max(0, setups.findIndex(({ entry }) => entry.server.address === remainingFrom.current));
    remainingFrom.current = undefined;
    try {
      for (const setup of setups.slice(start)) {
        const address = setup.entry.server.address;
        const report = (text: string) => onCheck(address, text);
        if (needsSshPassword(setup)) {
          report(copy.passwordNeeded);
          continue;
        }
        report(copy.checking);
        setCheckingMode(setup.exit ? "pair" : "single");
        const queue = setup.exit ? pairQueue : singleQueue;
        const connection = ({ server, password }: OwnerSetup["entry"]) => {
          const { version: _version, keyType, ...login } = server;
          return { ...login, ...(keyType === "ecdsa-sha2-nistp256" && { keyType }), password };
        };
        const headers = { ...hostedRequestHeaders(""), "Content-Type": "application/json" };
        const payload = setup.exit
          ? { action: "pairAdopt", entry: connection(setup.entry), exit: connection(setup.exit) }
          : { action: "inspect", ...connection(setup.entry), detectPair: true };
        try {
          const response = await queue.request("/vpn/api", payload, { method: "POST", headers,
            body: JSON.stringify(payload), cache: "no-store" });
          if (response.status === 429) throw new WorkerQueueRateLimited();
          const result = await response.json();
          if (response.ok && typeof result.session === "string") {
            const closed = await fetch("/vpn/api", { method: "POST", headers: { ...headers, Authorization: `Bearer ${result.session}` },
              body: JSON.stringify({ action: setup.exit ? "pairClose" : "close" }), cache: "no-store" });
            if (!closed.ok && ![401, 404, 410].includes(closed.status)) throw new Error("close");
          }
          if (response.ok && ["installed", "protocolInstalled"].includes(result.state)) {
            const time = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
            report(formatMessage(copy.verifiedAt, { time }));
          } else if (result.messageKey === "identityMismatch" || result.state === "identityMismatch") {
            report(gateway.identityMismatch);
          } else if (result.state === "passwordExpired" || result.messageKey === "sshPasswordExpired") {
            report(copy.changeExpired);
          } else if (result.messageKey === "sshAuthenticationRejected") {
            report(gateway.sshAuthenticationRejected);
          } else if (result.messageKey === "sshSudoRequired") {
            report(gateway.sshSudoRequired);
          } else if (response.ok && result.state === "pairDetected") {
            report(copy.pairDetected);
          } else if (response.ok && ["ready", "removed", "occupied", "unsupported"].includes(result.state)) {
            report(copy.noRecognizedSetup);
          } else {
            report(copy.checkFailed);
          }
        } catch (error) {
          if (error instanceof WorkerQueueRateLimited) {
            report(copy.checkRateLimited);
            remainingFrom.current = address;
            break;
          }
          report(error instanceof WorkerQueueCancelled ? copy.checkStopped : copy.checkFailed);
          if (error instanceof WorkerQueueCancelled) break;
        }
      }
    } finally {
      setCheckingMode(null);
      onChecking(false);
    }
  }

  return <section className={styles.ownerWorkspace} aria-label={copy.savedSetups}>
    <div className="button-row">
      <button type="button" ref={fileButton} className="button primary" disabled={busy || checking}
        onClick={() => fileInput.current?.click()}>{copy.openAccess}</button>
      <button type="button" className="button secondary" disabled={blocked} onClick={onConnect}>{copy.connectManually}</button>
      <input id="owner-workspace-file" ref={fileInput} type="file" accept=".rookaccess,.json,application/json"
        hidden disabled={busy || checking} onChange={(event) => void select(event.currentTarget.files?.[0])} />
    </div>
    <p>{copy.openHelp}</p>
    {pending?.kind === "locked" && <form method="post" autoComplete="off" onSubmit={(event) => void unlock(event)}>
      <p className={styles.ownerFilename} id="owner-import-file">{pending.filename}</p>
      <label>{copy.passphrase}
        <input ref={passphraseInput} name="passphrase" type="password" autoComplete="off" minLength={12} maxLength={128}
          aria-describedby="owner-import-file owner-passphrase-help owner-import-status" readOnly={busy} required />
      </label>
      <p id="owner-passphrase-help">{copy.unlockHelp}</p>
      <div className="button-row">
        <button className="button primary" disabled={busy}>{copy.unlock}</button>
        <button className="button quiet" type="button" disabled={busy} onClick={cancelImport}>{copy.cancel}</button>
      </div>
    </form>}
    {pending?.kind === "preview" && <form method="post" onSubmit={addSelected}>
      <h3 ref={previewTitle} tabIndex={-1} className={styles.ownerFilename}>
        {formatMessage(copy.reviewFile, { filename: pending.filename })}
      </h3>
      <fieldset>
        <legend>{copy.importSelection}</legend>
        {pending.setups.map((record, index) => <label className={styles.ownerConfirm} key={record.entry.server.address}>
          <input type="checkbox" name={`import-${index}`} defaultChecked />
          <span><strong>{record.label}</strong><br />{describeSetup(record)}<br />
            {needsSshPassword(record) ? copy.passwordNeeded : copy.sshPasswordsIncluded}</span>
        </label>)}
      </fieldset>
      <div className="button-row">
        <button className="button primary">{copy.addSelected}</button>
        <button className="button quiet" type="button" onClick={cancelImport}>{copy.cancel}</button>
      </div>
    </form>}
    <p className={styles.ownerStatus} id="owner-import-status" role="status">{message}</p>
    <h3 ref={listTitle} tabIndex={-1}>{copy.savedSetups}</h3>
    {setups.length === 0 && <p>{copy.empty}</p>}
    {setups.length > 0 && <p>{copy.tabHelp}</p>}
    {setups.length > 0 && <ul className={styles.ownerSetups}>
      {setups.map((setup) => <li key={setup.entry.server.address}>
        <div><strong>{setup.label}</strong><br />
          <span>{describeSetup(setup)}</span>
          <details><summary>{copy.details}</summary>
            {[setup.entry, ...(setup.exit ? [setup.exit] : [])].map(({ server }, index) => <dl key={server.address} className={styles.plan}>
              <dt>{setup.exit ? (index === 0 ? "Entry VPS" : "Exit VPS") : "VPS"}</dt>
              <dd><bdi>{server.sshUser ?? "root"}@{server.address}:{server.sshPort}</bdi></dd>
              <dt>{copy.hostPin}</dt><dd style={{ overflowWrap: "anywhere" }}><bdi>{server.fingerprint}</bdi></dd>
            </dl>)}
            <form onSubmit={(event) => {
              event.preventDefault();
              const label = String(new FormData(event.currentTarget).get("label") ?? "").trim();
              if (!validOwnerSetupLabel(label)) { setMessage(copy.invalidLabel); return; }
              onRename(setup, label);
              setMessage(copy.renamed);
            }}>
              <label>{copy.setupLabel}<input name="label" key={setup.label} defaultValue={setup.label} required maxLength={80} /></label>
              <button className="button secondary" disabled={blocked}>{copy.rename}</button>
            </form>
          </details>
          <p role="status">{checks[setup.entry.server.address] ?? (needsSshPassword(setup) ? copy.passwordNeeded : copy.unchecked)}</p></div>
        <div className="button-row">
          <button type="button" className="button secondary" disabled={blocked} onClick={() => onOpen(setup)} aria-label={formatMessage(copy.openSetup, { setup: setup.label })}>{copy.open}</button>
          <button type="button" className="button quiet" disabled={blocked} onClick={() => {
            onRemove(setup);
            listTitle.current?.focus();
          }} aria-label={formatMessage(copy.removeSetup, { setup: setup.label })}>{copy.remove}</button>
        </div>
      </li>)}
    </ul>}
    {setups.length > 0 && <button type="button" className="button secondary" disabled={blocked}
      onClick={() => void checkAll()}>{copy.check}</button>}
    {checking && <WorkerQueueContext.Provider value={checkingMode === "pair" ? pairQueue.status : singleQueue.status}>
      <WorkerQueueStatus actions={["inspect", "pairAdopt"]} />
    </WorkerQueueContext.Provider>}
    {setups.length > 0 && !pending && <SaveOwnerWorkspace setups={setups} />}
    <WorkspaceRequestHistory />
  </section>;
}

export function SaveOwnerWorkspace({ setups, compact = false, onSaved }: {
  setups: OwnerSetup[];
  compact?: boolean;
  onSaved?: (setups: OwnerSetup[]) => void;
}) {
  const { ownerWorkspace: copy } = useMessages("manage");
  const [visible, setVisible] = useState(false);
  const [include, setInclude] = useState(compact);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const phrase = String(data.get("passphrase") ?? "");
    if (phrase !== data.get("repeat")) {
      setNotice(copy.repeatHelp);
      return;
    }
    const selectedSetups = setups.flatMap(({ label, entry, exit }, index) => {
      if (!compact && !data.has(`setup-${index}`)) return [];
      const member = (role: string, record: OwnerSetup["entry"]) => {
        const password = include ? String(data.get(`${role}-${index}`) ?? "") || record.password : undefined;
        return { server: record.server, ...(password && { password }) };
      };
      const savedLabel = String(data.get(`label-${index}`) ?? "").trim() || label;
      return [{ label: savedLabel, entry: member("entry", entry), ...(exit && { exit: member("exit", exit) }) }];
    });
    if (selectedSetups.length === 0) {
      setNotice(copy.chooseSetups);
      return;
    }
    if (selectedSetups.some(({ entry, exit }) => entry.password === phrase || exit?.password === phrase)) {
      setNotice(copy.differentPassphrase);
      return;
    }
    form.reset();
    setBusy(true);
    setNotice("");
    try {
      downloadWorkspaceFile(await encryptOwnerWorkspace(selectedSetups, phrase), "rookstride-owner.rookaccess");
      onSaved?.(selectedSetups);
      setVisible(false);
      setInclude(compact);
      setNotice(copy.downloaded);
    } catch {
      setNotice(copy.downloadFailed);
    } finally {
      setBusy(false);
    }
  }

  return <div className={compact ? styles.ownerWorkspace : undefined}>
    {!visible && <button type="button" className="button secondary" onClick={() => { setNotice(""); setVisible(true); }}>{copy.save}</button>}
    {visible && <form method="post" autoComplete="off" onSubmit={(event) => void save(event)}>
      <p>{compact ? copy.saveForManagement : copy.saveHelp}</p>
      <fieldset disabled={busy}>
        <legend>{compact ? copy.save : copy.setupsToSave}</legend>
        {!compact && setups.map(({ label, entry }, index) => <div key={entry.server.address}>
          <label className={styles.ownerConfirm}><input type="checkbox" name={`setup-${index}`} defaultChecked />{label}</label>
          <label>{formatMessage(copy.setupName, { address: entry.server.address })}
            <input name={`label-${index}`} defaultValue={label} maxLength={80} />
          </label>
        </div>)}
        <label>{copy.passphrase} <input type="password" name="passphrase" autoComplete="new-password" minLength={12} maxLength={128} required /></label>
        <label>{copy.repeat} <input type="password" name="repeat" autoComplete="new-password" minLength={12} maxLength={128} required /></label>
        <label className={styles.ownerConfirm}><input type="checkbox" checked={include} onChange={(event) => setInclude(event.currentTarget.checked)} />{copy.includePasswords}</label>
        {include && setups.flatMap(({ label, entry, exit }, index) => ([{ role: "entry", member: entry }, { role: "exit", member: exit }]
          .filter(({ member }) => member && !member.password)
          .map(({ role, member }) => <label key={`${role}-${index}`}>{formatMessage(copy.optionalPassword, { setup: label, address: member?.server.address ?? "" })}
            <input type="password" name={`${role}-${index}`} autoComplete="off" maxLength={512} required={compact} />
          </label>)))}
        <div className="button-row">
          <button className="button primary">{copy.download}</button>
          <button className="button quiet" type="button" onClick={() => { setVisible(false); setInclude(compact); setNotice(""); }}>{copy.cancel}</button>
        </div>
      </fieldset>
    </form>}
    {notice && <p role="status">{notice}</p>}
  </div>;
}
