"use client";

import { useRef, useState, type FormEvent } from "react";
import { encryptOwnerWorkspace, isEncryptedPairRecord, isEncryptedServerRecord, isOwnerWorkspace,
  ownerWorkspaceLimit, unlockOwnerWorkspace, type OwnerSetup } from "@/lib/browser-record-file";
import styles from "./server-setup.module.css";
import { bundleNeedsPassword, bundleProfileKey, packConnectionBundle, type BundleProfile } from "@/lib/connection-bundle";
import { singleVpnCatalog } from "@/lib/gateway-input.mjs";
import { hostedRequestHeaders } from "@/lib/hosted-admission-client";
import { useMessages } from "@/i18n/client";
import { formatMessage } from "@/i18n/format";
import { useWorkerQueue, WorkerQueueCancelled, WorkerQueueContext, WorkerQueueStatus } from "./worker-queue";

export function downloadWorkspaceFile(content: string, filename: string) {
  const link = document.createElement("a");
  const url = URL.createObjectURL(new Blob([content], { type: "application/json" }));
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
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

export function OwnerWorkspace({ setups, checks, onLoad, onOpen, onRemove, onChecking, onCheck }: {
  setups: OwnerSetup[];
  checks: Record<string, string>;
  onLoad: (setups: OwnerSetup[]) => boolean;
  onOpen: (setup: OwnerSetup) => void;
  onRemove: (setup: OwnerSetup) => void;
  onChecking: (value: boolean) => void;
  onCheck: (address: string, status: string) => void;
}) {
  const { ownerWorkspace: copy, hosted } = useMessages("manage");
  const [locked, setLocked] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [checkingMode, setCheckingMode] = useState<"single" | "pair" | null>(null);
  const checking = checkingMode !== null;
  const singleQueue = useWorkerQueue(true, "single");
  const pairQueue = useWorkerQueue(true, "pair");
  const fileInput = useRef<HTMLInputElement>(null);
  const remainingFrom = useRef<string>(undefined);

  async function select(file?: File) {
    setLocked(null);
    setMessage("");
    if (!file) return;
    setBusy(true);
    try {
      if (file.size > ownerWorkspaceLimit) throw new Error("size");
      const value: unknown = JSON.parse(await file.text());
      if (!isOwnerWorkspace(value) && !isEncryptedServerRecord(value) && !isEncryptedPairRecord(value)) throw new Error("file");
      setLocked(value);
    } catch {
      setMessage(copy.invalidFile);
    } finally {
      setBusy(false);
      if (fileInput.current) fileInput.current.value = "";
    }
  }

  async function unlock(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const phrase = String(new FormData(form).get("passphrase") ?? "");
    form.reset();
    setBusy(true);
    setMessage("");
    try {
      if (!onLoad(await unlockOwnerWorkspace(locked, phrase))) {
        setMessage(copy.importConflict);
        setLocked(null);
        return;
      }
      remainingFrom.current = undefined;
      setLocked(null);
      setMessage(copy.unlocked);
    } catch {
      setMessage(copy.unlockFailed);
    } finally {
      setBusy(false);
    }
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
        if (!setup.entry.password || (setup.exit && !setup.exit.password)) {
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
          if (response.status === 429) {
            report(copy.checkRateLimited);
            remainingFrom.current = address;
            break;
          }
          const result = await response.json();
          if (response.ok && typeof result.session === "string") {
            const closed = await fetch("/vpn/api", { method: "POST", headers: { ...headers, Authorization: `Bearer ${result.session}` },
              body: JSON.stringify({ action: setup.exit ? "pairClose" : "close" }), cache: "no-store" });
            if (!closed.ok && ![401, 404, 410].includes(closed.status)) throw new Error("close");
          }
          const verified = response.ok && ["installed", "protocolInstalled"].includes(result.state);
          report(verified ? formatMessage(copy.verifiedAt, { time: new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) }) : copy.checkFailed);
        } catch (error) {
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
    <h3>{copy.savedSetups}</h3>
    {setups.length > 0 && <ul className={styles.ownerSetups}>
      {setups.map((setup) => <li key={setup.entry.server.address}>
        <div><strong>{setup.label}</strong><br />
          <span>{setup.exit ? hosted.double : hosted.single} · {setup.entry.server.address}
            {setup.exit && ` → ${setup.exit.server.address}`}</span>
          <p role="status">{checks[setup.entry.server.address] ?? copy.unchecked}</p></div>
        <div className="button-row">
          <button type="button" className="button secondary" disabled={busy || checking} onClick={() => onOpen(setup)} aria-label={formatMessage(copy.openSetup, { setup: setup.label })}>{copy.open}</button>
          <button type="button" className="button quiet" disabled={busy || checking} onClick={() => onRemove(setup)} aria-label={formatMessage(copy.removeSetup, { setup: setup.label })}>{copy.remove}</button>
        </div>
      </li>)}
    </ul>}
    {setups.length > 0 && <button type="button" className="button secondary" disabled={busy || checking || locked !== null}
      onClick={() => void checkAll()}>{copy.check}</button>}
    {checking && <WorkerQueueContext.Provider value={checkingMode === "pair" ? pairQueue.status : singleQueue.status}>
      <WorkerQueueStatus actions={["inspect", "pairAdopt"]} />
    </WorkerQueueContext.Provider>}
    <label htmlFor="owner-workspace-file">{copy.openAccess}</label>
    <input id="owner-workspace-file" ref={fileInput} type="file" accept=".rookaccess,.json,application/json"
      disabled={busy || checking} onChange={(event) => void select(event.currentTarget.files?.[0])} />
    {locked !== null && <form method="post" autoComplete="off" onSubmit={(event) => void unlock(event)}>
      <label>{copy.passphrase} <input name="passphrase" type="password" autoComplete="off" minLength={12} maxLength={128} required /></label>
      <div className="button-row">
        <button className="button primary" disabled={busy}>{copy.unlock}</button>
        <button className="button quiet" type="button" disabled={busy} onClick={() => setLocked(null)}>{copy.cancel}</button>
      </div>
    </form>}
    {message && <p role="status">{message}</p>}
    {setups.length > 0 && <SaveOwnerWorkspace setups={setups} />}
  </section>;
}

function SaveOwnerWorkspace({ setups }: { setups: OwnerSetup[] }) {
  const { ownerWorkspace: copy } = useMessages("manage");
  const [visible, setVisible] = useState(false);
  const [include, setInclude] = useState(false);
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
      if (!data.has(`setup-${index}`)) return [];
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
    form.reset();
    setBusy(true);
    setNotice("");
    try {
      downloadWorkspaceFile(await encryptOwnerWorkspace(selectedSetups, phrase), "rookstride-owner.rookaccess");
      setVisible(false);
      setInclude(false);
      setNotice(copy.downloaded);
    } catch {
      setNotice(copy.downloadFailed);
    } finally {
      setBusy(false);
    }
  }

  return <div>
    {!visible && <button type="button" className="button secondary" onClick={() => { setNotice(""); setVisible(true); }}>{copy.save}</button>}
    {visible && <form method="post" autoComplete="off" onSubmit={(event) => void save(event)}>
      <fieldset disabled={busy}>
        <legend>{copy.setupsToSave}</legend>
        {setups.map(({ label, entry }, index) => <div key={entry.server.address}>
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
            <input type="password" name={`${role}-${index}`} autoComplete="off" maxLength={512} />
          </label>)))}
        <div className="button-row">
          <button className="button primary">{copy.download}</button>
          <button className="button quiet" type="button" onClick={() => { setVisible(false); setInclude(false); setNotice(""); }}>{copy.cancel}</button>
        </div>
      </fieldset>
    </form>}
    {notice && <p role="status">{notice}</p>}
  </div>;
}
