"use client";

import { useEffect, useId, useRef, useState, type ChangeEvent, type FormEvent, type InputHTMLAttributes, type RefObject } from "react";
import { useMessages } from "@/i18n/client";
import { formatMessage } from "@/i18n/format";
import { encryptPairRecord, encryptServerRecord, isEncryptedPairRecord, isEncryptedServerRecord, serverRecordFileLimit, unlockPairRecord, unlockServerRecord } from "@/lib/browser-record-file";
import { readServerRecord } from "@/lib/gateway-input.mjs";
import { gatewayMessage } from "@/lib/gateway-messages";
import { Icon } from "./icons";
import styles from "./server-setup.module.css";

const fingerprintPattern = String.raw`SHA256:[A-Za-z0-9+\/]{43}`;
const validFingerprint = new RegExp(`^${fingerprintPattern}$`);

export function PasswordField({ label, generate, ...input }: InputHTMLAttributes<HTMLInputElement> & {
  label: string;
  generate?: boolean;
}) {
  const copy = useMessages("manage");
  const id = useId();
  const field = useRef<HTMLInputElement>(null);
  const [visible, setVisible] = useState(false);
  return <div className={styles.passwordField}>
    <label htmlFor={id}>{label}</label>
    <div className={styles.passwordRow}>
      <input {...input} ref={field} id={id} type={visible ? "text" : "password"} />
      <button type="button" className={`button secondary ${styles.passwordToggle}`}
        aria-label={visible ? copy.live.hidePassword : copy.live.showPassword} aria-controls={id}
        disabled={input.disabled}
        onClick={() => setVisible(!visible)}>
        <Icon name={visible ? "eye-off" : "eye"} width={22} height={22} />
      </button>
    </div>
    {generate && <button type="button" className="button quiet" disabled={input.disabled} onClick={() => {
      if (!field.current) return;
      const bytes = crypto.getRandomValues(new Uint8Array(18));
      field.current.value = btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_");
      field.current.focus();
    }}>{copy.workspace.generatePassword}</button>}
  </div>;
}

export type ServerConnection = {
  address: string;
  sshPort: number;
  fingerprint: string;
  password: FormDataEntryValue | null;
  sshUser?: string;
  keyType?: "ecdsa-sha2-nistp256";
};

type HostKey = Pick<ServerConnection, "address" | "sshPort" | "fingerprint"> & {
  label?: string;
};

export type ServerRecord = NonNullable<ReturnType<typeof readServerRecord>>;
export type DetectedPair = { role: "entry" | "exit"; peerAddress: string; connection: ServerRecord; renewed?: boolean };

export function readServerConnection(data: FormData, prefix = ""): ServerConnection {
  const sshUser = String(data.get(prefix + "sshUser") ?? "").trim() || "root";
  return {
    address: String(data.get(prefix + "address") ?? "").trim(),
    sshPort: Number(data.get(prefix + "sshPort")),
    fingerprint: String(data.get(prefix + "fingerprint") ?? "").trim(),
    password: data.get(prefix + "password"),
    ...(sshUser !== "root" && { sshUser }),
    ...(data.get(prefix + "keyType") === "ecdsa-sha2-nistp256" && { keyType: "ecdsa-sha2-nistp256" }),
  };
}

export function clearServerPassword(form: HTMLFormElement, data: FormData, prefix = "") {
  const name = prefix + "password";
  (form.elements.namedItem(name) as HTMLInputElement).value = "";
  data.delete(name);
}

export function pinServerConnection(form: HTMLFormElement, connection: ServerConnection, prefix = "") {
  const fingerprint = form.elements.namedItem(prefix + "fingerprint") as HTMLInputElement;
  fingerprint.value = connection.fingerprint;
  const keyType = form.elements.namedItem(prefix + "keyType") as HTMLSelectElement | null;
  if (keyType) keyType.value = connection.keyType ?? "ssh-ed25519";
}

export function fillServerRecord(form: HTMLFormElement, record: ServerRecord, prefix = "", password = "") {
  for (const [name, value] of Object.entries({
    address: record.address, sshPort: String(record.sshPort), fingerprint: record.fingerprint,
    sshUser: record.sshUser ?? "root", password,
  })) {
    (form.elements.namedItem(prefix + name) as HTMLInputElement).value = value;
  }
  const keyType = form.elements.namedItem(prefix + "keyType") as HTMLSelectElement | null;
  if (keyType) keyType.value = record.keyType ?? "ssh-ed25519";
}

export function SavedServerRecordInput({ form, prefix = "", label, allowEcdsa, onImport, pair = false }: {
  form: RefObject<HTMLFormElement | null>;
  prefix?: string;
  label?: string;
  allowEcdsa: boolean;
  onImport: () => void;
  pair?: boolean;
}) {
  const { hosted: { connectionRecord: copy }, live: text } = useMessages("manage");
  const [locked, setLocked] = useState<{ value: unknown; file: string }>();
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const phrase = useRef<HTMLInputElement>(null);

  function fill(server: ServerRecord, password?: string) {
    if (!form.current || (!allowEcdsa && server.version !== 1)) throw new Error("record");
    fillServerRecord(form.current, server, prefix, password);
    onImport();
  }

  async function select(event: ChangeEvent<HTMLInputElement>) {
    const input = event.currentTarget;
    const file = input.files?.[0];
    if (!file || !form.current || busy) return;
    setBusy(true);
    setLocked(undefined);
    setMessage("");
    setError("");
    for (const fieldPrefix of pair ? ["entry-", "exit-"] : [prefix])
      clearServerPassword(form.current, new FormData(form.current), fieldPrefix);
    try {
      const value: unknown = file.size <= serverRecordFileLimit ? JSON.parse(await file.text()) : null;
      if (!input.isConnected) return;
      const record = pair ? null : readServerRecord(value);
      if (record) {
        fill(record);
        setMessage(formatMessage(copy.loaded, { file: file.name }));
      } else if (pair ? isEncryptedPairRecord(value) : isEncryptedServerRecord(value)) {
        setLocked({ value, file: file.name });
        setMessage(formatMessage(copy.locked, { file: file.name }));
      } else throw new Error("record");
    } catch {
      setError(text.notices.serverRecordInvalid);
    } finally {
      setBusy(false);
    }
  }

  async function unlock() {
    const field = phrase.current;
    if (!locked || !field?.value || busy) return;
    setError("");
    setBusy(true);
    const passphrase = field.value;
    field.value = "";
    try {
      if (pair) {
        const { entry, exit } = await unlockPairRecord(locked.value, passphrase);
        if (!field.isConnected || !form.current) return;
        fillServerRecord(form.current, entry.server, "entry-", entry.password);
        fillServerRecord(form.current, exit.server, "exit-", exit.password);
        onImport();
      } else {
        const { server, password } = await unlockServerRecord(locked.value, passphrase);
        if (!field.isConnected) return;
        fill(server, password);
      }
      setMessage(formatMessage(copy.unlocked, { file: locked.file }));
      setLocked(undefined);
    } catch {
      setError(copy.unlockFailed);
    } finally {
      setBusy(false);
    }
  }

  return <div className={styles.savedServerRecord}>
    <label>
      {label ?? text.reopen}
      <input type="file" accept={pair ? ".rookaccess,.json,application/octet-stream,application/json" : ".json,application/json"} disabled={busy}
        onClick={(event) => { event.currentTarget.value = ""; }} onChange={select} />
    </label>
    {message && <p className={styles.recordFeedback} role="status">{message}</p>}
    {error && <p className={styles.recordFeedback} role="alert">{error}</p>}
    {locked && <>
      <label>
        {copy.passphrase}
        <input ref={phrase} type="password" minLength={12} maxLength={128} autoComplete="off" disabled={busy}
          onKeyDown={(event) => {
            if (event.key === "Enter") {
              event.preventDefault();
              void unlock();
            }
          }} />
      </label>
      <button type="button" className="button secondary" disabled={busy} onClick={() => void unlock()}>{copy.unlock}</button>
    </>}
  </div>;
}

export function EncryptedServerRecordDownload({ server, exitServer, filename, role, disabled, save }: {
  server: ServerRecord;
  exitServer?: ServerRecord;
  filename: string;
  role?: string;
  disabled: boolean;
  save: (file: Blob, name: string) => void | Promise<void>;
}) {
  const { hosted: { connectionRecord: copy }, pair: pairText } = useMessages("manage");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  async function download(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || disabled) return;
    setError("");
    setNotice("");
    const form = event.currentTarget;
    const fields = new FormData(form);
    const passphrase = String(fields.get("passphrase") ?? "");
    if (passphrase !== fields.get("repeat")) return setError(copy.mismatch);
    const password = String(fields.get("sshPassword") ?? "");
    const exitPassword = String(fields.get("exitPassword") ?? "");
    if (password === passphrase || exitServer && exitPassword === passphrase) return setError(copy.samePassword);
    form.reset();
    setBusy(true);
    try {
      const file = exitServer
        ? await encryptPairRecord({ entry: { server, password }, exit: { server: exitServer, password: exitPassword } }, passphrase)
        : await encryptServerRecord(server, password, passphrase);
      if (!form.isConnected) return;
      await save(new Blob([file + "\n"], { type: "application/octet-stream" }), filename);
      setNotice(copy.saved);
    } catch {
      setError(copy.saveFailed);
    } finally {
      setBusy(false);
    }
  }

  return <details className={styles.savedServerRecord}>
    <summary>{exitServer ? copy.savePairEncrypted : role ? formatMessage(copy.saveMemberEncrypted, { role }) : copy.saveEncrypted}</summary>
    {!role && <p>{copy.ownerHelp}</p>}
    <p>{copy.saveHelp}</p>
    <form onSubmit={download} method="post" autoComplete="off">
      <fieldset disabled={disabled || busy}>
        <label>{exitServer ? formatMessage(copy.pairPassword, { role: pairText.entry }) : copy.password}
          <input name="sshPassword" type="password" required maxLength={512} autoComplete="off" /></label>
        {exitServer && <label>{formatMessage(copy.pairPassword, { role: pairText.exit })}
          <input name="exitPassword" type="password" required maxLength={512} autoComplete="off" /></label>}
        <label>{copy.passphrase}<input name="passphrase" type="password" required minLength={12} maxLength={128} autoComplete="new-password" /></label>
        <label>{copy.repeatPassphrase}<input name="repeat" type="password" required minLength={12} maxLength={128} autoComplete="new-password" /></label>
        <button type="submit" className="button primary">{role ? copy.saveFile : copy.saveOwnerFile}</button>
      </fieldset>
    </form>
    {notice && <p className={styles.recordFeedback} role="status">{notice}</p>}
    {error && <p className={styles.recordFeedback} role="alert">{error}</p>}
  </details>;
}

export function useHostKeyReview() {
  const { live: text, gateway } = useMessages("manage");
  const heading = useId();
  const panel = useRef<HTMLDialogElement>(null);
  const [keys, setKeys] = useState<HostKey[]>([]);
  const settle = useRef<((accepted: boolean) => void) | null>(null);

  useEffect(() => {
    if (keys.length > 0) panel.current?.showModal();
  }, [keys]);

  useEffect(() => () => settle.current?.(false), []);

  function finish(accepted: boolean) {
    panel.current?.close();
    settle.current?.(accepted);
    settle.current = null;
    setKeys([]);
  }

  async function review(
    servers: { label?: string; connection: ServerConnection }[],
    discover: (payload: { action: "discoverHostKey"; address: string; sshPort: number }) => Promise<Response>,
    sequential = false,
  ) {
    const unpinned = servers.filter(({ connection }) => !connection.fingerprint);
    async function lookup({ label, connection }: (typeof servers)[number]) {
      const { address, sshPort } = connection;
      const response = await discover({ action: "discoverHostKey", address, sshPort });
      const key = await response.json().catch(() => null);
      if (!response.ok) {
        const message = key?.messageKey === "invalidServerDetails"
          ? text.discoveryTargetRejected
          : gatewayMessage(gateway, key?.messageKey, text.firstConnectionFailed);
        throw new Error(message);
      }
      if (
        typeof key?.fingerprint !== "string" ||
        !validFingerprint.test(key.fingerprint) ||
        !["ssh-ed25519", "ecdsa-sha2-nistp256"].includes(key.keyType)
      ) throw new Error(text.firstConnectionFailed);
      connection.fingerprint = key.fingerprint;
      connection.keyType = key.keyType === "ecdsa-sha2-nistp256" ? key.keyType : undefined;
      return { label, address, sshPort, fingerprint: connection.fingerprint };
    }
    const discovered: HostKey[] = [];
    if (sequential) {
      for (const server of unpinned) discovered.push(await lookup(server));
    } else {
      discovered.push(...await Promise.all(unpinned.map(lookup)));
    }
    if (!discovered.length) return true;
    if (!panel.current) return false;
    return new Promise<boolean>((resolve) => {
      settle.current = resolve;
      setKeys(discovered);
    });
  }

  const dialog = (
    <dialog
      ref={panel}
      aria-labelledby={heading}
      className={styles.keyReview}
      onCancel={(event) => {
        event.preventDefault();
        finish(false);
      }}
    >
      <h3 id={heading}>{text.firstConnection}</h3>
      <p>{text.firstConnectionIntro}</p>
      <ul>
        {keys.map(({ label, address, sshPort, fingerprint }) => (
          <li key={label ?? address}>
            {label && <strong>{label} </strong>}
            <bdi>{address}:{sshPort}</bdi>
            <code>{fingerprint}</code>
          </li>
        ))}
      </ul>
      <div className="button-row">
        <button type="button" className="button secondary" onClick={() => finish(false)}>
          {text.cancelTrust}
        </button>
        <button type="button" className="button primary" onClick={() => finish(true)}>
          {text.trustAndContinue}
        </button>
      </div>
    </dialog>
  );

  return { review, dialog };
}

export function ServerConnectionFields({
  prefix = "",
  allowEcdsa = false,
  allowDiscovery = false,
  passwordEpoch = 0,
  initial,
}: {
  prefix?: string;
  allowEcdsa?: boolean;
  allowDiscovery?: boolean;
  passwordEpoch?: number;
  initial?: ReturnType<typeof readServerRecord>;
}) {
  const text = useMessages("manage").live;
  const passwordId = useId();
  const advancedHintId = useId();
  const [shownAt, setShownAt] = useState<number | null>(null);
  const [invalidAdvanced, setInvalidAdvanced] = useState(false);
  const passwordVisible = shownAt === passwordEpoch;
  const advancedHint = invalidAdvanced ? text.invalidAdvanced
    : allowDiscovery ? "" : text.requiredFingerprint;

  function explainInvalidField(event: FormEvent<HTMLInputElement>) {
    if (event.currentTarget.closest("details")?.open === false) {
      event.preventDefault();
      setInvalidAdvanced(true);
    }
  }

  return (
    <>
      <label>
        {text.address}
        <input
          name={prefix + "address"}
          dir="ltr"
          inputMode="decimal"
          required
          pattern={"[0-9]{1,3}(\\.[0-9]{1,3}){3}"}
          placeholder="203.0.113.10"
          maxLength={15}
          defaultValue={initial?.address}
        />
      </label>
      <div className={styles.passwordField}>
        <label htmlFor={passwordId}>{text.sshPassword}</label>
        <div className={styles.passwordRow}>
          <input
            id={passwordId}
            name={prefix + "password"}
            type={passwordVisible ? "text" : "password"}
            required
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
          />
          <button
            type="button"
            className={`button secondary ${styles.passwordToggle}`}
            aria-label={passwordVisible ? text.hidePassword : text.showPassword}
            aria-controls={passwordId}
            onClick={() => setShownAt(passwordVisible ? null : passwordEpoch)}
          >
            <Icon name={passwordVisible ? "eye-off" : "eye"} width={22} height={22} />
          </button>
        </div>
      </div>
      <details className={styles.scenario} onToggle={() => setInvalidAdvanced(false)}>
        <summary aria-describedby={advancedHint ? advancedHintId : undefined}>
          {text.advanced}
        </summary>
        <label>
          {text.serverUser}
          <input
            name={prefix + "sshUser"}
            dir="ltr"
            defaultValue={initial?.sshUser ?? "root"}
            pattern="[A-Za-z_][A-Za-z0-9_.\-]{0,63}"
            maxLength={64}
            autoCapitalize="none"
            spellCheck={false}
            onInvalid={explainInvalidField}
          />
        </label>
        <p>{text.sshUserHint}</p>
        <label>
          {text.port}
          <input
            name={prefix + "sshPort"}
            dir="ltr"
            type="number"
            required
            min={1}
            max={65535}
            onInvalid={explainInvalidField}
            defaultValue={initial?.sshPort ?? 22}
          />
        </label>
        {allowEcdsa && (
          <label>
            {text.keyType}
            <select
              name={prefix + "keyType"}
              defaultValue={initial?.keyType ?? "ssh-ed25519"}
            >
              <option value="ssh-ed25519">{text.ed25519}</option>
              <option value="ecdsa-sha2-nistp256">{text.ecdsa}</option>
            </select>
          </label>
        )}
        <label>
          {text.fingerprint}
          <input
            name={prefix + "fingerprint"}
            dir="ltr"
            required={!allowDiscovery}
            placeholder="SHA256:…"
            minLength={50}
            maxLength={50}
            pattern={fingerprintPattern}
            title={text.fingerprintFormat}
            onInvalid={explainInvalidField}
            autoCapitalize="none"
            spellCheck={false}
            defaultValue={initial?.fingerprint}
          />
          {allowDiscovery && <span>{text.optionalFingerprint}</span>}
        </label>
      </details>
      {advancedHint && (
        <p id={advancedHintId} className={styles.advancedHint} role={invalidAdvanced ? "status" : undefined}>
          {advancedHint}
        </p>
      )}
    </>
  );
}
