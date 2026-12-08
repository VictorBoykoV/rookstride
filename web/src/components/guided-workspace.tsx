"use client";

import { createPortal } from "react-dom";
import { useContext, useEffect, useId, useRef, useState, type ReactNode } from "react";
import { formatMessage } from "@/i18n/format";
import { useMessages } from "@/i18n/client";
import { WorkspaceGuideSlot } from "./workspace-guide-slot";
import type { singleVpnCatalog } from "@/lib/gateway-input.mjs";
import { remainingInstallMinutes } from "@/lib/install-estimate.mjs";
import type { DeviceExportTarget } from "@/lib/connection-bundle";
import { RookCharacter } from "./rook-character";
import { Icon } from "./icons";
import { PasswordField } from "./server-connection-fields";
import styles from "./server-setup.module.css";
import guided from "./guided-details.module.css";

export type WorkspaceStep = "access" | "protocol" | "review" | "installation" | "connect" | "manage";
export type ManagementArea = "overview" | "protocols" | "accounts" | "dns" | "usage" | "maintenance";

export function WorkspaceGuide({
  step, installed, open, title, opening = false,
}: {
  step: WorkspaceStep;
  installed: boolean;
  open: (step: "connect" | "manage") => void;
  title?: string;
  opening?: boolean;
}) {
  const copy = useMessages("manage");
  const text = copy.workspace;
  const slot = useContext(WorkspaceGuideSlot);
  if (slot === null) return null;
  const setup = ["access", "protocol", "review", "installation"] as const;
  const guide = (
    <nav aria-label={text.navigation} className={slot ? guided.railGuide : undefined}>
      {slot && title && <h3>{title}</h3>}
      {slot && opening && step === "access" ? <ol className={styles.guideSteps}>
        <li><span className={styles.guideMarker} aria-hidden="true"><Icon name="check" /></span>{text.setupChoices}</li>
        <li aria-current="step"><span className={styles.guideMarker} aria-hidden="true">2</span>{copy.studio.open}</li>
      </ol> : <ol className={styles.guideSteps}>
        {slot && !installed && <li><span className={styles.guideMarker} aria-hidden="true"><Icon name="check" /></span>{text.setupChoices}</li>}
        {(!slot || !installed) && setup.map((id, index) => (
          <li key={id} aria-current={step === id ? "step" : undefined}>
            <span className={styles.guideMarker} aria-hidden="true">
              {installed || setup.indexOf(step as typeof id) > index ? <Icon name="check" /> : index + (slot ? 2 : 1)}
            </span>
            {text.steps[id]}
          </li>
        ))}
        {(["connect", "manage"] as const).filter(id => !slot || installed || id === "connect").map((id, index) => (
          <li key={id} aria-current={step === id ? "page" : undefined}>
            <button type="button" disabled={!installed} onClick={() => open(id)}>
              <span className={styles.guideMarker} aria-hidden="true">
                {slot && installed ? <Icon name={id === "connect" ? "phone" : "tools"} /> : setup.length + index + (slot ? 2 : 1)}
              </span>
              {text.steps[id]}
            </button>
          </li>
        ))}
      </ol>}
    </nav>
  );
  return slot ? createPortal(guide, slot) : <aside className={styles.guideSidebar}>{guide}</aside>;
}

export function ManagementNav({
  areas, current, open,
}: {
  areas: readonly ManagementArea[];
  current: ManagementArea;
  open: (area: ManagementArea) => void;
}) {
  const text = useMessages("manage").workspace;
  return (
    <nav className={guided.management} aria-label={text.steps.manage}>
      <div className={guided.tabs}>
        {areas.map((area) => <button key={area} type="button"
          aria-current={current === area ? "page" : undefined} onClick={() => open(area)}>
          {text.areas[area]}
        </button>)}
      </div>
      <label className={guided.sectionPicker}>{text.managementSection}
        <select value={current} onChange={(event) => open(event.currentTarget.value as ManagementArea)}>
          {areas.map((area) => <option key={area} value={area}>{text.areas[area]}</option>)}
        </select>
      </label>
    </nav>
  );
}

type Protocol = keyof typeof singleVpnCatalog;
const protocolOrder: Protocol[] = ["awg", "ikev2", "openvpn", "xray", "xhttp", "hysteria2", "outline", "shadowsocks", "trusttunnel", "naive"];

export function ProtocolGrid<Method extends Protocol>({
  label, name, chosen, methods, display, summary, availability, onChoose,
}: {
  label: string;
  name: string;
  chosen: Method | undefined;
  methods: readonly Method[];
  display: (method: Method) => string;
  summary?: (method: Method) => string;
  availability?: (method: Method) => { state: "installed" | "unavailable" | "replacement"; text: string } | undefined;
  onChoose: (method: Method) => void;
}) {
  const { workspace: text, pair } = useMessages("manage");
  const id = useId();
  return (
    <fieldset className={guided.picker}>
      <legend>{label}</legend>
      <div className={guided.catalog}>
        {[...methods].sort((a, b) => protocolOrder.indexOf(a) - protocolOrder.indexOf(b)).map((method) => {
          const option = availability?.(method);
          const selected = chosen === method;
          const state = option?.text ?? (selected ? text.selected : undefined);
          const optionId = `${id}-${method}`;
          return (
            <div key={method} className={guided.card} data-availability={option?.state}>
              <label className={guided.choice}>
                <input type="radio" name={name} checked={selected} value={method}
                  aria-labelledby={optionId} aria-describedby={`${optionId}-summary${state ? ` ${optionId}-state` : ""}`}
                  disabled={option?.state === "installed" || option?.state === "unavailable"}
                  onChange={() => onChoose(method)} />
                <strong id={optionId}>{display(method)}</strong>
                <small id={`${optionId}-summary`}>{summary?.(method) ?? pair.protocolSummaries[method]}</small>
                {state && <span id={`${optionId}-state`} className={guided.state}>
                  {selected && <Icon name="check" />}{state}
                </span>}
              </label>
              <ProtocolInformation method={method} title={display(method)} status={option?.text}
                choose={option?.state === "installed" || option?.state === "unavailable" ? undefined : () => onChoose(method)} />
            </div>
          );
        })}
      </div>
    </fieldset>
  );
}

export function ProtocolInformation({ method, title, status, choose, row = false }: {
  method: Protocol;
  title: string;
  status?: string;
  choose?: () => void;
  row?: boolean;
}) {
  const { workspace: text, pair } = useMessages("manage");
  const dialog = useRef<HTMLDialogElement>(null);
  const id = useId();
  return <>
    <button type="button" className={row ? "button quiet" : guided.info} aria-haspopup="dialog"
      aria-label={formatMessage(text.protocolInfo, { protocol: title })} onClick={(event) => {
        event.currentTarget.focus({ preventScroll: true });
        dialog.current?.showModal();
      }}>
      <Icon name="info" />{row && text.detailsAction}
    </button>
    <dialog ref={dialog} className={guided.dialog} aria-labelledby={`${id}-title`}
      aria-describedby={`${id}-description`} onClick={(event) => {
        if (event.target !== event.currentTarget) return;
        const rect = event.currentTarget.getBoundingClientRect();
        if (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom)
          event.currentTarget.close();
      }}>
      <h2 id={`${id}-title`}>{title}</h2>
      <div id={`${id}-description`}>
        <p>{pair.protocolSummaries[method]}</p>
        <p>{pair.protocolDetails[method]}</p>
        {status && <p>{status}</p>}
      </div>
      <div className={guided.dialogActions}>
        {choose && <button className="button primary" type="button" onClick={() => {
          dialog.current?.close();
          choose();
        }}><Icon name="check" />{text.useProtocol}</button>}
        <button className="button secondary" type="button" onClick={() => dialog.current?.close()}>
          <Icon name="x" />{text.closeDetails}
        </button>
      </div>
    </dialog>
  </>;
}

export function AccountActions({
  ready, busy, load, loadLabel, connectGuide, children,
}: {
  ready: boolean;
  busy: boolean;
  load: () => void;
  loadLabel?: string;
  connectGuide?: string;
  children: ReactNode;
}) {
  const text = useMessages("manage").workspace;
  const [open, setOpen] = useState(false);
  const form = useId();
  const trigger = useRef<HTMLButtonElement>(null);
  const formPanel = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (open) formPanel.current?.querySelector<HTMLInputElement>("input:not([type='hidden'])")?.focus();
  }, [open]);

  function closeForm() {
    setOpen(false);
    trigger.current?.focus();
  }
  return (
    <>
      <p>{text.vpnAccessHelp}</p>
      <div className={styles.accountToolbar}>
        {ready && <button ref={trigger} type="button" className="button primary" disabled={busy} aria-expanded={open}
          aria-controls={form} onClick={() => open ? closeForm() : setOpen(true)}>
          <Icon name="user-plus" />{open ? text.cancelUser : text.addUser}
        </button>}
        <button type="button" className={`button ${ready ? "quiet" : "secondary"}`} disabled={busy} onClick={load}>
          <Icon name="refresh" />{loadLabel ?? text.refreshUsers}
        </button>
        {connectGuide && <a href={connectGuide} target="_blank" rel="noopener noreferrer">{text.connectGuide}</a>}
      </div>
      {ready && <div ref={formPanel} id={form} className={styles.addUserForm} hidden={!open} onKeyDown={(event) => {
        if (event.key === "Escape" && !busy && !event.defaultPrevented) closeForm();
      }}>{open && children}</div>}
    </>
  );
}

export type AccountLabels = Record<string, { person?: string; device?: string }>;
export type LabelChange = { field: "person" | "device"; value: string };

export function AccountLabelEditor({ login, labels, busy, save }: {
  login: string; labels?: AccountLabels; busy: boolean; save: (change: LabelChange) => void;
}) {
  const text = useMessages("manage").workspace;
  const [field, setField] = useState<LabelChange["field"]>("person");
  const current = labels && Object.hasOwn(labels, login) ? labels[login][field] : undefined;
  return <details className={styles.downloadNames}>
    <summary>{text.editLabel}</summary>
    <form autoComplete="off" onSubmit={(event) => {
      event.preventDefault();
      const value = String(new FormData(event.currentTarget).get("accountLabel") ?? "").trim();
      if (value && value !== current) save({ field, value });
    }}>
      <fieldset disabled={busy}>
        <legend><bdi>{login}</bdi></legend>
        <label>{text.editLabel}<select value={field} onChange={(event) => setField(event.target.value === "person" ? "person" : "device")}>
          <option value="person">{text.personLabel}</option><option value="device">{text.deviceLabel}</option>
        </select></label>
        <label>{field === "person" ? text.personLabel : text.deviceLabel}
          <input key={JSON.stringify([login, field, current])} name="accountLabel" defaultValue={current ?? ""} required maxLength={80} />
        </label>
        <button type="submit" className="button secondary">{text.saveLabel}</button>
      </fieldset>
    </form>
  </details>;
}

export type DeviceDownload = (login: string, format: DeviceExportTarget, password?: string) => void;

export function ProfileDownloadOptions({ login, busy, download, needsPassword = false }: {
  login: string;
  busy: boolean;
  download: DeviceDownload;
  needsPassword?: boolean;
}) {
  const copy = useMessages("manage");
  const text = copy.workspace;
  return <details className={styles.downloadNames}>
    <summary>{text.exportOptions}</summary>
    <div className="button-row">
      {needsPassword && <button type="button" className="button secondary" disabled={busy}
        onClick={() => download(login, "signIn")}>{text.viewSignIn}</button>}
      {needsPassword && <button type="button" className="button secondary" disabled={busy}
        onClick={() => download(login, "managed")}>{text.managedPasswordFile}</button>}
      {needsPassword && <button type="button" className="button secondary" disabled={busy}
        onClick={() => download(login, "shareManaged")}>{text.shareManagedFile}</button>}
      {!needsPassword && <button type="button" className="button secondary" disabled={busy}
        onClick={() => download(login, "rookstride")}>{text.deviceRookstride}</button>}
      <button type="button" className="button quiet" disabled={busy}
        onClick={() => download(login, "share")}>{text.shareFile}</button>
      <button type="button" className="button quiet" disabled={busy}
        onClick={() => download(login, "copy")}>{text.copyConfiguration}</button>
      <button type="button" className="button quiet" disabled={busy}
        onClick={() => download(login, "text")}>{text.textConfiguration}</button>
    </div>
    {needsPassword && <details><summary>{text.manualPassword}</summary>
    <form autoComplete="off" onSubmit={(event) => {
      event.preventDefault();
      const form = event.currentTarget;
      const data = new FormData(form, (event.nativeEvent as SubmitEvent).submitter);
      const selected = data.get("format");
      const format = selected === "rookstride" || selected === "signIn" ? selected : "native";
      download(login, format, String(data.get("profile-password") ?? ""));
      form.reset();
    }}>
      <fieldset disabled={busy}>
        <p>{text.passwordExportHint}</p>
        <PasswordField label={text.existingVpnPassword} name="profile-password" required maxLength={127} autoComplete="off" />
        <div className="button-row">
          <button type="submit" className="button secondary" name="format" value="native">{text.deviceNative}</button>
          <button type="submit" className="button secondary" name="format" value="rookstride">{text.deviceRookstride}</button>
          <button type="submit" className="button secondary" name="format" value="signIn">{text.viewEnteredSignIn}</button>
        </div>
      </fieldset>
    </form></details>}
  </details>;
}

export function ConnectionProfileAction({ owner, busy, download, connectGuide, exportDevice, needsPassword }: {
  owner?: string;
  busy: boolean;
  download: (login: string) => void;
  connectGuide?: string;
  exportDevice?: DeviceDownload;
  needsPassword?: boolean;
}) {
  const text = useMessages("manage").workspace;
  return (
    <div className={styles.connectionProfileAction}>
      {owner && <button type="button" className="button primary" disabled={busy}
        aria-label={`${text.primaryDownload} · ${owner}`} onClick={() => download(owner)}>
        <Icon name="download" />{text.primaryDownload}
      </button>}
      {owner && exportDevice && <ProfileDownloadOptions login={owner} busy={busy} download={exportDevice} needsPassword={needsPassword} />}
      {connectGuide && <a href={connectGuide} target="_blank" rel="noopener noreferrer">{text.connectGuide}</a>}
    </div>
  );
}

export function AccountTable({ owner, users, createdAt, actions }: {
  owner: string;
  users: readonly string[];
  createdAt?: Record<string, number>;
  actions: (login: string) => ReactNode;
}) {
  const text = useMessages("manage").workspace;
  const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeZone: "UTC" });
  const logins = [...new Set([owner, ...users])];
  return (
    <div className={styles.accountTable}>
      <table role="table" aria-label={text.areas.accounts}>
        <thead role="rowgroup"><tr role="row">
          <th scope="col" role="columnheader">{text.accountNumber}</th>
          <th scope="col" role="columnheader">{text.accountName}</th>
          <th scope="col" role="columnheader">{text.accountCreated}</th>
          <th scope="col" role="columnheader">{text.accountActions}</th>
        </tr></thead>
        <tbody role="rowgroup">{logins.map((login, index) => {
          const timestamp = createdAt && Object.hasOwn(createdAt, login) ? createdAt[login] : undefined;
          const date = typeof timestamp === "number" && timestamp > 0 && timestamp <= 253402300799
            ? new Date(timestamp * 1000) : undefined;
          return <tr key={login} role="row">
            <td role="cell" className={styles.accountPosition}>{index + 1}</td>
            <th scope="row" role="rowheader"><bdi>{login}</bdi>
              {login === owner && <small>{text.primaryAccount}</small>}
            </th>
            <td role="cell" className={styles.accountDate}>
              <span aria-hidden="true" className={styles.accountDateLabel} data-label={text.accountCreated} />
              {date ? <time dateTime={date.toISOString()}>{dateFormat.format(date)}</time> : text.unknownDate}
            </td>
            <td role="cell" className={styles.accountRowActions}>{actions(login)}</td>
          </tr>;
        })}</tbody>
      </table>
    </div>
  );
}

export function ServerRecordPanel({ children, pair = false }: { children: ReactNode; pair?: boolean }) {
  const text = useMessages("manage").workspace;
  return (
    <details className={styles.serverRecord}>
      <summary className="button secondary"><Icon name="download" />{text.recordTitle}</summary>
      <div className={styles.managementPanel}>
        <p>{pair ? text.pairRecordHint : text.recordHint}</p>
        {children}
      </div>
    </details>
  );
}

export function DownloadNames({ label, change }: { label: string; change: (label: string) => void }) {
  const text = useMessages("manage").workspace;
  const hint = useId();
  return (
    <details className={styles.downloadNames}>
      <summary>{text.fileNames}</summary>
      <label>
        {text.fileLabel}
        <input value={label} onChange={(event) => change(event.target.value)} maxLength={48}
          autoComplete="off" aria-describedby={hint} />
      </label>
      <p className={styles.hint} id={hint}>{text.fileLabelHint}</p>
    </details>
  );
}

export function InstallationProgress({
  stages, current, kind, advanceDemo,
}: {
  stages: readonly string[];
  current: number;
  kind: "ikev2" | "native" | "pair";
  advanceDemo?: (finish: boolean) => void;
}) {
  const text = useMessages("manage").workspace;
  const { low, high } = remainingInstallMinutes(kind, current);
  const estimate = new Intl.NumberFormat();
  return (
    <>
      <div className={styles.installationHero}>
        <div className={styles.installationRook}>
          <RookCharacter action={current === 0 ? "look" : current === 1 ? "carry" : current === stages.length - 1 ? "share" : "build"} />
        </div>
        <div role="status" aria-live="polite">
          <strong>{stages[current]}</strong>
          {advanceDemo ? <p>{text.demoProgress}</p> : <><p>{kind !== "pair" ? text.timingVaries : low === high
            ? formatMessage(text.estimateOneMinute, { minutes: estimate.format(high) })
            : formatMessage(text.estimateMinutes, { low: estimate.format(low), high: estimate.format(high) })}</p>
          <p>{text.keepOpen}</p></>}
          <progress className={styles.installationMeter} max={stages.length} value={current}
            aria-label={text.checkpoints} />
        </div>
      </div>
      {advanceDemo && <div className={styles.demoStageActions}>
        <button type="button" className="button secondary" onClick={() => advanceDemo(false)}>
          {current === stages.length - 1 ? text.finishDemoInstall : text.nextDemoStage}
        </button>
        {current < stages.length - 1 && <button type="button" className="button quiet"
          onClick={() => advanceDemo(true)}>{text.skipDemoInstall}</button>}
      </div>}
      <ol className={styles.installationStages} aria-label={text.checkpoints}>
        {stages.map((stage, i) => (
          <li key={stage} data-state={i < current ? "done" : i === current ? "current" : "pending"}
            aria-current={i === current ? "step" : undefined}>
            <span aria-hidden="true">{i < current ? "✓" : i + 1}</span>
            <span>{stage}</span>
            <small>{i < current ? text.complete : i === current ? text.inProgress : text.upNext}</small>
          </li>
        ))}
      </ol>
    </>
  );
}

type DnsPreset = "standard" | "strong" | "strict";

export function DnsPresetChoices({ level, onChange }: {
  level?: DnsPreset;
  onChange?: (preset: DnsPreset) => void;
}) {
  const { serverTools, workspace } = useMessages("manage");
  return <fieldset className={styles.dnsChoices}>
    <legend>{serverTools.choose}</legend>
    <div>{(["standard", "strong", "strict"] as const).map(preset =>
      <label key={preset}>
        <input type="radio" name="preset" value={preset} required
          {...(onChange ? { checked: level === preset, onChange: () => onChange(preset) }
            : { defaultChecked: level === preset })} />
        <span><strong>{serverTools.presets[preset]}</strong><small>{workspace.presets[preset]}</small></span>
      </label>)}</div>
    <p>{workspace.dnsLimit}</p>
  </fieldset>;
}

export function DnsActivity({ queries, blocked }: { queries: number; blocked: number }) {
  const { serverTools, workspace } = useMessages("manage");
  return <section className={styles.dnsActivity} aria-label={workspace.dnsActivity}>
    <h4>{workspace.dnsActivity}</h4>
    <dl>
      <div><dt>{serverTools.queries}</dt><dd>{queries.toLocaleString()}</dd></div>
      <div><dt>{serverTools.blocked}</dt><dd>{blocked.toLocaleString()}</dd></div>
    </dl>
  </section>;
}

export function ProfileActions({
  children, login, disabled, download, label, accessibleLabel, addToBundle,
}: {
  children?: ReactNode;
  login: string;
  disabled: boolean;
  download: () => void;
  label?: string;
  accessibleLabel?: string;
  addToBundle?: () => void;
}) {
  const { workspace: text, ownerWorkspace } = useMessages("manage");
  return (
    <div className={styles.profileActions}>
      {children}
      {addToBundle && <button className="button quiet" type="button" disabled={disabled}
        aria-label={formatMessage(ownerWorkspace.addToBundleFor, { login })} onClick={addToBundle}>{ownerWorkspace.addToBundle}</button>}
      <button className="button secondary" type="button" disabled={disabled}
        aria-label={accessibleLabel ?? formatMessage(text.downloadFor, { login })} onClick={download}>
        <Icon name="download" />
        {label ?? text.download}
      </button>
    </div>
  );
}
