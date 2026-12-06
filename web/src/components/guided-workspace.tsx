"use client";

import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { formatMessage } from "@/i18n/format";
import { useMessages } from "@/i18n/client";
import { remainingInstallMinutes } from "@/lib/install-estimate.mjs";
import type { DeviceExportTarget } from "@/lib/connection-bundle";
import { RookCharacter } from "./rook-character";
import { Icon } from "./icons";
import { PasswordField } from "./server-connection-fields";
import styles from "./server-setup.module.css";

export type WorkspaceStep = "access" | "protocol" | "installation" | "connect" | "manage";
export type ManagementArea = "overview" | "protocols" | "accounts" | "dns" | "usage" | "maintenance";
const areaIcons: Record<ManagementArea, string> = {
  overview: "server", protocols: "shield", accounts: "guests", dns: "filter", usage: "traffic", maintenance: "tools",
};

export function WorkspaceGuide({
  step, installed, open,
}: {
  step: WorkspaceStep;
  installed: boolean;
  open: (step: "connect" | "manage") => void;
}) {
  const text = useMessages("manage").workspace;
  const setup = ["access", "protocol", "installation"] as const;
  return (
    <aside className={styles.guideSidebar}>
      <nav aria-label={text.navigation}>
        <ol className={styles.guideSteps}>
          {setup.map((id, index) => {
            const done = installed || setup.indexOf(step as typeof id) > index;
            return (
              <li key={id} aria-current={step === id ? "step" : undefined}>
                <span className={styles.guideMarker} aria-hidden="true">{done ? "✓" : index + 1}</span>
                {text.steps[id]}
              </li>
            );
          })}
          {(["connect", "manage"] as const).map((id, index) => (
            <li key={id} aria-current={step === id ? "page" : undefined}>
              <button type="button" disabled={!installed} onClick={() => open(id)}>
                <span className={styles.guideMarker} aria-hidden="true">{index + 4}</span>
                {text.steps[id]}
              </button>
            </li>
          ))}
        </ol>
      </nav>
    </aside>
  );
}

export function ManagementNav({
  areas, current, open,
}: {
  areas: readonly ManagementArea[];
  current: ManagementArea;
  open: (area: ManagementArea) => void;
}) {
  const text = useMessages("manage").workspace;
  const nav = useRef<HTMLElement>(null);
  const hint = useId();
  const [overflows, setOverflows] = useState(false);
  useEffect(() => {
    const element = nav.current;
    if (!element) return;
    function measure() {
      if (element) setOverflows(element.scrollWidth > element.clientWidth + 1);
    }
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    for (const button of element.children) observer.observe(button);
    measure();
    return () => observer.disconnect();
  }, [areas, text]);
  return (
    <div className={styles.managementNavigation}>
      <nav ref={nav} className={styles.managementNav} aria-label={text.steps.manage}
        aria-describedby={overflows ? hint : undefined}>
        {areas.map((area) => (
          <button key={area} type="button" aria-current={current === area ? "page" : undefined}
            className="button secondary" onClick={() => open(area)}>
            <Icon name={areaIcons[area]} />
            {text.areas[area]}
          </button>
        ))}
      </nav>
      {overflows && <p id={hint} className={styles.managementOverflowHint}>{text.moreManagementSections}</p>}
    </div>
  );
}

function revealProtocolFocus(input: HTMLInputElement) {
  requestAnimationFrame(() => {
    if (document.activeElement !== input || !input.matches(":focus-visible")) return;
    const panel = input.closest<HTMLElement>(".gateway-panel");
    const continuation = panel?.querySelector<HTMLElement>(`.${styles.protocolNext}`);
    if (!panel || !continuation) return;
    // Arrow keys can focus a radio that is in the scrollport but underneath the sticky action.
    const radio = input.getBoundingClientRect();
    const action = continuation.getBoundingClientRect();
    if (radio.top < action.bottom && radio.bottom > action.top) {
      panel.scrollBy({ top: radio.top - action.bottom - 8 });
    }
  });
}

export function ProtocolGrid<Method extends string>({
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
  return (
    <fieldset className={styles.protocolPicker}>
      <legend>{label}</legend>
      <div className={styles.protocolGrid}>
        {methods.map((method) => {
          const option = availability?.(method);
          return (
            <label key={method} className={styles.protocolOption} data-availability={option?.state}>
              <input type="radio" name={name} checked={chosen === method} value={method}
                disabled={option?.state === "installed" || option?.state === "unavailable"}
                onFocus={(event) => revealProtocolFocus(event.currentTarget)}
                onChange={() => onChoose(method)} />
              <span>
                <strong>{display(method)}</strong>
                {option && <span className={styles.protocolAvailability}>{option.text}</span>}
                {summary && <small>{summary(method)}</small>}
              </span>
            </label>
          );
        })}
      </div>
    </fieldset>
  );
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
  stages, current, kind,
}: {
  stages: readonly string[];
  current: number;
  kind: "ikev2" | "native" | "pair";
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
          <p>{kind !== "pair" ? text.timingVaries : low === high
            ? formatMessage(text.estimateOneMinute, { minutes: estimate.format(high) })
            : formatMessage(text.estimateMinutes, { low: estimate.format(low), high: estimate.format(high) })}</p>
          <p>{text.keepOpen}</p>
          <progress className={styles.installationMeter} max={stages.length} value={current}
            aria-label={text.checkpoints} />
        </div>
      </div>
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

export function DnsPresetGuide() {
  const copy = useMessages("manage");
  const text = copy.workspace;
  const presets = ["standard", "strong", "strict"] as const;
  return (
    <details className={styles.dnsGuide}>
      <summary>{text.dnsCompare}</summary>
      <p>{text.dnsIntro}</p>
      <dl>
        {presets.map((preset) => (
          <div key={preset}>
            <dt>{copy.serverTools.presets[preset]}</dt>
            <dd>{text.presets[preset]}</dd>
          </div>
        ))}
      </dl>
      <p>{text.dnsLimit}</p>
    </details>
  );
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
