"use client";

import { useEffect, useEffectEvent, useRef, useState, type FormEvent } from "react";
import { useMessages } from "@/i18n/client";
import { singleProtocolCatalog, singleVpnCatalog, webSupportReport } from "@/lib/gateway-input.mjs";
import { gatewayMessage } from "@/lib/gateway-messages";
import { formatMessage } from "@/i18n/format";
import styles from "./server-setup.module.css";
import { AccountActions, AccountLabelEditor, AccountTable, ConnectionProfileAction, DnsActivity, DnsPresetChoices, ProfileActions, ProfileDownloadOptions, type AccountLabels, type LabelChange, type ManagementArea } from "./guided-workspace";
import type { DeviceExportTarget } from "@/lib/connection-bundle";
import { SupportReport } from "./owner-workspace";
import { Icon } from "./icons";
import { WorkspaceAction } from "./workspace-action";
import studio from "./workspace-access.module.css";
import { showWorkspaceDetails } from "./gateway-frame";
import { WorkerQueueStatus } from "./worker-queue";
import { AssistantSetupAccess } from "./assistant-setup-access";
import { AssistantSingleMaintenance, type MaintenanceAccess } from "./assistant-single-maintenance";

type Service = "vpn" | "filter" | "resolver" | "firewall";
type Preset = "standard" | "strong" | "strict";
type SetupMethod = keyof typeof singleVpnCatalog;
type FilterReport = {
  presets: Preset[];
  queries: number;
  blocked: number;
  protectionEnabled?: boolean;
  dnsRepairNeeded?: boolean;
};
type UsageReport =
  | { available: false }
  | { available: true; sessions: number; upload: number; download: number }
  | {
      available: true;
      kind: "sessions" | "handshake" | "traffic";
      scope: "active-sessions" | "interface" | "daemon";
      profiles: number | null;
      upload: number;
      download: number;
    };
const usageNumber = new Intl.NumberFormat();
type AccountUsage = { login: string; upload: number; download: number };
function TrafficByAccount({ title, accounts, detail, empty }: {
  title: string;
  accounts: AccountUsage[];
  detail?: string;
  empty: string;
}) {
  const { serverTools: text } = useMessages("manage");
  return (
    <div className={styles.accountUsage}>
      <h4>{title}</h4>
      {detail && <p>{detail}</p>}
      {accounts.length ? (
        <table aria-label={title}>
          <thead><tr><th scope="col">{text.accountLogin}</th><th scope="col">{text.usageUpload}</th><th scope="col">{text.usageDownload}</th></tr></thead>
          <tbody>{accounts.map(({ login, upload, download }) => (
            <tr key={login}>
              <th scope="row"><bdi>{login}</bdi></th>
              <td>{usageNumber.format(upload)}</td>
              <td>{usageNumber.format(download)}</td>
            </tr>
          ))}</tbody>
        </table>
      ) : <p>{empty}</p>}
    </div>
  );
}
type Props = {
  busy: boolean;
  post: (payload: Record<string, unknown>) => Promise<Response>;
  perform: (task: () => Promise<void>, onError?: (message: string) => void) => Promise<void>;
};

type LifecycleProps = Props & {
  maintenanceAssistant?: MaintenanceAccess & { refresh: () => void };
  compatibilityOnly: boolean;
  canRemove: boolean;
  isSingleProtocol: boolean;
  currentMethod?: SetupMethod;
  hasSiblingProtocols?: boolean;
  replacementMethods: SetupMethod[];
  suggestedReplacement?: SetupMethod;
  guided?: boolean;
  onRemoval: (body: Record<string, unknown>) => void;
};

type ProtocolProps = Props & {
  assistantSetup?: { invite: string; session: string; label: string };
  installed: boolean;
  method: SingleMethod;
  practice?: boolean;
  sampleOwner?: string;
  guided?: boolean;
  visible?: boolean;
  connectOnly?: boolean;
  connectGuide?: string;
  additional?: boolean;
  onInstall: (body: Record<string, unknown>) => void;
  save: (blob: Blob, filename: string, login?: string, target?: DeviceExportTarget) => void | Promise<void>;
  bundle?: (blob: Blob, filename: string, login: string) => Promise<void>;
};
export type SingleMethod = keyof typeof singleProtocolCatalog;

export function ProtocolTools({
  assistantSetup,
  busy,
  post,
  perform,
  installed,
  method,
  practice = false,
  sampleOwner,
  guided = false,
  visible = true,
  connectOnly = false,
  connectGuide,
  additional = false,
  onInstall,
  save,
  bundle,
}: ProtocolProps) {
  const copy = useMessages("manage");
  const text = copy.protocol;
  const [review, setReview] = useState<{
    code: string;
    port: number;
    login: string;
    method: SingleMethod;
  } | null>(null);
  const [roster, setRoster] = useState<{
    owner: string;
    users: string[];
    revision: string;
    createdAt?: Record<string, number>;
    labels?: AccountLabels;
  } | null>(null);
  const [revoking, setRevoking] = useState("");
  const [rosterRequested, setRosterRequested] = useState(false);
  const [notice, setNotice] = useState("");
  const [reviewNotice, setReviewNotice] = useState("");
  const reviewHeading = useRef<HTMLHeadingElement>(null);
  const reviewSubmit = useRef<HTMLButtonElement>(null);
  const externalHeading = guided && !installed;

  useEffect(() => {
    if (externalHeading && review) showWorkspaceDetails(reviewHeading.current);
  }, [externalHeading, review]);

  async function request(payload: Record<string, unknown>) {
    const result = await post(payload);
    if (!result.ok) {
      const body = await result.json().catch(() => null);
      throw new Error(
        gatewayMessage(copy.gateway, body?.messageKey, text.unavailable),
      );
    }
    return result;
  }

  function updateRoster(action: string, login?: string, onApplied?: () => void, label?: LabelChange) {
    const work = perform(async () => {
      setNotice("");
      const body = await (
        await request({
          action,
          ...(login && { login }),
          ...(login && { revision: roster?.revision }),
          ...(action === "protocolRevoke" && { confirmed: true }),
          ...(action === "protocolEditLabel" && { confirmed: true, ...label }),
        })
      ).json();
      if (
        !Array.isArray(body.users) ||
        typeof body.owner !== "string" ||
        typeof body.revision !== "string" ||
        (login && action === "protocolGrant" && !body.users.includes(login))
      )
        throw new Error(text.unavailable);
      setRoster(body);
      setRevoking("");
      if (action === "protocolEditLabel") setNotice(copy.workspace.labelSaved);
      if (login && action === "protocolGrant") {
        onApplied?.();
        setNotice(formatMessage(copy.workspace.userAdded, { login }));
      }
    }, connectOnly && action === "protocolUsers" ? () => setNotice(copy.workspace.profileLoadFailed) : undefined);
    if (action === "protocolUsers") void work.then(() => setRosterRequested(true));
  }

  const requestedRoster = useRef(false);
  const requestInitialRoster = useEffectEvent(() => updateRoster("protocolUsers"));
  useEffect(() => {
    if (installed && guided && visible && !busy && !requestedRoster.current) {
      requestedRoster.current = true;
      requestInitialRoster();
    }
  }, [installed, guided, visible, busy]);

  function readLogin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    return String(new FormData(event.currentTarget).get("login") ?? "").trim();
  }

  function reviewInstall(event: FormEvent<HTMLFormElement>) {
    const entered = readLogin(event);
    const login = sampleOwner ?? entered;
    setReviewNotice("");
    void perform(async () => {
      const body = await (
        await request({ action: "protocolReview", login, method, ...(additional && { additional: true }) })
      ).json();
      if (typeof body.review !== "string" || !Number.isInteger(body.port))
        throw new Error(text.unavailable);
      setReview({
        code: body.review,
        port: body.port,
        login,
        method,
      });
    }, setReviewNotice);
  }

  function install(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const confirmed = practice || guided || new FormData(event.currentTarget).get("confirmed") === "on";
    if (!review) return;
    void perform(async () => {
      const response = await request({
        action: "protocolApply",
        review: review.code,
        confirmed,
      });
      onInstall(await response.json());
    });
  }

  function downloadProfile(login: string, toBundle = false, target?: DeviceExportTarget) {
    void perform(async () => {
      setNotice("");
      const response = await request({ action: "protocolProfile", login });
      if (!response.headers.get("content-type")?.startsWith("application/octet-stream"))
        throw new Error(text.unavailable);
      const file = await response.blob();
      const name = `rookstride-${login}.${singleProtocolCatalog[method].extension}`;
      if (toBundle && bundle) await bundle(file, name, login);
      else {
        await save(file, name, login, target);
        if (target !== "share") setNotice(target === "copy" ? copy.workspace.configurationCopied : copy.live.notices.downloading);
      }
    });
  }

  const addAccountForm = (
    <form
      method="post"
      onSubmit={(event) => {
        const form = event.currentTarget;
        updateRoster("protocolGrant", readLogin(event), () => form.reset());
      }}
    >
      <fieldset disabled={busy}>
        <label>
          {text.account}
          <input
            name="login"
            required
            pattern="[A-Za-z0-9][A-Za-z0-9_\-]{0,47}"
            maxLength={48}
          />
        </label>
        <button className="button secondary" type="submit">
          {text.create}
        </button>
      </fieldset>
      <WorkerQueueStatus actions={["protocolGrant"]} />
    </form>
  );

  function accountActions(login: string, owner: string) {
    return (
      <ProfileActions login={login} disabled={busy} download={() => downloadProfile(login)}
        addToBundle={bundle && (() => downloadProfile(login, true))}
        label={practice ? copy.practice.download : undefined}
        accessibleLabel={practice ? formatMessage(copy.practice.downloadFor, { login }) : undefined}>
        {bundle && <ProfileDownloadOptions login={login} busy={busy} download={(user, target) => downloadProfile(user, false, target)} />}
        {!practice && <AccountLabelEditor login={login} labels={roster?.labels} busy={busy}
          save={(label) => updateRoster("protocolEditLabel", login, undefined, label)} />}
        {login !== owner && revoking !== login && (
          <button
            className="button quiet"
            type="button"
            disabled={busy}
            onClick={() => setRevoking(login)}
          >
            {text.remove}
          </button>
        )}
        {revoking === login && (
          <>
            <span>{text.confirmRemove}</span>
            <button
              className="button primary"
              type="button"
              disabled={busy}
              onClick={() => updateRoster("protocolRevoke", login)}
            >
              {text.remove}
            </button>
            <button
              className="button secondary"
              type="button"
              disabled={busy}
              onClick={() => setRevoking("")}
            >
              {text.cancel}
            </button>
          </>
        )}
      </ProfileActions>
    );
  }

  if (connectOnly && installed) return (
    <>
      <ConnectionProfileAction owner={roster?.owner} busy={busy} download={downloadProfile} connectGuide={connectGuide}
        exportDevice={bundle ? (login, target) => downloadProfile(login, false, target) : undefined} />
      {!roster && !busy && rosterRequested && (
        <button type="button" className="button secondary" onClick={() => updateRoster("protocolUsers")}>
          {copy.workspace.retryProfile}
        </button>
      )}
      <WorkerQueueStatus actions={["protocolUsers", "protocolProfile"]} />
      <p role="status" className={styles.notice}>{notice}</p>
    </>
  );

  return (
    <section className={guided && installed ? styles.managementPanel : externalHeading ? styles.protocolDetails : styles.guests}
      aria-labelledby={externalHeading ? "guided-protocol-details" : "gateway-protocol"}>
      {!externalHeading && <h3 id="gateway-protocol" tabIndex={-1}>
        {guided && installed ? copy.workspace.areas.accounts : singleProtocolCatalog[method].name}
      </h3>}
      {!installed && !review && (
        <form method="post" onSubmit={reviewInstall}>
          <fieldset disabled={busy}>
            {!sampleOwner && (
              <label>
                {guided ? copy.workspace.adminLogin : text.owner}
                <input
                  name="login"
                  defaultValue={guided ? "admin" : undefined}
                  required
                  pattern="[A-Za-z0-9][A-Za-z0-9_\-]{0,47}"
                  maxLength={48}
                />
              </label>
            )}
            <button ref={reviewSubmit} className="button secondary" type="submit">
              {guided ? copy.workspace.reviewSetup : text.review}
            </button>
          </fieldset>
          <p className={styles.notice} role="status">{reviewNotice}</p>
          <WorkerQueueStatus actions={["protocolReview"]} />
        </form>
      )}
      {!installed && review && (
        <form method="post" onSubmit={install}>
          {externalHeading && <h4 ref={reviewHeading} tabIndex={-1} className={styles.protocolDestination}>
            {copy.workspace.reviewSetup}
          </h4>}
          <fieldset disabled={busy}>
            <p>
              {formatMessage(text.plan, {
                port: String(review.port),
                login: review.login,
                method: singleProtocolCatalog[review.method].name,
                transport:
                  singleProtocolCatalog[review.method].transport.toUpperCase(),
              })}
            </p>
            {!practice && !guided && (
              <label className={styles.check}>
                <input type="checkbox" name="confirmed" required />
                {text.confirmed}
              </label>
            )}
            <div className="button-row">
              <button className="button primary" type="submit">
                {text.install}
              </button>
              <button
                className="button secondary"
                type="button"
                onClick={() => {
                  setReview(null);
                  if (externalHeading) requestAnimationFrame(() => reviewSubmit.current?.focus());
                }}
              >
                {text.cancel}
              </button>
            </div>
          </fieldset>
          {assistantSetup && <AssistantSetupAccess key={review.code} {...assistantSetup} mode="single" review={review.code} disabled={busy} />}
          <WorkerQueueStatus actions={["protocolApply"]} />
        </form>
      )}
      {installed && guided && (
        <AccountActions ready={Boolean(roster)} busy={busy} load={() => updateRoster("protocolUsers")}
          loadLabel={roster ? undefined : text.users} connectGuide={connectGuide}>
          {addAccountForm}
        </AccountActions>
      )}
      {installed && !guided && (
        <button
          className="button secondary"
          type="button"
          disabled={busy}
          onClick={() => updateRoster("protocolUsers")}
        >
          {text.users}
        </button>
      )}
      {installed && <WorkerQueueStatus actions={["protocolUsers"]} />}
      {installed && roster && method && (
        <>
          {guided ? <AccountTable owner={roster.owner} users={roster.users}
            createdAt={roster.createdAt} actions={(login) => accountActions(login, roster.owner)} /> : (
            <ul className={styles.guestList}>
              {roster.users.map((login) => (
                <li key={login}>
                  <strong>
                    {login === roster.owner && <span className={styles.adminLabel}>{copy.guests.owner}</span>}
                    <bdi>{login}</bdi>
                  </strong>
                  {accountActions(login, roster.owner)}
                </li>
              ))}
            </ul>
          )}
          <WorkerQueueStatus actions={["protocolProfile", "protocolRevoke", "protocolEditLabel"]} />
          {!guided && addAccountForm}
        </>
      )}
      {installed && <p role="status" className={styles.notice}>{notice}</p>}
      {installed && !guided && (
        <ServerTools busy={busy} post={post} perform={perform} nativeProtocol />
      )}
    </section>
  );
}

export function LifecycleTools({
  maintenanceAssistant,
  compatibilityOnly,
  busy,
  post,
  perform,
  canRemove,
  isSingleProtocol,
  currentMethod,
  hasSiblingProtocols = false,
  replacementMethods,
  suggestedReplacement,
  guided = false,
  onRemoval,
}: LifecycleProps) {
  const copy = useMessages("manage");
  const text = copy.lifecycle;
  const [review, setReview] = useState<{ token: string; method?: SetupMethod } | null>(null);
  const [replacement, setReplacement] = useState<SetupMethod | "">(suggestedReplacement ?? "");
  const [notice, setNotice] = useState("");

  async function request(payload: Record<string, unknown>) {
    const response = await post(payload);
    const body = await response.json().catch(() => null);
    if (!response.ok || !body)
      throw new Error(
        gatewayMessage(copy.gateway, body?.messageKey, text.unavailable),
      );
    return body;
  }

  function remove(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const confirmation = new FormData(event.currentTarget).get("confirmation");
    if (!review) return;
    void perform(async () => {
      const body = await request({
        action: "removeApply",
        review: review.token,
        confirmation,
      });
      setReview(null);
      onRemoval(body);
    });
  }

  function prepareRemoval(method?: SetupMethod) {
    void perform(async () => {
      const body = await request({
        action: "removeReview", ...(method && { replacementMethod: method }),
      });
      if (typeof body.review !== "string") throw new Error(text.unavailable);
      setReview({ token: body.review, method });
    });
  }

  return (
    <section className={guided ? styles.managementPanel : styles.guests} aria-labelledby="gateway-lifecycle">
      <h3 id="gateway-lifecycle" tabIndex={-1}>{text.title}</h3>
      <div className={guided ? studio.toolGrid : undefined}>
        {canRemove && !review && replacementMethods.length > 0 && (
            <details className={guided ? studio.disclosure : undefined} open={suggestedReplacement ? true : undefined}>
              <summary>{guided ? <WorkspaceAction icon="Repeat2"
                title={currentMethod && replacementMethods.includes(currentMethod) ? text.changeOrReinstallProtocol : text.changeProtocol}
                hint={copy.workspace.maintenanceReplacement} /> :
                currentMethod && replacementMethods.includes(currentMethod) ? text.changeOrReinstallProtocol : text.changeProtocol}</summary>
              <form onSubmit={(event) => {
                event.preventDefault();
                if (replacement && replacementMethods.includes(replacement)) prepareRemoval(replacement);
              }}>
                <fieldset disabled={busy}>
                  <label>
                    {text.replacementMethod}
                    <select value={replacement} required onChange={(event) => {
                      setReplacement(event.target.value as SetupMethod | "");
                    }}>
                      <option value="">{copy.protocol.choose}</option>
                      {replacementMethods.map((method) => (
                        <option key={method} value={method}>{singleVpnCatalog[method].name}</option>
                      ))}
                    </select>
                  </label>
                  <button type="submit" className="button secondary" disabled={!replacement}>
                    {text.reviewReplacement}
                  </button>
                </fieldset>
              </form>
            </details>
        )}
        {compatibilityOnly && (
          <div className={guided ? styles.maintenanceItem : "button-row"}>
            {guided && <p>{copy.workspace.maintenanceEligibility}</p>}
            <button className="button secondary" type="button" disabled={busy}
              onClick={() => void perform(async () => {
                setNotice("");
                const body = await request({ action: "ubuntuCheck" });
                setNotice(body.eligible === true ? text.eligible : text.ineligible);
              })}>
              {guided && <Icon name="check" />}
              {text.checkUbuntu}
            </button>
          </div>
        )}
        {canRemove && !review && (
          <button className={guided ? studio.toolButton : "button secondary"} type="button" disabled={busy} onClick={() => prepareRemoval()}>
            {guided ? <WorkspaceAction icon="ShieldMinus" title={hasSiblingProtocols ? text.reviewProtocolRemoval : text.review}
              hint={copy.workspace.maintenanceRemoval} /> : hasSiblingProtocols ? text.reviewProtocolRemoval : text.review}
          </button>
        )}
      </div>
      {canRemove && review && (
        <form onSubmit={remove}>
          <fieldset disabled={busy}>
            <legend>{review.method ? text.replacementTitle : text.reviewTitle}</legend>
            <p>{isSingleProtocol ? text.singleProtocolScope : text.scope}</p>
            {hasSiblingProtocols && currentMethod && (
              <p>{formatMessage(text.removeSelectedProtocol, { method: singleVpnCatalog[currentMethod].name })}</p>
            )}
            {review.method && (
              <>
                <p>{formatMessage(text.replacementImpact, { method: singleVpnCatalog[review.method].name })}</p>
                <p>{text.replacementChecks}</p>
              </>
            )}
            <label>
              {text.confirmation}
              <input
                name="confirmation"
                required
                pattern="DELETE VPN"
                autoComplete="off"
              />
            </label>
            <div className="button-row">
              <button className="button primary" type="submit">
                {text.remove}
              </button>
              <button
                className="button secondary"
                type="button"
                onClick={() => setReview(null)}
              >
                {text.cancel}
              </button>
            </div>
          </fieldset>
          <WorkerQueueStatus actions={["removeApply", "protocolRemove"]} />
          {maintenanceAssistant && <><AssistantSingleMaintenance key={review.token} access={maintenanceAssistant}
            review={review.token} kind="remove" disabled={busy} />
            <button type="button" className="button quiet" disabled={busy} onClick={maintenanceAssistant.refresh}>
              {copy.hostedAssistant.refreshServerState}</button></>}
        </form>
      )}
      <WorkerQueueStatus actions={["removeReview", "protocolRemoveReview", "ubuntuCheck"]} />
      <p className={styles.notice} role="status">
        {notice}
      </p>
    </section>
  );
}

type IkeSession = { id: string; review: string; login: string; age: number; addresses: string[] };
type IkeReport = { recording: boolean | null; sessions: IkeSession[] | null; limited: boolean };

function IkeUsageControls({ busy, post, perform }: Props) {
  const messages = useMessages("manage");
  const text = messages.ikeUsage;
  const [view, setView] = useState<IkeReport | null>(null);
  const [selection, setSelection] = useState<IkeSession | "history" | null>(null);
  const [notice, setNotice] = useState("");
  async function request(input: Record<string, unknown>) {
    const response = await post(input);
    const result = await response.json().catch(() => null);
    if (!result || !response.ok)
      throw new Error(gatewayMessage(messages.gateway, result?.messageKey, messages.gateway.maintenanceResultUnknown));
    return result;
  }
  function refresh() {
    setSelection(null);
    setNotice("");
    void perform(async () => { setView(null); setView(await request({ action: "ikeSessionList" })); });
  }
  function change() {
    if (!view || !selection) return;
    setSelection(null);
    setView(null);
    setNotice("");
    void perform(async () => {
      if (selection === "history") {
        const result = await request({ action: "ikeHistory", enabled: !view.recording, confirmed: true });
        setNotice(result.enabled ? text.on : text.off);
      } else {
        await request({ action: "ikeDisconnect", id: selection.id, review: selection.review, confirmed: true });
        setNotice(text.disconnected);
      }
      setView(await request({ action: "ikeSessionList" }));
    });
  }
  return <section className={styles.accountUsage}>
    <button type="button" className="button secondary" disabled={busy} onClick={refresh}>{view ? text.refresh : text.show}</button>
    <WorkerQueueStatus actions={["ikeSessionList", "ikeHistory", "ikeDisconnect"]} />
    {view && <>
      <h4>{text.title}</h4>
      {view.sessions?.length ? <table aria-label={text.title}>
        <thead><tr>{[text.account, text.id, text.age, text.address, ""].map((label) => <th scope="col" key={label}>{label}</th>)}</tr></thead>
        <tbody>{view.sessions.map((row) => <tr key={row.review}><th scope="row">{row.login}</th><td>{row.id}</td>
          <td>{row.age}</td><td><bdi>{row.addresses.join(", ") || "–"}</bdi></td>
          <td><button type="button" className="button quiet" disabled={busy} onClick={() => setSelection(row)}>{text.disconnect}</button></td>
        </tr>)}</tbody></table> : <p>{view.sessions ? text.none : text.unavailable}</p>}
      {view.limited && <p>{text.limited}</p>}
      <p>{view.recording === null ? text.historyUnavailable : view.recording ? text.on : text.off}</p>
      {view.recording !== null && <button type="button" className="button secondary" disabled={busy}
        onClick={() => setSelection("history")}>{view.recording ? text.disable : text.enable}</button>}
      {selection && <div>
        <p>{selection === "history" ? text.historyReview : formatMessage(text.disconnectReview, { id: selection.id, login: selection.login })}</p>
        <div className="button-row">
          <button type="button" className="button primary" disabled={busy} onClick={change}>{text.confirm}</button>
          <button type="button" className="button secondary" disabled={busy} onClick={() => setSelection(null)}>{text.cancel}</button>
        </div>
      </div>}
    </>}
    {notice && <p role="status">{notice}</p>}
  </section>;
}

export function ServerTools({
  busy,
  post,
  perform,
  nativeProtocol = false,
  reportMethod,
  allowSessionControls = true,
  accountUsage = false,
  dnsMethods = [],
  area = "all",
  visible = true,
}: Props & {
  nativeProtocol?: boolean;
  reportMethod?: SetupMethod;
  allowSessionControls?: boolean;
  accountUsage?: boolean;
  dnsMethods?: readonly SetupMethod[];
  area?: ManagementArea | "all";
  visible?: boolean;
}) {
  const copy = useMessages("manage");
  const text = copy.serverTools;
  const filterAction = nativeProtocol ? "protocolFilter" : "filter";
  const usageAction = nativeProtocol ? "protocolUsage" : "usage";
  const [services, setServices] = useState<Record<Service, boolean> | null>(
    null,
  );
  const [filter, setFilter] = useState<FilterReport | null>(null);
  const [filterFailed, setFilterFailed] = useState(false);
  const requestedFilter = useRef(false);
  const [usage, setUsage] = useState<(UsageReport & {
    accounts?: AccountUsage[];
    monthly?: { month: string; accounts: AccountUsage[] } | null;
  }) | null>(null);
  const [notice, setNotice] = useState("");

  async function request(payload: Record<string, unknown>) {
    const response = await post(payload);
    const body = await response.json().catch(() => null);
    if (!response.ok || !body) {
      throw new Error(
        gatewayMessage(copy.gateway, body?.messageKey, text.unreadable),
      );
    }
    return body;
  }

  function loadFilter() {
    setFilterFailed(false);
    void perform(async () => {
      setNotice("");
      try {
        const { filtering } = await request({ action: filterAction });
        if (!filtering || !Array.isArray(filtering.presets)) throw new Error(text.unreadable);
        setFilter(filtering);
      } catch (error) {
        setFilterFailed(true);
        if (area === "all") throw error;
      }
    });
  }

  const requestInitialFilter = useEffectEvent(loadFilter);
  useEffect(() => {
    if (visible && area === "dns" && !busy && !requestedFilter.current) {
      requestedFilter.current = true;
      requestInitialFilter();
    }
  }, [visible, area, busy]);

  function changeFilter(update: Record<string, unknown>, success: string = text.saved) {
    void perform(async () => {
      setNotice("");
      const { filtering } = await request({
        action: filterAction,
        ...update,
      });
      setFilter(filtering);
      setNotice(success);
    });
  }

  function applyPreset(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = new FormData(event.currentTarget);
    changeFilter({
      level: fields.get("preset"),
      confirmed: fields.get("confirmed") === "on",
    });
  }

  function applyProtection(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (typeof filter?.protectionEnabled !== "boolean") return;
    changeFilter({
      enabled: !filter.protectionEnabled,
      confirmed: new FormData(event.currentTarget).get("confirmed") === "on",
    });
  }

  const showDns = area === "all" || area === "dns";
  const showUsage = area === "all" || area === "usage";
  const showHealth = !nativeProtocol && (area === "all" || area === "overview" || area === "maintenance");
  const showReport = Boolean(reportMethod && (area === "overview" || area === "maintenance"));
  return (
    <section hidden={!showDns && !showUsage && !showHealth && !showReport}
      className={area === "all" ? styles.guests : styles.managementPanel} aria-labelledby="gateway-tools">
      <h3 id="gateway-tools" tabIndex={-1}>
        {area === "all" ? nativeProtocol ? text.protocolTitle : text.title : area === "maintenance" ? copy.studio.checks : copy.workspace.areas[area]}
      </h3>
      {area === "dns" && <p>{copy.workspace.dnsIntro}</p>}
      {showUsage && area !== "all" && <p>{copy.workspace.usageNote}</p>}
      <div className="button-row">
        {showHealth && (
          <button
            className="button secondary"
            type="button"
            disabled={busy}
            onClick={() =>
              void perform(async () => {
                setNotice("");
                setServices(null);
                setServices((await request({ action: "health" })).services);
              })
            }
          >
            {area !== "all" && <Icon name="check" />}{text.checkHealth}
          </button>
        )}
        {showDns && area === "all" && (
          <button className="button secondary" type="button" disabled={busy} onClick={loadFilter}>
            {text.loadFilter}
          </button>
        )}
        {showUsage && <button
          className="button secondary"
          type="button"
          disabled={busy}
          onClick={() =>
            void perform(async () => {
              setUsage(null);
              setUsage((await request({ action: usageAction, ...(accountUsage && { byAccount: true }) })).usage);
            })
          }
        >
          {area !== "all" && <Icon name={usage ? "refresh" : "traffic"} />}
          {area !== "all" && usage ? copy.workspace.refreshUsage : text.loadUsage}
        </button>}
      </div>
      <WorkerQueueStatus actions={["health", usageAction]} />
      <WorkerQueueStatus actions={[filterAction]} intent="read" />
      {showDns && area !== "all" && !filter && (
        filterFailed ? <div className={styles.accountToolbar}>
          <p role="status">{copy.workspace.dnsLoadFailed}</p>
          <button className="button secondary" type="button" disabled={busy} onClick={loadFilter}>
            {copy.workspace.dnsRetry}
          </button>
        </div> : <p role="status">{copy.workspace.dnsLoading}</p>
      )}
      {showDns && (area === "all" || filter) && <form method="post" onSubmit={applyPreset}>
        {area === "all" && <p>{copy.workspace.dnsIntro}</p>}
        <fieldset disabled={busy}>
          <DnsPresetChoices key={filter?.presets.join(",")} level={filter?.presets[0]} />
          <label className={styles.check}>
            <input type="checkbox" name="confirmed" required />
            {dnsMethods.length > 1 ? formatMessage(text.confirmSharedPreset, {
              protocols: dnsMethods.map(method => singleVpnCatalog[method].name).join(", "),
            }) : reportMethod === "ikev2" ? text.confirmIkePreset : text.confirm}
          </label>
          <button className={area === "all" ? "button secondary" : "button primary"} type="submit">
            {area !== "all" && <Icon name="check" />}
            {text.apply}
          </button>
        </fieldset>
        <WorkerQueueStatus actions={[filterAction]} intent="preset" />
      </form>}
      {showReport && <SupportReport report={webSupportReport("single", "installed", reportMethod, undefined, services)} />}
      {showHealth && services && (
        <ul className={styles.plan}>
          {(Object.keys(text.services) as Service[]).map((key) => (
            <li key={key}>
              {text.services[key]} ·{" "}
              {services[key] ? text.active : text.inactive}
            </li>
          ))}
        </ul>
      )}
      {showUsage && usage &&
        (usage.available ? (
          <ul className={styles.plan}>
            {"sessions" in usage ? (
              <li>
                {text.usageSessions} · {usageNumber.format(usage.sessions)}
              </li>
            ) : (
              usage.profiles !== null && (
                <li>
                  {usage.kind === "handshake"
                    ? text.usageRecentProfiles
                    : text.usageActiveProfiles}{" "}
                  · {usageNumber.format(usage.profiles)}
                </li>
              )
            )}
            <li>
              {text.usageUpload} · {usageNumber.format(usage.upload)}
            </li>
            <li>
              {text.usageDownload} · {usageNumber.format(usage.download)}
            </li>
          </ul>
        ) : (
          <p role="status">{text.usageUnavailable}</p>
        ))}
      {showUsage && usage?.available && "scope" in usage && (
        <p>{text.usageScopes[usage.scope]}</p>
      )}
      {showUsage && usage?.available && "sessions" in usage && accountUsage && (
        <p>{text.usageScopes["active-sessions"]}</p>
      )}
      {showUsage && usage?.available && usage.accounts && (
        <TrafficByAccount title={text.accountUsage} accounts={usage.accounts} empty={text.noAccountUsage} />
      )}
      {showUsage && area === "usage" && accountUsage && allowSessionControls && reportMethod === "ikev2" && <IkeUsageControls busy={busy} post={post} perform={perform} />}
      {showUsage && accountUsage && !nativeProtocol && usage && (
        <section className={styles.accountUsage}>
          {usage.monthly ? (
            <TrafficByAccount title={text.monthlyUsage} accounts={usage.monthly.accounts}
              detail={formatMessage(text.monthlyWindow, { month: usage.monthly.month })}
              empty={text.monthlyEmpty} />
          ) : <><h4>{text.monthlyUsage}</h4><p>{text.monthlyUnavailable}</p></>}
        </section>
      )}
      {showDns && filter && (
        <>
          {filter.dnsRepairNeeded && (
            <form method="post" onSubmit={(event) => {
              event.preventDefault();
              changeFilter({
                repairDns: true,
                confirmed: new FormData(event.currentTarget).get("confirmed") === "on",
              }, text.dnsRepaired);
            }}>
              <fieldset disabled={busy}>
                <p>{text.dnsRepairNote}</p>
                <label className={styles.check}>
                  <input type="checkbox" name="confirmed" required />
                  {text.confirmDnsRepair}
                </label>
                <button className="button secondary" type="submit">{text.repairDns}</button>
              </fieldset>
              <WorkerQueueStatus actions={[filterAction]} intent="dns-repair" />
            </form>
          )}
          <p>
            {filter.presets.length ? (
              <>
                {text.runningPresets} ·{" "}
                {filter.presets.map((key) => text.presets[key]).join(", ")}
              </>
            ) : (
              text.noPreset
            )}
          </p>
          <DnsActivity queries={filter.queries} blocked={filter.blocked} />
          {nativeProtocol && typeof filter.protectionEnabled === "boolean" && (
            <form method="post" onSubmit={applyProtection}>
              <fieldset disabled={busy}>
                <p>
                  {filter.protectionEnabled
                    ? text.protectionActive
                    : text.protectionPaused}
                </p>
                <label className={styles.check}>
                  <input type="checkbox" name="confirmed" required />
                  {text.confirmProtection}
                </label>
                <button className="button secondary" type="submit">
                  {filter.protectionEnabled
                    ? text.pauseProtection
                    : text.resumeProtection}
                </button>
              </fieldset>
              <WorkerQueueStatus actions={[filterAction]} intent="protection" />
            </form>
          )}
        </>
      )}
      <p className={styles.notice} role="status">
        {notice}
      </p>
    </section>
  );
}
