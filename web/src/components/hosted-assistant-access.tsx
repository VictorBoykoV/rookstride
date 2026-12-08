"use client";

import { useEffect, useRef, useState } from "react";
import { useMessages } from "@/i18n/client";
import { formatMessage } from "@/i18n/format";
import { hostedRequestHeaders } from "@/lib/hosted-admission-client";
import { filterPresets, type singleVpnCatalog, validAccountLabel, validLogin, validVpnPassword } from "@/lib/gateway-input.mjs";
import { AssistantInstall, type InstallChoice } from "./assistant-install";
import { AssistantProfileDelivery } from "./assistant-profile-delivery";
import { PasswordField } from "./server-connection-fields";
import { AssistantConnectionDetails, assistantConsentPath, safeCallback, useAssistantClient, useAssistantRequestId } from "./assistant-sign-in";
import styles from "./server-setup.module.css";

const assistantPath = "/vpn/api";
const guestPermission = "revoke-guest";
type SessionOption = { id: string; login: string; review: string; age: number };
type SessionList = { recording: boolean | null; sessions: SessionOption[] | null; limited: boolean };
type GuestOption = { login: string; option: string };
type Grant = { token: string; expires: number };
type Policy = { level: string; enabled: boolean };

export function HostedAssistantAccess({ invite, session, mode, method, setupLabel, installMethods = [] }: {
  invite: string;
  session: string;
  mode: "single" | "pair";
  method: string;
  setupLabel: string;
  installMethods?: (keyof typeof singleVpnCatalog)[];
}) {
  const copy = useMessages("manage").hostedAssistant;
  const [permission, setPermission] = useState("");
  const [guests, setGuests] = useState<GuestOption[] | null>(null);
  const [guest, setGuest] = useState("");
  const [grant, setGrant] = useState<Grant | null>(null);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const approveGuest = permission === guestPermission;
  const createGuest = permission === "create-guest";
  const changeExit = permission === "exit-dns";
  const install = permission === "install-protocol";
  const deliver = permission === "deliver-profile";
  const bundle = permission === "deliver-bundle";
  const editLabel = permission === "edit-label";
  const rotatePassword = permission === "rotate-password";
  const backup = permission === "deliver-backup" || permission === "check-backup";
  const [includePassword, setIncludePassword] = useState(false);
  const [installChoice, setInstallChoice] = useState<InstallChoice>();
  const needsPassword = method === "ikev2";
  const [reports, setReports] = useState(false);
  const [roster, setRoster] = useState(false);
  const [dnsView, setDnsView] = useState<{ enabled: boolean; needsRepair: boolean }>();
  const protection = permission === "dns-protection";
  const repair = permission === "repair-dns";
  const [activity, setActivity] = useState(false);
  const [sessionList, setSessionList] = useState<SessionList>();
  const [sessionChoice, setSessionChoice] = useState("");
  const history = permission === "session-history";
  const disconnect = permission === "disconnect-session";
  const selectedSession = sessionList?.sessions?.find(row => row.review === sessionChoice);
  const [login, setLogin] = useState("");
  const bundleLogins = login.trim() ? login.trim().split(/[\s,]+/) : [];
  const guestForm = useRef<HTMLFormElement>(null);
  const [before, setBefore] = useState<Policy | null>();
  const [after, setAfter] = useState<Policy>();
  const requestId = useAssistantRequestId();
  const inspection = useAssistantClient(requestId);
  const client = inspection?.client;
  const consentLabels: Record<string, string> = {
    "deliver-profile": copy.approveProfile, "install-protocol": copy.approveInstall,
    "deliver-bundle": copy.approveBundle, "edit-label": copy.approveLabel, "rotate-password": copy.approvePassword,
    "create-guest": copy.approveNewGuest, [guestPermission]: copy.approveGuest,
    "deliver-backup": copy.approveBackup, "check-backup": copy.approveBackupCheck,
    "session-history": copy.approveHistory, "disconnect-session": copy.approveDisconnect,
    "repair-dns": copy.approveDnsRepair, "dns-protection": copy.approve,
  };
  const incomplete = (protection && !dnsView) || (repair && !dnsView?.needsRepair) ||
    (history && typeof sessionList?.recording !== "boolean") || (disconnect && !selectedSession) ||
    (approveGuest && !guest) || ((createGuest || deliver || editLabel || rotatePassword || bundle) && !login.trim()) ||
    (bundle && (bundleLogins.length > 16 || needsPassword && !includePassword)) || (install && !installChoice) ||
    (changeExit && (!before || !after || (before.level === after.level && before.enabled === after.enabled)));
  const consentLabel = permission ? consentLabels[permission] ?? copy.approve : client ? copy.allow : copy.create;
  const sessionHeaders = { ...hostedRequestHeaders(invite), Authorization: `Bearer ${session}` };

  function resetPermission(value: string) {
    setPermission(value);
    setSessionList(undefined);
    setDnsView(undefined);
    setSessionChoice("");
    setGuests(null);
    setGuest("");
    setLogin("");
    setBefore(undefined);
    setAfter(undefined);
    setInstallChoice(undefined);
    setIncludePassword(false);
    setNotice("");
  }

  useEffect(() => {
    if (!grant) return;
    const timeout = window.setTimeout(() => {
      setGrant(null);
      setNotice(copy.expired);
    }, Math.max(0, grant.expires - Date.now()));
    return () => window.clearTimeout(timeout);
  }, [grant, copy.expired]);

  async function access(operation: "create" | "revoke" | "review-guest" | "review-filter" | "review-sessions" | "review-single-dns" | "deny") {
    const remote = Boolean(requestId && (operation === "create" || operation === "deny"));
    if (remote && !client) return;
    let payload;
    if (operation === "create" && createGuest) {
      if (!guestForm.current?.reportValidity()) return;
      const password = new FormData(guestForm.current).get("vpnPassword");
      if (!validLogin(login) || needsPassword && !validVpnPassword(password)) {
        setNotice(copy.invalidGuest);
        return;
      }
      payload = { operation: "createGuest", login, ...(needsPassword && { vpnPassword: password }) };
    }
    if (operation === "create" && changeExit) {
      if (!before || !after || before.level === after.level && before.enabled === after.enabled) return;
      payload = { operation: "setExitDns", before, after };
    }
    if (operation === "create" && install) {
      if (!installChoice || !guestForm.current?.reportValidity()) return;
      if (installChoice.expires <= Date.now()) {
        setInstallChoice(undefined); setNotice(copy.planUnavailable); return;
      }
      const password = new FormData(guestForm.current).get("vpnPassword");
      payload = { operation: "installProtocol", choice: installChoice.choice,
        ...(installChoice.method === "ikev2" && { vpnPassword: password }) };
    }
    if (operation === "create" && (protection || repair)) {
      if (!dnsView || repair && !dnsView.needsRepair) return;
      payload = repair ? { operation: "repairXhttpDns" } : { operation: "dnsProtection", before: dnsView.enabled, after: !dnsView.enabled };
    }
    if (operation === "create" && history) {
      if (typeof sessionList?.recording !== "boolean") return;
      payload = { operation: "sessionHistory", before: sessionList.recording, after: !sessionList.recording };
    }
    if (operation === "create" && disconnect) {
      if (!selectedSession) return;
      const { id, login, review } = selectedSession;
      payload = { operation: "disconnectSession", id, login, review };
    }
    if (operation === "create" && deliver) {
      if (!validLogin(login) || !guestForm.current?.reportValidity()) { setNotice(copy.invalidAccount); return; }
      payload = { operation: "deliverProfile", login, label: setupLabel,
        ...(includePassword && needsPassword && { includeVpnPassword: true }) };
    }
    if (operation === "create" && (editLabel || rotatePassword || bundle)) {
      if (!guestForm.current?.reportValidity()) return;
      const fields = new FormData(guestForm.current);
      if (bundle) {
        if (!bundleLogins.length || bundleLogins.length > 16 || !bundleLogins.every(validLogin) ||
            new Set(bundleLogins).size !== bundleLogins.length || (needsPassword && !includePassword)) {
          setNotice(copy.invalidAccounts); return;
        }
        payload = { operation: "deliverBundle", logins: bundleLogins, label: setupLabel,
          ...(includePassword && needsPassword && { includeVpnPassword: true }) };
      } else if (!validLogin(login)) { setNotice(copy.invalidAccount); return; }
      else if (editLabel) {
        const field = fields.get("labelField"), value = fields.get("labelValue");
        if (!validAccountLabel(field, value)) { setNotice(copy.invalidLabel); return; }
        payload = { operation: "editUserLabel", login, field, value };
      } else {
        const vpnPassword = fields.get("vpnPassword");
        if (!validVpnPassword(vpnPassword)) { setNotice(copy.invalidGuest); return; }
        payload = { operation: "rotateUserPassword", login, vpnPassword };
      }
    }
    setBusy(true);
    setNotice("");
    try {
      if (operation === "create" && backup) {
        if (!guestForm.current?.reportValidity()) return;
        const fields = new FormData(guestForm.current);
        const passphrase = fields.get("passphrase");
        if (typeof passphrase !== "string" || passphrase.length < 12 || passphrase.length > 256) throw new Error("passphrase");
        if (permission === "check-backup") {
          const archive = fields.get("archive");
          if (!(archive instanceof File) || archive.size <= 56 || archive.size > 2 * 1024 * 1024) throw new Error("archive");
          const reviewed = await fetch(assistantPath, { method: "POST", cache: "no-store", redirect: "error", credentials: "omit",
            headers: { ...sessionHeaders, "X-Rookstride-Assistant-Mode": mode, "X-Rookstride-Assistant-Access": "review-backup",
              "Content-Type": "application/octet-stream", "X-Rookstride-Recovery": "1" }, body: archive });
          if (!reviewed.ok) throw new Error("archive");
          const { choice } = await reviewed.json();
          if (!/^[A-Za-z0-9_-]{32}$/.test(choice)) throw new Error("archive");
          payload = { operation: "checkBackup", choice, passphrase };
        } else payload = { operation: "deliverBackup", passphrase };
      }
      const response = await fetch(remote ? assistantConsentPath : assistantPath, {
        method: "POST",
        cache: "no-store",
        credentials: remote ? "same-origin" : "omit",
        redirect: "error",
        headers: {
          ...(operation !== "deny" && { ...sessionHeaders,
            "X-Rookstride-Assistant-Access": operation, "X-Rookstride-Assistant-Mode": mode }),
          ...(remote && { "X-Rookstride-OAuth-Request": requestId!, "X-Rookstride-OAuth-Decision": operation === "deny" ? "deny" : "approve" }),
          ...(operation === "create" && reports && { "X-Rookstride-Assistant-Reports": "1" }),
          ...(operation === "create" && activity && { "X-Rookstride-Assistant-Activity": "1" }),
          ...(operation === "create" && roster && { "X-Rookstride-Assistant-Roster": "1" }),
          ...(operation === "create" && permission && !payload && (approveGuest
            ? { "X-Rookstride-Assistant-Guest": guest }
            : { "X-Rookstride-Assistant-Preset": permission })),
          ...(payload && { "Content-Type": "application/json" }),
        },
        ...(payload && { body: JSON.stringify(payload) }),
      });
      if (!response.ok) throw new Error("access");
      if (remote && client) {
        const { redirect } = await response.json();
        if (!safeCallback(redirect, client.redirectOrigin)) throw new Error("callback");
        location.replace(redirect);
        return;
      } else if (operation === "revoke") {
        setGrant(null);
        resetPermission("");
        setReports(false);
        setRoster(false);
        setActivity(false);
        setNotice(copy.revoked);
      } else if (operation === "review-single-dns") {
        const view = await response.json();
        if (typeof view.enabled !== "boolean" || typeof view.needsRepair !== "boolean") throw new Error("dns");
        setDnsView(view);
      } else if (operation === "review-sessions") {
        const view = await response.json();
        if (typeof view.limited !== "boolean" || view.recording !== null && typeof view.recording !== "boolean" ||
            view.sessions !== null && (!Array.isArray(view.sessions) || view.sessions.length > 32 ||
            !view.sessions.every((row: SessionOption) => validLogin(row?.login) && /^\d{1,12}$/.test(row.id) &&
              /^[a-f0-9]{64}$/.test(row.review) && Number.isSafeInteger(row.age) && row.age >= 0))) throw new Error("sessions");
        setSessionList(view); setSessionChoice("");
      } else if (operation === "review-filter") {
        const { policy } = await response.json();
        if (policy !== null && (!filterPresets.includes(policy?.level) || typeof policy.enabled !== "boolean"))
          throw new Error("filter");
        setBefore(policy);
        setAfter(policy ?? undefined);
      } else if (operation === "review-guest") {
        const review = await response.json();
        if (!Array.isArray(review.guests) || review.guests.length > 256 || !review.guests.every(
          (entry: GuestOption) => typeof entry?.login === "string" && /^[A-Za-z0-9_-]{32}$/.test(entry.option),
        )) throw new Error("review");
        setGuests(review.guests);
        setGuest("");
      } else {
        const grant = await response.json();
        if (!/^rs_mcp_[A-Za-z0-9_-]{43}$/.test(grant.token) ||
            !Number.isSafeInteger(grant.expires) || grant.expires <= Date.now()) throw new Error("access");
        setGrant({ token: grant.token, expires: grant.expires });
        resetPermission("");
        setReports(false);
        setRoster(false);
        setActivity(false);
      }
    } catch {
      setNotice(copy.unavailable);
      if (changeExit) { setBefore(undefined); setAfter(undefined); }
      if (install) setInstallChoice(undefined);
      if (protection || repair) setDnsView(undefined);
      if (history || disconnect) { setSessionList(undefined); setSessionChoice(""); }
      if (operation === "review-guest" || operation === "create" && approveGuest) {
        setGuests(null);
        setGuest("");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className={styles.workspace} aria-label={copy.heading}>
      <h2>{client ? formatMessage(copy.authorizeClient, { client: client.clientName }) : copy.heading}</h2>
      {requestId && (client ? <p>{formatMessage(copy.signInTarget, { setup: setupLabel, origin: client.redirectOrigin })}</p>
        : <p role="status">{inspection ? copy.requestUnavailable : copy.loadingClient}</p>)}
      <p>{mode === "pair" ? copy.pairReads : copy.singleReads} {copy.body}</p>
      {requestId === "" && <AssistantConnectionDetails allowSignIn={!invite} tokenIssued={Boolean(grant)} onNotice={setNotice} />}
      {!grant && (
        <>
        <label><input type="checkbox" checked={reports} disabled={busy} onChange={(event) => setReports(event.target.checked)} /> {mode === "pair" ? copy.allowPairReports : copy.allowReports}</label>
        <label><input type="checkbox" checked={roster} disabled={busy} onChange={(event) => setRoster(event.target.checked)} /> {copy.allowRoster}</label>
        {!invite && <label><input type="checkbox" checked={activity} disabled={busy} onChange={(event) => setActivity(event.target.checked)} /> {copy.allowActivity}</label>}
        <label>{copy.permission}
          <select value={permission} disabled={busy} onChange={(event) => resetPermission(event.target.value)}>
            <option value="">{copy.readOnly}</option>
            {mode === "single" && <>
              <option value="standard">{copy.standard}</option>
              <option value="strong">{copy.strong}</option>
              <option value="strict">{copy.strict}</option>
            </>}
            {mode === "pair" && <option value="exit-dns">{copy.exitDns}</option>}
            {mode === "single" && !needsPassword && <option value="dns-protection">{copy.changeProtection}</option>}
            {mode === "single" && method === "xhttp" && <option value="repair-dns">{copy.repairDns}</option>}
            {!invite && mode === "single" && needsPassword && <>
              <option value="session-history">{copy.history}</option>
              <option value="disconnect-session">{copy.disconnectSession}</option>
            </>}
            {installMethods.length > 0 && <option value="install-protocol">{copy.install}</option>}
            <option value="create-guest">{copy.addGuest}</option>
            <option value="deliver-profile">{copy.prepareProfile}</option>
            <option value="deliver-bundle">{copy.prepareBundle}</option>
            <option value="edit-label">{copy.editLabel}</option>
            {needsPassword && <option value="rotate-password">{copy.rotatePassword}</option>}
            {mode === "pair" && <>
              <option value="deliver-backup">{copy.prepareBackup}</option>
              <option value="check-backup">{copy.checkBackup}</option>
            </>}
            <option value={guestPermission}>{copy.revokeGuest}</option>
          </select>
        </label>
        </>
      )}
      {!grant && install && <AssistantInstall methods={installMethods} headers={sessionHeaders} choice={installChoice}
        onChoose={setInstallChoice} form={guestForm} busy={busy} />}
      {!grant && backup && <form ref={guestForm} onSubmit={(event) => event.preventDefault()}>
        {permission === "check-backup" && <label>{copy.backupFile}<input name="archive" type="file" accept=".rookrec"
          disabled={busy} required /></label>}
        <PasswordField label={copy.backupPassphrase} name="passphrase" minLength={12} maxLength={256} required
          disabled={busy} autoComplete={permission === "check-backup" ? "off" : "new-password"} />
        <p>{permission === "check-backup" ? copy.verifyScope : copy.backupScope}</p>
      </form>}
      {!grant && (deliver || bundle || editLabel || rotatePassword) && <form ref={guestForm} onSubmit={(event) => event.preventDefault()}>
        {bundle ? <label>{copy.bundleAccounts}<textarea value={login} onChange={event => setLogin(event.target.value)}
          required disabled={busy} maxLength={1040} /></label> :
          <label>{copy.existingAccount}<input value={login} onChange={(event) => setLogin(event.target.value)} required
          disabled={busy} autoComplete="off" maxLength={64} /></label>}
        {(deliver || bundle) && needsPassword && <label><input type="checkbox" checked={includePassword} disabled={busy}
          onChange={(event) => setIncludePassword(event.target.checked)} /> {copy.includeProfilePassword}</label>}
        {(deliver || bundle) && <p>{copy.privateProfile}</p>}
        {editLabel && <><label>{copy.labelField}<select name="labelField" disabled={busy}>
          <option value="person">{copy.personLabel}</option><option value="device">{copy.deviceLabel}</option>
        </select></label><label>{copy.labelValue}<input name="labelValue" maxLength={80} disabled={busy} required /></label></>}
        {rotatePassword && <><PasswordField label={copy.newPassword} name="vpnPassword" autoComplete="new-password" generate required disabled={busy} />
          <p>{copy.passwordEffect}</p></>}
      </form>}
      {!grant && createGuest && <form ref={guestForm} onSubmit={(event) => event.preventDefault()}>
        <label>{copy.newGuest}<input value={login} disabled={busy} autoComplete="off" required
          maxLength={mode === "single" && needsPassword ? 64 : 48}
          pattern={mode === "single" && needsPassword ? undefined : "[A-Za-z0-9][A-Za-z0-9_\\-]{0,47}"}
          onChange={(event) => setLogin(event.target.value)} /></label>
        {needsPassword && <PasswordField label={copy.newPassword} name="vpnPassword" autoComplete="new-password" required disabled={busy} generate />}
      </form>}
      {!grant && changeExit && (before ? <>
        <p>{formatMessage(copy.currentFilter, { preset: before.level, state: before.enabled ? copy.filterOn : copy.filterOff })}</p>
        <label>{copy.preset}<select disabled={busy} value={after?.level} onChange={(event) =>
          setAfter({ ...after!, level: event.target.value })}>
          {filterPresets.map((level) => <option key={level} value={level}>{level}</option>)}
        </select></label>
        <label><input type="checkbox" disabled={busy} checked={after?.enabled ?? false}
          onChange={(event) => setAfter({ ...after!, enabled: event.target.checked })} /> {copy.protection}</label>
        <p>{copy.exitScope}</p>
      </> : <>
        {before === null && <p>{copy.unknownFilter}</p>}
        <button type="button" className="button secondary" disabled={busy} onClick={() => void access("review-filter")}>{copy.loadFilter}</button>
      </>)}
      {!grant && (protection || repair) && (dnsView ? <p>{repair ? dnsView.needsRepair ? copy.repairImpact : copy.repairUnneeded :
        dnsView.enabled ? copy.pauseImpact : copy.resumeImpact}</p> : <button type="button" className="button secondary"
        disabled={busy} onClick={() => void access("review-single-dns")}>{copy.readSingleDns}</button>)}
      {!grant && (history || disconnect) && (!sessionList ? <button type="button" className="button secondary" disabled={busy}
        onClick={() => void access("review-sessions")}>{copy.readSessions}</button> : history ?
        <p>{sessionList.recording === null ? copy.historyUnavailable : sessionList.recording ? copy.stopRecording : copy.startRecording}</p> :
        sessionList.sessions?.length ? <label>{copy.chooseSession}
          <select disabled={busy} value={sessionChoice} onChange={event => setSessionChoice(event.target.value)}>
            <option value="">{copy.chooseSession}</option>
            {sessionList.sessions.map(row => <option value={row.review} key={row.review}>{row.login} · #{row.id}</option>)}
          </select></label> : <p>{copy.noSessionAvailable}</p>)}
      {!grant && approveGuest && (
        guests === null ? (
          <button type="button" className="button secondary" disabled={busy}
            onClick={() => void access("review-guest")}>{copy.loadGuests}</button>
        ) : guests.length ? (
          <>
            <label>{copy.guest}
              <select value={guest} disabled={busy} onChange={(event) => setGuest(event.target.value)}>
                <option value="">{copy.selectGuest}</option>
                {guests.map(({ login, option }) => <option key={option} value={option}>{login}</option>)}
              </select>
            </label>
            <p>{copy.guestEffect}</p>
          </>
        ) : <p role="status">{copy.noGuests}</p>
      )}
      <div className={styles.manageLinks}>
        {grant ? (
          <button type="button" className="button secondary" disabled={busy} onClick={async () => {
            if (grant.expires <= Date.now()) {
              setGrant(null);
              setNotice(copy.expired);
              return;
            }
            try {
              await navigator.clipboard.writeText(grant.token);
              setNotice(copy.copied);
            } catch {
              setNotice(copy.tokenCopyFailed);
            }
          }}>{copy.copy}</button>
        ) : (
          <button type="button" className="button secondary" disabled={busy || requestId === null || Boolean(requestId && !client) || incomplete}
            onClick={() => void access("create")}>
            {consentLabel}
          </button>
        )}
        {client && <button type="button" className="button secondary" disabled={busy}
          onClick={() => void access("deny")}>{copy.decline}</button>}
        <button type="button" className="button secondary" disabled={busy}
          onClick={() => void access("revoke")}>{copy.revoke}</button>
      </div>
      <p role="status">{notice}</p>
      <AssistantProfileDelivery invite={invite} session={session} mode={mode} />
      {mode === "pair" && <AssistantProfileDelivery kind="backup" invite={invite} session={session} mode={mode} />}
    </section>
  );
}
