"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { useMessages } from "@/i18n/client";
import { hostedRequestHeaders } from "@/lib/hosted-admission-client";
import { singleProtocolCatalog } from "@/lib/gateway-input.mjs";
import { validAdministrationRole, type AdministrationRole } from "@/lib/scoped-administration.mjs";
import { adminInviteFileLimit, adminRecoveryFileLimit, readAdminInvitation } from "@/lib/admin-sign-in-record.mjs";
import { isAdminRecovery, prepareAdminRecovery, unlockAdminRecovery, type AdminDraft } from "@/lib/admin-sign-in-file";
import styles from "./server-setup.module.css";
import { AssistantConnectionDetails } from "./assistant-sign-in";

type AdminView = {
  role: AdministrationRole;
  method: keyof typeof singleProtocolCatalog | "ikev2";
  users: string[];
  truncated: boolean;
  assistant?: { revision: number; canRevoke: boolean; restart: boolean };
};

function AdminAssistant({ invite, draft, view }: { invite: string; draft: AdminDraft; view: AdminView }) {
  const copy = useMessages("manage").delegatedAdministrator;
  const [grant, setGrant] = useState<{ token: string; closeKey: string; expires: number } | null>(null);
  const active = useRef(true);
  const closeKey = useRef("");
  const [selection, setSelection] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const access = view.assistant!;
  function release(key: string) {
    return fetch("/vpn/api", { method: "POST", credentials: "omit", cache: "no-store", redirect: "error", keepalive: true,
      headers: { ...hostedRequestHeaders(invite), "X-Rookstride-Delegated-Access": "1", "X-Rookstride-Delegated-Close": key } });
  }
  useEffect(() => {
    active.current = true;
    const close = () => { if (closeKey.current) void release(closeKey.current).catch(() => {}); };
    window.addEventListener("pagehide", close);
    return () => { active.current = false; window.removeEventListener("pagehide", close); close(); };
  }, [invite]);
  useEffect(() => {
    if (!grant) return;
    const timer = window.setTimeout(() => { closeKey.current = ""; setGrant(null); setNotice(copy.assistantExpired); },
      Math.max(0, grant.expires - Date.now()));
    return () => window.clearTimeout(timer);
  }, [grant, copy]);
  async function change() {
    setBusy(true);
    setNotice("");
    try {
      if (grant) {
        if (!(await release(grant.closeKey)).ok) throw new Error("release");
        closeKey.current = ""; setGrant(null); setNotice(copy.assistantRevoked);
      } else {
        const response = await fetch("/vpn/api", { method: "POST", credentials: "omit", cache: "no-store", redirect: "error",
          headers: { ...hostedRequestHeaders(invite), "X-Rookstride-Delegated-Access": "1", "Content-Type": "application/json" },
          body: JSON.stringify({ action: "assistant", ...draft,
            ...(selection && confirmed && { approval: { login: selection, revision: access.revision, restart: access.restart } }) }) });
        if (!response.ok) throw new Error("grant");
        const value = await response.json();
        if (!/^rs_delegate_[A-Za-z0-9_-]{43}$/.test(value.token) || !/^[A-Za-z0-9_-]{43}$/.test(value.closeKey) ||
            !Number.isSafeInteger(value.expires) || value.expires <= Date.now()) throw new Error("grant");
        if (!active.current) { await release(value.closeKey); return; }
        closeKey.current = value.closeKey; setGrant(value); setSelection(""); setConfirmed(false);
      }
    } catch { setNotice(copy.failed); }
    finally { if (active.current) setBusy(false); }
  }
  return <section className={styles.workspace}>
    <h3>{copy.assistantTitle}</h3><p>{copy.assistantHint}</p>
    {!grant && access.canRevoke && view.users.length > 0 && <label>{copy.assistantChoice}
      <select value={selection} disabled={busy} onChange={(event) => { setSelection(event.target.value); setConfirmed(false); }}>
        <option value="">{copy.assistantRead}</option>
        {view.users.map((name) => <option key={name} value={name}>{name}</option>)}
      </select></label>}
    {selection && <label><input type="checkbox" checked={confirmed} disabled={busy} onChange={(event) => setConfirmed(event.target.checked)} />
      {copy.assistantConfirm} {access.restart && copy.assistantRestart}</label>}
    <AssistantConnectionDetails tokenIssued={Boolean(grant)} onNotice={setNotice} />
    <div className="button-row">
      {grant && <button type="button" className="button secondary" onClick={async () => {
        try { if (grant.expires <= Date.now()) throw new Error("expired"); await navigator.clipboard.writeText(grant.token); setNotice(copy.copied); }
        catch { setNotice(copy.failed); }
      }}>{copy.assistantCopy}</button>}
      <button type="button" className="button secondary" disabled={busy || Boolean(selection && !confirmed)}
        onClick={() => void change()}>{grant ? copy.assistantEnd : copy.assistantStart}</button>
    </div><p role="status">{notice}</p>
  </section>;
}

export function AdminSignIn({ invite, onClose }: { invite: string; onClose: () => void }) {
  const manage = useMessages("manage");
  const copy = manage.delegatedAdministrator;
  const [input, setInput] = useState<{ record: unknown; encrypted: boolean } | null>(null);
  const [draft, setDraft] = useState<AdminDraft | null>(null);
  const [view, setView] = useState<AdminView | null>(null);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const target = draft && readAdminInvitation(draft.invite);

  async function selectFile(file: File | undefined) {
    setInput(null);
    setDraft(null);
    setView(null);
    setNotice("");
    if (!file) return;
    setBusy(true);
    try {
      if (file.size > adminRecoveryFileLimit) throw new Error("size");
      const record = JSON.parse(await file.text());
      if (isAdminRecovery(record)) {
        setInput({ record, encrypted: true });
      } else if (file.size <= adminInviteFileLimit && readAdminInvitation(record) && record.expires > Date.now() / 1000) {
        setInput({ record, encrypted: false });
      } else {
        throw new Error("file");
      }
    } catch {
      setNotice(copy.invalidFile);
    } finally {
      setBusy(false);
    }
  }

  async function prepare(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!input || busy) return;
    const form = event.currentTarget;
    const passphrase = String(new FormData(form).get("passphrase") ?? "");
    form.reset();
    setBusy(true);
    setNotice("");
    try {
      if (input.encrypted) {
        setDraft(await unlockAdminRecovery(input.record, passphrase));
      } else {
        const prepared = await prepareAdminRecovery(input.record, passphrase);
        const url = URL.createObjectURL(new Blob([prepared.recovery], { type: "application/json" }));
        const link = document.createElement("a");
        link.href = url;
        link.download = "rookstride-administrator.rookadmin-recovery";
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        setDraft(prepared.draft);
        setNotice(copy.saveHint);
      }
      setInput(null);
    } catch {
      setNotice(copy.locked);
    } finally {
      setBusy(false);
    }
  }

  async function signIn(action: "open" | "refresh") {
    if (!draft || busy) return;
    setNotice(copy.loading);
    setBusy(true);
    // A failed refresh must clear the previous access view.
    setView(null);
    try {
      const response = await fetch("/vpn/api", {
        method: "POST",
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        headers: { ...hostedRequestHeaders(invite), "Content-Type": "application/json", "X-Rookstride-Delegated-Access": "1" },
        body: JSON.stringify({ action, ...draft }),
      });
      if (!response.ok) {
        setNotice(response.status === 409 || response.status === 429 ? copy.busy : copy.failed);
        return;
      }
      const result = await response.json();
      if (!validAdministrationRole(result.role) ||
          (result.method !== "ikev2" && !Object.hasOwn(singleProtocolCatalog, result.method)) ||
          !Array.isArray(result.users) || result.users.length > 100 ||
          !result.users.every((user: unknown) => typeof user === "string" && user.length <= 64) ||
          typeof result.truncated !== "boolean") throw new Error("view");
      setView(result);
      setNotice("");
    } catch {
      setNotice(copy.failed);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className={styles.workspace}>
      <h2>{copy.title}</h2>
      {!draft && (
        <>
          <p>{copy.detail}</p>
          <label>
            {copy.file}
            <input type="file" accept=".rookadmin,.rookadmin-recovery,application/json" disabled={busy}
              onChange={(event) => {
                const file = event.currentTarget.files?.[0];
                event.currentTarget.value = "";
                void selectFile(file);
              }} />
          </label>
          {input && (
            <form method="post" autoComplete="off" onSubmit={prepare}>
              <fieldset disabled={busy}>
                <label>
                  {copy.passphrase}
                  <input name="passphrase" type="password" minLength={12} maxLength={128} required autoComplete="off" />
                </label>
                <button className="button primary" type="submit">{input.encrypted ? copy.unlock : copy.prepare}</button>
              </fieldset>
            </form>
          )}
        </>
      )}
      {target && (
        <dl>
          <dt>{manage.live.address}</dt><dd>{target.address}</dd>
          <dt>{copy.fingerprint}</dt><dd dir="ltr">{target.fingerprint}</dd>
        </dl>
      )}
      {view && (
        <>
          <p><strong>{manage.administrators.roles[view.role]}</strong> · {view.method === "ikev2" ? manage.protocol.ikev2 : singleProtocolCatalog[view.method].name}</p>
          <h3>{copy.users}</h3>
          {view.users.length ? <ul>{view.users.map((user) => <li key={user}>{user}</li>)}</ul> : <p>{copy.noUsers}</p>}
          {view.truncated && <p>{copy.limited}</p>}
          {view.assistant && draft && <AdminAssistant invite={invite} draft={draft} view={view} />}
        </>
      )}
      <div className="button-row">
        {target && (
          <button type="button" className="button primary" disabled={busy} onClick={() => void signIn(view ? "refresh" : "open")}>
            {view ? copy.refresh : copy.signIn}
          </button>
        )}
        <button type="button" className="button secondary" disabled={busy} onClick={onClose}>{copy.signOut}</button>
      </div>
      <p className={styles.notice} role="status">{notice}</p>
    </section>
  );
}
