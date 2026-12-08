"use client";

import { useEffect, useState } from "react";
import { useMessages } from "@/i18n/client";
import { formatMessage } from "@/i18n/format";
import { validVpnPassword } from "@/lib/gateway-input.mjs";
import { hostedRequestHeaders } from "@/lib/hosted-admission-client";
import { AssistantConnectionDetails, assistantConsentPath, safeCallback, useAssistantClient, useAssistantRequestId } from "./assistant-sign-in";
import styles from "./server-setup.module.css";

type Props = {
  invite: string;
  session: string;
  mode: "single" | "pair";
  label: string;
  review: string | ((data: FormData) => Promise<string>);
  needsPassword?: boolean;
  disabled: boolean;
  restore?: boolean;
  replacement?: { role: "entry" | "exit"; step: "prepare" | "accept" | "rollback" | "observe"; trafficChecked?: true };
};

export function AssistantSetupAccess({ review, needsPassword, replacement, restore, ...props }: Props) {
  const copy = useMessages("manage").hostedAssistant;
  const scope = restore ? copy.restoreScope : replacement ? formatMessage(copy.replacementScope, {
    step: copy.replacementSteps[replacement.step], server: props.label,
  }) : copy.freshInstallScope;
  return <AssistantReviewedAccess {...props} summary={restore ? copy.restoreAccess : replacement ? copy.replacementAccess : copy.freshInstall}
    scope={scope} approve={restore ? copy.approveRestore : replacement ? copy.allow : copy.freshApprove} needsForm={!replacement}
    payload={async form => {
      if (replacement && typeof review === "string") return { operation: "pairReplacement", review, ...replacement };
      if (!form) throw new Error("form");
      const data = new FormData(form);
      if (restore && typeof review === "string") return { operation: "restorePair", review, confirmation: data.get("rebuildConfirmation") };
      const password = data.get("vpnPassword");
      if (needsPassword && !validVpnPassword(password)) throw new Error("password");
      const id = typeof review === "string" ? review : await review(data);
      if (!/^[A-Za-z0-9_-]{32}$/.test(id)) throw new Error("review");
      return { operation: "installFresh", review: id, ...(needsPassword && { vpnPassword: password }) };
    }} />;
}

export function AssistantReviewedAccess({ invite, session, mode, label, disabled, summary, scope, approve, needsForm = false, payload }:
  Pick<Props, "invite" | "session" | "mode" | "label" | "disabled"> & {
    summary: string; scope: string; approve: string; needsForm?: boolean;
    payload: (form: HTMLFormElement | null) => Record<string, unknown> | Promise<Record<string, unknown>>;
  }) {
  const copy = useMessages("manage").hostedAssistant;
  const requestId = useAssistantRequestId();
  const inspection = useAssistantClient(requestId);
  const client = inspection?.client;
  const [grant, setGrant] = useState<{ token: string; expires: number }>();
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const [expanded, setExpanded] = useState(false);
  useEffect(() => {
    if (!grant) return;
    const timer = window.setTimeout(() => { setGrant(undefined); setNotice(copy.expired); }, grant.expires - Date.now());
    return () => window.clearTimeout(timer);
  }, [copy.expired, grant]);

  async function decide(action: "create" | "deny" | "revoke", form: HTMLFormElement | null) {
    const remote = Boolean(requestId && action !== "revoke");
    if (busy || remote && !client || action === "create" && needsForm && !form?.reportValidity()) return;
    setBusy(true);
    setNotice("");
    try {
      const body = action === "create" ? JSON.stringify(await payload(form)) : undefined;
      const response = await fetch(remote ? assistantConsentPath : "/vpn/api", {
        method: "POST", credentials: remote ? "same-origin" : "omit", cache: "no-store", redirect: "error",
        headers: {
          ...hostedRequestHeaders(invite), Authorization: `Bearer ${session}`,
          "X-Rookstride-Assistant-Mode": mode, "X-Rookstride-Assistant-Access": action === "revoke" ? "revoke" : "create",
          ...(remote && { "X-Rookstride-OAuth-Request": requestId!, "X-Rookstride-OAuth-Decision": action === "deny" ? "deny" : "approve" }),
          ...(body && { "Content-Type": "application/json" }),
        }, body,
      });
      if (!response.ok) throw new Error("consent");
      if (remote && client) {
        const { redirect } = await response.json();
        if (!safeCallback(redirect, client.redirectOrigin)) throw new Error("redirect");
        location.replace(redirect);
      } else if (action === "revoke") { setGrant(undefined); setNotice(copy.revoked); }
      else {
        const { token, expires } = await response.json();
        if (!/^rs_mcp_[A-Za-z0-9_-]{43}$/.test(token) || !Number.isSafeInteger(expires) || expires <= Date.now())
          throw new Error("grant");
        setGrant({ token, expires });
      }
    } catch { setNotice(copy.unavailable); }
    finally { setBusy(false); }
  }

  return <details className={styles.scenario} open={requestId ? true : undefined} onToggle={event => setExpanded(event.currentTarget.open)}>
    <summary>{summary}</summary>
    <p>{scope} {copy.body}</p>
    {client && <><strong>{formatMessage(copy.authorizeClient, { client: client.clientName })}</strong>
      <p>{formatMessage(copy.signInTarget, { setup: label, origin: client.redirectOrigin })}</p></>}
    {requestId && !client && <p role="status">{inspection ? copy.requestUnavailable : copy.loadingClient}</p>}
    {expanded && requestId === "" && <AssistantConnectionDetails allowSignIn={!invite} tokenIssued={Boolean(grant)} onNotice={setNotice} />}
    <div className={styles.manageLinks}>
      {grant ? <>
        <button type="button" className="button secondary" disabled={busy} onClick={async () => {
          if (Date.now() >= grant.expires) { setGrant(undefined); setNotice(copy.expired); return; }
          try { await navigator.clipboard.writeText(grant.token); setNotice(copy.copied); } catch { setNotice(copy.tokenCopyFailed); }
        }}>{copy.copy}</button>
        <button type="button" className="button secondary" disabled={busy} onClick={() => void decide("revoke", null)}>{copy.revoke}</button>
      </> : <button type="button" className="button secondary" disabled={disabled || busy || requestId === null || Boolean(requestId && !client)}
        onClick={(event) => void decide("create", event.currentTarget.form)}>{approve}</button>}
      {client && <button type="button" className="button secondary" disabled={busy} onClick={() => void decide("deny", null)}>{copy.decline}</button>}
    </div>
    {notice && <p role="status">{notice}</p>}
  </details>;
}
