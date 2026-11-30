"use client";

import { useState } from "react";
import { useMessages } from "@/i18n/client";
import { hostedRequestHeaders } from "@/lib/hosted-admission-client";
import styles from "./server-setup.module.css";

const assistantPath = "/vpn/api";
const guestPermission = "revoke-guest";
type GuestOption = { login: string; option: string };

export function HostedAssistantAccess({ invite, session, mode }: {
  invite: string;
  session: string;
  mode: "single" | "pair";
}) {
  const copy = useMessages("manage").hostedAssistant;
  const [permission, setPermission] = useState("");
  const [guests, setGuests] = useState<GuestOption[] | null>(null);
  const [guest, setGuest] = useState("");
  const [token, setToken] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);
  const approveGuest = permission === guestPermission;

  async function access(operation: "create" | "revoke" | "review-guest") {
    setBusy(true);
    setNotice("");
    try {
      const response = await fetch(assistantPath, {
        method: "POST",
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        headers: {
          ...hostedRequestHeaders(invite),
          Authorization: `Bearer ${session}`,
          "X-Rookstride-Assistant-Access": operation,
          "X-Rookstride-Assistant-Mode": mode,
          ...(operation === "create" && permission && (approveGuest
            ? { "X-Rookstride-Assistant-Guest": guest }
            : { "X-Rookstride-Assistant-Preset": permission })),
        },
      });
      if (!response.ok) throw new Error("access");
      if (operation === "revoke") {
        setToken("");
        setPermission("");
        setNotice(copy.revoked);
      } else if (operation === "review-guest") {
        const review = await response.json();
        if (!Array.isArray(review.guests) || review.guests.length > 256 || !review.guests.every(
          (entry: GuestOption) => typeof entry?.login === "string" && /^[A-Za-z0-9_-]{32}$/.test(entry.option),
        )) throw new Error("review");
        setGuests(review.guests);
        setGuest("");
      } else {
        const grant = await response.json();
        if (!/^rs_mcp_[A-Za-z0-9_-]{43}$/.test(grant.token)) throw new Error("access");
        setToken(grant.token);
        setGuests(null);
        setGuest("");
      }
    } catch {
      setNotice(copy.unavailable);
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
      <h2>{copy.heading}</h2>
      <p>{copy.body}</p>
      {!token && (
        <label>{copy.permission}
          <select value={permission} disabled={busy} onChange={(event) => {
            setPermission(event.target.value);
            setGuests(null);
            setGuest("");
            setNotice("");
          }}>
            <option value="">{copy.readOnly}</option>
            {mode === "single" && <>
              <option value="standard">{copy.standard}</option>
              <option value="strong">{copy.strong}</option>
              <option value="strict">{copy.strict}</option>
            </>}
            <option value={guestPermission}>{copy.revokeGuest}</option>
          </select>
        </label>
      )}
      {!token && approveGuest && (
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
      {token ? (
        <>
          <p>{copy.instructions} <code>{new URL(assistantPath, location.origin).href}</code></p>
          <div>
            <button type="button" className="button secondary" onClick={async () => {
              try {
                await navigator.clipboard.writeText(token);
                setNotice(copy.copied);
              } catch {
                setNotice(copy.unavailable);
              }
            }}>{copy.copy}</button>
            <button type="button" className="button secondary" disabled={busy}
              onClick={() => void access("revoke")}>{copy.revoke}</button>
          </div>
        </>
      ) : (
        <button type="button" className="button secondary" disabled={busy || approveGuest && !guest}
          onClick={() => void access("create")}>
          {approveGuest ? copy.approveGuest : permission ? copy.approve : copy.create}
        </button>
      )}
      <p role="status">{notice}</p>
    </section>
  );
}
