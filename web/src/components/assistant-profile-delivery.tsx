"use client";

import { useEffect, useState } from "react";
import { useMessages } from "@/i18n/client";
import { hostedRequestHeaders } from "@/lib/hosted-admission-client";
import { validLogin } from "@/lib/gateway-input.mjs";

type Delivery = { state: "none" | "approved" | "ready" | "retrieving" | "retrieved" | "failed"; login?: string; logins?: string[]; delivery?: string };
const states = ["none", "approved", "ready", "retrieving", "retrieved", "failed"];

export function AssistantProfileDelivery({ invite, session, mode, kind = "profile" }: {
  invite: string; session: string; mode: "single" | "pair"; kind?: "profile" | "backup" | "administrator";
}) {
  const copy = useMessages("manage")[kind === "profile" ? "profileDelivery" : kind === "backup" ? "backupDelivery" : "administratorDelivery"];
  const [open, setOpen] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const [delivery, setDelivery] = useState<Delivery>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);

  useEffect(() => {
    if (!open) return;
    const abort = new AbortController();
    let timer: number;
    async function status() {
      try {
        const response = await fetch("/vpn/api", {
          method: "POST", cache: "no-store", credentials: "omit", redirect: "error", signal: abort.signal,
          headers: { ...hostedRequestHeaders(invite), Authorization: "Bearer " + session,
            "X-Rookstride-Assistant-Mode": mode, "X-Rookstride-Assistant-Access": kind + "-status" },
        });
        if (!response.ok) throw new Error("status");
        const view = await response.json();
        if (!states.includes(view.state) || (view.state !== "none" &&
            ((kind === "profile" && !validLogin(view.login) && !(Array.isArray(view.logins) && view.logins.length >= 1 &&
              view.logins.length <= 16 && view.logins.every(validLogin))) || !/^[A-Za-z0-9_-]{32}$/.test(view.delivery)))) throw new Error("state");
        if (!abort.signal.aborted) {
          setDelivery(view);
          setError(false);
          if (view.state === "approved" || view.state === "retrieving") timer = window.setTimeout(status, 3000);
        }
      } catch {
        if (!abort.signal.aborted) setError(true);
      }
    }
    void status();
    return () => { abort.abort(); window.clearTimeout(timer); };
  }, [open, invite, session, mode, refresh, kind]);

  async function download() {
    if (!delivery?.delivery) return;
    setBusy(true);
    setError(false);
    try {
      const response = await fetch("/vpn/api", {
        method: "POST", cache: "no-store", credentials: "omit", redirect: "error",
        headers: { ...hostedRequestHeaders(invite), Authorization: "Bearer " + session,
          "X-Rookstride-Assistant-Mode": mode, "X-Rookstride-Assistant-Access": kind + "-download",
          "X-Rookstride-Assistant-Delivery": delivery.delivery },
      });
      if (!response.ok || response.headers.get("content-type") !== "application/octet-stream") throw new Error("download");
      const disposition = response.headers.get("content-disposition") ?? "";
      const encoded = /^attachment; filename\*=UTF-8''(.+)$/.exec(disposition)?.[1];
      if (!encoded) throw new Error("filename");
      const filename = decodeURIComponent(encoded);
      if (filename.length > 320 || /[\p{C}/\\]/u.test(filename)) throw new Error("filename");
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setDelivery({ ...delivery, state: "retrieved" });
    } catch { setError(true); }
    finally { setBusy(false); }
  }

  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>{copy.heading}</summary>
    {open && <>
      <p role="status">{error ? copy.error : delivery ? copy[delivery.state] : copy.loading}
        {(delivery?.login || delivery?.logins) && <> <bdi>{delivery.login ?? delivery.logins?.join(", ")}</bdi></>}</p>
      {delivery?.state === "ready" && !error ? <button type="button" className="button secondary"
        disabled={busy} onClick={() => void download()}>{copy.download}</button> :
        <button type="button" className="button secondary" disabled={busy}
          onClick={() => setRefresh((value) => value + 1)}>{copy.refresh}</button>}
    </>}
  </details>;
}
