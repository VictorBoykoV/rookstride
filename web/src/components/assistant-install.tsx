"use client";

import { useState, type RefObject } from "react";
import { useMessages } from "@/i18n/client";
import { formatMessage } from "@/i18n/format";
import { singleVpnCatalog } from "@/lib/gateway-input.mjs";
import { PasswordField } from "./server-connection-fields";

type Method = keyof typeof singleVpnCatalog;
export type InstallChoice = { choice: string; method: Method; login: string; port: number; expires: number };

export function AssistantInstall({ methods, headers, choice, onChoose, form, busy }: {
  methods: Method[];
  headers: Record<string, string>;
  choice?: InstallChoice;
  onChoose: (next?: InstallChoice) => void;
  form: RefObject<HTMLFormElement | null>;
  busy: boolean;
}) {
  const copy = useMessages("manage").hostedAssistant;
  const [method, setMethod] = useState(methods[0]);
  const [login, setLogin] = useState("admin");
  const [reading, setReading] = useState(false);
  const [failed, setFailed] = useState(false);

  async function review() {
    if (!method || !form.current?.reportValidity()) return;
    setReading(true);
    setFailed(false);
    try {
      const response = await fetch("/vpn/api", { method: "POST", credentials: "omit", redirect: "error", cache: "no-store",
        headers: { ...headers, "Content-Type": "application/json", "X-Rookstride-Assistant-Mode": "single",
          "X-Rookstride-Assistant-Access": "review-install" }, body: JSON.stringify({ method, login }) });
      if (!response.ok) throw new Error("review");
      const plan = await response.json();
      if (plan.method !== method || plan.login !== login || !Number.isInteger(plan.port) || plan.port < 1 || plan.port > 65535 ||
          !Number.isSafeInteger(plan.expires) || plan.expires <= Date.now() || typeof plan.choice !== "string" ||
          !/^[A-Za-z0-9_-]{20,64}$/.test(plan.choice)) throw new Error("plan");
      onChoose(plan);
    } catch { setFailed(true); }
    finally { setReading(false); }
  }

  return <form ref={form} onSubmit={(event) => event.preventDefault()}>
    <label>{copy.installMethod}<select value={method} disabled={busy || reading} onChange={(event) => {
      onChoose(); setFailed(false); setMethod(event.target.value as Method);
    }}>{methods.map((id) => <option key={id} value={id}>{singleVpnCatalog[id].name}</option>)}</select></label>
    <label>{copy.installLogin}<input required maxLength={48} value={login} disabled={busy || reading}
      pattern="[A-Za-z0-9][A-Za-z0-9_\-]{0,47}" onChange={(event) => {
        onChoose(); setFailed(false); setLogin(event.target.value);
      }} /></label>
    {choice ? <>
      <p>{formatMessage(copy.installPlan, { method: singleVpnCatalog[choice.method].name, port: choice.port, login: choice.login })}</p>
      {choice.method === "ikev2" && <PasswordField label={copy.newPassword} name="vpnPassword" autoComplete="new-password" required disabled={busy} generate />}
    </> : <button type="button" disabled={busy || reading} className="button secondary" onClick={() => void review()}>{copy.reviewInstall}</button>}
    {failed && <p role="status">{copy.planUnavailable}</p>}
  </form>;
}
