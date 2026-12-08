"use client";

import { useEffect, useState } from "react";
import { useMessages } from "@/i18n/client";
import styles from "./server-setup.module.css";

export const assistantConsentPath = "/vpn/oauth/consent";

export function AssistantConnectionDetails({ allowSignIn = false, tokenIssued = false, onNotice }: {
  allowSignIn?: boolean; tokenIssued?: boolean; onNotice: (message: string) => void;
}) {
  const copy = useMessages("manage").hostedAssistant;
  const [origin, setOrigin] = useState("");
  const [signInUrl, setSignInUrl] = useState("");
  useEffect(() => {
    const origin = window.location.origin;
    if (!safeCallback(origin, origin)) return;
    setOrigin(origin);
    setSignInUrl("");
    if (!allowSignIn || tokenIssued) return;
    // Fixed-enrollment and older workers can offer a token without serving OAuth discovery.
    const controller = new AbortController();
    void fetch("/.well-known/oauth-protected-resource/vpn/mcp", {
      credentials: "omit", redirect: "error", cache: "no-store", signal: controller.signal,
      headers: { Accept: "application/json" },
    }).then(async response => {
      if (!response.ok || response.headers.get("content-type")?.split(";")[0] !== "application/json") return;
      const metadata = await response.json();
      if (!controller.signal.aborted && metadata?.resource === origin + "/vpn/mcp" &&
          Array.isArray(metadata.authorization_servers) && metadata.authorization_servers.includes(origin + "/vpn/oauth")) {
        const preferred = metadata.rookstride_preferred_resource;
        if (preferred === undefined) setSignInUrl(metadata.resource);
        else if (typeof preferred === "string") {
          const url = new URL(preferred);
          if (url.protocol === "https:" && preferred === url.origin + "/mcp") setSignInUrl(preferred);
        }
      }
    }).catch(() => {});
    return () => controller.abort();
  }, [allowSignIn, tokenIssued]);

  async function copyUrl(url: string) {
    try {
      await navigator.clipboard.writeText(url);
      onNotice(copy.urlCopied);
    } catch { onNotice(copy.copyUrlManually); }
  }

  function address(label: string, url: string, action: string, instructions: string) {
    return <div className={styles.assistantAddress}>
      <label>{label}
        <input type="text" dir="ltr" value={url} readOnly spellCheck={false} onFocus={event => event.currentTarget.select()} />
      </label>
      <button type="button" className="button secondary" onClick={() => void copyUrl(url)}>{action}</button>
      <p>{instructions}</p>
    </div>;
  }

  if (!origin) return null;
  return <div className={styles.assistantAddresses}>
    {allowSignIn && !tokenIssued && signInUrl && address(copy.signInAddress, signInUrl, copy.copySignInUrl, copy.signInInstructions)}
    {address(copy.tokenAddress, origin + "/vpn/api", copy.copyTokenUrl, tokenIssued ? copy.tokenInstructions : copy.createTokenInstructions)}
  </div>;
}

export function useAssistantRequestId() {
  const [requestId, setRequestId] = useState<string | null>(null);
  useEffect(() => {
    const read = () => setRequestId(/^#assistant-request=([A-Za-z0-9_-]{43})$/.exec(location.hash)?.[1] ?? "");
    read();
    window.addEventListener("hashchange", read);
    return () => window.removeEventListener("hashchange", read);
  }, []);
  return requestId;
}

export function AssistantSignInHint() {
  const id = useAssistantRequestId();
  const copy = useMessages("manage").hostedAssistant;
  return id ? <p role="status">{copy.signInHint}</p> : null;
}

type Client = { clientName: string; redirectOrigin: string };
export function useAssistantClient(id: string | null) {
  const [record, setRecord] = useState<{ id: string; client?: Client }>();
  useEffect(() => {
    if (!id) return;
    const controller = new AbortController();
    void fetch(assistantConsentPath, {
      method: "POST", credentials: "same-origin", cache: "no-store", redirect: "error", signal: controller.signal,
      headers: { "X-Rookstride-OAuth-Request": id, "X-Rookstride-OAuth-Decision": "inspect" },
    }).then(async (response) => {
      if (!response.ok) throw new Error("request");
      const { clientName, redirectOrigin } = await response.json();
      if (typeof clientName !== "string" || !clientName.trim() || !safeCallback(redirectOrigin, redirectOrigin))
        throw new Error("client");
      if (!controller.signal.aborted) setRecord({ id, client: { clientName, redirectOrigin } });
    }).catch(() => { if (!controller.signal.aborted) setRecord({ id }); });
    return () => controller.abort();
  }, [id]);
  return record?.id === id ? record : undefined;
}

export function safeCallback(value: unknown, origin: string) {
  try {
    if (typeof value !== "string") return false;
    const url = new URL(value);
    return url.origin === origin && !url.username && !url.password &&
      (url.protocol === "https:" || url.protocol === "http:" && ["127.0.0.1", "[::1]", "localhost"].includes(url.hostname));
  } catch {
    return false;
  }
}
