"use client";

import { useEffect, useEffectEvent, useRef, useState } from "react";
import { useMessages } from "@/i18n/client";
import { formatMessage } from "@/i18n/format";
import { gatewayMessage } from "@/lib/gateway-messages";
import { DnsPresetGuide } from "./guided-workspace";
import { WorkerQueueStatus } from "./worker-queue";
import styles from "./server-setup.module.css";

type Preset = "standard" | "strong" | "strict";
type Policy = { level: Preset; enabled: boolean };
type Filter = { policy: Policy | null; queries?: number; blocked?: number };
type Traffic = { available: false } | { available: true; scope: "interface" | "daemon" | "active-sessions";
  accounts: { login: string; upload: number; download: number }[] };

export function PairObservations({ area, busy, post, run }: {
  area: "dns" | "usage";
  busy: boolean;
  post: (body: { action: string }, signal: AbortSignal) => Promise<Response>;
  run: (work: (signal: AbortSignal) => Promise<void>, fallback: string) => void;
}) {
  const { serverTools: text, gateway } = useMessages("manage");
  const [filter, setFilter] = useState<Filter>();
  const [draft, setDraft] = useState<Policy>();
  const [traffic, setTraffic] = useState<Traffic>();
  const [sample, setSample] = useState("");
  const [notice, setNotice] = useState("");
  const started = useRef(false);
  const changed = Boolean(draft && filter?.policy &&
    (draft.level !== filter.policy.level || draft.enabled !== filter.policy.enabled));

  function read(update = false) {
    const body = area === "usage" ? { action: "pairUsage" } :
      update ? { action: "pairFilterUpdate", before: filter?.policy, after: draft, confirmed: true } : { action: "pairFilter" };
    setNotice("");
    run(async (signal) => {
      const response = await post(body, signal);
      const data = await response.json().catch(() => null);
      if (signal.aborted) return;
      if (!response.ok || !data) {
        setFilter(undefined); setDraft(undefined); setTraffic(undefined); setSample("");
        setNotice(gatewayMessage(gateway, data?.messageKey, text.pairReadFailed));
        return;
      }
      if (area === "dns") {
        setFilter(data); setDraft(data.policy ?? undefined);
      } else {
        setTraffic(data);
      }
      setSample(new Date().toLocaleTimeString());
    }, text.pairReadFailed);
  }
  const initialRead = useEffectEvent(() => read());
  useEffect(() => {
    if (busy || started.current) return;
    started.current = true;
    initialRead();
  }, [busy]);

  return <section className={styles.ownerWorkspace}>
    <h3>{area === "dns" ? text.pairExitFilter : text.pairEntryTraffic}</h3>
    {area === "dns" && <p>{text.pairFilterScope}</p>}
    {filter && <>
      {filter.policy && draft ? <form onSubmit={(event) => { event.preventDefault(); if (changed) read(true); }}>
        <fieldset disabled={busy}>
          <label>{text.choose}<select value={draft.level} onChange={(event) => setDraft({ ...draft, level: event.target.value as Preset })}>
            {Object.entries(text.presets).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select></label>
          <label className={styles.ownerConfirm}><input type="checkbox" checked={draft.enabled}
            onChange={(event) => setDraft({ ...draft, enabled: event.target.checked })} /> {text.enableFiltering}</label>
          <button className="button primary" type="submit" disabled={!changed}>{text.applyExitPolicy}</button>
        </fieldset>
      </form> : <p role="status">{text.pairCustom}</p>}
      {typeof filter.queries === "number" && typeof filter.blocked === "number" && <dl className={styles.plan}>
        <dt>{text.queries}</dt><dd>{filter.queries.toLocaleString()}</dd>
        <dt>{text.blocked}</dt><dd>{filter.blocked.toLocaleString()}</dd>
      </dl>}
      <DnsPresetGuide />
    </>}
    {traffic && (traffic.available ? <>
      <p>{text.pairTrafficScope[traffic.scope]}</p>
      {traffic.accounts.length ? <div className={styles.accountUsage}><table>
        <thead><tr><th scope="col">{text.accountLogin}</th><th scope="col">{text.usageUpload}</th><th scope="col">{text.usageDownload}</th></tr></thead>
        <tbody>{traffic.accounts.map((item) => <tr key={item.login}><th scope="row"><bdi>{item.login}</bdi></th>
          <td>{item.upload.toLocaleString()}</td><td>{item.download.toLocaleString()}</td></tr>)}</tbody>
      </table></div> : <p>{text.noAccountUsage}</p>}
    </> : <p>{text.usageUnavailable}</p>)}
    {sample && <p>{formatMessage(text.sampled, { time: sample })}</p>}
    <button className="button secondary" type="button" disabled={busy} onClick={() => read()}>{text.refreshSample}</button>
    {notice && <p role="alert">{notice}</p>}
    <WorkerQueueStatus actions={area === "dns" ? ["pairFilter", "pairFilterUpdate"] : ["pairUsage"]} />
  </section>;
}

export function PairRuntimeInfo({ busy, post, run }: Omit<Parameters<typeof PairObservations>[0], "area">) {
  const { serverTools: text, gateway } = useMessages("manage");
  const [readings, setReadings] = useState<{ role: "entry" | "exit"; hashes: string[] }[]>();
  const [notice, setNotice] = useState("");
  function check() {
    setReadings(undefined);
    setNotice("");
    run(async (signal) => {
      const response = await post({ action: "pairRuntimeInfo" }, signal);
      const data = await response.json().catch(() => null);
      if (signal.aborted) return;
      if (response.ok && Array.isArray(data?.readings)) setReadings(data.readings);
      else setNotice(gatewayMessage(gateway, data?.messageKey, text.pairReadFailed));
    }, text.pairReadFailed);
  }
  return <details className={styles.ownerWorkspace}><summary>{text.runtimes}</summary>
    <p>{text.runtimeHint}</p>
    <button type="button" className="button secondary" disabled={busy} onClick={check}>{text.readRuntimes}</button>
    {readings && <dl>{readings.map(({ role, hashes }) => <div key={role}>
      <dt>{text.runtimeRoles[role]}</dt>
      <dd>{hashes.length ? hashes.map((value) => <div key={value} style={{ overflowWrap: "anywhere" }}><code>{value}</code></div>) : text.runtimeUnavailable}</dd>
    </div>)}</dl>}
    {notice && <p role="alert">{notice}</p>}
    <WorkerQueueStatus actions={["pairRuntimeInfo"]} />
  </details>;
}
