"use client";

import { useRef, useState } from "react";
import { useMessages } from "@/i18n/client";
import { readUbuntuRecovery } from "@/lib/gateway-input.mjs";
import { AssistantReviewedAccess } from "./assistant-setup-access";

export type MaintenanceAccess = { invite: string; session: string; label: string };
type Recovery = NonNullable<ReturnType<typeof readUbuntuRecovery>>;

export function AssistantUbuntuObservation({ access, recovery, busy, eligibility }: {
  access: MaintenanceAccess; recovery?: Recovery; busy: boolean; eligibility?: boolean;
}) {
  const copy = useMessages("manage").hostedAssistant;
  const [fromFile, setFile] = useState<Recovery | null>(null);
  const [invalid, setInvalid] = useState(false);
  const selection = useRef(0);
  const record = recovery ?? fromFile;
  return <details><summary>{copy.ubuntuAssistantChecks}</summary>
    {eligibility && <AssistantReviewedAccess {...access} mode="single" summary={copy.readEligibility}
      scope={copy.readEligibilityScope} approve={copy.allow} disabled={busy}
      payload={() => ({ operation: "ubuntuEligibility" })} />}
    {!recovery && <label>{copy.selectRecovery}<input type="file" accept=".json,application/json" disabled={busy}
      onChange={async event => {
        const selected = ++selection.current;
        const file = event.currentTarget.files?.[0];
        setFile(null); setInvalid(false);
        if (!file) return;
        try {
          if (file.size > 2048) throw new Error("size");
          const parsed = readUbuntuRecovery(JSON.parse(await file.text()));
          if (!parsed) throw new Error("record");
          if (selection.current === selected) setFile(parsed);
        } catch { if (selection.current === selected) setInvalid(true); }
      }} /></label>}
    {invalid && <p role="status">{copy.invalidRecovery}</p>}
    {record && <AssistantReviewedAccess key={record.job} {...access} mode="single"
      label={record.server.address + " · Ubuntu " + record.ubuntu} summary={copy.readRecovery}
      scope={copy.readRecoveryScope} approve={copy.allow} disabled={busy}
      payload={() => ({ operation: "ubuntuRecoveryStatus", recovery: record })} />}
  </details>;
}
export function AssistantSingleMaintenance({ access, kind, review, disabled }: {
  access: MaintenanceAccess; kind: "remove" | "ubuntu"; review: string; disabled: boolean;
}) {
  const copy = useMessages("manage").hostedAssistant;
  return <AssistantReviewedAccess {...access} mode="single" summary={copy.maintenanceGrant[kind]}
    scope={copy.maintenanceGrantScope} approve={copy.approveMaintenance} disabled={disabled} needsForm
    payload={form => {
      if (!form) throw new Error("confirmation");
      return { operation: "singleMaintenance", kind, review, confirmation: new FormData(form).get("confirmation") };
    }} />;
}
