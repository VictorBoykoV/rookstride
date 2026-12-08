"use client";

import { useState } from "react";
import { useMessages } from "@/i18n/client";
import { AssistantSetupAccess } from "./assistant-setup-access";

type Step = "observe" | "prepare" | "accept" | "rollback";
type Progress = { state: string; attempted?: string; canRollback?: boolean };
type Props = { invite: string; session: string; review: string; role: "entry" | "exit"; label: string;
  progress: Progress; lost?: boolean; verified: boolean; busy: boolean; refresh: () => void };

export function AssistantPairReplacement({ invite, session, review, role, label, progress, lost, verified, busy, refresh }: Props) {
  const copy = useMessages("manage").hostedAssistant;
  const [choice, setChoice] = useState<Step>("observe");
  const steps: Step[] = ["observe"];
  if (progress.state === "reviewed" || progress.state === "attention" && progress.attempted === "prepare") steps.push("prepare");
  if (progress.state === "clientCheck" || progress.state === "attention" && progress.attempted === "accept") steps.push("accept");
  if (!lost && (progress.state === "clientCheck" || progress.state === "attention" &&
      (progress.canRollback || progress.attempted === "rollback"))) steps.push("rollback");
  const step = steps.includes(choice) ? choice : "observe";
  return <section>
    <label>{copy.replacementPermission}
      <select value={step} onChange={event => setChoice(event.target.value as Step)}>
        {steps.map(item => <option key={item} value={item}>{copy.replacementSteps[item]}</option>)}
      </select>
    </label>
    <AssistantSetupAccess key={review + step} invite={invite} session={session} mode="pair" label={label}
      review={review} replacement={{ role, step, ...(step === "accept" && verified && { trafficChecked: true }) }}
      disabled={busy || step === "accept" && !verified} />
    <button type="button" className="button quiet" disabled={busy} onClick={refresh}>{copy.refreshReplacement}</button>
  </section>;
}
