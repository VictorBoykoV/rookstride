"use client";

import { useMessages } from "@/i18n/client";
import { WorkspaceIcon } from "./workspace-icons";
import styles from "./workspace-studio.module.css";

export function WorkspaceAccessOptions({ method, double, disabled, onFile, onManual }: {
  method: "file" | "manual";
  double: boolean;
  disabled: boolean;
  onFile: () => void;
  onManual: (double: boolean) => void;
}) {
  const { studio, hosted } = useMessages("manage");
  return <>
    <h2 tabIndex={-1}>{studio.accessTitle}</h2>
    <p className={styles.lead}>{studio.accessLead}</p>
    <div className={styles.methods} role="group" aria-label={studio.accessLead}>
      <button type="button" disabled={disabled} aria-pressed={method === "file"} onClick={onFile}>
        <WorkspaceIcon name="FileKey" /><span><strong>{studio.file}</strong><small>{studio.fileHint}</small></span>
      </button>
      <button type="button" disabled={disabled} aria-pressed={method === "manual"} onClick={() => onManual(method === "manual" && double)}>
        <WorkspaceIcon name="Server" /><span><strong>{studio.manual}</strong><small>{studio.manualHint}</small></span>
      </button>
    </div>
    {method === "manual" && <div className={styles.segment} role="group" aria-label={studio.setupType}>
      <button type="button" disabled={disabled} aria-pressed={!double} onClick={() => onManual(false)}>{hosted.single}</button>
      <button type="button" disabled={disabled} aria-pressed={double} onClick={() => onManual(true)}>{hosted.double}</button>
    </div>}
  </>;
}
