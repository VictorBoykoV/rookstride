"use client";

import { useEffect, useEffectEvent, useState, type FormEvent } from "react";
import { useMessages } from "@/i18n/client";
import { formatMessage } from "@/i18n/format";
import { gatewayMessage } from "@/lib/gateway-messages";
import {
  readServerRecord,
  readUbuntuRecovery,
  ubuntuEraseConfirmation,
  ubuntuVersions,
} from "@/lib/gateway-input.mjs";
import styles from "./server-setup.module.css";
import { WorkerQueueCancelled, WorkerQueueStatus } from "./worker-queue";
import { PasswordField } from "./server-connection-fields";
import { RookCharacter, RookWaiting } from "./rook-character";
import { AssistantSingleMaintenance, AssistantUbuntuObservation, type MaintenanceAccess } from "./assistant-single-maintenance";

export type UbuntuRecoveryRecord = NonNullable<
  ReturnType<typeof readUbuntuRecovery>
>;
type ServerRecord = NonNullable<ReturnType<typeof readServerRecord>>;

type Transport = {
  busy: boolean;
  post: (payload: Record<string, unknown>) => Promise<Response>;
  perform: (task: () => Promise<void>) => Promise<void>;
};

function useUbuntuRequest(post: Transport["post"]) {
  const copy = useMessages("manage");

  return async (payload: Record<string, unknown>, onRejected?: () => void) => {
    const response = await post(payload);
    const body = await response.json().catch(() => null);
    if (!response.ok || !body) {
      if (
        [
          "invalidUbuntuReinstall",
          "ubuntuReviewExpired",
          "operationBusy",
          "sessionEnded",
        ].includes(body?.messageKey)
      )
        onRejected?.();
      throw new Error(
        gatewayMessage(
          copy.gateway,
          body?.messageKey,
          copy.gateway.ubuntuStatusUnavailable,
        ),
      );
    }
    return body;
  };
}

export function UbuntuReinstallTools({
  maintenanceAssistant,
  busy,
  post,
  perform,
  practice = false,
  rememberRecovery,
  discardRejectedRecovery,
}: Transport & {
  rememberRecovery: (record: UbuntuRecoveryRecord) => void;
  maintenanceAssistant?: MaintenanceAccess & { saveRecovery: (record: UbuntuRecoveryRecord) => void; eligibility: boolean };
  discardRejectedRecovery: () => void;
  practice?: boolean;
}) {
  const copy = useMessages("manage");
  const text = copy.ubuntu;
  const [savedReview, setSavedReview] = useState("");
  const request = useUbuntuRequest(post);
  const [review, setReview] = useState<{
    code: string;
    recovery: UbuntuRecoveryRecord;
    diskBytes: number;
    boot: string;
  } | null>(null);

  function prepare(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const ubuntu = new FormData(event.currentTarget).get("ubuntu");
    void perform(async () => {
      const body = await request({ action: "ubuntuReview", ubuntu });
      const recovery = readUbuntuRecovery(body.recovery);
      if (
        !recovery ||
        typeof body.review !== "string" ||
        !Number.isSafeInteger(body.diskBytes) ||
        !["EFI", "BIOS"].includes(body.boot)
      )
        throw new Error(text.invalidFile);
      setReview({
        code: body.review,
        recovery,
        diskBytes: body.diskBytes,
        boot: body.boot,
      });
    });
  }

  function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!review) return;
    const confirmation = practice
      ? ubuntuEraseConfirmation
      : new FormData(event.currentTarget).get("confirmation");
    if (confirmation !== ubuntuEraseConfirmation) return;
    void perform(async () => {
      // Store the verified future key before the request that may erase the disk.
      rememberRecovery(review.recovery);
      try {
        await request(
          { action: "ubuntuApply", review: review.code, confirmation },
          discardRejectedRecovery,
        );
      } catch (error) {
        if (error instanceof WorkerQueueCancelled) discardRejectedRecovery();
        throw error;
      }
    });
  }

  return (
    <section className={styles.guests} aria-labelledby="reinstall-ubuntu">
      <h3 id="reinstall-ubuntu" tabIndex={-1}>{text.title}</h3>
      {practice && <p>{copy.practice.simulatedUbuntuScope}</p>}
      {maintenanceAssistant && !review && <AssistantUbuntuObservation access={maintenanceAssistant} busy={busy}
        eligibility={maintenanceAssistant.eligibility} />}
      {review ? (
        <form method="post" onSubmit={apply} autoComplete="off">
          <fieldset disabled={busy}>
            <legend>
              {formatMessage(text.version, { version: review.recovery.ubuntu })}
            </legend>
            <p>
              {formatMessage(text.scope, {
                size: (review.diskBytes / 1024 ** 3).toLocaleString(undefined, {
                  maximumFractionDigits: 2,
                }),
              })}
            </p>
            <p>
              {formatMessage(text.plan, {
                server: review.recovery.server.address,
                boot: review.boot,
              })}
            </p>
            <p>
              {text.fingerprint}{" "}
              <code dir="ltr" className={styles.fingerprint}>
                {review.recovery.fingerprint}
              </code>
            </p>
            {!practice && (
              <label>
                {text.confirm}
                <input
                  name="confirmation"
                  required
                  pattern={ubuntuEraseConfirmation}
                />
              </label>
            )}
            <div className="button-row">
              <button className="button primary" type="submit">
                {practice ? copy.practice.simulateUbuntu : text.apply}
              </button>
              <button
                className="button secondary"
                type="button"
                onClick={() => setReview(null)}
              >
                {text.cancel}
              </button>
            </div>
          </fieldset>
          <WorkerQueueStatus actions={["ubuntuApply"]} />
          {maintenanceAssistant && <section>
            <p>{copy.hostedAssistant.saveRecoveryFirst}</p>
            <button type="button" className="button secondary" disabled={busy} onClick={() => {
              maintenanceAssistant.saveRecovery(review.recovery); setSavedReview(review.code);
            }}>{text.save}</button>
            <AssistantSingleMaintenance key={review.code} access={maintenanceAssistant} review={review.code}
              kind="ubuntu" disabled={busy || savedReview !== review.code} />
            {savedReview === review.code && <button type="button" className="button quiet" disabled={busy}
              onClick={() => rememberRecovery(review.recovery)}>{copy.hostedAssistant.openRecoveryProgress}</button>}
          </section>}
        </form>
      ) : (
        <form method="post" onSubmit={prepare}>
          <fieldset disabled={busy}>
            <label>
              {text.choose}
              <select name="ubuntu" defaultValue="24.04">
                {ubuntuVersions.map((version) => (
                  <option key={version} value={version}>
                    {formatMessage(text.version, { version })}
                  </option>
                ))}
              </select>
            </label>
            <button className="button secondary" type="submit">
              {text.review}
            </button>
          </fieldset>
          <WorkerQueueStatus actions={["ubuntuReview"]} />
        </form>
      )}
    </section>
  );
}

type RecoveryState =
  | "waiting"
  | "preparing"
  | "rebooting"
  | "failed"
  | "cancelled"
  | "expired"
  | "unverified"
  | "keyMismatch"
  | "providerRecovery"
  | "complete";

export function UbuntuRecoveryTools({
  maintenanceAssistant,
  busy,
  post,
  perform,
  practice = false,
  recovery,
  save,
  openSetup,
  initialPassword = "",
}: Transport & {
  recovery: UbuntuRecoveryRecord;
  practice?: boolean;
  save: (blob: Blob, filename: string) => void;
  openSetup: (server?: ServerRecord, password?: string) => void;
  initialPassword?: string;
  maintenanceAssistant?: MaintenanceAccess;
}) {
  const copy = useMessages("manage");
  const text = copy.ubuntu;
  const request = useUbuntuRequest(post);
  const [state, setState] = useState<RecoveryState>("waiting");
  const [server, setServer] = useState<ServerRecord | null>(null);
  const [password, setPassword] = useState(initialPassword);
  const [checked, setChecked] = useState(false);
  const finished = ["failed", "cancelled", "expired", "complete"].includes(
    state,
  );
  const automatic = !practice && !!password && !finished && ["waiting", "preparing", "rebooting"].includes(state);
  const autoCheck = useEffectEvent(() => checkWith(password));
  useEffect(() => {
    if (busy || !automatic) return;
    const timer = setTimeout(autoCheck, checked ? 60_000 : 0);
    return () => clearTimeout(timer);
  }, [automatic, busy, checked]);

  function download(
    value: ServerRecord | UbuntuRecoveryRecord,
    filename: string,
  ) {
    save(
      new Blob([JSON.stringify(value, null, 2) + "\n"], {
        type: "application/json",
      }),
      practice ? `sample-${filename}` : filename,
    );
  }

  function checkWith(secret: string) {
    setChecked(true);
    void perform(async () => {
      const result = await request({
        action: "ubuntuResume",
        recovery,
        ...(!practice && { password: secret }),
      });
      const reported = result.state;
      if (
        typeof reported !== "string" ||
        ![
          "waiting",
          "preparing",
          "rebooting",
          "failed",
          "cancelled",
          "expired",
          "unverified",
          "keyMismatch",
          "providerRecovery",
          "complete",
        ].includes(reported)
      )
        throw new Error(copy.gateway.ubuntuStatusUnavailable);
      if (reported === "complete") {
        const updated = readServerRecord(result.server);
        if (
          !updated ||
          updated.version !== 2 ||
          updated.fingerprint !== recovery.fingerprint ||
          result.ubuntu !== recovery.ubuntu ||
          updated.address !== recovery.server.address ||
          updated.sshPort !== recovery.server.sshPort
        )
          throw new Error(copy.gateway.ubuntuStatusUnavailable);
        setServer(updated);
      }
      setState(reported as RecoveryState);
    });
  }

  function check(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const secret = String(new FormData(event.currentTarget).get("password") ?? "");
    setPassword(secret);
    checkWith(secret);
  }

  const steps = [text.stageApproved, text.stageReconnect, text.stageVerify];
  const currentStep = state === "complete" ? steps.length : state === "preparing" ? 0 : 1;

  return (
    <section aria-labelledby="ubuntu-progress" className={styles.guests}>
      <h2 id="ubuntu-progress" tabIndex={-1}>
        {text.recoveryTitle}
      </h2>
      {maintenanceAssistant && <AssistantUbuntuObservation access={maintenanceAssistant} busy={busy} recovery={recovery} />}
      <p>
        {practice
          ? copy.practice.simulatedUbuntuScope
          : formatMessage(text.recoveryScope, {
              version: recovery.ubuntu,
              server: recovery.server.address,
            })}
      </p>
      <div className={styles.installationHero}>
        <div className={styles.installationRook}>
          {state === "complete" ? <RookCharacter action="share" /> : <RookWaiting />}
        </div>
        <div>
      <p role="status">
        {practice && state === "complete"
          ? copy.practice.simulatedUbuntuComplete
          : practice && ["waiting", "rebooting"].includes(state)
            ? copy.practice.simulatedUbuntuProgress
            : text[state]}
      </p>
      {!practice && !finished && (automatic ? <p>{text.autoCheck}</p> : !password && <p>{text.enterPassword}</p>)}
      <progress className={styles.installationMeter} max={steps.length} value={currentStep} aria-label={copy.workspace.checkpoints} />
        </div>
      </div>
      <ol className={styles.installationStages} aria-label={copy.workspace.checkpoints}>
        {steps.map((step, index) => <li key={step} data-state={index < currentStep ? "done" : index === currentStep && !finished ? "current" : "pending"}>
          <span aria-hidden="true">{index < currentStep ? "✓" : index + 1}</span>
          <span>{step}</span>
        </li>)}
      </ol>
      {!finished && (
        <form method="post" onSubmit={check} autoComplete="off">
          <fieldset disabled={busy}>
            {!practice && (
              <PasswordField label={copy.live.rootPassword} name="password" required
                defaultValue={password} autoComplete="off" />
            )}
            <div className="button-row">
            <button className="button primary" type="submit">
              {text.check}
            </button>
              {!practice && <button className="button secondary" type="button"
                onClick={() => download(recovery, "rookstride-ubuntu-recovery.json")}>{text.save}</button>}
            </div>
          </fieldset>
          <WorkerQueueStatus actions={["ubuntuResume"]} />
        </form>
      )}
      <div className="button-row">
        {server ? (
          <button
            className="button secondary"
            type="button"
            onClick={() => download(server, "rookstride-server.json")}
          >
            {text.keep}
          </button>
        ) : finished && !practice && (
          <button
            className="button secondary"
            type="button"
            onClick={() =>
              download(recovery, "rookstride-ubuntu-recovery.json")
            }
          >
            {text.save}
          </button>
        )}
        {finished && (
          <button
            className="button primary"
            type="button"
            onClick={() => openSetup(server ?? undefined, server ? password : "")}
          >
            {server ? text.continue : text.dismiss}
          </button>
        )}
      </div>
      {!practice && !server && <p>{text.savedHint}</p>}
    </section>
  );
}
