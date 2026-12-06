"use client";

import { useEffect, useEffectEvent, useRef, useState, type FormEvent } from "react";
import { accountLabelFields, validLogin, validVpnPassword } from "@/lib/gateway-input.mjs";
import { useMessages } from "@/i18n/client";
import { formatMessage } from "@/i18n/format";
import { gatewayMessage } from "@/lib/gateway-messages";
import type { manage } from "@/i18n/en/manage";
import styles from "./server-setup.module.css";
import { AccountActions, AccountLabelEditor, AccountTable, ConnectionProfileAction, ProfileActions, ProfileDownloadOptions, type AccountLabels, type DeviceDownload } from "./guided-workspace";
import { PasswordField } from "./server-connection-fields";
import { WorkerQueueCancelled, WorkerQueueStatus } from "./worker-queue";

type Roster = { owner: string; guests: string[]; revision: string; labels?: AccountLabels };
type Props = {
  busy: boolean;
  post: (payload: Record<string, unknown>) => Promise<Response>;
  perform: (task: () => Promise<void>, onError?: (message: string) => void) => Promise<void>;
  download: (login: string) => void;
  addToBundle?: (login: string) => void;
  exportDevice?: DeviceDownload;
  practice?: boolean;
  guided?: boolean;
  visible?: boolean;
  connectOnly?: boolean;
  connectGuide?: string;
};

function readRoster(
  body: Record<string, unknown>,
  text: typeof manage.guests,
): Roster {
  if (
    typeof body.owner !== "string" ||
    !validLogin(body.owner) ||
    !Array.isArray(body.guests) ||
    !body.guests.every(
      (guest) =>
        typeof guest === "string" && validLogin(guest) && guest !== body.owner,
    ) ||
    typeof body.revision !== "string" ||
    !body.revision
  ) {
    throw new Error(text.invalidList);
  }
  return { owner: body.owner, guests: body.guests, revision: body.revision,
    ...accountLabelFields([body.owner, ...body.guests], body.labels) };
}

async function jsonResult(
  response: Response,
  copy: typeof manage,
): Promise<Record<string, unknown>> {
  const text = copy.guests;
  const body = await response.json().catch(() => null);
  if (!body || typeof body !== "object" || Array.isArray(body))
    throw new Error(text.unreadable);
  if (
    !response.ok ||
    body.state === "indeterminate" ||
    body.state === "failed"
  ) {
    throw new Error(
      gatewayMessage(copy.gateway, body.messageKey, text.uncertainChange),
    );
  }
  return body;
}

export function ServerGuests({
  busy,
  post,
  perform,
  download,
  addToBundle,
  exportDevice,
  practice = false,
  guided = false,
  visible = true,
  connectOnly = false,
  connectGuide,
}: Props) {
  const copy = useMessages("manage");
  const text = copy.guests;
  const example = copy.practice;
  const [roster, setRoster] = useState<Roster | null>(null);
  const [rosterRequested, setRosterRequested] = useState(false);
  const [review, setReview] = useState<{
    action: "rotate" | "revoke";
    login: string;
  } | null>(null);
  const [notice, setNotice] = useState("");
  useEffect(() => setNotice(""), [text]);

  async function refresh() {
    setReview(null);
    const result = await jsonResult(await post({ action: "guests" }), copy);
    setRoster(readRoster(result, text));
  }

  function load() {
    void perform(async () => {
      setNotice("");
      setRoster(null);
      await refresh();
    }, connectOnly ? () => setNotice(copy.workspace.profileLoadFailed) : undefined)
      .then(() => setRosterRequested(true));
  }

  const requestedRoster = useRef(false);
  const requestInitialRoster = useEffectEvent(load);
  useEffect(() => {
    if (guided && visible && !busy && !requestedRoster.current) {
      requestedRoster.current = true;
      requestInitialRoster();
    }
  }, [guided, visible, busy]);

  async function change(payload: Record<string, unknown>, success: string) {
    if (!roster) return;
    try {
      const result = await jsonResult(
        await post({ ...payload, revision: roster.revision }),
        copy,
      );
      setRoster(readRoster(result, text));
      setReview(null);
      setNotice(
        result.activeSessionsUncertain === true
          ? formatMessage(text.sessionsUncertain, { result: success })
          : success,
      );
    } catch (error) {
      if (error instanceof WorkerQueueCancelled) throw error;
      const reason =
        error instanceof Error && error.name !== "TypeError"
          ? error.message
          : text.uncertainChange;
      setRoster(null);
      try {
        await refresh();
        setNotice(formatMessage(text.refreshed, { reason }));
      } catch {
        setNotice(formatMessage(text.reloadNeeded, { reason }));
      }
    }
  }

  function grant(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!roster) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const login = String(data.get("login")).trim();
    const vpnPassword = String(data.get("vpnPassword"));
    if (!validLogin(login)) {
      setNotice(text.invalidUsername);
      return;
    }
    if (!practice && !validVpnPassword(vpnPassword)) {
      setNotice(text.invalidPassword);
      return;
    }
    if (login === roster.owner || roster.guests.includes(login)) {
      setNotice(text.nameTaken);
      return;
    }
    void perform(async () => {
      form.reset();
      setNotice("");
      await change(
        { action: "grant", login, ...(!practice && { vpnPassword }) },
        formatMessage(text.granted, { login }),
      );
    });
  }

  function rotate(event: FormEvent<HTMLFormElement>, login: string) {
    event.preventDefault();
    const form = event.currentTarget;
    const vpnPassword = new FormData(form).get("vpnPassword");
    if (!practice && !validVpnPassword(vpnPassword)) {
      setNotice(text.invalidPassword);
      return;
    }
    void perform(async () => {
      form.reset();
      setNotice("");
      await change(
        {
          action: "rotate",
          login,
          ...(!practice && { vpnPassword }),
          confirmed: true,
        },
        formatMessage(practice ? example.passwordChanged : text.rotated, {
          login,
        }),
      );
    });
  }

  const addAccountForm = (
    <form method="post" onSubmit={grant} autoComplete="off">
      {!guided && <h4>{text.add}</h4>}
      <fieldset disabled={busy}>
        <label>
          {practice ? example.guestUsername : text.username}
          <input
            name="login"
            required
            maxLength={64}
            spellCheck={false}
            autoCapitalize="none"
          />
        </label>
        {!practice && (
          <>
            <PasswordField label={text.password} name="vpnPassword" required maxLength={127}
              autoComplete="off" aria-describedby="guest-password-help" generate />
            <p id="guest-password-help" className={styles.hint}>
              {text.passwordHint}
            </p>
          </>
        )}
        <button className="button secondary" type="submit">
          {text.create}
        </button>
      </fieldset>
      <WorkerQueueStatus actions={["grant"]} />
    </form>
  );

  function editLabel(login: string) {
    return !practice && <AccountLabelEditor login={login} labels={roster?.labels} busy={busy}
      save={(fields) => void perform(() => change({ action: "editLabel", login, ...fields, confirmed: true }, copy.workspace.labelSaved))} />;
  }

  function guestActions(login: string) {
    return (
      review?.login === login && review.action === "revoke" ? (
        <>
          <p>{formatMessage(text.confirmFor, { login })}</p>
          <div className="button-row">
            <button
              type="button"
              className="button secondary"
              disabled={busy}
              onClick={() => {
                void perform(async () => {
                  setNotice("");
                  await change(
                    { action: "revoke", login, confirmed: true },
                    formatMessage(text.revoked, { login }),
                  );
                });
              }}
            >
              {text.confirm}
            </button>
            <button
              type="button"
              className="button quiet"
              disabled={busy}
              onClick={() => setReview(null)}
            >
              {text.keep}
            </button>
          </div>
        </>
      ) : review?.login === login && review.action === "rotate" ? (
        <form
          method="post"
          onSubmit={(event) => rotate(event, login)}
          autoComplete="off"
        >
          <p>{formatMessage(text.rotateFor, { login })}</p>
          <fieldset disabled={busy}>
            {!practice && (
              <PasswordField label={text.newPassword} name="vpnPassword" required maxLength={127}
                autoComplete="new-password" generate />
            )}
            <div className="button-row">
              <button className="button secondary" type="submit">
                {practice
                  ? example.changePassword
                  : text.confirmRotation}
              </button>
              <button
                className="button quiet"
                type="button"
                onClick={() => setReview(null)}
              >
                {text.keep}
              </button>
            </div>
          </fieldset>
        </form>
      ) : (
        <ProfileActions login={login} disabled={busy} download={() => download(login)} addToBundle={addToBundle && (() => addToBundle(login))}
          label={practice ? example.download : undefined}
          accessibleLabel={practice ? formatMessage(example.downloadFor, { login }) : undefined}>
          {exportDevice && <ProfileDownloadOptions login={login} busy={busy} download={exportDevice} needsPassword />}
          {editLabel(login)}
          <button
            type="button"
            className="button quiet"
            aria-label={formatMessage(text.rotateFor, { login })}
            disabled={busy}
            onClick={() => setReview({ action: "rotate", login })}
          >
            {text.rotate}
          </button>
          <button
            type="button"
            className="button quiet"
            aria-label={formatMessage(text.revokeFor, { login })}
            disabled={busy}
            onClick={() => setReview({ action: "revoke", login })}
          >
            {text.revoke}
          </button>
        </ProfileActions>
      )
    );
  }

  if (connectOnly) return (
    <>
      <ConnectionProfileAction owner={roster?.owner} busy={busy} download={download} connectGuide={connectGuide}
        exportDevice={exportDevice} needsPassword />
      {notice && <p className={styles.notice} role="status">{notice}</p>}
      {!roster && !busy && rosterRequested && (
        <button type="button" className="button secondary" onClick={load}>{copy.workspace.retryProfile}</button>
      )}
      <WorkerQueueStatus actions={["guests", "profile"]} />
    </>
  );

  return (
    <section className={guided ? styles.managementPanel : styles.guests} aria-labelledby="guest-access-title">
      <h3 id="guest-access-title" tabIndex={-1}>
        {guided ? copy.workspace.areas.accounts : text.title}
      </h3>
      <p>{text.intro}</p>
      {guided ? <AccountActions ready={Boolean(roster)} busy={busy} load={load} loadLabel={roster ? undefined : text.load} connectGuide={connectGuide}>
        {addAccountForm}
      </AccountActions> : <button
        type="button"
        className="button secondary"
        disabled={busy}
        onClick={load}
      >
        {roster ? text.refresh : text.load}
      </button>}
      <WorkerQueueStatus actions={["guests"]} />
      {roster && (
        <>
          {guided ? (
            <AccountTable owner={roster.owner} users={roster.guests} actions={(login) =>
              login === roster.owner ? <ProfileActions login={login} disabled={busy} download={() => download(login)}
                addToBundle={addToBundle && (() => addToBundle(login))}>
                {exportDevice && <ProfileDownloadOptions login={login} busy={busy} download={exportDevice} needsPassword />}
                {editLabel(login)}
              </ProfileActions>
                : guestActions(login)
            } />
          ) : (
            <>
              <p className={styles.owner}>{text.owner} <strong dir="auto">{roster.owner}</strong></p>
              {roster.guests.length ? (
                <ul className={styles.guestList}>
                  {roster.guests.map((login) => (
                    <li key={login}>
                      <strong dir="auto">{login}</strong>
                      {guestActions(login)}
                    </li>
                  ))}
                </ul>
              ) : <p>{text.onlyOwner}</p>}
            </>
          )}
          <WorkerQueueStatus actions={["revoke", "rotate", "editLabel"]} />
          <WorkerQueueStatus actions={["profile"]} intent="guest" />
          {!guided && addAccountForm}
        </>
      )}
      <p role="status" className={styles.notice}>
        {notice}
      </p>
    </section>
  );
}
