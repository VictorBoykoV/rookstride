"use client";

import { useId, useState } from "react";
import type { scopedAdministratorStatus } from "@/i18n/en/administrators";
import {
  cleanAdministrationAudit, cleanAdministrationInventory, validInvitationName,
  cleanScopedAdministration,
  validAdministrationRole,
  type AdministrationEntry,
  type AdministrationRole,
} from "@/lib/scoped-administration.mjs";
import styles from "./server-setup.module.css";
import { WorkerQueueCancelled, WorkerQueueStatus } from "./worker-queue";
import { AssistantAdministration } from "./assistant-administration";
import { AssistantProfileDelivery } from "./assistant-profile-delivery";

type Props = {
  assistant?: { invite: string; session: string; label: string };
  protocol: string;
  practice?: boolean;
  busy: boolean;
  post: (payload: Record<string, unknown>) => Promise<Response>;
  perform: (
    task: () => Promise<void>,
    onError?: (message: string) => void,
  ) => Promise<void>;
  copy: typeof scopedAdministratorStatus;
};

export function ScopedAdministratorStatus({
  busy, protocol, practice = false, assistant,
  post,
  perform,
  copy,
}: Props) {
  const heading = useId();
  const [status, setStatus] = useState<ReturnType<
    typeof cleanScopedAdministration
  > | null>(null);
  const [inventory, setInventory] = useState<ReturnType<typeof cleanAdministrationInventory> | null>(null);
  const [editing, setEditing] = useState<AdministrationEntry | null>(null);
  const [review, setReview] = useState<{
    entry: AdministrationEntry;
    token: string;
    role?: AdministrationRole;
  } | null>(null);
  const [audit, setAudit] = useState<ReturnType<typeof cleanAdministrationAudit> | null>(null);
  const [inviting, setInviting] = useState(false);
  const [inviteReview, setInviteReview] = useState<{ token: string; name: string; role: AdministrationRole } | null>(null);
  const [notice, setNotice] = useState("");

  function check() {
    void perform(
      async () => {
        setAudit(null); setInviting(false); setInviteReview(null);
        setStatus(null);
        setInventory(null);
        setEditing(null);
        setReview(null);
        setNotice("");
        const response = await post({ action: "administrationStatus" });
        setStatus(
          cleanScopedAdministration(response.ok ? await response.json() : null),
        );
      },
      () => setStatus({ state: "unavailable" }),
    );
  }

  async function refreshInventory() {
    try {
      const response = await post({ action: "administrationInventory" });
      setInventory(cleanAdministrationInventory(response.ok ? await response.json() : null));
    } catch (error) {
      if (error instanceof WorkerQueueCancelled) throw error;
      setInventory({ state: "unavailable" });
    }
  }

  function showInventory() {
    setInviting(false); setInviteReview(null);
    void perform(async () => {
      setEditing(null);
      setReview(null);
      setNotice("");
      await refreshInventory();
    }, () => setInventory({ state: "unavailable" }));
  }

  function showAudit() {
    void perform(async () => {
      const response = await post({ action: "administrationAudit" });
      setAudit(cleanAdministrationAudit(response.ok ? await response.json() : null));
    }, () => setAudit({ state: "unavailable" }));
  }

  function reviewInvitation(name: string, role: AdministrationRole, revision: number) {
    void perform(async () => {
      setNotice("");
      const response = await post({ action: "administrationInviteReview", role, name, revision });
      const result = response.ok ? await response.json() : null;
      if (typeof result?.review !== "string" || !/^[A-Za-z0-9_-]{32}$/.test(result.review)) {
        setNotice(copy.changed);
        return;
      }
      setInviteReview({ token: result.review, name, role });
    }, () => setNotice(copy.changed));
  }

  function issueInvitation() {
    if (!inviteReview) return;
    const token = inviteReview.token;
    setInviteReview(null);
    setInviting(false);
    setInventory(null);
    setStatus(null);
    void perform(async () => {
      const response = await post({ action: "administrationInviteApply", review: token, confirmed: true });
      const result = response.ok ? await response.json() : null;
      if (result?.state !== "issued" || !result.invitation) { setNotice(copy.lost); return; }
      const url = URL.createObjectURL(new Blob([JSON.stringify(result.invitation)], { type: "application/octet-stream" }));
      try {
        const download = document.createElement("a");
        download.href = url;
        download.download = practice ? "rookstride-administrator.sample.json" : "rookstride-administrator.rookadmin";
        download.click();
      } finally { window.setTimeout(() => URL.revokeObjectURL(url), 1000); }
      setNotice(practice ? copy.sampleSaved : copy.saved);
      await refreshInventory();
    }, () => setNotice(copy.lost));
  }

  function reviewEntry(entry: AdministrationEntry, revision: number, role?: AdministrationRole) {
    void perform(async () => {
      setNotice("");
      const response = await post({
        action: role ? "administrationRoleReview" : "administrationRevokeReview",
        kind: entry.kind, id: entry.id, revision, ...(role && { role }),
      });
      const result = response.ok ? await response.json() : null;
      if (typeof result?.review !== "string" || !/^[A-Za-z0-9_-]{32}$/.test(result.review)) {
        setNotice(copy.changed);
        return;
      }
      setEditing(null);
      setReview({ entry, token: result.review, role });
    }, () => setNotice(copy.changed));
  }

  function applyReview() {
    if (!review) return;
    const approved = review;
    void perform(async () => {
      setNotice("");
      const response = await post({
        action: approved.role ? "administrationRoleApply" : "administrationRevokeApply",
        review: approved.token, confirmed: true,
      });
      setReview(null);
      setInventory(null);
      setStatus(null);
      const result = response.ok ? await response.json() : null;
      if (result?.state !== (approved.role ? "updated" : "revoked")) {
        setNotice(response.status === 409 ? copy.changed : copy.unknown);
        return;
      }
      setNotice(approved.role ? copy.roleUpdated : approved.entry.kind === "device" ? copy.revoked : copy.cancelled);
      await refreshInventory();
    }, () => setNotice(copy.unknown));
  }

  return (
    <section aria-labelledby={heading} className={styles.guests}>
      <h3 id={heading}>{copy.title}</h3>
      <div className="button-row">
        <button type="button" className="button secondary" disabled={busy} onClick={check}>
          {copy.check}
        </button>
        <button type="button" className="button secondary" disabled={busy} onClick={showInventory}>
          {copy.manage}
        </button>
      </div>
      <WorkerQueueStatus actions={["administrationStatus", "administrationInventory", "administrationRevokeReview"]} />
      {assistant && <AssistantProfileDelivery invite={assistant.invite} session={assistant.session} mode="single" kind="administrator" />}
      {assistant && status?.state === "enabled" && !review && !inviting && !editing && <AssistantAdministration
        {...assistant} disabled={busy} action="inventory" />}
      <p role="status" className={styles.notice}>
        {status && copy.states[status.state]}
      </p>
      {status?.state === "enabled" && (
        <ul className={styles.guestList}>
          {status.roles.map(({ role, devices, invitations }) => (
            <li key={role}>
              <strong>{copy.roles[role]}</strong>
              <dl className={styles.vpnDetails}>
                <div>
                  <dt>{copy.devices}</dt>
                  <dd>{devices}</dd>
                </div>
                <div>
                  <dt>{copy.invitations}</dt>
                  <dd>{invitations}</dd>
                </div>
              </dl>
            </li>
          ))}
        </ul>
      )}
      {inventory && inventory.state !== "enabled" && (
        <p role="status" className={styles.notice}>{copy.states[inventory.state]}</p>
      )}
      {(status?.state === "enabled" || inventory?.state === "enabled") && (
        <button type="button" className="button secondary" disabled={busy} onClick={showAudit}>{copy.audit}</button>
      )}
      {audit?.state === "unavailable" && <p role="status">{copy.states.unavailable}</p>}
      {audit?.state === "enabled" && <div>
        <h4>{copy.auditTitle} · {protocol}</h4><p>{copy.auditInfo}</p>
        {audit.events.length ? <ul className={styles.guestList}>{audit.events.map((event, index) => (
          <li key={index}><div><strong>{copy.operations[event.operation as keyof typeof copy.operations]}</strong>
            <p>{new Date(event.at * 1000).toLocaleString()} · {event.actor === "@owner" ? copy.auditOwner : event.actor}</p>
            <p>{event.outcome === "allowed" ? copy.auditAllowed : copy.auditDenied}</p></div></li>
        ))}</ul> : <p>{copy.auditEmpty}</p>}
        {audit.truncated && <p>{copy.auditLimited}</p>}
      </div>}
      {inventory?.state === "enabled" && !editing && !review && !inviting && (
        <button type="button" className="button secondary" disabled={busy}
          onClick={() => { setNotice(""); setInviting(true); }}>{copy.invite}</button>
      )}
      {inviting && inventory?.state === "enabled" && (
        <form onSubmit={(event) => {
          event.preventDefault();
          if (inviteReview) { issueInvitation(); return; }
          const data = new FormData(event.currentTarget);
          const name = String(data.get("name") ?? "").trim();
          const role = data.get("role");
          if (validInvitationName(name) && validAdministrationRole(role)) reviewInvitation(name, role, inventory.revision);
        }}>
          <h4>{copy.invite} · {protocol}</h4>
          {inviteReview ? <p><strong>{inviteReview.name}</strong> · {copy.roles[inviteReview.role]}</p> : <>
            <label>{copy.recipient}<input name="name" maxLength={80} required pattern=".*\S.*" autoComplete="off" /></label>
            <label>{copy.role}<select name="role" defaultValue="viewer">
              {(["viewer", "user_manager", "infrastructure"] as const).map((role) => <option key={role} value={role}>{copy.roles[role]}</option>)}
            </select></label></>}
          {inviteReview && <p>{copy.roleDetails[inviteReview.role]}</p>}
          {assistant && inviteReview && <AssistantAdministration {...assistant} disabled={busy} action="issue" review={inviteReview.token} />}
          <p>{copy.scope}</p><p>{practice ? copy.sampleInviteHint : copy.inviteHint}</p>
          <div className="button-row">
            <button type="submit" className="button secondary" disabled={busy}>{inviteReview ? (practice ? copy.sampleIssue : copy.issueInvite) : copy.reviewInvite}</button>
            <button type="button" className="button quiet" disabled={busy} onClick={() => {
              setInviting(false); setInviteReview(null);
            }}>{copy.back}</button>
          </div>
        </form>
      )}
      <WorkerQueueStatus actions={["administrationInviteReview", "administrationInviteApply", "administrationAudit"]} />
      {inventory?.state === "enabled" && !editing && !review && !inviting && (
        <>
          {inventory.entries.length > 0 ? (
            <ul className={styles.guestList}>
              {inventory.entries.map((entry) => (
                <li key={entry.id}>
                  <div>
                    <strong>{entry.name}</strong>
                    <p>{entry.kind === "device" ? copy.device : copy.invitation} · {copy.roles[entry.role]}</p>
                    {entry.expires && (
                      <p>{copy.expires} {new Date(entry.expires * 1000).toLocaleString()}</p>
                    )}
                  </div>
                  <div className="button-row">
                    {entry.kind === "device" && (
                      <button type="button" className="button secondary" disabled={busy}
                        onClick={() => { setNotice(""); setEditing(entry); }}>
                        {copy.changeRole}
                      </button>
                    )}
                    <button type="button" className="button secondary" disabled={busy}
                      onClick={() => reviewEntry(entry, inventory.revision)}>
                      {copy.review}
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          ) : <p>{copy.noCredentials}</p>}
          {inventory.truncated && <p>{copy.limited}</p>}
        </>
      )}
      {editing && inventory?.state === "enabled" && (
        <form onSubmit={(event) => {
          event.preventDefault();
          const role = new FormData(event.currentTarget).get("role");
          if (validAdministrationRole(role) && role !== editing.role)
            reviewEntry(editing, inventory.revision, role);
        }}>
          <p><strong>{editing.name}</strong> · {copy.roles[editing.role]}</p>
          <label>
            {copy.newRole}
            <select required name="role" defaultValue="" disabled={busy}>
              <option value="" disabled>{copy.chooseRole}</option>
              {Object.entries(copy.roles).filter(([role]) => role !== editing.role).map(([role, label]) => (
                <option key={role} value={role}>{label}</option>
              ))}
            </select>
          </label>
          <div className="button-row">
            <button type="submit" className="button secondary" disabled={busy}>{copy.reviewRole}</button>
            <button type="button" className="button quiet" disabled={busy} onClick={() => setEditing(null)}>{copy.back}</button>
          </div>
          <WorkerQueueStatus actions={["administrationRoleReview"]} />
        </form>
      )}
      {review && (
        <div>
          <h4>{review.role ? copy.reviewRole : review.entry.kind === "device" ? copy.reviewDevice : copy.reviewInvitation}</h4>
          <p><strong>{review.entry.name}</strong> · {copy.roles[review.entry.role]}</p>
          {review.role && <p>{copy.newRole} <strong>{copy.roles[review.role]}</strong></p>}
          <p>{review.role ? copy.roleImpact : review.entry.kind === "device" ? copy.deviceImpact : copy.invitationImpact}</p>
          {assistant && <AssistantAdministration {...assistant} disabled={busy} action={review.role ? "role" : "revoke"} review={review.token} />}
          <div className="button-row">
            <button type="button" className="button secondary" disabled={busy} onClick={applyReview}>
              {review.role ? copy.confirmRole : review.entry.kind === "device" ? copy.confirmDevice : copy.confirmInvitation}
            </button>
            <button type="button" className="button quiet" disabled={busy} onClick={() => setReview(null)}>
              {copy.back}
            </button>
          </div>
          <WorkerQueueStatus actions={["administrationRevokeApply", "administrationRoleApply"]} />
        </div>
      )}
      <p role="status" className={styles.notice}>{notice}</p>
    </section>
  );
}
