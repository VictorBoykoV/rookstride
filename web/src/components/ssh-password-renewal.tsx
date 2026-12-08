"use client";

import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { formatMessage } from "@/i18n/format";
import { useMessages } from "@/i18n/client";
import { validSshRenewal } from "@/lib/gateway-input.mjs";
import type { OwnerSetup } from "@/lib/browser-record-file";
import { SaveOwnerWorkspace } from "./owner-workspace";
import { PasswordField, type ServerConnection } from "./server-connection-fields";
import { Icon } from "./icons";
import studio from "./workspace-access.module.css";
import styles from "./server-setup.module.css";

type Role = "single" | "entry" | "exit" | "candidate";
type RenewalNodes = Partial<Record<Role, ServerConnection>>;
export type RenewedPassword = (node: ServerConnection, password: string) => void;
type Post = (input: { action: string; [name: string]: unknown }) => Promise<Response>;
type Prompt = Pick<ServerConnection, "address" | "sshPort" | "fingerprint" | "sshUser"> & { role: Role; verified: Role[] };

export type RenewedAccess = { setup: OwnerSetup; changed: ("single" | "entry" | "exit")[] };

export function VerifiedOwnerAccess({ access, onSaved, proceed, manage }: {
  access: RenewedAccess;
  onSaved?: (setup: OwnerSetup) => void;
  proceed: () => void;
  manage: boolean;
}) {
  const { sshRenewal, ownerWorkspace, studio: labels, workspace } = useMessages("manage");
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => { title.current?.focus(); }, []);
  const { setup, changed } = access;
  const roles = setup.exit ? ["entry", "exit"] as const : ["single"] as const;
  return <section className={studio.verified}>
    <h2 ref={title} tabIndex={-1}>{labels.accessVerified}</h2>
    <ul>{roles.map(role => <li key={role}><Icon name="shield" />
      <span><strong>{sshRenewal.roles[role]}</strong> · <bdi>{(role === "exit" ? setup.exit! : setup.entry).server.address}</bdi>
         · {changed.includes(role) ? labels.newVerified : labels.sshVerified}</span>
    </li>)}</ul>
    <div className={studio.credentials}><h3>{labels.keepCredentials}</h3>
      <p>{formatMessage(labels.credentialHelp, { label: setup.label })}</p>
      <SaveOwnerWorkspace compact setups={[setup]} onSaved={items => items.forEach(item => onSaved?.(item))} />
    </div>
    <button type="button" className="button primary" onClick={proceed}>{manage ? ownerWorkspace.open : workspace.steps.protocol}</button>
  </section>;
}

export function useSshPasswordRenewal(onVerified?: RenewedPassword) {
  const messages = useMessages("manage");
  const copy = messages.sshRenewal;
  const [prompt, setPrompt] = useState<Prompt>();
  const [error, setError] = useState("");
  const dialog = useRef<HTMLDialogElement>(null);
  const heading = useId();
  const pending = useRef<((password?: string) => void) | null>(null);
  const current = useRef("");
  const verifiedRoles = useRef<Role[]>([]);
  useEffect(() => { if (prompt) dialog.current?.showModal(); }, [prompt]);
  useEffect(() => () => { current.current = ""; pending.current?.(); }, []);

  function finish(value?: string) {
    current.current = "";
    dialog.current?.close();
    pending.current?.(value);
    pending.current = null;
    setPrompt(undefined);
  }

  function approve(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const value = String(data.get("replacement") ?? "");
    if (!validSshRenewal(current.current, value)) return setError(messages.gateway.sshRenewalInvalid);
    if (value !== data.get("repeat")) return setError(copy.mismatch);
    if (!data.has("consent")) return;
    form.reset();
    finish(value);
  }

  async function check(nodes: RenewalNodes, inspect: () => Promise<Response>, post: Post) {
    const handled = new Set<Role>();
    verifiedRoles.current = [];
    for (;;) {
      const response = await inspect();
      if (!response.ok) return response;
      const result = await response.clone().json().catch(() => null);
      if (result?.state !== "passwordExpired") return response;
      const role = result.role as Role;
      const node = Object.hasOwn(nodes, role) ? nodes[role] : undefined;
      if (!node || handled.has(role) || typeof node.password !== "string" || !node.fingerprint ||
          !/^[A-Za-z0-9_-]{32}$/.test(result.challenge ?? "")) {
        return Response.json({ messageKey: "sshRenewalUnsupported" }, { status: 422 });
      }
      handled.add(role);
      const { address, sshPort, fingerprint, sshUser } = node;
      current.current = node.password;
      const replacement = await new Promise<string | undefined>((resolve) => {
        pending.current = resolve;
        setError("");
        setPrompt({ role, address, sshPort, fingerprint, sshUser, verified: [...verifiedRoles.current] });
      });
      if (!replacement) return null;
      let verified;
      try {
        const renewed = await post({ action: "renewSshPassword", challenge: result.challenge, address,
          password: node.password, replacement, confirmed: true });
        const body = await renewed.json().catch(() => null);
        if (!renewed.ok) {
          if (["identityMismatch", "sshRenewalInvalid", "sshRenewalUnsupported", "sshAuthenticationRejected",
            "targetInUse"].includes(body?.messageKey)) return Response.json(body, { status: renewed.status });
          // A transport can retry a POST after a socket reset. Its consumed grant
          // cannot distinguish a lost final reply from an expired review.
        } else verified = body;
      } catch {
        // A dropped reply never repeats the password-change request.
      }
      if (verified?.state !== "passwordVerified")
        return Response.json({ messageKey: "sshRenewalUncertain" }, { status: 502 });
      node.password = replacement;
      verifiedRoles.current.push(role);
      onVerified?.(node, replacement);
    }
  }

  return { check, verifiedRoles, dialog: (
    <dialog ref={dialog} className={styles.keyReview} aria-labelledby={heading}
      onCancel={(event) => { event.preventDefault(); finish(); }}>
      {prompt && <form method="post" autoComplete="off" onSubmit={approve}>
        <h2 id={heading}>{copy.title}</h2>
        <p>{copy.roles[prompt.role]} · <bdi>{prompt.sshUser ?? "root"}@{prompt.address}:{prompt.sshPort}</bdi></p>
        {prompt.verified.map(role => <p key={role}>{copy.roles[role]} · {messages.studio.newVerified}</p>)}
        <p><code>{prompt.fingerprint}</code></p>
        <p>{copy.help}</p>
        <PasswordField name="replacement" label={copy.newPassword} generate required minLength={12}
          maxLength={127} autoComplete="new-password" />
        <PasswordField name="repeat" label={copy.repeat} required minLength={12}
          maxLength={127} autoComplete="new-password" />
        <label><input name="consent" type="checkbox" required /> {copy.consent}</label>
        {error && <p role="alert">{error}</p>}
        <div className="button-row">
          <button type="submit" className="button primary">{copy.apply}</button>
          <button type="button" className="button secondary" onClick={() => finish()}>{messages.ownerWorkspace.cancel}</button>
        </div>
      </form>}
    </dialog>
  ) };
}
