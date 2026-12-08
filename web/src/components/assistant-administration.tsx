"use client";

import { useMessages } from "@/i18n/client";
import { AssistantReviewedAccess } from "./assistant-setup-access";

export function AssistantAdministration({ invite, session, label, disabled, review, action }: {
  invite: string; session: string; label: string; disabled: boolean; review?: string;
  action: "inventory" | "issue" | "role" | "revoke";
}) {
  const copy = useMessages("manage").hostedAssistant;
  const scope = { inventory: copy.adminReadScope, issue: copy.adminInviteScope, role: copy.adminRoleScope, revoke: copy.adminRevokeScope }[action];
  return <AssistantReviewedAccess key={review || action} invite={invite} session={session} mode="single" label={label}
    disabled={disabled} summary={copy.adminPermission} scope={scope} approve={copy.allow}
    payload={() => review ? { operation: "administratorChange", review } : { operation: "administratorReports" }} />;
}
