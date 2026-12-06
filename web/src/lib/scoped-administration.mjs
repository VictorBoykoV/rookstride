const roles = /** @type {const} */ ([
  "infrastructure",
  "user_manager",
  "viewer",
]);
const states = /** @type {const} */ ([
  "notEnabled",
  "disabled",
  "notRegistered",
  "unavailable",
]);

/** @typedef {(typeof roles)[number]} AdministrationRole */
/** @typedef {{role: AdministrationRole, devices: number, invitations: number}} RoleCount */
/** @typedef {{state: "enabled", roles: RoleCount[]} | {state: (typeof states)[number]}} AdministrationStatus */
/** @typedef {"device" | "invitation"} AdministrationSubject */
/** @typedef {{kind: AdministrationSubject, id: string, name: string, role: AdministrationRole, expires?: number}} AdministrationEntry */
/** @typedef {{state: "enabled", revision: number, entries: AdministrationEntry[], truncated: boolean} | {state: (typeof states)[number]}} AdministrationInventory */

/** @param {unknown} value @returns {value is Record<string, unknown>} */
function record(value) {
  return Boolean(value && typeof value === "object" && !Array.isArray(value));
}

/** @param {unknown} value @returns {value is number} */
function count(value) {
  return (
    typeof value === "number" &&
    Number.isInteger(value) &&
    value >= 0 &&
    value <= 4096
  );
}

/** @param {unknown} result @returns {AdministrationStatus} */
export function cleanScopedAdministration(result) {
  if (!record(result)) return { state: "unavailable" };
  const state = states.find((state) => state === result.state);
  if (state && Object.keys(result).length === 1) return { state };
  if (
    result.state !== "enabled" ||
    Object.keys(result).length !== 2 ||
    !Array.isArray(result.roles) ||
    result.roles.length !== roles.length
  ) {
    return { state: "unavailable" };
  }
  const counts = [];
  for (const [index, role] of roles.entries()) {
    const value = result.roles[index];
    if (
      !record(value) ||
      Object.keys(value).length !== 3 ||
      value.role !== role ||
      !count(value.devices) ||
      !count(value.invitations)
    ) {
      return { state: "unavailable" };
    }
    counts.push({
      role,
      devices: value.devices,
      invitations: value.invitations,
    });
  }
  return { state: "enabled", roles: counts };
}

/** @param {unknown} kind @param {unknown} id */
export function validAdministrationSubject(kind, id) {
  return typeof id === "string" &&
    (kind === "device" && /^dev-[0-9a-f]{32}$/.test(id) ||
      kind === "invitation" && /^inv-[0-9a-f]{32}$/.test(id));
}

/** @param {unknown} value @returns {value is AdministrationRole} */
export function validAdministrationRole(value) {
  return roles.some((role) => role === value);
}

/** @param {unknown} value @returns {value is number} */
export function validAdministrationRevision(value) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}

/** @param {unknown} value @returns {value is AdministrationEntry} */
function administrationEntry(value) {
  if (!record(value) || !validAdministrationSubject(value.kind, value.id) ||
      typeof value.name !== "string" || value.name.length < 1 || value.name.length > 256 ||
      !validAdministrationRole(value.role)) return false;
  return value.kind === "invitation"
    ? Object.keys(value).length === 5 && validAdministrationRevision(value.expires) && value.expires <= 253402300799
    : Object.keys(value).length === 4;
}

/** @param {unknown} result @returns {AdministrationInventory} */
export function cleanAdministrationInventory(result) {
  if (!record(result)) return { state: "unavailable" };
  const state = states.find((state) => state === result.state);
  if (state && Object.keys(result).length === 1) return { state };
  if (
    result.state !== "enabled" || Object.keys(result).length !== 4 ||
    !validAdministrationRevision(result.revision) || typeof result.truncated !== "boolean" ||
    !Array.isArray(result.entries) || result.entries.length > 40 ||
    !result.entries.every(administrationEntry) ||
    new Set(result.entries.map((entry) => entry.id)).size !== result.entries.length
  ) return { state: "unavailable" };
  return { state: "enabled", revision: result.revision, entries: result.entries, truncated: result.truncated };
}

export const auditOperations = [
  "invitations.create", "invitations.revoke", "devices.revoke", "grants.update", "users.list", "users.create", "users.update", "users.revoke", "users.profile",
  "usage.read", "services.review", "services.apply", "filtering.read", "filtering.review", "filtering.apply",
];

/** @param {unknown} value */
export function validInvitationName(value) {
  return typeof value === "string" && value === value.trim() && value.length >= 1 && value.length <= 80 &&
    !/[\x00-\x1f\x7f]/.test(value);
}

/** @param {unknown} value */
export function validInvitationBinding(value) {
  return record(value) && Object.keys(value).length === 4 && value.state === "enabled" &&
    typeof value.server === "string" && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(value.server) &&
    typeof value.object === "string" && /^vpn-[a-f0-9]{24}$/.test(value.object) &&
    validAdministrationRevision(value.revision);
}

/** @typedef {{at: number, actor: string, operation: string, outcome: "allowed" | "denied-or-failed"}} AuditEvent */
/** @param {unknown} value @returns {value is AuditEvent} */
function validAuditEvent(value) {
  return record(value) && Object.keys(value).length === 4 &&
    validAdministrationRevision(value.at) && value.at <= 253402300799 &&
    typeof value.actor === "string" && /^(@owner|dev-[0-9a-f]{32}|rs[bd][0-9a-f]{20})$/.test(value.actor) &&
    typeof value.operation === "string" && auditOperations.includes(value.operation) &&
    ["allowed", "denied-or-failed"].includes(String(value.outcome));
}

/** @param {unknown} value @returns {{state:"enabled",events:AuditEvent[],truncated:boolean}|{state:"unavailable"}} */
export function cleanAdministrationAudit(value) {
  if (!record(value) || value.state !== "enabled" || Object.keys(value).length !== 3 ||
      !Array.isArray(value.events) || value.events.length > 40 || !value.events.every(validAuditEvent) ||
      typeof value.truncated !== "boolean") return { state: "unavailable" };
  return { state: "enabled", events: value.events, truncated: value.truncated };
}
