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
