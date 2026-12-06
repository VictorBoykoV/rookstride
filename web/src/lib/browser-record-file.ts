import { readServerRecord } from "./gateway-input.mjs";

const text = new TextEncoder();
const connectionFormat = "rookstride.ssh.server-record.v1";
const pairFormat = "rookstride.ssh.pair-record.v1";
const workspaceFormat = "rookstride.owner-access.v1";
export const serverRecordFileLimit = 8192;
export const ownerWorkspaceLimit = 128 * 1024;
export const ownerSetupLimit = 16;
type ServerRecord = NonNullable<ReturnType<typeof readServerRecord>>;
type OwnerServer = { server: ServerRecord; password?: string };
export type OwnerSetup = { label: string; entry: OwnerServer; exit?: OwnerServer };

export function updateSavedSshPassword(setup: OwnerSetup, target: { address: string; sshPort: number; fingerprint: string; sshUser?: string; keyType?: string }, password: string): OwnerSetup {
  function update(member: OwnerServer) {
    const { server } = member;
    if (!member.password || server.address !== target.address || server.sshPort !== target.sshPort ||
        server.fingerprint !== target.fingerprint || server.keyType !== target.keyType ||
        (server.sshUser ?? "root") !== (target.sshUser ?? "root")) return member;
    return { ...member, password };
  }
  const entry = update(setup.entry);
  const exit = setup.exit && update(setup.exit);
  return entry === setup.entry && exit === setup.exit ? setup : { ...setup, entry, ...(exit && { exit }) };
}

function encode(bytes: Uint8Array) {
  return btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""));
}

function decode(value: string) {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value)) throw new Error("encoding");
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

async function fileKey(passphrase: string, salt: Uint8Array<ArrayBuffer>) {
  if (passphrase.length < 12 || passphrase.length > 128) throw new Error("passphrase");
  const input = text.encode(passphrase);
  try {
    const password = await crypto.subtle.importKey("raw", input, "PBKDF2", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", iterations: 600_000, salt },
      password,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } finally {
    input.fill(0);
  }
}

type EncryptedFile = { format: string; salt: string; iv: string; data: string };

export function isEncryptedFile(value: unknown, format: string, limit: number): value is EncryptedFile {
  if (!value || typeof value !== "object" || Array.isArray(value) || Object.keys(value).length !== 4) return false;
  const fields = value as Record<string, unknown>;
  return fields.format === format && typeof fields.salt === "string" && fields.salt.length === 24 &&
    typeof fields.iv === "string" && fields.iv.length === 16 &&
    typeof fields.data === "string" && fields.data.length <= limit;
}

export async function encryptBrowserFile(format: string, value: unknown, passphrase: string) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await fileKey(passphrase, salt);
  const plaintext = text.encode(JSON.stringify(value));
  try {
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: text.encode(format) }, key, plaintext);
    return JSON.stringify({ format, salt: encode(salt), iv: encode(iv), data: encode(new Uint8Array(ciphertext)) });
  } finally {
    plaintext.fill(0);
  }
}

export async function decryptBrowserFile(value: EncryptedFile, format: string, passphrase: string): Promise<unknown> {
  if (value.format !== format) throw new Error("format");
  const salt = decode(value.salt);
  const iv = decode(value.iv);
  if (salt.length !== 16 || iv.length !== 12) throw new Error("file");
  const key = await fileKey(passphrase, salt);
  const plaintext = new Uint8Array(await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: text.encode(format) }, key, decode(value.data),
  ));
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext));
  } finally {
    plaintext.fill(0);
  }
}

function validPassword(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && text.encode(value).length <= 512;
}

export function isEncryptedServerRecord(value: unknown) {
  return isEncryptedFile(value, connectionFormat, serverRecordFileLimit);
}

function ownerRecord(value: unknown, password: unknown) {
  const server = readServerRecord(value);
  if (!server || !validPassword(password)) throw new Error("server");
  return { server, password };
}

function readOwnerRecord(value: unknown) {
  if (!value || typeof value !== "object" || Object.keys(value).length !== 2 ||
      !("server" in value) || !("password" in value)) throw new Error("server");
  return ownerRecord(value.server, value.password);
}

export async function encryptServerRecord(value: unknown, password: string, passphrase: string) {
  if (password === passphrase) throw new Error("server");
  return encryptBrowserFile(connectionFormat, ownerRecord(value, password), passphrase);
}

export async function unlockServerRecord(value: unknown, passphrase: string) {
  if (!isEncryptedServerRecord(value)) throw new Error("file");
  return readOwnerRecord(await decryptBrowserFile(value, connectionFormat, passphrase));
}

export function isEncryptedPairRecord(value: unknown) {
  return isEncryptedFile(value, pairFormat, serverRecordFileLimit);
}

function readPairRecord(value: unknown) {
  if (!value || typeof value !== "object" || Object.keys(value).length !== 2 ||
      !("entry" in value) || !("exit" in value)) throw new Error("pair");
  const entry = readOwnerRecord(value.entry);
  const exit = readOwnerRecord(value.exit);
  if (entry.server.address === exit.server.address) throw new Error("pair");
  return { entry, exit };
}

export async function encryptPairRecord(value: unknown, passphrase: string) {
  const pair = readPairRecord(value);
  if (pair.entry.password === passphrase || pair.exit.password === passphrase) throw new Error("pair");
  return encryptBrowserFile(pairFormat, pair, passphrase);
}

export async function unlockPairRecord(value: unknown, passphrase: string) {
  if (!isEncryptedPairRecord(value)) throw new Error("file");
  return readPairRecord(await decryptBrowserFile(value, pairFormat, passphrase));
}

function fields(value: unknown, required: string[], optional: string[] = []): value is Record<string, unknown> {
  return Boolean(value && typeof value === "object" && !Array.isArray(value) &&
    required.every((field) => Object.hasOwn(value, field)) &&
    Object.keys(value).every((field) => required.includes(field) || optional.includes(field)));
}

function readWorkspaceServer(value: unknown): OwnerServer {
  if (!fields(value, ["server"], ["password"])) throw new Error("server");
  const server = readServerRecord(value.server);
  if (!server || (Object.hasOwn(value, "password") && !validPassword(value.password))) throw new Error("server");
  return { server, ...(typeof value.password === "string" && { password: value.password }) };
}

export function validOwnerSetupLabel(label: unknown): label is string {
  return typeof label === "string" && Boolean(label.trim()) && Array.from(label).length <= 80 &&
    !/[\p{Cc}\p{Cf}\p{Cs}]/u.test(label);
}

function readWorkspace(value: unknown): OwnerSetup[] {
  if (!fields(value, ["servers", "setups"]) || !Array.isArray(value.servers) || !Array.isArray(value.setups) ||
      value.setups.length < 1 || value.setups.length > ownerSetupLimit || value.servers.length > 2 * ownerSetupLimit)
    throw new Error("workspace");
  const servers = value.servers.map(readWorkspaceServer);
  if (new Set(servers.map(({ server }) => server.address)).size !== servers.length) throw new Error("duplicate server");
  const selected = new Set<number>();
  function member(index: unknown) {
    if (typeof index !== "number" || !Number.isInteger(index) || !servers[index] || selected.has(index))
      throw new Error("member");
    selected.add(index);
    return servers[index];
  }
  const setups = value.setups.map((item: unknown) => {
    if (!fields(item, ["label", "entry"], ["exit"]) || !validOwnerSetupLabel(item.label)) throw new Error("setup");
    return { label: item.label, entry: member(item.entry), ...(Object.hasOwn(item, "exit") && { exit: member(item.exit) }) };
  });
  if (selected.size !== servers.length) throw new Error("unused server");
  return setups;
}

export function isOwnerWorkspace(value: unknown) {
  return isEncryptedFile(value, workspaceFormat, ownerWorkspaceLimit);
}

export async function encryptOwnerWorkspace(setups: OwnerSetup[], passphrase: string) {
  const servers: OwnerServer[] = [];
  const records = setups.map(({ label, entry, exit }) => ({
    label, entry: servers.push(entry) - 1, ...(exit && { exit: servers.push(exit) - 1 }),
  }));
  if (servers.some(({ password }) => password === passphrase)) throw new Error("separate passphrase");
  const value = { servers, setups: records };
  readWorkspace(value);
  const file = await encryptBrowserFile(workspaceFormat, value, passphrase);
  if (file.length > ownerWorkspaceLimit) throw new Error("size");
  return file;
}

export async function unlockOwnerWorkspace(value: unknown, passphrase: string): Promise<OwnerSetup[]> {
  if (isOwnerWorkspace(value)) return readWorkspace(await decryptBrowserFile(value, workspaceFormat, passphrase));
  if (isEncryptedPairRecord(value)) {
    const { entry, exit } = await unlockPairRecord(value, passphrase);
    return [{ label: entry.server.address, entry, exit }];
  }
  const entry = await unlockServerRecord(value, passphrase);
  return [{ label: entry.server.address, entry }];
}

export function mergeOwnerWorkspace(current: OwnerSetup[], incoming: OwnerSetup[]): OwnerSetup[] | undefined {
  function sameLogin(first?: OwnerServer, second?: OwnerServer) {
    if (!first || !second) return first === second;
    const a = first.server;
    const b = second.server;
    return a.address === b.address && a.sshPort === b.sshPort && a.fingerprint === b.fingerprint &&
      a.keyType === b.keyType && (a.sshUser ?? "root") === (b.sshUser ?? "root");
  }
  const combined = [...current];
  for (const setup of incoming) {
    const addresses = new Set([setup.entry.server.address, setup.exit?.server.address]);
    const index = combined.findIndex(({ entry, exit }) => addresses.has(entry.server.address) ||
      (exit && addresses.has(exit.server.address)));
    if (index === -1) {
      if (combined.length === ownerSetupLimit) return;
      combined.push(setup);
      continue;
    }
    const previous = combined[index];
    if (!sameLogin(previous.entry, setup.entry) || !sameLogin(previous.exit, setup.exit)) return;
    combined[index] = {
      ...setup,
      entry: setup.entry.password ? setup.entry : previous.entry,
      ...(setup.exit && { exit: setup.exit.password ? setup.exit : previous.exit }),
    };
  }
  return combined;
}
