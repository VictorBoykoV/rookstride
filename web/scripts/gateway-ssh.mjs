import {
  recipePaths,
  accountPaths,
  lifecyclePaths,
  routeArchitectures,
  reinstallPaths,
  singlePaths,
} from "../src/lib/gateway-files.mjs";
import { validSshUser } from "../src/lib/gateway-input.mjs";
import ssh2 from "ssh2";
import { createHash, randomBytes } from "node:crypto";
import { constants } from "node:fs";
import { open, readFile } from "node:fs/promises";
import { gzipSync } from "node:zlib";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scripts = dirname(fileURLToPath(import.meta.url));
const project = resolve(scripts, "../..");
const maxArchiveBytes = 16 * 1024 * 1024;

export async function verifiedRouteArchive(architecture) {
  const directory = process.env.ROOKSTRIDE_ROUTE_ASSETS;
  if (!directory || !routeArchitectures.includes(architecture)) return null;
  let file;
  try {
    const pins = JSON.parse(
      await readFile(resolve(project, "single/routes-pins.json"), "utf8"),
    );
    const { archive_bytes: size, archive_sha256: digest } =
      pins.assets[architecture];
    if (!Number.isInteger(size) || size <= 0 || size > maxArchiveBytes)
      return null;
    file = await open(
      resolve(directory, architecture + ".tar.gz"),
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
    const metadata = await file.stat();
    if (!metadata.isFile() || metadata.nlink !== 1 || metadata.size !== size)
      return null;
    const content = Buffer.alloc(size + 1);
    let total = 0;
    while (total < content.length) {
      const { bytesRead } = await file.read(
        content,
        total,
        content.length - total,
        total,
      );
      if (!bytesRead) break;
      total += bytesRead;
    }
    if (total !== size) return null;
    const archive = content.subarray(0, size);
    return createHash("sha256").update(archive).digest("hex") === digest
      ? archive
      : null;
  } catch {
    return null;
  } finally {
    await file?.close();
  }
}

export async function recipeFiles(scope = "install") {
  const paths = {
    install: recipePaths,
    accounts: accountPaths,
    lifecycle: lifecyclePaths,
    reinstall: reinstallPaths,
    single: singlePaths,
  };
  const files = {};
  for (const path of paths[scope]) {
    files[path] = (await readFile(resolve(project, path))).toString("base64");
  }
  if (scope === "single") {
    files["single/model_common.py"] = files["single/model.py"];
    files["single/model.py"] = (await readFile(resolve(scripts, "standalone_model.py"))).toString("base64");
  }
  if (scope === "reinstall") {
    const upstream = JSON.parse(
      Buffer.from(files["reinstall/upstream.json"], "base64"),
    );
    for (const path of Object.keys(upstream.files)) {
      if (!path.split("/").every((part) => /^[A-Za-z0-9._-]+$/.test(part) && part !== "." && part !== ".."))
        throw new Error("recipe");
      const name = "reinstall/vendor/" + path;
      files[name] = (await readFile(resolve(project, name))).toString("base64");
    }
  }
  return scope === "single" || scope === "reinstall"
    ? gzipSync(JSON.stringify(files)).toString("base64")
    : files;
}

const hostKeyTypes = ["ssh-ed25519", "ecdsa-sha2-nistp256"];
const sudoPasswords = new WeakMap();
const unreachableCodes = new Set(["ECONNREFUSED", "EHOSTDOWN", "EHOSTUNREACH", "ENETDOWN", "ENETUNREACH", "ETIMEDOUT"]);

function hostFingerprint(key) {
  return "SHA256:" + createHash("sha256").update(key).digest("base64").replace(/=+$/, "");
}

export function discoverSshHostKey({ address, sshPort }, expectedKeyType) {
  return new Promise((resolveKey, reject) => {
    const client = new ssh2.Client();
    let presented;
    function finish() {
      client.destroy();
      if (presented) resolveKey(presented);
      else reject(new Error("connection"));
    }
    client.on("error", finish);
    client.once("close", finish);
    client.connect({
      host: address,
      port: sshPort,
      username: "root",
      readyTimeout: 8000,
      algorithms: { serverHostKey: expectedKeyType ? [expectedKeyType] : hostKeyTypes },
      hostVerifier(key) {
        const length = key.length >= 4 ? key.readUInt32BE(0) : 0;
        const keyType = key.subarray(4, 4 + length).toString("ascii");
        if (hostKeyTypes.includes(keyType))
          presented = { fingerprint: hostFingerprint(key), keyType };
        // Never get as far as user authentication during discovery.
        return false;
      },
    });
  });
}

export async function openSsh(target, socket) {
  const username = target.sshUser ?? "root";
  if (!validSshUser(username) || (username !== "root" && /[\x00\r\n]/.test(target.password)))
    throw new Error("connection");
  const client = await connectPinned(target, { username, password: target.password }, socket);
  if (username === "root") return client;
  sudoPasswords.set(client, target.password);
  client.once("close", () => sudoPasswords.delete(client));
  try {
    await executeJson(client, "/usr/bin/printf '%s\\n' '{}'");
  } catch {
    sudoPasswords.delete(client);
    client.destroy();
    throw new Error("sudo");
  }
  return client;
}

export function openAdminSsh(target, username, privateKey, signal) {
  if (!/^rs[bd][a-f0-9]{20}$/.test(username) || !privateKey)
    return Promise.reject(new Error("connection"));
  return connectPinned(target, { username, privateKey }, undefined, signal);
}

function connectPinned({ address, sshPort, fingerprint, keyType = "ssh-ed25519" }, authentication, socket, signal) {
  return new Promise((resolveClient, reject) => {
    if (!hostKeyTypes.includes(keyType) || signal?.aborted) {
      reject(new Error("connection"));
      return;
    }
    const client = new ssh2.Client();
    let sawHostKey = false;
    let unexpectedFingerprint;
    const cancel = () => client.destroy();
    signal?.addEventListener("abort", cancel, { once: true });
    client.once("ready", () => resolveClient(client));
    client.on("error", (cause) => {
      client.destroy();
      const error = new Error(unexpectedFingerprint ? "pin" : "connection");
      if (unexpectedFingerprint) error.presentedFingerprint = unexpectedFingerprint;
      if (sawHostKey && !unexpectedFingerprint && cause?.level === "client-authentication")
        error.authenticationRejected = true;
      if (!socket && !sawHostKey && (cause?.level === "client-timeout" ||
          cause?.level === "client-socket" && unreachableCodes.has(cause.code)))
        error.unreachable = true;
      reject(error);
    });
    client.once("close", () => {
      signal?.removeEventListener("abort", cancel);
      reject(new Error("connection"));
    });
    client.connect({
      host: address,
      port: sshPort,
      ...(socket && { sock: socket }),
      ...authentication,
      readyTimeout: 12000,
      keepaliveInterval: 15000,
      keepaliveCountMax: 2,
      algorithms: { serverHostKey: [keyType] },
      hostVerifier(key) {
        sawHostKey = true;
        const received = hostFingerprint(key);
        if (received === fingerprint) return true;
        unexpectedFingerprint = received;
        return false;
      },
    });
  });
}

export async function executeGateway(client, request, archive) {
  if (archive && (!Buffer.isBuffer(archive) || archive.length > maxArchiveBytes))
    throw new Error("transport");
  // The SSH command is constant. Only local source supplies the first stdin line.
  const code = (await readFile(resolve(scripts, "gateway_remote.py"))).toString("base64");
  if (code.length >= 196608) throw new Error("transport");
  const command =
    "/usr/bin/python3 -I -B -c \"import sys,base64;exec(compile(base64.b64decode(sys.stdin.buffer.readline(196608),validate=False),'<rookstride>','exec'))\"";
  const header = code + "\n" + JSON.stringify(request) + "\n";
  return executeJson(client, command, header, ...(archive ? [archive] : []));
}

export function executeJson(client, command, ...parts) {
  return executeJsonWithLimit(client, command, 32768, ...parts);
}

export function executeJsonWithLimit(client, command, maxBytes, ...parts) {
  const password = sudoPasswords.get(client);
  const nonce = password === undefined ? "" : randomBytes(16).toString("hex");
  const prompt = "rookstride-sudo-" + nonce;
  const marker = Buffer.from("rookstride-ready-" + nonce + "\n");
  if (nonce) {
    // Commands come from the worker, and SSH supplies the connection metadata.
    // Wait for the root process before putting recipe bytes on sudo's stdin.
    const launcher = 'test "$(/usr/bin/id -u)" = 0 || exit 1; printf "%s\\n" "$1"; exec /bin/sh -c "$2"';
    const quote = (value) => "'" + value.replaceAll("'", "'\"'\"'") + "'";
    command = "/usr/bin/sudo -S -k -p " + prompt + " --preserve-env=SSH_CONNECTION -- /bin/sh -c " +
      quote(launcher) + " rookstride " + quote(marker.toString().trimEnd()) + " " + quote(command);
  }
  return new Promise((resolveResult, reject) => {
    let settled = false;
    let started = !nonce;
    let channel;
    const startup = nonce ? setTimeout(() => { channel?.destroy(); fail(); }, 12_000) : undefined;
    function fail() {
      if (settled) return;
      settled = true;
      clearTimeout(startup);
      client.removeListener("close", fail);
      reject(new Error("transport"));
    }
    client.once("close", fail);
    client.exec(command, { pty: false }, (error, stream) => {
      if (error) return fail();
      if (settled) return stream.destroy();
      channel = stream;
      let size = 0;
      const chunks = [];
      let handshake = Buffer.alloc(0);
      let diagnostic = "";
      let answered = false;
      function sendPayload() {
        for (const part of parts) channel.write(part);
        channel.end();
      }
      if (!nonce) channel.stderr.resume();
      else channel.stderr.on("data", (chunk) => {
        if (started || answered) return;
        diagnostic += chunk.toString();
        if (diagnostic.includes(prompt)) {
          answered = true;
          diagnostic = "";
          channel.write(password + "\n");
        } else diagnostic = diagnostic.slice(-prompt.length);
      });
      channel.on("data", (chunk) => {
        if (!started) {
          const needed = marker.length - handshake.length;
          handshake = Buffer.concat([handshake, chunk.subarray(0, needed)]);
          if (!handshake.equals(marker.subarray(0, handshake.length))) {
            channel.destroy();
            return fail();
          }
          if (handshake.length < marker.length) return;
          started = true;
          clearTimeout(startup);
          sendPayload();
          chunk = chunk.subarray(needed);
        }
        size += chunk.length;
        if (size > maxBytes) {
          channel.destroy();
          fail();
        } else chunks.push(chunk);
      });
      channel.on("error", fail);
      channel.once("close", (status, signal) => {
        if (settled) return;
        if (status !== 0 || signal || !started) return fail();
        try {
          const result = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          if (!result || Array.isArray(result) || typeof result !== "object")
            return fail();
          settled = true;
          client.removeListener("close", fail);
          resolveResult(result);
        } catch {
          fail();
        }
      });
      if (started) sendPayload();
    });
  });
}
